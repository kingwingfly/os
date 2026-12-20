import { releaseId } from '../../release.js';
import { provisionedCowfsTransition } from '../boot-profile.js';
import {
  claimPid1Owner,
  createStage1SwitchRootWaiter,
  execPid1Boot,
  readKernelBootStatus,
  releasePid1Owner,
  waitForPid1BootHealthy,
} from '../stage1-boot.js';

export function initSoftReboot(kernelCtx) {
function currentInitStatus() {
  return {
    host: kernelCtx.kernelId,
    init: kernelCtx.localInitView,
    connected: true,
    coordinator: !kernelCtx.localInitAbort && !!kernelCtx.localInitOwner,
    reaper: {
      state: kernelCtx.localInitState,
      pid: 1,
      failures: kernelCtx.localInitFailures,
      attempts: kernelCtx.localInitAttempts,
      error: kernelCtx.localInitError,
    },
  };
}
function broadcastInitStatus() {
  kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'machine_init', value: currentInitStatus() });
}
function settleStage1Handoff(runId, outcome) {
  if (!kernelCtx.stage1HandoffWait) return;
  if (runId == null || kernelCtx.stage1HandoffWait.runId === 0 || kernelCtx.stage1HandoffWait.runId === runId) {
    const waiter = kernelCtx.stage1HandoffWait;
    kernelCtx.stage1HandoffWait = null;
    waiter.settle(outcome);
  }
}
async function releaseLocalInitOwner() {
  const owner = kernelCtx.localInitOwner;
  kernelCtx.localInitOwner = null;
  const released = await releasePid1Owner(kernelCtx.kernel, kernelCtx.kernelId, owner);
  if (released) kernelCtx.localInitView = released;
}
async function abortUnhealthyOfflineBoot() {
  if (kernelCtx.bootedOfflineReleaseId && !kernelCtx.bootHealthMarked) {
    const releaseIdToAbort = kernelCtx.bootedOfflineReleaseId;
    kernelCtx.bootedOfflineReleaseId = null;
    await kernelCtx.offlineInstaller?.abortOfflineBoot(releaseIdToAbort).catch(() => {});
  }
}
async function waitForPid1BootHealthyAndMark(runId) {
  if (!kernelCtx.kernel) return;
  const epoch = kernelCtx.bootHealthEpoch;
  if (kernelCtx.bootHealthMarked && runId === kernelCtx.localInitRunId) return;
  if (kernelCtx.activeBootHealthWait && kernelCtx.activeBootHealthWait.runId === runId && kernelCtx.activeBootHealthWait.epoch === epoch) {
    return kernelCtx.activeBootHealthWait.promise;
  }
  const entry = { runId, epoch, promise: null };
  entry.promise = (async () => {
    const targetReleaseId = kernelCtx.bootedOfflineReleaseId;
    const shouldMarkOffline = Boolean(targetReleaseId && !kernelCtx.bootedOfflinePinned && !kernelCtx.bootHealthMarked);
    const res = await waitForPid1BootHealthy({
      kernel: kernelCtx.kernel,
      timeoutMs: 20_000,
      pollMs: 40,
      shouldStop: () => runId !== kernelCtx.localInitRunId || epoch !== kernelCtx.bootHealthEpoch || kernelCtx.localInitAbort || !kernelCtx.localInitRunning || !kernelCtx.kernel,
      requireStage2: true,
      isStage2Verified: () => (
        readKernelBootStatus(kernelCtx.kernel)?.stage === 'stage2'
        && (!kernelCtx.bootOptsCached?.executeStage1Init || kernelCtx.stage1SwitchRootVerified)
      ),
    });
    if (res.aborted) return;
    if (res.healthy) {
      if (runId !== kernelCtx.localInitRunId || epoch !== kernelCtx.bootHealthEpoch || kernelCtx.localInitAbort || !kernelCtx.localInitRunning) return;
      if (shouldMarkOffline && kernelCtx.bootedOfflineReleaseId === targetReleaseId && !kernelCtx.bootHealthMarked) {
        // Codex Finding #10 + WEB-R3-P1-02: bind health acknowledgement strictly to the boot attempt's
        // own release ID, and ONLY after real Stage 1 `/init` -> `switch_root` -> Stage 2 PID 1
        // writes `/run/os/boot-healthy` (multi-user + user-session active).
        await kernelCtx.offlineInstaller.markBootHealthy(targetReleaseId);
      }
      kernelCtx.bootHealthMarked = true;
      await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
      kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'boot-healthy', value: { releaseId: targetReleaseId ?? releaseId } });
      return;
    }
    if (shouldMarkOffline && runId === kernelCtx.localInitRunId && epoch === kernelCtx.bootHealthEpoch && kernelCtx.bootedOfflineReleaseId === targetReleaseId) {
      await abortUnhealthyOfflineBoot();
    }
  })().finally(() => {
    if (kernelCtx.activeBootHealthWait === entry) kernelCtx.activeBootHealthWait = null;
  });
  kernelCtx.activeBootHealthWait = entry;
  return entry.promise;
}
function collectActiveSessionIds() {
  const ids = new Set();
  const curId = kernelCtx.login?.current()?.session?.id;
  if (typeof curId === 'string' && curId) ids.add(curId);
  const viewId = kernelCtx.login?.view?.id;
  if (typeof viewId === 'string' && viewId) ids.add(viewId);
  if (typeof kernelCtx.activeDesktopShell?.sid === 'string' && kernelCtx.activeDesktopShell.sid) {
    ids.add(kernelCtx.activeDesktopShell.sid);
  }
  return [...ids];
}
function extractSoftRebootStrayPids(softInfo) {
  const raw = Array.isArray(softInfo?.stray_pids)
    ? softInfo.stray_pids
    : (Array.isArray(softInfo?.strayPids) ? softInfo.strayPids : []);
  const pids = [];
  for (const item of raw) {
    const pid = typeof item === 'number' ? item : item?.pid;
    if (Number.isInteger(pid) && pid > 1) pids.push(pid);
  }
  return [...new Set(pids)];
}
function takePendingSoftRebootEvent() {
  let softInfo = kernelCtx.pendingSoftRebootEvent;
  kernelCtx.pendingSoftRebootEvent = null;
  if (typeof kernelCtx.kernel?.take_soft_reboot_event === 'function') {
    try {
      const raw = kernelCtx.kernel.take_soft_reboot_event();
      if (!softInfo && typeof raw === 'string' && raw.trim()) {
        softInfo = JSON.parse(raw);
      }
    } catch {}
  }
  return softInfo;
}
async function terminateRetiredSoftRebootWorkers(executor, softInfo) {
  kernelCtx.stopLingeringGuiJobs(9);
  const strayPids = extractSoftRebootStrayPids(softInfo);
  for (const pid of strayPids) {
    const entry = kernelCtx.guiJobs.get(pid);
    if (entry) {
      try { entry.job?.signal?.(9); } catch {}
    }
  }
  if (typeof executor?.reconcile === 'function') {
    // Run a back-to-back reconcile pair so any in-flight pre-cutover `sync` snapshot can
    // never mask retired `stray_pids` killed & reaped by `execute_soft_reboot_cutover_core`.
    await executor.reconcile().catch(() => {});
    await executor.reconcile().catch(() => {});
  }
  if (strayPids.length > 0 && typeof executor?.request === 'function') {
    for (const pid of strayPids) {
      await executor.request('deliver_signal', { pid }).catch(() => {});
    }
  }
}
async function reestablishSessionAfterSoftReboot(executor, prevSessionIds = []) {
  const evicted = new Set(prevSessionIds.filter(id => typeof id === 'string' && id));
  const curSid = kernelCtx.login?.current()?.session?.id;
  if (typeof curSid === 'string' && curSid) evicted.add(curSid);
  for (const sid of evicted) {
    if (typeof executor?.endWorkspace === 'function') {
      await executor.endWorkspace(sid).catch(() => {});
    } else if (kernelCtx.kernel && typeof kernelCtx.kernel.session_end === 'function') {
      await kernelCtx.kernel.session_end(sid).catch(() => {});
    }
  }
  await kernelCtx.restoreSeatPolicyForAccount().catch(() => {});
  let refreshedLogin = null;
  if (kernelCtx.login && typeof kernelCtx.login.reset === 'function') {
    refreshedLogin = await kernelCtx.login.reset().catch(() => null);
  }
  const postResetSid = refreshedLogin?.session?.id ?? kernelCtx.login?.current()?.session?.id ?? null;
  if (typeof postResetSid === 'string' && postResetSid && !evicted.has(postResetSid)) {
    evicted.add(postResetSid);
    if (typeof executor?.endWorkspace === 'function') {
      await executor.endWorkspace(postResetSid).catch(() => {});
    } else if (kernelCtx.kernel && typeof kernelCtx.kernel.session_end === 'function') {
      await kernelCtx.kernel.session_end(postResetSid).catch(() => {});
    }
  }
  const sessionBeginBefore = kernelCtx.sessionBeginSeq;
  let workspace = null;
  if (typeof executor?.currentWorkspace === 'function') {
    workspace = await executor.currentWorkspace({ skipLoginRefreshWait: true }).catch(() => null);
  }
  const sessionState = refreshedLogin?.session ?? kernelCtx.login?.current()?.session ?? null;
  const targetSid = workspace?.id ?? sessionState?.id ?? null;
  if (
    targetSid
    && !sessionState?.shutdown
    && kernelCtx.sessionBeginSeq === sessionBeginBefore
    && typeof kernelCtx.kernel?.session_begin === 'function'
  ) {
    let creds = null;
    if (typeof kernelCtx.kernel.workspace_credentials === 'function') {
      try { creds = JSON.parse(kernelCtx.kernel.workspace_credentials()); } catch {}
    }
    const uid = workspace?.identity?.uid ?? creds?.uid ?? sessionState?.uid;
    if (typeof uid === 'number') {
      const gid = workspace?.identity?.gid ?? creds?.gid ?? sessionState?.gid ?? uid;
      const groups = Array.isArray(workspace?.identity?.groups)
        ? workspace.identity.groups
        : (Array.isArray(creds?.groups) ? creds.groups : []);
      await kernelCtx.kernel.session_begin(targetSid, uid, gid, new Uint32Array(groups));
      kernelCtx.sessionBeginSeq += 1;
      if (typeof kernelCtx.kernel.set_active_session === 'function') {
        kernelCtx.kernel.set_active_session(targetSid);
      }
    }
  }
  const targetUid = workspace?.identity?.uid ?? sessionState?.uid ?? null;
  if (
    targetSid
    && !sessionState?.shutdown
    && typeof targetUid === 'number'
    && targetUid !== 0
    && typeof kernelCtx.kernel?.ensure_user_session_rpc === 'function'
    && executor?.mountSocketOp
  ) {
    await kernelCtx.kernel.ensure_user_session_rpc(targetSid, executor.mountSocketOp).catch(() => {});
  }
}
async function finalizeSoftRebootCutover(softInfo, {
  runId = null,
  prevSessionIds = [],
  relaunchPid1 = false,
  releaseCutoverGate = null,
} = {}) {
  await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
  const executor = kernelCtx.guiExecutor ?? await import(kernelCtx.asset('/executor-host.js'));
  kernelCtx.guiExecutor = executor;
  await kernelCtx.resetKubeletHostIfLoaded().catch(() => {});
  await kernelCtx.resetNetdHostIfLoaded().catch(() => {});
  await kernelCtx.resetWsHostIfLoaded().catch(() => {});
  await executor.resetMountHost?.().catch(() => {});
  await terminateRetiredSoftRebootWorkers(executor, softInfo);
  if (relaunchPid1) {
    void launchLocalInit();
    const nextRunId = kernelCtx.localInitRunId;
    const startDeadline = Date.now() + 10_000;
    while (kernelCtx.localInitState === 'starting' && kernelCtx.localInitRunId === nextRunId && !kernelCtx.localInitAbort && Date.now() < startDeadline) {
      await new Promise(r => setTimeout(r, 10));
    }
    if (kernelCtx.localInitRunning && kernelCtx.localInitRunId === nextRunId && typeof kernelCtx.kernel?.proc_statat === 'function') {
      await waitForPid1BootHealthyAndMark(nextRunId);
    }
  } else if (kernelCtx.localInitRunning && (runId == null || runId === kernelCtx.localInitRunId) && typeof kernelCtx.kernel?.proc_statat === 'function') {
    await waitForPid1BootHealthyAndMark(runId ?? kernelCtx.localInitRunId);
  }
  kernelCtx.lastBootRes = readKernelBootStatus(kernelCtx.kernel) ?? kernelCtx.lastBootRes;
  await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
  await reestablishSessionAfterSoftReboot(executor, prevSessionIds).catch(err => {
    console.warn('Stage 2 soft-reboot session re-establishment failed:', err);
  });
  releaseCutoverGate?.();
  kernelCtx.broadcast({
    v: kernelCtx.VERSION,
    type: 'event',
    event: 'system-soft-reboot',
    value: { ...(softInfo ?? {}), workerInstanceId: kernelCtx.kernelId, clean: true },
  });
}
const CLOUD_DEVICE_UNITS = ['archive', 'media', 'snd'];
async function driveCloudOnlineTarget(action, scope = null) {
  if (!globalThis.crossOriginIsolated || !kernelCtx.kernel) return;
  // Wait briefly if PID 1 is still starting (e.g. /login.html -> / Cloud handoff right after boot).
  const deadline = Date.now() + 6000;
  while (kernelCtx.localInitState === 'starting' && Date.now() < deadline) {
    await new Promise(r => setTimeout(r, 25));
  }
  if (kernelCtx.localInitState !== 'running' || !kernelCtx.kernel) return;
  try {
    const executor = kernelCtx.guiExecutor ?? await import(kernelCtx.asset('/executor-host.js'));
    const sendCtl = (op, unit) => kernelCtx.kernel.cloud_service_control_rpc(
      JSON.stringify({ op, unit }),
      executor.mountSocketOp,
    ).catch(() => null);

    if (action === 'stop') {
      await sendCtl('stop', 'cloud-online.target');
      await Promise.all([
        sendCtl('stop', 'cloud.mount'),
        ...CLOUD_DEVICE_UNITS.map(dev => sendCtl('stop', `devattach@${dev}.service`)),
      ]);
      return;
    }

    const wantsCloudFs = scope ? Boolean(scope.cloud_fs) : true;
    const devSet = new Set(
      Array.isArray(scope?.devices)
        ? scope.devices.filter(d => CLOUD_DEVICE_UNITS.includes(d))
        : (scope ? [] : CLOUD_DEVICE_UNITS),
    );
    // Phase 2 (#133): implicit default `cloud.mount` (/mnt/cloud) is retired — never auto-mount
    // `cloud.mount` on login even when `scope.cloud_fs === true` (and avoid `cloud-online.target`,
    // whose `WantedBy` pulls in `cloud.mount`). Explicit named claims attach via `sysrootctl attach`
    // or Settings -> Storage Claims.
    const ops = [];
    if (!wantsCloudFs) {
      ops.push(sendCtl('stop', 'cloud.mount'));
    }
    for (const dev of CLOUD_DEVICE_UNITS) {
      ops.push(sendCtl(devSet.has(dev) ? 'start' : 'stop', `devattach@${dev}.service`));
    }
    await Promise.all(ops);
  } catch { /* fallback to direct kernel mount/detach already applied */ }
}
async function launchStage1InitAndWaitSwitchRoot(timeoutMs = 30_000) {
  if (!globalThis.crossOriginIsolated) {
    await abortUnhealthyOfflineBoot();
    kernelCtx.localInitState = 'unavailable';
    kernelCtx.localInitError = 'Cross-origin isolation is required to execute Stage 1 /init and PID 1 /usr/bin/init.';
    kernelCtx.currentBootStage = 'stage1';
    broadcastInitStatus();
    return { ok: false, stage: 'stage1', error: kernelCtx.localInitError };
  }
  const waiter = createStage1SwitchRootWaiter(timeoutMs, () => {
    if (kernelCtx.localInitJob) {
      try { kernelCtx.localInitJob.signal(9); } catch {}
    }
  });
  kernelCtx.stage1HandoffWait = { runId: 0, settle: waiter.settle };
  void launchLocalInit({ stage1: true });
  const outcome = await waiter.promise;
  if (kernelCtx.stage1HandoffWait?.settle === waiter.settle) kernelCtx.stage1HandoffWait = null;
  return outcome;
}
async function remountRootForReboot() {
  await kernelCtx.resetKubeletHostIfLoaded();
  await kernelCtx.resetNetdHostIfLoaded();
  await kernelCtx.resetWsHostIfLoaded();
  const executor = await import(kernelCtx.asset('/executor-host.js'));
  await executor.resetMountHost();
  await kernelCtx.kernel.boot_vfs(kernelCtx.bootOptsCached ? JSON.stringify(kernelCtx.bootOptsCached) : undefined);
  kernelCtx.stage1SwitchRootVerified = false;
  const prof = kernelCtx.bootProfileStore ? await kernelCtx.bootProfileStore.load() : null;
  let rbBootRes = { stage: 'stage2' };
  if (kernelCtx.cowfsStore) {
    let rbOpts = { ...(kernelCtx.bootOptsCached ?? {}) };
    if (typeof kernelCtx.dispatchKernelForReboot === 'function') {
      const dispatched = await kernelCtx.dispatchKernelForReboot(prof);
      if (dispatched?.attemptOpts) rbOpts = dispatched.attemptOpts;
    } else if (typeof kernelCtx.activeKernelWasmSha384 === 'string' && kernelCtx.activeKernelWasmSha384) {
      rbOpts.dispatchedKernelSha384 = kernelCtx.activeKernelWasmSha384;
    }
    const rbOptsJson = Object.keys(rbOpts).length > 0 ? JSON.stringify(rbOpts) : undefined;
    if (kernelCtx.bootProfileStore && !prof?.root?.cow_fs?.volume_uuid) {
      rbBootRes = await kernelCtx.bootProfileStore.withProvisionLock(async () => {
        const freshProfile = await kernelCtx.bootProfileStore.load();
        const res = JSON.parse(await kernelCtx.kernel.boot_cowfs_root(
          kernelCtx.cowfsStore,
          freshProfile ? JSON.stringify(freshProfile) : undefined,
          rbOptsJson,
        ));
        const transition = provisionedCowfsTransition(freshProfile, res);
        if (transition) {
          const claim = await kernelCtx.bootProfileStore.claimVolumeUuid(transition.volumeUuid, {
            locked: true,
            writerMode: transition.writerMode,
          });
          if (claim.profile) kernelCtx.stage0CachedProfile = claim.profile;
          if (!claim.won && claim.volumeUuid && claim.volumeUuid !== transition.volumeUuid) {
            await kernelCtx.kernel.close_clean_root().catch(() => {});
            await kernelCtx.kernel.boot_vfs(rbOptsJson);
            return JSON.parse(await kernelCtx.kernel.boot_cowfs_root(
              kernelCtx.cowfsStore,
              claim.profile ? JSON.stringify(claim.profile) : undefined,
              rbOptsJson,
            ));
          }
        }
        return res;
      });
    } else {
      rbBootRes = JSON.parse(await kernelCtx.kernel.boot_cowfs_root(
        kernelCtx.cowfsStore,
        prof ? JSON.stringify(prof) : undefined,
        rbOptsJson,
      ));
    }
  }
  await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
  return { executor, rbBootRes };
}
async function launchLocalInit({ stage1 = false } = {}) {
  const stageAllowed = stage1 ? kernelCtx.currentBootStage === 'stage1' : kernelCtx.currentBootStage === 'stage2';
  if (!stageAllowed || !kernelCtx.kernel || kernelCtx.localInitRunning || kernelCtx.localInitAbort) {
    if (stage1) {
      settleStage1Handoff(null, {
        ok: false,
        stage: 'stage1_recovery',
        error: 'Unable to launch Stage 1 /init in current kernel state.',
      });
    }
    return;
  }
  const runId = ++kernelCtx.localInitRunId;
  if (stage1 && kernelCtx.stage1HandoffWait && kernelCtx.stage1HandoffWait.runId === 0) {
    kernelCtx.stage1HandoffWait.runId = runId;
  }
  const previous = kernelCtx.localInitPromise;
  kernelCtx.localInitRunning = true;
  kernelCtx.localInitState = 'starting';
  kernelCtx.localInitError = '';
  kernelCtx.localInitAttempts++;
  const runPromise = (async () => {
    try {
      if (previous) {
        await Promise.race([previous.catch(() => {}), new Promise(r => setTimeout(r, 2000))]);
      }
      if (runId !== kernelCtx.localInitRunId || kernelCtx.localInitAbort || !kernelCtx.kernel) {
        if (stage1) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: 'Stage 1 /init launch aborted.' });
        }
        return;
      }
      if (!kernelCtx.localInitProof) kernelCtx.localInitProof = kernelCtx.randomHex32();
      const { claimed, owner } = await claimPid1Owner(kernelCtx.kernel, kernelCtx.kernelId, kernelCtx.localInitProof);
      if (runId !== kernelCtx.localInitRunId || kernelCtx.localInitAbort) {
        await releasePid1Owner(kernelCtx.kernel, kernelCtx.kernelId, owner);
        if (stage1) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: 'Stage 1 /init launch canceled.' });
        }
        return;
      }
      kernelCtx.localInitView = claimed;
      kernelCtx.localInitOwner = owner;
      broadcastInitStatus();
      if (!globalThis.crossOriginIsolated) {
        // Without cross-origin isolation, PID 1 cannot execute. Release ownership, abort any
        // unverified offline boot attempt, and NEVER report `localInitState = 'running'`.
        kernelCtx.localInitRunning = false;
        await releaseLocalInitOwner();
        await abortUnhealthyOfflineBoot();
        kernelCtx.localInitState = 'unavailable';
        kernelCtx.localInitError = 'Cross-origin isolation is required to execute PID 1 /usr/bin/init.';
        kernelCtx.currentBootStage = 'stage1';
        broadcastInitStatus();
        if (stage1) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1', error: kernelCtx.localInitError });
        }
        return;
      }
      const { exec } = await import(kernelCtx.asset('/executor-host.js'));
      if (runId !== kernelCtx.localInitRunId || kernelCtx.localInitAbort) {
        if (stage1) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: 'Stage 1 /init launch canceled.' });
        }
        return;
      }
      let error = '';
      const token = kernelCtx.randomHex32();
      const pid1BootParams = {
        kernelRequest: self.kernelRequest,
        owner,
        token,
        cancelled: () => runId !== kernelCtx.localInitRunId || kernelCtx.localInitAbort,
        onJob: job => {
          if (runId !== kernelCtx.localInitRunId || kernelCtx.localInitAbort) {
            job.signal(9);
            return;
          }
          kernelCtx.localInitJob = job;
          // In Stage 1, keep `localInitState = 'starting'` until `/bin/switch_root` -> `reexec`
          // actually transitions the kernel to `stage2` (WEB-R3-P1-02).
          if (!stage1 && job.started && job.pids.includes(1) && kernelCtx.localInitState !== 'running') {
            kernelCtx.localInitState = 'running';
            broadcastInitStatus();
            void waitForPid1BootHealthyAndMark(runId);
          }
        },
        onOutput: (fd, text) => {
          if (fd === 2) error = (error + text).slice(-4096);
        },
      };
      const result = stage1
        ? await execPid1Boot({ exec, ...pid1BootParams, stage1: true })
        : await kernelCtx.execPid1Init(exec, pid1BootParams);
      if (runId !== kernelCtx.localInitRunId) return;
      kernelCtx.localInitJob = null;
      kernelCtx.localInitRunning = false;
      if (kernelCtx.localInitAbort) {
        await releaseLocalInitOwner();
        kernelCtx.localInitState = 'stopped';
        broadcastInitStatus();
        kernelCtx.rejectPendingPowerAction({ errno: 'ECANCELED', detail: 'PID 1 shutdown was aborted.' });
        if (stage1 && !kernelCtx.stage1SwitchRootVerified) {
          settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: 'Stage 1 /init aborted before switch_root.' });
        }
        return;
      }
      if (stage1 && !kernelCtx.stage1SwitchRootVerified) {
        await releaseLocalInitOwner();
        kernelCtx.localInitFailures++;
        kernelCtx.localInitError = error.trim() || `Stage 1 /init exited before switch_root (status ${result?.status ?? 'unknown'})`;
        kernelCtx.localInitState = 'failed';
        broadcastInitStatus();
        await abortUnhealthyOfflineBoot();
        settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: kernelCtx.localInitError });
        return;
      }
      if (result?.status === 0) {
        await releaseLocalInitOwner();
        kernelCtx.localInitState = 'stopped';
        broadcastInitStatus();
        // Ordered shutdown completed cleanly: flush & close `os-cowfs` root volume (Codex #15 & #21).
        let closed = null;
        try {
          closed = JSON.parse(await kernelCtx.kernel.close_clean_root());
        } catch (closeErr) {
          kernelCtx.localInitError = `clean root close failed: ${closeErr?.message ?? String(closeErr)}`;
          kernelCtx.localInitState = 'failed';
          broadcastInitStatus();
          kernelCtx.rejectPendingPowerAction({ errno: kernelCtx.failure(closeErr).errno, detail: kernelCtx.localInitError });
          return;
        }
        if (closed?.shutdown?.clean === false) {
          kernelCtx.localInitError = 'PID 1 reported unclean shutdown / unmount failure';
          kernelCtx.localInitState = 'failed';
          broadcastInitStatus();
          kernelCtx.rejectPendingPowerAction({ errno: 'EIO', detail: kernelCtx.localInitError });
          return;
        }
        const shutdownMode = closed?.shutdown?.mode;
        await kernelCtx.flushPendingBootAndSecurityState(kernelCtx.kernel);
        if (shutdownMode === 'soft_reboot') {
          let softInfo = takePendingSoftRebootEvent();
          if (!softInfo && typeof kernelCtx.kernel?.stage2_soft_reboot_exec === 'function') {
            try {
              softInfo = JSON.parse(await kernelCtx.kernel.stage2_soft_reboot_exec());
              takePendingSoftRebootEvent();
            } catch (srErr) {
              kernelCtx.localInitError = `Stage 2 soft-reboot cutover failed: ${srErr?.message ?? String(srErr)}`;
              kernelCtx.localInitState = 'failed';
              broadcastInitStatus();
              kernelCtx.rejectPendingPowerAction({ errno: kernelCtx.failure(srErr).errno, detail: kernelCtx.localInitError });
              return;
            }
          }
          const prevSessionIds = collectActiveSessionIds();
          kernelCtx.bootHealthMarked = false;
          kernelCtx.bootHealthEpoch += 1;
          kernelCtx.lastBootRes = readKernelBootStatus(kernelCtx.kernel) ?? kernelCtx.lastBootRes;
          kernelCtx.desktopActive = false;
          kernelCtx.activeDesktopShell = null;
          kernelCtx.guiActivation = null;
          kernelCtx.stopLingeringGuiJobs(9);
          kernelCtx.resetPortalCloudSessionState({ retireAccountPortals: false });
          if (kernelCtx.localInitPromise === runPromise) kernelCtx.localInitPromise = null;
          let resolveSoftReboot;
          const cutoverPromise = new Promise(resolve => { resolveSoftReboot = resolve; });
          kernelCtx.softRebootCutoverPromise = cutoverPromise;
          try {
            await finalizeSoftRebootCutover(softInfo ?? {}, {
              runId: null,
              prevSessionIds,
              relaunchPid1: true,
              releaseCutoverGate: () => {
                if (kernelCtx.softRebootCutoverPromise === cutoverPromise) kernelCtx.softRebootCutoverPromise = null;
                resolveSoftReboot();
              },
            });
          } finally {
            if (kernelCtx.softRebootCutoverPromise === cutoverPromise) kernelCtx.softRebootCutoverPromise = null;
            resolveSoftReboot();
          }
          return;
        }
        if (shutdownMode === 'poweroff') {
          kernelCtx.pendingRebootBootMenu = false;
          // Codex H5: Normal PID 1 poweroff MUST immediately zeroize volatile vault custody.
          kernelCtx.resetPinnedVarlinkHost();
          kernelCtx.zeroizeVaultCustody({ broadcastType: 'vault-locked' });
          kernelCtx.desktopActive = false;
          kernelCtx.activeDesktopShell = null;
          kernelCtx.stopLingeringGuiJobs();
          kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'system-poweroff', value: { clean: true } });
          if (kernelCtx.pendingPowerAction) {
            const p = kernelCtx.pendingPowerAction;
            kernelCtx.pendingPowerAction = null;
            p.releaseLifecycle?.();
            p.resolve({ ok: true, action: 'poweroff', clean: true, closed });
          }
          return;
        }
        // Honor `service reboot` / `reboot` / `reboot --factory-reset` cleanly after durable root close (Codex Finding #21, #128, #136).
        if (shutdownMode === 'reboot') {
          kernelCtx.resetPinnedVarlinkHost();
          kernelCtx.clearKernelVolumeKeyMaterial();
          kernelCtx.clearStage0CloudEsps();
          const bootMenu = Boolean(closed?.reboot_menu || kernelCtx.pendingPowerAction?.bootMenu || kernelCtx.pendingRebootBootMenu);
          const factoryResetArmed = Boolean(closed?.factory_reset);
          kernelCtx.pendingRebootBootMenu = false;
          kernelCtx.desktopActive = false;
          kernelCtx.activeDesktopShell = null;
          kernelCtx.stopLingeringGuiJobs();
          let timedOutPowerAction = (() => {
            if (!kernelCtx.pendingPowerAction) return null;
            const p = kernelCtx.pendingPowerAction;
            kernelCtx.pendingPowerAction = null;
            if (!p.timedOut) {
              p.releaseLifecycle?.();
              p.resolve({ ok: true, action: 'reboot', clean: true, bootMenu, factoryReset: factoryResetArmed, closed });
              return false;
            }
            return p;
          })();
          if (timedOutPowerAction === false) {
            return;
          }
          if (kernelCtx.desktopAttached && kernelCtx.ports.size > 0) {
            timedOutPowerAction?.releaseLifecycle?.();
            kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'system-reboot', value: { clean: true, bootMenu, factoryReset: factoryResetArmed } });
            return;
          }
          try {
            const inspected = JSON.parse(await kernelCtx.kernel.machine_init_action(JSON.stringify({ op: 'inspect' }), kernelCtx.kernelId));
            // H1: Reload latest committed Trust v3 root from IndexedDB on warm reboot and fail
            // closed if this release was retired or revoked post-boot!
            await kernelCtx.refreshAuthenticatedBootTrustForReboot();
            // Remount root fresh through the same profile loading and Stage 1 transitions as cold boot.
            const { executor, rbBootRes } = await remountRootForReboot();
            kernelCtx.lastBootRes = rbBootRes;
            kernelCtx.currentBootStage = rbBootRes?.stage ?? 'stage1_recovery';
            if (kernelCtx.currentBootStage !== 'stage2' && kernelCtx.currentBootStage !== 'stage1') {
              await abortUnhealthyOfflineBoot();
              kernelCtx.localInitState = kernelCtx.currentBootStage === 'stage1_recovery' ? 'recovery' : 'stopped';
              kernelCtx.localInitError = rbBootRes?.recovery?.message ?? rbBootRes?.stage1_failure?.message ?? 'Reboot did not reach Stage 2.';
              broadcastInitStatus();
              kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'stage0-booted', value: rbBootRes });
              return;
            }
            const rebooted = JSON.parse(await kernelCtx.kernel.machine_init_action(
              JSON.stringify({ op: 'reboot', boot: inspected.boot }),
              kernelCtx.kernelId,
            ));
            kernelCtx.localInitView = rebooted;
            void executor.reconcile().catch(() => {});
            kernelCtx.localInitFailures = 0;
            kernelCtx.localInitError = '';
            if (kernelCtx.localInitPromise === runPromise) kernelCtx.localInitPromise = null;
            if (kernelCtx.currentBootStage === 'stage1') {
              const handoff = await launchStage1InitAndWaitSwitchRoot(30_000);
              if (!handoff.ok || kernelCtx.currentBootStage !== 'stage2') {
                await abortUnhealthyOfflineBoot();
                kernelCtx.currentBootStage = handoff.stage === 'stage1' ? 'stage1' : 'stage1_recovery';
                kernelCtx.localInitError = handoff.error || 'Reboot Stage 1 /init failed before switch_root.';
                kernelCtx.localInitState = kernelCtx.currentBootStage === 'stage1' ? 'unavailable' : 'recovery';
                broadcastInitStatus();
                return;
              }
              kernelCtx.lastBootRes = handoff.boot ?? readKernelBootStatus(kernelCtx.kernel) ?? kernelCtx.lastBootRes;
              await kernelCtx.login?.reset?.();
            } else {
              await kernelCtx.login?.reset?.();
              void launchLocalInit();
            }
          } catch (rbErr) {
            await abortUnhealthyOfflineBoot();
            kernelCtx.currentBootStage = 'stage1_recovery';
            kernelCtx.localInitError = `reboot after clean close failed: ${rbErr?.message ?? String(rbErr)}`;
            kernelCtx.localInitState = 'failed';
            broadcastInitStatus();
          } finally {
            timedOutPowerAction?.releaseLifecycle?.();
          }
          return;
        }
        if (kernelCtx.pendingPowerAction) {
          kernelCtx.rejectPendingPowerAction({
            errno: 'EIO',
            detail: `PID 1 exited cleanly without recording ${kernelCtx.pendingPowerAction.action} shutdown mode.`,
          });
        }
        return;
      }
      await releaseLocalInitOwner();
      kernelCtx.localInitFailures++;
      kernelCtx.localInitError = error.trim() || `init exited with status ${result?.status ?? 'unknown'}`;
      kernelCtx.localInitState = 'failed';
      broadcastInitStatus();
      const hadPendingPowerExit = Boolean(kernelCtx.pendingPowerAction);
      kernelCtx.rejectPendingPowerAction({ errno: 'EIO', detail: kernelCtx.localInitError });
      if (error.trim()) console.warn('local PID 1 init exited:', error.trim());
      if (!hadPendingPowerExit && runId === kernelCtx.localInitRunId && !kernelCtx.localInitAbort && kernelCtx.localInitFailures <= 3) {
        setTimeout(() => {
          if (runId === kernelCtx.localInitRunId && !kernelCtx.localInitAbort) void launchLocalInit();
        }, 250);
      }
    } catch (err) {
      if (runId !== kernelCtx.localInitRunId) return;
      kernelCtx.localInitJob = null;
      kernelCtx.localInitRunning = false;
      await releaseLocalInitOwner();
      kernelCtx.localInitFailures++;
      kernelCtx.localInitError = String(err?.message ?? err ?? 'init launch failed');
      kernelCtx.localInitState = 'failed';
      broadcastInitStatus();
      const hadPendingPowerErr = Boolean(kernelCtx.pendingPowerAction);
      kernelCtx.rejectPendingPowerAction({ errno: kernelCtx.failure(err).errno, detail: kernelCtx.localInitError });
      console.warn('local PID 1 init launch failed:', err);
      if (stage1 && !kernelCtx.stage1SwitchRootVerified) {
        await abortUnhealthyOfflineBoot();
        settleStage1Handoff(runId, { ok: false, stage: 'stage1_recovery', error: kernelCtx.localInitError });
        return;
      }
      if (!hadPendingPowerErr && runId === kernelCtx.localInitRunId && !kernelCtx.localInitAbort && kernelCtx.localInitFailures <= 3) {
        setTimeout(() => {
          if (runId === kernelCtx.localInitRunId && !kernelCtx.localInitAbort) void launchLocalInit();
        }, 250);
      }
    } finally {
      if (runId === kernelCtx.localInitRunId && !kernelCtx.localInitRunning && (kernelCtx.localInitState !== 'failed' || kernelCtx.localInitFailures > 3)) {
        await abortUnhealthyOfflineBoot();
      }
      if (kernelCtx.localInitPromise === runPromise) kernelCtx.localInitPromise = null;
      if (kernelCtx.pendingPowerAction && kernelCtx.pendingPowerAction.initPromise === runPromise) {
        const p = kernelCtx.pendingPowerAction;
        kernelCtx.pendingPowerAction = null;
        kernelCtx.pendingRebootBootMenu = false;
        p.releaseLifecycle?.();
        p.reject({ errno: 'EIO', detail: kernelCtx.localInitError || 'PID 1 exited before completing power action.' });
      }
    }
  })();
  kernelCtx.localInitPromise = runPromise;
  return runPromise;
}

Object.assign(kernelCtx, {
  currentInitStatus,
  broadcastInitStatus,
  settleStage1Handoff,
  releaseLocalInitOwner,
  abortUnhealthyOfflineBoot,
  waitForPid1BootHealthyAndMark,
  collectActiveSessionIds,
  takePendingSoftRebootEvent,
  finalizeSoftRebootCutover,
  driveCloudOnlineTarget,
  launchStage1InitAndWaitSwitchRoot,
  remountRootForReboot,
  launchLocalInit,
});
}
