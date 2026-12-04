// Shared Stage 1 `/init` (`early_init.wasm`) -> `/bin/switch_root` -> Stage 2 `/usr/bin/init`
// PID 1 boot orchestration shared by desktop (`web/kernel/client.js`) and standalone console
// (`web/console-window.js`) so signed Release v2 boots ALWAYS execute packaged Stage 1 `/init`
// and NEVER transition to Stage 2 without a real `switch_root`.

export async function claimPid1Owner(kernel, kernelId, proof) {
  const inspected = JSON.parse(await kernel.machine_init_action(
    JSON.stringify({ op: 'inspect' }),
    kernelId,
  ));
  const claimed = JSON.parse(await kernel.machine_init_action(
    JSON.stringify({
      op: 'claim',
      owner: {
        boot: inspected.boot,
        host: kernelId,
        proof,
        generation: inspected.generation,
      },
    }),
    kernelId,
  ));
  const owner = {
    boot: claimed.boot,
    host: kernelId,
    proof,
    generation: claimed.generation,
  };
  return { claimed, owner };
}

export async function releasePid1Owner(kernel, kernelId, owner) {
  if (!owner || !kernel) return null;
  try {
    return JSON.parse(await kernel.machine_init_action(
      JSON.stringify({ op: 'release', owner }),
      kernelId,
    ));
  } catch {
    return null;
  }
}

export function buildPid1BootOptions({
  kernelRequest,
  owner,
  token,
  cancelled,
  onJob,
  onOutput,
}) {
  return {
    stdin: '',
    ...(typeof cancelled === 'function' ? { cancelled } : {}),
    prepare: async () => [{ ok: await kernelRequest('boot_init', { owner, token }) }],
    ...(typeof onJob === 'function' ? { onJob } : {}),
    ...(typeof onOutput === 'function' ? { onOutput } : {}),
  };
}

export function execPid1Boot({
  exec,
  kernelRequest,
  owner,
  token,
  stage1 = false,
  cancelled,
  onJob,
  onOutput,
}) {
  const entryArgv = stage1 ? ['/init'] : ['init'];
  return exec([entryArgv], buildPid1BootOptions({
    kernelRequest,
    owner,
    token,
    cancelled,
    onJob,
    onOutput,
  }));
}

export function readKernelBootStatus(kernel) {
  if (!kernel || typeof kernel.boot_status !== 'function') return null;
  try {
    return JSON.parse(kernel.boot_status());
  } catch {
    return null;
  }
}

export function isStage2AfterSwitchRoot(kernel, pid) {
  if (pid !== 1) return false;
  return readKernelBootStatus(kernel)?.stage === 'stage2';
}

export async function waitForPid1BootHealthy({
  kernel,
  timeoutMs = 30_000,
  pollMs = 40,
  shouldStop = () => false,
  requireStage2 = true,
  isStage2Verified = null,
}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (shouldStop()) return { healthy: false, aborted: true };
    const stageOk = !requireStage2
      || (typeof isStage2Verified === 'function'
        ? Boolean(isStage2Verified())
        : readKernelBootStatus(kernel)?.stage === 'stage2');
    if (stageOk) {
      try {
        await kernel.proc_statat(1, 0x7ffffffd, '/run/os/boot-healthy', true);
        if (shouldStop()) return { healthy: false, aborted: true };
        return { healthy: true, aborted: false };
      } catch {
        // `/run/os/boot-healthy` not written yet.
      }
    }
    await new Promise(r => setTimeout(r, pollMs));
  }
  return { healthy: false, aborted: false };
}

export function createStage1SwitchRootWaiter(timeoutMs = 30_000, onTimeout = null) {
  let settled = false;
  let timer = null;
  let resolvePromise;
  const promise = new Promise(resolve => {
    resolvePromise = resolve;
  });
  const settle = outcome => {
    if (settled) return;
    settled = true;
    if (timer != null) {
      clearTimeout(timer);
      timer = null;
    }
    resolvePromise(outcome);
  };
  timer = setTimeout(() => {
    if (settled) return;
    try { onTimeout?.(); } catch {}
    settle({
      ok: false,
      stage: 'stage1_recovery',
      error: 'Timed out waiting for Stage 1 /init -> /bin/switch_root -> Stage 2 handoff.',
    });
  }, timeoutMs);
  return {
    promise,
    settle,
    isSettled: () => settled,
  };
}
