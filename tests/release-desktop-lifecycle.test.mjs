// Phase 4 R6/R7 desktop-shell re-switch, reboot drain ordering, trap-child/SIGKILL, and power-action guard tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { resolve } from 'node:path';
import vm from 'node:vm';
import { createOfflineInstaller } from '../web/kernel/offline-installer.js';
import { defaultBootProfile } from '../web/kernel/boot-profile.js';
import {
  ROOT,
  PQC_JS_BYTES,
  PQC_WASM_BYTES,
  pqc,
  loadEsbuild,
  sha384,
} from './support/release-fixtures.mjs';

test('Phase 4 R6 (E2E #4, R5-H8, R5-H9, R5-M12, R5-M19, R5-M20, R5-L10, R5-L11): re-switch desktop-shell, wait-on-stop & restart, reboot drain ordering, sync power guard, partial-shell cleanup, and compat-bridge promise/deadline guards', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);
  const bundled = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
    define: {
      __OS_RELEASE_ID__: JSON.stringify('rel-p4-r6'),
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_SW_V__: JSON.stringify(''),
      __OS_EXECUTOR_HOST_V__: JSON.stringify(''),
      __OS_OFFLINE_INSTALLER_V__: JSON.stringify(''),
      __OS_BOOT_STORAGE_V__: JSON.stringify(''),
      __OS_CLOUDFS_OPFS_V__: JSON.stringify(''),
      __OS_CONSOLE_WINDOW_V__: JSON.stringify(''),
      __OS_RELEASE_V__: JSON.stringify(''),
      __OS_WS_HOST_V__: JSON.stringify(''),
      __OS_LOGIN_SESSION_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify(realJsSha),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify(realWasmSha),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
      'import.meta.url': 'self.location.href',
    },
  });
  const workerBundleCode = bundled.outputFiles[0].text
    .replaceAll('import(', '__vmDynamicImport(');

  async function spawnR6Worker({
    closeCleanImpl = null,
    controlRpcImpl = null,
    localSwitchImpl = null,
    lockStatusImpl = null,
    drainImpl = null,
    liveUserPidsImpl = null,
    machineInitActionImpl = null,
    executorImportGate = null,
    reconcileImpl = null,
    loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 },
    initialBoot = 'b-1',
  } = {}) {
    let vmJsonParse;
    let currentBoot = initialBoot;
    let bootSeq = 1;
    let rebootActionCalls = 0;
    let drainCalls = 0;
    let localSwitchCalls = 0;
    let loginResetCalls = 0;
    const rpcLog = [];
    const timeline = [];

    class MockKernel {
      set_trust() {}
      set_allow_unsigned_oci_dev() {}
      async boot_vfs() { return JSON.stringify({ ok: true }); }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root() { return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-r6' } }); }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() { return JSON.stringify({ stage: 'stage2' }); }
      authorize_machine_reboot(boot) {
        if (!boot || boot !== currentBoot) {
          throw { errno: 'ESTALE', detail: `machine boot generation mismatch: got ${boot}, expected ${currentBoot}` };
        }
      }
      machine_drain_for_reboot(boot) {
        drainCalls += 1;
        timeline.push(`drain:${boot}`);
        if (!boot || boot !== currentBoot) {
          throw { errno: 'ESTALE', detail: `drain boot mismatch: got ${boot}, expected ${currentBoot}` };
        }
        if (drainImpl) return JSON.stringify(drainImpl(boot));
        return JSON.stringify({ signalled: 0, pids: [] });
      }
      live_user_pids() {
        if (liveUserPidsImpl) return JSON.stringify(liveUserPidsImpl());
        return JSON.stringify([]);
      }
      async machine_init_action(reqJson) {
        const req = JSON.parse(reqJson);
        if (machineInitActionImpl) {
          return machineInitActionImpl(req, {
            getBoot: () => currentBoot,
            advanceBoot: () => {
              rebootActionCalls += 1;
              bootSeq += 1;
              currentBoot = `b-${bootSeq}`;
              return currentBoot;
            },
          });
        }
        if (req.op === 'reboot') {
          timeline.push(`init_reboot:${req.boot}`);
          rebootActionCalls += 1;
          if (!req.boot || req.boot !== currentBoot) {
            throw { errno: 'ESTALE', detail: `reboot boot mismatch: got ${req.boot}, expected ${currentBoot}` };
          }
          bootSeq += 1;
          currentBoot = `b-${bootSeq}`;
        }
        return JSON.stringify({ boot: currentBoot, services: [] });
      }
      async close_clean_root() {
        timeline.push('close_clean_root');
        if (closeCleanImpl) return closeCleanImpl();
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      }
      async login_session_action() { return JSON.stringify({ sessions: [] }); }
      workspace_credentials() { return JSON.stringify({ uid: loginState.uid, gid: loginState.gid }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
      async gui_local_lock_status() {
        if (lockStatusImpl) return lockStatusImpl();
        return { uid: loginState.uid, username: loginState.user };
      }
      async gui_local_switch_user(username, password) {
        localSwitchCalls += 1;
        timeline.push(`switch:${username}`);
        if (localSwitchImpl) return localSwitchImpl(username, password);
        loginState.uid = username === 'root' ? 0 : 60004;
        loginState.gid = loginState.uid;
        loginState.id = `sid-${username}-${loginState.generation + 1}`;
        loginState.user = username;
        loginState.generation += 1;
        return { username, uid: loginState.uid, gid: loginState.gid, home: username === 'root' ? '/root' : `/home/${username}` };
      }
      async ensure_user_session_rpc() { return { status: 'ok' }; }
      gui_session_helper() { return 77; }
      async gui_service_control_rpc(isSystem, sid, reqJson) {
        const req = JSON.parse(reqJson);
        rpcLog.push({ isSystem, sid, op: req.op, unit: req.unit });
        if (controlRpcImpl) return controlRpcImpl(isSystem, sid, req);
        if (req.op === 'status') return { status: 'unit', unit: { name: req.unit, state: 'active' } };
        return { status: 'ok' };
      }
      async system_power_control_rpc() { return { status: 'ok' }; }
      async reexec() { return JSON.stringify({ pid: 1, path: '/usr/bin/init' }); }
      is_service_image() { return false; }
      async exec() { return JSON.stringify({ pid: 1 }); }
      async proc_statat() { return JSON.stringify({ mode: 0o100644 }); }
      gui_modal_active() { return false; }
    }

    const wasmBindgenFn = async () => {};
    wasmBindgenFn.Kernel = MockKernel;
    const fakeTestStores = {
      bootProfileStore: {
        async load() { return defaultBootProfile(); },
        async withProvisionLock(fn) { return fn(); },
        async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
      },
      cowfsStore: { async listVolumes() { return []; } },
    };
    const responses = new Map();
    let reqId = 1;
    const activeTimers = new Set();
    const sandbox = {
      location: new URL('http://127.0.0.1:8787/client-kernel.js'),
      crossOriginIsolated: true,
      crypto: webcrypto,
      WebAssembly,
      TextEncoder,
      TextDecoder,
      Headers,
      Request,
      Response,
      URL,
      URLSearchParams,
      AbortController,
      Blob,
      Uint8Array,
      Int8Array,
      ArrayBuffer,
      FinalizationRegistry,
      BroadcastChannel: undefined,
      structuredClone: v => vmJsonParse(JSON.stringify(v)),
      console: { log() {}, warn() {}, error() {}, info() {} },
      setTimeout: (fn, ms, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      clearTimeout: t => {
        activeTimers.delete(t);
        clearTimeout(t);
      },
      setInterval: () => 0,
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {},
      indexedDB: undefined,
      navigator: {},
      importScripts() {},
      wasm_bindgen: wasmBindgenFn,
      __osTestStores: fakeTestStores,
      __vmDynamicImport: async spec => {
        const s = String(spec);
        if (s.includes('offline-installer.js')) {
          return {
            createOfflineInstaller: () => ({
              async getState() {
                return { format: 'os.offline.state', version: 3, active: null, previous: null, trustRoot: null, generations: {} };
              },
            }),
          };
        }
        if (s.includes('executor-host.js')) {
          if (executorImportGate) await executorImportGate();
          return {
            async resetMountHost() {},
            async reconcile() {
              timeline.push('reconcile');
              if (reconcileImpl) await reconcileImpl();
            },
            async currentWorkspace() {
              return { id: loginState.id, identity: { uid: loginState.uid, gid: loginState.gid, user: loginState.user } };
            },
            mountSocketOp: async () => ({}),
            async exec(_argv, opts) {
              let finishPid1;
              const done = new Promise(resolve => { finishPid1 = resolve; });
              opts?.onJob?.({
                started: true,
                pids: [1],
                signal: () => finishPid1({ status: 0 }),
              });
              return done;
            },
          };
        }
        if (s.includes('login-session.js')) {
          return {
            LoginCoordinator: class MockLoginCoordinator {
              constructor() { this.view = { ...loginState }; }
              async reset() {
                loginResetCalls += 1;
                timeline.push('login_reset');
                this.view = { ...loginState };
                return { session: { ...this.view } };
              }
              async tick() {}
              async call() { return {}; }
              current() { return { session: { ...this.view } }; }
            },
          };
        }
        return {};
      },
      fetch: async () => new Response(null, { status: 404 }),
      onmessage: null,
      postMessage(msg) {
        if (msg && msg.id != null && responses.has(msg.id)) {
          const { resolve, reject } = responses.get(msg.id);
          responses.delete(msg.id);
          if ('err' in msg) reject(Object.assign(new Error(msg.err?.detail ?? msg.err?.errno ?? 'rpc error'), msg.err));
          else resolve(msg.ok);
        }
      },
    };
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vmJsonParse = vm.runInContext('JSON.parse', ctx);
    vm.runInContext(workerBundleCode, ctx);

    const rpc = (type, args = {}) => new Promise((resolve, reject) => {
      const id = reqId++;
      responses.set(id, { resolve, reject });
      sandbox.onmessage({ data: { v: 2, id, type, args } });
    });
    await rpc('init');
    return {
      rpc,
      dispose: () => {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      },
      stats: () => ({ currentBoot, rebootActionCalls, drainCalls, localSwitchCalls, loginResetCalls, rpcLog, timeline }),
    };
  }

  // 1. LIVE E2E #4 (`mounts-manager-ui`): Re-switch `root -> user -> root -> user` when
  //    `graphical.target` stays `active` after `stop desktop-shell.service` and starting
  //    an already-active `graphical.target` is a no-op!
  {
    const sysUnits = new Map([['compositor.service', 'inactive'], ['desktop-shell-root.service', 'inactive'], ['graphical.target', 'inactive']]);
    const userUnits = new Map([['graphical.target', 'inactive'], ['desktop-shell.service', 'inactive']]);
    const h = await spawnR6Worker({
      controlRpcImpl: async (isSystem, _sid, req) => {
        const units = isSystem ? sysUnits : userUnits;
        if (req.op === 'start') {
          if (!isSystem && req.unit === 'graphical.target') {
            // Simulate already-active graphical.target being a no-op on desktop-shell.service!
            if (units.get('graphical.target') !== 'active') {
              units.set('graphical.target', 'active');
              units.set('desktop-shell.service', 'active');
            }
          } else if (isSystem && req.unit === 'graphical.target') {
            units.set('graphical.target', 'active');
            units.set('compositor.service', 'active');
          } else {
            units.set(req.unit, 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'stop') {
          units.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      assert.equal(sysUnits.get('desktop-shell-root.service'), 'active');

      // 1st switch: root -> owner_user
      await h.rpc('gui_greeter_switch_user', { username: 'owner_user', password: 'pw' });
      assert.equal(sysUnits.get('desktop-shell-root.service'), 'inactive');
      assert.equal(userUnits.get('graphical.target'), 'active');
      assert.equal(userUnits.get('desktop-shell.service'), 'active');

      // Switch back: owner_user -> root (stops desktop-shell.service; graphical.target stays active!)
      await h.rpc('gui_greeter_switch_user', { username: 'root', password: '' });
      assert.equal(userUnits.get('desktop-shell.service'), 'inactive');
      assert.equal(userUnits.get('graphical.target'), 'active');
      assert.equal(sysUnits.get('desktop-shell-root.service'), 'active');

      // 2nd switch back: root -> owner_user MUST explicitly start desktop-shell.service!
      await h.rpc('gui_greeter_switch_user', { username: 'owner_user', password: 'pw' });
      assert.equal(sysUnits.get('desktop-shell-root.service'), 'inactive');
      assert.equal(userUnits.get('desktop-shell.service'), 'active');
      const explicitStarts = h.stats().rpcLog.filter(r => !r.isSystem && r.op === 'start' && r.unit === 'desktop-shell.service');
      assert.equal(explicitStarts.length, 1, 'E2E #4: second switch back to user must explicitly start inactive desktop-shell.service');
    } finally {
      h.dispose();
    }
  }

  // 2. R5-H8 Part 1: `stopDesktopShellForOwner` MUST wait until the unit transitions
  //    `stopping -> inactive` before clearing `activeDesktopShell` / switching user, and
  //    retain `activeDesktopShell` if status polling fails during stop.
  {
    const units = new Map([['compositor.service', 'inactive'], ['desktop-shell-root.service', 'inactive'], ['desktop-shell.service', 'inactive']]);
    let rootStoppingPollsRemaining = 0;
    let failRootStopStatus = false;
    const events = [];
    const h = await spawnR6Worker({
      localSwitchImpl: async username => {
        events.push(`local_switch:${username}:root=${units.get('desktop-shell-root.service')}`);
        return { username, uid: username === 'root' ? 0 : 60004, gid: username === 'root' ? 0 : 60004, home: `/home/${username}` };
      },
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'start' || req.op === 'restart') {
          units.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            units.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'stop') {
          if (req.unit === 'desktop-shell-root.service') {
            units.set(req.unit, 'stopping');
            rootStoppingPollsRemaining = 3;
          } else {
            units.set(req.unit, 'inactive');
          }
          return { status: 'ok', message: `stopping ${req.unit}` };
        }
        if (req.op === 'status') {
          if (req.unit === 'desktop-shell-root.service' && units.get(req.unit) === 'stopping') {
            if (failRootStopStatus) {
              return { status: 'error', errno: 'EIO', message: 'manager status error during stop' };
            }
            if (rootStoppingPollsRemaining > 0) {
              rootStoppingPollsRemaining -= 1;
              return { status: 'unit', unit: { name: req.unit, state: 'stopping' } };
            }
            units.set(req.unit, 'inactive');
          }
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      // First: status fails during stop -> switch MUST reject EIO, NOT call gui_local_switch_user,
      // and RETAIN activeDesktopShell so the next switch retries stop!
      failRootStopStatus = true;
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
        err => err.errno === 'EIO',
        'R5-H8: stop wait error must fail switch closed',
      );
      assert.equal(h.stats().localSwitchCalls, 0, 'R5-H8: must not switch user while stop wait failed');

      // Second: allow stopping -> inactive after 3 polls; switch MUST wait until inactive BEFORE switching!
      failRootStopStatus = false;
      await h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' });
      assert.deepEqual(events, ['local_switch:alice:root=inactive'], 'R5-H8: outgoing shell must reach inactive before local switch runs');
    } finally {
      h.dispose();
    }
  }

  // 3. R5-H8 Part 2: `startOrRestartDesktop(true)` MUST NOT clear `activeDesktopShell` before
  //    stopping the prior shell; failed stop retains `activeDesktopShell` and aborts compositor restart,
  //    while failed compositor restart after clean stop leaves no orphaned shell.
  {
    const units = new Map([['compositor.service', 'inactive'], ['desktop-shell-root.service', 'inactive'], ['desktop-shell.service', 'inactive']]);
    let failRootStop = false;
    let failCompositorRestart = false;
    const h = await spawnR6Worker({
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'stop') {
          if (req.unit === 'desktop-shell-root.service' && failRootStop) {
            return { status: 'error', errno: 'EPERM', message: 'stop denied during restart' };
          }
          units.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'restart' && req.unit === 'compositor.service' && failCompositorRestart) {
          return { status: 'error', errno: 'EIO', message: 'compositor restart failed' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          units.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            units.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      // Fail stopping existing shell during gui_restart_desktop:
      failRootStop = true;
      await assert.rejects(
        h.rpc('gui_restart_desktop', {}),
        err => err.errno === 'EPERM',
        'R5-H8: gui_restart_desktop must fail when stopping prior shell fails',
      );
      const compRestarts = h.stats().rpcLog.filter(r => r.op === 'restart' && r.unit === 'compositor.service');
      assert.equal(compRestarts.length, 0, 'R5-H8: compositor must not restart when prior shell stop failed');
      // activeDesktopShell MUST still be tracked, so switching user still tries to stop it and hits EPERM!
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
        err => err.errno === 'EPERM',
        'R5-H8: activeDesktopShell must remain tracked after failed gui_restart_desktop stop',
      );

      // Now allow stopping root shell, but fail compositor restart -> root shell IS stopped first
      // and activeDesktopShell becomes null so no orphaned shell remains.
      failRootStop = false;
      failCompositorRestart = true;
      await assert.rejects(
        h.rpc('gui_restart_desktop', {}),
        err => err.errno === 'EIO',
        'R5-H8: compositor restart failure must propagate',
      );
      assert.equal(units.get('desktop-shell-root.service'), 'inactive', 'R5-H8: existing shell must be stopped before compositor restart');
    } finally {
      h.dispose();
    }
  }

  // 4. R5-H9 + R5-M20: `machine_reboot` drains live user processes BEFORE `close_clean_root()`
  //    without rotating `state.boot`, blocks concurrent direct `machine_init_action(reboot)`
  //    with `EBUSY`, and rotates `state.boot` AFTER `close_clean_root()` succeeds!
  {
    let livePids = [42];
    let releaseClose;
    const closeGate = new Promise(resolve => { releaseClose = resolve; });
    let closeStarted;
    const closeEntered = new Promise(resolve => { closeStarted = resolve; });
    let closeAttempt = 0;
    const h = await spawnR6Worker({
      drainImpl: () => ({ signalled: livePids.length, pids: [...livePids] }),
      reconcileImpl: async () => {
        // Simulate trap flushing & process exit on reconcile BEFORE close_clean_root!
        livePids = [];
      },
      liveUserPidsImpl: () => livePids,
      closeCleanImpl: async () => {
        closeAttempt += 1;
        if (closeAttempt === 1) {
          throw { errno: 'EIO', detail: 'transient close error after drain' };
        }
        if (closeAttempt === 2) {
          closeStarted();
          await closeGate;
        }
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      // Attempt 1: drain runs before close_clean_root; close fails -> boot stays b-1 for retry!
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => /clean root close failed/.test(err.message),
      );
      assert.equal(h.stats().drainCalls, 1, 'R5-H9: machine_drain_for_reboot must run before close_clean_root');
      assert.equal(h.stats().rebootActionCalls, 0, 'R5-H9: boot must NOT rotate when close_clean_root fails');
      assert.equal(h.stats().currentBoot, 'b-1');
      assert.equal(livePids.length, 0, 'R5-H9: live user PIDs must be drained via reconcile before close_clean_root');

      // Attempt 2: hold inside close_clean_root and verify concurrent direct machine_init_action(reboot) rejects EBUSY (R5-M20)!
      livePids = [99];
      const rebootP = h.rpc('machine_reboot', { boot: 'b-1' });
      await closeEntered;
      await assert.rejects(
        h.rpc('machine_init_action', { action: { op: 'reboot', boot: 'b-1' } }),
        err => err.errno === 'EBUSY',
        'R5-M20: direct machine_init_action(reboot) must reject EBUSY while machine_reboot is in flight',
      );
      // Non-reboot machine_init_action (inspect) must still work while machine_reboot is in flight!
      const insp = await h.rpc('machine_init_action', { action: { op: 'inspect' } });
      assert.equal(insp.boot, 'b-1');
      releaseClose();
      const rb = await rebootP;
      assert.equal(rb.boot, 'b-2');
      // Verify strict ordering: drain -> reconcile -> close_clean_root -> init_reboot!
      const tl = h.stats().timeline;
      const lastDrain = tl.lastIndexOf('drain:b-1');
      const lastClose = tl.lastIndexOf('close_clean_root');
      const lastInitReboot = tl.lastIndexOf('init_reboot:b-1');
      assert.ok(lastDrain >= 0 && lastClose > lastDrain && lastInitReboot > lastClose, `R5-H9 ordering violated: ${JSON.stringify(tl)}`);
    } finally {
      releaseClose?.();
      h.dispose();
    }

    // Also verify symmetrically: direct machine_init_action(reboot) in flight blocks machine_reboot with EBUSY!
    let releaseDirect;
    const directGate = new Promise(resolve => { releaseDirect = resolve; });
    let directEntered;
    const directReady = new Promise(resolve => { directEntered = resolve; });
    const hSym = await spawnR6Worker({
      machineInitActionImpl: async (req, ctrl) => {
        if (req.op === 'reboot') {
          directEntered();
          await directGate;
          return JSON.stringify({ boot: ctrl.advanceBoot(), services: [] });
        }
        return JSON.stringify({ boot: ctrl.getBoot(), services: [] });
      },
    });
    try {
      const directP = hSym.rpc('machine_init_action', { action: { op: 'reboot', boot: 'b-1' } });
      await directReady;
      await assert.rejects(
        hSym.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R5-M20: machine_reboot must reject EBUSY while direct machine_init_action(reboot) is in flight',
      );
      releaseDirect();
      const res = await directP;
      assert.equal(res.boot, 'b-2');
    } finally {
      releaseDirect?.();
      hSym.dispose();
    }
  }

  // 5. R5-M12: `system_power_action` MUST claim `pendingPowerAction` and `rootLifecycleInFlight`
  //    synchronously BEFORE any `await` (including executor import AND no-PID-1 fallback close)!
  {
    let releaseExecImport;
    const execImportGate = new Promise(resolve => { releaseExecImport = resolve; });
    let execImportStarted;
    const execImportEntered = new Promise(resolve => { execImportStarted = resolve; });
    let gateImportArmed = false;
    let gatedImport = false;
    let releaseFallbackClose;
    const fallbackCloseGate = new Promise(resolve => { releaseFallbackClose = resolve; });
    let fallbackCloseStarted;
    const fallbackCloseEntered = new Promise(resolve => { fallbackCloseStarted = resolve; });
    let gateCloseArmed = false;
    let gatedClose = false;
    const h = await spawnR6Worker({
      executorImportGate: async () => {
        if (gateImportArmed && !gatedImport) {
          gatedImport = true;
          execImportStarted();
          await execImportGate;
        }
      },
      closeCleanImpl: async () => {
        if (gateCloseArmed && !gatedClose) {
          gatedClose = true;
          fallbackCloseStarted();
          await fallbackCloseGate;
        }
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      // Stop PID 1 so `system_power_action` takes the no-PID-1 fallback after executor import,
      // while `guiExecutor` is still unset so the first `await` is `import('/executor-host.js')`!
      await h.rpc('machine_init_leave', {});
      gateImportArmed = true;
      gateCloseArmed = true;
      // Launch system_power_action (reboot) — pauses at first `await import('/executor-host.js')`!
      const p1 = h.rpc('system_power_action', { action: 'reboot', bootMenu: false });
      await execImportEntered;
      // Even BEFORE executor import finishes, conflicting lifecycle ops MUST reject EBUSY!
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R5-M12: machine_reboot must reject EBUSY while system_power_action awaits executor import',
      );
      await assert.rejects(
        h.rpc('system_power_action', { action: 'poweroff' }),
        err => err.errno === 'EBUSY',
        'R5-M12: conflicting poweroff must reject EBUSY while reboot awaits executor import',
      );
      await assert.rejects(
        h.rpc('close_clean_root', {}),
        err => err.errno === 'EBUSY',
        'R5-M12: close_clean_root must reject EBUSY while system_power_action is in flight',
      );
      await assert.rejects(
        h.rpc('machine_init_action', { action: { op: 'reboot', boot: 'b-1' } }),
        err => err.errno === 'EBUSY',
        'R5-M12: direct machine_init_action(reboot) must reject EBUSY while system_power_action is in flight',
      );
      // Same-action caller coalesces & upgrades bootMenu!
      const p2 = h.rpc('system_power_action', { action: 'reboot', bootMenu: true });

      // Release executor import -> PID 1 is stopped, so it enters no-PID-1 fallback close_clean_root()!
      releaseExecImport();
      await fallbackCloseEntered;
      // During no-PID-1 fallback close_clean_root(), machine_reboot MUST STILL reject EBUSY!
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R5-M12: machine_reboot must reject EBUSY during no-PID-1 fallback close_clean_root',
      );
      releaseFallbackClose();
      const [r1, r2] = await Promise.all([p1, p2]);
      assert.equal(r1.ok, true);
      assert.equal(r1.bootMenu, true);
      assert.equal(r2.bootMenu, true);
      // Once settled, lifecycle locks are released cleanly!
      const after = await h.rpc('close_clean_root', {});
      assert.equal(after.closed, true);
    } finally {
      releaseExecImport?.();
      releaseFallbackClose?.();
      h.dispose();
    }
  }

  // 6. R5-M19: During parallel `gui_start_desktop`, if `desktop-shell-root.service` starts
  //    while `compositor.service` fails (`desktopActive` stays `false`), `login_refresh` MUST
  //    include `Boolean(activeDesktopShell)` in `hadDesktop` and tear it down before `login.reset()`!
  {
    const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
    const units = new Map([['compositor.service', 'failed'], ['desktop-shell-root.service', 'inactive']]);
    const h = await spawnR6Worker({
      loginState,
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'start') {
          if (req.unit === 'desktop-shell-root.service') units.set(req.unit, 'active');
          return { status: 'ok' };
        }
        if (req.op === 'stop') {
          units.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          const st = units.get(req.unit) ?? 'inactive';
          return {
            status: 'unit',
            unit: { name: req.unit, state: st, ...(st === 'failed' ? { last_error: 'compositor failed' } : {}) },
          };
        }
        return { status: 'ok' };
      },
    });
    try {
      await assert.rejects(
        h.rpc('gui_start_desktop', {}),
        err => err.errno === 'EIO' && /compositor failed/.test(err.message),
      );
      assert.equal(units.get('desktop-shell-root.service'), 'active', 'R5-M19 setup: desktop-shell-root.service became active while compositor failed');

      // Switch local account to alice and call login_refresh -> MUST tear down desktop-shell-root.service
      // BEFORE login.reset() and NOT try to launch a replacement shell while desktopActive is false!
      loginState.uid = 60004;
      loginState.gid = 60004;
      loginState.id = 'sid-alice';
      loginState.user = 'alice';
      await h.rpc('login_refresh', {});
      assert.equal(units.get('desktop-shell-root.service'), 'inactive', 'R5-M19: login_refresh must tear down partially started activeDesktopShell');
      const aliceShellStarts = h.stats().rpcLog.filter(r => !r.isSystem && r.op === 'start');
      assert.equal(aliceShellStarts.length, 0, 'R5-M19: must not start replacement desktop-shell when desktopActive was false');
    } finally {
      h.dispose();
    }
  }

  // 7. R5-L10 & R5-L11 (`web/gui/compat-bridge.js`):
  //    (a) Superseded `bootInitialWithRetry` MUST NOT clobber `restartGraphical()`'s `bootPromise`
  //        or prematurely resolve `desktopReadyResolve` in `finally`.
  //    (b) After sleeping until deadline, `bootInitialWithRetry` MUST re-check `Date.now() < deadline`
  //        and NOT launch an extra `bootDesktopSession(false)` attempt!
  {
    const compatBundled = await esbuildMod.build({
      absWorkingDir: ROOT,
      stdin: {
        contents: `
          import { installDesktopCompatBridge } from './web/gui/compat-bridge.js';
          globalThis.__createDesktopCompatBridge = installDesktopCompatBridge;
        `,
        resolveDir: ROOT,
        loader: 'js',
      },
      bundle: true,
      write: false,
      format: 'iife',
      minify: false,
      plugins: [{
        name: 'mock-compat-deps-r6',
        setup(build) {
          build.onResolve({ filter: /\/kernel\/protocol\.js$/ }, () => ({ path: 'mock-protocol', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-protocol$/, namespace: 'mock' }, () => ({
            contents: `
              export const kernelCall = (...a) => globalThis.__mockKernelCall(...a);
              export const kernelPort = () => globalThis.__mockKernelPort();
            `,
          }));
          build.onResolve({ filter: /host-adapter\.js$/ }, () => ({ path: 'mock-adapter', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-adapter$/, namespace: 'mock' }, () => ({
            contents: `export class HostPresentationAdapter { constructor() { this.surfaces = new Map(); } display() {} }`,
          }));
          build.onResolve({ filter: /media-broker\.js$/ }, () => ({ path: 'mock-media', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-media$/, namespace: 'mock' }, () => ({
            contents: `export const createHostMediaBroker = () => ({ resetAll() {}, cleanupSurface() {}, handleMediaControl() {}, handleSessionEventsCmd() {} });`,
          }));
          build.onResolve({ filter: /source-registry\.js$/ }, () => ({ path: 'mock-sr', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-sr$/, namespace: 'mock' }, () => ({
            contents: `export const savedSourceStore = { async list() { return []; } };`,
          }));
          build.onResolve({ filter: /pqc-auth-client\.js$/ }, () => ({ path: 'mock-pqc-auth', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-pqc-auth$/, namespace: 'mock' }, () => ({
            contents: `export const getRecoveryKeyVerifiedAt = () => 0; export const isStrictVolatileMode = () => false;`,
          }));
          build.onResolve({ filter: /pqc-bootstrap-modal\.js$/ }, () => ({ path: 'mock-pqc-modal', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-pqc-modal$/, namespace: 'mock' }, () => ({
            contents: `export const dismissOneTimeSecretDialogs = () => {};`,
          }));
        },
      }],
    });

    // 7a. R5-L10: Superseded bootInitialWithRetry does not clobber restartGraphical() bootPromise!
    {
      let releaseInitialStart;
      const initialStartGate = new Promise(resolve => { releaseInitialStart = resolve; });
      let releaseRestart;
      const restartGate = new Promise(resolve => { releaseRestart = resolve; });
      let shellInputsSent = 0;
      const handlers = new Map();
      const activeTimers = new Set();
      const mockPort = {
        on(ev, fn) { handlers.set(ev, fn); },
        async request(type, args) {
          if (type === 'gui_start_desktop') {
            await initialStartGate;
            throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          }
          if (type === 'gui_restart_desktop') {
            await restartGate;
            return { supported: true, seatEpoch: 2 };
          }
          if (type === 'gui_host_event' || type === 'gui_input') {
            if (args?.event?.op === 'seat_layout_init') {
              handlers.get('gui-display')?.({ op: 'layout_ready' });
            }
            if (args?.event?.op === 'shell_input') shellInputsSent += 1;
            return null;
          }
          if (type === 'gui_start') return 201;
          return null;
        },
      };
      const sb = {
        crossOriginIsolated: true,
        location: new URL('http://127.0.0.1:8787/'),
        URL, URLSearchParams, TextEncoder, TextDecoder, Uint8Array,
        sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
        localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
        ResizeObserver: class { observe() {} },
        CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
        Event: class Event { constructor(type) { this.type = type; } },
        document: { title: '', documentElement: { dataset: {}, style: {} }, querySelector: () => null, addEventListener() {} },
        addEventListener() {}, dispatchEvent() {},
        console: { log() {}, warn() {}, error() {}, info() {} },
        setTimeout: (fn, ms, ...a) => {
          const t = setTimeout(() => { activeTimers.delete(t); fn(...a); }, Math.min(ms, 10));
          t.unref?.(); activeTimers.add(t); return t;
        },
        clearTimeout: t => { activeTimers.delete(t); clearTimeout(t); },
        __mockKernelCall: async () => null,
        __mockKernelPort: () => mockPort,
      };
      sb.window = sb; sb.self = sb; sb.globalThis = sb;
      try {
        vm.runInNewContext(compatBundled.outputFiles[0].text, sb);
        const bridge = sb.__createDesktopCompatBridge({});
        bridge.start({});
        // Start restartGraphical while initial boot is still blocked!
        const restartP = bridge.restartGraphical();
        // Now let the superseded initial boot reject and run its finally block!
        releaseInitialStart();
        await new Promise(r => setTimeout(r, 30));
        // Enqueue a shellInput while restartGraphical is STILL pending: if bootPromise was
        // NOT clobbered to null by the superseded initial boot, shellInput chains onto restartP!
        bridge.shellInput({ action: 'toggle_launcher' });
        assert.equal(shellInputsSent, 0, 'R5-L10: shellInput must wait while restartGraphical is still in flight');
        releaseRestart();
        await restartP;
        await new Promise(r => setTimeout(r, 30));
        assert.equal(shellInputsSent, 1, 'R5-L10: queued shellInput must flush once restartGraphical completes (bootPromise was not clobbered!)');
      } finally {
        releaseInitialStart?.();
        releaseRestart?.();
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      }
    }

    // 7b. R5-L11: After sleeping past deadline, bootInitialWithRetry MUST NOT launch an extra attempt!
    {
      let nowMs = 1_000_000;
      let startAttempts = 0;
      const activeTimers = new Set();
      const mockPort = {
        on() {},
        async request(type) {
          if (type === 'gui_start_desktop') {
            startAttempts += 1;
            throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          }
          return null;
        },
      };
      const FakeDate = class extends Date {
        static now() { return nowMs; }
      };
      const sb = {
        Date: FakeDate,
        crossOriginIsolated: true,
        location: new URL('http://127.0.0.1:8787/'),
        URL, URLSearchParams, TextEncoder, TextDecoder, Uint8Array,
        sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
        localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
        ResizeObserver: class { observe() {} },
        CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
        Event: class Event { constructor(type) { this.type = type; } },
        document: { title: '', documentElement: { dataset: {}, style: {} }, querySelector: () => null, addEventListener() {} },
        addEventListener() {}, dispatchEvent() {},
        console: { log() {}, warn() {}, error() {}, info() {} },
        setTimeout: (fn, ms, ...a) => {
          const t = setTimeout(() => {
            activeTimers.delete(t);
            // Advance fake clock past the 12_000ms deadline during the first retry sleep!
            nowMs += 15_000;
            fn(...a);
          }, 5);
          t.unref?.(); activeTimers.add(t); return t;
        },
        clearTimeout: t => { activeTimers.delete(t); clearTimeout(t); },
        __mockKernelCall: async () => null,
        __mockKernelPort: () => mockPort,
      };
      sb.window = sb; sb.self = sb; sb.globalThis = sb;
      try {
        vm.runInNewContext(compatBundled.outputFiles[0].text, sb);
        const bridge = sb.__createDesktopCompatBridge({});
        bridge.start({});
        await new Promise(r => setTimeout(r, 60));
        assert.equal(startAttempts, 1, 'R5-L11: must not launch another bootDesktopSession(false) attempt once deadline elapses during sleep');
      } finally {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      }
    }
  }
});

test('Phase 4 R7 (R6-H5, E2E #3, R6-M22, R6-M24, R6-M25, R6-L8): reboot trap-child/SIGKILL/fail-closed, concurrent mount_vfs_sys during login_refresh, disabled desktop-shell, sync_account EBUSY, and power-action timeout guard', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);
  const bundledClient = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
    define: {
      __OS_RELEASE_ID__: JSON.stringify('rel-p4-r7'),
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_SW_V__: JSON.stringify(''),
      __OS_EXECUTOR_HOST_V__: JSON.stringify(''),
      __OS_OFFLINE_INSTALLER_V__: JSON.stringify(''),
      __OS_BOOT_STORAGE_V__: JSON.stringify(''),
      __OS_CLOUDFS_OPFS_V__: JSON.stringify(''),
      __OS_CONSOLE_WINDOW_V__: JSON.stringify(''),
      __OS_RELEASE_V__: JSON.stringify(''),
      __OS_WS_HOST_V__: JSON.stringify(''),
      __OS_LOGIN_SESSION_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify(realJsSha),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify(realWasmSha),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
      'import.meta.url': 'self.location.href',
    },
  });
  const workerBundleCode = bundledClient.outputFiles[0].text
    .replaceAll('import(', '__vmDynamicImport(');

  const bundledWorkspaces = await esbuildMod.build({
    absWorkingDir: ROOT,
    stdin: {
      contents: `
        import { currentWorkspace, mountRequest, endWorkspace, setLoginRefreshWaiter } from './web/kernel/workspaces.js';
        globalThis.__realWorkspaces = { currentWorkspace, mountRequest, endWorkspace, setLoginRefreshWaiter };
      `,
      resolveDir: ROOT,
      loader: 'js',
    },
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
  });
  const workspacesBundleCode = bundledWorkspaces.outputFiles[0].text;

  async function spawnR7Worker({
    closeCleanImpl = null,
    controlRpcImpl = null,
    lockStatusImpl = null,
    drainImpl = null,
    forceKillImpl = null,
    liveUserPidsImpl = null,
    reconcileImpl = null,
    syncAccountImpl = null,
    powerControlRpcImpl = null,
    useRealWorkspaces = false,
    sessionEndImpl = null,
    sessionBeginImpl = null,
    ensureUserSessionImpl = null,
    vfsSysImpl = null,
    mountSocketOpImpl = null,
    getcredsProcImpl = null,
    customDate = null,
    customSetTimeout = null,
    pid1ExecImpl = null,
    loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 },
    initialBoot = 'b-1',
  } = {}) {
    let vmJsonParse;
    let currentBoot = initialBoot;
    let bootSeq = 1;
    let drainCalls = 0;
    let forceKillCalls = 0;
    let closeCleanCalls = 0;
    let rebootActionCalls = 0;
    let syncAccountCalls = 0;
    const rpcLog = [];
    const timeline = [];
    const events = [];
    const activeTimers = new Set();

    class MockKernel {
      set_trust() {}
      set_allow_unsigned_oci_dev() {}
      async boot_vfs() {
        timeline.push('boot_vfs');
        return JSON.stringify({ ok: true });
      }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root() {
        timeline.push('boot_cowfs_root');
        return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-r7' } });
      }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() { return JSON.stringify({ stage: 'stage2' }); }
      authorize_machine_reboot(boot) {
        if (!boot || boot !== currentBoot) {
          throw { errno: 'ESTALE', detail: `machine boot mismatch: ${boot} != ${currentBoot}` };
        }
      }
      machine_drain_for_reboot(boot) {
        drainCalls += 1;
        timeline.push(`drain:${boot}`);
        if (!boot || boot !== currentBoot) throw { errno: 'ESTALE' };
        if (drainImpl) return JSON.stringify(drainImpl(boot));
        return JSON.stringify({ signalled: 0, pids: [] });
      }
      machine_force_kill_for_reboot(boot) {
        forceKillCalls += 1;
        timeline.push(`force_kill:${boot}`);
        if (!boot || boot !== currentBoot) throw { errno: 'ESTALE' };
        if (forceKillImpl) return JSON.stringify(forceKillImpl(boot));
        return JSON.stringify({ killed: 0, pids: [] });
      }
      live_user_pids() {
        if (liveUserPidsImpl) return JSON.stringify(liveUserPidsImpl());
        return JSON.stringify([]);
      }
      async machine_init_action(reqJson) {
        const req = JSON.parse(reqJson);
        if (req.op === 'reboot') {
          timeline.push(`init_reboot:${req.boot}`);
          rebootActionCalls += 1;
          if (!req.boot || req.boot !== currentBoot) throw { errno: 'ESTALE' };
          bootSeq += 1;
          currentBoot = `b-${bootSeq}`;
        }
        return JSON.stringify({ boot: currentBoot, services: [] });
      }
      async close_clean_root() {
        closeCleanCalls += 1;
        timeline.push('close_clean_root');
        if (closeCleanImpl) return closeCleanImpl();
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      }
      sync_account(argJson) {
        syncAccountCalls += 1;
        timeline.push('sync_account');
        if (syncAccountImpl) return JSON.stringify(syncAccountImpl(JSON.parse(argJson)));
        const parsed = JSON.parse(argJson);
        return JSON.stringify({ uid: parsed.uid ?? loginState.uid, gid: parsed.gid ?? loginState.gid });
      }
      async login_session_action(reqJson) {
        const req = JSON.parse(reqJson);
        if (req.op === 'inspect') return JSON.stringify({ ...loginState });
        return JSON.stringify({ ...loginState, sessions: [] });
      }
      workspace_credentials() { return JSON.stringify({ uid: loginState.uid, gid: loginState.gid, groups: [] }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
      async gui_local_lock_status() {
        if (lockStatusImpl) return lockStatusImpl();
        return { uid: loginState.uid, username: loginState.user };
      }
      async gui_local_switch_user(username) {
        loginState.uid = username === 'root' ? 0 : 60001;
        loginState.gid = loginState.uid;
        loginState.id = `sid-${username}-${loginState.generation + 1}`;
        loginState.user = username;
        loginState.generation += 1;
        return { username, uid: loginState.uid, gid: loginState.gid, home: username === 'root' ? '/root' : `/home/${username}` };
      }
      async ensure_user_session_rpc(sid) {
        timeline.push(`ensure_user_session:${sid}`);
        if (ensureUserSessionImpl) return ensureUserSessionImpl(sid);
        return { status: 'ok' };
      }
      gui_session_helper(sid) {
        return sid === 'sid-alice' ? 16 : 77;
      }
      async getcreds_proc(pid, name) {
        if (getcredsProcImpl) return JSON.stringify(await getcredsProcImpl(pid, name));
        return JSON.stringify({ uid: loginState.uid, gid: loginState.gid });
      }
      async gui_service_control_rpc(isSystem, sid, reqJson) {
        const req = JSON.parse(reqJson);
        rpcLog.push({ isSystem, sid, op: req.op, unit: req.unit });
        timeline.push(`svc:${isSystem ? 'sys' : 'user'}:${sid}:${req.op}:${req.unit}`);
        if (controlRpcImpl) return controlRpcImpl(isSystem, sid, req);
        if (req.op === 'status') return { status: 'unit', unit: { name: req.unit, state: 'active', enabled: true } };
        return { status: 'ok' };
      }
      async system_power_control_rpc(action) {
        timeline.push(`power_rpc:${action}`);
        if (powerControlRpcImpl) return powerControlRpcImpl(action);
        return { status: 'ok' };
      }
      async session_begin(sid, uid, gid) {
        timeline.push(`session_begin:${sid}:${uid}`);
        if (sessionBeginImpl) return sessionBeginImpl(sid, uid, gid);
        return null;
      }
      async session_end(sid) {
        timeline.push(`session_end:${sid}`);
        if (sessionEndImpl) return sessionEndImpl(sid);
        return null;
      }
      set_active_session() {}
      async vfs_sys(sid, batchJson) {
        timeline.push(`vfs_sys:${sid}`);
        if (vfsSysImpl) return JSON.stringify(await vfsSysImpl(sid, JSON.parse(batchJson)));
        return JSON.stringify({ results: [{ ok: { uid: loginState.uid, user: loginState.user } }] });
      }
      async reexec() { return JSON.stringify({ pid: 1, path: '/usr/bin/init' }); }
      is_service_image() { return false; }
      async exec() { return JSON.stringify({ pid: 1 }); }
      async proc_mkdirat() { return null; }
      async proc_sys() { return JSON.stringify({ results: [{ ok: null }] }); }
      async proc_statat(_pid, _dirfd, path) {
        if (typeof path === 'string' && path.endsWith('/desktop-actions.sock')) {
          return { mode: 0o140600, uid: loginState.uid };
        }
        if (typeof path === 'string' && path.startsWith('/run/user/')) {
          return { mode: 0o040700, uid: loginState.uid };
        }
        return { mode: 0o100644, uid: loginState.uid };
      }
      async proc_unlinkat() { return null; }
      gui_modal_active() { return false; }
    }

    const wasmBindgenFn = async () => {};
    wasmBindgenFn.Kernel = MockKernel;
    const fakeTestStores = {
      bootProfileStore: {
        async load() { return defaultBootProfile(); },
        async withProvisionLock(fn) { return fn(); },
        async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
      },
      cowfsStore: { async listVolumes() { return []; } },
    };
    const responses = new Map();
    let reqId = 1;
    let realWs = null;
    const sandbox = {
      ...(customDate ? { Date: customDate } : {}),
      location: new URL('http://127.0.0.1:8787/client-kernel.js'),
      crossOriginIsolated: true,
      crypto: webcrypto,
      WebAssembly,
      TextEncoder,
      TextDecoder,
      atob,
      btoa,
      Uint32Array,
      Headers,
      Request,
      Response,
      URL,
      URLSearchParams,
      AbortController,
      Blob,
      Uint8Array,
      Int8Array,
      ArrayBuffer,
      FinalizationRegistry,
      BroadcastChannel: undefined,
      structuredClone: v => vmJsonParse(JSON.stringify(v)),
      console: { log() {}, warn() {}, error() {}, info() {} },
      setTimeout: (fn, ms, ...a) => {
        if (customSetTimeout) return customSetTimeout(fn, ms, activeTimers, ...a);
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      clearTimeout: t => {
        activeTimers.delete(t);
        clearTimeout(t);
      },
      setInterval: () => 0,
      clearInterval() {},
      addEventListener() {},
      removeEventListener() {},
      indexedDB: undefined,
      navigator: {},
      importScripts() {},
      wasm_bindgen: wasmBindgenFn,
      __osTestStores: fakeTestStores,
      __vmDynamicImport: async spec => {
        const s = String(spec);
        if (s.includes('offline-installer.js')) {
          return {
            createOfflineInstaller: () => ({
              async getState() {
                return { format: 'os.offline.state', version: 3, active: null, previous: null, trustRoot: null, generations: {} };
              },
            }),
          };
        }
        if (s.includes('executor-host.js')) {
          return {
            setSharingPolicy() {},
            setLoginRefreshWaiter(fn) { realWs?.setLoginRefreshWaiter?.(fn); },
            async resetMountHost() {},
            async reconcile() {
              timeline.push('reconcile');
              if (reconcileImpl) await reconcileImpl();
            },
            async currentWorkspace(opts) {
              if (realWs) return realWs.currentWorkspace(opts);
              return { id: loginState.id, identity: { uid: loginState.uid, gid: loginState.gid, user: loginState.user } };
            },
            async endWorkspace(id) {
              if (realWs) return realWs.endWorkspace(id);
            },
            async request(type, args) {
              if (realWs && type.startsWith('mount_')) return realWs.mountRequest(type, args);
              return null;
            },
            mountSocketOp: async req => {
              if (mountSocketOpImpl) return mountSocketOpImpl(req);
              return {};
            },
            async exec(argv, opts) {
              if (pid1ExecImpl) return pid1ExecImpl(argv, opts);
              let finishPid1;
              const done = new Promise(resolve => { finishPid1 = resolve; });
              opts?.onJob?.({
                started: true,
                pids: [1],
                signal: () => finishPid1({ status: 0 }),
              });
              return done;
            },
          };
        }
        if (s.includes('login-session.js')) {
          return {
            LoginCoordinator: class MockLoginCoordinator {
              constructor() { this.view = { ...loginState }; }
              async reset() {
                timeline.push('login_reset');
                this.view = { ...loginState };
                return { session: { ...this.view } };
              }
              async tick() {}
              async call(req) {
                if (req.op === 'inspect') return { ...loginState };
                return { ...loginState };
              }
              current() { return { connected: true, session: { ...this.view } }; }
            },
          };
        }
        return {};
      },
      fetch: async () => new Response(null, { status: 404 }),
      onmessage: null,
      postMessage(msg) {
        if (msg && msg.type === 'event') {
          events.push(msg);
        }
        if (msg && msg.id != null && responses.has(msg.id)) {
          const { resolve, reject } = responses.get(msg.id);
          responses.delete(msg.id);
          if ('err' in msg) reject(Object.assign(new Error(msg.err?.detail ?? msg.err?.errno ?? 'rpc error'), msg.err));
          else resolve(msg.ok);
        }
      },
    };
    sandbox.self = sandbox;
    sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vmJsonParse = vm.runInContext('JSON.parse', ctx);
    if (useRealWorkspaces) {
      vm.runInContext(workspacesBundleCode, ctx);
      realWs = sandbox.__realWorkspaces;
    }
    vm.runInContext(workerBundleCode, ctx);

    const rpc = (type, args = {}) => new Promise((resolve, reject) => {
      const id = reqId++;
      responses.set(id, { resolve, reject });
      sandbox.onmessage({ data: { v: 2, id, type, args } });
    });
    await rpc('init');
    return {
      rpc,
      dispose: () => {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
      },
      stats: () => ({
        currentBoot,
        drainCalls,
        forceKillCalls,
        closeCleanCalls,
        rebootActionCalls,
        syncAccountCalls,
        rpcLog,
        timeline,
        events,
      }),
    };
  }

  // 1a. R6-H5 Part 1: Shutdown trap spawns child PID 43 when parent PID 42 exits;
  //     `machine_reboot` MUST detect child PID 43 via `live_user_pids()`, re-signal via
  //     `machine_drain_for_reboot` + `reconcile()`, and complete cleanly without SIGKILL.
  {
    let livePids = [42];
    let drainRound = 0;
    const h = await spawnR7Worker({
      drainImpl: () => {
        drainRound += 1;
        return { signalled: livePids.length, pids: [...livePids] };
      },
      reconcileImpl: async () => {
        if (drainRound === 1 && livePids.includes(42)) {
          // Parent 42 exits after spawning trap child 43!
          livePids = [43];
        } else if (drainRound >= 2 && livePids.includes(43)) {
          livePids = [];
        }
      },
      liveUserPidsImpl: () => [...livePids],
    });
    try {
      const res = await h.rpc('machine_reboot', { boot: 'b-1' });
      assert.equal(res.boot, 'b-2');
      assert.equal(h.stats().drainCalls, 2, 'R6-H5: trap child 43 must trigger a second machine_drain_for_reboot');
      assert.equal(h.stats().forceKillCalls, 0, 'R6-H5: clean trap-child drain must not escalate to SIGKILL');
      assert.equal(h.stats().closeCleanCalls, 1);
      assert.deepEqual(livePids, []);
    } finally {
      h.dispose();
    }
  }

  // 1b. R6-H5 Part 2: Process PID 55 ignores SIGTERM past 1000ms grace deadline;
  //     `machine_reboot` MUST escalate to `machine_force_kill_for_reboot` + `reconcile()`,
  //     reap PID 55, and ONLY THEN call `close_clean_root()`.
  {
    let nowMs = 2_000_000;
    const FakeDate = class extends Date { static now() { return nowMs; } };
    let livePids = [55];
    let killSignalled = false;
    const h = await spawnR7Worker({
      customDate: FakeDate,
      customSetTimeout: (fn, ms, activeTimers, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          nowMs += Math.max(ms, 250);
          fn(...a);
        }, 1);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      drainImpl: () => ({ signalled: livePids.length, pids: [...livePids] }),
      forceKillImpl: () => {
        killSignalled = true;
        return { killed: livePids.length, pids: [...livePids] };
      },
      reconcileImpl: async () => {
        if (killSignalled) livePids = [];
      },
      liveUserPidsImpl: () => [...livePids],
    });
    try {
      const res = await h.rpc('machine_reboot', { boot: 'b-1' });
      assert.equal(res.boot, 'b-2');
      assert.equal(h.stats().forceKillCalls, 1, 'R6-H5: survivor past grace deadline must escalate to machine_force_kill_for_reboot');
      assert.equal(h.stats().closeCleanCalls, 1);
      const tl = h.stats().timeline;
      const killIdx = tl.indexOf('force_kill:b-1');
      const closeIdx = tl.indexOf('close_clean_root');
      assert.ok(killIdx >= 0 && closeIdx > killIdx, `R6-H5: force_kill must precede close_clean_root (${JSON.stringify(tl)})`);
    } finally {
      h.dispose();
    }
  }

  // 1c. R6-H5 Part 3: Unkillable survivor PID 66 remains live after SIGKILL + 500ms reap wait;
  //     `machine_reboot` MUST fail closed (`EBUSY`) WITHOUT calling `close_clean_root()` or
  //     rotating `currentBoot`, and a later retry MUST succeed once PID 66 exits.
  {
    let nowMs = 3_000_000;
    const FakeDate = class extends Date { static now() { return nowMs; } };
    let livePids = [66];
    const h = await spawnR7Worker({
      customDate: FakeDate,
      customSetTimeout: (fn, ms, activeTimers, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          nowMs += Math.max(ms, 200);
          fn(...a);
        }, 1);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      drainImpl: () => ({ signalled: livePids.length, pids: [...livePids] }),
      forceKillImpl: () => ({ killed: livePids.length, pids: [...livePids] }),
      liveUserPidsImpl: () => [...livePids],
    });
    try {
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R6-H5: unkillable survivor must fail machine_reboot closed with EBUSY',
      );
      assert.equal(h.stats().forceKillCalls, 1, 'R6-H5: must attempt SIGKILL before failing closed');
      assert.equal(h.stats().closeCleanCalls, 0, 'R6-H5: MUST NOT call close_clean_root while survivor PID 66 is live');
      assert.equal(h.stats().rebootActionCalls, 0, 'R6-H5: MUST NOT rotate boot identity on EBUSY');
      assert.equal(h.stats().currentBoot, 'b-1');

      // Once survivor exits, retry with same boot generation succeeds cleanly!
      livePids = [];
      const retried = await h.rpc('machine_reboot', { boot: 'b-1' });
      assert.equal(retried.boot, 'b-2');
      assert.equal(h.stats().closeCleanCalls, 1);
    } finally {
      h.dispose();
    }
  }

  // 2. LIVE E2E #3 (`local-isolation` `alice -> bob` concurrent `mount_vfs_sys` during `login_refresh`):
  //    While `login_refresh` is stopping alice's desktop shell over alice's `gui-session-helper` (pid 16),
  //    a concurrent `mount_vfs_sys` MUST wait behind `loginRefreshTail` and NEVER reap alice's session
  //    (`session_end('sid-alice')`) mid-RPC; `login_refresh`'s own internal `currentWorkspace({ skipLoginRefreshWait: true })`
  //    MUST NOT deadlock and MUST start bob's user session + desktop shell cleanly!
  {
    const loginState = { uid: 60001, gid: 60001, id: 'sid-alice', user: 'alice', generation: 1 };
    const helperAlive = new Set([16]);
    let releaseAliceStop;
    const aliceStopGate = new Promise(resolve => { releaseAliceStop = resolve; });
    let aliceStopEntered;
    const aliceStopStarted = new Promise(resolve => { aliceStopEntered = resolve; });
    const units = new Map([
      ['compositor.service', 'inactive'],
      ['graphical.target', 'inactive'],
      ['desktop-shell.service', 'inactive'],
    ]);
    let aliceStopRpcDone = false;
    let helperKilledMidRpc = false;
    const boundSockets = [];

    const h = await spawnR7Worker({
      useRealWorkspaces: true,
      loginState,
      sessionEndImpl: sid => {
        if (sid === 'sid-alice') {
          helperAlive.delete(16);
          if (!aliceStopRpcDone) helperKilledMidRpc = true;
        }
      },
      getcredsProcImpl: async pid => {
        if (!helperAlive.has(pid)) throw { errno: 'ESRCH', detail: `helper pid ${pid} reaped` };
        return { uid: 60001, gid: 60001 };
      },
      mountSocketOpImpl: async ({ pid, args }) => {
        if (pid === 16 && !helperAlive.has(16)) throw { errno: 'EBADF', detail: 'helper pid 16 reaped mid-RPC' };
        if (args.op === 'create') return { sockId: 80 };
        if (args.op === 'bind') {
          boundSockets.push(`bind:${pid}:${args.path}`);
          return {};
        }
        if (args.op === 'listen' || args.op === 'set_nonblock' || args.op === 'close') return {};
        if (args.op === 'accept') return { wouldBlock: true };
        if (args.op === 'connect') return { peerCred: { uid: 60001, gid: 60001, pid: 100 } };
        if (args.op === 'sendmsg') return { sent: Buffer.from(args.data, 'base64').length };
        if (args.op === 'recvmsg') {
          if (!aliceStopRpcDone) {
            aliceStopEntered();
            await aliceStopGate;
            if (!helperAlive.has(16)) throw { errno: 'EBADF', detail: 'helper pid 16 reaped mid-RPC' };
            aliceStopRpcDone = true;
            units.set('desktop-shell.service', 'inactive');
          }
          const payload = JSON.stringify(
            units.get('desktop-shell.service') === 'inactive'
              ? { status: 'unit', unit: { name: 'desktop-shell.service', state: 'inactive', enabled: true } }
              : { status: 'ok' },
          ) + '\n';
          return { data: Buffer.from(payload, 'utf8').toString('base64') };
        }
        return {};
      },
      controlRpcImpl: async (isSystem, sid, req) => {
        if (!isSystem && sid === 'sid-alice' && req.op === 'stop') {
          // Simulate rotated session EACCES on gui_service_control_rpc -> forces helperPid=16 fallback!
          throw { errno: 'EACCES', detail: 'session rotated to bob' };
        }
        if (req.op === 'start') {
          units.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            units.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive', enabled: true } };
        }
        return { status: 'ok' };
      },
    });
    try {
      // Boot desktop as alice and populate workspaces.js `spaces` with `sid-alice`.
      await h.rpc('gui_start_desktop', {});
      await h.rpc('mount_vfs_sys', { calls: ['getcreds'] });
      assert.ok(helperAlive.has(16));

      // Rotate kernel login session to bob (`suites.rs:672`), then dispatch `login_refresh`
      // (`suites.rs:677`) and IMMEDIATELY fire concurrent `mount_vfs_sys` (`suites.rs:678`).
      loginState.uid = 60002;
      loginState.gid = 60002;
      loginState.id = 'sid-bob';
      loginState.user = 'bob';
      loginState.generation = 2;

      const refreshP = h.rpc('login_refresh', {});
      await aliceStopStarted;
      const sysP = h.rpc('mount_vfs_sys', { calls: ['getcreds'] });
      await new Promise(r => setTimeout(r, 25));

      // While alice's stop RPC is in flight, alice's helper MUST STILL BE ALIVE!
      assert.equal(helperKilledMidRpc, false, 'E2E #3: concurrent mount_vfs_sys must NOT call session_end(sid-alice) mid-login_refresh');
      assert.ok(helperAlive.has(16), 'E2E #3: alice gui-session-helper pid 16 must stay alive until stopDesktopShellForOwner finishes');

      // Release alice's stop RPC -> both login_refresh AND mount_vfs_sys must complete without deadlock!
      releaseAliceStop();
      const [refreshRes, sysRes] = await Promise.all([refreshP, sysP]);
      assert.equal(refreshRes.session.id, 'sid-bob');
      assert.equal(sysRes[0].ok.uid, 60002);
      const tl = h.stats().timeline;
      assert.ok(tl.includes('ensure_user_session:sid-bob'), `E2E #3: bob user-session must start after login_refresh (${JSON.stringify(tl)})`);
      assert.ok(boundSockets.includes('bind:77:/run/user/60002/desktop-actions.sock'), `E2E #3: bob desktop-actions.sock must bind without deadlocking on loginRefreshTail (${JSON.stringify(boundSockets)})`);
      assert.ok(tl.includes('session_end:sid-alice'), 'E2E #3: sid-alice must still be cleanly ended after stop finishes');
      assert.ok(tl.includes('session_begin:sid-bob:60002'), 'E2E #3: sid-bob workspace must be created cleanly');
    } finally {
      releaseAliceStop?.();
      h.dispose();
    }
  }

  // 2b. LIVE E2E #3 pre-flight race: if `mount_vfs_sys` rotates `spaces` (`sid-alice -> sid-bob`)
  //     BEFORE `os:login-changed` triggers `login_refresh`, `beforeEndWorkspace` stops alice's
  //     desktop shell BEFORE `session_end('sid-alice')` reaps alice's helper, and the subsequent
  //     `login_refresh` still boots bob's user session + desktop shell cleanly!
  {
    const loginState = { uid: 60001, gid: 60001, id: 'sid-alice', user: 'alice', generation: 1 };
    const helperAlive = new Set([16]);
    const units = new Map([
      ['compositor.service', 'inactive'],
      ['graphical.target', 'inactive'],
      ['desktop-shell.service', 'inactive'],
    ]);
    let aliceStopRpcDone = false;
    let helperKilledBeforeStop = false;

    const h = await spawnR7Worker({
      useRealWorkspaces: true,
      loginState,
      sessionEndImpl: sid => {
        if (sid === 'sid-alice') {
          helperAlive.delete(16);
          if (!aliceStopRpcDone) helperKilledBeforeStop = true;
        }
      },
      getcredsProcImpl: async pid => {
        if (!helperAlive.has(pid)) throw { errno: 'ESRCH' };
        return { uid: 60001, gid: 60001 };
      },
      mountSocketOpImpl: async ({ pid, args }) => {
        if (pid === 16 && !helperAlive.has(16)) throw { errno: 'EBADF' };
        if (args.op === 'create') return { sockId: 81 };
        if (args.op === 'bind' || args.op === 'listen' || args.op === 'set_nonblock' || args.op === 'close') return {};
        if (args.op === 'accept') return { wouldBlock: true };
        if (args.op === 'connect') return { peerCred: { uid: 60001, gid: 60001, pid: 100 } };
        if (args.op === 'sendmsg') return { sent: Buffer.from(args.data, 'base64').length };
        if (args.op === 'recvmsg') {
          aliceStopRpcDone = true;
          units.set('desktop-shell.service', 'inactive');
          const payload = JSON.stringify({ status: 'unit', unit: { name: 'desktop-shell.service', state: 'inactive', enabled: true } }) + '\n';
          return { data: Buffer.from(payload, 'utf8').toString('base64') };
        }
        return {};
      },
      controlRpcImpl: async (isSystem, sid, req) => {
        if (!isSystem && sid === 'sid-alice' && req.op === 'stop') {
          throw { errno: 'EACCES', detail: 'session rotated to bob' };
        }
        if (req.op === 'start') {
          units.set(req.unit, 'active');
          if (req.unit === 'graphical.target') units.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: units.get(req.unit) ?? 'inactive', enabled: true } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      await h.rpc('mount_vfs_sys', { calls: ['getcreds'] });
      loginState.uid = 60002;
      loginState.gid = 60002;
      loginState.id = 'sid-bob';
      loginState.user = 'bob';
      loginState.generation = 2;

      // Call mount_vfs_sys FIRST (before login_refresh arrives) -> beforeEndWorkspace must stop alice cleanly!
      const sysRes = await h.rpc('mount_vfs_sys', { calls: ['getcreds'] });
      assert.equal(sysRes[0].ok.uid, 60002);
      assert.equal(helperKilledBeforeStop, false, 'E2E #3 pre-flight: alice desktop shell must stop before session_end(sid-alice)');
      assert.equal(aliceStopRpcDone, true);

      // Now login_refresh arrives -> must still launch bob's user-session & desktop shell cleanly!
      const refreshRes = await h.rpc('login_refresh', {});
      assert.equal(refreshRes.session.id, 'sid-bob');
      assert.ok(h.stats().timeline.includes('ensure_user_session:sid-bob'));
    } finally {
      h.dispose();
    }
  }

  // 3. R6-M22: `startAndWaitDesktopShell` MUST NOT override explicit unit disablement
  //    (`shellStatus.unit.enabled === false`) when starting non-root `graphical.target`.
  {
    const loginState = { uid: 60001, gid: 60001, id: 'sid-alice', user: 'alice', generation: 1 };
    const h = await spawnR7Worker({
      loginState,
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'start') return { status: 'ok' };
        if (req.op === 'stop') return { status: 'ok' };
        if (req.op === 'status') {
          if (isSystem && req.unit === 'compositor.service') {
            return { status: 'unit', unit: { name: req.unit, state: 'active', enabled: true } };
          }
          return { status: 'unit', unit: { name: req.unit, state: 'inactive', enabled: false } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await assert.rejects(
        h.rpc('gui_start_desktop', {}),
        err => err.errno === 'EACCES' && /disabled/i.test(err.message),
        'R6-M22: disabled desktop-shell.service must fail without explicit override start',
      );
      const explicitStarts = h.stats().rpcLog.filter(r => !r.isSystem && r.op === 'start' && r.unit === 'desktop-shell.service');
      assert.equal(explicitStarts.length, 0, 'R6-M22: MUST NOT send op=start for explicitly disabled desktop-shell.service');
    } finally {
      h.dispose();
    }
  }

  // 4. R6-M24: `sync_account` MUST reject `EBUSY` while `machine_reboot` is in flight.
  {
    let releaseClose;
    const closeGate = new Promise(resolve => { releaseClose = resolve; });
    let closeEntered;
    const closeStarted = new Promise(resolve => { closeEntered = resolve; });
    const h = await spawnR7Worker({
      closeCleanImpl: async () => {
        closeEntered();
        await closeGate;
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      const rebootP = h.rpc('machine_reboot', { boot: 'b-1' });
      await closeStarted;
      await assert.rejects(
        h.rpc('sync_account', { uid: 60001, gid: 60001 }),
        err => err.errno === 'EBUSY',
        'R6-M24: sync_account must reject EBUSY while machine_reboot is in flight',
      );
      assert.equal(h.stats().syncAccountCalls, 0, 'R6-M24: kernel.sync_account must not be invoked during reboot');
      releaseClose();
      await rebootP;
      const synced = await h.rpc('sync_account', { uid: 60001, gid: 60001 });
      assert.equal(synced.uid, 60001);
      assert.equal(h.stats().syncAccountCalls, 1);
    } finally {
      releaseClose?.();
      h.dispose();
    }
  }

  // 5. R6-M25, R6-L8 & R7-H1: `system_power_action` timeout while PID 1 teardown is still active
  //    MUST keep `pendingPowerAction` and `rootLifecycleInFlight` held until PID 1 finishes,
  //    MUST NOT emit any `unhandledRejection` from a floating `.finally()` promise, AND once PID 1
  //    finally exits cleanly MUST complete the reboot (headless remount OR `system-reboot` broadcast
  //    when desktop is attached) and release lifecycle locks!
  {
    const unhandled = [];
    const onUnhandled = reason => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    let finishPid1 = null;
    let pid1LaunchCount = 0;
    let triggerPowerTimeout = null;
    let failPowerRpc = false;
    const h = await spawnR7Worker({
      customSetTimeout: (fn, ms, activeTimers, ...a) => {
        if (ms === 20_000) {
          triggerPowerTimeout = () => fn(...a);
          return 999_001;
        }
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      powerControlRpcImpl: async () => {
        if (failPowerRpc) return { status: 'error', errno: 'EPERM', message: 'denied' };
        return { status: 'ok' };
      },
      pid1ExecImpl: async (_argv, opts) => {
        pid1LaunchCount += 1;
        const done = new Promise(resolve => { finishPid1 = resolve; });
        opts?.onJob?.({
          started: true,
          pids: [1],
          signal: () => finishPid1({ status: 0 }),
        });
        return done;
      },
    });
    try {
      // Wait briefly so launchLocalInit() marks localInitState = 'running' with live localInitJob.
      await new Promise(r => setTimeout(r, 20));
      assert.ok(typeof finishPid1 === 'function', 'PID 1 job must be running');
      assert.equal(pid1LaunchCount, 1);

      // 5a. R6-L8: Rejected power RPC emits ZERO unhandledRejection!
      failPowerRpc = true;
      await assert.rejects(
        h.rpc('system_power_action', { action: 'reboot' }),
        err => err.errno === 'EPERM',
      );
      await new Promise(r => setTimeout(r, 20));
      assert.equal(unhandled.length, 0, `R6-L8: rejected system_power_action must emit 0 unhandledRejection, got ${unhandled.length}`);

      // 5b. R6-M25 + R6-L8 + R7-H1 (headless): Accepted power RPC times out while PID 1 teardown is still active!
      failPowerRpc = false;
      const powerP = h.rpc('system_power_action', { action: 'reboot' });
      await new Promise(r => setTimeout(r, 20));
      assert.ok(typeof triggerPowerTimeout === 'function', 'power timeout timer must be armed');
      triggerPowerTimeout();
      await assert.rejects(powerP, err => err.errno === 'ETIMEDOUT');
      await new Promise(r => setTimeout(r, 20));
      assert.equal(unhandled.length, 0, `R6-L8: timed-out system_power_action must emit 0 unhandledRejection, got ${unhandled.length}`);

      // While PID 1 is STILL shutting down after timeout, conflicting lifecycle calls MUST reject EBUSY!
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R6-M25: machine_reboot must reject EBUSY while PID 1 teardown is still active after timeout',
      );
      await assert.rejects(
        h.rpc('close_clean_root', {}),
        err => err.errno === 'EBUSY',
        'R6-M25: close_clean_root must reject EBUSY while PID 1 teardown is still active after timeout',
      );
      await assert.rejects(
        h.rpc('sync_account', { uid: 60001, gid: 60001 }),
        err => err.errno === 'EBUSY',
        'R6-M25/M24: sync_account must reject EBUSY while PID 1 teardown is still active after timeout',
      );
      await assert.rejects(
        h.rpc('system_power_action', { action: 'reboot' }),
        err => err.errno === 'EBUSY',
        'R6-M25: repeated system_power_action must reject EBUSY while timed-out PID 1 teardown is active',
      );

      // Now finish PID 1 cleanly -> R7-H1 headless slow reboot MUST complete remount/reboot,
      // rotate boot `b-1 -> b-2`, relaunch PID 1, AND release lifecycle locks!
      finishPid1({ status: 0 });
      await new Promise(r => setTimeout(r, 40));
      const postHeadlessStats = h.stats();
      assert.equal(
        postHeadlessStats.currentBoot,
        'b-2',
        `R7-H1: slow headless reboot must complete remount and rotate boot (${JSON.stringify(postHeadlessStats.timeline)})`,
      );
      assert.equal(postHeadlessStats.rebootActionCalls, 1, 'R7-H1: slow headless reboot must invoke machine_init_action(reboot)');
      assert.ok(
        postHeadlessStats.timeline.includes('init_reboot:b-1')
          && postHeadlessStats.timeline.includes('login_reset')
          && postHeadlessStats.timeline.includes('boot_vfs')
          && postHeadlessStats.timeline.filter(x => x === 'boot_cowfs_root').length >= 2,
        `R7-H1: slow headless reboot must remount root and reset login (${JSON.stringify(postHeadlessStats.timeline)})`,
      );
      assert.equal(pid1LaunchCount, 2, 'R7-H1: slow headless reboot must relaunch PID 1 after remount');
      const postClose = await h.rpc('close_clean_root', {});
      assert.equal(postClose.closed, true, 'R6-M25/R7-H1: lifecycle locks must release cleanly once slow headless reboot completes');
      assert.equal(unhandled.length, 0, 'R6-L8: zero unhandledRejection across full power-action timeout lifecycle');
    } finally {
      process.off('unhandledRejection', onUnhandled);
      finishPid1?.({ status: 0 });
      h.dispose();
    }
  }

  // 5c. R7-H1 (desktopAttached): After POWER_ACTION_TIMEOUT_MS expires and PID 1 later exits cleanly
  //     with `desktopAttached === true`, `launchLocalInit()` MUST broadcast `system-reboot` (preserving
  //     `bootMenu`) AND release lifecycle locks; fast-path (`!timedOut`) MUST still resolve directly
  //     without broadcasting `system-reboot`.
  {
    const unhandled = [];
    const onUnhandled = reason => unhandled.push(reason);
    process.on('unhandledRejection', onUnhandled);
    let finishPid1 = null;
    let triggerPowerTimeout = null;
    const h = await spawnR7Worker({
      mountSocketOpImpl: async ({ args }) => {
        if (args.op === 'create') return { sockId: 82 };
        if (args.op === 'accept') return { wouldBlock: true };
        return {};
      },
      customSetTimeout: (fn, ms, activeTimers, ...a) => {
        if (ms === 20_000) {
          triggerPowerTimeout = () => fn(...a);
          return 999_002;
        }
        const t = setTimeout(() => {
          activeTimers.delete(t);
          fn(...a);
        }, ms);
        t.unref?.();
        activeTimers.add(t);
        return t;
      },
      pid1ExecImpl: async (_argv, opts) => {
        const done = new Promise(resolve => { finishPid1 = resolve; });
        opts?.onJob?.({
          started: true,
          pids: [1],
          signal: () => finishPid1({ status: 0 }),
        });
        return done;
      },
    });
    try {
      await new Promise(r => setTimeout(r, 20));
      await h.rpc('gui_start_desktop', {});

      const powerP = h.rpc('system_power_action', { action: 'reboot', bootMenu: true });
      await new Promise(r => setTimeout(r, 20));
      assert.ok(typeof triggerPowerTimeout === 'function', 'power timeout timer must be armed');
      triggerPowerTimeout();
      await assert.rejects(powerP, err => err.errno === 'ETIMEDOUT');

      // Lifecycle locks stay held while PID 1 is still shutting down.
      await assert.rejects(h.rpc('close_clean_root', {}), err => err.errno === 'EBUSY');
      await assert.rejects(h.rpc('sync_account', { uid: 60001, gid: 60001 }), err => err.errno === 'EBUSY');

      // PID 1 finally finishes cleanly -> MUST broadcast `system-reboot` with `bootMenu: true` and release locks!
      finishPid1({ status: 0 });
      await new Promise(r => setTimeout(r, 30));
      const rebootEvents = h.stats().events.filter(ev => ev.event === 'system-reboot');
      assert.equal(rebootEvents.length, 1, `R7-H1: desktopAttached slow reboot must broadcast system-reboot (${JSON.stringify(h.stats().events)})`);
      assert.equal(rebootEvents[0].value?.clean, true);
      assert.equal(rebootEvents[0].value?.bootMenu, true);
      assert.equal(h.stats().rebootActionCalls, 0, 'R7-H1: desktopAttached path reloads tab via system-reboot instead of headless remount');
      const postClose = await h.rpc('close_clean_root', {});
      assert.equal(postClose.closed, true, 'R7-H1: lifecycle locks must release after broadcasting system-reboot');
      const postSync = await h.rpc('sync_account', { uid: 60001, gid: 60001 });
      assert.equal(postSync.uid, 60001, 'R7-H1: sync_account must succeed after lifecycle locks release');
      assert.equal(unhandled.length, 0);
    } finally {
      process.off('unhandledRejection', onUnhandled);
      finishPid1?.({ status: 0 });
      h.dispose();
    }
  }

  // 5d. R7-H1 fast-path preservation: When PID 1 exits cleanly BEFORE POWER_ACTION_TIMEOUT_MS,
  //     `system_power_action` resolves directly, releases locks, and does NOT double-broadcast `system-reboot`.
  {
    let finishPid1 = null;
    const h = await spawnR7Worker({
      mountSocketOpImpl: async ({ args }) => {
        if (args.op === 'create') return { sockId: 83 };
        if (args.op === 'accept') return { wouldBlock: true };
        return {};
      },
      pid1ExecImpl: async (_argv, opts) => {
        const done = new Promise(resolve => { finishPid1 = resolve; });
        opts?.onJob?.({
          started: true,
          pids: [1],
          signal: () => finishPid1({ status: 0 }),
        });
        return done;
      },
    });
    try {
      await new Promise(r => setTimeout(r, 20));
      await h.rpc('gui_start_desktop', {});

      const powerP = h.rpc('system_power_action', { action: 'reboot', bootMenu: false });
      await new Promise(r => setTimeout(r, 20));
      finishPid1({ status: 0 });
      const res = await powerP;
      assert.equal(res.ok, true);
      assert.equal(res.action, 'reboot');
      assert.equal(res.clean, true);
      assert.equal(res.bootMenu, false);
      const rebootEvents = h.stats().events.filter(ev => ev.event === 'system-reboot');
      assert.equal(rebootEvents.length, 0, 'R7-H1 fast-path: non-timedOut reboot must not double-broadcast system-reboot');
      assert.equal(h.stats().rebootActionCalls, 0);
      const postClose = await h.rpc('close_clean_root', {});
      assert.equal(postClose.closed, true, 'R7-H1 fast-path: lifecycle locks must release cleanly');
    } finally {
      finishPid1?.({ status: 0 });
      h.dispose();
    }
  }
});
