// BootProfile IDB v2, Stage 0 modals, soft-reboot cutover, retry budgets, and Phase 4 R4/R5 teardown/reboot tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import { sign, webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import vm from 'node:vm';
import { createOfflineInstaller } from '../web/kernel/offline-installer.js';
import { readClientKernelSource } from './support/client-kernel-source.mjs';
import {
  BOOT_PROFILE_DB_VERSION,
  BOOT_PROFILE_STORE,
  BOOT_STATE_STORE,
  SECURITY_STATE_STORE,
  createBootProfileStore,
  defaultBootProfile,
  defaultBootState,
  defaultSecurityState,
  mergeSecurityStateMonotonic,
} from '../web/kernel/boot-profile.js';
import {
  STAGE0_FACTORY_RESET_CONFIRM,
  formatBootAttemptBadge,
  isFactoryResetConfirmValid,
} from '../web/stage0-menu.js';
import {
  ROOT,
  PQC_JS_BYTES,
  PQC_WASM_BYTES,
  pqc,
  loadEsbuild,
  sha384,
  createMockWebLocks,
} from './support/release-fixtures.mjs';

test('Phase 4 (#135): root-only BootProfile defaults, homed username validation, and Amutable legacy /etc reset contract', async () => {
  const {
    validateBootProfile,
    isValidHomedUsername,
    isValidDefaultUser,
  } = await import('../web/kernel/boot-profile.js');

  const def = defaultBootProfile();
  assert.equal(def.default_user, 'root');
  assert.equal(validateBootProfile({ version: 1, root: 'ephemeral' }).default_user, 'root');

  for (const good of ['root', 'alice', 'bob_1-test', 'a', 'z'.repeat(32)]) {
    assert.equal(isValidDefaultUser(good), true, `expected valid default_user '${good}'`);
    assert.equal(validateBootProfile({ version: 1, root: 'ephemeral', default_user: good }).default_user, good);
  }
  assert.equal(isValidHomedUsername('root'), false, 'root is reserved for homed');
  assert.equal(isValidHomedUsername('alice'), true);

  for (const reserved of [
    'nobody', 'exportd', 'wheel', 'nogroup', 'guest',
    'admin', 'administrator', 'system', 'sysadmin', 'operator',
    'official', 'support', 'security',
    'daemon', 'bin', 'sys', 'sync', 'mail', 'www-data', 'sshd',
    'root-alt', 'guest-1', 'systemd-homed',
  ]) {
    assert.equal(isValidDefaultUser(reserved), false, `reserved name '${reserved}' must be rejected`);
    assert.throws(() => validateBootProfile({ version: 1, root: 'ephemeral', default_user: reserved }), /Invalid default_user/);
  }
  for (const bad of ['', 'Alice', '0bob', '-bob', '_bob', 'a'.repeat(33), 'bad:name', 'a/b', 'alice\n']) {
    assert.equal(isValidDefaultUser(bad), false, `malformed name ${JSON.stringify(bad)} must be rejected`);
    assert.throws(() => validateBootProfile({ version: 1, root: 'ephemeral', default_user: bad }), /Invalid default_user/);
  }

  // Verify web host & Stage 0 legacy mutable /etc reset guidance uses safe APIs (no window.confirm).
  const clientSrc = await readClientKernelSource(ROOT);
  assert.ok(clientSrc.includes('amutable_legacy_etc_reset_required'));
  assert.ok(clientSrc.includes('stage0_reset_legacy_root'));
  assert.ok(clientSrc.includes('boot_reset_root_volume'));
  assert.ok(clientSrc.includes('workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid ?? 0') || clientSrc.includes('workspace?.identity?.uid ?? login?.current()?.session?.uid ?? 0'));
  assert.ok(!clientSrc.includes('workspace?.identity?.uid ?? login?.current()?.session?.uid ?? 1000') && !clientSrc.includes('workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid ?? 1000'));

  const stage0Src = await readFile(join(ROOT, 'web/stage0-menu.js'), 'utf8');
  assert.ok(stage0Src.includes('amutable_legacy_etc_reset_required'));
  assert.ok(stage0Src.includes('data-stage0-reset-legacy-root'));
  assert.ok(stage0Src.includes('stage0_reset_legacy_root'));
  assert.ok(!stage0Src.includes('window.confirm'));

  const consoleWinSrc = await readFile(join(ROOT, 'web/console-window.js'), 'utf8');
  assert.ok(consoleWinSrc.includes('amutable_legacy_etc_reset_required'));
  assert.ok(consoleWinSrc.includes('reset_legacy_root_volume'));
  assert.ok(!consoleWinSrc.includes('innerHTML'));
  assert.ok(!consoleWinSrc.includes('window.confirm'));
});

test('Phase 4 R4 (R3-H11, R3-H14, machine_reboot deadlock): fail-closed desktop-shell teardown, unclean close_clean_root, and non-deadlocking Stage 1 reboot', async () => {
  const esbuildMod = await loadEsbuild();
  const realJsSha = sha384(PQC_JS_BYTES);
  const realWasmSha = sha384(PQC_WASM_BYTES);
  const clientSrc = await readClientKernelSource(ROOT);
  const bundled = await esbuildMod.build({
    absWorkingDir: ROOT,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    minify: false,
    define: {
      __OS_BUILD_ASSET_SIZES__: JSON.stringify({}),
      __OS_CLIENT_KERNEL_JS_V__: JSON.stringify(''),
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_EXECUTOR_HOST_V__: JSON.stringify(''),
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

  async function spawnClientWorker({
    closeCleanImpl,
    rebootBootStage = 'stage2',
    onStage1Exec = null,
    controlRpcImpl = null,
    localSwitchImpl = null,
    lockStatusUid = () => 0,
    loginState = { uid: 0, gid: 0, id: 'sid-0', user: 'root', generation: 1 },
    crossOriginIsolated = true,
  } = {}) {
    let vmJsonParse;
    let bootVfsCalls = 0;
    let bootCowfsCalls = 0;
    let localSwitchCalls = 0;
    let loginResetCalls = 0;
    let stage2AfterSwitch = false;
    const rpcLog = [];

    class MockKernel {
      set_trust() {}
      set_allow_unsigned_oci_dev() {}
      async boot_vfs() { bootVfsCalls += 1; return JSON.stringify({ ok: true }); }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root() {
        bootCowfsCalls += 1;
        const stage = bootCowfsCalls === 1 ? 'stage2' : rebootBootStage;
        return JSON.stringify({ stage, mounted_root: { volume_uuid: 'v-r4' } });
      }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() {
        return JSON.stringify({ stage: stage2AfterSwitch || bootCowfsCalls <= 1 ? 'stage2' : rebootBootStage });
      }
      authorize_machine_reboot() {}
      async machine_init_action(reqJson) {
        const req = JSON.parse(reqJson);
        return JSON.stringify({ boot: req.op === 'reboot' ? 'b-2' : 'b-1', services: [] });
      }
      async close_clean_root() {
        if (closeCleanImpl) return closeCleanImpl();
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      }
      async login_session_action() { return JSON.stringify({ sessions: [] }); }
      workspace_credentials() { return JSON.stringify({ uid: loginState.uid, gid: loginState.gid }); }
      cloud_status() { return JSON.stringify({ signed_in: false }); }
      async gui_local_lock_status() { return { uid: lockStatusUid(), username: lockStatusUid() === 0 ? 'root' : 'alice' }; }
      async gui_local_switch_user(username, password) {
        localSwitchCalls += 1;
        if (localSwitchImpl) return localSwitchImpl(username, password);
        return { username, uid: username === 'root' ? 0 : 60001, gid: username === 'root' ? 0 : 60001, home: username === 'root' ? '/root' : '/home/alice' };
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
      async reexec() {
        stage2AfterSwitch = true;
        return JSON.stringify({ pid: 1, path: '/usr/bin/init' });
      }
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
      crossOriginIsolated,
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
          return {
            async resetMountHost() {},
            async reconcile() {},
            async currentWorkspace() {
              return { id: loginState.id, identity: { uid: loginState.uid, gid: loginState.gid, user: loginState.user } };
            },
            mountSocketOp: async req => (mountSocketOpImpl ? mountSocketOpImpl(req) : {}),
            async exec(argv, opts) {
              const firstBin = Array.isArray(argv?.[0]) ? argv[0][0] : argv?.[0];
              if (firstBin === '/init' && onStage1Exec) {
                return onStage1Exec(opts, sandbox.kernelRequest);
              }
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
      stats: () => ({ bootVfsCalls, bootCowfsCalls, localSwitchCalls, loginResetCalls, rpcLog }),
    };
  }

  // 1. R3-H14: machine_reboot MUST propagate close_clean_root() rejection without remounting.
  {
    const h = await spawnClientWorker({
      closeCleanImpl: async () => { throw new Error('ENOSPC flushing root'); },
    });
    try {
      const before = h.stats();
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => /clean root close failed/.test(err.message),
        'R3-H14: close_clean_root rejection must fail machine_reboot',
      );
      const after = h.stats();
      assert.equal(after.bootVfsCalls, before.bootVfsCalls, 'R3-H14: must not remount VFS after close_clean_root failure');
      assert.equal(after.bootCowfsCalls, before.bootCowfsCalls, 'R3-H14: must not remount root CowFS after close_clean_root failure');
    } finally {
      h.dispose();
    }
  }

  // 2. R3-H14: machine_reboot MUST reject `{ shutdown: { clean: false } }` without remounting.
  {
    const h = await spawnClientWorker({
      closeCleanImpl: async () => JSON.stringify({ closed: true, clean: false, shutdown: { clean: false, mode: 'reboot' } }),
    });
    try {
      const before = h.stats();
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EIO' && /unclean shutdown/.test(err.message),
        'R3-H14: unclean shutdown marker must fail machine_reboot',
      );
      const after = h.stats();
      assert.equal(after.bootVfsCalls, before.bootVfsCalls, 'R3-H14: must not remount VFS after unclean shutdown marker');
      assert.equal(after.bootCowfsCalls, before.bootCowfsCalls, 'R3-H14: must not remount root CowFS after unclean shutdown marker');
    } finally {
      h.dispose();
    }
  }

  // 3. svc-lifecycle-policies regression: Stage 1 reboot invoking serialized `reexec` via
  //    `kernelRequest` MUST NOT deadlock on `serially` queue!
  {
    assert.ok(clientSrc.includes("'system_power_action', 'machine_reboot'"), 'machine_reboot must be in isConcurrentCall');
    let stage1ReexecRan = false;
    const h = await spawnClientWorker({
      rebootBootStage: 'stage1',
      onStage1Exec: async (_opts, kernelRequest) => {
        // Call a `serially`-queued RPC (`reexec`) from inside Stage 1 boot during `machine_reboot`.
        await kernelRequest('reexec', { pid: 1, path: '/usr/bin/init', argv: ['/usr/bin/init'] });
        stage1ReexecRan = true;
        return new Promise(() => {}); // PID 1 keeps running after switch_root handoff
      },
    });
    let timer;
    try {
      const res = await Promise.race([
        h.rpc('machine_reboot', { boot: 'b-1' }),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new Error('machine_reboot deadlocked!')), 3000);
          timer.unref?.();
        }),
      ]);
      assert.equal(stage1ReexecRan, true, 'Stage 1 reexec must run without serially deadlock during machine_reboot');
      assert.equal(res.boot, 'b-2');
    } finally {
      clearTimeout(timer);
      h.dispose();
    }
  }

  // 4. R3-H11: gui_greeter_switch_user MUST NOT swallow stopDesktopShellForOwner failures
  //    or proceed calling gui_local_switch_user while prior shell may still be running.
  {
    const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
    let failStop = false;
    let failNextStart = false;
    const unitStates = new Map();
    const h = await spawnClientWorker({
      loginState,
      lockStatusUid: () => loginState.uid,
      controlRpcImpl: async (_isSystem, _sid, req) => {
        if (req.op === 'stop') {
          if (failStop) {
            return { status: 'error', errno: 'EPERM', message: 'stop desktop-shell denied' };
          }
          unitStates.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'start' && req.unit === 'graphical.target' && failNextStart) {
          return { status: 'error', errno: 'EIO', message: 'new desktop-shell failed to start' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          unitStates.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            unitStates.set(_isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: unitStates.get(req.unit) ?? 'active' } };
        }
        return { status: 'ok' };
      },
      localSwitchImpl: async username => {
        loginState.uid = username === 'root' ? 0 : 60001;
        loginState.gid = loginState.uid;
        loginState.id = `sid-${username}`;
        loginState.user = username;
        loginState.generation += 1;
        return { username, uid: loginState.uid, gid: loginState.gid, home: username === 'root' ? '/root' : '/home/alice' };
      },
    });
    await h.rpc('gui_start_desktop', {});

    failStop = true;
    await assert.rejects(
      h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
      err => err.errno === 'EPERM',
      'R3-H11: gui_greeter_switch_user must propagate stopDesktopShellForOwner error',
    );
    assert.equal(h.stats().localSwitchCalls, 0, 'R3-H11: must not call gui_local_switch_user when outgoing shell stop fails');

    // Also test login_refresh when outgoing shell stop fails!
    loginState.uid = 60001;
    loginState.gid = 60001;
    loginState.id = 'sid-alice';
    loginState.user = 'alice';
    const resetsBefore = h.stats().loginResetCalls;
    await assert.rejects(
      h.rpc('login_refresh', {}),
      err => err.errno === 'EPERM',
      'R3-H11: login_refresh must propagate stopDesktopShellForOwner error',
    );
    assert.equal(h.stats().loginResetCalls, resetsBefore, 'R3-H11: login_refresh must not call login.reset() after stop failure');

    // Now allow stop, but fail starting alice's new shell -> activeDesktopShell must NOT be
    // updated to alice (subsequent switch back to root must not fail trying to stop non-existent alice shell).
    loginState.uid = 0;
    loginState.gid = 0;
    loginState.id = 'sid-root';
    loginState.user = 'root';
    failStop = false;
    failNextStart = true;
    await assert.rejects(
      h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
      err => err.errno === 'EIO',
      'R3-H11: start failure must propagate and not silently update activeDesktopShell',
    );
    // Outgoing shell for alice never became active, so even with failStop=true switching back to root
    // does not attempt to stop a non-existent shell!
    failStop = true;
    failNextStart = false;
    const switchedBack = await h.rpc('gui_greeter_switch_user', { username: 'root', password: '' });
    assert.equal(switchedBack.uid, 0);
    h.dispose();
  }
});

test('Phase 4 R5 (R4-H10, R4-M18, R4-M19, E2E #7): activeDesktopShell recovery, reboot EBUSY & retry auth, and compat-bridge transient retry', async () => {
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
      __OS_BUILD_ASSET_SIZES__: JSON.stringify({}),
      __OS_CLIENT_KERNEL_JS_V__: JSON.stringify(''),
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_EXECUTOR_HOST_V__: JSON.stringify(''),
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

  async function spawnR5Worker({
    closeCleanImpl,
    controlRpcImpl = null,
    localSwitchImpl = null,
    lockStatusImpl = null,
    mountSocketOpImpl = null,
    loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 },
    initialBoot = 'b-1',
  } = {}) {
    let vmJsonParse;
    let currentBoot = initialBoot;
    let bootSeq = 1;
    let rebootActionCalls = 0;
    let loginResetCalls = 0;
    const rpcLog = [];

    class MockKernel {
      set_trust() {}
      set_allow_unsigned_oci_dev() {}
      async boot_vfs() { return JSON.stringify({ ok: true }); }
      async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
      async boot_cowfs_root() { return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-r5' } }); }
      async init() { return JSON.stringify({ ok: true }); }
      boot_status() { return JSON.stringify({ stage: 'stage2' }); }
      authorize_machine_reboot(boot) {
        if (!boot || boot !== currentBoot) {
          throw { errno: 'ESTALE', detail: `machine boot generation mismatch: got ${boot}, expected ${currentBoot}` };
        }
      }
      async machine_init_action(reqJson) {
        const req = JSON.parse(reqJson);
        if (req.op === 'reboot') {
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
        if (localSwitchImpl) return localSwitchImpl(username, password);
        loginState.uid = username === 'root' ? 0 : 60001;
        loginState.gid = loginState.uid;
        loginState.id = `sid-${username}`;
        loginState.user = username;
        loginState.generation += 1;
        return { username, uid: loginState.uid, gid: loginState.gid, home: username === 'root' ? '/root' : '/home/alice' };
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
          return {
            async resetMountHost() {},
            async reconcile() {},
            async currentWorkspace() {
              return { id: loginState.id, identity: { uid: loginState.uid, gid: loginState.gid, user: loginState.user } };
            },
            mountSocketOp: async req => (mountSocketOpImpl ? mountSocketOpImpl(req) : {}),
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
      stats: () => ({ currentBoot, rebootActionCalls, loginResetCalls, rpcLog }),
    };
  }

  // 1. R4-H10 (gui_greeter_switch_user): When `start` succeeds and `waitUnitActive` fails,
  //    if compensating `stopDesktopShellForOwner` FAILS (`{ status: 'error' }`), `activeDesktopShell`
  //    MUST stay pointing at the running owner so subsequent switches never skip teardown!
  {
    const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
    let failAliceWait = false;
    let failAliceStop = false;
    const unitStates = new Map();
    const h = await spawnR5Worker({
      loginState,
      mountSocketOpImpl: async () => {
        if (failAliceStop) throw { errno: 'EPERM', detail: 'fallback helper stop denied' };
        return {};
      },
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'stop') {
          if (!isSystem && req.unit === 'desktop-shell.service' && failAliceStop) {
            return { status: 'error', errno: 'EPERM', message: 'cannot stop alice desktop-shell' };
          }
          unitStates.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          unitStates.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            unitStates.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status' && !isSystem && req.unit === 'desktop-shell.service' && failAliceWait) {
          return { status: 'unit', unit: { name: req.unit, state: 'failed', last_error: 'alice shell wait failed' } };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: unitStates.get(req.unit) ?? 'active' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      failAliceWait = true;
      failAliceStop = true;
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
        err => err.errno === 'EIO' && /alice shell wait failed/.test(err.message),
        'R4-H10: waitUnitActive failure must propagate',
      );
      // Because compensating stop for alice failed, activeDesktopShell MUST still track alice!
      // A subsequent switch back to root MUST attempt to stop alice's shell and reject EPERM!
      failAliceWait = false;
      const stopsBeforeSwitch = h.stats().rpcLog.filter(r => r.op === 'stop' && r.unit === 'desktop-shell.service').length;
      assert.equal(stopsBeforeSwitch, 1, 'R4-H10: compensating stop must run via gui_service_control_rpc');
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'root', password: '' }),
        err => err.errno === 'EPERM',
        'R4-H10: subsequent switch must not skip teardown when compensating stop failed',
      );
      const stopsAfterSwitch = h.stats().rpcLog.filter(r => r.op === 'stop' && r.unit === 'desktop-shell.service').length;
      assert.equal(stopsAfterSwitch, 2, 'R4-H10: subsequent switch must retry stopping tracked alice shell');
      // Once stopping alice's shell succeeds, switching back to root succeeds cleanly.
      failAliceStop = false;
      const back = await h.rpc('gui_greeter_switch_user', { username: 'root', password: '' });
      assert.equal(back.uid, 0);

      // Conversely, when waitUnitActive fails AND compensating stop SUCCEEDS, activeDesktopShell
      // becomes null so switching back to root does NOT fail even if stop is later denied.
      failAliceWait = true;
      failAliceStop = false;
      await assert.rejects(
        h.rpc('gui_greeter_switch_user', { username: 'alice', password: 'pw' }),
        err => err.errno === 'EIO',
      );
      failAliceWait = false;
      failAliceStop = true;
      const backAfterCleanStop = await h.rpc('gui_greeter_switch_user', { username: 'root', password: '' });
      assert.equal(backAfterCleanStop.uid, 0);
    } finally {
      h.dispose();
    }
  }

  // 2. R4-H10 (restore-wait failure in gui_greeter_switch_user): When `gui_local_switch_user`
  //    rejects and restore `start` succeeds while restore `waitUnitActive` + compensating stop fail,
  //    `activeDesktopShell` MUST preserve the restored owner (root) so next switch tears it down!
  {
    let failAuth = false;
    let failRootWait = false;
    let rootStops = 0;
    const unitStates2 = new Map();
    const h2 = await spawnR5Worker({
      loginState: { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 },
      localSwitchImpl: async username => {
        if (failAuth) throw { errno: 'EACCES', detail: 'bad password' };
        return { username, uid: 60001, gid: 60001, home: '/home/alice' };
      },
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'stop' && isSystem && req.unit === 'desktop-shell-root.service') {
          rootStops += 1;
          if (rootStops >= 2) {
            return { status: 'error', errno: 'EPERM', message: 'cannot stop restored root shell' };
          }
          unitStates2.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'stop') {
          unitStates2.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          unitStates2.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            unitStates2.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status' && isSystem && req.unit === 'desktop-shell-root.service' && failRootWait) {
          return { status: 'unit', unit: { name: req.unit, state: 'failed', last_error: 'restore wait failed' } };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: unitStates2.get(req.unit) ?? 'active' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h2.rpc('gui_start_desktop', {});
      failAuth = true;
      failRootWait = true;
      await assert.rejects(
        h2.rpc('gui_greeter_switch_user', { username: 'alice', password: 'wrong' }),
        err => err.errno === 'EACCES',
      );
      assert.equal(rootStops, 2, 'R4-H10: pre-switch stop + compensating restore stop must both execute');
      // Next switch with valid credentials MUST still see root tracked and fail on stop #3 (EPERM)!
      failAuth = false;
      failRootWait = false;
      await assert.rejects(
        h2.rpc('gui_greeter_switch_user', { username: 'alice', password: 'correct' }),
        err => err.errno === 'EPERM',
        'R4-H10: restored root shell must remain tracked after failed restore-wait + failed compensating stop',
      );
      assert.equal(rootStops, 3);
    } finally {
      h2.dispose();
    }
  }

  // 3. R4-H10 (`login_refresh` gui_local_lock_status error handling before login.reset() +
  //    waitUnitActive failure preserving activeDesktopShell):
  {
    const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
    let failLockStatus = false;
    let failAliceWait = false;
    let failAliceStop = false;
    const unitStates3 = new Map();
    const h = await spawnR5Worker({
      loginState,
      mountSocketOpImpl: async () => {
        if (failAliceStop) throw { errno: 'EPERM', detail: 'fallback helper stop denied' };
        return {};
      },
      lockStatusImpl: async () => {
        if (failLockStatus) throw { errno: 'EIO', detail: 'passwd read error' };
        return { uid: loginState.uid, username: loginState.user };
      },
      controlRpcImpl: async (isSystem, _sid, req) => {
        if (req.op === 'stop') {
          if (!isSystem && req.unit === 'desktop-shell.service' && failAliceStop) {
            return { status: 'error', errno: 'EPERM', message: 'stop alice denied' };
          }
          unitStates3.set(req.unit, 'inactive');
          return { status: 'ok' };
        }
        if (req.op === 'start' || req.op === 'restart') {
          unitStates3.set(req.unit, 'active');
          if (req.unit === 'graphical.target') {
            unitStates3.set(isSystem ? 'compositor.service' : 'desktop-shell.service', 'active');
          }
          return { status: 'ok' };
        }
        if (req.op === 'status' && !isSystem && req.unit === 'desktop-shell.service' && failAliceWait) {
          return { status: 'unit', unit: { name: req.unit, state: 'failed', last_error: 'alice refresh wait failed' } };
        }
        if (req.op === 'status') {
          return { status: 'unit', unit: { name: req.unit, state: unitStates3.get(req.unit) ?? 'active' } };
        }
        return { status: 'ok' };
      },
    });
    try {
      await h.rpc('gui_start_desktop', {});
      failLockStatus = true;
      const resetsBefore = h.stats().loginResetCalls;
      await assert.rejects(
        h.rpc('login_refresh', {}),
        err => err.errno === 'EIO',
        'R4-H10: login_refresh must propagate gui_local_lock_status error',
      );
      assert.equal(h.stats().loginResetCalls, resetsBefore, 'R4-H10: login.reset() must NOT run if gui_local_lock_status fails');

      // Now allow lock status (account switched to alice), fail alice wait + compensating stop ->
      // activeDesktopShell must retain alice so a subsequent refresh back to root tries to stop alice!
      failLockStatus = false;
      loginState.uid = 60001;
      loginState.gid = 60001;
      loginState.id = 'sid-alice';
      loginState.user = 'alice';
      failAliceWait = true;
      failAliceStop = true;
      await assert.rejects(
        h.rpc('login_refresh', {}),
        err => err.errno === 'EIO' && /alice refresh wait failed/.test(err.message),
      );
      loginState.uid = 0;
      loginState.gid = 0;
      loginState.id = 'sid-root-2';
      loginState.user = 'root';
      failAliceWait = false;
      await assert.rejects(
        h.rpc('login_refresh', {}),
        err => err.errno === 'EPERM',
        'R4-H10: login_refresh must keep alice tracked when compensating stop fails',
      );
    } finally {
      h.dispose();
    }
  }

  // 4. R4-M18: Concurrent `close_clean_root`, `boot_cowfs_root`, `system_power_action`, and
  //    second `machine_reboot` MUST reject with `EBUSY` while `machineRebootInFlight` is true!
  {
    let releaseClose;
    const closeGate = new Promise(resolve => { releaseClose = resolve; });
    let closeStarted;
    const closeEntered = new Promise(resolve => { closeStarted = resolve; });
    let gateUsed = false;
    const h = await spawnR5Worker({
      closeCleanImpl: async () => {
        if (!gateUsed) {
          gateUsed = true;
          closeStarted();
          await closeGate;
        }
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      const rebootP = h.rpc('machine_reboot', { boot: 'b-1' });
      await closeEntered;
      await assert.rejects(h.rpc('close_clean_root', {}), err => err.errno === 'EBUSY', 'R4-M18: close_clean_root must reject EBUSY mid-reboot');
      await assert.rejects(h.rpc('boot_cowfs_root', {}), err => err.errno === 'EBUSY', 'R4-M18: boot_cowfs_root must reject EBUSY mid-reboot');
      await assert.rejects(
        h.rpc('system_power_action', { action: 'reboot' }),
        err => err.errno === 'EBUSY',
        'R4-M18: system_power_action must reject EBUSY mid-reboot',
      );
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EBUSY',
        'R4-M18: concurrent machine_reboot must reject EBUSY',
      );
      releaseClose();
      const rebootRes = await rebootP;
      assert.equal(rebootRes.boot, 'b-2');
      // After reboot completes, close_clean_root succeeds again.
      const closedAfter = await h.rpc('close_clean_root', {});
      assert.equal(closedAfter.closed, true);
    } finally {
      releaseClose?.();
      h.dispose();
    }
  }

  // 5. R4-M19: `machine_reboot` MUST NOT rotate boot/login identity before `close_clean_root()`
  //    succeeds, so retrying with the original `args.boot` succeeds after a transient close failure!
  {
    let attempt = 0;
    const h = await spawnR5Worker({
      closeCleanImpl: async () => {
        attempt += 1;
        if (attempt === 1) throw { errno: 'EIO', detail: 'transient close failure' };
        if (attempt === 2) return JSON.stringify({ closed: false, clean: true, pruned: false });
        return JSON.stringify({ closed: true, clean: true, shutdown: { clean: true, mode: 'reboot' } });
      },
    });
    try {
      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => /clean root close failed/.test(err.message),
      );
      assert.equal(h.stats().rebootActionCalls, 0, 'R4-M19: must not call machine_init_action(reboot) when close_clean_root rejects');
      assert.equal(h.stats().currentBoot, 'b-1', 'R4-M19: boot ID must remain b-1 for retry authorization');

      await assert.rejects(
        h.rpc('machine_reboot', { boot: 'b-1' }),
        err => err.errno === 'EIO' && /unclean shutdown/.test(err.message),
      );
      assert.equal(h.stats().rebootActionCalls, 0, 'R4-M19: must not rotate boot ID when close_clean_root returns closed:false');
      assert.equal(h.stats().currentBoot, 'b-1');

      // Third attempt succeeds with the original `b-1` boot token!
      const ok = await h.rpc('machine_reboot', { boot: 'b-1' });
      assert.equal(ok.boot, 'b-2');
      assert.equal(h.stats().rebootActionCalls, 1);
      assert.equal(h.stats().currentBoot, 'b-2');
    } finally {
      h.dispose();
    }
  }

  // 6. E2E #7: `waitUnitActive` in `client.js` recovers from transient ECONNRESET / ENOENT,
  //    and `compat-bridge.js` retries `bootDesktopSession(false)` on transient ECONNRESET / ENOENT / EAGAIN.
  {
    let statusAttempts = 0;
    const h = await spawnR5Worker({
      controlRpcImpl: async (_isSystem, _sid, req) => {
        if (req.op === 'status' && req.unit === 'desktop-shell-root.service') {
          statusAttempts += 1;
          if (statusAttempts === 1) throw { errno: 'ECONNRESET', detail: 'Connection reset by peer' };
          if (statusAttempts === 2) throw { errno: 'ENOENT', detail: 'No such file or directory' };
        }
        if (req.op === 'status') return { status: 'unit', unit: { name: req.unit, state: 'active' } };
        return { status: 'ok' };
      },
    });
    try {
      const started = await h.rpc('gui_start_desktop', {});
      assert.equal(started.supported, true);
      assert.equal(statusAttempts, 3, 'waitUnitActive must retry transient ECONNRESET/ENOENT');
    } finally {
      h.dispose();
    }

    // Behavioral VM test of `web/gui/compat-bridge.js` transient `ECONNRESET`/`ENOENT`/`EAGAIN` retry!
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
        name: 'mock-compat-deps',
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
            contents: `
              export class HostPresentationAdapter {
                constructor() { this.surfaces = new Map(); }
                display() {}
              }
            `,
          }));
          build.onResolve({ filter: /media-broker\.js$/ }, () => ({ path: 'mock-media', namespace: 'mock' }));
          build.onLoad({ filter: /^mock-media$/, namespace: 'mock' }, () => ({
            contents: `
              export const createHostMediaBroker = () => ({
                resetAll() {}, cleanupSurface() {}, handleMediaControl() {}, handleSessionEventsCmd() {},
              });
            `,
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
    let startDesktopAttempts = 0;
    const startedApps = [];
    const handlers = new Map();
    const activeCompatTimers = new Set();
    const mockPort = {
      on(ev, fn) { handlers.set(ev, fn); },
      async request(type, args) {
        if (type === 'gui_start_desktop') {
          startDesktopAttempts += 1;
          if (startDesktopAttempts === 1) throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          if (startDesktopAttempts === 2) throw Object.assign(new Error('No such file or directory'), { errno: 'ENOENT' });
          if (startDesktopAttempts === 3) throw Object.assign(new Error('Resource temporarily unavailable'), { errno: 'EAGAIN' });
          return { supported: true, seatEpoch: 1 };
        }
        if (type === 'gui_input' && args?.event?.op === 'seat_layout_init') {
          handlers.get('gui-display')?.({ op: 'layout_ready' });
          return null;
        }
        if (type === 'gui_start') {
          startedApps.push(args?.program);
          return 100 + startedApps.length;
        }
        return null;
      },
    };
    const compatSb = {
      crossOriginIsolated: true,
      location: new URL('http://127.0.0.1:8787/'),
      URL,
      URLSearchParams,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
      ResizeObserver: class { observe() {} },
      CustomEvent: class CustomEvent { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
      Event: class Event { constructor(type) { this.type = type; } },
      document: {
        title: '',
        documentElement: { dataset: {}, style: {} },
        querySelector: () => null,
        addEventListener() {},
      },
      addEventListener() {},
      dispatchEvent() {},
      console: { log() {}, warn() {}, error() {}, info() {} },
      setTimeout: (fn, ms, ...a) => {
        const t = setTimeout(() => { activeCompatTimers.delete(t); fn(...a); }, Math.min(ms, 10));
        t.unref?.();
        activeCompatTimers.add(t);
        return t;
      },
      clearTimeout: t => { activeCompatTimers.delete(t); clearTimeout(t); },
      __mockKernelCall: async () => null,
      __mockKernelPort: () => mockPort,
    };
    compatSb.window = compatSb;
    compatSb.self = compatSb;
    compatSb.globalThis = compatSb;
    try {
      vm.runInNewContext(compatBundled.outputFiles[0].text, compatSb);
      const bridge = compatSb.__createDesktopCompatBridge({});
      bridge.start({});
      await new Promise(resolve => {
        const poll = setInterval(() => {
          if (startedApps.includes('terminal') && startedApps.includes('files')) {
            clearInterval(poll);
            resolve();
          }
        }, 10);
        setTimeout(() => { clearInterval(poll); resolve(); }, 3000).unref?.();
      });
      assert.equal(startDesktopAttempts, 4, 'E2E #7: bootDesktopSession(false) must retry transient ECONNRESET/ENOENT/EAGAIN until active');
      assert.ok(startedApps.includes('terminal') && startedApps.includes('files'), 'E2E #7: terminal and files must launch after transient retry succeeds');
    } finally {
      for (const t of activeCompatTimers) clearTimeout(t);
      activeCompatTimers.clear();
    }
  }
});

test('Phase 5 (#136): boot-profile.js IDB v2 non-destructive upgrade, navigator.locks serialization, and monotonic boot_state/security_state', async () => {
  assert.equal(BOOT_PROFILE_DB_VERSION, 2, 'BOOT_PROFILE_DB_VERSION must be 2');

  // Build a multi-store fake IndexedDB starting at v1 with an existing profile record so we
  // prove non-destructive v1 -> v2 schema upgrade preserves `profile` and creates `boot_state`
  // and `security_state`.
  let dbVersion = 1;
  const stores = new Map([
    [
      BOOT_PROFILE_STORE,
      new Map([
        [
          'default',
          {
            version: 1,
            root: { cow_fs: { volume_uuid: 'vol-existing-v1', writer_mode: 'fork_on_busy' } },
            default_user: 'root',
            generation: null,
            recovery: false,
          },
        ],
      ]),
    ],
  ]);
  const upgradeVersions = [];
  const fakeIdbV2 = {
    open(_name, requestedVersion) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null, onblocked: null };
      queueMicrotask(() => {
        const db = {
          objectStoreNames: {
            contains: storeName => stores.has(storeName),
          },
          createObjectStore(storeName) {
            if (!stores.has(storeName)) stores.set(storeName, new Map());
          },
          transaction(storeName, mode, opts) {
            if (!stores.has(storeName)) {
              throw new Error(`Object store not found: ${storeName}`);
            }
            const map = stores.get(storeName);
            const tx = {
              durability: opts?.durability ?? 'default',
              oncomplete: null,
              onerror: null,
              onabort: null,
              abort() {},
            };
            return {
              get durability() { return tx.durability; },
              set oncomplete(fn) { tx.oncomplete = fn; },
              set onerror(fn) { tx.onerror = fn; },
              set onabort(fn) { tx.onabort = fn; },
              abort() { tx.abort(); },
              objectStore() {
                return {
                  get(key) {
                    const g = { result: undefined, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      g.result = map.has(key) ? structuredClone(map.get(key)) : undefined;
                      g.onsuccess?.();
                      if (mode === 'readonly') tx.oncomplete?.();
                    });
                    return g;
                  },
                  put(val, key) {
                    map.set(key, structuredClone(val));
                    queueMicrotask(() => tx.oncomplete?.());
                  },
                };
              },
            };
          },
          close() {},
        };
        req.result = db;
        if (requestedVersion > dbVersion) {
          upgradeVersions.push([dbVersion, requestedVersion]);
          dbVersion = requestedVersion;
          req.onupgradeneeded?.();
        }
        req.onsuccess?.();
      });
      return req;
    },
  };

  const acquiredLocks = [];
  const baseLocks = createMockWebLocks();
  const trackingLocks = {
    request(name, opts, cb) {
      acquiredLocks.push({ name, mode: opts?.mode ?? 'exclusive' });
      return baseLocks.request(name, opts, cb);
    },
  };

  const store = createBootProfileStore({
    dbName: 'os-boot-profile-p5-test',
    idb: fakeIdbV2,
    locks: trackingLocks,
  });

  // 1. Existing v1 profile survives upgrade intact; new v2 stores exist.
  const loadedProfile = await store.load();
  assert.equal(loadedProfile.root.cow_fs.volume_uuid, 'vol-existing-v1');
  assert.deepEqual(upgradeVersions, [[1, 2]]);
  assert.ok(stores.has(BOOT_STATE_STORE), 'boot_state store must be created on v1->v2 upgrade');
  assert.ok(stores.has(SECURITY_STATE_STORE), 'security_state store must be created on v1->v2 upgrade');

  // 2. Defaults & boot_state monotonic next_attempt_id serialized via navigator.locks.
  assert.deepEqual(await store.loadBootState(), defaultBootState());
  const savedBoot = await store.saveBootState({
    version: 1,
    next_attempt_id: 7,
    entries: {
      'local:os-v2.conf': {
        qualified_id: 'local:os-v2.conf',
        tries_left: 2,
        tries_done: 1,
        status: 'unblessed',
        release_seq: 5,
        last_attempt_id: 6,
        updated_at_sec: 1700000000,
      },
    },
  });
  assert.equal(savedBoot.next_attempt_id, 7);
  // Attempt to regress next_attempt_id must clamp monotonically at 7.
  const regressedBoot = await store.saveBootState({
    version: 1,
    next_attempt_id: 2,
    entries: {},
  });
  assert.equal(regressedBoot.next_attempt_id, 7);
  assert.ok(
    acquiredLocks.some(l => l.name === 'os-boot-state:os-boot-profile-p5-test' && l.mode === 'exclusive'),
    'boot_state writes must be serialized via navigator.locks',
  );

  // 3. security_state strict monotonic merge + survival across profileStore.reset().
  const k1 = 'a'.repeat(96);
  const k2 = 'b'.repeat(96);
  const t1 = 'c'.repeat(96);
  const t2 = 'd'.repeat(96);
  assert.deepEqual(await store.loadSecurityState(), defaultSecurityState());
  const sec1 = await store.saveSecurityState({
    version: 1,
    min_release_seq: 5,
    min_delegation_revocation_seq: 2,
    trust_epoch: 3,
    revoked_keys: [k1],
    revoked_delegations: ['del-1'],
    committed_trust_sha384: t1,
    updated_at_sec: 1700000100,
  });
  assert.equal(sec1.min_release_seq, 5);
  assert.deepEqual(sec1.revoked_keys, [k1]);

  // Lower floor / older epoch cannot roll back security_state, while new revocations union in!
  const sec2 = await store.saveSecurityState({
    version: 1,
    min_release_seq: 1,
    min_delegation_revocation_seq: 0,
    trust_epoch: 1,
    revoked_keys: [k2],
    revoked_delegations: ['del-2'],
    committed_trust_sha384: t2,
    updated_at_sec: 1600000000,
  });
  assert.equal(sec2.min_release_seq, 5);
  assert.equal(sec2.min_delegation_revocation_seq, 2);
  assert.equal(sec2.trust_epoch, 3);
  assert.equal(sec2.committed_trust_sha384, t1);
  assert.deepEqual(sec2.revoked_keys, [k1, k2]);
  assert.deepEqual(sec2.revoked_delegations, ['del-1', 'del-2']);
  assert.ok(
    acquiredLocks.some(l => l.name === 'os-security-state:os-boot-profile-p5-test' && l.mode === 'exclusive'),
    'security_state writes must be serialized via navigator.locks',
  );

  // Resetting boot profile MUST NOT erase boot_state or security_state!
  await store.reset();
  const afterResetSec = await store.loadSecurityState();
  assert.equal(afterResetSec.min_release_seq, 5);
  assert.deepEqual(afterResetSec.revoked_keys, [k1, k2]);
  const afterResetBoot = await store.loadBootState();
  assert.equal(afterResetBoot.next_attempt_id, 7);

  // Pure helper verification.
  const merged = mergeSecurityStateMonotonic(sec2, {
    version: 1,
    min_release_seq: 9,
    min_delegation_revocation_seq: 4,
    trust_epoch: 4,
    revoked_keys: [],
    revoked_delegations: [],
    committed_trust_sha384: t2,
    updated_at_sec: 1700000200,
  });
  assert.equal(merged.min_release_seq, 9);
  assert.equal(merged.committed_trust_sha384, t2);
  assert.deepEqual(merged.revoked_keys, [k1, k2]);
});

test('Phase 5 (#136): Stage 0 boot-attempt badges, Factory Reset confirmation modal, and in-place soft-reboot wiring', async () => {
  // 1. Exact confirmation token gate.
  assert.equal(STAGE0_FACTORY_RESET_CONFIRM, 'FACTORY-RESET');
  assert.equal(isFactoryResetConfirmValid(''), false);
  assert.equal(isFactoryResetConfirmValid('factory-reset'), false);
  assert.equal(isFactoryResetConfirmValid('FACTORY-RESET '), false);
  assert.equal(isFactoryResetConfirmValid('FACTORY-RESE'), false);
  assert.equal(isFactoryResetConfirmValid('FACTORY-RESET'), true);

  // 2. Per-entry boot-attempt badge formatting (Good / Tries: N/3 / Bad / Blocked < min_release_seq).
  const goodBadges = formatBootAttemptBadge({ status: 'good', tries_left: 3, release_seq: 5 }, { min_release_seq: 3 });
  assert.equal(goodBadges.length, 1);
  assert.equal(goodBadges[0].label, 'Good');
  assert.equal(goodBadges[0].status, 'good');

  const triesBadges = formatBootAttemptBadge({ status: 'unblessed', tries_left: 2, release_seq: 5 }, { min_release_seq: 3 });
  assert.equal(triesBadges.length, 1);
  assert.equal(triesBadges[0].label, 'Tries: 2/3');
  assert.equal(triesBadges[0].triesLeft, 2);

  const badAndBlocked = formatBootAttemptBadge({ status: 'bad', tries_left: 0, release_seq: 1 }, { min_release_seq: 3 });
  assert.equal(badAndBlocked.length, 2);
  assert.equal(badAndBlocked[0].label, 'Bad');
  assert.equal(badAndBlocked[1].rollbackBlocked, true);

  // 3. Stage 0 menu & client.js wiring verification.
  const stage0Src = await readFile(join(ROOT, 'web/stage0-menu.js'), 'utf8');
  assert.ok(stage0Src.includes('data-stage0-factory-reset'), 'Stage 0 menu must render Factory Reset button');
  assert.ok(stage0Src.includes('data-stage0-factory-reset-dialog="1"'), 'Stage 0 menu must render confirmation modal');
  assert.ok(stage0Src.includes('data-stage0-factory-reset-confirm-input'), 'Stage 0 menu must require typed confirmation input');
  assert.ok(stage0Src.includes('data-stage0-factory-reset-confirm'), 'Stage 0 menu must expose confirm submit button');
  assert.ok(stage0Src.includes("kernelPort().request('stage0_factory_reset'"), 'Stage 0 confirmation modal must invoke stage0_factory_reset RPC');

  const clientSrc = await readClientKernelSource(ROOT);
  assert.ok(clientSrc.includes("'stage0_factory_reset'"), 'STAGE0_RPCS must allow stage0_factory_reset');
  assert.ok(clientSrc.includes('kernel.stage0_factory_reset('), 'client.js must invoke kernel.stage0_factory_reset');
  assert.ok(clientSrc.includes('/api/volumes/factory-reset'), 'client.js cloudFactoryResetVolume must call POST /api/volumes/factory-reset');
  // Phase 5 R2 H2: stage0_factory_reset must mint a transient RW cloud session scoped to [cloudVolumeId]
  // BEFORE calling kernel.stage0_factory_reset, and clean up the transient RW session in finally.
  const resetBranchIdx = clientSrc.indexOf("message.type === 'stage0_factory_reset'");
  assert.ok(resetBranchIdx > 0, 'client.js must handle stage0_factory_reset');
  const resetBranchEndIdx = clientSrc.indexOf('port.postMessage(', resetBranchIdx);
  assert.ok(resetBranchEndIdx > resetBranchIdx, 'stage0_factory_reset branch must terminate before port.postMessage');
  const resetBranch = clientSrc.slice(resetBranchIdx, resetBranchEndIdx);
  const rwSignInIdx = resetBranch.indexOf('kernel.cloud_sign_in(');
  const kernelResetIdx = resetBranch.indexOf('kernel.stage0_factory_reset(');
  assert.ok(rwSignInIdx > 0 && kernelResetIdx > rwSignInIdx, 'stage0_factory_reset must call kernel.cloud_sign_in with RW scope before kernel.stage0_factory_reset');
  assert.ok(resetBranch.includes('volumes_ro: false'), 'stage0_factory_reset must request RW volume scope (volumes_ro: false)');
  assert.ok(resetBranch.includes('volume_ids: [cloudVolumeId]'), 'stage0_factory_reset must scope RW session strictly to [cloudVolumeId]');
  assert.ok(resetBranch.includes('cleanupTransientResetSignIn'), 'stage0_factory_reset must revoke transient RW cloud session in finally');
  assert.ok(clientSrc.includes('set_boot_state_json('), 'client.js must hydrate boot_state from IDB v2');
  assert.ok(clientSrc.includes('set_security_state_json('), 'client.js must hydrate security_state from IDB v2');
  assert.ok(clientSrc.includes('kernel.take_soft_reboot_event'), 'client.js case reexec must handle in-place Stage 2 soft-reboot on the same Web Worker');
  assert.ok(clientSrc.includes('workerInstanceId: kernelCtx.kernelId') || clientSrc.includes('workerInstanceId: kernelId'), 'client.js must expose identical workerInstanceId across soft-reboot');

  const bridgeSrc = await readFile(join(ROOT, 'web/gui/compat-bridge.js'), 'utf8');
  assert.ok(bridgeSrc.includes("port.on('system-soft-reboot'"), 'compat-bridge.js must handle system-soft-reboot without full page reload');
  assert.ok(!bridgeSrc.includes("typeof restartGraphical === 'function'"), 'compat-bridge.js must not check non-existent local restartGraphical binding');
});

test('Phase 5 R4 (#1532): compat-bridge.js system-soft-reboot invokes actual restartGraphical method across active and post-seat_reset states', async () => {
  const esbuildMod = await loadEsbuild();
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
      name: 'mock-compat-deps-p5-r4',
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

  const handlers = new Map();
  const dispatchedEvents = [];
  const graphicalEndedHistory = [];
  const startedApps = [];
  let startDesktopCalls = 0;
  let restartDesktopCalls = 0;
  let failNextRestartTransient = false;
  const activeTimers = new Set();

  const mockPort = {
    on(ev, fn) { handlers.set(ev, fn); },
    async request(type, args) {
      if (type === 'gui_start_desktop') {
        startDesktopCalls += 1;
        return { supported: true, seatEpoch: 1 };
      }
      if (type === 'gui_restart_desktop') {
        restartDesktopCalls += 1;
        if (failNextRestartTransient) {
          failNextRestartTransient = false;
          throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
        }
        return { supported: true, seatEpoch: 1 + restartDesktopCalls };
      }
      if (type === 'gui_host_event' || type === 'gui_input') {
        if (args?.event?.op === 'seat_layout_init') {
          handlers.get('gui-display')?.({ op: 'layout_ready' });
        }
        return null;
      }
      if (type === 'gui_start') {
        startedApps.push(args?.program);
        return 300 + startedApps.length;
      }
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
    addEventListener() {},
    dispatchEvent(ev) { dispatchedEvents.push({ type: ev.type, detail: ev.detail }); },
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

  const waitUntil = (pred, timeoutMs = 2000) => new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const poll = setInterval(() => {
      if (pred()) { clearInterval(poll); resolve(); }
      else if (Date.now() >= deadline) { clearInterval(poll); reject(new Error('waitUntil timed out')); }
    }, 10);
    poll.unref?.();
  });

  try {
    vm.runInNewContext(compatBundled.outputFiles[0].text, sb);
    const bridge = sb.__createDesktopCompatBridge({});
    let spyRestartCalls = 0;
    const origRestartGraphical = bridge.restartGraphical.bind(bridge);
    bridge.restartGraphical = async (...a) => {
      spyRestartCalls += 1;
      return origRestartGraphical(...a);
    };

    bridge.start({
      onGraphicalEnded: ended => graphicalEndedHistory.push(ended),
    });
    await waitUntil(() => startDesktopCalls === 1 && startedApps.length >= 2);
    assert.equal(restartDesktopCalls, 0);

    // 1. Direct `system-soft-reboot` while desktopActive === true invokes real `bridge.restartGraphical()`.
    startedApps.length = 0;
    handlers.get('system-soft-reboot')?.({ soft_reboot_count: 1, attempt_id: 2, workerInstanceId: 'wk-p5', clean: true });
    await waitUntil(() => spyRestartCalls === 1 && restartDesktopCalls === 1 && startedApps.includes('terminal') && startedApps.includes('files'));
    assert.equal(dispatchedEvents.filter(e => e.type === 'os:soft-reboot').length, 1);
    assert.equal(dispatchedEvents.at(-1).detail.workerInstanceId, 'wk-p5');

    // 2. Real browser sequence: `seat_reset` clears `desktopActive` during PID 1 service teardown
    //    BEFORE `system-soft-reboot` arrives, and first `gui_restart_desktop` hits transient ECONNRESET.
    startedApps.length = 0;
    handlers.get('gui-display')?.({ op: 'seat_reset' });
    assert.equal(graphicalEndedHistory.at(-1), true, 'seat_reset during teardown sets graphical ended');
    failNextRestartTransient = true;
    handlers.get('system-soft-reboot')?.({ soft_reboot_count: 2, attempt_id: 3, workerInstanceId: 'wk-p5', clean: true });
    await waitUntil(() => restartDesktopCalls === 3 && startedApps.includes('terminal') && startedApps.includes('files'));
    assert.equal(spyRestartCalls, 3, 'system-soft-reboot must invoke api.restartGraphical after seat_reset and retry transient ECONNRESET');
    assert.equal(graphicalEndedHistory.at(-1), false, 'successful soft-reboot graphical restart must clear ended overlay');

    // 3. After `system-poweroff`, a spurious `system-soft-reboot` MUST NOT restart graphical.
    handlers.get('system-poweroff')?.();
    handlers.get('system-soft-reboot')?.({ soft_reboot_count: 3, workerInstanceId: 'wk-p5', clean: true });
    await new Promise(r => setTimeout(r, 30));
    assert.equal(spyRestartCalls, 3, 'powered-off session must not invoke restartGraphical on soft-reboot');
  } finally {
    for (const t of activeTimers) clearTimeout(t);
    activeTimers.clear();
  }
});

test('Phase 5 R4 (#1532): client.js soft-reboot cutover terminates retired stray_pids workers, re-establishes session_begin cleanly, and preserves workerInstanceId', async () => {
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
      __OS_RELEASE_ID__: JSON.stringify('rel-p5-r4-sr'),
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

  let vmJsonParse;
  const loginState = { uid: 0, gid: 0, id: 'sid-root', user: 'root', generation: 1 };
  const kernelSessions = new Map();
  let activeSessionId = null;
  let livePids = new Set([1, 14, 22]);
  let bootHealthyReady = true;
  let pendingKernelSoftRebootEvent = null;
  let softRebootCount = 0;
  let sessionBeginCalls = [];
  let sessionEndCalls = [];
  let deliverSignalCalls = [];
  let mountHostResetCalls = 0;
  const terminatedWorkerPids = [];
  const events = [];
  const activeTimers = new Set();
  const responses = new Map();
  let reqId = 1;

  // Simulated `web/wasi/exec.mjs` `hosted` worker map reconciled via REAL `kernelRequest('sync', ...)`.
  const hostedWorkers = new Map([
    [1, { pid: 1, terminated: false, terminate() { this.terminated = true; terminatedWorkerPids.push(1); } }],
    [14, { pid: 14, terminated: false, terminate() { this.terminated = true; terminatedWorkerPids.push(14); } }],
    [22, { pid: 22, terminated: false, terminate() { this.terminated = true; terminatedWorkerPids.push(22); } }],
  ]);

  class MockSoftRebootKernel {
    set_trust() {}
    set_allow_unsigned_oci_dev() {}
    async boot_vfs() { return JSON.stringify({ ok: true }); }
    async stage0_inspect() { return JSON.stringify({ should_show_menu: false, entries: [], loader: {} }); }
    async boot_cowfs_root() { return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-p5-sr' } }); }
    async init() { return JSON.stringify({ ok: true }); }
    boot_status() { return JSON.stringify({ stage: 'stage2', soft_reboot_count: softRebootCount }); }
    async machine_init_action() { return JSON.stringify({ boot: 'b-1', services: [] }); }
    async login_session_action(reqJson) {
      const req = JSON.parse(reqJson);
      if (req.op === 'inspect') return JSON.stringify({ ...loginState });
      return JSON.stringify({ ...loginState, sessions: [] });
    }
    workspace_credentials() { return JSON.stringify({ uid: loginState.uid, gid: loginState.gid, groups: [0] }); }
    cloud_status() { return JSON.stringify({ signed_in: false }); }
    async session_begin(sid, uid, gid) {
      sessionBeginCalls.push({ sid, uid, gid });
      kernelSessions.set(sid, { uid, gid });
      activeSessionId = sid;
      return null;
    }
    async session_end(sid) {
      sessionEndCalls.push(sid);
      kernelSessions.delete(sid);
      if (activeSessionId === sid) activeSessionId = null;
      return null;
    }
    set_active_session(sid) {
      activeSessionId = sid || null;
    }
    async vfs_sys(sid) {
      // Strictly mirror Rust `rt.sessions.get(sid)` so missing/cleared session fails with EACCES!
      if (!sid || !kernelSessions.has(sid)) {
        throw { errno: 'EACCES', detail: `stale or missing session: ${sid}` };
      }
      return JSON.stringify({ results: [{ ok: { session: sid, soft_reboot_count: softRebootCount } }] });
    }
    async sync() {
      return JSON.stringify([...livePids].map(pid => ({ pid, ppid: pid === 1 ? 0 : 1, pgid: pid, sid: pid, state: 'running', pending_signals: [] })));
    }
    take_soft_reboot_event() {
      const ev = pendingKernelSoftRebootEvent;
      pendingKernelSoftRebootEvent = null;
      return ev;
    }
    async reexec(pid, _local, path) {
      return JSON.stringify({ pid, path });
    }
    is_service_image() { return false; }
    async proc_statat(_pid, _dirfd, path) {
      if (path === '/run/os/boot-healthy' && !bootHealthyReady) {
        throw { errno: 'ENOENT', detail: 'boot-healthy not ready yet' };
      }
      return { mode: 0o100644, uid: 0 };
    }
    gui_modal_active() { return false; }
  }

  const wasmBindgenFn = async () => {};
  wasmBindgenFn.Kernel = MockSoftRebootKernel;
  let realWs = null;
  let finishPid1 = null;

  const sandbox = {
    location: new URL('http://127.0.0.1:8787/client-kernel.js'),
    crossOriginIsolated: true,
    crypto: webcrypto,
    WebAssembly, TextEncoder, TextDecoder, atob, btoa,
    Uint32Array, Headers, Request, Response, URL, URLSearchParams,
    AbortController, Blob, Uint8Array, Int8Array, ArrayBuffer, FinalizationRegistry,
    BroadcastChannel: undefined,
    structuredClone: v => vmJsonParse(JSON.stringify(v)),
    console: { log() {}, warn() {}, error() {}, info() {} },
    setTimeout: (fn, ms, ...a) => {
      const t = setTimeout(() => { activeTimers.delete(t); fn(...a); }, Math.min(ms, 15));
      t.unref?.(); activeTimers.add(t); return t;
    },
    clearTimeout: t => { activeTimers.delete(t); clearTimeout(t); },
    setInterval: () => 0,
    clearInterval() {},
    addEventListener() {},
    removeEventListener() {},
    indexedDB: undefined,
    navigator: {},
    importScripts() {},
    wasm_bindgen: wasmBindgenFn,
    __osTestStores: {
      bootProfileStore: {
        async load() { return defaultBootProfile(); },
        async withProvisionLock(fn) { return fn(); },
        async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
      },
      cowfsStore: { async listVolumes() { return []; } },
    },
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
        const doReconcile = async () => {
          // Exercise the REAL `kernelRequest('sync', ...)` path (proving zero `serially` deadlock!).
          const rows = await sandbox.kernelRequest('sync', { acknowledged: {} });
          const found = new Set(rows.map(r => r.pid));
          for (const [pid, w] of [...hostedWorkers.entries()]) {
            if (!found.has(pid)) {
              hostedWorkers.delete(pid);
              w.terminate();
            }
          }
        };
        return {
          setSharingPolicy() {},
          setLoginRefreshWaiter(fn) { realWs?.setLoginRefreshWaiter?.(fn); },
          async resetMountHost() { mountHostResetCalls += 1; },
          reconcile: doReconcile,
          currentWorkspace: opts => realWs.currentWorkspace(opts),
          endWorkspace: id => realWs.endWorkspace(id),
          async request(type, args) {
            if (type === 'deliver_signal') {
              deliverSignalCalls.push(args?.pid);
              await doReconcile();
              return null;
            }
            if (type.startsWith('mount_')) return realWs.mountRequest(type, args);
            return null;
          },
          mountSocketOp: async () => ({}),
          async exec(_argv, opts) {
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
            constructor() { this.view = { ...loginState }; this.epoch = 0; }
            async reset() {
              this.epoch += 1;
              this.view = { ...loginState };
              return { connected: true, session: { ...this.view } };
            }
            async tick() { return { connected: true, session: { ...this.view } }; }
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
      if (msg && msg.type === 'event') events.push(msg);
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
  vm.runInContext(workspacesBundleCode, ctx);
  realWs = sandbox.__realWorkspaces;
  vm.runInContext(workerBundleCode, ctx);

  const rpc = (type, args = {}) => new Promise((resolve, reject) => {
    const id = reqId++;
    responses.set(id, { resolve, reject });
    sandbox.onmessage({ data: { v: 2, id, type, args } });
  });

  const waitUntil = (pred, timeoutMs = 3000) => new Promise((resolve, reject) => {
    const deadline = Date.now() + timeoutMs;
    const poll = setInterval(() => {
      if (pred()) { clearInterval(poll); resolve(); }
      else if (Date.now() >= deadline) { clearInterval(poll); reject(new Error('waitUntil timed out')); }
    }, 10);
    poll.unref?.();
  });

  try {
    await rpc('init');
    await new Promise(r => setTimeout(r, 30));

    // 1. Pre-soft-reboot baseline: record workerInstanceId and materialize active session in `workspaces.js` + kernel.
    const statusBefore = await rpc('boot_status');
    assert.ok(typeof statusBefore.workerInstanceId === 'string' && statusBefore.workerInstanceId.length > 0);
    const workerIdBefore = statusBefore.workerInstanceId;
    const preVfs = await rpc('mount_vfs_sys', { calls: [{ stat: { path: '/' } }] });
    assert.equal(preVfs[0].ok.session, 'sid-root');
    assert.equal(sessionBeginCalls.length, 1);
    assert.equal(kernelSessions.has('sid-root'), true);

    // 2. Simulate `BOOT_IOC_SOFT_REBOOT_EXEC` (`execute_soft_reboot_cutover_core`):
    //    kills & reaps stray_pids [14, 22], clears `rt.sessions`, unlinks `/run/os/boot-healthy`,
    //    and fires `onKernelSoftReboot` + stores `pending_soft_reboot_event`.
    softRebootCount = 1;
    livePids = new Set([1]);
    kernelSessions.clear();
    activeSessionId = null;
    bootHealthyReady = false;
    const execPayloadJson = JSON.stringify({
      reexec_path: '/usr/bin/init',
      soft_reboot_count: 1,
      attempt_id: 2,
      stray_pids: [14, 22],
    });
    pendingKernelSoftRebootEvent = execPayloadJson;
    sandbox.onKernelSoftReboot(execPayloadJson);

    // 3. PID 1 invokes `reexec` -> MUST return immediately (no `serially` deadlock!).
    const reexecImg = await rpc('reexec', {
      pid: 1,
      path: '/usr/bin/init',
      argv: ['/usr/bin/init'],
      env: ['OS_SOFT_REBOOT_COUNT=1'],
      cwd: '/',
    });
    assert.equal(reexecImg.pid, 1);

    // Start a concurrent VFS/exec request while new PID 1 is still coming up: it MUST wait on
    // `softRebootCutoverPromise` instead of failing EACCES against the cleared `rt.sessions`!
    let concurrentDone = false;
    const concurrentVfsP = rpc('mount_vfs_sys', { calls: [{ stat: { path: '/' } }] }).then(res => {
      concurrentDone = true;
      return res;
    });

    // Retired stray_pids workers [14, 22] MUST be terminated promptly while PID 1 survives!
    await waitUntil(() => terminatedWorkerPids.includes(14) && terminatedWorkerPids.includes(22));
    assert.equal(hostedWorkers.has(14), false, 'stray PID 14 worker must be terminated and removed');
    assert.equal(hostedWorkers.has(22), false, 'stray PID 22 worker must be terminated and removed');
    assert.equal(hostedWorkers.has(1), true, 'PID 1 worker must stay alive across in-place soft-reboot');
    assert.equal(terminatedWorkerPids.includes(1), false, 'PID 1 worker must never be terminated');
    assert.equal(events.filter(e => e.event === 'system-soft-reboot').length, 0, 'system-soft-reboot must wait until respawned PID 1 reaches Stage 2 ready');
    assert.equal(concurrentDone, false, 'mid-cutover VFS request must wait for session re-establishment');

    // 4. Respawned PID 1 writes `/run/os/boot-healthy` -> cutover re-establishes session & broadcasts event!
    bootHealthyReady = true;
    const concurrentRes = await concurrentVfsP;
    assert.equal(concurrentRes[0].ok.session, 'sid-root', 'mid-cutover VFS/exec must succeed against freshly re-established session');
    assert.equal(concurrentRes[0].ok.soft_reboot_count, 1);

    await waitUntil(() => events.filter(e => e.event === 'system-soft-reboot').length === 1);
    const srEvent1 = events.find(e => e.event === 'system-soft-reboot');
    assert.equal(srEvent1.value.clean, true);
    assert.equal(srEvent1.value.soft_reboot_count, 1);
    assert.equal(srEvent1.value.workerInstanceId, workerIdBefore, 'soft-reboot event must preserve exact workerInstanceId');

    // Verify stale workspace was evicted and `session_begin` re-ran cleanly for `sid-root`!
    assert.ok(sessionEndCalls.includes('sid-root'), 'stale pre-soft-reboot workspace must be evicted');
    assert.equal(sessionBeginCalls.length, 2, 'session_begin must re-run after soft-reboot clears rt.sessions');
    assert.equal(kernelSessions.has('sid-root'), true, 'rt.sessions must contain freshly re-established sid-root');
    assert.equal(activeSessionId, 'sid-root', 'active_session_id must be restored to sid-root');
    assert.ok(mountHostResetCalls >= 1, 'mount host must reset across soft-reboot cutover');
    assert.deepEqual(deliverSignalCalls, [14, 22], 'explicit stray_pids must also trigger deliver_signal');
    assert.equal(pendingKernelSoftRebootEvent, null, 'take_soft_reboot_event must be drained even when onKernelSoftReboot fired');

    // Verify `boot_status` preserves identical `workerInstanceId` and marks boot healthy!
    const statusAfter1 = await rpc('boot_status');
    assert.equal(statusAfter1.workerInstanceId, workerIdBefore, 'workerInstanceId must remain unchanged on the same kernel Web Worker');
    assert.equal(statusAfter1.boot_healthy, true);

    // Follow-up interactive VFS/exec works immediately without stale/missing session errors.
    const postVfs1 = await rpc('mount_vfs_sys', { calls: [{ stat: { path: '/' } }] });
    assert.equal(postVfs1[0].ok.session, 'sid-root');

    // 5. Second soft-reboot matching current Rust `BootSoftRebootExecResp` (no `stray_pids` field,
    //    delivered via `take_soft_reboot_event()` only): lingering worker PID 33 MUST still be
    //    terminated via `reconcile()`, session MUST re-initialize, and `workerInstanceId` MUST match!
    hostedWorkers.set(33, { pid: 33, terminated: false, terminate() { this.terminated = true; terminatedWorkerPids.push(33); } });
    softRebootCount = 2;
    livePids = new Set([1]);
    kernelSessions.clear();
    activeSessionId = null;
    pendingKernelSoftRebootEvent = JSON.stringify({
      reexec_path: '/usr/bin/init',
      soft_reboot_count: 2,
      attempt_id: 3,
    });
    await rpc('reexec', { pid: 1, path: '/usr/bin/init', argv: ['/usr/bin/init'], env: ['OS_SOFT_REBOOT_COUNT=2'], cwd: '/' });
    await waitUntil(() => events.filter(e => e.event === 'system-soft-reboot').length === 2);

    assert.ok(terminatedWorkerPids.includes(33), 'reconcile must terminate retired stray PID 33 even without explicit stray_pids payload');
    assert.equal(hostedWorkers.has(33), false);
    assert.equal(hostedWorkers.has(1), true);
    assert.equal(sessionBeginCalls.length, 3, 'session_begin must re-run on subsequent soft-reboot');
    assert.equal(kernelSessions.has('sid-root'), true);
    const postVfs2 = await rpc('mount_vfs_sys', { calls: [{ stat: { path: '/' } }] });
    assert.equal(postVfs2[0].ok.session, 'sid-root');
    assert.equal(postVfs2[0].ok.soft_reboot_count, 2);
    const statusAfter2 = await rpc('boot_status');
    assert.equal(statusAfter2.workerInstanceId, workerIdBefore, 'workerInstanceId must stay identical across repeated soft-reboots');
  } finally {
    finishPid1?.({ status: 0 });
    for (const t of activeTimers) clearTimeout(t);
    activeTimers.clear();
  }
});

test('Phase 6 R3 (#1597): compat-bridge bootInitialWithRetry preserves full 12s post-failure retry budget after long Stage 0 pause', async () => {
  const esbuildMod = await loadEsbuild();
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
      name: 'mock-compat-deps-p6-r3',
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

  // 1. After a 45s Stage 0 pause (e.g. cloud_auth_required + inline sign-in + CloudFS mount),
  //    a transient ECONNRESET still retries across the full 12s post-failure window and recovers!
  {
    let nowMs = 1_000_000;
    let firstFailureAt = null;
    let startAttempts = 0;
    const startedApps = [];
    const handlers = new Map();
    const activeTimers = new Set();
    const mockPort = {
      on(ev, fn) { handlers.set(ev, fn); },
      async request(type, args) {
        if (type === 'gui_start_desktop') {
          startAttempts += 1;
          if (startAttempts === 1) {
            // Simulate a 45s Stage 0 boot pause before PID 1 control RPC runs and hits ECONNRESET.
            nowMs += 45_000;
            firstFailureAt = nowMs;
            throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          }
          if (startAttempts === 2) {
            // Still well inside the 12s post-failure budget (+11.5s after first failure).
            nowMs = firstFailureAt + 11_500;
            throw Object.assign(new Error('Connection reset by peer'), { errno: 'ECONNRESET' });
          }
          return { supported: true, seatEpoch: 1 };
        }
        if (type === 'gui_input' && args?.event?.op === 'seat_layout_init') {
          handlers.get('gui-display')?.({ op: 'layout_ready' });
          return null;
        }
        if (type === 'gui_start') {
          startedApps.push(args?.program);
          return 100 + startedApps.length;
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
          nowMs += Math.max(0, Number(ms) || 0);
          fn(...a);
        }, 1);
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
      await new Promise(resolve => {
        const poll = setInterval(() => {
          if (startedApps.includes('terminal') && startedApps.includes('files')) {
            clearInterval(poll);
            resolve();
          }
        }, 5);
        setTimeout(() => { clearInterval(poll); resolve(); }, 3000).unref?.();
      });
      assert.equal(startAttempts, 3, 'bootInitialWithRetry must retry after a 45s Stage 0 pause and still succeed within 12s of the first transient failure');
      assert.ok(startedApps.includes('terminal') && startedApps.includes('files'), 'terminal and files must launch after post-Stage-0 transient retry succeeds');
    } finally {
      for (const t of activeTimers) clearTimeout(t);
      activeTimers.clear();
    }
  }

  // 2. Persistent ECONNRESET after a 45s Stage 0 pause consumes the full 12_000ms post-failure
  //    retry window and then stops cleanly at the deadline without launching an extra attempt.
  {
    let nowMs = 2_000_000;
    let firstFailureAt = null;
    let startAttempts = 0;
    let failedWarning = null;
    const activeTimers = new Set();
    const mockPort = {
      on() {},
      async request(type) {
        if (type === 'gui_start_desktop') {
          startAttempts += 1;
          if (startAttempts === 1) {
            nowMs += 45_000;
            firstFailureAt = nowMs;
          }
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
      console: {
        log() {},
        warn(msg) { if (String(msg).includes('desktop-shell startup failed:')) failedWarning = String(msg); },
        error() {},
        info() {},
      },
      setTimeout: (fn, ms, ...a) => {
        const t = setTimeout(() => {
          activeTimers.delete(t);
          nowMs += Math.max(0, Number(ms) || 0);
          fn(...a);
        }, 1);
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
      await new Promise(resolve => {
        const poll = setInterval(() => {
          if (failedWarning !== null) {
            clearInterval(poll);
            resolve();
          }
        }, 5);
        setTimeout(() => { clearInterval(poll); resolve(); }, 3000).unref?.();
      });
      assert.ok(failedWarning !== null, 'persistent transient error must terminate once post-failure 12s budget elapses');
      assert.equal(nowMs - firstFailureAt, 12_000, 'post-failure retry loop must consume the exact 12_000ms budget');
      assert.ok(startAttempts >= 20, `expected full exponential backoff retries over 12s, got ${startAttempts} attempts`);
    } finally {
      for (const t of activeTimers) clearTimeout(t);
      activeTimers.clear();
    }
  }
});

test('Phase 2B: mergeSecurityStateMonotonic enforces own-property lookup and 256-entry cap on min_repo_generation', () => {
  const a = {
    ...defaultSecurityState(),
    min_repo_generation: { core: 3, constructor: 2 },
  };
  const b = {
    ...defaultSecurityState(),
    min_repo_generation: { core: 1, extra: 4 },
  };
  const merged = mergeSecurityStateMonotonic(a, b);
  assert.deepEqual(merged.min_repo_generation, { constructor: 2, core: 3, extra: 4 });

  // Prototype-key only present on `b` MUST NOT read Object.prototype.constructor on `a` (NaN)!
  const mergedProto = mergeSecurityStateMonotonic(
    defaultSecurityState(),
    { ...defaultSecurityState(), min_repo_generation: { constructor: 5 } },
  );
  assert.deepEqual(mergedProto.min_repo_generation, { constructor: 5 });

  // Merging two valid maps whose union exceeds 256 repos MUST fail closed!
  const mapA = {};
  const mapB = {};
  for (let i = 0; i < 200; i += 1) {
    mapA[`repo-a-${i}`] = 1;
    mapB[`repo-b-${i}`] = 1;
  }
  assert.throws(
    () => mergeSecurityStateMonotonic(
      { ...defaultSecurityState(), min_repo_generation: mapA },
      { ...defaultSecurityState(), min_repo_generation: mapB },
    ),
    /exceeds 256 entries/,
  );
});
