import { test, expect } from './test.js';
import binaryen from 'binaryen';
import { pageCall, pageMkdirp, pagePut, pageRmrf, switchLocalUser, waitForTerminalReady } from './ui.js';
import { hookPageKernel } from './service-auth.js';

const SET = 0x540e, DROP = 0x5422, SID = 0x5429;
const assert = expression => `(call $assert ${expression})`;
const eq = (expression, n) => assert(`(i32.eq ${expression} (i32.const ${n}))`);
const ignoreHup = '(drop (call $action (i32.const 1) (i32.const 1) (i32.const 0) (i32.const 0)))';
const noTerminal = `${eq('(call $foreground (i32.const 0))', -59)}
  ${eq('(call $open (i32.const 3) (i32.const 1) (i32.const 160) (i32.const 8) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 32))', 60)}`;
const fork = eq('(call $fork (i32.const 1) (i32.const 48))', 0);
const wait = `(i32.store8 (i32.const 52) (i32.const 1)) (i32.store (i32.const 56) (i32.load (i32.const 48)))
  ${eq('(call $join (i32.const 52) (i32.const 0) (i32.const 64))', 0)}
  ${eq('(i32.load8_u (i32.const 64))', 1)} ${eq('(i32.load16_u (i32.const 66))', 0)}`;
let base;

// Direct PTY session execution via window.os.exec({ tty: true }): stage 0 is the PTY session leader
// with fd 0 attached to its controlling terminal (unlike children spawned inside `/usr/bin/osh`).
async function execTty(page, stages, opts = {}) {
  return page.evaluate(async ({ stages, opts }) => {
    let stdout = '';
    let stderr = '';
    const res = await window.os.exec(stages, {
      tty: true,
      ...opts,
      onOutput(fd, text) {
        const norm = text.replace(/\r\n/g, '\n');
        if (fd === 1) stdout += norm;
        else if (fd === 2) stderr += norm;
      },
    });
    return { status: res.status, stdout, stderr };
  }, { stages, opts });
}
async function startTty(page, stages, opts = {}) {
  await page.evaluate(({ stages, opts }) => {
    const state = (window.__cttyRun = { stdout: '', stderr: '', tty: null, done: null, result: null });
    state.done = window.os.exec(stages, {
      tty: true,
      ...opts,
      onOutput(fd, text) {
        const norm = text.replace(/\r\n/g, '\n');
        if (fd === 1) state.stdout += norm;
        else if (fd === 2) state.stderr += norm;
      },
      onTty(input) {
        state.tty = input;
      },
    }).then(res => {
      state.result = res;
    });
  }, { stages, opts });
}
const parseResults = text => text.split('\n').filter(s => s.startsWith('{')).map(s => JSON.parse(s).results[0]);
test.beforeEach(async ({ page }) => {
  base = '/home/user/ctty-' + crypto.randomUUID();
  await page.goto('/');
  await page.waitForFunction(() => Boolean(window.os?.exec));
  await pageMkdirp(page, base, 0o755);
});
test.afterEach(async ({ page }) => { await pageRmrf(page, base).catch(() => {}); });

// Ordinary programs exercise the local descriptor/ABI boundary; the test cannot edit
// host terminal state or process tokens. Assertions trap on unexpected WASI results.
async function upload(page, name, build) {
  const segments = []; let at = 8192;
  const text = value => {
    const data = Buffer.from(value), ptr = at; at += data.length + 1;
    segments.push(`(data (i32.const ${ptr}) "${[...data].map(n => '\\' + n.toString(16).padStart(2, '0')).join('')}")`);
    return `(i32.const ${ptr}) (i32.const ${data.length})`;
  };
  const q = (request, fd = 0, arg = 0) => `(call $json ${text(JSON.stringify([{ ioctl: { fd, request, arg } }]))})`;
  const say = value => `(call $say ${text(value)})`;
  const body = build({ q, say, text });
  const module = binaryen.parseText(`(module
    (import "os" "sys" (func $sys (param i32 i32) (result i32)))
    (import "os" "reply" (func $reply (param i32)))
    (import "os" "sigaction" (func $action (param i32 i32 i32 i32) (result i32)))
    (import "os" "setsid" (func $setsid (result i32)))
    (import "os" "getpgid" (func $pgid (param i32) (result i32)))
    (import "os" "tcgetpgrp" (func $foreground (param i32) (result i32)))
    (import "os" "waitpid2" (func $wait (param i32 i32 i32) (result i32)))
    (import "os" "sigpending" (func $pending (result i32)))
    (import "os" "sigmask" (func $mask (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_raise" (func $raise (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (import "wasix_32v1" "fd_renumber" (func $dup2 (param i32 i32) (result i32)))
    (import "wasix_32v1" "fd_pipe" (func $pipe (param i32 i32) (result i32)))
    ${body.includes('$fork') ? '(import "wasix_32v1" "proc_fork" (func $fork (param i32 i32) (result i32))) (import "wasix_32v1" "proc_join" (func $join (param i32 i32 i32) (result i32)))' : ''}
    ${body.includes('$exec') ? '(import "wasix_32v1" "proc_exec" (func $exec (param i32 i32 i32 i32)))' : ''}
    (memory (export "memory") 2)
    (global $__stack_pointer (export "__stack_pointer") (mut i32) (i32.const 60000))
    (data (i32.const 160) "/dev/tty") (data (i32.const 180) "\\0a")
    ${segments.join('\n')}
    (func $assert (param i32) (if (i32.eqz (local.get 0)) (then unreachable)))
    (func $say (param $ptr i32) (param $len i32)
      (i32.store (i32.const 0) (local.get $ptr)) (i32.store (i32.const 4) (local.get $len))
      ${eq('(call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))', 0)})
    (func $sayerr (param $ptr i32) (param $len i32)
      (i32.store (i32.const 0) (local.get $ptr)) (i32.store (i32.const 4) (local.get $len))
      ${eq('(call $write (i32.const 2) (i32.const 0) (i32.const 1) (i32.const 8))', 0)})
    (func $json (param $ptr i32) (param $len i32) (local $size i32)
      (local.set $size (call $sys (local.get $ptr) (local.get $len)))
      (call $reply (i32.const 4096)) (call $say (i32.const 4096) (local.get $size))
      (call $say (i32.const 180) (i32.const 1)))
    (func (export "_start") ${body}))`);
  const path = base + '/' + name;
  await page.waitForFunction(() => Boolean(window.os?.exec));
  await pageMkdirp(page, base, 0o755);
  try { await pagePut(page, path, Buffer.from(module.emitBinary()), { mode: 0o755, overwrite: true }); }
  finally { module.dispose(); }
  await pageCall(page, { chmod: { path, mode: 0o755 } }); return path;
}

test('a leader detaches and reacquires its terminal, with descriptor access modes enforced', async ({ page }) => {
  const path = await upload(page, 'leader', ({ q, say }) => `${ignoreHup}
    ${q(SID)} ${q(SET)}
    ${eq('(call $open (i32.const 3) (i32.const 1) (i32.const 160) (i32.const 8) (i32.const 0) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 32))', 0)}
    ${eq('(call $dup2 (i32.load (i32.const 32)) (i32.const 0))', 0)}
    ${eq('(call $fdstat (i32.const 0) (i32.const 96))', 0)}
    ${assert('(i64.eqz (i64.and (i64.load (i32.const 104)) (i64.const 2)))')}
    ${q(DROP)} ${noTerminal} ${q(SID)} ${q(DROP)} ${q(SET)}
    (i32.store (i32.const 4) (i32.const 0))
    ${eq('(call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8))', 8)}
    ${eq('(call $dup2 (i32.const 1) (i32.const 0))', 0)}
    ${q(SET)} ${q(SID)}
    ${assert('(i32.eq (call $foreground (i32.const 0)) (call $pgid (i32.const 0)))')}
    ${eq('(call $open (i32.const 3) (i32.const 1) (i32.const 160) (i32.const 8) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 32))', 0)}
    ${eq('(call $dup2 (i32.load (i32.const 32)) (i32.const 0))', 0)}
    ${eq('(call $fdstat (i32.const 0) (i32.const 96))', 0)}
    ${assert('(i64.eqz (i64.and (i64.load (i32.const 104)) (i64.const 64)))')}
    (i32.store (i32.const 4) (i32.const 0))
    ${eq('(call $write (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8))', 8)}
    ${eq('(call $close (i32.const 0))', 0)} ${q(SID)} ${say('leader-ok\n')}`);
  const out = await execTty(page, [{ path, argv: [path] }]);
  expect(out.status, out.stderr).toBe(0);
  const r = parseResults(out.stdout); expect(r).toHaveLength(9);
  expect(r[0].ok.sid).toBeGreaterThan(1); expect(r[1]).toEqual({ ok: {} }); expect(r[2]).toEqual({ ok: {} });
  expect(r.slice(3, 6).map(x => x.err.errno)).toEqual(['ENOTTY', 'ENOTTY', 'EPERM']);
  expect(r[6]).toEqual({ ok: {} }); expect(r[7]).toEqual(r[0]); expect(r[8].err.errno).toBe('EBADF');
  expect(out.stdout).toContain('leader-ok');
});

test('a nonleader detaches only itself and fork/exec retain that association', async ({ page }) => {
  const check = await upload(page, 'detached', ({ say }) => `${noTerminal} ${say('grandchild-detached\n')}`);
  const child = await upload(page, 'child', ({ q, say, text }) => `
    ${q(SET)} ${q(DROP)} ${noTerminal}
    ${fork} (if (i32.eqz (i32.load (i32.const 48))) (then (call $exec ${text(check)} ${text(check)})))
    ${wait} ${noTerminal} ${say('child-detached\n')}`);
  const parent = await upload(page, 'parent', ({ q, say }) => `${q(SID)} ${say('parent-attached\n')}`);
  const out = await execTty(page, [{ path: '/usr/bin/sh', argv: ['sh', '-c', `${child}; ${parent}`] }]);
  expect(out.status, out.stderr).toBe(0);
  const r = parseResults(out.stdout);
  expect(r).toHaveLength(3); expect(r[0].err.errno).toBe('EPERM'); expect(r[1]).toEqual({ ok: {} }); expect(r[2].ok.sid).toBeGreaterThan(1);
  expect(out.stdout).toContain('grandchild-detached\nchild-detached'); expect(out.stdout).toContain('parent-attached');
});

test('leader detachment clears the whole session and resumes its stopped foreground child', async ({ page }) => {
  const path = await upload(page, 'detach-session', ({ q, say }) => `${ignoreHup}
    ${fork}
    (if (i32.eqz (i32.load (i32.const 48))) (then
      (drop (call $raise (i32.const 19))) ${noTerminal} ${say('child-resumed-detached\n')} (call $exit (i32.const 0))))
    ${assert('(i32.eq (call $wait (i32.load (i32.const 48)) (i32.const 80) (i32.const 2)) (i32.load (i32.const 48)))')}
    ${eq('(i32.and (i32.load (i32.const 80)) (i32.const 255))', 127)}
    ${q(DROP)} ${noTerminal} ${wait} ${say('session-detached\n')}`);
  const out = await execTty(page, [{ path, argv: [path] }]);
  expect(out.status, out.stderr).toBe(0);
  expect(out.stdout).toContain('child-resumed-detached'); expect(out.stdout).toContain('session-detached');
  expect(parseResults(out.stdout)).toEqual([{ ok: {} }]);
});

test('an acquired terminal follows fork and is released with HUP when its leader exits', async ({ page }) => {
  const kernel = await hookPageKernel(page);
  await page.reload();
  await kernel.ready();
  const transfer = (fn, fd) => `
    (i32.store (i32.const 0) (i32.const 300)) (i32.store (i32.const 4) (i32.const 1))
    ${eq(`(call $${fn} (i32.load (i32.const ${fd})) (i32.const 0) (i32.const 1) (i32.const 8))`, 0)}
    ${eq('(i32.load (i32.const 8))', 1)}`;
  const path = await upload(page, 'leader-exit', ({ q, say }) => `${ignoreHup} ${q(DROP)}
    ${eq('(call $pipe (i32.const 32) (i32.const 36))', 0)}
    ${fork}
    (if (i32.eqz (i32.load (i32.const 48))) (then
      ${assert('(i32.gt_s (call $setsid) (i32.const 1))')} ${q(SET)}
      ${fork}
      (if (i32.eqz (i32.load (i32.const 48))) (then
        ${assert('(i32.eq (call $foreground (i32.const 0)) (call $pgid (i32.const 0)))')}
        (drop (call $mask (i32.const 0) (i32.const 1)))
        (drop (call $action (i32.const 1) (i32.const 0) (i32.const 0) (i32.const 0)))
        (i32.store8 (i32.const 300) (i32.const 1)) ${transfer('write', 36)}
        (loop $pending (br_if $pending (i32.eqz (i32.and (call $pending) (i32.const 1)))))
        ${noTerminal} ${transfer('write', 36)} (call $exit (i32.const 0))))
      ${transfer('read', 32)} (call $exit (i32.const 0))))
    ${wait} ${transfer('read', 32)} ${eq('(i32.load8_u (i32.const 300))', 1)}
    ${noTerminal} ${say('leader-exit-ok\n')}`);
  const out = await execTty(page, [{ path, argv: [path] }]);
  expect(out.status, out.stderr).toBe(0);
  expect(parseResults(out.stdout)).toEqual([{ ok: {} }, { ok: {} }]);
  expect(out.stdout).toContain('leader-exit-ok');
  await expect.poll(async () => (await kernel.value('poll', { pids: [] })).filter(p => p.path === path)).toHaveLength(0);
});

for (const privileged of [false, true]) test(`terminal stealing uses process credentials after browser ${privileged ? 'logout' : 'root login'}`, async ({ page }) => {
  if (privileged) await switchLocalUser(page, 'root');
  try {
    const child = await upload(page, 'claim', ({ q, say }) => `
      ${assert('(i32.gt_s (call $setsid) (i32.const 1))')} ${noTerminal} ${q(SET)}
      ${say('claim-ready\n')}
      (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 1))
      ${eq('(call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8))', 0)}
      ${q(SET, 0, 1)} ${privileged ? assert('(i32.eq (call $foreground (i32.const 0)) (call $pgid (i32.const 0)))') : noTerminal}
      ${say('claim-complete\n')}`);
    const parent = await upload(page, 'check-parent', ({ q, say }) => `${q(SID)} ${say('parent-complete\n')}`);
    await startTty(page, [{ path: '/usr/bin/sh', argv: ['sh', '-c', `USER=root UID=0; export USER UID; ${child}; ${parent}`] }]);
    await expect.poll(() => page.evaluate(() => window.__cttyRun.stdout), { timeout: 60_000 }).toContain('claim-ready');
    if (privileged) await switchLocalUser(page, 'user');
    else await switchLocalUser(page, 'root');
    await page.evaluate(() => window.__cttyRun.tty.write('x\n'));
    await expect.poll(() => page.evaluate(() => window.__cttyRun.result?.status), { timeout: 60_000 }).toBe(0);
    const out = await page.evaluate(() => window.__cttyRun.stdout);
    const r = parseResults(out); expect(r).toHaveLength(3);
    expect(r[0].err.errno).toBe('EPERM');
    if (privileged) { expect(r[1]).toEqual({ ok: {} }); expect(r[2].err.errno).toBe('ENOTTY'); }
    else { expect(r[1].err.errno).toBe('EPERM'); expect(r[2].ok.sid).toBeGreaterThan(1); }
    expect(out).toContain('parent-complete');
  } finally { await switchLocalUser(page, 'user'); }
});

test('terminal control refuses pipes and guessed foreign PTY paths', async ({ page }) => {
  const path = await upload(page, 'pipe', ({ q, text, say }) => `
    ${q(SET)} ${q(DROP)} ${q(SID)}
    ${eq(`(call $open (i32.const 3) (i32.const 1) ${text('/dev/pts/2147483647')} (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 32))`, 44)}
    ${say('pipe-ok\n')}`);
  const out = await execTty(page, [
    { path: '/usr/bin/echo', argv: ['echo', 'input'] },
    { path, argv: [path] },
  ]);
  expect(out.status, out.stderr).toBe(0);
  expect(parseResults(out.stdout).map(x => x.err.errno)).toEqual(['ENOTTY', 'ENOTTY', 'ENOTTY']);
  expect(out.stdout).toContain('pipe-ok');
});

async function gateImageLoad(page, { needle, onExit } = {}) {
  let release, blocked = false;
  const released = new Promise(resolve => { release = resolve; });
  const gatePath = `/__test_ctty_gate_${crypto.randomUUID()}`;
  const exitPath = `/__test_ctty_exit_${crypto.randomUUID()}`;
  const gateRoute = async route => {
    blocked = true;
    await released;
    await route.fulfill({ status: 200, body: 'ok' }).catch(() => {});
  };
  const exitRoute = async route => {
    const url = new URL(route.request().url());
    const pid = Number(url.searchParams.get('pid'));
    const status = Number(url.searchParams.get('status'));
    const sigRaw = url.searchParams.get('signal');
    onExit?.({ pid, status, signal: sigRaw ? Number(sigRaw) : null });
    await route.fulfill({ status: 200, body: 'ok' }).catch(() => {});
  };
  const needleBytes = [...Buffer.from(needle)];
  const kernelRoute = async route => {
    const response = await route.fetch();
    const shim = `(() => {
      const pat = ${JSON.stringify(needleBytes)};
      const match = buf => {
        if (!buf || buf.length < pat.length) return false;
        outer: for (let i = 0; i <= buf.length - pat.length; i++) {
          for (let j = 0; j < pat.length; j++) if (buf[i + j] !== pat[j]) continue outer;
          return true;
        }
        return false;
      };
      Object.defineProperty(self, 'wasm_bindgen', {
        configurable: true,
        set(wb) {
          Object.defineProperty(self, 'wasm_bindgen', { value: wb, writable: true, configurable: true, enumerable: true });
          const proto = wb?.Kernel?.prototype;
          if (proto?.take_local_exec_bytes && !proto.take_local_exec_bytes.__testGate) {
            const origTake = proto.take_local_exec_bytes;
            proto.take_local_exec_bytes = function(key, checkOnly) {
              const bytes = origTake.call(this, key, checkOnly);
              if (!checkOnly && match(bytes)) return fetch(${JSON.stringify(gatePath)}).then(() => bytes);
              return bytes;
            };
            proto.take_local_exec_bytes.__testGate = true;
          }
          if (${Boolean(onExit)} && proto?.exit && !proto.exit.__testExit) {
            const origExit = proto.exit;
            proto.exit = function(pid, status, signal, host) {
              void fetch(${JSON.stringify(exitPath)} + '?pid=' + pid + '&status=' + (status ?? 0) + '&signal=' + (signal ?? '')).catch(() => {});
              return origExit.call(this, pid, status, signal, host);
            };
            proto.exit.__testExit = true;
          }
        },
      });
    })();\n`;
    await route.fulfill({ response, body: shim + await response.text() });
  };
  await page.route(`**${gatePath}`, gateRoute);
  if (onExit) await page.route(`**${exitPath}**`, exitRoute);
  await page.route(/\/client-kernel\.js(?:\?|$)/, kernelRoute);
  return {
    blocked: () => blocked,
    release: () => release(),
    cleanup: async () => {
      release();
      await page.unroute(/\/client-kernel\.js(?:\?|$)/, kernelRoute).catch(() => {});
      await page.unroute(`**${gatePath}`, gateRoute).catch(() => {});
      if (onExit) await page.unroute(`**${exitPath}**`, exitRoute).catch(() => {});
    },
  };
}

test('a delayed pipeline stage stays detached when the leader reacquires the terminal', async ({ page }) => {
  const gate = await gateImageLoad(page, { needle: 'delayed-detached' });
  await page.reload();
  await page.waitForFunction(() => Boolean(window.os?.exec));
  await switchLocalUser(page, 'root');
  await pageMkdirp(page, base, 0o755);
  const producer = await upload(page, 'producer', ({ q, text }) => `${ignoreHup}
    ${fork}
    (if (i32.eqz (i32.load (i32.const 48))) (then
      ${assert('(i32.gt_s (call $setsid) (i32.const 1))')} ${q(SET, 0, 1)} ${q(DROP)} (call $exit (i32.const 0))))
    ${wait} ${q(SET)}
    (call $sayerr ${text('producer-ready\n')})
    (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 1))
    ${eq('(call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8))', 0)}`);
  const consumer = await upload(page, 'consumer', ({ say }) => `
    (if (i32.const 0) (then ${fork}))
    ${eq('(call $foreground (i32.const 2))', -59)} ${noTerminal} ${say('delayed-detached\n')}`);
  try {
    await startTty(page, [{ path: producer, argv: [producer] }, { path: consumer, argv: [consumer] }]);
    await expect.poll(() => page.evaluate(() => window.__cttyRun.stderr), { timeout: 60_000 }).toContain('producer-ready');
    await expect.poll(() => gate.blocked(), { timeout: 60_000 }).toBe(true);
    gate.release();
    await expect.poll(() => page.evaluate(() => window.__cttyRun.stdout), { timeout: 30_000 }).toContain('delayed-detached');
    await page.evaluate(() => window.__cttyRun.tty.write('x\n'));
    await expect.poll(() => page.evaluate(() => window.__cttyRun.result?.status), { timeout: 20_000 }).toBe(0);
  } finally { await gate.cleanup(); }
});

test('terminal hangup reaches a foreground stage still waiting for its image', async ({ page }) => {
  const hangups = [];
  const gate = await gateImageLoad(page, {
    needle: 'unexpected-start',
    onExit: ({ pid, signal }) => { if (signal === 1) hangups.push(pid); },
  });
  await page.reload();
  await waitForTerminalReady(page);
  const producer = await upload(page, 'hangup', ({ q, text }) => `${ignoreHup} ${q(DROP)} ${q(SET)}
    (call $sayerr ${text('hangup-ready\n')})
    (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 1))
    ${eq('(call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8))', 0)}`);
  const consumer = await upload(page, 'unstarted', ({ say }) => `(if (i32.const 0) (then ${fork})) ${say('unexpected-start\n')}`);
  try {
    hangups.length = 0;
    await startTty(page, [{ path: producer, argv: [producer] }, { path: consumer, argv: [consumer] }]);
    await expect.poll(() => page.evaluate(() => window.__cttyRun.stderr), { timeout: 60_000 }).toContain('hangup-ready');
    await expect.poll(() => gate.blocked(), { timeout: 60_000 }).toBe(true); gate.release();
    await expect.poll(() => hangups.length, { timeout: 30_000 }).toBe(1);
    await page.evaluate(() => window.__cttyRun.tty.write('x\n'));
    await expect.poll(() => page.evaluate(() => window.__cttyRun.result != null), { timeout: 20_000 }).toBe(true);
    expect(await page.evaluate(() => window.__cttyRun.stdout)).not.toContain('unexpected-start');
  } finally { await gate.cleanup(); }
});

test('a fast producer cannot hang up a pipeline consumer still loading its image', async ({ page }) => {
  let exited = false;
  const gate = await gateImageLoad(page, {
    needle: 'proc_fork',
    onExit: () => { exited = true; },
  });
  await page.reload();
  await waitForTerminalReady(page);
  const producer = await upload(page, 'fast', ({ say }) => say('pipeline-data\n'));
  const consumer = await upload(page, 'late-reader', () => `
    (if (i32.const 0) (then ${fork}))
    (i32.store (i32.const 0) (i32.const 300)) (i32.store (i32.const 4) (i32.const 100))
    ${eq('(call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8))', 0)}
    (call $say (i32.const 300) (i32.load (i32.const 8)))`);
  try {
    exited = false;
    await startTty(page, [{ path: producer, argv: [producer] }, { path: consumer, argv: [consumer] }]);
    await expect.poll(() => exited, { timeout: 60_000 }).toBe(true);
    await expect.poll(() => gate.blocked(), { timeout: 60_000 }).toBe(true); gate.release();
    await expect.poll(() => page.evaluate(() => window.__cttyRun.result?.status), { timeout: 30_000 }).toBe(0);
    expect((await page.evaluate(() => window.__cttyRun.stdout)).trim()).toBe('pipeline-data');
  } finally { await gate.cleanup(); }
});
