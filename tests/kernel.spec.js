import { test, expect } from './test.js';
import { connectKernel, hookPageKernel } from './service-auth.js';
import { execCmd, runTerminal, terminalScreen, waitForTerminalReady } from './ui.js';

// The client kernel (crates/client-kernel, web/kernel/client.js): one dedicated Worker per tab,
// owning its own isolated LocalProcessTable, local /proc, local cgroups, and lazy ServiceAuth v2
// remote credentials (Contract v2 §2.1). A page's port speaks the HostAdapter v2 envelope
// (web/kernel/protocol.js).

const ENV = ['PWD=/', 'HOME=/guest', 'PATH=/usr/bin', 'LANG=C.UTF-8'];

test('two dedicated kernels are isolated per tab, and each tracks its own processes', async ({ browser }) => {
  const context = await browser.newContext();
  const one = await context.newPage();
  const two = await context.newPage();
  await one.goto('/');
  await two.goto('/');
  const kernelOne = await connectKernel(one, { init: false });
  const kernelTwo = await connectKernel(two, { init: false });
  const first = await kernelOne.value('init');
  const second = await kernelTwo.value('init');
  expect(first.version).toBe(2);
  expect(first.local).toBe(true);
  expect(first.instance_id).toBeTruthy();
  expect(second.instance_id).toBeTruthy();
  expect(first.instance_id).not.toBe(second.instance_id);
  expect(first.boot).not.toBe(second.boot);
  expect((await kernelOne.value('poll', { pids: [1] }))[0]?.pid).toBe(1);
  // Default local account (`user`, uid 1000) starts processes 100% locally with zero network RPCs.
  const boot = await kernelOne.value('boot_status');
  // Advance `kernelOne`'s PID allocator well past `kernelTwo`'s async PID 1 boot services
  // so `kernelTwo` cannot concurrently allocate the same numeric PID during isolation checks.
  const twoMaxPid = Math.max(0, ...(await kernelTwo.value('poll', { pids: [] })).map(p => p.pid));
  const minIsolatedPid = Math.max(100, twoMaxPid + 64);
  const seed = await kernelOne.value('exec', { path: '/usr/bin/coreutils', argv: ['coreutils', 'sleep', '30'], env: ENV, cwd: '/' });
  let lastPid = seed.pid;
  while (lastPid < minIsolatedPid) {
    const child = await kernelOne.value('fork', { pid: seed.pid });
    lastPid = child.pid;
    await kernelOne.value('exit', { pid: child.pid, status: 0 });
    await kernelOne.value('waitchild', { ppid: seed.pid, pid: child.pid });
  }
  await kernelOne.value('exit', { pid: seed.pid, status: 0 });
  await kernelOne.value('wait', { pid: seed.pid });
  const running = await kernelOne.value('exec', { path: '/usr/bin/coreutils', argv: ['coreutils', 'sleep', '30'], env: ENV, cwd: '/' });
  expect(running.pid).toBeGreaterThan(1);
  expect(running.asset).toBe('/usr/bin/coreutils.wasm');
  const polled = await kernelOne.value('poll', { pids: [] });
  expect(polled.map(process => process.pid)).toContain(running.pid);
  const status = await kernelOne.value('getpid', { pid: running.pid });
  expect(status).toEqual({ pid: running.pid, ppid: 1 });
  const seen = await kernelOne.value('poll', { pids: [running.pid] });
  expect(seen[0].uid).toBe(boot.account.uid);
  // Contract v2 §2.1: another tab's kernel instance cannot see, query, or reap tab one's process.
  expect(await kernelTwo.value('poll', { pids: [running.pid] })).toEqual([]);
  expect((await kernelTwo.call('getpid', { pid: running.pid })).err?.errno).toBe('ESRCH');
  expect((await kernelTwo.call('wait', { pid: running.pid })).err?.errno).toBe('ECHILD');
  // End it and reap it inside its owning instance.
  await kernelOne.value('exit', { pid: running.pid, status: 0 });
  expect((await kernelOne.value('poll', { pids: [running.pid] }))[0]?.state).toBe('zombie');
  const reaped = await kernelOne.value('wait', { pid: running.pid });
  expect(reaped.status).toBe(0);
  expect(await kernelOne.value('poll', { pids: [running.pid] })).toEqual([]);
  await context.close();
});

test('a fork copies the registry, and wait gives its status to its parent', async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto('/');
  const kernel = await connectKernel(page);
  const parent = await kernel.value('exec', { path: '/usr/bin/coreutils', argv: ['coreutils', 'sleep', '30'], env: ENV, cwd: '/' });
  const child = await kernel.value('fork', { pid: parent.pid });
  expect(child.pid).not.toBe(parent.pid);
  expect(await kernel.value('getpid', { pid: child.pid })).toEqual({ pid: child.pid, ppid: parent.pid });
  await kernel.value('exit', { pid: child.pid, status: 7 });
  // The parent waits via waitchild: its child's status is waitpid's 7 << 8; init wait may not reap it.
  expect((await kernel.call('wait', { pid: child.pid })).err?.errno).toBe('ECHILD');
  const reaped = await kernel.value('waitchild', { ppid: parent.pid, pid: child.pid });
  expect(reaped.status).toBe(7 << 8);
  await kernel.value('exit', { pid: parent.pid, status: 0 });
  await kernel.value('wait', { pid: parent.pid });
  await context.close();
});

test('cgroups are created, written, attached, listed and removed, as cgroup v2 has them', async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto('/');
  const kernel = await connectKernel(page);
  const process = await kernel.value('exec', { path: '/usr/bin/coreutils', argv: ['coreutils', 'sleep', '30'], env: ENV, cwd: '/' });
  await kernel.value('cgroup_create', { path: '/user/job' });
  await kernel.value('cgroup_set', { path: '/user/job', key: 'memory.max', value: '16777216' });
  await kernel.value('cgroup_set', { path: '/user/job', key: 'pids.max', value: '4' });
  expect((await kernel.call('cgroup_set', { path: '/user/job', key: 'cgroup.freeze', value: '1' })).err.errno).toBe('EOPNOTSUPP');
  await kernel.value('cgroup_attach', { pid: process.pid, path: '/user/job' });
  const stat = await kernel.value('cgroup_stat', { path: '/user/job' });
  expect(stat).toMatchObject({
    path: '/user/job',
    'memory.max': '16777216',
    'pids.max': 4,
    'cgroup.freeze': '0',
    'cgroup.procs': [process.pid],
  });
  expect(await kernel.value('cgroup_list', { path: '/user' })).toContain('/user/job');
  // A value cgroup v2 does not take is refused.
  const refused = await kernel.call('cgroup_set', { path: '/user/job', key: 'cpu.weight', value: '0' });
  expect(refused.err.errno).toBe('EINVAL');
  await kernel.value('exit', { pid: process.pid, status: 0 });
  await kernel.value('wait', { pid: process.pid });
  await kernel.value('cgroup_remove', { path: '/user/job' });
  const gone = await kernel.call('cgroup_stat', { path: '/user/job' });
  expect(gone.err.errno).toBe('ENOENT');
  await context.close();
});

test('the protocol is versioned: another version, an unknown call and a refusal each say so', async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto('/');
  const kernel = await connectKernel(page, { init: false });
  const foreign = await page.evaluate(() => new Promise(resolve => {
    const port = new Worker('/client-kernel.js');
    port.onmessage = ({ data }) => {
      if (data?.id === 1) { port.terminate(); resolve(data); }
    };
    port.postMessage({ v: 1, id: 1, type: 'init' });
  }));
  expect(foreign).toMatchObject({ v: 2, id: 1, err: { errno: 'EPROTONOSUPPORT' } });
  const oldHello = await page.evaluate(() => new Promise(resolve => {
    const port = new Worker('/client-kernel.js');
    port.onmessage = ({ data }) => {
      if (data?.id === 2) { port.terminate(); resolve(data); }
    };
    port.postMessage({ v: 2, id: 2, type: 'hello', boundary: 'host-adapter', versions: [1] });
  }));
  expect(oldHello).toMatchObject({ v: 2, id: 2, err: { errno: 'EPROTONOSUPPORT' } });
  await kernel.value('init');
  const missing = await kernel.call('session_resolve_exec', { file: '/nowhere', argv: ['nowhere'], cwd: '/', searchPath: false });
  expect(missing.err.errno).toBe('ENOENT');
  const unknown = await kernel.call('no_such_call');
  expect(unknown.err.errno).toBe('ENOSYS');
  await context.close();
});

test('a fresh tab auto-logs in as local user:user (uid 1000) signed out of Cloud, and its process runs as that account', async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto('/');
  const kernel = await connectKernel(page);
  const boot = await kernel.value('boot_status');
  const cloud = await kernel.value('cloud_status');
  expect(boot.account).toMatchObject({ user: 'user', group: 'user', uid: 1000, gid: 1000, home: '/home/user', signed_in: true });
  expect(cloud.signed_in).toBe(false);
  await kernel.value('session_begin', { sessionId: 'local-proc', uid: boot.account.uid, gid: boot.account.gid, groups: boot.account.groups });
  const process = await kernel.value('exec', { path: '/usr/bin/coreutils', argv: ['coreutils', 'id'], env: ENV, cwd: '/' });
  const [seen] = await kernel.value('poll', { pids: [process.pid] });
  expect([seen.uid, seen.path, seen.argv]).toEqual([boot.account.uid, '/usr/bin/coreutils', ['coreutils', 'id']]);
  // Instance-local /proc names it while it runs.
  const [status] = (await kernel.value('vfs_sys', {
    sessionId: 'local-proc',
    batch: { calls: [{ pread: { path: `/proc/${process.pid}/status`, count: 4096 } }] },
  })).results;
  expect(status.ok).toBeTruthy();
  const text = Buffer.from(status.ok.data, 'base64').toString();
  expect(text).toContain('Name:\tcoreutils');
  expect(text).toContain(`Uid:\t${boot.account.uid}`);
  await kernel.value('exit', { pid: process.pid, status: 0 });
  await kernel.value('wait', { pid: process.pid });
  const [gone] = (await kernel.value('vfs_sys', {
    sessionId: 'local-proc',
    batch: { calls: [{ pread: { path: `/proc/${process.pid}/status`, count: 4096 } }] },
  })).results;
  expect(gone.err.errno).toBe('ENOENT');
  await context.close();
});

async function listed(page) {
  const res = await execCmd(page, ['/usr/bin/ps']);
  expect(res.status, res.stderr).toBe(0);
  return res.stdout;
}

test('a tab runs processes inside its own isolated kernel instance and closing it leaves other tabs clean', async ({ browser }) => {
  const context = await browser.newContext();
  try {
    const [one, two] = [await context.newPage(), await context.newPage()];
    const kernelOne = await hookPageKernel(one);
    await one.goto('/'); await two.goto('/');
    await kernelOne.ready();
    await waitForTerminalReady(one);
    await waitForTerminalReady(two);
    await runTerminal(one, 'coreutils sleep 120', { wait: false });
    await expect.poll(async () => (await kernelOne.value('poll', { pids: [] })).some(p => p.argv?.join(' ').includes('sleep 120')), { timeout: 15_000 }).toBe(true);
    // Contract v2 §2.1: another tab's kernel instance does not observe tab one's processes.
    expect(await listed(two)).not.toContain('sleep 120');
    // Closing tab one tears down its dedicated Worker instance without affecting tab two.
    await one.close();
    expect(await listed(two)).not.toContain('sleep 120');
    await runTerminal(two, 'printf "tab2-%s\\n" ok');
    await expect(terminalScreen(two)).toContainText('tab2-ok');
    const seq = await execCmd(two, ['/usr/bin/seq', '1']);
    expect(seq.status, seq.stderr).toBe(0);
    expect(seq.stdout.trim()).toBe('1');
  } finally { await context.close(); }
});
