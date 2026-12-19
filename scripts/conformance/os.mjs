import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, writeFile, rm, open } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes, createHash } from 'node:crypto';
import { needsPodman, egressImage, startPodman, configureContainerEngine } from '../podman.mjs';
import { launchBrowser } from './cdp.mjs';
import { compilerImage, isSleep, sameSleep, withCleanup, mountHandle, browserOptions, directoryProfile, helperConnection, recordReattach, putFile, mountOutcome, heldProbe } from './fixtures.mjs';
import { ShutdownScope } from '../process.mjs';
import { containerLease } from './containers.mjs';
import { imageStore } from './storage.mjs';
import { RunRecord, recoverInterrupted, runPrefix } from './recovery.mjs';
import { performance } from 'node:perf_hooks';
import { run, targetDir, jsonLines, requireProbeSuccess, ok, ports, start, stop, sourceEvidence, filesystems, operations, probeOperations } from './common.mjs';
import { REPO_ROOT, defaultDistDir, osOutDir, prepareCfWorkspace, workerOutDir } from '../paths.mjs';
import { pqcCloudRegister } from '../../web/pqc-auth-client.js';

// Local VFS batch routed through `web/local-files.js` into the tab's client-kernel `MountNamespace`.
async function batch(page, calls, options = {}) {
  return page.evaluate(async ({ calls, options }) => {
    const response = await fetch('/api/sys', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ calls, ...options }) });
    if (!response.ok) throw new Error('sys HTTP ' + response.status);
    return (await response.json()).results;
  }, { calls, options });
}
async function checked(page, calls, options = {}) {
  const rows = await batch(page, calls, options);
  for (const row of rows) if (row.err) throw new Error(JSON.stringify(row.err));
  return rows.map(row => row.ok);
}
async function put(page, path, bytes) {
  return putFile(calls => checked(page, calls), path, bytes);
}
async function exec(page, path, args = [], cwd = '/') {
  return page.evaluate(async ({ path, args, cwd }) => {
    let error = ''; const started = Date.now();
    const result = await window.os.exec([{ path, argv: [path, ...args] }], { cwd, stdin: '', cancelled: () => Date.now() - started > 120000, onOutput: (fd, text) => { if (fd === 2) error += text; } });
    if (result.status !== 0) throw new Error(`${path}: status ${result.status}: ${error}`);
    return result.stdout;
  }, { path, args, cwd });
}
async function pollUntil(check, predicate, { timeout = 30000, interval = 100, label = 'condition' } = {}) {
  const deadline = Date.now() + timeout;
  let lastValue, lastError;
  while (true) {
    try {
      lastValue = await check();
      lastError = null;
      if (predicate(lastValue)) return lastValue;
    } catch (error) {
      lastError = error;
    }
    if (Date.now() >= deadline) {
      const detail = lastError ? `last error: ${lastError.message}` : `last value: ${JSON.stringify(lastValue)}`;
      assert.fail(`Timed out after ${timeout}ms waiting for ${label} (${detail})`);
    }
    await new Promise(resolve => setTimeout(resolve, Math.min(interval, Math.max(1, deadline - Date.now()))));
  }
}
function elementVisible(selector) {
  const el = document.querySelector(selector);
  if (!el?.checkVisibility?.({ checkVisibilityCSS: true, checkOpacity: true })) return false;
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}
async function isVisible(page, selector) {
  return Boolean(await page.evaluate(elementVisible, selector));
}
async function waitForVisible(page, selector, timeout = 30000) {
  await page.waitForFunction(elementVisible, selector, { timeout });
}
async function waitForHidden(page, selector, timeout = 15000) {
  await page.waitForFunction(sel => {
    const el = document.querySelector(sel);
    if (!el?.checkVisibility?.({ checkVisibilityCSS: true, checkOpacity: true })) return true;
    const rect = el.getBoundingClientRect();
    return rect.width === 0 || rect.height === 0;
  }, selector, { timeout });
}
async function ready(page, url) {
  await page.navigate(url);
  await page.waitForFunction(() => Boolean(window.os?.exec && window.os?.mountLocal && window.os?.cloudSignIn && window.os?.bootStatus), undefined, { timeout: 120000 });
  await waitForVisible(page, '.surface[data-app-id="terminal"]', 120000);
  const terminal = await page.opaqueFrame('.surface[data-app-id="terminal"] iframe', 120000);
  await terminal.waitForFunction(() => document.querySelector('#viewport')?.getAttribute('data-state') === 'idle', undefined, { timeout: 120000 });
}
let loginSeq = 0;
async function waitForUserServices(page) {
  const [creds] = await checked(page, ['getcreds']);
  await pollUntil(async () => {
    const paths = [
      '/run/mount/control.sock',
      '/run/export/control.sock',
      `/run/user/${creds.uid}/desktop-actions.sock`,
    ];
    const rows = await batch(page, paths.map(path => ({ stat: { path } })));
    return rows.every(r => (r.ok?.mode & 0o170000) === 0o140000);
  }, readyState => readyState === true, { timeout: 30000, label: 'user service control sockets' });
  await waitForVisible(page, '.surface[data-app-id="files"]', 30000);
}
async function uploadTool(page, bytes) {
  await page.evaluate(async bytes => {
    await window.os.mountLocal({ name: 'conformance-tool', files: [new File([Uint8Array.from(atob(bytes), c => c.charCodeAt(0))], 'probe')], execute: true, cloud: true });
  }, bytes.toString('base64'));
}
const tool = '/mnt/local/conformance-tool/probe';
async function probe(page, mode, root, alias, cross, creds, extra = []) {
  return jsonLines(await exec(page, tool, [mode, root, alias, cross, String(creds.uid), String(creds.gid), ...extra]));
}

// Register a Cloud/Cluster account via PQC enrollment `/api/cloud-auth/register` (zero raw passwords sent).
// Phase 2 (#133): self-registration lands users solely in their personal workspace `org:personal-<uid>` (zero `org:default`).
async function registerCloudAccount(url, name, password) {
  const body = await pqcCloudRegister(name, password, {
    origin: url,
    createHome: true,
    persistReload: false,
    headers: { 'CF-Connecting-IP': 'register-' + name },
  });
  const uid = Number(body.uid);
  const gid = Number(body.gid ?? body.uid);
  const groups = Array.isArray(body.groups) && body.groups.length ? body.groups : [gid, 65534];
  const home = body.home || ('/guest/' + name);
  return { username: name, uid, gid, groups, home, personalOrg: `org:personal-${uid}` };
}

// Create an explicit shared org + named `cloudfs` claim (`sr:<org>:default:shared`) owned by
// `conformance-a` with `conformance-b` added via consent-based membership (no `org:default`,
// no `root` cross-tenant bypass).
async function provisionSharedCloudfsClaim(page, orgSlug, memberUsername) {
  const execSudo = async (args) => {
    return page.evaluate(async ({ args }) => {
      let err = '';
      const r = await window.os.exec([{ path: '/usr/bin/sysrootctl', argv: ['sysrootctl', ...args] }], {
        cwd: '/',
        stdin: '',
        sudo: true,
        onOutput: (fd, text) => { if (fd === 2) err += text; },
      });
      if (r.status !== 0) throw new Error(`sudo sysrootctl ${args.join(' ')}: status ${r.status}: ${err}`);
      return JSON.parse(r.stdout);
    }, { args });
  };
  const ctx = await execSudo(['context', '--json']);
  assert.equal(ctx.default_sysroot_id, '', 'Phase 2 default_sysroot_id must be empty');
  assert.ok(!ctx.orgs.some(o => o.id === 'org:default'), 'org:default must be retired');
  await execSudo(['org', 'create', orgSlug, '--name', 'Conformance Shared', '--json']);
  const created = await execSudo(['create', orgSlug, 'default', 'shared', '--backing', 'cloudfs', '--json']);
  const generation = Number(created.sysroot?.claim_generation || 1);
  assert.ok(generation >= 1, `expected claim_generation >= 1, got ${JSON.stringify(created)}`);
  await execSudo(['member', 'set', orgSlug, memberUsername, 'member', '--json']);
  return {
    orgSlug,
    nsSlug: 'default',
    slug: 'shared',
    sysrootId: `sr:${orgSlug}:default:shared`,
    generation,
  };
}

async function attachCloudfsClaim(page, claim, mountpoint = '/mnt/cloud') {
  return page.evaluate(async ({ claim, mountpoint }) => {
    let err = '';
    const r = await window.os.exec(
      [{
        path: '/usr/bin/sysrootctl',
        argv: [
          'sysrootctl', 'attach', claim.orgSlug, claim.nsSlug, claim.slug,
          '--mountpoint', mountpoint,
          '--generation', String(claim.generation),
          '--json',
        ],
      }],
      {
        cwd: '/',
        stdin: '',
        sudo: true,
        onOutput: (fd, text) => { if (fd === 2) err += text; },
      },
    );
    if (r.status !== 0) throw new Error(`sysrootctl attach failed (${r.status}): ${err}`);
    return JSON.parse(r.stdout);
  }, { claim, mountpoint });
}

// Provision local OS accounts in local `os-cowfs` `/etc/{passwd,group,shadow}` and sign in to Cloud
// via `window.os.cloudSignIn(...)`; attach an explicit named `cloudfs` claim onto `/mnt/cloud` when
// `cloudClaim` is provided (never relying on retired implicit `sr:default:default:default`).
async function account(browser, url, name, password, bytes, existingContext = null, cloudMeta = null, cloudClaim = null) {
  const cfIp = `conformance-${name}-${++loginSeq}`;
  const context = existingContext || await browser.newContext({
    viewport: { width: 1440, height: 1000 },
  });
  await context.addInitScript(() => { delete globalThis.SharedWorker; });
  const page = await context.newPage();
  // Scope CF-Connecting-IP strictly to cloud-auth requests on the Worker origin so CDP Fetch
  // interception never injects it into cross-origin loopback fetches (e.g. os-local-helper CORS preflight).
  await page.setRequestHeader(url + '/api/cloud-auth/*', 'cf-connecting-ip', cfIp);
  await ready(page, url);
  if (name === 'root') {
    await checked(page, [{ login: { username: 'root', password: '', force: true } }], { sudo: true });
    await page.evaluate(() => window.dispatchEvent(new Event('os:login-changed')));
    await waitForUserServices(page);
  } else {
    // Seed both local creators with distinct primary groups and one shared neutral group locally.
    await batch(page, [{ groupadd: { name: 'conformance-shared' } }], { sudo: true });
    for (const user of ['conformance-a', 'conformance-b']) {
      await batch(page, [{ useradd: { name: user, password, create_home: true } }], { sudo: true });
      await batch(page, [{ usermod: { name: user, groups: 'conformance-shared' } }], { sudo: true });
    }
    await checked(page, [{ login: { username: name, password, force: true } }], { sudo: true });
    await page.evaluate(() => window.dispatchEvent(new Event('os:login-changed')));
    await waitForUserServices(page);
  }
  if (cloudMeta) {
    await page.evaluate(
      ([u, p]) => window.os.cloudSignIn(u, p, { cloud_fs: true, devices: ['archive', 'media', 'present', 'snd'], containers: true, relay: true }),
      [name, password],
    );
    if (cloudClaim) {
      await attachCloudfsClaim(page, cloudClaim, '/mnt/cloud');
    }
  }
  await uploadTool(page, bytes);
  const [localCreds] = await checked(page, ['getcreds']);
  const cloudCreds = cloudMeta
    ? {
        uid: 100_000 + cloudMeta.uid,
        gid: 100_000 + cloudMeta.uid,
        groups: [100_000 + cloudMeta.uid, 65534],
        home: '/mnt/cloud/home-' + cloudMeta.username,
      }
    : null;
  return { context, page, creds: localCreds, cloudCreds };
}

// Read live process snapshots directly from local `/proc` (zero retired `/api/sys` `{proc_poll}` RPCs
// and without spawning an extra child shell that would perturb the process snapshot).
async function readProc(page) {
  return page.evaluate(async () => {
    const dirRes = await fetch('/api/sys', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ calls: [{ getdents: { path: '/proc' } }] }),
    });
    if (!dirRes.ok) throw new Error('proc getdents HTTP ' + dirRes.status);
    const [listed] = (await dirRes.json()).results;
    if (listed.err) throw new Error('proc getdents: ' + listed.err.errno);
    const pids = listed.ok
      .map(e => e.name)
      .filter(n => /^\d+$/.test(n))
      .map(Number)
      .sort((a, b) => a - b);
    const rows = [];
    for (const pid of pids) {
      const [statusRes, cmdlineRes] = await Promise.all([
        fetch(`/api/file?path=${encodeURIComponent(`/proc/${pid}/status`)}`),
        fetch(`/api/file?path=${encodeURIComponent(`/proc/${pid}/cmdline`)}`),
      ]);
      if (!statusRes.ok) continue;
      const statusText = await statusRes.text();
      const cmdRaw = cmdlineRes.ok ? await cmdlineRes.text() : '';
      const argv = cmdRaw ? cmdRaw.replace(/\0+$/, '').split('\0').filter(Boolean) : [];
      const commMatch = /^Name:\s*(.+)$/m.exec(statusText);
      const ppidMatch = /^PPid:\s*(\d+)$/m.exec(statusText);
      const comm = commMatch ? commMatch[1].trim() : (argv[0]?.split('/').at(-1) ?? '');
      const ppid = ppidMatch ? Number(ppidMatch[1]) : 0;
      const path = argv[0] ?? '';
      rows.push({ pid, ppid, comm, name: comm, path, argv });
    }
    return rows;
  });
}

async function timing(page, root, alias, cross, creds) {
  const rows = [];
  requireProbeSuccess(await probe(page, 'latency', root, alias, cross, creds, ['prepare']), 'OS latency prepare failed');
  // Cold = first invocation of this operation in this fresh filesystem/profile;
  // warm = immediate repeat. This does not claim to drop host/provider caches.
  for (const operation of operations) {
    const samples = [];
    for (const temperature of ['cold', 'warm']) {
      const started = performance.now(); let result;
      if (operation === 'ls-usr-bin') result = await exec(page, '/usr/bin/ls', ['-l', '/usr/bin'], root);
      else if (operation === 'shell-first-prompt') {
        result = await page.evaluate(async root => {
          let input, output = '', sent = false, elapsed; const started = performance.now();
          const prompt = () => { if (!sent && output.includes('CONFORMANCE_PROMPT>') && input) { sent = true; elapsed = performance.now() - started; input.write('exit\n'); } };
          const result = await window.os.exec([{ path: '/usr/bin/sh', argv: ['sh', '-i'] }], { cwd: root, stdin: null, tty: true, cancelled: () => performance.now() - started > 120000, environment: { PS1: 'CONFORMANCE_PROMPT> ' }, onTty: t => { input = t; prompt(); }, onOutput: (_fd, text) => { output += text; prompt(); } });
          if (result.status !== 0 || !sent) throw new Error('interactive shell prompt missing'); return elapsed;
        }, root);
      } else {
        const op = probeOperations[operation];
        result = await probe(page, 'latency', root, alias, cross, creds, [op]);
        if (result.some(row => row.errno)) throw new Error('latency I/O failed ' + JSON.stringify(result));
      }
      samples.push({ temperature, milliseconds: Number((operation === 'shell-first-prompt' ? result : performance.now() - started).toFixed(3)) });
    }
    rows.push({ operation, samples });
  }
  return rows;
}
export async function os() {
  run('cargo', ['xtask', 'build', '--web-only'], { stdio: 'inherit' });
  run('cargo', ['build', '--locked', '-p', 'os-conformance', '--target', 'wasm32-wasip1', '--release'], { stdio: 'inherit' });
  run('cargo', ['build', '--locked', '-p', 'os-local-helper', '--release'], { stdio: 'inherit' });
  run('cargo', ['xtask', 'build', '--worker-only'], { stdio: 'inherit' });
  const target = targetDir(), bytes = await readFile(join(target, 'wasm32-wasip1/release/os-conformance.wasm'));
  const runsRoot = join(osOutDir(), 'conformance-runs');
  await mkdir(runsRoot, { recursive: true });
  // A runner killed outright leaves its processes and containers behind; stop those first.
  for (const run of await recoverInterrupted({ dir: runsRoot })) {
    const parts = [`stopped ${run.stopped.join(', ') || 'nothing'}`];
    if (run.survived.length) parts.push('still running after SIGKILL: ' + run.survived.join(', '));
    if (run.unverified.length) parts.push('leader gone, members left running: ' + run.unverified.join(', '));
    if (run.processes.stopped || run.processes.remaining) parts.push(`other processes of the run stopped: ${run.processes.stopped}, still running: ${run.processes.remaining}`);
    if (run.containers) parts.push('containers: ' + JSON.stringify(run.containers));
    console.error(`Recovered interrupted run ${run.state}: ${parts.join('; ')}`);
  }
  const state = await mkdtemp(join(runsRoot, runPrefix));
  const record = new RunRecord(state); await record.save();
  const scope = new ShutdownScope();
  const previousMask = process.umask(0o022);
  scope.add('umask', () => process.umask(previousMask), { always: true });
  let server, browser, persistent, helper, log, podman, compilerEvidence, failure, success = false, reported = false;
  const retained = () => { if (!reported) { reported = true; console.error('Run retained disposable state and logs at ' + state); } };
  // This must run inside close(), before signal/error termination can exit.
  scope.add('retained state notice', () => { if (!success || scope.fatal) retained(); }, { always: true });
  try {
    const [number, inspectorPort] = await ports(2), url = `http://127.0.0.1:${number}`;
    const password = randomBytes(20).toString('hex');
    const envFile = join(state, '.dev.vars');
    await writeFile(envFile, `ADMIN_PASSWORD=${password}\nSESSION_SECRET=${randomBytes(32).toString('hex')}\nFAKE_SALT_SECRET=${randomBytes(32).toString('hex')}\n`, { mode: 0o600 });
    log = await scope.acquire('log', () => open(join(state, 'server.log'), 'w'), file => file.close());
    const serverEnv = {
      ...process.env,
      CF_SEND_TELEMETRY: 'false',
      DO_NOT_TRACK: '1',
      WRANGLER_LOG_PATH: join(state, 'cf-logs'),
      XDG_CONFIG_HOME: join(state, 'cf-config'),
      XDG_CACHE_HOME: join(state, 'cf-cache'),
      OS_CF_DIST_DIR: defaultDistDir(),
      OS_CF_WORKER_ENTRY: join(workerOutDir(), 'entry.js'),
    };
    delete serverEnv.OS_CONFORMANCE_COMPILER_DOCKERFILE;
    if (needsPodman(serverEnv)) {
      const cache = await imageStore(process.env.OS_CONFORMANCE_PODMAN_DIR);
      const storage = join(state, 'storage.conf');
      // Only images persist in the cache. Container metadata, Podman's database and mount state
      // are transient and private to this run, in its own state directory.
      await writeFile(storage, `[storage]\ndriver = "overlay"\ngraphroot = ${JSON.stringify(join(cache, 'storage'))}\nrunroot = ${JSON.stringify(join(state, 'podman-run'))}\ntransient_store = true\n`);
      serverEnv.CONTAINERS_STORAGE_CONF = storage;
      // Resolve the egress image before starting anything; the run fails if it cannot.
      const egress = egressImage(serverEnv, { strict: true });
      podman = await scope.acquire('Podman service', signal => startPodman(serverEnv, { signal, socket: join(state, 'podman.sock'), output: log.fd }), service => service.close());
      await record.addGroup('Podman service', podman.pid);
      configureContainerEngine(serverEnv, { host: podman.socket, egress });
    }
    if (process.env.OS_CONFORMANCE_COMPILER_IMAGE) {
      const image = compilerImage(process.env.OS_CONFORMANCE_COMPILER_IMAGE);
      const inputs = ['package.json', 'package-lock.json', 'containers/compiler/server.mjs', 'web/kernel/transform.js', 'web/kernel/asyncify.js', 'web/kernel/memory.js', 'web/kernel/image.js', 'node_modules/binaryen/index.js', 'node_modules/binaryen/package.json'];
      const expected = Object.fromEntries(await Promise.all(inputs.map(async path => [path, createHash('sha256').update(await readFile(path)).digest('hex')])));
      const script = `import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';console.log(JSON.stringify(Object.fromEntries(${JSON.stringify(inputs)}.map(path=>[path,createHash('sha256').update(readFileSync('/app/'+path)).digest('hex')]))));`;
      const actual = JSON.parse(run(podman ? 'podman' : 'docker', ['run', '--rm', '--network', 'none', image, 'node', '--input-type=module', '-e', script], { env: serverEnv }));
      if (JSON.stringify(actual) !== JSON.stringify(expected)) throw new Error('prebuilt compiler image differs from checkout/locked Binaryen');
      compilerEvidence = { image, verified_sha256: actual };
      const dockerfile = join(state, 'Compiler.Dockerfile'); await writeFile(dockerfile, `FROM ${image}\n`);
      serverEnv.OS_CONFORMANCE_COMPILER_DOCKERFILE = dockerfile;
      console.log('Verified prebuilt compiler source and Binaryen bytes: ' + image);
    }
    // One proxy: it labels this run's containers and, on Podman, drops the swappiness crun refuses.
    const lease = await scope.acquire('containers', () => containerLease(serverEnv, join(state, 'owned-containers.sock'), { stripMemorySwappiness: !!podman }), lease => lease.close());
    await record.setContainers({ engine: podman ? 'podman' : 'docker', label: lease.label });
    const cfWorkspace = prepareCfWorkspace(join(state, 'cf-workspace'));
    server = scope.own('server', () => start(process.execPath, [join(REPO_ROOT, 'scripts/dev.mjs'), '--mode', 'conformance', '--', '--local', '--ip', '127.0.0.1', '--port', String(number), '--inspector-port', String(inspectorPort), '--persist-to', join(state, 'persist'), '--env-file', envFile], { cwd: cfWorkspace, stdio: ['ignore', log.fd, log.fd], env: serverEnv }), stop);
    await record.addGroup('server', server.pid);
    console.log(`Isolated OS at ${url}; temporary state ${state}`);
    const until = Date.now() + 900000;
    while (true) {
      scope.check();
      if (server.spawnError) throw server.spawnError;
      if (server.exitCode !== null || server.signalCode !== null) throw new Error('isolated server exited; inspect ' + join(state, 'server.log'));
      try {
        const response = await fetch(url, { signal: AbortSignal.timeout(2000) });
        // Release the connection now; an unread body would hold its socket until garbage collection.
        await response.body?.cancel();
        if (response.ok) break;
      } catch {}
      if (Date.now() > until) throw new Error('isolated server startup timeout; inspect ' + join(state, 'server.log'));
      await new Promise(r => setTimeout(r, 300));
    }
    const profile = await directoryProfile(join(state, 'profile'), {
      origin: url,
      paths: [join(state, 'directory-handle')],
    });
    browser = await scope.acquire('browser', () => launchBrowser(browserOptions({ userDataDir: profile })), b => b.close());
    await record.addGroup('browser', browser.pid);
    persistent = browser.defaultContext;
    const admin = await account(browser, url, 'root', password, bytes);
    const cloudAccounts = {
      'conformance-a': await registerCloudAccount(url, 'conformance-a', password),
      'conformance-b': await registerCloudAccount(url, 'conformance-b', password),
    };
    const claimOrgSlug = 'conf-' + randomBytes(4).toString('hex');
    const setupAccount = await account(browser, url, 'conformance-a', password, bytes, null, cloudAccounts['conformance-a']);
    const sharedClaim = await provisionSharedCloudfsClaim(setupAccount.page, claimOrgSlug, 'conformance-b');
    await attachCloudfsClaim(setupAccount.page, sharedClaim, '/mnt/cloud');
    await batch(setupAccount.page, [{ mkdir: { path: '/mnt/cloud/home-conformance-a', mode: 0o700 } }]);
    await setupAccount.context.close();
    const observations = {}, latencies = {}, diagnostics = [];
    for (const filesystem of filesystems) {
      console.log('Measuring ' + filesystem);
      const persist = rows => writeFile(join(state, filesystem + '-observations.json'), JSON.stringify(rows, null, 2));
      const [a, b] = await Promise.all([
        account(browser, url, 'conformance-a', password, bytes, filesystem === 'directory-handle' ? persistent : null, cloudAccounts['conformance-a'], sharedClaim),
        account(browser, url, 'conformance-b', password, bytes, null, cloudAccounts['conformance-b'], sharedClaim),
      ]);
      const { page, context } = a;
      const creds = filesystem === 'cloud' ? a.cloudCreds : a.creds;
      const bCreds = filesystem === 'cloud' ? b.cloudCreds : b.creds;
      const neutral = creds.groups.filter(g => g !== creds.gid);
      if (creds.gid === bCreds.gid || neutral.length !== 1 || neutral[0] === bCreds.gid || JSON.stringify(bCreds.groups.filter(g => g !== bCreds.gid)) !== JSON.stringify(neutral)) {
        throw new Error('two-account fixture requires distinct primary groups and one neutral supplementary group');
      }
      const source = join(state, filesystem); await mkdir(source);
      let connection, owner, grant;
      const cross = filesystem === 'browser-storage' ? a.cloudCreds.home + '/cross-browser-storage' : '/mnt/local/cross';
      if (filesystem === 'browser-storage') await checked(page, [{ mkdir: { path: cross, mode: 0o700 } }]);
      else await page.evaluate(() => window.os.mountLocal({ name: 'cross', storage: true, writable: true, cloud: true }));
      // Browser storage's primary/alias intentionally share OPFS. Its crossing
      // target is cloud storage (`/mnt/cloud`), so the third path cannot alias the same tree.
      await put(page, cross + '/target', Buffer.from('target'));
      let primary = filesystem === 'cloud' ? creds.home + '/probe-' + filesystem : '/mnt/local/primary';
      let alias = filesystem === 'cloud' ? creds.home + '/alias' : '/mnt/local/alias';
      if (filesystem === 'directory-handle') await mountHandle(page, source);
      if (filesystem === 'local-helper') {
        helper = scope.own('helper', () => start(join(target, 'release/os-local-helper'), ['--root', source, '--state-dir', join(state, 'helper-state'), '--origin', url, '--write', '--execute'], { stdio: ['ignore', 'pipe', log.fd] }), stop);
        await record.addGroup('helper', helper.pid);
        connection = await helperConnection(helper);
      }
      if (filesystem === 'relay') {
        owner = await account(browser, url, 'conformance-a', password, bytes, null, cloudAccounts['conformance-a'], sharedClaim);
        await owner.page.evaluate(() => window.os.mountLocal({ name: 'source', storage: true, writable: true, cloud: true }));
        await checked(owner.page, [{ chmod: { path: '/mnt/local/source', mode: 0o777 } }]);
        grant = await owner.page.evaluate(() => window.os.shareMount({ path: '/mnt/local/source', name: 'conformance', seconds: 3600 }, { p2p: false }));
        primary = '/mnt/shared/primary'; alias = '/mnt/shared/alias';
      }
      const attach = name => page.evaluate(mountOutcome, { operation: 'attach', filesystem, name, connection, address: grant?.address });
      const requireAttach = async name => { const result = await attach(name); if (result.errno) throw new Error('fixture attach: ' + result.errno); };
      if (filesystem === 'cloud') await checked(page, [{ mkdir: { path: primary, mode: 0o700 } }]);
      else { await requireAttach('primary'); await requireAttach('alias'); }
      // A shared backing tree would invalidate every crossing result. Verify
      // distinct contents before measuring rather than trusting attachment names.
      await put(page, cross + '/fixture-cross-only', Buffer.from('cross'));
      await put(page, primary + '/fixture-primary-only', Buffer.from('primary'));
      for (const path of [primary + '/fixture-cross-only', cross + '/fixture-primary-only']) {
        const [result] = await batch(page, [{ stat: { path } }]);
        if (result.err?.errno !== 'ENOENT') throw new Error('crossing fixture aliases the primary tree: ' + path);
      }
      const rows = await probe(page, filesystem === 'cloud' ? 'basic-cloud' : 'basic', primary, alias, cross, creds);
      await writeFile(join(state, filesystem + '-basic.json'), JSON.stringify(rows, null, 2));

      const linksDir = a.cloudCreds.home + '/links-' + filesystem;
      await checked(page, [{ mkdir: { path: linksDir, mode: 0o700 } }]);
      await put(page, primary + '/target', Buffer.from('target'));
      rows.push(...await probe(page, 'cloud-link', linksDir, alias, filesystem === 'cloud' ? cross : primary, creds));
      if (filesystem !== 'cloud') {
        rows.push(...await probe(page, 'remount-prepare', primary, alias, cross, creds));
        const detached = { case: 'remount', step: 'detach', call: 'umount(mount)', ...await page.evaluate(mountOutcome, { operation: 'detach', path: primary }) };
        rows.push(detached);
        await recordReattach(rows, detached, () => attach('primary'), 'remount', persist);
        rows.push(...await probe(page, 'remount-observe', primary, alias, cross, creds));
        for (const mode of ['hold-open', 'hold-cwd']) {
          const caseName = mode === 'hold-open' ? 'unmount-open' : 'unmount-cwd';
          const heldResult = await heldProbe(page, { tool, args: [mode, primary, alias, cross, String(creds.uid), String(creds.gid)], caseName, path: primary, diagnostics });
          rows.push(...heldResult.rows);
          // Never re-attach while the mount state is unknown or a cancelled probe still runs.
          if (heldResult.failure) { await persist(rows); throw heldResult.failure; }
          await recordReattach(rows, heldResult.detach, () => attach('primary'), caseName, persist);
        }
      }
      rows.push(...await probe(page, 'unsupported', primary, alias, cross, creds));
      // Two authenticated accounts create in one setgid/default-ACL directory.
      const shared = primary + '/two';
      // Export metadata is administered at its source; relay chmod is itself
      // measured above and is not a fixture-setup API.
      const setupPage = owner?.page || page, setupRoot = owner ? '/mnt/local/source' : primary;
      await checked(setupPage, [{ chmod: { path: setupRoot, mode: 0o777 } }, { mkdir: { path: setupRoot + '/two', mode: 0o777 } }, { chown: { path: setupRoot + '/two', gid: neutral[0] } }, { chmod: { path: setupRoot + '/two', mode: 0o2777 } }]);
      const acl = Buffer.from(JSON.stringify({ user: 7, group: 5, other: 0, mask: 5, users: {}, groups: { 65534: 4 } })).toString('base64');
      await checked(setupPage, [{ setxattr: { path: setupRoot + '/two', name: 'system.posix_acl_default', value: acl } }]);
      rows.push(...await probe(page, 'creator', shared, alias, cross, creds, ['a']));
      let bpath = shared;
      if (filesystem === 'cloud') await checked(page, [{ chmod: { path: creds.home, mode: 0o755 } }]);
      else {
        // The only current way for another account to access this private tree is
        // an explicitly authorized export; no account credentials are swapped.
        const exportPage = owner?.page || page;
        const exportPath = owner ? '/mnt/local/source/two' : shared;
        const offered = await exportPage.evaluate(path => window.os.shareMount({ path, name: 'two-creators', seconds: 3600 }, { p2p: false }), exportPath);
        await b.page.evaluate(address => window.os.attachShared({ address, name: 'two-creators', writable: true, cloud: true }, { p2p: false }), offered.address);
        bpath = '/mnt/shared/two-creators';
      }
      rows.push(...await probe(b.page, 'creator', bpath, bpath, bpath, bCreds, ['b']));
      await persist(rows);
      latencies[filesystem] = await timing(page, primary, alias, cross, creds);
      if (filesystem === 'relay') {
        const transport = await page.evaluate(() => window.os.mountTransports());
        if (!transport.mounts.length || transport.mounts.some(m => m.mode !== 'relay')) throw new Error('relay profile did not use relay transport');
      }
      observations[filesystem] = rows;
      if (a.context === persistent) await a.page.close(); else await a.context.close();
      await b.context.close(); await owner?.context.close(); await stop(helper); helper = null;
    }
    const processRows = await processFacts(admin, url);
    const evidence = [
      await sourceEvidence('web/wasi/process.js', ['fd_datasync: fd => attempt(() => syncFd(fd, true))', 'fd_sync: fd => attempt(() => syncFd(fd, false))']),
      await sourceEvidence('web/kernel/client.js', ["exec([['init']]"]),
      await sourceEvidence('web/kernel/page.js', ["path: '/usr/bin/supervise'"]),
    ];
    success = true;
    return { observations, process: processRows, latencies, evidence, diagnostics, compiler: compilerEvidence ?? { dockerfile: 'containers/compiler/Dockerfile' }, browser: browser.version() };
  } catch (error) {
    failure = error; throw error;
  } finally {
    const errors = await scope.close();
    if (success && !scope.fatal && !errors.length) await rm(state, { recursive: true, force: true });
    else retained();
    if (errors.length && !failure) throw new AggregateError(errors.map(e => e.error), 'conformance cleanup failed');
  }
}

async function processFacts(admin, url) {
  const { page, context } = admin;
  const ps = async (target = page) => readProc(target);
  await pollUntil(async () => (await page.evaluate(() => window.os.machineInit()))?.reaper?.state, state => state === 'running', { timeout: 30000, label: 'machineInit reaper running' });
  const [init, boot] = await page.evaluate(() => Promise.all([window.os.machineInit(), window.os.bootStatus()]));
  const initComm = await exec(page, '/usr/bin/cat', ['/proc/1/cmdline']);
  const rows = [ok('startup', 'pid1', 'read /proc/1/cmdline', { comm: initComm.split('\0')[0].split('/').at(-1) })];
  const units = '/root/conformance-services.json';
  await put(page, units, Buffer.from(JSON.stringify({ version: 1, units: [{ name: 'measured', argv: ['sh', '-c', 'echo CONFORMANCE_SERVICE_READY; sleep 60'] }] })));
  await page.evaluate(file => {
    const s = window.conformanceService = { output: '', done: false };
    s.promise = window.os.startLoginServices(file, { tty: true, onOutput: (_fd, text) => { s.output += text; } })
      .then(result => { s.status = result.status; }, error => { s.error = error.errno || 'UNCLASSIFIED_ERROR'; }).finally(() => { s.done = true; });
  }, units);
  await withCleanup(async () => {
    try {
      await page.waitForFunction(() => window.conformanceService.output.includes('CONFORMANCE_SERVICE_READY') || window.conformanceService.done, null, { timeout: 60000 });
    } catch (error) {
      const state = await page.evaluate(() => ({ output: window.conformanceService.output, done: window.conformanceService.done, status: window.conformanceService.status, error: window.conformanceService.error }));
      throw new Error('startup service readiness: ' + JSON.stringify(state), { cause: error });
    }
    const service = await page.evaluate(() => ({ done: window.conformanceService.done, error: window.conformanceService.error }));
    if (service.done) throw new Error('service fixture exited before inspection: ' + JSON.stringify(service));
    await pollUntil(async () => (await page.evaluate(() => window.os.loginSession())).session?.managed?.pid, pid => typeof pid === 'number' && pid > 1, { timeout: 30000, label: 'managed login supervisor PID > 1' });
    const login = await page.evaluate(() => window.os.loginSession()), processes = await ps();
    const supervisor = processes.find(p => p.pid === login.session.managed.pid);
    rows.push(ok('startup', 'ownership', 'inspect live local init, boot status and managed supervisor', {
      role: init.init?.execution?.role ?? boot.stage ?? null,
      reaper: init.reaper?.state ?? null,
      init_owner_is_current_host: Boolean(init.init?.owner && init.init.owner === init.host),
      login_owner_is_current_host: Boolean(login.session?.owner && login.session.owner === login.host),
      service_host_is_login_owner: login.session.managed.host === login.session.owner,
      supervisor_path: supervisor?.path ?? null,
      supervisor_parent_is_pid1: supervisor?.ppid === 1,
    }));
  }, async () => {
    await page.evaluate(async () => { const session = (await window.os.loginSession()).session; if (session?.managed) await window.os.signalLoginServices(session); });
    await page.waitForFunction(() => window.conformanceService.done, null, { timeout: 40000 });
  });
  await pollUntil(async () => (await ps()).some(p => p.argv?.some(a => a.includes('conformance-services') || a.includes('CONFORMANCE_SERVICE_READY')) || p.argv?.[0] === 'sleep'), running => running === false, { timeout: 30000, label: 'login services stopped' });
  const images = rows => [...new Set(rows.map(p => JSON.stringify({ path: p.path, argv: p.argv })))].sort().map(s => JSON.parse(s));
  // Wait for the fixture's completed cat to be reaped before taking the idle
  // Files snapshot; otherwise scheduler timing would leak into the baseline.
  await pollUntil(async () => (await ps()).some(p => p.argv?.includes('/proc/1/cmdline')), running => running === false, { timeout: 30000, label: 'cat /proc/1/cmdline reaped' });
  const before = images(await ps());
  await page.evaluate(() => { void window.os.localMounts(); });
  await waitForVisible(page, '.surface[data-app-id="mounts"]', 30000);
  const mounts = images(await ps());
  const notePath = '/root/conformance-note.txt';
  await put(page, notePath, Buffer.from('hello'));
  // Files and Mounts are visible; open native Editor and Preview GUI surfaces.
  await page.clickSelector('.surface[data-app-id="mounts"] > .titlebar button[aria-label="Close"]');
  await waitForHidden(page, '.surface[data-app-id="mounts"]', 15000);
  await pollUntil(async () => (await ps()).some(p => p.comm === 'mounts'), running => running === false, { timeout: 15000, label: 'mounts process exited' });
  const editorRun = page.evaluate(path => window.os.exec([{ path: '/usr/bin/vim', argv: ['vim', path] }], { cwd: '/', stdin: '' }), notePath);
  const editorSelector = '.surface[data-app-id="editor"]';
  await waitForVisible(page, editorSelector, 30000);
  const editorVisible = await isVisible(page, editorSelector);
  assert.equal(editorVisible, true);
  const editor = images(await ps());
  await page.clickSelector('.surface[data-app-id="editor"] > .titlebar button[aria-label="Close"]');
  await waitForHidden(page, editorSelector, 15000);
  await editorRun;
  await pollUntil(async () => (await ps()).some(p => p.comm === 'editor' || p.comm === 'vim'), running => running === false, { timeout: 15000, label: 'editor/vim process exited' });
  await page.evaluate(path => window.os.open(path), notePath);
  const previewSelector = '.surface[data-app-id="preview"]';
  await waitForVisible(page, previewSelector, 30000);
  const preview = images(await ps());
  rows.push(ok('gui-processes', 'ps', 'open Files/Mounts/Editor/Preview; inspect /proc', {
    files_visible: await isVisible(page, '.surface[data-app-id="files"]'),
    editor_visible: editorVisible,
    preview_visible: await isVisible(page, previewSelector),
    images_with_files: before,
    images_with_mounts: mounts,
    images_with_editor: editor,
    images_with_preview: preview,
  }));
  const tab = await context.newPage(); await ready(tab, url);
  await page.evaluate(() => { window.conformanceSleep = window.os.exec([{ path: '/usr/bin/sleep', argv: ['sleep', '60'] }], { cwd: '/', stdin: '' }); });
  await pollUntil(async () => (await ps()).some(isSleep), found => found === true, { timeout: 30000, label: 'sleep process visible' });
  const one = await ps(), two = await ps(tab);
  const sleep = one.find(isSleep);
  rows.push(ok('tab-pids', 'visibility', 'start sleep in tab A; inspect /proc in tab B', { other_tab_pid_visible: two.some(p => sameSleep(p, sleep)) }));
  await exec(page, '/usr/bin/kill', ['-15', String(sleep.pid)]);
  await tab.close();
  return rows;
}
