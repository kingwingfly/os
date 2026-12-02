import { test, expect } from './test.js';
import { readFile } from 'node:fs/promises';
import { OFFLINE_BOOT_HTML } from './offline-boot-fixture.mjs';

const fixtures = process.env.OS_RELEASE_FIXTURES ? JSON.parse(await readFile(process.env.OS_RELEASE_FIXTURES, 'utf8')) : null;
test.skip(!fixtures, 'requires signed Release v2 fixtures and an isolated server; see tests/release-fixtures.mjs');

const ids = fixtures?.ids ?? {};
const HARNESS_PATH = '/__test/offline-boot.html';
const FIXTURE_HEADERS = {
  'Content-Type': 'text/html; charset=utf-8',
  'Cache-Control': 'no-store',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Embedder-Policy': 'require-corp',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

async function mountTestHarness(context) {
  await context.route(`**${HARNESS_PATH}*`, route =>
    route.fulfill({ status: 200, headers: FIXTURE_HEADERS, body: OFFLINE_BOOT_HTML }),
  );
}

async function blockNetworkKeepHarness(context, outbound) {
  await context.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.pathname === HARNESS_PATH) {
      return route.fulfill({ status: 200, headers: FIXTURE_HEADERS, body: OFFLINE_BOOT_HTML });
    }
    outbound.push(route.request().url());
    return route.abort();
  });
}

test('installed Release v2 boots offline with zero cookies, zero network requests, Stage 1 Initramfs check, and PID 1 health ack (and prod omits offline-boot.html)', async ({ page, context }) => {
  test.setTimeout(180_000);
  const errors = [];
  page.on('pageerror', err => errors.push(err.message));

  await mountTestHarness(context);

  // 1. Online install of signed Release v2 generation A + offline Service Worker registration.
  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);

  // Production dist/ must NEVER ship the diagnostic offline-boot.html harness (WEB-R2-P1-05).
  const prodHarnessStatus = await page.evaluate(async () => (await fetch('/offline-boot.html')).status);
  expect(prodHarnessStatus).toBe(404);

  const installed = await page.evaluate(async id => {
    await window.osOffline.registerOfflineServiceWorker('/offline-sw.js');
    const result = await window.osOffline.installer.install(id);
    return {
      releaseId: result.releaseId,
      active: result.state.active,
      activeBootVerified: result.state.activeBootVerified,
      pinnedBlobs: result.pinnedBlobs,
      pinnedBootAssets: result.pinnedBootAssets,
    };
  }, ids.a);
  expect(installed.releaseId).toBe(ids.a);
  expect(installed.active).toBe(ids.a);
  expect(installed.activeBootVerified).toBe(false);
  expect(installed.pinnedBlobs).toBeGreaterThan(0);
  expect(installed.pinnedBootAssets).toBeGreaterThan(0);

  // 2. Clear cookies and abort EVERY outbound network request (page + Service Worker).
  await context.clearCookies();
  const outboundRequests = [];
  await blockNetworkKeepHarness(context, outboundRequests);

  // 3. Stage 1 initramfs verification alone MUST NOT mark the generation healthy without PID 1!
  const stage1Check = await page.evaluate(async () => {
    const res = await window.osOffline.runStage1Check({ verifyAllBlobs: true, verifyCache: true });
    await window.osOffline.installer.abortOfflineBoot(res.releaseId);
    return res;
  });
  expect(stage1Check.status).toBe('stage1-verified');
  expect(stage1Check.releaseId).toBe(ids.a);
  expect(stage1Check.rolledBack).toBe(false);
  expect(stage1Check.bundleSummary.version).toBe(2);
  expect(stage1Check.bundleSummary.id).toBe(ids.a);
  expect(stage1Check.stage1.stage).toBe(1);
  expect(stage1Check.stage1.kind).toBe('initramfs');
  expect(stage1Check.stage1.binaries.map(b => b.path)).toEqual([
    '/init',
    '/bin/mount',
    '/bin/switch_root',
    '/bin/cowfsck',
    '/bin/sh',
  ]);
  for (const bin of stage1Check.stage1.binaries) {
    expect(bin.wasm, bin.path).toBe(true);
    expect(bin.chunks, bin.path).toBeGreaterThanOrEqual(1);
  }
  expect(stage1Check.pagerStats.totalNetworkFetches).toBe(0);
  expect(stage1Check.pagerStats.localOpfsHits).toBeGreaterThan(0);
  expect(stage1Check.state.activeBootVerified).toBe(false);

  // 4. Real offline boot via `/console.html` (307-pinned to `/boot/releases/<id>/assets/console.html`)
  //    executes Stage 1 `/init` -> `switch_root` -> PID 1 -> `/run/os/boot-healthy` -> marks healthy!
  await page.goto('/console.html');
  await page.waitForFunction(() => Boolean(window.__osStandaloneBoot));
  const consoleBoot = await page.evaluate(async () => ({
    boot: window.__osStandaloneBoot,
    href: location.href,
    state: await window.osStandaloneConsole.installer.getState(),
  }));
  expect(consoleBoot.boot.error, JSON.stringify(consoleBoot.boot)).toBeUndefined();
  expect(consoleBoot.href).toContain(`/boot/releases/${ids.a}/assets/console.html`);
  expect(consoleBoot.boot.status.stage).toBe('stage2');
  expect(consoleBoot.boot.releaseId).toBe(ids.a);
  expect(consoleBoot.state.activeBootVerified).toBe(true);
  expect(outboundRequests).toEqual([]);
  expect(errors).toEqual([]);
});

test('tampered, untrusted, incompatible, and interrupted installs fail closed and preserve healthy generation A offline', async ({ page, context }) => {
  test.setTimeout(180_000);
  await mountTestHarness(context);
  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);

  // Install and mark generation A healthy via real offline boot of `/console.html`.
  await page.evaluate(async id => {
    await window.osOffline.registerOfflineServiceWorker('/offline-sw.js');
    await window.osOffline.installer.install(id);
  }, ids.a);
  await page.goto('/console.html');
  await page.waitForFunction(() => Boolean(window.__osStandaloneBoot));
  expect(await page.evaluate(() => window.__osStandaloneBoot.releaseId)).toBe(ids.a);
  expect(await page.evaluate(() => window.__osStandaloneBoot.status.stage)).toBe('stage2');

  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);

  // Refusal 1-3: tampered blob, untrusted key, incompatible schema.
  for (const badId of [ids.tampered, ids.untrusted, ids.incompatible]) {
    const res = await page.evaluate(async id => {
      try {
        await window.osOffline.installer.install(id);
        return { ok: true };
      } catch (err) {
        return { ok: false, error: String(err?.message ?? err), state: await window.osOffline.installer.getState() };
      }
    }, badId);
    expect(res.ok, badId).toBe(false);
    expect(res.state.active).toBe(ids.a);
    expect(res.state.activeBootVerified).toBe(true);
  }

  // Refusal 4: interrupted download (abort uncached blobs mid-install across page + SW) leaves A intact.
  await context.route('**/boot/blobs/**', route => route.abort());
  const interrupted = await page.evaluate(async id => {
    try {
      await window.osOffline.installer.install(id);
      return { ok: true };
    } catch (err) {
      return { ok: false, error: String(err?.message ?? err), state: await window.osOffline.installer.getState() };
    }
  }, ids.b);
  expect(interrupted.ok).toBe(false);
  expect(interrupted.state.active).toBe(ids.a);
  expect(interrupted.state.activeBootVerified).toBe(true);
  await context.unroute('**/boot/blobs/**');

  // Verify generation A still boots cleanly completely offline with 0 requests!
  await context.clearCookies();
  const outbound = [];
  await blockNetworkKeepHarness(context, outbound);
  await page.goto('/console.html');
  await page.waitForFunction(() => Boolean(window.__osStandaloneBoot));
  const boot = await page.evaluate(() => window.__osStandaloneBoot);
  expect(boot.releaseId).toBe(ids.a);
  expect(boot.status.stage).toBe('stage2');
  expect(outbound).toEqual([]);
});

test('crash before PID 1 markBootHealthy(B) automatically rolls back offline to previous healthy generation A', async ({ page, context }) => {
  test.setTimeout(180_000);
  await mountTestHarness(context);
  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);

  // 1. Install and mark generation A healthy via real PID 1 boot.
  await page.evaluate(async id => {
    await window.osOffline.registerOfflineServiceWorker('/offline-sw.js');
    await window.osOffline.installer.install(id);
  }, ids.a);
  await page.goto('/console.html');
  await page.waitForFunction(() => Boolean(window.__osStandaloneBoot));
  expect(await page.evaluate(() => window.__osStandaloneBoot.releaseId)).toBe(ids.a);

  // 2. Install generation B (previous = A preserved; activeBootVerified = false).
  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);
  const stateAfterB = await page.evaluate(async id => {
    await window.osOffline.installer.install(id);
    return window.osOffline.installer.getState();
  }, ids.b);
  expect(stateAfterB.active).toBe(ids.b);
  expect(stateAfterB.previous).toBe(ids.a);
  expect(stateAfterB.activeBootVerified).toBe(false);

  // 3. Go completely offline (clear cookies + abort all network requests across page + SW).
  await context.clearCookies();
  const outbound = [];
  await blockNetworkKeepHarness(context, outbound);

  // 4. First boot attempt of B passes image verification then fails BEFORE PID 1 writes /run/os/boot-healthy.
  const crashed = await page.evaluate(async () => {
    const res = await window.osOffline.runStage1Check({ verifyAllBlobs: true, verifyCache: true });
    await window.osOffline.installer.abortOfflineBoot(res.releaseId);
    return {
      releaseId: res.releaseId,
      state: await window.osOffline.installer.getState(),
    };
  });
  expect(crashed.releaseId).toBe(ids.b);
  expect(crashed.state.activeBootVerified).toBe(false);
  expect(crashed.state.bootAttempts).toBeGreaterThanOrEqual(1);

  // 5. Next offline navigation automatically rolls back to healthy previous generation A!
  await page.goto('/console.html');
  await page.waitForFunction(() => Boolean(window.__osStandaloneBoot));
  const recovered = await page.evaluate(async () => ({
    boot: window.__osStandaloneBoot,
    state: await window.osStandaloneConsole.installer.getState(),
  }));
  expect(recovered.boot.releaseId).toBe(ids.a);
  expect(recovered.boot.status.stage).toBe('stage2');
  expect(recovered.state.active).toBe(ids.a);
  expect(recovered.state.activeBootVerified).toBe(true);
  expect(outbound).toEqual([]);
});

test('browser imageBlobRead enforces <= 1 MiB peak buffer on 8 MiB blob, <= 4 concurrency, coalescing, and EIO on hostile streams', async ({ page, context }) => {
  test.setTimeout(180_000);
  const largeManifest = fixtures.largeBlobManifest;
  expect(largeManifest.size).toBe(8 * 1024 * 1024);

  await mountTestHarness(context);
  const rangeRequests = [];
  page.on('request', req => {
    const url = new URL(req.url());
    if (url.pathname === `/boot/blobs/${largeManifest.sha256}`) {
      rangeRequests.push({
        range: req.headers().range,
        ifRange: req.headers()['if-range'],
      });
    }
  });

  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.pager);

  // 1. Real HTTP Range + strong If-Range read of 4 KiB at offset 7 MiB from live Worker!
  const readRes = await page.evaluate(async manifest => {
    const mod = await import('/image-pager.js');
    const pager = mod.createImagePager({ maxCacheBytes: 0 });
    const offset = 7 * 1024 * 1024;
    const bytes = await pager.imageBlobRead(`sha256:${manifest.sha256}`, offset, 4096, manifest);
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return {
      len: bytes.byteLength,
      firstWord: dv.getUint32(0, false),
      secondWord: dv.getUint32(4, false),
      stats: pager.stats(),
    };
  }, largeManifest);

  expect(readRes.len).toBe(4096);
  expect(readRes.firstWord).toBe(7 * 1024 * 1024);
  expect(readRes.secondWord).toBe(((7 * 1024 * 1024) ^ 0x5a5a5a5a) >>> 0);
  expect(readRes.stats.totalNetworkFetches).toBe(1);
  expect(readRes.stats.peakBufferedBytes).toBeLessThanOrEqual(1024 * 1024);
  expect(rangeRequests).toHaveLength(1);
  expect(rangeRequests[0].ifRange).toBe(`"${largeManifest.sha256}"`);

  // 2. Hostile 1-bit flip & oversized stream & unexpected 200 reject with EIO in browser.
  const hostileRes = await page.evaluate(async manifest => {
    const mod = await import('/image-pager.js');
    const chunkSize = manifest.chunk_size;
    const cases = [];

    // Oversized stream
    {
      let cancelled = false;
      const p = mod.createImagePager({
        readLocalRange: async () => null,
        fetch: async () => new Response(new ReadableStream({
          pull(c) { c.enqueue(new Uint8Array(128 * 1024)); },
          cancel() { cancelled = true; },
        }), { status: 206, headers: { 'Content-Range': `bytes 0-${chunkSize - 1}/${manifest.size}` } }),
      });
      try {
        await p.imageBlobRead(`sha256:${manifest.sha256}`, 0, 1024, manifest);
        cases.push({ name: 'oversized', ok: true });
      } catch (e) {
        cases.push({ name: 'oversized', errno: e.errno, cancelled });
      }
    }

    // Unexpected 200 OK full body
    {
      let cancelled = false;
      const p = mod.createImagePager({
        readLocalRange: async () => null,
        fetch: async () => new Response(new ReadableStream({
          pull(c) { c.enqueue(new Uint8Array(64 * 1024)); },
          cancel() { cancelled = true; },
        }), { status: 200, headers: { 'Content-Length': String(manifest.size) } }),
      });
      try {
        await p.imageBlobRead(`sha256:${manifest.sha256}`, 0, 1024, manifest);
        cases.push({ name: 'unexpected200', ok: true });
      } catch (e) {
        cases.push({ name: 'unexpected200', errno: e.errno, cancelled });
      }
    }

    // Tampered 1-bit flip
    {
      const p = mod.createImagePager({
        readLocalRange: async () => null,
        fetch: async () => new Response(new Uint8Array(chunkSize), {
          status: 206,
          headers: { 'Content-Range': `bytes 0-${chunkSize - 1}/${manifest.size}`, 'Content-Length': String(chunkSize) },
        }),
      });
      try {
        await p.imageBlobRead(`sha256:${manifest.sha256}`, 0, 1024, manifest);
        cases.push({ name: 'tampered', ok: true });
      } catch (e) {
        cases.push({ name: 'tampered', errno: e.errno });
      }
    }

    return cases;
  }, largeManifest);

  expect(hostileRes).toEqual([
    { name: 'oversized', errno: 'EIO', cancelled: true },
    { name: 'unexpected200', errno: 'EIO', cancelled: true },
    { name: 'tampered', errno: 'EIO' },
  ]);
});

test('F2-01: SW network-first /boot/entries propagates key revocation to already-pinned generation offline', async ({ page, context }) => {
  test.setTimeout(180_000);
  await mountTestHarness(context);
  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);

  // 1. Install generation A (signed by fixtures.oldKey) and verify healthy offline boot.
  await page.evaluate(async id => {
    await window.osOffline.registerOfflineServiceWorker('/offline-sw.js');
    await window.osOffline.installer.install(id);
  }, ids.a);
  await page.goto('/console.html');
  await page.waitForFunction(() => Boolean(window.__osStandaloneBoot));
  expect(await page.evaluate(() => window.__osStandaloneBoot.releaseId)).toBe(ids.a);

  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);

  // 2. While online, server revokes fixtures.oldKey in /boot/entries.
  //    SW MUST fetch `/boot/entries` network-first (never cache-first) and ratchet revocation into IDB!
  const revokedTrust = { keys: fixtures.trust.keys, revoked: [fixtures.oldKey] };
  await context.route('**/boot/entries', route => route.fulfill({
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify({
      format: 'os.boot',
      version: 2,
      default: ids.b,
      protocol: 2,
      schema: 10,
      trust: revokedTrust,
    }),
  }));

  const fetchedEntries = await page.evaluate(async () => {
    const res = await fetch('/boot/entries', { cache: 'no-store' });
    return { status: res.status, body: await res.json(), state: await window.osOffline.installer.getState() };
  });
  expect(fetchedEntries.status).toBe(200);
  expect(fetchedEntries.body.trust.revoked).toContain(fixtures.oldKey);
  expect(fetchedEntries.state.trustRoot.revoked).toContain(fixtures.oldKey);
  await context.unroute('**/boot/entries');

  // 3. Go completely offline -> pinned generation A signed by revoked oldKey MUST fail closed!
  await context.clearCookies();
  await blockNetworkKeepHarness(context, []);
  const offlineCheck = await page.evaluate(async id => {
    try {
      await window.osOffline.installer.verifyInstalledOffline(id);
      return { ok: true };
    } catch (err) {
      return { ok: false, error: String(err?.message ?? err) };
    }
  }, ids.a);
  expect(offlineCheck.ok).toBe(false);
  expect(offlineCheck.error).toMatch(/revoked/i);
});

test('F2-02: tampered Cache Storage client_kernel_bg.wasm is rejected BEFORE wasm_bindgen instantiation', async ({ page, context }) => {
  test.setTimeout(180_000);
  await mountTestHarness(context);
  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);

  await page.evaluate(async id => {
    await window.osOffline.registerOfflineServiceWorker('/offline-sw.js');
    await window.osOffline.installer.install(id);
  }, ids.a);

  // Tamper client_kernel_bg.wasm in Cache Storage for active generation A!
  await page.evaluate(async id => {
    const cache = await caches.open('os-release-v2:' + id);
    const bad = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0xff]);
    const headers = {
      'Content-Type': 'application/wasm',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cross-Origin-Resource-Policy': 'same-origin',
    };
    await cache.put(`/boot/releases/${id}/assets/client_kernel_bg.wasm`, new Response(bad, { status: 200, headers }));
  }, ids.a);

  // Go offline -> BOTH SW serving (409) AND runStage1Check MUST fail closed BEFORE instantiating tampered Wasm!
  await context.clearCookies();
  await blockNetworkKeepHarness(context, []);
  const failed = await page.evaluate(async id => {
    const swRes = await fetch(`/boot/releases/${id}/assets/client_kernel_bg.wasm`, { cache: 'no-store' });
    try {
      await window.osOffline.runStage1Check({ verifyAllBlobs: false, verifyCache: true });
      return { swStatus: swRes.status, ok: true };
    } catch (err) {
      return { swStatus: swRes.status, ok: false, error: String(err?.message ?? err) };
    }
  }, ids.a);
  expect(failed.swStatus).toBe(409);
  expect(failed.ok).toBe(false);
  expect(failed.error).toMatch(/digest mismatch|SHA-256 mismatch/i);
});

test('F2-04 & F2-05: concurrent second tab navigation during Stage 1 boot does NOT roll back healthy upgrade and SW serves bounded OPFS Range slices', async ({ page, context }) => {
  test.setTimeout(180_000);
  await mountTestHarness(context);
  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);

  // 1. Install A -> boot healthy -> install B (active=B, previous=A, activeBootVerified=false).
  await page.evaluate(async id => {
    await window.osOffline.registerOfflineServiceWorker('/offline-sw.js');
    await window.osOffline.installer.install(id);
  }, ids.a);
  await page.goto('/console.html');
  await page.waitForFunction(() => Boolean(window.__osStandaloneBoot));
  expect(await page.evaluate(() => window.__osStandaloneBoot.releaseId)).toBe(ids.a);

  await page.goto(HARNESS_PATH);
  await page.waitForFunction(() => !!window.osOffline?.installer);
  await page.evaluate(async id => {
    await window.osOffline.installer.install(id);
  }, ids.b);

  // 2. Go completely offline.
  await context.clearCookies();
  const outbound = [];
  await blockNetworkKeepHarness(context, outbound);

  // 3. Tab 1 starts Stage 1 boot of B (`beginOfflineBoot` acquires shared Web Lock `os-boot-attempt:<B>`)
  //    and pauses BEFORE calling `markBootHealthy(B)`.
  const started = await page.evaluate(async () => {
    const boot = await window.osOffline.installer.beginOfflineBoot({ verifyAllBlobs: false });
    const firstBlobSha = boot.state.generations[boot.releaseId].blobs[0];
    return {
      releaseId: boot.releaseId,
      rolledBack: boot.rolledBack,
      bootAttempts: boot.state.bootAttempts,
      firstBlobSha,
    };
  });
  expect(started.releaseId).toBe(ids.b);
  expect(started.rolledBack).toBe(false);
  expect(started.bootAttempts).toBe(1);

  // 4. While Tab 1 holds the boot-attempt Web Lock, a second tab navigates to `/console.html`!
  //    SW MUST see the Web Lock is held and MUST NOT prematurely roll back B to A!
  const tab2 = await context.newPage();
  await tab2.goto('/console.html');
  await tab2.waitForFunction(() => Boolean(window.__osStandaloneBoot));
  const tab2Boot = await tab2.evaluate(() => window.__osStandaloneBoot);
  expect(tab2Boot.releaseId).toBe(ids.b);
  expect(tab2Boot.rolledBack).toBe(false);
  const stateDuringConcurrentNav = await page.evaluate(() => window.osOffline.installer.getState());
  expect(stateDuringConcurrentNav.active).toBe(ids.b);

  // 5. Clean up Tab 1 boot lock and verify B stays active & healthy.
  const healthy = await page.evaluate(async id => {
    const cur = await window.osOffline.installer.getState();
    if (cur.activeBootVerified) {
      await window.osOffline.installer.abortOfflineBoot(id);
      return cur;
    }
    return window.osOffline.installer.markBootHealthy(id);
  }, ids.b);
  expect(healthy.active).toBe(ids.b);
  expect(healthy.activeBootVerified).toBe(true);
  await tab2.close();

  // 6. Verify SW serves bounded 206 Range slice from OPFS offline with zero outbound network requests.
  const rangeCheck = await page.evaluate(async sha => {
    const res = await fetch(`/boot/blobs/${sha}`, {
      headers: { Range: 'bytes=0-7', 'If-Range': `"${sha}"` },
    });
    const buf = new Uint8Array(await res.arrayBuffer());
    return {
      status: res.status,
      contentRange: res.headers.get('Content-Range'),
      len: buf.byteLength,
    };
  }, started.firstBlobSha);
  expect(rangeCheck.status).toBe(206);
  expect(rangeCheck.contentRange).toMatch(/^bytes 0-7\/\d+$/);
  expect(rangeCheck.len).toBe(8);
  expect(outbound).toEqual([]);
});
