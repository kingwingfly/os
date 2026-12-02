import { test, expect } from './test.js';
import { zipOf } from './archive-fixtures.js';
import {
  closePreview,
  pageMkdirp,
  pagePut,
  pageRmrf,
  previewContent,
  previewFrame,
  previewSurface,
  runTerminal,
  waitForTerminalReady,
} from './ui.js';

function minimalPdf() {
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 120] /Contents 4 0 R >>',
    '<< /Length 33 >>\nstream\n0.2 0.6 0.3 rg 10 10 100 60 re f\nendstream',
  ];
  let text = '%PDF-1.4\n';
  const offsets = [];
  for (let i = 0; i < objects.length; i++) {
    offsets.push(Buffer.byteLength(text));
    text += `${i + 1} 0 obj\n${objects[i]}\nendobj\n`;
  }
  const xref = Buffer.byteLength(text);
  text += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`
    + offsets.map(n => String(n).padStart(10, '0') + ' 00000 n \n').join('');
  text += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(text);
}

test('L6c-2 security: hostile Markdown, SVG, .game, and archive payloads execute zero script inside sealed preview', async ({ page }) => {
  const base = '/home/user/preview-sec-' + Date.now().toString(36);
  await page.goto('/');
  await waitForTerminalReady(page);
  await pageMkdirp(page, base, 0o755);
  try {
    // Verify legacy in-page dialog & globals are completely retired.
    expect(await page.evaluate(() => ({
      viewerDialog: !!document.getElementById('viewer'),
      editorDialog: !!document.getElementById('editor'),
      osPreview: typeof window.osPreview,
    }))).toEqual({
      viewerDialog: false,
      editorDialog: false,
      osPreview: 'undefined',
    });

    const hostileMd = [
      '# Hostile Payload',
      '',
      '<script>window.hostileMd = "script";</script>',
      '<iframe src="https://evil.invalid/frame"></iframe>',
      '<img src="x" onerror="window.hostileMd = \'img\'">',
      '<svg onload="window.hostileMd = \'svg\'"></svg>',
      '',
      '[Click bad](javascript:window.hostileMd="js")',
      '![hostile-svg](evil.svg)',
    ].join('\n');
    const hostileSvg = '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" onload="window.hostileSvg=1"><script>window.hostileSvg=2</script><rect width="32" height="32" fill="#2a6"/></svg>';

    await pagePut(page, base + '/hostile.md', hostileMd);
    await pagePut(page, base + '/evil.svg', hostileSvg);
    await pagePut(page, base + '/hostile.zip', zipOf([
      ['../../etc/passwd', 'not-really-passwd'],
      ['<img src=x onerror="window.hostileZip=1">.txt', 'payload'],
    ]));

    const pf = previewFrame(page);

    // 1. Hostile Markdown + embedded hostile SVG inside sealed Document iframe.
    await runTerminal(page, `open ${base}/hostile.md`);
    await expect(previewSurface(page)).toBeVisible();
    await expect(pf.locator('.markdown h1')).toHaveText('Hostile Payload');
    await expect.poll(() => pf.locator('.markdown img[alt="hostile-svg"]').evaluate(el => el.naturalWidth)).toBe(32);

    // Inspect iframe sandbox & CSP sealing.
    const iframeMeta = await previewSurface(page).locator('iframe').first().evaluate(el => ({
      sandbox: el.getAttribute('sandbox'),
      hasCspDefaultNone: el.srcdoc.includes("default-src 'none'"),
      hasCspConnectNone: el.srcdoc.includes("connect-src 'none'"),
      hasCspFrameNone: el.srcdoc.includes("frame-src 'none'"),
    }));
    expect(iframeMeta).toEqual({
      sandbox: 'allow-scripts',
      hasCspDefaultNone: true,
      hasCspConnectNone: true,
      hasCspFrameNone: true,
    });

    expect(await pf.locator('.markdown script, .markdown iframe, .markdown [onerror], .markdown [onload], .markdown a[href^="javascript:"]').count()).toBe(0);
    expect(await page.evaluate(() => [window.hostileMd, window.hostileSvg])).toEqual([undefined, undefined]);
    expect(await pf.locator('body').evaluate(() => [window.hostileMd, window.hostileSvg])).toEqual([undefined, undefined]);
    await closePreview(page);

    // 2. Hostile standalone SVG executes zero script.
    await runTerminal(page, `open ${base}/evil.svg`);
    await expect(pf.locator('.media-frame img')).toHaveAttribute('src', /^data:image\/svg\+xml/);
    await expect.poll(() => pf.locator('.media-frame img').evaluate(el => el.naturalWidth)).toBe(32);
    expect(await page.evaluate(() => window.hostileSvg)).toBeUndefined();
    expect(await pf.locator('body').evaluate(() => window.hostileSvg)).toBeUndefined();
    await closePreview(page);

    // 3. Hostile, unregistered, prototype, and external-URL `.game` manifests rejected with zero embed frame.
    for (const entry of ['../escape', 'signal', '__proto__', 'constructor', 'https://example.com/game.html']) {
      await pagePut(page, base + '/escape.game', JSON.stringify({ engine: 'bevy', entry }), { mode: 0o644, overwrite: true });
      await runTerminal(page, `open ${base}/escape.game`);
      await expect(previewSurface(page)).toBeVisible();
      await expect(previewContent(page)).toContainText('Game entry is not registered');
      await expect(previewSurface(page).locator('iframe.game-embed-frame')).toHaveCount(0);
      await expect(pf.locator('iframe')).toHaveCount(0);
      await closePreview(page);
    }

    // 4. Hostile ZIP with path traversal & HTML filename renders as inert escaped text.
    await runTerminal(page, `open ${base}/hostile.zip`);
    await expect(pf.locator('.archive li', { hasText: '../../etc/passwd' })).toBeVisible();
    await expect(pf.locator('.archive li', { hasText: '<img src=x onerror="window.hostileZip=1">.txt' })).toBeVisible();
    expect(await pf.locator('.archive img').count()).toBe(0);
    expect(await page.evaluate(() => window.hostileZip)).toBeUndefined();
    expect(await pf.locator('body').evaluate(() => window.hostileZip)).toBeUndefined();
    await closePreview(page);
  } finally {
    await pageRmrf(page, base).catch(() => {});
  }
});

test('L6c-2 offline: local Markdown, code, and PDF previews work with zero /api network calls', async ({ page }) => {
  const base = '/home/user/preview-offline-' + Date.now().toString(36);
  await page.goto('/');
  await waitForTerminalReady(page);
  await pageMkdirp(page, base, 0o755);
  try {
    await pagePut(page, base + '/offline.md', '# Offline Works\n\n```rust\nfn ok() -> u32 { 42 }\n```\n');
    await pagePut(page, base + '/offline.pdf', minimalPdf());

    const apiRequests = [];
    await page.route('**/api/**', route => {
      apiRequests.push(route.request().url());
      return route.abort('failed');
    });

    const pf = previewFrame(page);
    await runTerminal(page, `open ${base}/offline.md`);
    await expect(pf.locator('.markdown h1')).toHaveText('Offline Works');
    await expect(pf.locator('.markdown code .hl-keyword').first()).toHaveText('fn');
    await closePreview(page);

    await runTerminal(page, `open ${base}/offline.pdf`);
    await expect(pf.locator('.pdf-toolbar [role=status]')).toHaveText('1 / 1');
    await expect(pf.locator('.pdf-page')).toBeVisible();
    await closePreview(page);

    expect(apiRequests).toEqual([]);
  } finally {
    await page.unroute('**/api/**').catch(() => {});
    await pageRmrf(page, base).catch(() => {});
  }
});

test('WEB-R2-P1-08 security: valid registered .game embed runs in opaque sandbox isolated from desktop origin and storage', async ({ context, page }) => {
  const base = '/home/user/preview-game-sec-' + Date.now().toString(36);
  const probeGameHtml = `<!doctype html><meta charset="utf-8"><script>
    const report = { type: 'game-isolation-report', origin: window.origin, parentBlocked: false, cookieBlocked: false, storageBlocked: false };
    try { void window.parent.document.title; } catch { report.parentBlocked = true; }
    try { void document.cookie; } catch { report.cookieBlocked = true; }
    try { void window.localStorage.getItem('probe'); } catch { report.storageBlocked = true; }
    window.parent.postMessage(report, '*');
  </script><body>probe game</body>`;
  await context.route('**/os-config.json', async route => {
    const res = await route.fetch();
    const json = await res.json();
    json.games = { ...(json.games || {}), probe: '/content/probe-game.html' };
    await route.fulfill({ response: res, body: JSON.stringify(json), contentType: 'application/json' });
  });
  await context.route('**/usr/share/os/config.json', async route => {
    const body = JSON.stringify({ version: 1, games: { probe: '/content/probe-game.html' } });
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      headers: { 'Cross-Origin-Resource-Policy': 'same-origin' },
      body,
    });
  });
  await context.route('**/content/probe-game.html', async route => {
    await route.fulfill({
      status: 200,
      contentType: 'text/html; charset=utf-8',
      headers: { 'Cross-Origin-Resource-Policy': 'same-origin' },
      body: probeGameHtml,
    });
  });
  await page.goto('/');
  await waitForTerminalReady(page);
  await pageMkdirp(page, base, 0o755);
  try {
    await page.evaluate(() => {
      window.__gameIsolationReport = null;
      window.addEventListener('message', e => {
        if (e.data?.type === 'game-isolation-report') {
          window.__gameIsolationReport = { ...e.data, eventOrigin: e.origin };
        }
      });
    });
    await pagePut(page, base + '/probe.game', JSON.stringify({ engine: 'bevy', entry: 'probe' }));
    await runTerminal(page, `open ${base}/probe.game`);
    const gameFrame = previewSurface(page).locator('iframe.game-embed-frame');
    await expect(gameFrame).toBeVisible();
    const attrs = await gameFrame.evaluate(el => ({
      sandbox: el.getAttribute('sandbox'),
      referrerPolicy: el.getAttribute('referrerpolicy'),
      src: el.getAttribute('src'),
    }));
    expect(attrs).toEqual({
      sandbox: 'allow-scripts',
      referrerPolicy: 'no-referrer',
      src: '/content/probe-game.html',
    });
    await expect.poll(() => page.evaluate(() => window.__gameIsolationReport)).toEqual({
      type: 'game-isolation-report',
      origin: 'null',
      eventOrigin: 'null',
      parentBlocked: true,
      cookieBlocked: true,
      storageBlocked: true,
    });
    await closePreview(page);
  } finally {
    await context.unroute('**/os-config.json').catch(() => {});
    await context.unroute('**/usr/share/os/config.json').catch(() => {});
    await context.unroute('**/content/probe-game.html').catch(() => {});
    await pageRmrf(page, base).catch(() => {});
  }
});
