import { test, expect } from './test.js';
import {
  filesFrame,
  mountsFrame,
  pageMkdirp,
  pagePut,
  pageRmrf,
  terminalInput,
  terminalScreen,
  terminalSurface,
  terminalViewport,
  waitForDesktopReady,
  waitForMountsReady,
} from './ui.js';

async function ready(page) { await page.goto('/'); await waitForDesktopReady(page); }

test('Applications opens existing desktop windows and stays anchored to its dock button', async ({ page, context }) => {
  await ready(page);
  await expect(page.getByRole('link', { name: 'Start session', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'App windows', exact: true })).toHaveCount(0);
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    const trigger = page.getByRole('button', { name: 'Applications', exact: true });
    await trigger.click(); const menu = page.getByRole('menu', { name: 'Applications', exact: true });
    // Move pointer off the dock icon so `.dock-item:hover` (`scale(1.1)`, shifting `a.x` ~2.18px)
    // and `.launcher`'s `glass-pop-in` animation settle before asserting anchor alignment.
    await page.mouse.move(0, 0);
    await expect.poll(async () => {
      const [a, b] = await Promise.all([trigger.boundingBox(), menu.boundingBox()]);
      if (!a || !b) return null;
      return {
        anchored: Math.abs(b.x - a.x) < 2,
        above: b.y + b.height < a.y,
        fits: b.x + b.width <= width,
      };
    }, { timeout: 5_000 }).toEqual({ anchored: true, above: true, fits: true });
    await menu.getByRole('menuitem', { name: 'Terminal', exact: true }).click();
    await expect(terminalSurface(page)).toHaveAttribute('data-focused', 'true'); expect(context.pages()).toHaveLength(1);
    await trigger.click(); await trigger.press('Escape'); await expect(menu).toBeHidden();
  }
});

test('isolated processes fork, supervise services and interrupt unbounded terminal output', async ({ page }) => {
  test.setTimeout(120000); await ready(page);
  expect(await page.evaluate(() => ({ isolated: crossOriginIsolated, shared: typeof SharedArrayBuffer }))).toEqual({ isolated: true, shared: 'function' });
  const result = await page.evaluate(() => window.os.exec([['/usr/bin/sh', '-c', 'printf fork-ok; /usr/bin/true']], { stdin: '' }));
  expect(result).toMatchObject({ status: 0, stdout: 'fork-ok' });
  const base = '/tmp/desktop-runtime-' + crypto.randomUUID(); await pageMkdirp(page, base, 0o700);
  try {
    await pagePut(page, base + '/services.json', JSON.stringify({ version: 1, units: [{ name: 'ticker', argv: ['/usr/bin/sh', '-c', 'while :; do echo SERVICE_TICK; sleep 0.2; done'], stop_timeout_ms: 1000 }] }));
    const field = terminalInput(page), viewport = terminalViewport(page), screen = terminalScreen(page);
    await field.fill('supervise ' + base + '/services.json'); await field.press('Enter');
    await expect(screen).toContainText('SERVICE_TICK');
    await field.press('Control+c'); await expect(viewport).toHaveAttribute('data-state', 'idle', { timeout: 10000 });
    await field.fill('yes'); await field.press('Enter');
    await expect(viewport).not.toHaveAttribute('data-state', 'idle');
    await expect(screen).toContainText('y');
    await field.press('Control+c'); await expect(viewport).toHaveAttribute('data-state', 'idle', { timeout: 10000 });
    await expect(screen).not.toContainText('output larger than');
  } finally { await pageRmrf(page, base); }
});

test('interactive shell prompt shows identity and follows cd without an extra start action', async ({ page }) => {
  await page.goto('/shell.html'); const input = page.getByLabel('Shell input', { exact: true }), screen = page.locator('.terminal-screen');
  await expect(input).toBeEnabled(); await expect(screen).toContainText(/user@os:[^\n]* \$\s*$/);
  await expect(page.getByRole('button', { name: 'Start shell', exact: true })).toBeHidden();
  await input.fill('cd /tmp'); await input.press('Enter');
  await expect(screen).toContainText(/@os:\/tmp \$\s*$/);
  await input.fill('exit'); await input.press('Enter');
  await expect(page.getByRole('button', { name: 'Start shell', exact: true })).toBeVisible();
});

test('missing isolation refuses command admission instead of running a broken sequential fallback', async ({ page, context }) => {
  await context.route('**/*', async route => {
    if (route.request().resourceType() !== 'document') return route.continue();
    const response = await route.fetch(), headers = response.headers();
    delete headers['cross-origin-opener-policy']; delete headers['cross-origin-embedder-policy'];
    await route.fulfill({ response, headers });
  });
  await page.goto('/'); await expect(page.locator('.execution-notice')).toContainText('isolated browser page');
  let admissions = 0; page.on('request', request => { if (request.method() === 'POST' && new URL(request.url()).pathname === '/api/sys' && request.postDataJSON()?.calls?.some(call => call.execve?.argv?.includes('yes'))) admissions++; });
  await expect(page.evaluate(() => window.os.exec([['/usr/bin/yes']], { stdin: '' }))).rejects.toThrow(/isolated browser page/);
  expect(admissions).toBe(0);
  await context.unrouteAll({ behavior: 'wait' });
});

test('unavailable browser storage explains the supported alternatives without creating a mount', async ({ page }) => {
  // OPFS is acquired in the kernel worker, not passed from the page. Inject the
  // storage failure in that execution host so the real admission path is tested.
  await page.route(/\/client-kernel\.js(?:\?|$)/, async route => {
    const response = await route.fetch();
    await route.fulfill({ response, body: "navigator.storage.getDirectory = () => Promise.reject(new DOMException('Unavailable', 'UnknownError'));\n" + await response.text() });
  });
  await ready(page); await filesFrame(page).locator('.files-mounts').click();
  await waitForMountsReady(page);
  const win = mountsFrame(page);
  await win.getByRole('tab', { name: 'Add / Connect', exact: true }).click();
  await win.locator('[data-add-mode="storage"]').click();
  await win.getByRole('button', { name: 'Mount storage', exact: true }).click();
  await expect(win.locator('.mount-notice')).toContainText('Browser storage is unavailable in this session');
  expect(await page.evaluate(() => window.os.localMountList())).toEqual([]);
  await win.locator('[data-add-mode="host"]').click();
  const direct = await page.evaluate(() => typeof showDirectoryPicker === 'function');
  await expect(win.locator('[data-connect]')).toHaveText(direct ? 'Choose folder…' : 'Connect folder');
});
