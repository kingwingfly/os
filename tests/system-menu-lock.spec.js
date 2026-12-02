import { test, expect } from './test.js';
import { terminalSurface, waitForTerminalReady } from './ui.js';

async function execCmd(page, argv, { sudo = false, stdin = '' } = {}) {
  return page.evaluate(
    ({ argv, sudo, stdin }) => window.os.exec([argv], { stdin, sudo }),
    { argv, sudo, stdin },
  );
}

async function waitDesktopReady(page) {
  await waitForTerminalReady(page, 25_000);
  await expect.poll(async () => {
    const comp = await execCmd(page, ['/usr/bin/service', '--json', 'status', 'compositor.service']);
    const shell = await execCmd(page, ['/usr/bin/service', '--user', '--json', 'status', 'desktop-shell.service']);
    try {
      const c = JSON.parse(comp.stdout);
      const s = JSON.parse(shell.stdout);
      return c.unit?.state === 'active' && s.unit?.state === 'active'
        ? { compositorPid: c.unit.pid, shellPid: s.unit.pid }
        : null;
    } catch {
      return null;
    }
  }, { timeout: 20_000 }).not.toBeNull();
}

test('1. desktop boot keeps disabled kubelet.service inactive while explicit start still works', async ({ page }) => {
  await page.goto('/');
  await waitDesktopReady(page);

  const initRes = await execCmd(page, ['/usr/bin/service', '--json', 'status', 'kubelet.service']);
  expect(initRes.status).toBe(0);
  const initUnit = JSON.parse(initRes.stdout).unit;
  expect(initUnit.state).toBe('inactive');
  expect(initUnit.enabled).toBe(false);
  expect(initUnit.pid ?? null).toBeNull();

  const psBefore = await execCmd(page, ['/usr/bin/ps'], { sudo: true });
  expect(psBefore.status).toBe(0);
  expect(psBefore.stdout).not.toContain('/usr/bin/kubelet');

  // Re-activating `graphical.target` or `multi-user.target` must NOT start disabled `kubelet.service`.
  const startGfx = await execCmd(page, ['/usr/bin/service', 'start', 'graphical.target'], { sudo: true });
  expect(startGfx.status).toBe(0);
  const afterGfx = JSON.parse(
    (await execCmd(page, ['/usr/bin/service', '--json', 'status', 'kubelet.service'])).stdout,
  ).unit;
  expect(afterGfx.state).toBe('inactive');
  expect(afterGfx.enabled).toBe(false);

  // Explicit `service start kubelet.service` still works even while disabled, then stops cleanly.
  const startKube = await execCmd(page, ['/usr/bin/service', 'start', 'kubelet.service'], { sudo: true });
  expect(startKube.status).toBe(0);
  await expect.poll(async () => {
    const st = await execCmd(page, ['/usr/bin/service', '--json', 'status', 'kubelet.service']);
    try { return JSON.parse(st.stdout).unit; } catch { return null; }
  }, { timeout: 20_000 }).toMatchObject({ state: 'active', enabled: false });

  const stopKube = await execCmd(page, ['/usr/bin/service', 'stop', 'kubelet.service'], { sudo: true });
  expect(stopKube.status).toBe(0);
  await expect.poll(async () => {
    const st = await execCmd(page, ['/usr/bin/service', '--json', 'status', 'kubelet.service']);
    try { return JSON.parse(st.stdout).unit?.state; } catch { return null; }
  }, { timeout: 15_000 }).toBe('inactive');
});

test('2. clickable top-left wordmark opens macOS-style System Menu and locks/unlocks desktop', async ({ page }) => {
  await page.goto('/');
  await waitDesktopReady(page);

  const wordmark = page.locator('.topbar .wordmark-btn');
  await expect(wordmark).toBeVisible();
  await wordmark.click();

  const menu = page.getByRole('menu', { name: 'System Menu' });
  await expect(menu).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'About This OS' })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'System Settings…' })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: /Lock Screen/ })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'Switch Local Account…' })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'Cloud & Session Picker…' })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'Reboot…' })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'Reboot to Boot Menu' })).toBeVisible();
  await expect(menu.getByRole('menuitem', { name: 'Power Off' })).toBeVisible();
  // Simplified menu must NOT include app launchers or "Restart Graphical Session" (#128).
  await expect(menu.getByRole('menuitem', { name: /Mounts|Applications|Terminal Shell|Restart Graphical Session/ })).toHaveCount(0);

  // "About This OS" opens Settings.
  await menu.getByRole('menuitem', { name: 'About This OS' }).click();
  await expect(menu).toBeHidden();
  await expect(page.locator('.surface[data-app-id="settings"]')).toBeVisible({ timeout: 20_000 });

  // Open System Menu again and trigger Lock Screen.
  await wordmark.click();
  await expect(menu).toBeVisible();
  await menu.getByRole('menuitem', { name: /Lock Screen/ }).click();

  // Lock screen modal appears, greeter.service is active, and topbar/dock become inert.
  const overlay = page.locator('.greeter-modal-overlay');
  await expect(overlay).toBeVisible({ timeout: 15_000 });
  await expect(overlay.locator('[data-role="greeter"]')).toBeVisible();
  await expect(overlay.locator('.greeter-lock-time')).toBeVisible();
  await expect(overlay.getByRole('heading', { name: 'user' })).toBeVisible();

  await expect.poll(async () => {
    const st = await execCmd(page, ['/usr/bin/service', '--json', 'status', 'greeter.service']);
    try { return JSON.parse(st.stdout).unit?.state; } catch { return null; }
  }, { timeout: 10_000 }).toBe('active');

  const inertState = await page.evaluate(() => ({
    topbar: Boolean(document.querySelector('.topbar')?.inert),
    dock: Boolean(document.querySelector('.dock')?.inert),
  }));
  expect(inertState).toEqual({ topbar: true, dock: true });

  // Default account has no password set -> Unlock button dismisses lock screen cleanly.
  const unlockBtn = overlay.getByRole('button', { name: 'Unlock' });
  await expect(unlockBtn).toBeEnabled({ timeout: 10_000 });
  await unlockBtn.click();

  await expect(overlay).toBeHidden({ timeout: 15_000 });
  await expect.poll(async () => {
    const st = await execCmd(page, ['/usr/bin/service', '--json', 'status', 'greeter.service']);
    try { return JSON.parse(st.stdout).unit?.state; } catch { return null; }
  }, { timeout: 10_000 }).toBe('inactive');

  const restoredInert = await page.evaluate(() => ({
    topbar: Boolean(document.querySelector('.topbar')?.inert),
    dock: Boolean(document.querySelector('.dock')?.inert),
  }));
  expect(restoredInert).toEqual({ topbar: false, dock: false });
  await expect(terminalSurface(page)).toBeVisible();
});

test('3. lock screen verifies /etc/shadow password after passwd is set and rejects wrong password', async ({ page }) => {
  await page.goto('/');
  await waitDesktopReady(page);

  // Set a local password for `user` via real `/usr/bin/passwd`.
  const secret = 'os-lock-passphrase-42';
  const pwRes = await execCmd(
    page,
    ['/usr/bin/passwd', 'user'],
    { sudo: true, stdin: `${secret}\n${secret}\n` },
  );
  expect(pwRes.status, pwRes.stderr).toBe(0);

  // Trigger Lock Screen via Quick Settings (Control Center).
  await page.getByRole('button', { name: 'Control Center' }).click();
  const cc = page.getByRole('dialog', { name: 'Control Center' });
  await expect(cc).toBeVisible();
  await cc.getByRole('button', { name: 'Lock Screen' }).click();

  const overlay = page.locator('.greeter-modal-overlay');
  await expect(overlay).toBeVisible({ timeout: 15_000 });
  const pwInput = overlay.locator('#lock-password');
  await expect(pwInput).toBeVisible({ timeout: 10_000 });

  // Wrong password MUST be rejected while keeping greeter.service active and desktop locked!
  await pwInput.fill('wrong-password-123');
  await overlay.getByRole('button', { name: 'Unlock' }).click();
  await expect(overlay.getByRole('alert')).toContainText(/Incorrect password/i, { timeout: 10_000 });
  await expect(overlay).toBeVisible();
  const stillActive = JSON.parse(
    (await execCmd(page, ['/usr/bin/service', '--json', 'status', 'greeter.service'])).stdout,
  ).unit;
  expect(stillActive.state).toBe('active');

  // Correct password unlocks cleanly!
  await pwInput.fill(secret);
  await overlay.getByRole('button', { name: 'Unlock' }).click();
  await expect(overlay).toBeHidden({ timeout: 15_000 });
  await expect.poll(async () => {
    const st = await execCmd(page, ['/usr/bin/service', '--json', 'status', 'greeter.service']);
    try { return JSON.parse(st.stdout).unit?.state; } catch { return null; }
  }, { timeout: 10_000 }).toBe('inactive');

  // Re-lock via Ctrl+Alt+L shortcut works too!
  await page.locator('.topbar').click({ position: { x: 200, y: 12 } });
  await page.keyboard.press('Control+Alt+KeyL');
  await expect(overlay).toBeVisible({ timeout: 15_000 });
  await expect(pwInput).toBeVisible({ timeout: 10_000 });
  await pwInput.fill(secret);
  await pwInput.press('Enter');
  await expect(overlay).toBeHidden({ timeout: 15_000 });
});

test('4. Switch Local Account logs the desktop into another /etc/passwd user without opening su in Terminal', async ({ page }) => {
  await page.goto('/');
  await waitDesktopReady(page);

  const secret = 'alice-pw';
  // Both `useradd --force` and `passwd --short-password` (and vice versa) accept short passwords.
  const addRes = await execCmd(page, ['/usr/bin/useradd', '-m', '--force', 'alice'], { sudo: true });
  expect(addRes.status, addRes.stderr).toBe(0);
  const pwRes = await execCmd(
    page,
    ['/usr/bin/passwd', '--short-password', 'alice'],
    { sudo: true, stdin: `${secret}\n${secret}\n` },
  );
  expect(pwRes.status, pwRes.stderr).toBe(0);

  // `ls /dev/fd`, `ls -l /dev/fd`, `ls -l /dev/fd/`, and `ls -la /proc/self/fd` succeed cleanly
  // (no undefined identity.uid crash and no missing Stat fields for non-kfd descriptors).
  const fdRes = await execCmd(page, [
    '/usr/bin/sh',
    '-c',
    '(ls /dev/fd && ls -l /dev/fd && ls -l /dev/fd/ && ls -la /proc/self/fd) 2>&1',
  ]);
  expect(fdRes.status, fdRes.stdout).toBe(0);
  expect(fdRes.stdout).not.toContain('Cannot read properties');
  expect(fdRes.stdout).not.toContain('unknown io error');
  expect(fdRes.stdout).toContain('/dev/fd -> /proc/self/fd');

  // Open Switch Local Account directly from the top-left wordmark menu.
  await page.locator('.topbar .wordmark-btn').click();
  await page.getByRole('menu', { name: 'System Menu' }).getByRole('menuitem', { name: 'Switch Local Account…' }).click();

  const overlay = page.locator('.greeter-modal-overlay');
  await expect(overlay).toBeVisible({ timeout: 15_000 });
  await expect(overlay.getByRole('heading', { name: 'Switch Local Account' })).toBeVisible();

  const aliceRadio = overlay.getByRole('radio', { name: /alice/i });
  await expect(aliceRadio).toBeVisible({ timeout: 10_000 });
  await aliceRadio.click();

  const pwInput = overlay.locator('#switch-password');
  await expect(pwInput).toBeVisible();
  await pwInput.fill(secret);
  await overlay.getByRole('button', { name: 'Sign in as alice' }).click();

  await expect(overlay).toBeHidden({ timeout: 15_000 });
  await expect.poll(async () => (await page.evaluate(() => window.os.bootStatus()))?.account?.user, { timeout: 15_000 }).toBe('alice');

  // File Explorer MUST relaunch with populated directory contents (never stuck blank!).
  const files = page.locator('.surface[data-app-id="files"] iframe').contentFrame();
  await expect(files.locator('.location')).toHaveValue('/', { timeout: 15_000 });
  await expect(files.locator('.file').first()).toBeVisible({ timeout: 15_000 });

  // Clicking `/dev/pts/ptmx` in File Explorer shows a clean notice instead of hanging Preview.
  await files.locator('.location').fill('/dev/pts');
  await files.locator('.location').press('Enter');
  await expect(files.locator('.file').filter({ hasText: 'ptmx' }).first()).toBeVisible({ timeout: 10_000 });
  await files.locator('.file').filter({ hasText: 'ptmx' }).first().click();
  await expect(files.locator('.file-notice')).toContainText(/character device/i, { timeout: 10_000 });
  await expect(page.locator('.surface[data-app-id="preview"]')).toHaveCount(0);

  // Verify Control Center reflects the switched desktop local account.
  await page.getByRole('button', { name: 'Control Center' }).click();
  await expect(page.getByRole('dialog', { name: 'Control Center' })).toContainText('alice (uid');
});

test('5. standalone /shell.html cursor stays vertically aligned after 22 submitted lines', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto('/shell.html');
  const input = page.getByLabel('Shell input', { exact: true });
  const screen = page.locator('.terminal-screen');
  await expect(input).toBeEnabled({ timeout: 30_000 });
  await expect(screen).toContainText(/[#$]\s*$/, { timeout: 30_000 });

  for (let i = 1; i <= 22; i++) {
    await input.fill(`echo line-${i}`);
    await input.press('Enter');
    await expect(screen).toContainText(`line-${i}`, { timeout: 15_000 });
  }
  await expect(screen).toContainText(/[#$]\s*$/, { timeout: 15_000 });

  const metrics = await page.evaluate(() => {
    const pre = document.querySelector('.terminal-screen');
    const cursor = document.querySelector('.terminal-cursor');
    const form = document.querySelector('.console-surface .command-line');
    if (!pre || !cursor || !form) return null;
    const preRect = pre.getBoundingClientRect();
    const curRect = cursor.getBoundingClientRect();
    const formRect = form.getBoundingClientRect();
    const lineH = parseFloat(getComputedStyle(pre).lineHeight);
    // Find the last non-empty text node inside `.terminal-screen` to measure the real bottom prompt row.
    const walker = document.createTreeWalker(pre, NodeFilter.SHOW_TEXT);
    let lastNode = null;
    while (walker.nextNode()) {
      if (walker.currentNode.nodeValue && walker.currentNode.nodeValue.trim().length > 0) {
        lastNode = walker.currentNode;
      }
    }
    const range = document.createRange();
    range.setStart(lastNode, lastNode.nodeValue.length - 1);
    range.setEnd(lastNode, lastNode.nodeValue.length);
    const lastCharRect = range.getBoundingClientRect();
    return {
      lineH,
      preTop: preRect.top,
      curTop: curRect.top,
      curHeight: curRect.height,
      formTop: formRect.top,
      lastCharTop: lastCharRect.top,
      lastCharBottom: lastCharRect.bottom,
      curMid: (curRect.top + curRect.bottom) / 2,
      lastCharMid: (lastCharRect.top + lastCharRect.bottom) / 2,
    };
  });

  expect(metrics).not.toBeNull();
  expect(Math.abs(metrics.curMid - metrics.lastCharMid)).toBeLessThanOrEqual(3);
  expect(Math.abs(metrics.formTop - metrics.curTop)).toBeLessThanOrEqual(2);
  expect(Math.abs(metrics.curHeight - metrics.lineH)).toBeLessThanOrEqual(1);
});
