import { readFileSync } from 'node:fs';
import { test, expect, request as playwrightRequest } from './test.js';
import { api, cloudAuth } from './sys.js';
import {
  cloudSignIn,
  execCmd,
  pagePut,
  presentFrame,
  presentSurface,
  runTerminal,
  waitForTerminalReady,
} from './ui.js';

const origin = process.env.OS_TEST_URL || 'http://127.0.0.1:8787';
const rootPassword =
  process.env.OS_TEST_ADMIN_PASSWORD ||
  process.env.OS_PASSWORD ||
  readFileSync('.dev.vars', 'utf8').match(/^ADMIN_PASSWORD=(.+)$/m)?.[1] ||
  readFileSync('.local-password', 'utf8').trim();
let sequence = 0;
const address = name => `presenting-${name}-${Date.now()}-${++sequence}`;

async function registerCloudUser(username, password) {
  const ctx = await playwrightRequest.newContext({
    baseURL: origin,
    extraHTTPHeaders: { Origin: origin, 'CF-Connecting-IP': address('reg-' + username) },
  });
  try {
    const res = await cloudAuth(ctx, 'register', { data: { username, password, create_home: true } });
    expect(res.ok(), await res.text()).toBe(true);
  } finally {
    await ctx.dispose();
  }
}

async function device(browser, username, password) {
  const context = await browser.newContext({ extraHTTPHeaders: { 'CF-Connecting-IP': address(username || 'guest') } });
  const page = await context.newPage();
  await page.goto(origin + '/');
  await page.waitForFunction(() => Boolean(window.os?.cloudSignIn && window.os?.exec));
  await waitForTerminalReady(page);
  if (username) {
    await cloudSignIn(page, username, password);
    await expect(page.locator('.cloud-panel-trigger')).toContainText(`Cloud: ${username}`);
  } else {
    await expect(page.locator('.cloud-panel-trigger')).toContainText('Cloud: Signed out');
  }
  return { context, page };
}

let hostUser, cohostUser, password;
test.beforeAll(async () => {
  const root = await playwrightRequest.newContext({ baseURL: origin, extraHTTPHeaders: { Origin: origin, 'CF-Connecting-IP': address('api') } });
  expect((await api(root, 'login', { data: { password: rootPassword } })).ok()).toBe(true);
  await root.dispose();
  const tag = Date.now().toString(36);
  hostUser = 'host' + tag;
  cohostUser = 'cohost' + tag;
  password = 'presenting-password-' + tag;
  await registerCloudUser(hostUser, password);
  await registerCloudUser(cohostUser, password);
});

test('present CLI hosts a local deck in a WebSocket room; co-host turns slides for followers; stop ends it', async ({ browser }) => {
  const host = await device(browser, hostUser, password);
  const cohost = await device(browser, cohostUser, password);
  const guest = await device(browser);
  const room = 'deck-' + Date.now().toString(36) + ++sequence;
  const localDeck = `/home/user/${room}.slides.md`;
  await pagePut(host.page, localDeck, '# Alpha\n\n---\n\n# Beta\n\n---\n\n# Gamma\n');
  try {
    // 1. Host presents a local file (no CloudFS upload required!) via `present -n <room> <file>`.
    await runTerminal(host.page, `present -n ${room} ${localDeck}`);
    await expect(presentSurface(host.page)).toBeVisible({ timeout: 20_000 });
    const hFrame = presentFrame(host.page);
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Alpha', { timeout: 15_000 });

    // 2. Add persistent co-host via CLI (`present cohost <room> add <user>`).
    const addRes = await execCmd(host.page, ['/usr/bin/present', 'cohost', room, 'add', cohostUser]);
    expect(addRes.status, addRes.stderr).toBe(0);

    // 3. Both co-host and guest join the room!
    await runTerminal(cohost.page, `present join ${room}`);
    await runTerminal(guest.page, `present join ${room}`);
    const cFrame = presentFrame(cohost.page);
    const gFrame = presentFrame(guest.page);
    await expect(cFrame.locator('[data-role-badge]')).toContainText('Co-presenting', { timeout: 15_000 });
    await expect(gFrame.locator('[data-role-badge]')).toContainText(`Following ${hostUser}`, { timeout: 15_000 });
    await expect(gFrame.locator('[data-slide-canvas] h1')).toHaveText('Alpha');

    // 4. Co-host turns slides -> both host and guest immediately advance!
    await cFrame.locator('[data-next-slide]').click();
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Beta', { timeout: 10_000 });
    await expect(gFrame.locator('[data-slide-canvas] h1')).toHaveText('Beta', { timeout: 10_000 });

    // 5. Host stops the room from the UI -> followers see "The presentation ended."
    await hFrame.locator('[data-stop-room]').click();
    await expect(gFrame.locator('[data-ended-banner]')).toBeVisible({ timeout: 10_000 });
    await expect(gFrame.locator('[data-ended-text]')).toContainText('The presentation ended');
  } finally {
    await execCmd(host.page, ['/usr/bin/present', 'stop', room]).catch(() => {});
    for (const d of [host, cohost, guest]) await d.context.close();
  }
});
