import { readFileSync } from 'node:fs';
import { test, expect, request as playwrightRequest } from './test.js';
import { api, cloudAuth, entry, mkdirp, names, program, put, rmrf } from './sys.js';
import {
  cloudSignIn,
  execCmd,
  pageCall,
  pageErrno,
  pagePut,
  presentFrame,
  presentSurface,
  previewFrame,
  runTerminal,
  terminalScreen,
  waitForTerminalReady,
} from './ui.js';

const origin = process.env.OS_TEST_URL || 'http://127.0.0.1:8787';
const rootPassword =
  process.env.OS_TEST_ADMIN_PASSWORD ||
  process.env.OS_PASSWORD ||
  readFileSync('.dev.vars', 'utf8').match(/^ADMIN_PASSWORD=(.+)$/m)?.[1] ||
  readFileSync('.local-password', 'utf8').trim();
const file = path => '/api/file?path=' + encodeURIComponent(path);
const cloudPath = path => '/mnt/cloud' + path;
const browserEnv = { ...process.env }; delete browserEnv.DISPLAY;
test.use({ launchOptions: { env: browserEnv, args: ['--ozone-platform=headless', '--use-gl=angle', '--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--use-fake-device-for-media-stream', '--use-fake-ui-for-media-stream'] } });

let sequence = 0;
const address = name => `live-${name}-${Date.now()}-${++sequence}`;
const shown = page => previewFrame(page).locator('.slides-current .slide:visible');
const listed = directory => names(root, directory);
const realtime = async () => Boolean(process.env.REALTIME_APP_ID && process.env.REALTIME_APP_TOKEN);

async function registerCloudUser(username, password) {
  const ctx = await playwrightRequest.newContext({
    baseURL: origin,
    extraHTTPHeaders: { Origin: origin, 'CF-Connecting-IP': address('reg-' + username) },
  });
  try {
    const res = await cloudAuth(ctx, 'register', { data: { username, password, create_home: true } });
    expect(res.ok(), await res.text()).toBe(true);
    const status = await cloudAuth(ctx, 'status');
    expect(status.ok(), await status.text()).toBe(true);
    return (await status.json()).uid;
  } finally {
    await ctx.dispose();
  }
}

async function device(browser, username, password, { onRequest } = {}) {
  const context = await browser.newContext({ permissions: ['microphone'], extraHTTPHeaders: { 'CF-Connecting-IP': address(username || 'guest') } });
  const page = await context.newPage();
  if (onRequest) page.on('request', onRequest);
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

async function switchThemeViaQuickSettings(page, mode) {
  const popover = page.locator('.cc-popover');
  if (!(await popover.isVisible().catch(() => false))) {
    await page.locator('.topbar-qs-btn').click();
    await expect(popover).toBeVisible();
  }
  await popover.locator('button', { hasText: mode === 'dark' ? 'Dark' : 'Light' }).click();
  await expect.poll(() => page.evaluate(() => document.documentElement.dataset.theme)).toBe(mode);
  if (await popover.isVisible().catch(() => false)) {
    await page.locator('.topbar-qs-btn').click();
    await expect(popover).toBeHidden();
  }
}

async function assertHoveredButtonContrast(btn) {
  await expect(btn).toBeVisible();
  await btn.hover();
  await expect.poll(async () => {
    const { hovered, color, backgroundColor } = await btn.evaluate(el => {
      const cs = getComputedStyle(el);
      return { hovered: el.matches(':hover'), color: cs.color, backgroundColor: cs.backgroundColor };
    });
    const nonTransparent = Boolean(
      backgroundColor &&
      backgroundColor !== 'transparent' &&
      backgroundColor !== 'rgba(0, 0, 0, 0)',
    );
    return hovered && nonTransparent && Boolean(color) && color !== backgroundColor;
  }).toBe(true);
}

let root, name, cohostName, password, base;
test.beforeAll(async () => {
  root = await playwrightRequest.newContext({ baseURL: origin, extraHTTPHeaders: { Origin: origin, 'CF-Connecting-IP': address('api') } });
  expect((await api(root, 'login', { data: { password: rootPassword } })).ok()).toBe(true);
  const tag = Date.now().toString(36);
  name = 'live' + tag;
  cohostName = 'cohost' + tag;
  password = 'live-password-' + Date.now();
  await registerCloudUser(name, password);
  await registerCloudUser(cohostName, password);
  base = '/live-' + tag;
  await mkdirp(root, base);
  expect((await program(root, ['chown', name, base])).ok()).toBe(true);
});

test.afterAll(async () => {
  await rmrf(root, base);
  await root.dispose();
});

async function deck() {
  const stem = 'talk' + Date.now().toString(36) + ++sequence;
  const path = `${base}/${stem}.slides.md`;
  expect((await put(root, file(path), { data: '# One\n\n---\n\n# Two\n\n---\n\n# Three\n' })).status()).toBe(201);
  expect((await program(root, ['chown', name, path])).ok()).toBe(true);
  return { stem, path, cloud: cloudPath(path) };
}

test('/dev/present is completely removed; generic /api/ws/channels supports arbitrary apps (chat pub/sub + state + ACL)', async ({ browser }) => {
  const host = await device(browser, name, password);
  const guest = await device(browser);
  const chan = 'chat-' + Date.now().toString(36) + ++sequence;
  try {
    // 1. `/dev/present` MUST NOT exist even after Cloud Sign-In.
    const devEntries = (await execCmd(host.page, ['/usr/bin/ls', '/dev'])).stdout.split(/\s+/);
    expect(devEntries).not.toContain('present');
    expect(devEntries).toContain('snd');
    const statPresent = await execCmd(host.page, ['/usr/bin/stat', '/dev/present']);
    expect(statPresent.status).not.toBe(0);

    // 2. Generic channel hub works for an arbitrary non-presentation app (`kind: "chat"`).
    const created = await host.page.evaluate(async channelName => {
      const res = await fetch('/api/ws/channels', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: channelName,
          kind: 'chat',
          access: 'public',
          meta: { topic: 'General' },
          state: { pinned: 'Welcome!' },
        }),
      });
      return { status: res.status, body: await res.json() };
    }, chan);
    expect(created.status).toBe(201);
    expect(created.body.channel.kind).toBe('chat');

    // Guest cannot create channels, but CAN join a public generic channel over WebSocket!
    const guestCreate = await guest.page.evaluate(async () => {
      const res = await fetch('/api/ws/channels', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'guest-nope', kind: 'chat' }),
      });
      return res.status;
    });
    expect(guestCreate).toBe(403);

    // Connect both host and guest to `/api/ws/channels/<chan>` and verify real-time pub/sub + state + to_owner/to_peer + revoke!
    const wsResult = await Promise.all([
      host.page.evaluate(channelName => new Promise((resolve, reject) => {
        const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
        const ws = new WebSocket(`${proto}//${location.host}/api/ws/channels/${channelName}`);
        const events = [];
        const timer = setTimeout(() => { ws.close(); reject(new Error('host ws timeout: ' + JSON.stringify(events))); }, 15_000);
        ws.onmessage = ev => {
          const msg = JSON.parse(ev.data);
          events.push(msg);
          if (msg.event === 'peer_joined') {
            ws.send(JSON.stringify({ op: 'state', state: { pinned: 'Updated topic' } }));
            ws.send(JSON.stringify({ op: 'publish', payload: { text: 'hello everyone' } }));
          }
          if (msg.event === 'from_peer') {
            ws.send(JSON.stringify({ op: 'to_peer', peer_id: msg.peer_id, payload: { reply: 'pong' } }));
            setTimeout(() => {
              ws.send(JSON.stringify({ op: 'close' }));
              clearTimeout(timer);
              resolve(events);
            }, 150);
          }
        };
        ws.onerror = () => { clearTimeout(timer); reject(new Error('host ws error')); };
      }), chan),
      guest.page.evaluate(channelName => new Promise((resolve, reject) => {
        const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
        const ws = new WebSocket(`${proto}//${location.host}/api/ws/channels/${channelName}`);
        const events = [];
        const timer = setTimeout(() => { ws.close(); reject(new Error('guest ws timeout: ' + JSON.stringify(events))); }, 15_000);
        ws.onmessage = ev => {
          const msg = JSON.parse(ev.data);
          events.push(msg);
          if (msg.event === 'message' && msg.payload?.text === 'hello everyone') {
            ws.send(JSON.stringify({ op: 'to_owner', payload: { ping: 42 } }));
          }
          if (msg.event === 'closed') {
            clearTimeout(timer);
            resolve(events);
          }
        };
        ws.onerror = () => { clearTimeout(timer); reject(new Error('guest ws error')); };
      }), chan),
    ]);

    const [hostEvents, guestEvents] = wsResult;
    expect(hostEvents.some(e => e.event === 'from_peer' && e.payload?.ping === 42)).toBe(true);
    expect(guestEvents.some(e => e.event === 'welcome' && e.state?.pinned === 'Welcome!')).toBe(true);
    expect(guestEvents.some(e => e.event === 'state' && e.state?.pinned === 'Updated topic')).toBe(true);
    expect(guestEvents.some(e => e.event === 'message' && e.payload?.text === 'hello everyone')).toBe(true);
    expect(guestEvents.some(e => e.event === 'from_owner' && e.payload?.reply === 'pong')).toBe(true);
    expect(guestEvents.some(e => e.event === 'closed')).toBe(true);
  } finally {
    await host.context.close();
    await guest.context.close();
  }
});

test('Opening Present app directly: Lobby auth hint, deck picker, Start Presentation, manual Join, and Co-host buttons work inside sandboxed iframe', async ({ browser }) => {
  const host = await device(browser, name, password);
  const guest = await device(browser, null, null);
  const roomName = 'lobby-' + Date.now().toString(36);
  try {
    // 1. Signed-out guest opens Present directly from Applications -> immediately sees Guest badge + sign-in hint,
    //    and clicking Start Presentation actually responds with the sign-in error (never dead).
    await pagePut(guest.page, '/home/user/guest-talk.slides.md', '# Guest Deck\n\n---\n\n# Second\n');
    await guest.page.getByRole('button', { name: 'Applications' }).click();
    await guest.page.getByRole('menuitem', { name: 'Present' }).click();
    await expect(presentSurface(guest.page)).toBeVisible({ timeout: 20_000 });
    const gFrame = presentFrame(guest.page);
    await expect(gFrame.locator('[data-auth-badge]')).toContainText('Guest', { timeout: 10_000 });
    await expect(gFrame.locator('[data-auth-hint]')).toBeVisible();
    await expect(gFrame.locator('.deck-chip')).toContainText('guest-talk.slides.md', { timeout: 10_000 });
    await expect(gFrame.locator('.deck-chip')).toHaveAttribute('data-deck-path', '/home/user/guest-talk.slides.md');
    await gFrame.locator('.deck-chip', { hasText: 'guest-talk.slides.md' }).click();
    await gFrame.locator('[data-host-btn]').click();
    await expect(gFrame.locator('[data-error-toast]')).toBeVisible({ timeout: 10_000 });
    await expect(gFrame.locator('[data-error]')).toContainText('Sign in');

    // 2. Signed-in host opens Present directly from Applications -> sees Cloud user badge, clicks deck chip,
    //    fills room name, clicks Start Presentation -> enters Stage live!
    await pagePut(host.page, '/home/user/direct-deck.slides.md', '# Direct Slide 1\n\n---\n\n# Direct Slide 2\n');
    await host.page.getByRole('button', { name: 'Applications' }).click();
    await host.page.getByRole('menuitem', { name: 'Present' }).click();
    await expect(presentSurface(host.page)).toBeVisible({ timeout: 20_000 });
    const hFrame = presentFrame(host.page);
    await expect(hFrame.locator('[data-auth-badge]')).toContainText(`Cloud: ${name}`, { timeout: 10_000 });
    await expect(hFrame.locator('[data-auth-hint]')).toBeHidden();
    await hFrame.locator('.deck-chip', { hasText: 'direct-deck.slides.md' }).click();
    // Verify copy + paste works inside Present's sealed Document iframe inputs!
    const hostPathInput = hFrame.locator('[data-host-form] input[name="path"]');
    await hostPathInput.click();
    await host.page.keyboard.press('Control+A');
    await host.page.keyboard.press('Control+C');
    const hostRoomInput = hFrame.locator('[data-host-form] input[name="room"]');
    await hostRoomInput.click();
    await host.page.keyboard.press('Control+V');
    await expect(hostRoomInput).toHaveValue('/home/user/direct-deck.slides.md', { timeout: 5_000 });
    await hostRoomInput.fill(roomName);
    await hFrame.locator('[data-host-btn]').click();
    await expect(hFrame.locator('[data-room-badge]')).toContainText(roomName, { timeout: 15_000 });
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Direct Slide 1');

    // 3. Guest types the room name manually in the Lobby Join input and clicks Join button!
    await gFrame.locator('[data-join-form] input[name="room"]').fill(roomName);
    await gFrame.locator('[data-join-btn]').click();
    await expect(gFrame.locator('[data-role-badge]')).toContainText(`Following ${name}`, { timeout: 15_000 });
    await expect(gFrame.locator('[data-slide-canvas] h1')).toHaveText('Direct Slide 1');

    // 4. Host opens Audience drawer, types username in co-host form, clicks Add button, then Stop.
    await hFrame.locator('[data-toggle-people]').click();
    await hFrame.locator('[data-cohost-form] input[name="username"]').fill(name);
    await hFrame.locator('[data-cohost-btn]').click();
    await expect(hFrame.locator('[data-cohost-list]')).toContainText(name, { timeout: 10_000 });
    await hFrame.locator('[data-stop-room]').click();
    await expect(gFrame.locator('[data-ended-banner]')).toBeVisible({ timeout: 10_000 });
  } finally {
    await host.context.close();
    await guest.context.close();
  }
});

test('Preview Present handoff + standalone Present app over /run/ws.sock: live turns, ask-to-speak, access revoke, and stop', async ({ browser }) => {
  const { stem, cloud } = await deck();
  const host = await device(browser, name, password);
  const guest = await device(browser);
  const localDeck = `/home/user/local-${stem}.slides.md`;
  await pagePut(host.page, localDeck, '# Local Slide 1\n\n---\n\n# Local Slide 2\n');
  try {
    // 1. Click "Present to others" in Preview -> hands off to standalone Present app (`/usr/bin/present-app`)!
    await runTerminal(host.page, `open ${cloud}`);
    await expect(shown(host.page).locator('h1')).toHaveText('One');
    await previewFrame(host.page).getByRole('button', { name: 'Present to others' }).click();

    await expect(presentSurface(host.page)).toBeVisible({ timeout: 20_000 });
    const hFrame = presentFrame(host.page);
    await expect(hFrame.locator('[data-room-badge]')).toContainText(`Room: ${stem}`, { timeout: 20_000 });
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('One');

    // 2. Headless `present list` over `/run/ws.sock` sees the active room.
    const listOut = await execCmd(guest.page, ['/usr/bin/present', 'list']);
    expect(listOut.status, listOut.stderr).toBe(0);
    expect(listOut.stdout).toContain(stem);

    // 3. Signed-out guest joins the room via `present join <room>` and follows slides live!
    await runTerminal(guest.page, `present join ${stem}`);
    await expect(presentSurface(guest.page)).toBeVisible({ timeout: 20_000 });
    const gFrame = presentFrame(guest.page);
    await expect(gFrame.locator('[data-role-badge]')).toContainText(`Following ${name}`, { timeout: 15_000 });
    await expect(gFrame.locator('[data-slide-canvas] h1')).toHaveText('One');

    // Host advances slide -> guest updates in real time over WebSocket!
    await hFrame.locator('[data-next-slide]').click();
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Two');
    await expect(gFrame.locator('[data-slide-canvas] h1')).toHaveText('Two', { timeout: 10_000 });

    // 4. Guest clicks "Ask to speak" -> host sees request -> host clicks "Allow" -> guest gets slide controls!
    await gFrame.locator('[data-ask-speak]').click();
    await hFrame.locator('[data-toggle-people]').click();
    await expect(hFrame.locator('[data-requests-list]')).toContainText('guest', { timeout: 10_000 });
    await hFrame.locator('[data-requests-list] button:has-text("Allow")').click();
    await expect(gFrame.locator('[data-role-badge]')).toContainText('Co-presenting', { timeout: 10_000 });
    await gFrame.locator('[data-next-slide]').click();
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Three', { timeout: 10_000 });

    // Host dismisses guest -> guest loses presenter controls, then host sets room to private -> guest is revoked!
    await hFrame.locator('[data-peers-list] button:has-text("Revoke")').click();
    await expect(gFrame.locator('[data-role-badge]')).toContainText(`Following ${name}`, { timeout: 10_000 });
    const privOut = await execCmd(host.page, ['/usr/bin/present', 'access', stem, 'private']);
    expect(privOut.status, privOut.stderr).toBe(0);
    await expect(gFrame.locator('[data-ended-banner]')).toBeVisible({ timeout: 10_000 });
    await expect(gFrame.locator('[data-ended-text]')).toContainText('revoked');

    // 5. Stop room via `present stop <room>`.
    const stopOut = await execCmd(host.page, ['/usr/bin/present', 'stop', stem]);
    expect(stopOut.status, stopOut.stderr).toBe(0);
    await expect(hFrame.locator('[data-ended-banner]')).toBeVisible({ timeout: 10_000 });
  } finally {
    await host.context.close();
    await guest.context.close();
  }
});

test('Present app Go live + Live + record records beside the deck; Preview no longer owns live sound', async ({ browser }) => {
  const { stem, cloud } = await deck();
  const laptop = await device(browser, name, password);
  const pf = previewFrame(laptop.page);
  const pr = presentFrame(laptop.page);
  try {
    await runTerminal(laptop.page, `open ${cloud}`);
    await expect(shown(laptop.page).locator('h1')).toHaveText('One');
    // Sound sharing moved out of Preview into the standalone Present app!
    await expect(pf.getByRole('button', { name: 'Go live' })).toHaveCount(0);
    await pf.getByRole('button', { name: 'Present to others' }).click();
    await expect(presentSurface(laptop.page)).toBeVisible({ timeout: 20_000 });
    await expect(pr.locator('[data-room-badge]')).toContainText(`Room: ${stem}`, { timeout: 20_000 });

    await pr.locator('[data-go-live-btn]').click();
    await pr.getByRole('menuitem', { name: 'Live + record' }).click();
    const stop = pr.getByRole('button', { name: 'Stop the live sound' });
    await expect(stop).toHaveText(/● 00:0[2-9]/, { timeout: 20_000 });
    const recordings = async () => (await listed(base)).filter(e => e.startsWith(stem + '-') && e.endsWith('.weba'));
    await expect.poll(recordings).toHaveLength(1);
    const [recording] = await recordings();
    expect(recording).toMatch(new RegExp(`^${stem}-\\d{8}-\\d{4}\\.weba$`));
    if (await realtime()) await expect.poll(() => listed('/dev/snd'), { timeout: 20_000 }).toContain(name);
    await stop.click();
    await expect(pr.locator('[data-live-note]')).toContainText(new RegExp(`Saved (?:${cloudPath(base)}|${base})/${recording}`), { timeout: 30_000 });
    await expect(pr.locator('[data-go-live-btn]')).toBeVisible();
    const kept = await entry(root, `${base}/${recording}`);
    expect(kept.recording).toBeFalsy();
    expect(kept.size).toBeGreaterThan(0);
    await expect.poll(() => listed('/dev/snd'), { timeout: 10_000 }).not.toContain(name);
    await pr.locator('[data-stop-room]').click();
  } finally {
    await laptop.context.close();
  }
});

function makeLargeTwoPagePdf(padBytes = 70_000) {
  const pad = `% ${'A'.repeat(padBytes)}\n`;
  const s1 = '0.2 0.6 0.3 rg 20 20 200 100 re f';
  const s2 = '0.2 0.3 0.8 rg 40 40 240 120 re f';
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R 5 0 R] /Count 2 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents 4 0 R >>',
    `<< /Length ${s1.length} >>\nstream\n${s1}\nendstream`,
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 300] /Contents 6 0 R >>',
    `<< /Length ${s2.length} >>\nstream\n${s2}\nendstream`,
  ];
  let text = `%PDF-1.4\n${pad}`;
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

test('Present app stages large PDF decks in CloudFS (/srv/present -> /mnt/public) + viewer free-browse + single Ask/Cancel speak toggle', async ({ browser }) => {
  const roomName = `pdf-${Date.now().toString(36)}`;
  const pdfBytes = makeLargeTwoPagePdf(70_000);
  expect(pdfBytes.byteLength).toBeGreaterThan(64 * 1024);

  const host = await device(browser, name, password);
  const guest = await device(browser);
  const localPdf = `/home/user/${roomName}.pdf`;
  await pagePut(host.page, localPdf, pdfBytes);
  try {
    // 1. Host presents the >70 KiB 2-page PDF via `present ~/...pdf`.
    await runTerminal(host.page, `present ~/${roomName}.pdf`);
    await expect(presentSurface(host.page)).toBeVisible({ timeout: 20_000 });
    const hFrame = presentFrame(host.page);
    await expect(hFrame.locator('[data-room-badge]')).toContainText(`Room: ${roomName}`, { timeout: 20_000 });
    await expect(hFrame.locator('[data-slide-counter]')).toHaveText('1 / 2', { timeout: 20_000 });
    await expect(hFrame.locator('[data-pdf-canvas]')).toBeVisible({ timeout: 20_000 });
    const hostSize = await hFrame.locator('[data-pdf-canvas]').evaluate(c => ({ w: c.width, h: c.height }));
    expect(hostSize.w).toBeGreaterThan(100);
    expect(hostSize.h).toBeGreaterThan(100);

    // 2. Guest joins the room, reads the staged PDF from CloudFS via /mnt/public/present/<room>/deck.pdf, and renders page 1 / 2.
    await runTerminal(guest.page, `present join ${roomName}`);
    await expect(presentSurface(guest.page)).toBeVisible({ timeout: 20_000 });
    const gFrame = presentFrame(guest.page);
    await expect(gFrame.locator('[data-role-badge]')).toContainText(`Following ${name}`, { timeout: 15_000 });
    await expect(gFrame.locator('[data-slide-counter]')).toHaveText('1 / 2', { timeout: 20_000 });
    await expect(gFrame.locator('[data-pdf-canvas]')).toBeVisible({ timeout: 20_000 });

    // 3. Verify single stateful Ask-to-speak / Cancel-request toggle button (no duplicate withdraw button).
    await expect(gFrame.locator('[data-withdraw-ask]')).toHaveCount(0);
    const askBtn = gFrame.locator('[data-ask-speak]');
    await expect(askBtn).toHaveText('Ask to speak');
    await expect(askBtn).toHaveAttribute('aria-pressed', 'false');
    await askBtn.click();
    await expect(askBtn).toHaveText('Cancel request', { timeout: 10_000 });
    await expect(askBtn).toHaveAttribute('aria-pressed', 'true');
    await askBtn.click();
    await expect(askBtn).toHaveText('Ask to speak', { timeout: 10_000 });
    await expect(askBtn).toHaveAttribute('aria-pressed', 'false');

    // 4. Host advances to page 2 -> both Host and Guest sync and render page 2 / 2!
    await hFrame.locator('[data-next-slide]').click();
    await expect(hFrame.locator('[data-slide-counter]')).toHaveText('2 / 2', { timeout: 10_000 });
    await expect(gFrame.locator('[data-slide-counter]')).toHaveText('2 / 2', { timeout: 10_000 });
    await expect(gFrame.locator('[data-pdf-canvas]')).toHaveAttribute('aria-label', 'PDF page 2 of 2', { timeout: 20_000 });

    // 5. Viewer free-browse: guest steps back to page 1 locally without moving Host, then clicks "Back to host" to re-sync!
    await gFrame.locator('[data-prev-slide]').click();
    await expect(gFrame.locator('[data-slide-counter]')).toHaveText('1 / 2', { timeout: 10_000 });
    await expect(hFrame.locator('[data-slide-counter]')).toHaveText('2 / 2');
    const followBtn = gFrame.locator('[data-follow-host]');
    await expect(followBtn).toBeVisible({ timeout: 10_000 });
    await expect(followBtn).toContainText('Back to host (2)');
    await followBtn.click();
    await expect(gFrame.locator('[data-slide-counter]')).toHaveText('2 / 2', { timeout: 10_000 });
    await expect(followBtn).toBeHidden();

    // 6. Verify staged file lives in CloudFS `/srv/present/<room>/deck.pdf`, readable by guest at `/mnt/public/present/<room>/deck.pdf` (read-only).
    const statPublic = await execCmd(guest.page, ['/usr/bin/stat', `/mnt/public/present/${roomName}/deck.pdf`]);
    expect(statPublic.status, statPublic.stderr).toBe(0);

    // 7. Stop room cleans up the channel and staged CloudFS deck.
    await hFrame.locator('[data-stop-room]').click();
    await expect(gFrame.locator('[data-ended-banner]')).toBeVisible({ timeout: 10_000 });
    const afterStop = await execCmd(host.page, ['/usr/bin/stat', `/mnt/cloud/srv/present/${roomName}/deck.pdf`]);
    expect(afterStop.status).not.toBe(0);
  } finally {
    await host.context.close();
    await guest.context.close();
  }
});

test('present CLI hosts a local deck with co-host turns; /mnt/public enforces strict EROFS, zero boot RPCs, and authenticated room ACL', async ({ browser }) => {
  test.setTimeout(120_000);
  const srvRequests = [];
  const contexts = [];
  const tag = Date.now().toString(36) + ++sequence;
  const room = `deck-${tag}`;
  const authRoom = `auth-${tag}`;
  const localDeck = `/home/user/${room}.slides.md`;
  let host;
  try {
    const guest = await device(browser, null, null, {
      onRequest: req => {
        if (new URL(req.url()).pathname === '/api/srv') srvRequests.push(req.url());
      },
    });
    contexts.push(guest.context);
    // Untouched `/mnt/public` makes ZERO `/api/srv` network RPCs at boot (even after local root stat).
    await pageCall(guest.page, { stat: { path: '/mnt/public' } });
    expect(srvRequests).toEqual([]);

    host = await device(browser, name, password);
    contexts.push(host.context);
    const cohost = await device(browser, cohostName, password);
    contexts.push(cohost.context);
    await pagePut(host.page, localDeck, '# Alpha\n\n---\n\n# Beta\n\n---\n\n# Gamma\n');
    // 1. Host presents a local file via CLI `present -n <room> <file>`.
    await runTerminal(host.page, `present -n ${room} ${localDeck}`);
    await expect(presentSurface(host.page)).toBeVisible({ timeout: 20_000 });
    const hFrame = presentFrame(host.page);
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Alpha', { timeout: 15_000 });

    // 2. Add persistent co-host via CLI (`present cohost <room> add <user>`).
    const addRes = await execCmd(host.page, ['/usr/bin/present', 'cohost', room, 'add', cohostName]);
    expect(addRes.status, addRes.stderr).toBe(0);

    // 3. Both co-host and guest join the room.
    await runTerminal(cohost.page, `present join ${room}`);
    await runTerminal(guest.page, `present join ${room}`);
    const cFrame = presentFrame(cohost.page);
    const gFrame = presentFrame(guest.page);
    await expect(cFrame.locator('[data-role-badge]')).toContainText('Co-presenting', { timeout: 15_000 });
    await expect(gFrame.locator('[data-role-badge]')).toContainText(`Following ${name}`, { timeout: 15_000 });
    await expect(gFrame.locator('[data-slide-canvas] h1')).toHaveText('Alpha');

    // 4. Co-host turns slides -> both host and guest immediately advance.
    await cFrame.locator('[data-next-slide]').click();
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Beta', { timeout: 10_000 });
    await expect(gFrame.locator('[data-slide-canvas] h1')).toHaveText('Beta', { timeout: 10_000 });

    // 5. `/mnt/public` allows read on public room deck and strictly fails EROFS on write/unlink/mkdir/chmod.
    const publicDeck = `/mnt/public/present/${room}/deck.slides.md`;
    const publicRead = await execCmd(guest.page, ['/usr/bin/cat', publicDeck]);
    expect(publicRead.status, publicRead.stderr).toBe(0);
    expect(publicRead.stdout).toContain('# Beta');

    expect(await pageErrno(guest.page, { open: { path: publicDeck, flags: 0o1 | 0o100, mode: 0o644 } })).toBe('EROFS');
    expect(await pageErrno(guest.page, { open: { path: '/mnt/public/ro-probe.txt', flags: 0o1 | 0o100, mode: 0o644 } })).toBe('EROFS');
    expect(await pageErrno(guest.page, { unlink: { path: publicDeck } })).toBe('EROFS');
    expect(await pageErrno(guest.page, { mkdir: { path: '/mnt/public/ro-dir', mode: 0o755 } })).toBe('EROFS');
    expect(await pageErrno(guest.page, { chmod: { path: publicDeck, mode: 0o644 } })).toBe('EROFS');

    // 6. Host stops the public room from UI -> followers see "The presentation ended."
    await hFrame.locator('[data-stop-room]').click();
    await expect(gFrame.locator('[data-ended-banner]')).toBeVisible({ timeout: 10_000 });
    await expect(gFrame.locator('[data-ended-text]')).toContainText('The presentation ended');

    // 7. `authenticated` room mode (`/srv/present/<room>` gid 100 `users`) denies signed-out guest on `/mnt/public`
    //    while allowing another signed-in Cloud user (not a co-host) to read and join.
    const authHostRes = await execCmd(host.page, ['/usr/bin/present', '-n', authRoom, '--access', 'authenticated', localDeck]);
    expect(authHostRes.status, authHostRes.stderr).toBe(0);
    await expect(hFrame.locator('[data-room-badge]')).toContainText(`Room: ${authRoom} (authenticated)`, { timeout: 15_000 });

    const authPublicDeck = `/mnt/public/present/${authRoom}/deck.slides.md`;
    expect(await pageErrno(guest.page, { stat: { path: authPublicDeck } })).toBe('EACCES');
    const guestDenied = await execCmd(guest.page, ['/usr/bin/cat', authPublicDeck]);
    expect(guestDenied.status).not.toBe(0);

    const authedAllowed = await execCmd(cohost.page, ['/usr/bin/cat', authPublicDeck]);
    expect(authedAllowed.status, authedAllowed.stderr).toBe(0);
    expect(authedAllowed.stdout).toContain('# Alpha');

    const authedJoinRes = await execCmd(cohost.page, ['/usr/bin/present', 'join', authRoom]);
    expect(authedJoinRes.status, authedJoinRes.stderr).toBe(0);
    await expect(cFrame.locator('[data-room-badge]')).toContainText(`Room: ${authRoom} (authenticated)`, { timeout: 15_000 });
    await expect(cFrame.locator('[data-role-badge]')).toContainText(`Following ${name}`, { timeout: 15_000 });
    await expect(cFrame.locator('[data-slide-canvas] h1')).toHaveText('Alpha');
  } finally {
    if (host) {
      await execCmd(host.page, ['/usr/bin/present', 'stop', room]).catch(() => {});
      await execCmd(host.page, ['/usr/bin/present', 'stop', authRoom]).catch(() => {});
    }
    for (const ctx of contexts) await ctx.close();
  }
});

test('Present UX: Light/Dark theme & hover contrast, Speaker Notes drawer, 2D vertical slides, nonexistent room error toast, and Back to Lobby', async ({ browser }) => {
  test.setTimeout(120_000);
  const host = await device(browser, name, password);
  const guest = await device(browser);
  const room = 'ux-' + Date.now().toString(36) + ++sequence;
  const localDeck = `/home/user/${room}.slides.md`;
  const deckMd = [
    '# Slide One',
    '',
    'Note: Opening remarks for slide one.',
    '',
    '---',
    '',
    '# Slide Two Top',
    '',
    '--',
    '',
    '# Slide Two Below',
    '',
    'Note: Deep dive note below.',
    '',
  ].join('\n');
  await pagePut(host.page, localDeck, deckMd);
  try {
    // 1. Joining a nonexistent room in Lobby surfaces an error toast that dismisses cleanly.
    await guest.page.getByRole('button', { name: 'Applications' }).click();
    await guest.page.getByRole('menuitem', { name: 'Present' }).click();
    await expect(presentSurface(guest.page)).toBeVisible({ timeout: 20_000 });
    const gFrame = presentFrame(guest.page);
    await expect(gFrame.locator('[data-lobby]')).toBeVisible({ timeout: 15_000 });

    await gFrame.locator('[data-join-form] input[name="room"]').fill(`missing-${room}`);
    await gFrame.locator('[data-join-btn]').click();
    await expect(gFrame.locator('[data-error-toast]')).toBeVisible({ timeout: 10_000 });
    await expect(gFrame.locator('[data-error]')).toContainText(/not found|no such|denied/i);
    await gFrame.locator('[data-dismiss-error]').click();
    await expect(gFrame.locator('[data-error-toast]')).toBeHidden();

    // 2. Host presents the 2D deck with speaker notes.
    await runTerminal(host.page, `present -n ${room} ${localDeck}`);
    await expect(presentSurface(host.page)).toBeVisible({ timeout: 20_000 });
    const hFrame = presentFrame(host.page);
    await expect(hFrame.locator('[data-room-badge]')).toContainText(`Room: ${room}`, { timeout: 15_000 });
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Slide One');

    // 3. Speaker Notes drawer toggles open & closed on slides with notes.
    await expect(hFrame.locator('[data-toggle-notes]')).toBeVisible();
    await expect(hFrame.locator('[data-notes-drawer]')).toBeHidden();
    await hFrame.locator('[data-toggle-notes]').click();
    await expect(hFrame.locator('[data-notes-drawer]')).toBeVisible();
    await expect(hFrame.locator('[data-notes-body]')).toContainText('Opening remarks for slide one.');
    await hFrame.locator('[data-toggle-notes]').click();
    await expect(hFrame.locator('[data-notes-drawer]')).toBeHidden();

    // 4. 2D vertical slide navigation (`[data-up-slide]` / `[data-down-slide]`).
    await expect(hFrame.locator('[data-up-slide]')).toBeHidden();
    await expect(hFrame.locator('[data-down-slide]')).toBeHidden();
    await hFrame.locator('[data-next-slide]').click();
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Slide Two Top');
    await expect(hFrame.locator('[data-slide-counter]')).toHaveText('2.1 / 2');
    await expect(hFrame.locator('[data-up-slide]')).toBeVisible();
    await expect(hFrame.locator('[data-up-slide]')).toBeDisabled();
    await expect(hFrame.locator('[data-down-slide]')).toBeVisible();
    await expect(hFrame.locator('[data-down-slide]')).toBeEnabled();

    await hFrame.locator('[data-down-slide]').click();
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Slide Two Below');
    await expect(hFrame.locator('[data-slide-counter]')).toHaveText('2.2 / 2');
    await expect(hFrame.locator('[data-up-slide]')).toBeEnabled();
    await expect(hFrame.locator('[data-down-slide]')).toBeDisabled();
    await hFrame.locator('[data-toggle-notes]').click();
    await expect(hFrame.locator('[data-notes-body]')).toContainText('Deep dive note below.');
    await hFrame.locator('[data-toggle-notes]').click();

    await hFrame.locator('[data-up-slide]').click();
    await expect(hFrame.locator('[data-slide-canvas] h1')).toHaveText('Slide Two Top');
    await expect(hFrame.locator('[data-slide-counter]')).toHaveText('2.1 / 2');

    // 5. Guest refreshes Lobby, joins room, free-browses so `.btn-sync` is visible, and checks
    //    Light/Dark theme propagation + hover contrast on `.btn-primary`, `.btn-sync`, `.btn-pending`, `.btn-danger`.
    await gFrame.locator('[data-refresh-lobby]').click();
    await expect(gFrame.locator(`[data-join-room="${room}"]`)).toBeVisible({ timeout: 10_000 });
    await gFrame.locator(`[data-join-room="${room}"]`).click();
    await expect(gFrame.locator('[data-role-badge]')).toContainText(`Following ${name}`, { timeout: 15_000 });
    await expect(gFrame.locator('[data-slide-canvas] h1')).toHaveText('Slide Two Top');

    await gFrame.locator('[data-prev-slide]').click();
    await expect(gFrame.locator('[data-slide-canvas] h1')).toHaveText('Slide One');
    await expect(gFrame.locator('[data-follow-host].btn-sync')).toBeVisible({ timeout: 10_000 });

    // Light theme defaults & hover contrast.
    await expect(hFrame.locator(':root')).toHaveAttribute('data-theme', 'light');
    await expect(gFrame.locator(':root')).toHaveAttribute('data-theme', 'light');
    await assertHoveredButtonContrast(hFrame.locator('[data-stop-room].btn-danger'));
    await assertHoveredButtonContrast(gFrame.locator('[data-ask-speak].btn-primary'));
    await assertHoveredButtonContrast(gFrame.locator('[data-follow-host].btn-sync'));
    await gFrame.locator('[data-ask-speak]').click();
    await expect(gFrame.locator('[data-ask-speak]')).toHaveClass(/btn-pending/, { timeout: 10_000 });
    await assertHoveredButtonContrast(gFrame.locator('[data-ask-speak].btn-pending'));

    // Switch to Dark theme via Quick Settings -> propagates to Present iframe; re-verify hover contrast.
    await switchThemeViaQuickSettings(host.page, 'dark');
    await switchThemeViaQuickSettings(guest.page, 'dark');
    await expect(hFrame.locator(':root')).toHaveAttribute('data-theme', 'dark', { timeout: 10_000 });
    await expect(gFrame.locator(':root')).toHaveAttribute('data-theme', 'dark', { timeout: 10_000 });
    await assertHoveredButtonContrast(hFrame.locator('[data-stop-room].btn-danger'));
    await assertHoveredButtonContrast(gFrame.locator('[data-ask-speak].btn-pending'));
    await assertHoveredButtonContrast(gFrame.locator('[data-follow-host].btn-sync'));
    await gFrame.locator('[data-ask-speak]').click();
    await expect(gFrame.locator('[data-ask-speak]')).toHaveClass(/btn-primary/, { timeout: 10_000 });
    await assertHoveredButtonContrast(gFrame.locator('[data-ask-speak].btn-primary'));

    // Switch back to Light theme -> propagates back to Present iframe.
    await switchThemeViaQuickSettings(host.page, 'light');
    await expect(hFrame.locator(':root')).toHaveAttribute('data-theme', 'light', { timeout: 10_000 });

    // 6. `← Lobby` (`[data-leave-room]`) leaves the active room cleanly & refreshes live room list.
    await gFrame.locator('[data-leave-room]').click();
    await expect(gFrame.locator('[data-lobby]')).toBeVisible({ timeout: 10_000 });
    await expect(gFrame.locator('[data-stage]')).toBeHidden();
    await expect(gFrame.locator(`[data-join-room="${room}"]`)).toBeVisible({ timeout: 10_000 });

    // Re-join, stop room on Host, then verify `Back to Lobby` (`[data-ended-back]`) leaves & refreshes room list.
    await gFrame.locator(`[data-join-room="${room}"]`).click();
    await expect(gFrame.locator('[data-stage]')).toBeVisible({ timeout: 15_000 });
    await hFrame.locator('[data-stop-room]').click();
    await expect(gFrame.locator('[data-ended-banner]')).toBeVisible({ timeout: 10_000 });
    await gFrame.locator('[data-ended-back]').click();
    await expect(gFrame.locator('[data-lobby]')).toBeVisible({ timeout: 10_000 });
    await expect(gFrame.locator('[data-stage]')).toBeHidden();
    await expect(gFrame.locator(`[data-join-room="${room}"]`)).toHaveCount(0);
  } finally {
    await execCmd(host.page, ['/usr/bin/present', 'stop', room]).catch(() => {});
    await host.context.close();
    await guest.context.close();
  }
});
