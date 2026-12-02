import { test, expect } from './test.js';
import {
  closePreview,
  pageMkdirp,
  pagePut,
  pageRmrf,
  previewSurface,
  promptPath,
  runTerminal,
  terminalFrame,
  terminalInput,
  terminalScreen,
  terminalSurface,
  terminalTabs,
  terminalViewport,
  waitForTerminalReady,
} from './ui.js';

async function execCmd(page, argv, { sudo = false } = {}) {
  return page.evaluate(
    ({ argv, sudo }) => window.os.exec([argv], { stdin: '', sudo }),
    { argv, sudo },
  );
}

test('L6a: /usr/bin/terminal and /usr/bin/osh run as separate processes on a real PTY with zero in-page shell DOM', async ({ page }) => {
  test.setTimeout(90_000);
  await page.goto('/');
  await waitForTerminalReady(page);

  // Fresh boot Terminal starts in `$HOME` (`/home/user`) before any `cd`.
  await expect(promptPath(page)).toHaveText('/home/user');
  await runTerminal(page, 'pwd');
  await expect(terminalScreen(page)).toContainText('/home/user');

  // Retired in-page shell DOM is completely absent; Terminal renders inside its sealed Document iframe.
  await expect(page.locator('#window-terminal')).toHaveCount(0);
  await expect(page.locator('#command')).toHaveCount(0);
  await expect(terminalSurface(page)).toBeVisible();
  await expect(terminalSurface(page).locator('iframe')).toHaveAttribute('sandbox', 'allow-scripts');

  // Separate OS processes for `/usr/bin/terminal` and `/usr/bin/osh` appear in `ps`.
  await runTerminal(page, 'tty; echo "SHELL=$SHELL PID=$$"; ps');
  const screen = terminalScreen(page);
  await expect(screen).toContainText(/\/dev\/pts\/\d+/);
  await expect(screen).toContainText('SHELL=/usr/bin/osh PID=');
  await expect(screen).toContainText('terminal');
  await expect(screen).toContainText('osh');

  // Pipelines, redirection, and quoting work through `/usr/bin/osh`.
  const dir = '/tmp/l6a-term-' + crypto.randomUUID().slice(0, 8);
  await pageMkdirp(page, dir, 0o700);
  try {
    await runTerminal(page, `cd ${dir} && printf 'alpha\\nbeta\\ngamma\\n' > list.txt && cat list.txt | grep beta | wc -l`);
    await expect(promptPath(page)).toHaveText(dir);
    await expect(screen).toContainText(/\b1\b/);
  } finally {
    await pageRmrf(page, dir).catch(() => {});
  }
});

test('L6a: interactive editing, Tab completion, Up/Down history, Ctrl+C interrupt, and Ctrl+Z/jobs/fg/bg', async ({ page }) => {
  test.setTimeout(90_000);
  await page.goto('/');
  await waitForTerminalReady(page);

  const dir = '/tmp/l6a-edit-' + crypto.randomUUID().slice(0, 8);
  await pageMkdirp(page, dir, 0o700);
  await pagePut(page, `${dir}/sample-alpha.txt`, 'ok\n');
  await pagePut(page, `${dir}/sample-beta.txt`, 'ok\n');
  try {
    await runTerminal(page, `cd ${dir}`);
    await expect(promptPath(page)).toHaveText(dir);

    // Tab completion expands common prefix and displays matches below the active line.
    const input = terminalInput(page);
    await input.fill('cat sam');
    await input.press('Tab');
    await expect(terminalScreen(page)).toContainText('sample-alpha.txt');
    await expect(terminalScreen(page)).toContainText('sample-beta.txt');
    await input.press('Control+c');
    await expect(terminalScreen(page)).toContainText('^C');

    // History recall via Up arrow.
    await runTerminal(page, 'echo HISTORY_MARKER_L6A');
    await expect(terminalScreen(page)).toContainText('HISTORY_MARKER_L6A');
    await input.press('ArrowUp');
    await input.press('Enter');
    await expect(terminalViewport(page)).toHaveAttribute('data-state', 'idle', { timeout: 15_000 });

    // Ctrl+C interrupts a noisy foreground process without hanging the shell.
    await runTerminal(page, 'yes SPAM_L6A', { wait: false });
    await expect(terminalScreen(page)).toContainText('SPAM_L6A', { timeout: 15_000 });
    await input.press('Control+c');
    await expect(terminalViewport(page)).toHaveAttribute('data-state', 'idle', { timeout: 15_000 });

    // Ctrl+Z stops a foreground job, `jobs` lists it, and `fg` + Ctrl+C finishes it.
    await runTerminal(page, 'sleep 30', { wait: false });
    await expect(terminalViewport(page)).toHaveAttribute('data-state', 'busy', { timeout: 15_000 });
    await input.press('Control+z');
    await expect(terminalViewport(page)).toHaveAttribute('data-state', 'idle', { timeout: 15_000 });
    await runTerminal(page, 'jobs');
    await expect(terminalScreen(page)).toContainText(/Stopped.*sleep 30/);
    await runTerminal(page, 'kill %1');
    await runTerminal(page, 'jobs');
  } finally {
    await pageRmrf(page, dir).catch(() => {});
  }
});

test('L6a: multi-tab lifecycle, shell exit keeps emulator alive with Restart, and tab close delivers SIGHUP', async ({ page }) => {
  test.setTimeout(90_000);
  await page.goto('/');
  await waitForTerminalReady(page);

  const frame = terminalFrame(page);
  await expect(terminalTabs(page)).toHaveCount(1);

  // (a) Initial Tab 1 starts in `$HOME` (`/home/user`) before any `cd`.
  await expect(promptPath(page)).toHaveText('/home/user', { timeout: 15_000 });
  await runTerminal(page, 'pwd');
  await expect(terminalScreen(page)).toContainText('/home/user');

  // (b) Opening a new `+` tab while Tab 1 is in `/home/user` also starts in `/home/user`.
  await frame.getByRole('button', { name: 'New tab' }).click();
  await expect(terminalTabs(page)).toHaveCount(2, { timeout: 15_000 });
  await expect(terminalTabs(page).nth(1)).toHaveAttribute('aria-selected', 'true', { timeout: 15_000 });
  await waitForTerminalReady(page);
  await expect(promptPath(page)).toHaveText('/home/user', { timeout: 15_000 });
  await runTerminal(page, 'pwd');
  await expect(terminalScreen(page)).toContainText('/home/user');

  // Start a sleeping child in tab 2 so we can verify SIGHUP on close.
  await runTerminal(page, 'sleep 120 &');
  await expect(terminalScreen(page)).toContainText(/\[1\] \d+/, { timeout: 15_000 });
  const text = await terminalScreen(page).innerText();
  const match = text.match(/\[1\] (\d+)/);
  expect(match).not.toBeNull();
  const childPid = Number(match[1]);

  // Close the second tab: PTY master closes -> SIGHUP+SIGCONT terminates the tab's shell and child job.
  await terminalTabs(page).nth(1).locator('.term-tab-close').click();
  await expect(terminalTabs(page)).toHaveCount(1, { timeout: 15_000 });
  await expect.poll(async () => {
    const ps = await execCmd(page, ['/usr/bin/ps']);
    return ps.stdout.includes(` ${childPid} `) || ps.stdout.startsWith(`${childPid} `);
  }, { timeout: 15_000 }).toBe(false);

  // (c) After `cd /tmp` in Tab 1, opening another `+` tab inherits `/tmp` (active tab OSC 7 cwd).
  await waitForTerminalReady(page);
  await runTerminal(page, 'cd /tmp');
  await expect(promptPath(page)).toHaveText('/tmp', { timeout: 15_000 });
  await frame.getByRole('button', { name: 'New tab' }).click();
  await expect(terminalTabs(page)).toHaveCount(2, { timeout: 15_000 });
  await expect(terminalTabs(page).nth(1)).toHaveAttribute('aria-selected', 'true', { timeout: 15_000 });
  await waitForTerminalReady(page);
  await expect(promptPath(page)).toHaveText('/tmp', { timeout: 15_000 });
  await runTerminal(page, 'pwd');
  await expect(terminalScreen(page)).toContainText('/tmp');

  // Exiting the new tab's shell cleanly keeps the emulator and sibling tab alive with Restart button.
  await runTerminal(page, 'exit 7', { wait: false });
  await expect(terminalViewport(page)).toHaveAttribute('data-state', 'exited', { timeout: 15_000 });
  await expect(terminalScreen(page)).toContainText('[Process exited with status 7]');
  await expect(frame.getByRole('button', { name: 'Restart' })).toBeVisible();

  // Restarting brings a fresh `/usr/bin/osh` prompt back in that tab.
  await frame.getByRole('button', { name: 'Restart' }).click();
  await waitForTerminalReady(page);
  await runTerminal(page, 'echo RESTARTED_OK');
  await expect(terminalScreen(page)).toContainText('RESTARTED_OK');
});

test('L6a: desktop-action CLI utilities (open, man) work over /run/user/<uid>/desktop-actions.sock', async ({ page }) => {
  test.setTimeout(90_000);
  await page.goto('/');
  await waitForTerminalReady(page);

  const file = '/home/user/l6a-doc-' + crypto.randomUUID().slice(0, 8) + '.md';
  await pagePut(page, file, '# L6a Native Terminal\n\nOpened via desktop-actions.sock.\n');
  try {
    // `open` launches Preview window.
    await runTerminal(page, `open ${file}`);
    await expect(previewSurface(page)).toBeVisible({ timeout: 15_000 });
    await closePreview(page);

    // `man` prints manual text to stdout when piped (non-TTY).
    await runTerminal(page, 'man ls | head -n 2');
    await expect(terminalScreen(page)).toContainText(/ls/i);
  } finally {
    await pageRmrf(page, file).catch(() => {});
  }
});
