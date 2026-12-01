import { filesFrame, filesLocation, filesSurface, mountsFrame, mountsSurface, signInForRelay, waitForFilesReady, waitForMountsReady } from './ui.js';
import { test, expect } from './storage-test.js';
import { existsSync } from 'node:fs';
import { readFile, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { createInterface } from 'node:readline';

const app = page => mountsFrame(page);
async function ready(page) { await page.goto('/'); await waitForFilesReady(page); await expect(filesFrame(page).locator('.files-mounts')).toBeVisible(); await page.waitForFunction(() => Boolean(window.os?.localMountList)); }
async function open(page, pane = 'mounted') {
  await page.evaluate(() => window.os.localMounts());
  await waitForMountsReady(page);
  if (pane === 'add') {
    await app(page).getByRole('tab', { name: 'Add / Connect', exact: true }).click();
  } else if (pane === 'connect') {
    await app(page).getByRole('tab', { name: 'Add / Connect', exact: true }).click();
    await app(page).locator('[data-add-mode="share"]').click();
  } else if (pane === 'publish') {
    await app(page).getByRole('tab', { name: 'Sharing', exact: true }).click();
  }
}
async function storage(page) {
  await open(page, 'add'); await app(page).locator('[data-add-mode="storage"]').click();
  await app(page).getByLabel('User write', { exact: true }).check();
  await app(page).getByRole('button', { name: 'Mount storage', exact: true }).click();
  await expect(app(page).locator('[data-selected]')).toHaveText('/mnt/local/project');
}

test('the browser picker retains a live directory handle and writes back to it', async ({ page, browserName, context }) => {
  test.skip(browserName !== 'chromium', 'Host directory handle transport is a Chromium feature; OPFS uses worker acquisition elsewhere.');
  const directory = await mkdtemp(join(tmpdir(), 'os-picker-contract-'));
  try {
    await writeFile(join(directory, 'note'), 'first');
    await ready(page);
    // 1. Passing an OPFS handle as a host directory is refused (EACCES boundary).
    await page.evaluate(async () => {
      const opfsDir = await (await navigator.storage.getDirectory()).getDirectoryHandle('picker-contract', { create: true });
      window.showDirectoryPicker = async options => { window.pickerOptions = options; window.pickerActivated = navigator.userActivation.isActive; return opfsDir; };
    });
    await open(page, 'add'); await app(page).getByLabel('User write', { exact: true }).check();
    await app(page).getByRole('button', { name: 'Choose folder…', exact: true }).click();
    await expect(app(page).locator('.mount-notice')).toContainText('browser storage handles must use browser storage mount');
    expect(await page.evaluate(() => ({ options: pickerOptions, activated: pickerActivated }))).toEqual({ options: { mode: 'readwrite', id: 'os-host-folder' }, activated: true });

    // 2. A CDP-dropped host folder has read-only permission natively: User write fails closed,
    // while read-only mount succeeds and reflects live host edits.
    await page.evaluate(() => {
      addEventListener('dragover', event => event.preventDefault());
      addEventListener('drop', event => { event.preventDefault(); window.droppedFolder = event.dataTransfer.items[0].getAsFileSystemHandle(); }, { once: true });
    });
    const cdp = await context.newCDPSession(page);
    for (const type of ['dragEnter', 'dragOver', 'drop']) await cdp.send('Input.dispatchDragEvent', { type, x: 20, y: 20, data: { items: [], files: [directory], dragOperationsMask: 1 } });
    await page.evaluate(async () => {
      window.pickedFolder = await window.droppedFolder;
      window.showDirectoryPicker = async options => { window.pickerOptions = options; window.pickerActivated = navigator.userActivation.isActive; return pickedFolder; };
    });
    await app(page).getByRole('button', { name: 'Choose folder…', exact: true }).click();
    await expect(app(page).locator('.mount-notice')).toContainText('local directory permission was not granted');
    await app(page).getByLabel('User write', { exact: true }).uncheck();
    await app(page).getByRole('button', { name: 'Choose folder…', exact: true }).click();
    await expect(app(page).locator('[data-selected]')).toHaveText('/mnt/local/project');
    expect(await page.evaluate(() => ({ options: pickerOptions, activated: pickerActivated }))).toEqual({ options: { mode: 'read', id: 'os-host-folder' }, activated: true });
    await expect(app(page).locator('[data-user-mounts]')).toContainText('Host folder · browser');
    const read = () => page.evaluate(async () => (await fetch('/api/file?path=/mnt/local/project/note')).text());
    expect(await read()).toBe('first');
    await writeFile(join(directory, 'note'), 'external edit');
    expect(await read()).toBe('external edit');
    await app(page).getByRole('button', { name: 'Unmount', exact: true }).click();
    await expect(app(page).locator('[data-empty]')).toBeVisible();
    expect(await page.evaluate(async () => (await fetch('/api/file?path=/mnt/local/project/note')).ok)).toBe(false);

    // 3. Writable browser storage retains a live OPFS handle and writes OS bytes directly into it.
    await storage(page);
    await expect(app(page).locator('[data-user-mounts]')).toContainText('Browser storage');
    const results = await page.evaluate(async () => (await (await fetch('/api/sys', { method: 'POST', body: JSON.stringify({ calls: [
      { open: { path: '/mnt/local/project/note', flags: 0o1101 } },
      { pwrite: { fd: { ref: 0 }, data: btoa('from OS') } }, { close: { fd: { ref: 0 } } },
    ] }) })).json()).results);
    expect(results.every(result => !result.err), JSON.stringify(results)).toBe(true);
    expect(await page.evaluate(async () => (await fetch('/api/file?path=/mnt/local/project/note')).text())).toBe('from OS');
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('an unsupported picker offers the one helper flow', async ({ page }) => {
  await ready(page);
  await page.evaluate(() => { window.showDirectoryPicker = async () => { throw new DOMException('Unsupported', 'NotSupportedError'); }; });
  await open(page, 'add'); await app(page).getByRole('button', { name: 'Choose folder…', exact: true }).click();
  await expect(app(page).getByLabel('Helper URL', { exact: true })).toBeVisible();
  await expect(app(page).locator('[data-add-mode]')).toHaveText(['Host folder', 'Browser storage', 'Shared folder']);
  await expect(app(page).locator('[name=kind]')).toHaveCount(0);
  await expect(app(page).locator('[data-connect]')).toHaveText('Connect folder');
});

test('browsers without a picker mount the original folder through the helper', async ({ page }) => {
  const directory = await mkdtemp(join(tmpdir(), 'os-mount-ui-'));
  const stateDir = await mkdtemp(join(tmpdir(), 'os-mount-ui-state-'));
  const localBinary = resolve('target/debug/os-local-helper');
  const binary = process.env.OS_LOCAL_HELPER_BINARY || (existsSync(localBinary) ? localBinary : join(JSON.parse(execFileSync('cargo', ['metadata', '--no-deps', '--format-version=1'], { encoding: 'utf8' })).target_directory, 'debug/os-local-helper'));
  const helper = spawn(binary, ['--root', directory, '--state-dir', stateDir, '--origin', process.env.OS_TEST_URL || 'http://127.0.0.1:8787', '--write'], { stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    const connection = await new Promise((resolve, reject) => {
      const lines = createInterface({ input: helper.stdout }), timer = setTimeout(() => reject(new Error('helper startup timeout')), 5000);
      lines.once('line', line => { clearTimeout(timer); lines.close(); resolve(JSON.parse(line)); });
      helper.once('error', failure => { clearTimeout(timer); reject(failure); });
    });
    await ready(page); await page.evaluate(() => { window.showDirectoryPicker = undefined; }); await open(page, 'add');
    await app(page).getByLabel('Helper URL', { exact: true }).fill(connection.url);
    await app(page).getByLabel('Token', { exact: true }).fill(connection.token);
    await app(page).getByLabel('User write', { exact: true }).check(); await app(page).getByLabel('User execute', { exact: true }).uncheck();
    await app(page).getByRole('button', { name: 'Connect folder', exact: true }).click();
    await expect(app(page).locator('[data-selected]')).toHaveText('/mnt/local/project');
    await expect(app(page).locator('[data-user-mounts]')).toContainText('Host folder · helper');
    await writeFile(join(directory, 'note'), 'created after mount');
    expect(await page.evaluate(async () => (await fetch('/api/file?path=/mnt/local/project/note')).text())).toBe('created after mount');
    expect(await page.evaluate(async () => (await (await fetch('/api/sys', { method: 'POST', body: JSON.stringify({ calls: [
      { open: { path: '/mnt/local/project/note', flags: 0o1001 } },
      { pwrite: { fd: { ref: 0 }, index: 0, data: btoa('OS edit') } }, { close: { fd: { ref: 0 } } },
    ] }) })).json()).results.every(result => !result.err))).toBe(true);
    expect(await readFile(join(directory, 'note'), 'utf8')).toBe('OS edit');
  } finally {
    helper.kill('SIGTERM'); if (helper.exitCode === null && helper.signalCode === null) await new Promise(resolve => helper.once('exit', resolve));
    await rm(directory, { recursive: true, force: true });
    await rm(stateDir, { recursive: true, force: true });
  }
});

test('Mounts is a desktop window with separate panes, scoped rwx grants and normal close controls', async ({ page }) => {
  await ready(page); await filesFrame(page).locator('.files-mounts').click();
  await waitForMountsReady(page); await expect(page.locator('dialog.local-mounts')).toHaveCount(0);
  await app(page).getByRole('tab', { name: 'Add / Connect', exact: true }).click();
  await expect(app(page).locator('[data-add-mode="host"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(app(page).locator('[data-add-mode]')).toHaveText(['Host folder', 'Browser storage', 'Shared folder']);
  await expect(app(page).locator('[name=kind]')).toHaveCount(0);
  const direct = await page.evaluate(() => typeof window.showDirectoryPicker === 'function');
  await expect(app(page).locator('[data-helper]')).toBeVisible({ visible: !direct });
  await expect(app(page).getByLabel('User write', { exact: true })).toBeEnabled();
  await expect(app(page).locator('[data-connect]')).toHaveText(direct ? 'Choose folder…' : 'Connect folder');
  await storage(page);
  await expect(app(page).locator('[data-user-mounts]')).toContainText('rwx------');
  await expect(app(page).getByRole('button', { name: 'Activate package', exact: true })).toHaveCount(0);
  await mountsSurface(page).getByRole('button', { name: 'Close', exact: true }).click();
  await expect(mountsSurface(page)).toHaveCount(0);
  expect(await page.evaluate(() => window.os.localMountList())).toHaveLength(1);
  await open(page); await app(page).getByRole('button', { name: 'Open in Files', exact: true }).click();
  await expect(filesSurface(page)).toHaveAttribute('data-focused', 'true');
  await expect(filesLocation(page)).toHaveValue('/mnt/local/project');
  await open(page); await app(page).getByRole('button', { name: 'Unmount', exact: true }).click();
  await expect(app(page).locator('[data-empty]')).toBeVisible();
  expect(await page.evaluate(() => window.os.localMountList())).toHaveLength(0);
});

test('Mounts keeps its fields inside the frame and separates mounted filesystems from sharing', async ({ page }) => {
  await ready(page); await open(page, 'add');
  await mountsSurface(page).getByRole('button', { name: 'Maximize', exact: true }).click();
  const margins = await app(page).locator('.mount-content').evaluate(element => { const r = element.getBoundingClientRect(), child = element.querySelector('[data-view=add]').getBoundingClientRect(); return { left: child.left - r.left, right: r.right - child.right }; });
  expect(margins.left).toBeGreaterThanOrEqual(18); expect(margins.right).toBeGreaterThanOrEqual(18);
  await page.setViewportSize({ width: 390, height: 844 });
  for (const name of ['Add / Connect', 'Mounts', 'Sharing']) {
    await app(page).getByRole('tab', { name, exact: true }).click();
    expect(await app(page).locator('#mount-manager').evaluate(element => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
  }
  await expect(app(page).locator('[data-view=mounted]')).toBeHidden();
  await expect(app(page).locator('[data-view=publish]')).toBeVisible();
});

test('a selected package activates into a separate immutable private mount', async ({ page }) => {
  await ready(page);
  await page.evaluate(async () => {
    const bytes = new TextEncoder().encode('private package'), hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map(b => b.toString(16).padStart(2, '0')).join('');
    const directory = path => ({ path, uid: 0, gid: 0, mode: 0o755, node: { type: 'directory' } });
    const image = { format: 'os.image', version: 2, kind: 'sysext', name: 'package', revision: '1', abi: 1, level: 1, features: [], provenance: {}, entries: [directory('/'), directory('/usr'), directory('/usr/share'), { path: '/usr/share/readme', uid: 0, gid: 0, mode: 0o644, node: { type: 'file', sha256: hash, size: bytes.length, chunk_size: 262144, chunks: [hash] } }] };
    await window.os.mountLocal({ name: 'package', cloud: false, execute: false, files: [new File([JSON.stringify(image)], 'manifest.json'), new File([bytes], 'blobs/' + hash)] });
  });
  await open(page);
  await app(page).getByLabel('Extension name', { exact: true }).fill('tools');
  await app(page).getByRole('button', { name: 'Activate package', exact: true }).click();
  await expect(app(page).locator('[data-selected]')).toHaveText('/opt/private/tools');
  expect(await page.evaluate(async () => (await fetch('/api/file?path=/opt/private/tools/usr/share/readme')).text())).toBe('private package');
  await app(page).getByRole('button', { name: 'Deactivate', exact: true }).click();
  await expect(app(page).locator('[data-selected]')).toHaveText('/mnt/local/package');
  expect(await page.evaluate(async () => (await window.os.localMountList()).map(m => m.path))).toEqual(['/mnt/local/package']);
});

test('Publish and Connect are separate panes and mounting is explicit', async ({ page, context }) => {
  test.setTimeout(120000); const other = await context.newPage();
  try {
    await ready(page); await ready(other);
    const account = await signInForRelay(page);
    await signInForRelay(other, account);
    await storage(page);
    const { uid } = await other.evaluate(() => window.os.sharedMounts());
    const allowed = await page.evaluate(uid => window.os.exec([['setfacl', '-m', `u:${uid}:rx`, '/mnt/local/project']], { cwd: '/', stdin: '' }), uid);
    expect(allowed.status).toBe(0);
    await open(page, 'publish');
    await expect(app(page).locator('[data-shared-form]')).toBeHidden();
    await expect(app(page).getByText('Enroll device', { exact: true })).toHaveCount(0);
    await app(page).getByRole('button', { name: 'Publish', exact: true }).click();
    await expect(app(page).getByRole('button', { name: 'Stop publishing', exact: true })).toBeVisible();
    await expect(app(page).locator('[data-shares]')).toContainText('cross-tab');
    const address = await app(page).locator('[data-shares] input').inputValue();
    await expect(app(page).getByRole('button', { name: 'Copy address', exact: true })).toBeVisible();
    expect(await other.evaluate(() => window.os.localMountList())).toEqual([]);
    await open(other, 'connect');
    await expect(app(other).locator('[data-export-form]')).toBeHidden();
    const form = app(other).locator('[data-shared-form]');
    await form.getByLabel('Mount name', { exact: true }).fill('peer');
    await expect(form.locator('[data-shared-path]')).toHaveText('/mnt/shared/peer');
    await form.getByLabel('Export address', { exact: true }).fill(address);
    await form.getByRole('button', { name: 'Mount', exact: true }).click();
    await expect(app(other).locator('[data-selected]')).toHaveText('/mnt/shared/peer', { timeout: 15_000 });
    await app(page).getByRole('button', { name: 'Stop publishing', exact: true }).click();
    await expect(app(page).locator('[data-shares]')).toContainText('No directories published.');
  } finally { await other.close(); }
});

test('Files gives its path room and keeps compact action buttons together', async ({ page }) => {
  await ready(page); const win = filesSurface(page), frame = filesFrame(page);
  for (const width of [340, 270]) {
    await win.evaluate((element, width) => { element.style.minWidth = '0'; element.style.width = width + 'px'; }, width);
    const path = frame.getByLabel('Location', { exact: true }), refresh = frame.getByRole('button', { name: 'Refresh', exact: true }), upload = frame.getByRole('button', { name: 'Upload', exact: true }), mounts = frame.getByRole('button', { name: 'Mounts', exact: true });
    await expect(upload).toHaveAttribute('title', 'Upload'); await expect(mounts).toHaveAttribute('title', 'Mount and manage filesystems');
    const [p, r, u, m] = await Promise.all([path.boundingBox(), refresh.boundingBox(), upload.boundingBox(), mounts.boundingBox()]);
    expect(p.width).toBeGreaterThan(width - 220); expect(r.y).toBe(u.y); expect(u.y).toBe(m.y); expect(r.width).toBeLessThanOrEqual(34); expect(u.width).toBeLessThanOrEqual(34); expect(m.x + m.width).toBeLessThanOrEqual((await win.boundingBox()).x + width);
  }
});

test('Mounted displays current VFS permission bits after chmod', async ({ page }) => {
  await ready(page); await storage(page);
  const result = await page.evaluate(async () => (await (await fetch('/api/sys', { method: 'POST', body: JSON.stringify({ calls: [{ chmod: { path: '/mnt/local/project', mode: 0o750 } }] }) })).json()).results);
  expect(result[0].err).toBeUndefined();
  await app(page).locator('[data-action=refresh]').click();
  await expect(app(page).locator('[data-user-mounts]')).toContainText('rwxr-x---');
});

test('browser storage mounts alias existing files and unmount does not erase them', async ({ page }) => {
  await ready(page); await storage(page);
  await page.evaluate(async () => {
    const response = await fetch('/api/sys', { method: 'POST', body: JSON.stringify({ calls: [
      { open: { path: '/mnt/local/project/retained.txt', flags: 0o1101 } },
      { pwrite: { fd: { ref: 0 }, data: btoa('same filesystem') } },
      { close: { fd: { ref: 0 } } },
    ] }) });
    if ((await response.json()).results.some(result => result.err)) throw new Error('could not write mounted storage');
  });
  await open(page, 'add');
  await expect(app(page).locator('[data-source=storage]')).toContainText('same files');
  await app(page).locator('[data-add-form]').getByLabel('Mount name', { exact: true }).fill('alias');
  await app(page).getByRole('button', { name: 'Mount storage', exact: true }).click();
  await expect(app(page).locator('[data-selected]')).toHaveText('/mnt/local/alias');
  const read = () => page.evaluate(async () => (await fetch('/api/file?path=/mnt/local/alias/retained.txt')).text());
  expect(await read()).toBe('same filesystem');
  await page.evaluate(() => window.os.unmountLocal('/mnt/local/project'));
  expect(await read()).toBe('same filesystem');
  await page.evaluate(async () => {
    await window.os.unmountLocal('/mnt/local/alias');
    await window.os.mountLocal({ name: 'alias', storage: true, writable: false, execute: false, cloud: false });
  });
  expect(await read()).toBe('same filesystem');
});

test('browser storage shares default read-only grant, supports inline RO/RW remount, zero-shift toasts, and Connect paste', async ({ page }) => {
  await ready(page);
  await open(page, 'add');
  await app(page).locator('[data-add-mode="storage"]').click();
  // Browser storage uses the same read-only default as Host folder; check w to allow writes/rm.
  await expect(app(page).getByLabel('User write', { exact: true })).not.toBeChecked();
  await app(page).getByLabel('User write', { exact: true }).check();
  await app(page).getByRole('button', { name: 'Mount storage', exact: true }).click();
  await expect(app(page).locator('[data-selected]')).toHaveText('/mnt/local/project');
  await expect(app(page).locator('[data-user-mounts]')).toContainText('RW');
  await expect(app(page).locator('[data-user-mounts]')).toContainText('rwx------');

  // Inline RO <-> RW remount toggle on the mount card.
  await app(page).getByRole('button', { name: 'Remount RO', exact: true }).click();
  await expect(app(page).locator('[data-user-mounts] .pill-ro')).toHaveText('RO');
  const roWrite = await page.evaluate(() =>
    window.os.exec([['sh', '-c', 'printf "nope" > /mnt/local/project/ro.txt']], { cwd: '/', stdin: '' }),
  );
  expect(roWrite.status).not.toBe(0);
  await app(page).getByRole('button', { name: 'Remount RW', exact: true }).click();
  await expect(app(page).locator('[data-user-mounts] .pill-rw')).toHaveText('RW');

  // Create and delete hello.txt inside the mounted browser storage via shell commands.
  const writeRes = await page.evaluate(() =>
    window.os.exec([['sh', '-c', 'printf "hello" > /mnt/local/project/hello.txt && rm /mnt/local/project/hello.txt']], { cwd: '/', stdin: '' }),
  );
  expect(writeRes.status, writeRes.stderr).toBe(0);

  // Publish the mount, copy its osfs: address via Copy address, and verify top-right toast causes ZERO layout shift!
  await app(page).getByRole('tab', { name: 'Sharing', exact: true }).click();
  await app(page).getByRole('button', { name: 'Publish', exact: true }).click();
  await expect(app(page).getByRole('button', { name: 'Copy address', exact: true })).toBeVisible({ timeout: 10_000 });
  await expect(app(page).locator('[data-shares]')).toContainText('this tab only');
  const expectedAddr = await app(page).locator('[data-shares] input').inputValue();
  expect(expectedAddr).toMatch(/^osfs:/);
  const headingBefore = await app(page).locator('[data-view="publish"] .mount-pane-heading').boundingBox();
  await app(page).getByRole('button', { name: 'Copy address', exact: true }).click();
  await expect(app(page).locator('.mount-notice')).toContainText('Address copied.');
  const headingAfter = await app(page).locator('[data-view="publish"] .mount-pane-heading').boundingBox();
  expect(headingAfter.y).toBe(headingBefore.y);

  // Switch to Add / Connect -> Shared folder and paste via Cmd/Ctrl+V.
  await app(page).getByRole('tab', { name: 'Add / Connect', exact: true }).click();
  await app(page).locator('[data-add-mode="share"]').click();
  const addrInput = app(page).locator('[data-shared-form] input[name="address"]');
  await addrInput.click();
  await expect(addrInput).toBeFocused();
  await page.keyboard.press(process.platform === 'darwin' ? 'Meta+v' : 'Control+v');
  await expect(addrInput).toHaveValue(expectedAddr, { timeout: 10_000 });

  // Connecting to a non-local export without Cloud Relay reports a clear relay message in the floating toast without shifting layout.
  const addHeadingBefore = await app(page).locator('[data-view="add"] .mount-pane-heading').boundingBox();
  await addrInput.fill('osfs:00000000-0000-0000-0000-000000000000');
  await app(page).locator('[data-shared-form]').getByRole('button', { name: 'Mount', exact: true }).click();
  await expect(app(page).locator('.mount-notice')).toContainText(/Shared-mount relay/i, { timeout: 10_000 });
  const addHeadingAfter = await app(page).locator('[data-view="add"] .mount-pane-heading').boundingBox();
  expect(addHeadingAfter.y).toBe(addHeadingBefore.y);
});
