import { test, expect } from './test.js';
import { serveOfflineBootFixture } from './offline-boot-fixture.mjs';
import { execCmd, pageCall, pagePut, settingsFrame, waitForDesktopReady, waitForSettingsReady } from './ui.js';
import http from 'node:http';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const origin = process.env.OS_TEST_URL || 'http://127.0.0.1:8787';
const repoRoot = fileURLToPath(new URL('..', import.meta.url));
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.sig': 'application/json; charset=utf-8',
};

function runXtask(args) {
  const env = { ...process.env, CARGO_NET_OFFLINE: 'true' };
  return execFileSync('cargo', ['run', '--locked', '--offline', '--release', '-p', 'xtask', '--', ...args], {
    cwd: repoRoot,
    env,
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
  }).trim();
}

function startStaticBootServer(distDir, bootDir, defaultId, trustObj) {
  return new Promise((resolveStart, rejectStart) => {
    const srv = http.createServer(async (req, res) => {
      try {
        const url = new URL(req.url, 'http://127.0.0.1');
        const baseHeaders = {
          'Cross-Origin-Opener-Policy': 'same-origin',
          'Cross-Origin-Embedder-Policy': 'require-corp',
          'Cross-Origin-Resource-Policy': 'same-origin',
        };
        if (serveOfflineBootFixture(url, res, baseHeaders)) return;
        if (url.pathname === '/boot/entries') {
          const body = JSON.stringify({
            format: 'os.boot',
            version: 2,
            default: defaultId,
            protocol: 2,
            schema: 10,
            trust: trustObj,
          });
          res.writeHead(200, {
            ...baseHeaders,
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
          });
          res.end(body);
          return;
        }
        const relPath = decodeURIComponent(url.pathname === '/' ? '/index.html' : url.pathname);
        if (relPath.includes('..') || relPath.includes('\0')) {
          res.writeHead(400, baseHeaders);
          res.end('bad path');
          return;
        }
        const isBoot = relPath.startsWith('/boot/');
        const rootDir = resolve(isBoot ? bootDir : distDir);
        const subPath = isBoot ? relPath.slice('/boot'.length) : relPath;
        const filePath = resolve(rootDir, '.' + subPath);
        if (!filePath.startsWith(rootDir)) {
          res.writeHead(403, baseHeaders);
          res.end('forbidden');
          return;
        }
        const st = await stat(filePath).catch(() => null);
        if (!st || !st.isFile()) {
          res.writeHead(404, baseHeaders);
          res.end('not found');
          return;
        }
        const data = await readFile(filePath);
        const contentType = MIME[extname(filePath)] ?? 'application/octet-stream';
        const etag = url.pathname.startsWith('/boot/blobs/')
          ? `"${url.pathname.slice('/boot/blobs/'.length)}"`
          : undefined;
        const rangeHeader = req.headers.range;
        if (rangeHeader && rangeHeader.startsWith('bytes=')) {
          const [startStr, endStr] = rangeHeader.slice(6).split('-');
          const start = Number.parseInt(startStr, 10);
          const end = endStr ? Math.min(Number.parseInt(endStr, 10), data.length - 1) : data.length - 1;
          if (!Number.isFinite(start) || start < 0 || start > end || end >= data.length) {
            res.writeHead(416, { ...baseHeaders, 'Content-Range': `bytes */${data.length}` });
            res.end();
            return;
          }
          const slice = data.subarray(start, end + 1);
          res.writeHead(206, {
            ...baseHeaders,
            ...(etag ? { ETag: etag } : {}),
            'Content-Type': contentType,
            'Content-Range': `bytes ${start}-${end}/${data.length}`,
            'Content-Length': String(slice.length),
          });
          res.end(slice);
          return;
        }
        res.writeHead(200, {
          ...baseHeaders,
          ...(etag ? { ETag: etag } : {}),
          'Content-Type': contentType,
          'Content-Length': String(data.length),
        });
        res.end(data);
      } catch (err) {
        res.writeHead(500);
        res.end(String(err));
      }
    });
    srv.on('error', rejectStart);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      resolveStart({ srv, url: `http://127.0.0.1:${addr.port}` });
    });
  });
}

test.describe('Linux-native /boot (BLS + bootctl), /etc/fstab, /etc/crypttab, and /proc/cmdline (#125)', () => {
  test('seeds /boot BLS, populates /proc/cmdline, boots custom multi-kernel WASM oneshot, and controls boot entries from Settings', async ({ page }) => {
    test.setTimeout(120_000);
    await page.goto(origin + '/');
    await waitForDesktopReady(page);

    // 1. Verify seeded Linux /boot layout, /etc/fstab, /etc/crypttab, and live /proc/cmdline.
    for (const path of [
      '/boot/loader/loader.conf',
      '/boot/loader/entries/os-local.conf',
      '/boot/vmlinuz-os-wasm',
      '/boot/initramfs-os.img',
      '/etc/fstab',
      '/etc/crypttab',
      '/proc/cmdline',
      '/run/os/boot-entry.json',
    ]) {
      const st = await execCmd(page, ['stat', path]);
      expect(st.status, `expected ${path} to exist: ${st.stderr}`).toBe(0);
    }

    const cmdlineRes = await execCmd(page, ['cat', '/proc/cmdline']);
    expect(cmdlineRes.status, cmdlineRes.stderr).toBe(0);
    expect(cmdlineRes.stdout).toContain('root=cowfs:UUID=');
    expect(cmdlineRes.stdout).toContain('rw');

    // 2. Verify bootctl status & list JSON match the live boot entry.
    const statusRes = await execCmd(page, ['bootctl', 'status', '--json']);
    expect(statusRes.status, statusRes.stderr).toBe(0);
    const bootStatus = JSON.parse(statusRes.stdout);
    expect(bootStatus.default_entry).toBe('os-local.conf');
    expect(bootStatus.active?.entry_id).toBe('os-local.conf');
    expect(bootStatus.active?.kernel?.architecture).toBe('wasm32');
    expect(bootStatus.cmdline).toContain('root=cowfs:UUID=');

    const listRes = await execCmd(page, ['bootctl', 'list', '--json']);
    expect(listRes.status, listRes.stderr).toBe(0);
    const listed = JSON.parse(listRes.stdout).entries;
    expect(listed.some(e => e.id === 'os-local.conf' && e.is_default && e.is_selected && e.kernel_valid)).toBe(true);

    // 3. Verify kernel boot_menu_inspect RPC matches.
    const menuSnap = await page.evaluate(() => window.os.bootMenuInspect());
    expect(menuSnap.active?.entry_id).toBe('os-local.conf');
    expect(menuSnap.entries.some(e => e.id === 'os-local.conf')).toBe(true);
    expect(menuSnap.fstab.some(f => f.file === '/')).toBe(true);

    // 4. Install a second raw WASM kernel artifact (\0asm\x01\x00\x00\x00) and register BLS entry + oneshot.
    const makeKernel = await execCmd(
      page,
      ['sh', '-c', "printf '\\000asm\\001\\000\\000\\000' > /boot/vmlinuz-custom-wasm"],
      { sudo: true },
    );
    expect(makeKernel.status, makeKernel.stderr).toBe(0);

    const addRes = await execCmd(
      page,
      [
        'bootctl', 'add', 'os-custom',
        '--title', 'Custom WASM Kernel',
        '--linux', '/vmlinuz-custom-wasm',
        '--version', '3.0.0',
        '--options', 'root=cowfs:UUID=auto rw custom_kernel=1',
      ],
      { sudo: true },
    );
    expect(addRes.status, addRes.stderr).toBe(0);

    const oneshotRes = await execCmd(page, ['bootctl', 'set-oneshot', 'os-custom.conf'], { sudo: true });
    expect(oneshotRes.status, oneshotRes.stderr).toBe(0);

    const timeoutRes = await execCmd(page, ['bootctl', 'set-timeout', '3'], { sudo: true });
    expect(timeoutRes.status, timeoutRes.stderr).toBe(0);

    // 5. Verify Settings -> Local User & System displays BLS entries, cmdline, timeout, and fstab.
    await page.evaluate(() => window.os.openSettings('system'));
    await waitForSettingsReady(page);
    const frame = settingsFrame(page);
    await frame.locator('#settings-tab-system').click();
    await expect(frame.locator('[data-boot-cmdline]')).toContainText('root=cowfs:UUID=');
    await expect(frame.locator('[data-boot-timeout-badge]')).toContainText('timeout: 3s');
    await expect(frame.locator('[data-boot-entries-list]')).toContainText('os-local.conf');
    await expect(frame.locator('[data-boot-entries-list]')).toContainText('Custom WASM Kernel');
    await expect(frame.locator('[data-boot-entries-list]')).toContainText('One-Shot');
    await expect(frame.locator('[data-boot-fstab-list]')).toContainText('/');

    // 6. Clean reload: Stage 1 consumes /boot/loader/oneshot and boots os-custom.conf!
    await page.evaluate(() => window.os.closeCleanRoot());
    await page.reload();
    await waitForDesktopReady(page);

    const afterOneshotCmdline = await execCmd(page, ['cat', '/proc/cmdline']);
    expect(afterOneshotCmdline.status, afterOneshotCmdline.stderr).toBe(0);
    expect(afterOneshotCmdline.stdout).toContain('custom_kernel=1');

    const afterOneshotStatus = JSON.parse((await execCmd(page, ['bootctl', 'status', '--json'])).stdout);
    expect(afterOneshotStatus.active?.entry_id).toBe('os-custom.conf');
    expect(afterOneshotStatus.active?.oneshot_used).toBe(true);
    expect(afterOneshotStatus.active?.linux).toBe('/boot/vmlinuz-custom-wasm');
    expect(afterOneshotStatus.active?.kernel?.capabilities).toContain('raw-wasm');
    expect(afterOneshotStatus.oneshot).toBeNull();

    // 7. Second clean reload returns automatically to default os-local.conf.
    await page.evaluate(() => window.os.closeCleanRoot());
    await page.reload();
    await waitForDesktopReady(page);

    const backDefaultStatus = JSON.parse((await execCmd(page, ['bootctl', 'status', '--json'])).stdout);
    expect(backDefaultStatus.active?.entry_id).toBe('os-local.conf');
    expect(backDefaultStatus.active?.oneshot_used).toBe(false);
    expect(backDefaultStatus.cmdline).not.toContain('custom_kernel=1');

    // 8. Test Settings UI Set Default, Save Timeout, and Boot Once / Clear One-Shot roundtrips.
    await page.evaluate(() => window.os.openSettings('system'));
    await waitForSettingsReady(page);
    await frame.locator('#settings-tab-system').click();
    await frame.locator('[data-boot-set-default="os-custom.conf"]').click();
    await expect.poll(async () => {
      const r = await execCmd(page, ['cat', '/boot/loader/loader.conf']);
      return r.stdout;
    }, { timeout: 10_000 }).toContain('default os-custom.conf');
    await frame.locator('[data-boot-set-default="os-local.conf"]').click();
    await expect(frame.locator('[data-boot-set-default="os-local.conf"]')).toHaveCount(0, { timeout: 10_000 });
    await expect(frame.locator('[data-boot-timeout-apply]')).toBeEnabled({ timeout: 10_000 });
    await expect.poll(async () => {
      const r = await execCmd(page, ['cat', '/boot/loader/loader.conf']);
      return r.stdout;
    }, { timeout: 10_000 }).toContain('default os-local.conf');

    // Save Timeout dropdown + apply updates /boot/loader/loader.conf and badge.
    await frame.locator('[data-boot-timeout-select]').selectOption('5');
    await frame.locator('[data-boot-timeout-apply]').click();
    await expect(frame.locator('[data-boot-timeout-badge]')).toContainText('timeout: 5s', { timeout: 10_000 });
    await expect(frame.locator('[data-boot-timeout-apply]')).toBeEnabled({ timeout: 10_000 });
    await expect.poll(async () => (await execCmd(page, ['cat', '/boot/loader/loader.conf'])).stdout, { timeout: 10_000 })
      .toContain('timeout 5');

    await frame.locator('[data-boot-timeout-select]').selectOption('menu-force');
    await frame.locator('[data-boot-timeout-apply]').click();
    await expect(frame.locator('[data-boot-timeout-badge]')).toContainText('timeout: menu-force', { timeout: 10_000 });
    await expect.poll(async () => (await execCmd(page, ['cat', '/boot/loader/loader.conf'])).stdout, { timeout: 10_000 })
      .toContain('timeout menu-force');

    await frame.locator('[data-boot-timeout-select]').selectOption('0');
    await frame.locator('[data-boot-timeout-apply]').click();
    await expect(frame.locator('[data-boot-timeout-badge]')).toContainText('timeout: 0s', { timeout: 10_000 });
    await expect.poll(async () => (await execCmd(page, ['cat', '/boot/loader/loader.conf'])).stdout, { timeout: 10_000 })
      .toContain('timeout 0');

    // Boot Once / Clear One-Shot button writes and removes /boot/loader/oneshot.
    const customRow = frame.locator('[data-boot-entries-list] .iam-row', { hasText: 'os-custom.conf' });
    await customRow.locator('[data-boot-set-oneshot="os-custom.conf"]').click();
    await expect(customRow).toContainText('One-Shot', { timeout: 10_000 });
    await expect(customRow.locator('[data-boot-set-oneshot=""]')).toHaveText('Clear One-Shot');
    await expect.poll(async () => {
      const r = await execCmd(page, ['cat', '/boot/loader/oneshot']);
      return r.status === 0 ? r.stdout.trim() : null;
    }, { timeout: 10_000 }).toBe('os-custom.conf');

    await customRow.locator('[data-boot-set-oneshot=""]').click();
    await expect(customRow).not.toContainText('One-Shot', { timeout: 10_000 });
    await expect(customRow.locator('[data-boot-set-oneshot="os-custom.conf"]')).toHaveText('Boot Once');
    await expect.poll(async () => (await execCmd(page, ['stat', '/boot/loader/oneshot'])).status, { timeout: 10_000 })
      .not.toBe(0);

    // 9. Test Stage 0 URL boot override (?boot_entry & ?cmdline).
    await page.evaluate(() => window.os.closeCleanRoot());
    await page.goto(
      origin + '/?boot_entry=os-custom.conf&cmdline=' + encodeURIComponent('root=cowfs:UUID=auto rw stage0_edit=yes'),
    );
    await waitForDesktopReady(page);

    const overrideCmdline = (await execCmd(page, ['cat', '/proc/cmdline'])).stdout.trim();
    expect(overrideCmdline).toBe('BOOT_IMAGE=/boot/vmlinuz-custom-wasm root=cowfs:UUID=auto rw stage0_edit=yes');
    const overrideStatus = JSON.parse((await execCmd(page, ['bootctl', 'status', '--json'])).stdout);
    expect(overrideStatus.active?.entry_id).toBe('os-custom.conf');
  });

  test('mounts independent /boot ESP, boots os-strap subvol=@alt, rejects unbootstrapped data subvol, and pauses Stage 0 on missing root (#128)', async ({ page }) => {
    test.setTimeout(150_000);
    await page.goto(origin + '/');
    await waitForDesktopReady(page);

    // 1. `/boot` MUST be mounted from the independent local ESP volume (`os-esp-boot-v1`), separate from `/`.
    const bootMnt = await execCmd(page, ['findmnt', '-M', '/boot', '-J']);
    expect(bootMnt.status, bootMnt.stderr).toBe(0);
    const bootFs = JSON.parse(bootMnt.stdout).filesystems[0];
    expect(bootFs.fstype).toBe('cowfs');
    expect(bootFs.source).toContain('os-esp-boot-v1');

    const rootInfo = await page.evaluate(() => window.os.bootStatus());
    const localUuid = rootInfo?.mounted_root?.volume_uuid;
    expect(typeof localUuid).toBe('string');
    expect(localUuid.length).toBeGreaterThan(0);

    // 2. Create two local subvolumes: `@alt` (bootstrapped via `os-strap`) and `@data` (plain empty data disk).
    const mkSubvols = await execCmd(
      page,
      [
        'sh', '-c',
        [
          'cowfs subvol create / @alt',
          'cowfs subvol create / @data',
          'mkdir -p /mnt/alt /mnt/data',
          `mount -t cowfs -o rw,subvol=@alt volume:${localUuid} /mnt/alt`,
          `os-strap /mnt/alt --root cowfs:UUID=${localUuid} --subvol @alt --hostname alt-os --boot-entry os-alt.conf --title "OS Alt Subvol"`,
          'genfstab -U /mnt/alt > /tmp/alt.fstab',
          'echo "alt-subvol-marker-128" > /mnt/alt/alt-marker.txt',
          'umount /mnt/alt',
        ].join(' && '),
      ],
      { sudo: true },
    );
    expect(mkSubvols.status, mkSubvols.stderr).toBe(0);

    const genOut = await execCmd(page, ['cat', '/tmp/alt.fstab']);
    expect(genOut.status).toBe(0);
    expect(genOut.stdout).toContain('UUID=');

    // 3. Boot into `@alt` via Stage 0 Boot Menu (`?boot_menu=1`): verify Stage 0 overlay opens cleanly!
    await page.evaluate(() => window.os.closeCleanRoot());
    await page.goto(origin + '/?boot_menu=1');
    const stage0 = page.locator('[data-stage0-menu]');
    await expect(stage0).toBeVisible({ timeout: 25_000 });
    await expect(stage0.locator('[data-stage0-entry-id="os-local.conf"]')).toBeVisible();
    await expect(stage0.locator('[data-stage0-entry-id="os-alt.conf"]')).toBeVisible();

    await stage0.locator('[data-stage0-entry-id="os-alt.conf"]').click();
    await stage0.locator('[data-stage0-boot-btn]').click();
    await expect(stage0).toHaveCount(0, { timeout: 30_000 });
    await waitForDesktopReady(page);

    // Inside `@alt`: `/alt-marker.txt` and `/etc/hostname` are `@alt`'s, while `/boot` is STILL the SAME independent ESP!
    expect((await execCmd(page, ['cat', '/alt-marker.txt'])).stdout.trim()).toBe('alt-subvol-marker-128');
    expect((await execCmd(page, ['cat', '/etc/hostname'])).stdout.trim()).toBe('alt-os');
    const altBootMnt = JSON.parse((await execCmd(page, ['findmnt', '-M', '/boot', '-J'])).stdout).filesystems[0];
    expect(altBootMnt.source).toContain('os-esp-boot-v1');
    const altBootStatus = JSON.parse((await execCmd(page, ['bootctl', 'status', '--json'])).stdout);
    expect(altBootStatus.active?.entry_id).toBe('os-alt.conf');
    expect(altBootStatus.cmdline).toContain('rootflags=subvol=@alt');

    // 4. Attempting to boot plain unbootstrapped data subvolume `@data` MUST refuse cleanly (`not_bootable`) back to Stage 0!
    await page.evaluate(() => window.os.closeCleanRoot());
    await page.goto(
      origin + '/?cmdline=' + encodeURIComponent(`root=cowfs:UUID=${localUuid} rw rootflags=subvol=@data os.usr=current init=/usr/bin/init`),
    );
    await expect(stage0).toBeVisible({ timeout: 25_000 });
    await expect(stage0.locator('[data-stage0-failure="not_bootable"]')).toBeVisible();

    // 5. Attempting to boot a nonexistent volume UUID MUST refuse cleanly (`volume_missing`) back to Stage 0 — ZERO silent fallback!
    await page.goto(
      origin + '/?cmdline=' + encodeURIComponent('root=cowfs:UUID=does-not-exist-128 rw os.usr=current init=/usr/bin/init'),
    );
    await expect(stage0).toBeVisible({ timeout: 25_000 });
    await expect(stage0.locator('[data-stage0-failure="volume_missing"]')).toBeVisible();

    // Clicking "Boot Local OS" recovers cleanly into `os-local.conf`!
    await stage0.locator('[data-stage0-boot-local]').click();
    await expect(stage0).toHaveCount(0, { timeout: 30_000 });
    await waitForDesktopReady(page);
    expect((await execCmd(page, ['stat', '/alt-marker.txt'])).status).not.toBe(0);
  });

  test('supports /etc/fstab via findmnt --fstab, mount -a, single-target mount, noauto, _netdev, nofail, and PID 1 auto-mount across reboot', async ({ page }) => {
    test.setTimeout(90_000);
    await page.goto(origin + '/');
    await waitForDesktopReady(page);

    // 1. findmnt --fstab --list -J parses /etc/fstab.
    const fstabList = await execCmd(page, ['findmnt', '--fstab', '--list', '-J']);
    expect(fstabList.status, fstabList.stderr).toBe(0);
    const parsedFstab = JSON.parse(fstabList.stdout);
    expect(parsedFstab.filesystems.some(f => f.target === '/')).toBe(true);
    expect(parsedFstab.filesystems.some(f => f.target === '/tmp')).toBe(true);

    // 2. Append automatic, noauto, _netdev, and broken nofail entries to /etc/fstab.
    const setupRes = await execCmd(
      page,
      [
        'sh', '-c',
        [
          'mkdir -p /mnt/fstab-auto /mnt/fstab-manual /mnt/fstab-netdev /mnt/fstab-broken-nofail',
          "printf 'tmpfs /mnt/fstab-auto tmpfs rw,nosuid,nodev 0 0\\n' >> /etc/fstab",
          "printf 'tmpfs /mnt/fstab-manual tmpfs rw,noauto 0 0\\n' >> /etc/fstab",
          "printf 'tmpfs /mnt/fstab-netdev tmpfs rw,_netdev 0 0\\n' >> /etc/fstab",
          "printf 'bogus /mnt/fstab-broken-nofail bogusfs rw,nofail 0 0\\n' >> /etc/fstab",
        ].join(' && '),
      ],
      { sudo: true },
    );
    expect(setupRes.status, setupRes.stderr).toBe(0);

    // 3. mount -a -O no_netdev mounts /mnt/fstab-auto, skips noauto and _netdev, and tolerates broken nofail.
    const mountLocalRes = await execCmd(page, ['mount', '-a', '-O', 'no_netdev'], { sudo: true });
    expect(mountLocalRes.status, mountLocalRes.stderr).toBe(0);

    const autoCheck = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-auto', '-J']);
    expect(autoCheck.status, autoCheck.stderr).toBe(0);
    expect(JSON.parse(autoCheck.stdout).filesystems[0].fstype).toBe('tmpfs');

    const manualBefore = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-manual', '-J']);
    expect(manualBefore.status).not.toBe(0);

    const netdevBefore = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-netdev', '-J']);
    expect(netdevBefore.status).not.toBe(0);

    const brokenCheck = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-broken-nofail', '-J']);
    expect(brokenCheck.status).not.toBe(0);

    // 4. mount -a -O _netdev mounts only the _netdev entry while still skipping noauto.
    const mountNetdevRes = await execCmd(page, ['mount', '-a', '-O', '_netdev'], { sudo: true });
    expect(mountNetdevRes.status, mountNetdevRes.stderr).toBe(0);
    const netdevAfter = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-netdev', '-J']);
    expect(netdevAfter.status, netdevAfter.stderr).toBe(0);
    expect(JSON.parse(netdevAfter.stdout).filesystems[0].fstype).toBe('tmpfs');
    expect((await execCmd(page, ['findmnt', '-M', '/mnt/fstab-manual', '-J'])).status).not.toBe(0);

    // 5. Single-operand `mount /mnt/fstab-manual` resolves from /etc/fstab even with noauto.
    const mountManualRes = await execCmd(page, ['mount', '/mnt/fstab-manual'], { sudo: true });
    expect(mountManualRes.status, mountManualRes.stderr).toBe(0);
    const manualAfter = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-manual', '-J']);
    expect(manualAfter.status, manualAfter.stderr).toBe(0);
    expect(JSON.parse(manualAfter.stdout).filesystems[0].fstype).toBe('tmpfs');

    // 6. Clean offline reload: Stage 2 PID 1 auto-mounts /mnt/fstab-auto, does NOT fail on broken nofail,
    //    and leaves noauto + _netdev unmounted while offline!
    await page.evaluate(() => window.os.closeCleanRoot());
    await page.reload();
    await waitForDesktopReady(page);

    const rebootAuto = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-auto', '-J']);
    expect(rebootAuto.status, rebootAuto.stderr).toBe(0);
    expect(JSON.parse(rebootAuto.stdout).filesystems[0].fstype).toBe('tmpfs');

    const rebootManual = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-manual', '-J']);
    expect(rebootManual.status).not.toBe(0);

    const rebootNetdev = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-netdev', '-J']);
    expect(rebootNetdev.status).not.toBe(0);

    const rebootBroken = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-broken-nofail', '-J']);
    expect(rebootBroken.status).not.toBe(0);
  });

  test('encrypts LUKS2 volumes with cryptsetup + kernel dm-crypt, persists sector ciphertext directly, and auto-unlocks via /etc/crypttab on Stage 1 reboot', async ({ page }) => {
    test.setTimeout(90_000);
    await page.goto(origin + '/');
    await waitForDesktopReady(page);

    // 1. Create root-only keyfile and format a standard 2 MiB Linux LUKS2 container.
    const prepRes = await execCmd(
      page,
      [
        'sh', '-c',
        "mkdir -p /etc/cryptsetup-keys.d /var/lib && printf 'super-secret-luks-key-125' > /etc/cryptsetup-keys.d/vault.key && chmod 600 /etc/cryptsetup-keys.d/vault.key",
      ],
      { sudo: true },
    );
    expect(prepRes.status, prepRes.stderr).toBe(0);

    const fmtRes = await execCmd(
      page,
      [
        'cryptsetup', 'luksFormat', '/var/lib/vault.img',
        '--size', '2M',
        '--key-file', '/etc/cryptsetup-keys.d/vault.key',
        '--label', 'vault',
        '--pbkdf', 'pbkdf2',
        '--pbkdf-force-iterations', '1000',
        '--batch-mode',
      ],
      { sudo: true },
    );
    expect(fmtRes.status, fmtRes.stderr).toBe(0);

    const isLuksRes = await execCmd(page, ['cryptsetup', 'isLuks', '/var/lib/vault.img'], { sudo: true });
    expect(isLuksRes.status, isLuksRes.stderr).toBe(0);

    const dumpRes = await execCmd(page, ['cryptsetup', 'luksDump', '/var/lib/vault.img', '--json'], { sudo: true });
    expect(dumpRes.status, dumpRes.stderr).toBe(0);
    const dumpJson = JSON.parse(dumpRes.stdout);
    expect(dumpJson.version).toBe(2);
    expect(dumpJson.cipher).toBe('aes-xts-plain64');
    expect(dumpJson.key_bits).toBe(512);
    expect(dumpJson.sector_size).toBe(512);
    expect(dumpJson.label).toBe('vault');
    expect(dumpJson.data_offset).toBe(1048576);

    // 2. Open volume via /dev/mapper/control into kernel dm-crypt /dev/mapper/vault and write secret payload.
    const openRes = await execCmd(
      page,
      ['cryptsetup', 'open', '/var/lib/vault.img', 'vault', '--key-file', '/etc/cryptsetup-keys.d/vault.key'],
      { sudo: true },
    );
    expect(openRes.status, openRes.stderr).toBe(0);

    const dmNameRes = await execCmd(page, ['cat', '/sys/block/dm-0/dm/name']);
    expect(dmNameRes.status, dmNameRes.stderr).toBe(0);
    expect(dmNameRes.stdout.trim()).toBe('vault');

    // Secret keyfiles must NEVER exist anywhere under /run/crypttab.
    const noSecretKeys = await execCmd(
      page,
      ['sh', '-c', 'test ! -d /run/crypttab || ! ls /run/crypttab | grep -qi key'],
      { sudo: true },
    );
    expect(noSecretKeys.status, noSecretKeys.stderr).toBe(0);

    const payload = 'TOP_SECRET_LUKS2_PAYLOAD_42';
    const writePayload = await execCmd(
      page,
      ['sh', '-c', `printf '${payload}' > /dev/mapper/vault`],
      { sudo: true },
    );
    expect(writePayload.status, writePayload.stderr).toBe(0);

    const readBack = await pageCall(
      page,
      { pread: { path: '/dev/mapper/vault', offset: 0, count: payload.length } },
      { sudo: true },
    );
    expect(Buffer.from(readBack.data, 'base64').toString('utf8')).toBe(payload);

    const stRes = await execCmd(page, ['cryptsetup', 'status', 'vault', '--json'], { sudo: true });
    expect(stRes.status, stRes.stderr).toBe(0);
    const stJson = JSON.parse(stRes.stdout);
    expect(stJson.active).toBe(true);
    expect(stJson.mapping?.type_name).toBe('LUKS2');
    expect(stJson.mapping?.device_path).toBe('/dev/mapper/vault');
    expect(stJson.mapping?.backing_path).toBe('/var/lib/vault.img');
    expect(stJson.mapping?.cipher).toBe('aes-xts-plain64');
    expect(stJson.mapping?.key_bits).toBe(512);
    expect(stJson.mapping?.sector_size).toBe(512);
    expect(stJson.mapping?.data_offset).toBe(1048576);
    expect(stJson.mapping?.data_size).toBe(1048576);

    // 3. Sector-level XTS encryption writes ciphertext directly into the backing file; plaintext must NEVER appear.
    const rawSector = await pageCall(
      page,
      { pread: { path: '/var/lib/vault.img', offset: 1048576, count: 512 } },
      { sudo: true },
    );
    const rawSectorBytes = Buffer.from(rawSector.data, 'base64');
    expect(rawSectorBytes.length).toBe(512);
    expect(rawSectorBytes.includes(Buffer.from(payload))).toBe(false);
    expect(rawSectorBytes.some(b => b !== 0)).toBe(true);

    // 4. Close removes /dev/mapper/vault and drops the in-kernel volume key.
    const closeRes = await execCmd(page, ['cryptsetup', 'close', 'vault'], { sudo: true });
    expect(closeRes.status, closeRes.stderr).toBe(0);

    const goneRes = await execCmd(page, ['stat', '/dev/mapper/vault'], { sudo: true });
    expect(goneRes.status).not.toBe(0);

    // 5. Register in /etc/crypttab and perform clean reboot: Stage 1 auto-unlocks into /dev/mapper/vault!
    const regRes = await execCmd(
      page,
      ['sh', '-c', "printf 'vault /var/lib/vault.img /etc/cryptsetup-keys.d/vault.key luks\\n' >> /etc/crypttab"],
      { sudo: true },
    );
    expect(regRes.status, regRes.stderr).toBe(0);

    await page.evaluate(() => window.os.closeCleanRoot());
    await page.reload();
    await waitForDesktopReady(page);

    const recovered = await pageCall(
      page,
      { pread: { path: '/dev/mapper/vault', offset: 0, count: payload.length } },
      { sudo: true },
    );
    expect(Buffer.from(recovered.data, 'base64').toString('utf8')).toBe(payload);

    const postBootStatus = JSON.parse((await execCmd(page, ['cryptsetup', 'status', 'vault', '--json'], { sudo: true })).stdout);
    expect(postBootStatus.active).toBe(true);
    expect(postBootStatus.mapping?.type_name).toBe('LUKS2');

    // 6. Verify Settings -> Local User & System lists /dev/mapper/vault as Unlocked.
    await page.evaluate(() => window.os.openSettings('system'));
    await waitForSettingsReady(page);
    const frame = settingsFrame(page);
    await frame.locator('#settings-tab-system').click();
    await expect(frame.locator('[data-boot-crypt-list]')).toContainText('/dev/mapper/vault');
    await expect(frame.locator('[data-boot-crypt-list]')).toContainText('Unlocked');
  });

  test('enforces non-root EPERM on bootctl/cryptsetup, deletes extra entries via bootctl remove, and rejects wrong passphrase or tampered LUKS2 keyslot', async ({ page }) => {
    test.setTimeout(90_000);
    await page.goto(origin + '/');
    await waitForDesktopReady(page);

    // 1. Non-root (`sudo: false`) bootctl mutations must fail non-zero with Permission denied.
    for (const argv of [
      ['bootctl', 'add', 'os-unpriv', '--title', 'Unprivileged', '--linux', '/vmlinuz-os-wasm'],
      ['bootctl', 'set-default', 'os-local.conf'],
      ['bootctl', 'remove', 'os-local.conf'],
    ]) {
      const res = await execCmd(page, argv, { sudo: false });
      expect(res.status, `expected non-root ${argv.join(' ')} to fail`).not.toBe(0);
      expect(res.stderr).toMatch(/Permission denied/i);
    }

    // 2. Root `bootctl remove` deletes an extra entry cleanly and refuses removing the sole entry without --force.
    const addExtra = await execCmd(
      page,
      ['bootctl', 'add', 'os-temp', '--title', 'Temporary Kernel', '--linux', '/vmlinuz-os-wasm', '--options', 'root=cowfs:UUID=auto rw'],
      { sudo: true },
    );
    expect(addExtra.status, addExtra.stderr).toBe(0);
    expect(JSON.parse((await execCmd(page, ['bootctl', 'list', '--json'])).stdout).entries.some(e => e.id === 'os-temp.conf')).toBe(true);

    const rmExtra = await execCmd(page, ['bootctl', 'remove', 'os-temp'], { sudo: true });
    expect(rmExtra.status, rmExtra.stderr).toBe(0);
    expect(JSON.parse((await execCmd(page, ['bootctl', 'list', '--json'])).stdout).entries.some(e => e.id === 'os-temp.conf')).toBe(false);
    expect((await execCmd(page, ['stat', '/boot/loader/entries/os-temp.conf'])).status).not.toBe(0);

    const rmSole = await execCmd(page, ['bootctl', 'remove', 'os-local'], { sudo: true });
    expect(rmSole.status).not.toBe(0);
    expect(rmSole.stderr).toMatch(/sole remaining/i);

    // 3. Non-root (`sudo: false`) cryptsetup mutations must fail non-zero with Permission denied.
    for (const [argv, stdin] of [
      [['cryptsetup', 'luksFormat', '/var/lib/unpriv.img', '--size', '2M', '--key-file', '-', '--pbkdf', 'pbkdf2', '--pbkdf-force-iterations', '1000'], 'nope'],
      [['cryptsetup', 'open', '/var/lib/unpriv.img', 'unpriv', '--key-file', '-'], 'nope'],
      [['cryptsetup', 'close', 'unpriv'], ''],
    ]) {
      const res = await execCmd(page, argv, { sudo: false, stdin });
      expect(res.status, `expected non-root ${argv.join(' ')} to fail`).not.toBe(0);
      expect(res.stderr).toMatch(/Permission denied/i);
    }

    // 4. Stdin-keyed (`--key-file -`) LUKS2 format/open/close + wrong passphrase rejection + tampered LUKS2 keyslot rejection.
    const fmtPass = await execCmd(
      page,
      [
        'cryptsetup', 'luksFormat', '/var/lib/pass-vault.img',
        '--size', '2M',
        '--key-file', '-',
        '--pbkdf', 'pbkdf2',
        '--pbkdf-force-iterations', '1000',
        '--batch-mode',
      ],
      { sudo: true, stdin: 'correct-pass-125' },
    );
    expect(fmtPass.status, fmtPass.stderr).toBe(0);

    const openOk = await execCmd(
      page,
      ['cryptsetup', 'open', '/var/lib/pass-vault.img', 'passvault', '--key-file', '-'],
      { sudo: true, stdin: 'correct-pass-125' },
    );
    expect(openOk.status, openOk.stderr).toBe(0);
    const passSecret = 'PASSPHRASE_SECRET_125';
    const writeSecret = await execCmd(page, ['sh', '-c', `printf '${passSecret}' > /dev/mapper/passvault`], { sudo: true });
    expect(writeSecret.status, writeSecret.stderr).toBe(0);
    const closeOk = await execCmd(page, ['cryptsetup', 'close', 'passvault'], { sudo: true });
    expect(closeOk.status, closeOk.stderr).toBe(0);

    // Wrong passphrase must fail without creating /dev/mapper/passvault.
    const wrongPass = await execCmd(
      page,
      ['cryptsetup', 'open', '/var/lib/pass-vault.img', 'passvault', '--key-file', '-'],
      { sudo: true, stdin: 'wrong-pass-999' },
    );
    expect(wrongPass.status).not.toBe(0);
    expect(wrongPass.stderr).toMatch(/no key available|passphrase/i);
    expect((await execCmd(page, ['stat', '/dev/mapper/passvault'], { sudo: true })).status).not.toBe(0);

    // Right passphrase succeeds and recovers exact plaintext.
    const reopenOk = await execCmd(
      page,
      ['cryptsetup', 'open', '/var/lib/pass-vault.img', 'passvault', '--key-file', '-'],
      { sudo: true, stdin: 'correct-pass-125' },
    );
    expect(reopenOk.status, reopenOk.stderr).toBe(0);
    const passRead = await pageCall(
      page,
      { pread: { path: '/dev/mapper/passvault', offset: 0, count: passSecret.length } },
      { sudo: true },
    );
    expect(Buffer.from(passRead.data, 'base64').toString('utf8')).toBe(passSecret);
    expect((await execCmd(page, ['cryptsetup', 'close', 'passvault'], { sudo: true })).status).toBe(0);

    // 1-byte tampered LUKS2 keyslot area (offset 32768) fails volume-key digest verification without creating /dev/mapper/<name>.
    // `pread` caps each response at `INLINE_MAX` (256 KiB), so read in bounded chunks advancing by actual bytes read.
    const expectedVaultLen = 2 * 1024 * 1024;
    const chunks = [];
    let readOff = 0;
    while (readOff < expectedVaultLen) {
      const want = Math.min(256 * 1024, expectedVaultLen - readOff);
      const part = await pageCall(
        page,
        { pread: { path: '/var/lib/pass-vault.img', offset: readOff, count: want } },
        { sudo: true },
      );
      const buf = Buffer.from(part.data, 'base64');
      if (buf.length === 0) break;
      chunks.push(buf);
      readOff += buf.length;
    }
    const tampered = Buffer.concat(chunks);
    expect(tampered.length).toBe(expectedVaultLen);
    tampered[32768] ^= 0xff;
    await pagePut(page, '/var/lib/pass-vault-tampered.img', tampered, { mode: 0o600, sudo: true });

    const openTampered = await execCmd(
      page,
      ['cryptsetup', 'open', '/var/lib/pass-vault-tampered.img', 'tamperedvault', '--key-file', '-'],
      { sudo: true, stdin: 'correct-pass-125' },
    );
    expect(openTampered.status).not.toBe(0);
    expect(openTampered.stderr).toMatch(/no key available|passphrase|invalid|checksum/i);
    expect((await execCmd(page, ['stat', '/dev/mapper/tamperedvault'], { sudo: true })).status).not.toBe(0);
  });

  test('drives Stage 0 interactive systemd-boot menu on /console.html (ArrowDown/ArrowUp, e live cmdline edit, Enter reboot, d set default, Esc close)', async ({ page }, testInfo) => {
    const srcDist = join(repoRoot, 'dist');
    test.skip(!existsSync(join(srcDist, 'client_kernel_bg.wasm')), 'requires built dist/client_kernel_bg.wasm for standalone /console.html boot');
    test.setTimeout(180_000);

    const workDir = testInfo.outputPath('stage0-boot');
    const bundleDir = join(workDir, 'bundle');
    const keyPath = join(workDir, 'TEST-KEY');
    let server = null;

    try {
      await mkdir(workDir, { recursive: true });
      await writeFile(keyPath, Buffer.alloc(32, 73), { mode: 0o600 });

      const releaseId = runXtask(['boot', '--assets', srcDist, '--out', bundleDir, '--name', 'stage0-menu']);
      runXtask(['sign', '--bundle', bundleDir, '--key-file', keyPath]);
      const pub = JSON.parse(await readFile(join(bundleDir, 'publisher.json'), 'utf8'));
      const trust = { keys: pub.keys, revoked: [] };

      const started = await startStaticBootServer(srcDist, bundleDir, releaseId, trust);
      server = started.srv;
      const stage0Origin = started.url;

      // 1. Install signed Release v2 and wait for offline Service Worker control.
      await page.goto(`${stage0Origin}/offline-boot.html`);
      await page.waitForFunction(() => Boolean(window.osOffline?.installer));
      await page.evaluate(async id => {
        await window.osOffline.registerOfflineServiceWorker('/offline-sw.js');
        await window.osOffline.installer.install(id);
      }, releaseId);
      await page.waitForFunction(() => Boolean(navigator.serviceWorker.controller));

      // 2. First standalone boot of /console.html: add second BLS entry + set timeout menu-force.
      await page.goto(`${stage0Origin}/console.html?standalone=1`);
      await page.waitForFunction(() => Boolean(window.__osStandaloneBoot));
      const boot1 = await page.evaluate(() => window.__osStandaloneBoot);
      expect(boot1.error, JSON.stringify(boot1)).toBeUndefined();
      expect(boot1.status.stage).toBe('stage2');

      const prep = await page.evaluate(async () => {
        const c = window.osStandaloneConsole;
        const mk = await c.exec("sudo sh -c \"printf '\\000asm\\001\\000\\000\\000' > /boot/vmlinuz-alt-wasm\"");
        const add = await c.exec(
          "sudo bootctl add os-alt --title 'Alt Stage0 Kernel' --linux /vmlinuz-alt-wasm --version 3.1.0 --options 'root=cowfs:UUID=auto rw alt_entry=1'",
        );
        const to = await c.exec('sudo bootctl set-timeout menu-force');
        await c.syncFs();
        return { mk, add, to };
      });
      expect(prep.mk.code, prep.mk.output).toBe(0);
      expect(prep.add.code, prep.add.output).toBe(0);
      expect(prep.to.code, prep.to.output).toBe(0);

      // 3. Clean reload: `timeout menu-force` auto-opens `[data-stage0-boot-menu]`.
      await page.evaluate(() => window.osStandaloneConsole.closeClean());
      await page.reload();
      await page.waitForFunction(() => Boolean(window.__osStandaloneBoot));
      const boot2 = await page.evaluate(() => window.__osStandaloneBoot);
      expect(boot2.error, JSON.stringify(boot2)).toBeUndefined();
      expect(boot2.status.stage).toBe('stage2');

      const menu = page.locator('[data-stage0-boot-menu]');
      await expect(menu).toBeVisible({ timeout: 15_000 });
      await expect(page.locator('[data-active-bls-entry]')).toHaveAttribute('data-active-bls-entry', 'os-local.conf');
      await expect(page.locator('[data-bls-entry-id="os-local.conf"]')).toHaveAttribute('data-bls-selected', '1');
      await expect(page.locator('[data-boot-menu-cmdline]')).not.toBeFocused();

      // 4. ArrowDown / ArrowUp keyboard navigation moves selection cleanly across BLS entries.
      await page.keyboard.press('ArrowDown');
      await expect(page.locator('[data-bls-entry-id="os-alt.conf"]')).toHaveAttribute('data-bls-selected', '1');
      await expect(page.locator('[data-bls-entry-id="os-local.conf"]')).toHaveAttribute('data-bls-selected', '0');

      await page.keyboard.press('ArrowUp');
      await expect(page.locator('[data-bls-entry-id="os-local.conf"]')).toHaveAttribute('data-bls-selected', '1');

      await page.keyboard.press('ArrowDown');
      await expect(page.locator('[data-bls-entry-id="os-alt.conf"]')).toHaveAttribute('data-bls-selected', '1');

      // 5. `d` sets selected entry (`os-alt.conf`) as default in /boot/loader/loader.conf.
      await page.keyboard.press('d');
      await expect(menu).toContainText('Default: os-alt.conf', { timeout: 15_000 });
      const loaderConfText = await page.evaluate(() => window.osStandaloneConsole.readText('/boot/loader/loader.conf'));
      expect(loaderConfText).toContain('default os-alt.conf');

      // 6. Re-select `os-alt.conf` (refreshBootMenu resets selection to active entry), press `e` to live-edit
      //    `[data-boot-menu-cmdline]`, and press `Enter` to reboot into `os-alt.conf` with edited `/proc/cmdline`!
      await expect(page.locator('[data-bls-entry-id="os-local.conf"]')).toHaveAttribute('data-bls-selected', '1');
      await page.keyboard.press('ArrowDown');
      await expect(page.locator('[data-bls-entry-id="os-alt.conf"]')).toHaveAttribute('data-bls-selected', '1');

      await page.keyboard.press('e');
      const cmdInput = page.locator('[data-boot-menu-cmdline]');
      await expect(cmdInput).toBeFocused();
      await cmdInput.fill('root=cowfs:UUID=auto rw alt_entry=1 stage0_live_edit=42');
      await cmdInput.press('Enter');

      await expect(menu).toHaveCount(0, { timeout: 45_000 });
      await expect(page.locator('[data-active-bls-entry]')).toHaveAttribute('data-active-bls-entry', 'os-alt.conf', { timeout: 45_000 });
      const editedCmdline = (await page.evaluate(() => window.osStandaloneConsole.readText('/proc/cmdline'))).trim();
      expect(editedCmdline).toBe('BOOT_IMAGE=/boot/vmlinuz-alt-wasm root=cowfs:UUID=auto rw alt_entry=1 stage0_live_edit=42');

      // 7. Re-open Boot Menu via toolbar button (even while `timeout menu-force` is active) and verify `Escape` closes it cleanly.
      await page.locator('[data-action="boot-menu"]').click();
      await expect(menu).toBeVisible({ timeout: 10_000 });
      await page.keyboard.press('Escape');
      await expect(menu).toHaveCount(0);
    } finally {
      await page.evaluate(() => window.osStandaloneConsole?.closeClean?.()).catch(() => {});
      if (server) await new Promise(r => server.close(r));
      await rm(workDir, { recursive: true, force: true }).catch(() => {});
    }
  });
});
