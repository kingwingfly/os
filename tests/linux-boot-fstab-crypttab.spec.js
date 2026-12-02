import { test, expect } from './test.js';
import { execCmd, settingsFrame, waitForDesktopReady, waitForSettingsReady } from './ui.js';

const origin = process.env.OS_TEST_URL || 'http://127.0.0.1:8787';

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

    // 8. Test Settings UI Set Default button roundtrip.
    await page.evaluate(() => window.os.openSettings('system'));
    await waitForSettingsReady(page);
    await frame.locator('#settings-tab-system').click();
    await frame.locator('[data-boot-set-default="os-custom.conf"]').click();
    await expect.poll(async () => {
      const r = await execCmd(page, ['cat', '/boot/loader/loader.conf']);
      return r.stdout;
    }, { timeout: 10_000 }).toContain('default os-custom.conf');
    await frame.locator('[data-boot-set-default="os-local.conf"]').click();
    await expect.poll(async () => {
      const r = await execCmd(page, ['cat', '/boot/loader/loader.conf']);
      return r.stdout;
    }, { timeout: 10_000 }).toContain('default os-local.conf');

    // 9. Test Stage 0 URL boot override (?boot_entry & ?cmdline).
    await page.evaluate(() => window.os.closeCleanRoot());
    await page.goto(
      origin + '/?boot_entry=os-custom.conf&cmdline=' + encodeURIComponent('root=cowfs:UUID=override rw stage0_edit=yes'),
    );
    await waitForDesktopReady(page);

    const overrideCmdline = (await execCmd(page, ['cat', '/proc/cmdline'])).stdout.trim();
    expect(overrideCmdline).toBe('BOOT_IMAGE=/boot/vmlinuz-custom-wasm root=cowfs:UUID=override rw stage0_edit=yes');
    const overrideStatus = JSON.parse((await execCmd(page, ['bootctl', 'status', '--json'])).stdout);
    expect(overrideStatus.active?.entry_id).toBe('os-custom.conf');
  });

  test('supports /etc/fstab via findmnt --fstab, mount -a, single-target mount, noauto, and PID 1 auto-mount across reboot', async ({ page }) => {
    test.setTimeout(90_000);
    await page.goto(origin + '/');
    await waitForDesktopReady(page);

    // 1. findmnt --fstab --list -J parses /etc/fstab.
    const fstabList = await execCmd(page, ['findmnt', '--fstab', '--list', '-J']);
    expect(fstabList.status, fstabList.stderr).toBe(0);
    const parsedFstab = JSON.parse(fstabList.stdout);
    expect(parsedFstab.filesystems.some(f => f.target === '/')).toBe(true);
    expect(parsedFstab.filesystems.some(f => f.target === '/tmp')).toBe(true);

    // 2. Append one automatic and one noauto tmpfs mount to /etc/fstab.
    const setupRes = await execCmd(
      page,
      [
        'sh', '-c',
        [
          'mkdir -p /mnt/fstab-auto /mnt/fstab-manual',
          "printf 'tmpfs /mnt/fstab-auto tmpfs rw,nosuid,nodev 0 0\\n' >> /etc/fstab",
          "printf 'tmpfs /mnt/fstab-manual tmpfs rw,noauto 0 0\\n' >> /etc/fstab",
        ].join(' && '),
      ],
      { sudo: true },
    );
    expect(setupRes.status, setupRes.stderr).toBe(0);

    // 3. mount -a mounts /mnt/fstab-auto and skips noauto /mnt/fstab-manual.
    const mountAllRes = await execCmd(page, ['mount', '-a'], { sudo: true });
    expect(mountAllRes.status, mountAllRes.stderr).toBe(0);

    const autoCheck = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-auto', '-J']);
    expect(autoCheck.status, autoCheck.stderr).toBe(0);
    expect(JSON.parse(autoCheck.stdout).filesystems[0].fstype).toBe('tmpfs');

    const manualBefore = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-manual', '-J']);
    expect(manualBefore.status).not.toBe(0);

    // 4. Single-operand `mount /mnt/fstab-manual` resolves from /etc/fstab even with noauto.
    const mountManualRes = await execCmd(page, ['mount', '/mnt/fstab-manual'], { sudo: true });
    expect(mountManualRes.status, mountManualRes.stderr).toBe(0);
    const manualAfter = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-manual', '-J']);
    expect(manualAfter.status, manualAfter.stderr).toBe(0);
    expect(JSON.parse(manualAfter.stdout).filesystems[0].fstype).toBe('tmpfs');

    // 5. Clean reload: Stage 2 PID 1 auto-mounts /mnt/fstab-auto and leaves noauto /mnt/fstab-manual unmounted!
    await page.evaluate(() => window.os.closeCleanRoot());
    await page.reload();
    await waitForDesktopReady(page);

    const rebootAuto = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-auto', '-J']);
    expect(rebootAuto.status, rebootAuto.stderr).toBe(0);
    expect(JSON.parse(rebootAuto.stdout).filesystems[0].fstype).toBe('tmpfs');

    const rebootManual = await execCmd(page, ['findmnt', '-M', '/mnt/fstab-manual', '-J']);
    expect(rebootManual.status).not.toBe(0);
  });

  test('encrypts OSLUKS1 volumes with cryptsetup, reseals on close, and auto-unlocks via /etc/crypttab on Stage 1 reboot', async ({ page }) => {
    test.setTimeout(90_000);
    await page.goto(origin + '/');
    await waitForDesktopReady(page);

    // 1. Create root-only keyfile and format an OSLUKS1 container.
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
      ['cryptsetup', 'luksFormat', '/var/lib/vault.luks', '--key-file', '/etc/cryptsetup-keys.d/vault.key', '--iterations', '100'],
      { sudo: true },
    );
    expect(fmtRes.status, fmtRes.stderr).toBe(0);

    const isLuksRes = await execCmd(page, ['cryptsetup', 'isLuks', '/var/lib/vault.luks'], { sudo: true });
    expect(isLuksRes.status, isLuksRes.stderr).toBe(0);

    // 2. Open volume into volatile /dev/mapper/vault and write secret payload.
    const openRes = await execCmd(
      page,
      ['cryptsetup', 'open', '/var/lib/vault.luks', 'vault', '--key-file', '/etc/cryptsetup-keys.d/vault.key'],
      { sudo: true },
    );
    expect(openRes.status, openRes.stderr).toBe(0);

    const writePayload = await execCmd(
      page,
      ['sh', '-c', "printf 'TOP_SECRET_OSLUKS1_PAYLOAD_42' > /dev/mapper/vault"],
      { sudo: true },
    );
    expect(writePayload.status, writePayload.stderr).toBe(0);

    const stRes = await execCmd(page, ['cryptsetup', 'status', 'vault', '--json'], { sudo: true });
    expect(stRes.status, stRes.stderr).toBe(0);
    const stJson = JSON.parse(stRes.stdout);
    expect(stJson.active).toBe(true);
    expect(stJson.mapping?.mapper_path).toBe('/dev/mapper/vault');
    expect(stJson.mapping?.cipher).toBe('chacha20-poly1305');

    // 3. Close reseals plaintext back into authenticated ciphertext and removes /dev/mapper/vault.
    const closeRes = await execCmd(page, ['cryptsetup', 'close', 'vault'], { sudo: true });
    expect(closeRes.status, closeRes.stderr).toBe(0);

    const goneRes = await execCmd(page, ['stat', '/dev/mapper/vault'], { sudo: true });
    expect(goneRes.status).not.toBe(0);

    const cipherCheck = await execCmd(
      page,
      ['sh', '-c', "grep -q 'TOP_SECRET_OSLUKS1_PAYLOAD_42' /var/lib/vault.luks"],
      { sudo: true },
    );
    expect(cipherCheck.status, 'plaintext must NEVER appear unencrypted in /var/lib/vault.luks').not.toBe(0);

    // 4. Register in /etc/crypttab and perform clean reboot: Stage 1 auto-unlocks into /dev/mapper/vault!
    const regRes = await execCmd(
      page,
      ['sh', '-c', "printf 'vault /var/lib/vault.luks /etc/cryptsetup-keys.d/vault.key luks\\n' >> /etc/crypttab"],
      { sudo: true },
    );
    expect(regRes.status, regRes.stderr).toBe(0);

    await page.evaluate(() => window.os.closeCleanRoot());
    await page.reload();
    await waitForDesktopReady(page);

    const recovered = await execCmd(page, ['cat', '/dev/mapper/vault'], { sudo: true });
    expect(recovered.status, recovered.stderr).toBe(0);
    expect(recovered.stdout).toBe('TOP_SECRET_OSLUKS1_PAYLOAD_42');

    const postBootStatus = JSON.parse((await execCmd(page, ['cryptsetup', 'status', 'vault', '--json'], { sudo: true })).stdout);
    expect(postBootStatus.active).toBe(true);

    // 5. Verify Settings -> Local User & System lists /dev/mapper/vault as Unlocked.
    await page.evaluate(() => window.os.openSettings('system'));
    await waitForSettingsReady(page);
    const frame = settingsFrame(page);
    await frame.locator('#settings-tab-system').click();
    await expect(frame.locator('[data-boot-crypt-list]')).toContainText('/dev/mapper/vault');
    await expect(frame.locator('[data-boot-crypt-list]')).toContainText('Unlocked');
  });
});
