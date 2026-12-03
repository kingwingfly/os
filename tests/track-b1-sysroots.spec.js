// Track B Phase B1 Playwright E2E Acceptance & Security Suite (`#116`):
// 1. Multi-org / namespace / sysroot control plane, role isolation, group management,
//    and break-glass root login lockout safety.
// 2. Multi-DO `cloudfs` isolation + org-scoped `cowfs` remote sysroots + O(1) server-side fork
//    driven end-to-end via `/usr/bin/sysrootctl` CLI (`/dev/cloud-ctl` ioctl).
// 3. Settings `Cloud Sysroots` Org -> Namespace -> Sysroot picker UI, inline sysroot creation,
//    live mount attachment, and pinned Cloud Boot fallback chooser when signed out on reload.

import { test, expect } from './test.js';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import {
  cloudSignIn,
  cloudSignOut,
  execCmd,
  settingsFrame,
  waitForDesktopReady,
  waitForSettingsReady,
} from './ui.js';

const origin = process.env.OS_TEST_URL || 'http://127.0.0.1:8787';
const rootPassword =
  process.env.OS_TEST_ADMIN_PASSWORD ||
  process.env.OS_PASSWORD ||
  readFileSync('.dev.vars', 'utf8').match(/^ADMIN_PASSWORD=(.+)$/m)?.[1] ||
  readFileSync('.local-password', 'utf8').trim();

async function apiJson(request, method, path, body = undefined) {
  const opts = {
    method,
    headers: {
      Origin: origin,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { data: body } : {}),
  };
  const resp = await request.fetch(origin + path, opts);
  const text = await resp.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: resp.status(), json, text };
}

test('B1-01: org/namespace/sysroot tenancy, cross-org isolation, org groups, and break-glass root lockout safety', async ({ playwright }) => {
  test.setTimeout(90_000);
  const suffix = randomUUID().slice(0, 8);
  const aliceName = `al${suffix}`;
  const bobName = `bo${suffix}`;
  const userPass = `Pass-${suffix}-Secure123!`;
  const orgSlug = `acme-${suffix}`;

  const rootCtx = await playwright.request.newContext();
  const aliceCtx = await playwright.request.newContext();
  const bobCtx = await playwright.request.newContext();

  try {
    // 1. Register alice & bob; verify both are auto-added to org:default as member.
    const regAlice = await apiJson(aliceCtx, 'POST', '/api/cloud-auth/register', {
      username: aliceName,
      password: userPass,
    });
    expect(regAlice.status, regAlice.text).toBe(201);

    const regBob = await apiJson(bobCtx, 'POST', '/api/cloud-auth/register', {
      username: bobName,
      password: userPass,
    });
    expect(regBob.status, regBob.text).toBe(201);

    const aliceContext = await apiJson(aliceCtx, 'GET', '/api/cloud/context');
    expect(aliceContext.status).toBe(200);
    expect(aliceContext.json.signed_in).toBe(true);
    expect(aliceContext.json.default_sysroot_id).toBe('sr:default:default:default');
    expect(aliceContext.json.orgs.some(o => o.id === 'org:default')).toBe(true);
    expect(aliceContext.json.sysroots.some(s => s.id === 'sr:default:default:default')).toBe(true);

    // 2. Alice creates org + prod namespace + cloudfs, cowfs, and oci sysroots.
    const orgRes = await apiJson(aliceCtx, 'POST', '/api/cloud/orgs', {
      slug: orgSlug,
      display_name: 'Acme Engineering',
    });
    expect(orgRes.status, orgRes.text).toBe(201);
    expect(orgRes.json.org.id).toBe(`org:${orgSlug}`);
    expect(orgRes.json.namespace.slug).toBe('default');

    const nsRes = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces`, {
      slug: 'prod',
      display_name: 'Production',
    });
    expect(nsRes.status, nsRes.text).toBe(201);

    const srCloud = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'team-rw',
      backing: 'cloudfs',
      labels: { env: 'prod', tier: 'shared' },
    });
    expect(srCloud.status, srCloud.text).toBe(201);
    expect(srCloud.json.sysroot.do_name).toBe(`sysroot:sr:${orgSlug}:prod:team-rw`);

    const srCow = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'app-vol',
      backing: 'cowfs',
    });
    expect(srCow.status, srCow.text).toBe(201);
    expect(srCow.json.sysroot.tenant).toBe(`org-${orgSlug}`);
    expect(srCow.json.sysroot.volume_id).toBe(`sr_${orgSlug}_prod_app-vol`);

    const srOci = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'base-img',
      backing: 'oci',
      image_ref: 'oci:acme/base:v1',
    });
    expect(srOci.status, srOci.text).toBe(201);
    expect(srOci.json.sysroot.image_ref).toBe('oci:acme/base:v1');

    // 3. Cross-org isolation: Bob (non-member) gets 403 on all org endpoints.
    const bobDenyNs = await apiJson(bobCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces`);
    expect(bobDenyNs.status).toBe(403);
    const bobDenySr = await apiJson(bobCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`);
    expect(bobDenySr.status).toBe(403);

    // 4. Add Bob as viewer + create org group and add Bob to group.
    const addViewer = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/members`, {
      username: bobName,
      role: 'viewer',
    });
    expect(addViewer.status, addViewer.text).toBe(200);
    expect(addViewer.json.member.role).toBe('viewer');

    const mkGrp = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/groups`, {
      slug: 'eng',
      display_name: 'Engineering',
    });
    expect(mkGrp.status, mkGrp.text).toBe(201);
    const addGrp = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/groups/eng/members`, {
      username: bobName,
    });
    expect(addGrp.status, addGrp.text).toBe(200);

    // Viewer can list sysroots, but CANNOT create or fork.
    const bobList = await apiJson(bobCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`);
    expect(bobList.status).toBe(200);
    expect(bobList.json.sysroots.length).toBe(3);

    const bobDeniedCreate = await apiJson(bobCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'nope',
      backing: 'cloudfs',
    });
    expect(bobDeniedCreate.status).toBe(403);

    // Promote Bob to member -> can fork cowfs sysroot!
    const promoteBob = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/members`, {
      username: bobName,
      role: 'member',
    });
    expect(promoteBob.status).toBe(200);
    const bobFork = await apiJson(bobCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots/app-vol/fork`, {
      target_slug: 'app-fork',
    });
    expect(bobFork.status, bobFork.text).toBe(201);
    expect(bobFork.json.sysroot.id).toBe(`sr:${orgSlug}:prod:app-fork`);

    // 5. Break-glass root cloud login lockout & recovery safety!
    const rootLogin = await apiJson(rootCtx, 'POST', '/api/cloud-auth/login', {
      username: 'root',
      password: rootPassword,
    });
    expect(rootLogin.status, rootLogin.text).toBe(200);

    // Ensure non-root admin check: if Alice is not yet admin, disabling fails 409 (unless another exists).
    const membersBefore = await apiJson(rootCtx, 'GET', '/api/cloud/orgs/default/members');
    const hadOtherAdmin = membersBefore.json.members.some(
      m => m.uid !== 0 && (m.role === 'owner' || m.role === 'admin'),
    );
    if (!hadOtherAdmin) {
      const refuseLock = await apiJson(rootCtx, 'POST', '/api/cloud/admin/break-glass', { disabled: true });
      expect(refuseLock.status).toBe(409);
    }

    // Promote Alice to Admin of org:default, then disable break-glass root login.
    const makeAdmin = await apiJson(rootCtx, 'POST', '/api/cloud/orgs/default/members', {
      username: aliceName,
      role: 'admin',
    });
    expect(makeAdmin.status, makeAdmin.text).toBe(200);

    const disableBg = await apiJson(aliceCtx, 'POST', '/api/cloud/admin/break-glass', { disabled: true });
    expect(disableBg.status, disableBg.text).toBe(200);
    expect(disableBg.json.break_glass_disabled).toBe(true);

    // Fresh root login MUST now be rejected with 403!
    const lockedRootCtx = await playwright.request.newContext();
    try {
      const blocked = await apiJson(lockedRootCtx, 'POST', '/api/cloud-auth/login', {
        username: 'root',
        password: rootPassword,
      });
      expect(blocked.status).toBe(403);
      expect(blocked.json.error).toContain('Break-glass');
    } finally {
      await lockedRootCtx.dispose();
    }

    // Re-enable break-glass as Alice and demote Alice back to member so test DB stays clean!
    const enableBg = await apiJson(aliceCtx, 'POST', '/api/cloud/admin/break-glass', { disabled: false });
    expect(enableBg.status, enableBg.text).toBe(200);
    expect(enableBg.json.break_glass_disabled).toBe(false);

    const demoteAlice = await apiJson(rootCtx, 'POST', '/api/cloud/orgs/default/members', {
      username: aliceName,
      role: 'member',
    });
    expect(demoteAlice.status).toBe(200);

    const rootRetry = await apiJson(rootCtx, 'POST', '/api/cloud-auth/login', {
      username: 'root',
      password: rootPassword,
    });
    expect(rootRetry.status).toBe(200);
  } finally {
    await rootCtx.dispose();
    await aliceCtx.dispose();
    await bobCtx.dispose();
  }
});

test('B1-02: sysrootctl CLI creates & attaches isolated multi-DO cloudfs and org-scoped cowfs sysroots with O(1) fork', async ({ page }) => {
  test.setTimeout(120_000);
  const suffix = randomUUID().slice(0, 8);
  const orgSlug = `cli-${suffix}`;

  await page.goto(origin + '/');
  await waitForDesktopReady(page);

  await cloudSignIn(page, 'root', rootPassword, {
    cloud_fs: true,
    devices: ['archive', 'media', 'snd'],
    containers: true,
    relay: false,
    volumes: true,
    volume_ids: [`sr_${orgSlug}_stage_data`, `sr_${orgSlug}_stage_data-fork`],
    volumes_ro: false,
  });

  // 1. sysrootctl context --json
  const ctxCmd = await execCmd(page, ['sysrootctl', 'context', '--json']);
  expect(ctxCmd.status, ctxCmd.stderr).toBe(0);
  const ctx = JSON.parse(ctxCmd.stdout);
  expect(ctx.signed_in).toBe(true);
  expect(ctx.default_sysroot_id).toBe('sr:default:default:default');

  // 2. Create org + stage namespace + two isolated cloudfs sysroots + one cowfs sysroot via sysrootctl.
  const mkOrg = await execCmd(page, ['sysrootctl', 'org', 'create', orgSlug, '--name', 'CLI Team', '--json']);
  expect(mkOrg.status, mkOrg.stderr).toBe(0);

  const mkNs = await execCmd(page, ['sysrootctl', 'ns', 'create', orgSlug, 'stage', '--json']);
  expect(mkNs.status, mkNs.stderr).toBe(0);

  const mkAlpha = await execCmd(page, ['sysrootctl', 'create', orgSlug, 'stage', 'alpha', '--backing', 'cloudfs', '--label', 'env=stage', '--json']);
  expect(mkAlpha.status, mkAlpha.stderr).toBe(0);

  const mkBeta = await execCmd(page, ['sysrootctl', 'create', orgSlug, 'stage', 'beta', '--backing', 'cloudfs', '--json']);
  expect(mkBeta.status, mkBeta.stderr).toBe(0);

  const mkCow = await execCmd(page, ['sysrootctl', 'create', orgSlug, 'stage', 'data', '--backing', 'cowfs', '--json']);
  expect(mkCow.status, mkCow.stderr).toBe(0);

  // 3. Attach alpha & beta cloudfs sysroots and prove complete multi-DO isolation!
  const attAlpha = await execCmd(page, ['sysrootctl', 'attach', orgSlug, 'stage', 'alpha', '--json']);
  expect(attAlpha.status, attAlpha.stderr).toBe(0);
  const alphaMp = JSON.parse(attAlpha.stdout).mountpoint;
  expect(alphaMp).toBe(`/mnt/sysroots/${orgSlug}/stage/alpha`);

  const attBeta = await execCmd(page, ['sysrootctl', 'attach', orgSlug, 'stage', 'beta', '--json']);
  expect(attBeta.status, attBeta.stderr).toBe(0);
  const betaMp = JSON.parse(attBeta.stdout).mountpoint;
  expect(betaMp).toBe(`/mnt/sysroots/${orgSlug}/stage/beta`);

  const writeAlpha = await execCmd(page, ['sh', '-c', `echo "secret-alpha-${suffix}" > ${alphaMp}/only-alpha.txt && cat ${alphaMp}/only-alpha.txt`]);
  expect(writeAlpha.status, writeAlpha.stderr).toBe(0);
  expect(writeAlpha.stdout.trim()).toBe(`secret-alpha-${suffix}`);

  // Must NOT appear in beta DO or default /mnt/cloud DO!
  const checkBeta = await execCmd(page, ['sh', '-c', `test ! -e ${betaMp}/only-alpha.txt && test ! -e /mnt/cloud/only-alpha.txt`]);
  expect(checkBeta.status, checkBeta.stderr).toBe(0);

  // 4. Attach org-scoped cowfs sysroot `data`, write data, flush/sync, O(1) fork to `data-fork`, verify CoW clone!
  const attCow = await execCmd(page, ['sysrootctl', 'attach', orgSlug, 'stage', 'data', '--json']);
  expect(attCow.status, attCow.stderr).toBe(0);
  const dataMp = JSON.parse(attCow.stdout).mountpoint;

  const writeCow = await execCmd(page, [
    'sh', '-c',
    `echo "cow-base-${suffix}" > ${dataMp}/base.txt && cat ${dataMp}/base.txt && sudo cowfs snapshot create ${dataMp} base`,
  ]);
  expect(writeCow.status, writeCow.stderr).toBe(0);
  expect(writeCow.stdout).toContain(`cow-base-${suffix}`);

  const forkCow = await execCmd(page, ['sysrootctl', 'fork', orgSlug, 'stage', 'data', 'data-fork', '--json']);
  expect(forkCow.status, forkCow.stderr).toBe(0);
  const forkJson = JSON.parse(forkCow.stdout);
  expect(forkJson.cow_volume_forked).toBe(true);

  const attFork = await execCmd(page, ['sysrootctl', 'attach', orgSlug, 'stage', 'data-fork', '--json']);
  expect(attFork.status, attFork.stderr).toBe(0);
  const forkMp = JSON.parse(attFork.stdout).mountpoint;

  const verifyFork = await execCmd(page, [
    'sh', '-c',
    `cat ${forkMp}/base.txt && echo "fork-only" > ${forkMp}/fork.txt && test ! -e ${dataMp}/fork.txt`,
  ]);
  expect(verifyFork.status, verifyFork.stderr).toBe(0);
  expect(verifyFork.stdout.trim()).toBe(`cow-base-${suffix}`);

  await cloudSignOut(page);
});

test('B1-03: Settings Cloud Sysroots picker creates/attaches sysroot and shows Cloud Boot Fallback Chooser when signed out on reload', async ({ page }) => {
  test.setTimeout(120_000);
  const suffix = randomUUID().slice(0, 8);
  const srSlug = `ui-sr-${suffix}`;

  await page.goto(origin + '/');
  await waitForDesktopReady(page);

  await page.locator('.dock button[aria-label="Settings"]').click();
  await waitForSettingsReady(page);
  const frame = settingsFrame(page);

  // Sign in to Cloud via Settings UI.
  await frame.locator('#cloud-auth-user').fill('root');
  await frame.locator('#cloud-auth-pass').fill(rootPassword);
  await frame.locator('[data-signin-btn]').click();

  await expect(frame.locator('[data-connected-box]')).toBeVisible({ timeout: 25_000 });
  await expect(frame.locator('[data-sysroots-card]')).toBeVisible({ timeout: 15_000 });
  await expect(frame.locator('[data-sr-org]')).toHaveValue('default');
  await expect(frame.locator('[data-sr-ns]')).toHaveValue('default');

  // Create a new cloudfs sysroot (plain Data Volume by default) inline via Settings UI.
  await frame.locator('[data-sr-toggle-create]').click();
  await expect(frame.locator('[data-sr-create-form]')).toBeVisible();
  await frame.locator('#cloud-sr-new-slug').fill(srSlug);
  await frame.locator('#cloud-sr-new-backing').selectOption('cloudfs');
  await frame.locator('[data-sr-create-btn]').click();

  await expect(frame.locator('[data-notice]')).toContainText(srSlug, { timeout: 15_000 });
  await expect(frame.locator('[data-sr-select]')).toHaveValue(srSlug, { timeout: 10_000 });
  await expect(frame.locator('[data-sr-meta-chips]')).toContainText('Data Volume');
  await expect(frame.locator('[data-sr-bootstrap]')).toBeVisible();
  await expect(frame.locator('[data-sr-add-boot]')).toBeHidden();

  // Attach the newly created sysroot from Settings UI and write a file to it from Terminal!
  await frame.locator('[data-sr-attach]').click();
  await expect(frame.locator('[data-notice]')).toContainText(`/mnt/sysroots/default/default/${srSlug}`, { timeout: 15_000 });

  const rwTest = await execCmd(page, [
    'sh', '-c',
    `echo "settings-ok-${suffix}" > /mnt/sysroots/default/default/${srSlug}/hi.txt && cat /mnt/sysroots/default/default/${srSlug}/hi.txt`,
  ]);
  expect(rwTest.status, rwTest.stderr).toBe(0);
  expect(rwTest.stdout.trim()).toBe(`settings-ok-${suffix}`);

  // Bootstrap it into a Bootable OS via Settings UI ("Make Bootable (os-strap)"), then add to /boot & set default!
  await frame.locator('[data-sr-bootstrap]').click();
  await expect(frame.locator('[data-notice]')).toContainText(/Bootstrapped/i, { timeout: 25_000 });
  await expect(frame.locator('[data-sr-meta-chips]')).toContainText('Bootable OS', { timeout: 15_000 });
  await expect(frame.locator('[data-sr-add-boot]')).toBeVisible();

  await frame.locator('[data-sr-add-boot]').click();
  await expect(frame.locator('[data-sr-boot-banner]')).toContainText(`os-cloud-default-default-${srSlug}.conf`, { timeout: 15_000 });
  await expect(frame.locator('[data-notice]')).toContainText('/boot ESP', { timeout: 15_000 });
  await expect(frame.locator('[data-signout-btn]')).toBeEnabled({ timeout: 15_000 });

  // Sign out of Cloud so the session is expired on reload, then reload!
  await frame.locator('[data-signout-btn]').click();
  await expect(frame.locator('[data-signin-form]')).toBeVisible({ timeout: 15_000 });

  await page.evaluate(() => window.os.closeCleanRoot());
  await page.reload();

  // Stage 0 Boot Menu MUST pause cleanly with `cloud_auth_required` (ZERO silent fallback to local!).
  const stage0 = page.locator('[data-stage0-menu]');
  await expect(stage0).toBeVisible({ timeout: 25_000 });
  await expect(stage0.locator('[data-stage0-failure="cloud_auth_required"]')).toBeVisible();

  // Sign in inline right inside Stage 0 Boot Menu and boot genuinely into the Cloud sysroot as `/`!
  await stage0.locator('[data-stage0-user]').fill('root');
  await stage0.locator('[data-stage0-pass]').fill(rootPassword);
  await stage0.locator('[data-stage0-signin-submit]').click();
  await expect(stage0).toHaveCount(0, { timeout: 35_000 });
  await waitForDesktopReady(page);

  const cloudBoot = await page.evaluate(() => window.os.bootStatus());
  expect(cloudBoot?.root_fstype).toBe('cloudfs');
  expect(cloudBoot?.account?.user).toBe('root');

  // The file written to that Cloud sysroot earlier is now directly at `/hi.txt`!
  const rootMarker = await execCmd(page, ['cat', '/hi.txt']);
  expect(rootMarker.status, rootMarker.stderr).toBe(0);
  expect(rootMarker.stdout.trim()).toBe(`settings-ok-${suffix}`);

  // Independent `/boot` ESP is STILL mounted inside the Cloud `/` root so `bootctl` works identically!
  const cloudBootctl = JSON.parse((await execCmd(page, ['bootctl', 'status', '--json'])).stdout);
  expect(cloudBootctl.active?.entry_id).toBe(`os-cloud-default-default-${srSlug}.conf`);
  expect(cloudBootctl.active?.fallback_used).toBe(false);

  // Restore `os-local.conf` as default in `/boot` and reload cleanly back into local OS.
  const restoreLocal = await execCmd(page, ['bootctl', 'set-default', 'os-local.conf'], { sudo: true });
  expect(restoreLocal.status, restoreLocal.stderr).toBe(0);
  await page.evaluate(() => window.os.closeCleanRoot());
  await page.reload();
  await waitForDesktopReady(page);

  const localOk = await execCmd(page, ['id']);
  expect(localOk.status).toBe(0);
  expect(localOk.stdout).toContain('uid=1000(user)');
});
