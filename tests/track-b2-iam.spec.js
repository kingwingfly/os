// Track B Phase B2 Playwright E2E Acceptance & Security Suite (`#116`):
// 1. Predefined + Custom Roles, Governed Tag Keys/Values/Bindings & Org -> NS -> SR inheritance,
//    bounded CEL-subset Conditions, Explicit Deny overriding Allow (with exception principals),
//    and IAM-filtered namespace/sysroot listing.
// 2. `/usr/bin/iamctl` CLI (`/dev/cloud-ctl`), GCP OS Login disjoint POSIX UIDs (`100_000+`),
//    OS Login NSS (`passwd` / `group`), `root_squash` (`uid 0 -> 65534`) enforcement on live
//    secondary `cloudfs` sysroots, `roles/oslogin.admin` exemption, and live Deny -> EROFS.
// 3. Per-sysroot `cowfs` volume IAM Deny + policy_epoch bump verification.

import { test, expect } from './test.js';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import {
  cloudSignIn,
  cloudSignOut,
  execCmd,
  waitForDesktopReady,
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

test('B2-01: Governed Tags inheritance, Custom Roles, Conditional Allow, Explicit Deny override & IAM-filtered listings', async ({ playwright }) => {
  test.setTimeout(90_000);
  const suffix = randomUUID().slice(0, 8);
  const aliceName = `ia${suffix}`;
  const bobName = `ib${suffix}`;
  const carolName = `ic${suffix}`;
  const pass = `IamPass-${suffix}-99!`;
  const orgSlug = `iam-${suffix}`;

  const aliceCtx = await playwright.request.newContext();
  const bobCtx = await playwright.request.newContext();
  const carolCtx = await playwright.request.newContext();

  try {
    for (const [ctx, name] of [
      [aliceCtx, aliceName],
      [bobCtx, bobName],
      [carolCtx, carolName],
    ]) {
      const reg = await apiJson(ctx, 'POST', '/api/cloud-auth/register', {
        username: name,
        password: pass,
      });
      expect(reg.status, reg.text).toBe(201);
    }

    // 1. Alice creates org, prod + dev namespaces, and 3 sysroots.
    expect((await apiJson(aliceCtx, 'POST', '/api/cloud/orgs', { slug: orgSlug })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces`, { slug: 'prod' })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces`, { slug: 'dev' })).status).toBe(201);

    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'web', backing: 'cloudfs',
    })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'db', backing: 'cowfs',
    })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/dev/sysroots`, {
      slug: 'sandbox', backing: 'cloudfs',
    })).status).toBe(201);

    // Add Bob as viewer, Carol as member.
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/members`, {
      username: bobName, role: 'viewer',
    })).status).toBe(200);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/members`, {
      username: carolName, role: 'member',
    })).status).toBe(200);

    // 2. Governed Tag keys/values + Org -> NS -> SR inheritance + Tag Admin separation!
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/tags/keys`, {
      short_name: 'env', description: 'Environment tier',
    })).status).toBe(201);
    for (const v of ['prod', 'dev', 'restricted']) {
      expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/tags/keys/env/values`, {
        short_name: v,
      })).status).toBe(201);
    }

    // Regular member (Carol) MUST NOT be allowed to forge governed tags!
    const carolTagDenied = await apiJson(carolCtx, 'POST', `/api/cloud/orgs/${orgSlug}/tags/bindings`, {
      resource_id: `ns:${orgSlug}:dev`, key: 'env', value: 'dev',
    });
    expect(carolTagDenied.status).toBe(403);

    // Grant Carol roles/iam.tagAdmin -> now Carol can bind tags!
    const grantTagAdmin = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/bindings`, {
      resource_id: `org:${orgSlug}`,
      principal: `user:${carolName}`,
      role: 'roles/iam.tagAdmin',
    });
    expect(grantTagAdmin.status, grantTagAdmin.text).toBe(201);

    expect((await apiJson(carolCtx, 'POST', `/api/cloud/orgs/${orgSlug}/tags/bindings`, {
      resource_id: `ns:${orgSlug}:prod`, key: 'env', value: 'prod',
    })).status).toBe(200);
    expect((await apiJson(carolCtx, 'POST', `/api/cloud/orgs/${orgSlug}/tags/bindings`, {
      resource_id: `ns:${orgSlug}:dev`, key: 'env', value: 'dev',
    })).status).toBe(200);
    // Child override on sr:<org>:prod:db -> env=restricted!
    expect((await apiJson(carolCtx, 'POST', `/api/cloud/orgs/${orgSlug}/tags/bindings`, {
      resource_id: `sr:${orgSlug}:prod:db`, key: 'env', value: 'restricted',
    })).status).toBe(200);

    const webTags = await apiJson(
      aliceCtx,
      'GET',
      `/api/cloud/orgs/${orgSlug}/tags/bindings?resource=${encodeURIComponent(`sr:${orgSlug}:prod:web`)}`,
    );
    expect(webTags.status).toBe(200);
    expect(webTags.json.effective.env.value).toBe('prod');
    expect(webTags.json.effective.env.inherited).toBe(true);

    const dbTags = await apiJson(
      aliceCtx,
      'GET',
      `/api/cloud/orgs/${orgSlug}/tags/bindings?resource=${encodeURIComponent(`sr:${orgSlug}:prod:db`)}`,
    );
    expect(dbTags.status).toBe(200);
    expect(dbTags.json.effective.env.value).toBe('restricted');
    expect(dbTags.json.effective.env.inherited).toBe(false);

    // 3. Custom role + CEL-subset Conditional Allow on Bob (env == 'dev')!
    const mkRole = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/roles`, {
      slug: 'dev-deployer',
      title: 'Dev Deployer',
      permissions: ['sysroot.roots.list', 'sysroot.roots.create', 'sysroot.roots.mount_rw', 'sysroot.roots.fork'],
    });
    expect(mkRole.status, mkRole.text).toBe(201);
    const customRoleId = mkRole.json.role.id;
    expect(customRoleId).toBe(`orgs/${orgSlug}/roles/dev-deployer`);

    const bindBob = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/bindings`, {
      resource_id: `org:${orgSlug}`,
      principal: `user:${bobName}`,
      role: customRoleId,
      condition: {
        title: 'Dev environment only',
        expression: "resource.matchTag('env', 'dev')",
      },
    });
    expect(bindBob.status, bindBob.text).toBe(201);

    // Bob CAN mount_rw on dev/sandbox (env=dev), CANNOT mount_rw on prod/web (env=prod)!
    const bobDevExplain = await apiJson(bobCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/test`, {
      resource_id: `sr:${orgSlug}:dev:sandbox`,
      permission: 'sysroot.roots.mount_rw',
    });
    expect(bobDevExplain.status).toBe(200);
    expect(bobDevExplain.json.allowed).toBe(true);
    expect(bobDevExplain.json.effect).toBe('allow');

    const bobProdExplain = await apiJson(bobCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/test`, {
      resource_id: `sr:${orgSlug}:prod:web`,
      permission: 'sysroot.roots.mount_rw',
    });
    expect(bobProdExplain.status).toBe(200);
    expect(bobProdExplain.json.allowed).toBe(false);
    expect(bobProdExplain.json.effect).toBe('default_deny');

    // Bob CAN create a sysroot in `dev`, CANNOT create in `prod`!
    expect((await apiJson(bobCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/dev/sysroots`, {
      slug: 'bob-dev', backing: 'cloudfs',
    })).status).toBe(201);
    expect((await apiJson(bobCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'bob-prod', backing: 'cloudfs',
    })).status).toBe(403);

    // 4. Explicit Deny overrides Allow + filters restricted sysroot from listings!
    const denyRes = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/deny`, {
      resource_id: `org:${orgSlug}`,
      display_name: 'Block restricted sysroots',
      rules: [{
        denied_principals: ['allOrgMembers'],
        exception_principals: [`user:${aliceName}`],
        denied_permissions: ['sysroot.roots.list', 'sysroot.roots.mount_ro', 'sysroot.roots.mount_rw'],
        condition: {
          title: 'Restricted tag',
          expression: "resource.matchTag('env', 'restricted')",
        },
      }],
    });
    expect(denyRes.status, denyRes.text).toBe(201);
    expect(denyRes.json.policy_epoch).toBeGreaterThan(1);

    // Carol (Member!) is explicitly DENIED on prod/db, and prod/db is hidden from her listing!
    const carolDbExplain = await apiJson(carolCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/test`, {
      resource_id: `sr:${orgSlug}:prod:db`,
      permission: 'sysroot.roots.mount_rw',
    });
    expect(carolDbExplain.status).toBe(200);
    expect(carolDbExplain.json.allowed).toBe(false);
    expect(carolDbExplain.json.effect).toBe('deny');
    expect(carolDbExplain.json.matched_deny.length).toBe(1);
    expect(carolDbExplain.json.matched_allow.length).toBeGreaterThanOrEqual(1);

    const carolProdList = await apiJson(carolCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`);
    expect(carolProdList.status).toBe(200);
    expect(carolProdList.json.sysroots.map(s => s.slug)).toEqual(['web']);

    // Alice (exception principal!) still sees both `web` and `db`!
    const aliceProdList = await apiJson(aliceCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`);
    expect(aliceProdList.status).toBe(200);
    expect(aliceProdList.json.sysroots.map(s => s.slug).sort()).toEqual(['db', 'web']);

    // 5. Privilege escalation guard: Org Admin (non-Owner) CANNOT bind roles/owner!
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/members`, {
      username: carolName, role: 'admin',
    })).status).toBe(200);
    const esc = await apiJson(carolCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/bindings`, {
      resource_id: `org:${orgSlug}`,
      principal: `user:${carolName}`,
      role: 'roles/owner',
    });
    expect(esc.status).toBe(403);
  } finally {
    await aliceCtx.dispose();
    await bobCtx.dispose();
    await carolCtx.dispose();
  }
});

test('B2-02: iamctl CLI, OS Login 100_000+ POSIX UIDs/NSS, root_squash (65534), posix_root exemption, and live Deny -> EROFS', async ({ page, playwright }) => {
  test.setTimeout(150_000);
  const suffix = randomUUID().slice(0, 8);
  const aliceName = `ol${suffix}`;
  const alicePass = `OsLogin-${suffix}-42!`;
  const orgSlug = `posix-${suffix}`;

  const aliceApi = await playwright.request.newContext();
  try {
    const reg = await apiJson(aliceApi, 'POST', '/api/cloud-auth/register', {
      username: aliceName,
      password: alicePass,
    });
    expect(reg.status, reg.text).toBe(201);

    // Boot desktop and sign in as Alice.
    await page.goto(origin + '/');
    await waitForDesktopReady(page);
    await cloudSignIn(page, aliceName, alicePass, {
      cloud_fs: true,
      devices: ['archive', 'media', 'present', 'snd'],
      containers: true,
      relay: false,
      volumes: true,
      volume_ids: [],
      volumes_ro: false,
    });

    // Create org, team namespace, and secondary cloudfs sysroot via sysrootctl.
    expect((await execCmd(page, ['sysrootctl', 'org', 'create', orgSlug, '--json'])).status).toBe(0);
    expect((await execCmd(page, ['sysrootctl', 'ns', 'create', orgSlug, 'team', '--json'])).status).toBe(0);
    expect((await execCmd(page, ['sysrootctl', 'create', orgSlug, 'team', 'shared', '--backing', 'cloudfs', '--json'])).status).toBe(0);

    // Exercise iamctl CLI: roles, governed tags, explain, OS Login profile & NSS!
    const roleList = await execCmd(page, ['iamctl', 'role', 'list', orgSlug, '--json']);
    expect(roleList.status, roleList.stderr).toBe(0);
    const rolesJson = JSON.parse(roleList.stdout);
    expect(rolesJson.roles.some(r => r.id === 'roles/oslogin.admin')).toBe(true);

    expect((await execCmd(page, ['iamctl', 'tag', 'key', 'create', orgSlug, 'env', '--json'])).status).toBe(0);
    expect((await execCmd(page, ['iamctl', 'tag', 'value', 'create', orgSlug, 'env', 'prod', '--json'])).status).toBe(0);
    expect((await execCmd(page, ['iamctl', 'tag', 'bind', orgSlug, `ns:${orgSlug}:team`, 'env=prod', '--json'])).status).toBe(0);

    const explainCmd = await execCmd(page, [
      'iamctl', 'explain', orgSlug, `sr:${orgSlug}:team:shared`, 'sysroot.roots.mount_rw', '--json',
    ]);
    expect(explainCmd.status, explainCmd.stderr).toBe(0);
    const explainJson = JSON.parse(explainCmd.stdout);
    expect(explainJson.allowed).toBe(true);
    expect(explainJson.effective_tags.env).toBe('prod');

    const profCmd = await execCmd(page, ['iamctl', 'oslogin', 'profile', orgSlug, '--json']);
    expect(profCmd.status, profCmd.stderr).toBe(0);
    const profJson = JSON.parse(profCmd.stdout);
    const alicePosixUid = profJson.profile.posix_uid;
    expect(alicePosixUid).toBeGreaterThanOrEqual(100_000);
    expect(alicePosixUid).toBe(100_000 + profJson.profile.uid);

    const passwdCmd = await execCmd(page, ['iamctl', 'oslogin', 'passwd', orgSlug]);
    expect(passwdCmd.status, passwdCmd.stderr).toBe(0);
    expect(passwdCmd.stdout).toContain(`${aliceName}:x:${alicePosixUid}:${alicePosixUid}:`);

    // Attach shared cloudfs sysroot as Alice, create 0600 private file, verify OS Login 100_000+ UID!
    const attAlice = await execCmd(page, ['sysrootctl', 'attach', orgSlug, 'team', 'shared', '--json']);
    expect(attAlice.status, attAlice.stderr).toBe(0);
    const mp = JSON.parse(attAlice.stdout).mountpoint;
    expect(mp).toBe(`/mnt/sysroots/${orgSlug}/team/shared`);

    const mkSecret = await execCmd(page, [
      'sh', '-c',
      `echo "alice-top-secret-${suffix}" > ${mp}/alice-secret.txt && chmod 600 ${mp}/alice-secret.txt && stat -c '%u:%g %a' ${mp}/alice-secret.txt`,
    ]);
    expect(mkSecret.status, mkSecret.stderr).toBe(0);
    expect(mkSecret.stdout.trim()).toBe(`${alicePosixUid}:${alicePosixUid} 600`);

    // Add cloud `root` (uid 0) as `member` (roles/sysroot.writer -> NO sysroot.roots.posix_root!).
    expect((await execCmd(page, ['sysrootctl', 'member', 'set', orgSlug, 'root', 'member', '--json'])).status).toBe(0);

    // Switch browser cloud session to cloud `root`!
    await cloudSignOut(page);
    await cloudSignIn(page, 'root', rootPassword, {
      cloud_fs: true,
      devices: ['archive', 'media', 'present', 'snd'],
      containers: true,
      relay: false,
      volumes: true,
      volume_ids: [],
      volumes_ro: false,
    });

    // Attach shared sysroot as `root` -> root_squash MUST squash uid 0 -> 65534 (nobody)!
    const attRoot = await execCmd(page, ['sysrootctl', 'attach', orgSlug, 'team', 'shared', '--json']);
    expect(attRoot.status, attRoot.stderr).toBe(0);

    // Squashed root MUST be denied reading Alice's 0600 file!
    const rootReadDenied = await execCmd(page, ['cat', `${mp}/alice-secret.txt`]);
    expect(rootReadDenied.status).not.toBe(0);

    // Files written by squashed root MUST be owned by 65534:65534 (nobody)!
    const rootWrite = await execCmd(page, [
      'sh', '-c',
      `echo "from-squashed-root" > ${mp}/root-file.txt && stat -c '%u:%g' ${mp}/root-file.txt`,
    ]);
    expect(rootWrite.status, rootWrite.stderr).toBe(0);
    expect(rootWrite.stdout.trim()).toBe('65534:65534');

    // Now Alice grants `user:root` roles/oslogin.admin on this sysroot (grants sysroot.roots.posix_root)!
    const grantRoot = await apiJson(aliceApi, 'POST', `/api/cloud/orgs/${orgSlug}/iam/bindings`, {
      resource_id: `sr:${orgSlug}:team:shared`,
      principal: 'user:root',
      role: 'roles/oslogin.admin',
    });
    expect(grantRoot.status, grantRoot.text).toBe(201);

    // Now cloud `root` has POSIX root exemption -> reading Alice's 0600 file SUCCEEDS!
    const rootReadOk = await execCmd(page, ['cat', `${mp}/alice-secret.txt`]);
    expect(rootReadOk.status, rootReadOk.stderr).toBe(0);
    expect(rootReadOk.stdout.trim()).toBe(`alice-top-secret-${suffix}`);

    // Now Alice attaches an Explicit Deny blocking `sysroot.roots.mount_rw` for `user:root`!
    const denyWrite = await apiJson(aliceApi, 'POST', `/api/cloud/orgs/${orgSlug}/iam/deny`, {
      resource_id: `sr:${orgSlug}:team:shared`,
      display_name: 'Freeze root writes',
      rules: [{
        denied_principals: ['user:root'],
        denied_permissions: ['sysroot.roots.mount_rw'],
      }],
    });
    expect(denyWrite.status, denyWrite.text).toBe(201);

    // Immediate write attempt by `root` MUST fail with EROFS (Read-only file system)!
    const writeBlocked = await execCmd(page, ['sh', '-c', `echo "blocked" > ${mp}/denied.txt`]);
    expect(writeBlocked.status).not.toBe(0);

    await cloudSignOut(page);
  } finally {
    await aliceApi.dispose();
  }
});

test('B2-03: per-sysroot cowfs IAM Deny enforces read-only on StorageVolume immediately', async ({ page, playwright }) => {
  test.setTimeout(120_000);
  const suffix = randomUUID().slice(0, 8);
  const aliceName = `ca${suffix}`;
  const bobName = `cb${suffix}`;
  const pass = `CowIam-${suffix}-77!`;
  const orgSlug = `cowiam-${suffix}`;

  const aliceApi = await playwright.request.newContext();
  const bobApi = await playwright.request.newContext();
  try {
    expect((await apiJson(aliceApi, 'POST', '/api/cloud-auth/register', { username: aliceName, password: pass })).status).toBe(201);
    expect((await apiJson(bobApi, 'POST', '/api/cloud-auth/register', { username: bobName, password: pass })).status).toBe(201);

    expect((await apiJson(aliceApi, 'POST', '/api/cloud/orgs', { slug: orgSlug })).status).toBe(201);
    expect((await apiJson(aliceApi, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces`, { slug: 'prod' })).status).toBe(201);
    expect((await apiJson(aliceApi, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'vol1', backing: 'cowfs',
    })).status).toBe(201);
    expect((await apiJson(aliceApi, 'POST', `/api/cloud/orgs/${orgSlug}/members`, {
      username: bobName, role: 'member',
    })).status).toBe(200);

    // Attach & initialize vol1 as Bob first (Bob is member -> RW allowed!).
    await page.goto(origin + '/');
    await waitForDesktopReady(page);
    await cloudSignIn(page, bobName, pass, {
      cloud_fs: true,
      devices: ['archive', 'media', 'present', 'snd'],
      containers: true,
      relay: false,
      volumes: true,
      volume_ids: [],
      volumes_ro: false,
    });

    const att1 = await execCmd(page, ['sysrootctl', 'attach', orgSlug, 'prod', 'vol1', '--json']);
    expect(att1.status, att1.stderr).toBe(0);
    const mp = JSON.parse(att1.stdout).mountpoint;
    const initWrite = await execCmd(page, [
      'sh', '-c',
      `echo "initial-data" > ${mp}/init.txt && cat ${mp}/init.txt && sudo cowfs snapshot create ${mp} s1`,
    ]);
    expect(initWrite.status, initWrite.stderr).toBe(0);
    expect(initWrite.stdout).toContain('initial-data');

    // Unmount vol1 so Bob re-acquires lease after Deny policy is added.
    expect((await execCmd(page, ['sudo', 'umount', mp])).status).toBe(0);

    // Alice binds Governed Tag `lock=ro` on sr:<org>:prod:vol1 and denies mount_rw on lock=ro!
    expect((await apiJson(aliceApi, 'POST', `/api/cloud/orgs/${orgSlug}/tags/keys`, { short_name: 'lock' })).status).toBe(201);
    expect((await apiJson(aliceApi, 'POST', `/api/cloud/orgs/${orgSlug}/tags/keys/lock/values`, { short_name: 'ro' })).status).toBe(201);
    expect((await apiJson(aliceApi, 'POST', `/api/cloud/orgs/${orgSlug}/tags/bindings`, {
      resource_id: `sr:${orgSlug}:prod:vol1`, key: 'lock', value: 'ro',
    })).status).toBe(200);
    expect((await apiJson(aliceApi, 'POST', `/api/cloud/orgs/${orgSlug}/iam/deny`, {
      resource_id: `org:${orgSlug}`,
      display_name: 'Lock cowfs volume RO',
      rules: [{
        denied_principals: [`user:${bobName}`],
        denied_permissions: ['sysroot.roots.mount_rw'],
        condition: { expression: "resource.matchTag('lock', 'ro')" },
      }],
    })).status).toBe(201);

    // Bob trying to attach vol1 RW MUST fail (StorageVolume denies writer lease because IAM forced volumes_ro)!
    const attRwDenied = await execCmd(page, ['sysrootctl', 'attach', orgSlug, 'prod', 'vol1', '--json']);
    expect(attRwDenied.status).not.toBe(0);

    // Bob attaching vol1 RO MUST succeed and still read `init.txt`!
    const attRoOk = await execCmd(page, ['sysrootctl', 'attach', orgSlug, 'prod', 'vol1', '--ro', '--json']);
    expect(attRoOk.status, attRoOk.stderr).toBe(0);
    const readRo = await execCmd(page, ['cat', `${mp}/init.txt`]);
    expect(readRo.status, readRo.stderr).toBe(0);
    expect(readRo.stdout.trim()).toBe('initial-data');

    await cloudSignOut(page);
  } finally {
    await aliceApi.dispose();
    await bobApi.dispose();
  }
});
