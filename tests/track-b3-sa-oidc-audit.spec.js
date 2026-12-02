// Track B Phase B3 Playwright E2E Acceptance & Security Suite (`#116`):
// 1. Service Accounts (Ed25519 keypair + real WebCrypto EdDSA JWT exchange + JTI replay defense +
//    actAs impersonation + 200_000+ POSIX UID + disable_sa_key_creation + immediate revocation).
// 2. Workload Identity Federation (`k8s` Pod SA JWT -> SA token), Two-Layer OIDC/SSO (verified_domain,
//    auto-provision, OIDC group-claim -> Org group sync, `sso_only` enforcement), and Immutable Audit Log.
// 3. `/usr/bin/iamctl` Phase B3 CLI + Settings graphical `Cloud IAM` Admin UI (Members, Explain
//    Simulator, Service Accounts + Mint Token, and Audit Log).

import { test, expect } from './test.js';
import { readFileSync } from 'node:fs';
import { randomUUID, webcrypto } from 'node:crypto';
import {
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

function b64url(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

async function signEd25519Jwt(privateJwk, header, payload) {
  const key = await webcrypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'Ed25519' },
    false,
    ['sign'],
  );
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(payload));
  const signingInput = `${h}.${p}`;
  const sig = await webcrypto.subtle.sign(
    { name: 'Ed25519' },
    key,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${b64url(sig)}`;
}

async function genEd25519Issuer(kid) {
  const kp = await webcrypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pubJwk = await webcrypto.subtle.exportKey('jwk', kp.publicKey);
  const privJwk = await webcrypto.subtle.exportKey('jwk', kp.privateKey);
  pubJwk.kid = kid;
  pubJwk.alg = 'EdDSA';
  pubJwk.use = 'sig';
  privJwk.kid = kid;
  privJwk.alg = 'EdDSA';
  return { pubJwk, privJwk };
}

async function apiJson(request, method, path, body = undefined, extraHeaders = {}) {
  const opts = {
    method,
    headers: {
      Origin: origin,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...extraHeaders,
    },
    ...(body !== undefined ? { data: body } : {}),
  };
  const resp = await request.fetch(origin + path, opts);
  const text = await resp.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: resp.status(), json, text };
}

test('B3-01: Service Accounts, real Ed25519 JWT exchange, JTI replay defense, actAs impersonation, org key policy & revocation', async ({ playwright }) => {
  test.setTimeout(90_000);
  const suffix = randomUUID().slice(0, 8);
  const aliceName = `sa${suffix}`;
  const bobName = `sb${suffix}`;
  const pass = `SaPass-${suffix}-99!`;
  const orgSlug = `saorg-${suffix}`;

  const aliceCtx = await playwright.request.newContext();
  const bobCtx = await playwright.request.newContext();
  const anonCtx = await playwright.request.newContext();

  try {
    expect((await apiJson(aliceCtx, 'POST', '/api/cloud-auth/register', { username: aliceName, password: pass })).status).toBe(201);
    expect((await apiJson(bobCtx, 'POST', '/api/cloud-auth/register', { username: bobName, password: pass })).status).toBe(201);

    expect((await apiJson(aliceCtx, 'POST', '/api/cloud/orgs', { slug: orgSlug })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces`, { slug: 'prod' })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'box', backing: 'cloudfs',
    })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/members`, {
      username: bobName, role: 'member',
    })).status).toBe(200);

    // 1. Create Service Account `ci-bot` -> verify 200_000+ disjoint POSIX UID & email/principal.
    const mkSa = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/service-accounts`, {
      slug: 'ci-bot',
      display_name: 'CI Deployer',
    });
    expect(mkSa.status, mkSa.text).toBe(201);
    const sa = mkSa.json.service_account;
    expect(sa.id).toBe(`sa:${orgSlug}:ci-bot`);
    expect(sa.principal).toBe(`serviceAccount:${orgSlug}:ci-bot`);
    expect(sa.email).toBe(`ci-bot@${orgSlug}.sa.os`);
    expect(sa.posix_uid).toBeGreaterThanOrEqual(200_000);

    // Regular member Bob cannot create SA or impersonate (403).
    expect((await apiJson(bobCtx, 'POST', `/api/cloud/orgs/${orgSlug}/service-accounts`, { slug: 'rogue' })).status).toBe(403);
    expect((await apiJson(bobCtx, 'POST', `/api/cloud/orgs/${orgSlug}/service-accounts/ci-bot/token`, {})).status).toBe(403);

    // Bind `ci-bot` to `roles/sysroot.reader` ONLY on `ns:<org>:prod`.
    const bindSa = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/bindings`, {
      resource_id: `ns:${orgSlug}:prod`,
      principal: `serviceAccount:${orgSlug}:ci-bot`,
      role: 'roles/sysroot.reader',
    });
    expect(bindSa.status, bindSa.text).toBe(201);

    // 2. Generate Ed25519 keypair, sign real EdDSA JWT assertion, exchange cookie-lessly!
    const mkKey = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/service-accounts/ci-bot/keys`, {
      ttl_secs: 3600,
    });
    expect(mkKey.status, mkKey.text).toBe(201);
    const { key, private_jwk } = mkKey.json;
    expect(key.algorithm).toBe('EdDSA');
    expect(private_jwk.d).toBeTruthy();

    const nowSec = Math.floor(Date.now() / 1000);
    const assertion = await signEd25519Jwt(
      private_jwk,
      { alg: 'EdDSA', typ: 'JWT', kid: key.kid },
      {
        iss: sa.email,
        sub: sa.email,
        aud: origin,
        iat: nowSec,
        exp: nowSec + 300,
        jti: `jti-${suffix}`,
      },
    );

    const ex = await apiJson(anonCtx, 'POST', '/api/cloud/auth/sa-token', {
      assertion,
      instance_id: `ci-inst-${suffix}`,
    });
    expect(ex.status, ex.text).toBe(200);
    expect(ex.json.access_token).toMatch(/^ossa_/);
    expect(ex.json.principal).toBe(sa.principal);
    expect(ex.json.posix_uid).toBe(sa.posix_uid);
    const saToken = ex.json.access_token;
    const saInst = ex.json.instance_id;

    // Replay of same JTI MUST fail 401!
    const replay = await apiJson(anonCtx, 'POST', '/api/cloud/auth/sa-token', { assertion });
    expect(replay.status).toBe(401);
    expect(replay.json.error).toContain('Replayed');

    // Cookie-less SA token can list `prod` sysroots (reader), CANNOT create sysroots (403)!
    const saList = await apiJson(anonCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, undefined, {
      'X-Process-Token': saToken,
      'X-OS-Instance': saInst,
    });
    expect(saList.status, saList.text).toBe(200);
    expect(saList.json.sysroots.map(s => s.slug)).toEqual(['box']);

    const saCreateDenied = await apiJson(anonCtx, 'POST', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, {
      slug: 'nope', backing: 'cloudfs',
    }, {
      'X-Process-Token': saToken,
      'X-OS-Instance': saInst,
    });
    expect(saCreateDenied.status).toBe(403);

    // 3. `actAs` impersonation (keyless short-lived SA token)!
    const imp = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/service-accounts/ci-bot/token`, {
      ttl_secs: 300,
    });
    expect(imp.status, imp.text).toBe(200);
    const impList = await apiJson(anonCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, undefined, {
      'X-Process-Token': imp.json.access_token,
      'X-OS-Instance': imp.json.instance_id,
    });
    expect(impList.status, impList.text).toBe(200);

    // 4. Org security policy: disable static SA key creation -> blocks new keys!
    const noKeys = await apiJson(aliceCtx, 'PUT', `/api/cloud/orgs/${orgSlug}/security-policy`, {
      disable_sa_key_creation: true,
    });
    expect(noKeys.status, noKeys.text).toBe(200);
    expect(noKeys.json.security_policy.disable_sa_key_creation).toBe(true);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/service-accounts/ci-bot/keys`, {})).status).toBe(403);

    // 5. Disable SA -> immediately revokes live SA credentials!
    const dis = await apiJson(aliceCtx, 'PATCH', `/api/cloud/orgs/${orgSlug}/service-accounts/ci-bot`, {
      disabled: true,
    });
    expect(dis.status, dis.text).toBe(200);
    expect(dis.json.revoked_credentials).toBeGreaterThanOrEqual(2);

    const revokedUse = await apiJson(anonCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces/prod/sysroots`, undefined, {
      'X-Process-Token': saToken,
      'X-OS-Instance': saInst,
    });
    expect(revokedUse.status).toBe(401);
  } finally {
    await aliceCtx.dispose();
    await bobCtx.dispose();
    await anonCtx.dispose();
  }
});

test('B3-02: Workload Identity federation (k8s JWT), Two-Layer OIDC/SSO + group sync + sso_only, and immutable Audit Log', async ({ playwright }) => {
  test.setTimeout(90_000);
  const suffix = randomUUID().slice(0, 8);
  const aliceName = `oa${suffix}`;
  const bobName = `ob${suffix}`;
  const pass = `OidcPass-${suffix}-88!`;
  const orgSlug = `oidc-${suffix}`;

  const aliceCtx = await playwright.request.newContext();
  const bobCtx = await playwright.request.newContext();
  const ssoCtx = await playwright.request.newContext();
  const anonCtx = await playwright.request.newContext();

  try {
    expect((await apiJson(aliceCtx, 'POST', '/api/cloud-auth/register', { username: aliceName, password: pass })).status).toBe(201);
    expect((await apiJson(bobCtx, 'POST', '/api/cloud-auth/register', { username: bobName, password: pass })).status).toBe(201);

    expect((await apiJson(aliceCtx, 'POST', '/api/cloud/orgs', { slug: orgSlug })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/members`, { username: bobName, role: 'member' })).status).toBe(200);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/groups`, { slug: 'sre', display_name: 'SRE' })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/service-accounts`, { slug: 'pod-runner' })).status).toBe(201);
    expect((await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/iam/bindings`, {
      resource_id: `org:${orgSlug}`,
      principal: `serviceAccount:${orgSlug}:pod-runner`,
      role: 'roles/sysroot.reader',
    })).status).toBe(201);

    // 1. Workload Identity binding (`k8s` Pod Service Account -> org SA)!
    const k8sKeys = await genEd25519Issuer(`k8s-${suffix}`);
    const mkWi = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/service-accounts/pod-runner/workload-identities`, {
      provider_kind: 'k8s',
      issuer: 'https://k8s.acme.internal',
      subject_pattern: 'system:serviceaccount:prod:*',
      audience: 'os-cloud',
      static_jwks: { keys: [k8sKeys.pubJwk] },
    });
    expect(mkWi.status, mkWi.text).toBe(201);

    const nowSec = Math.floor(Date.now() / 1000);
    const goodPodJwt = await signEd25519Jwt(
      k8sKeys.privJwk,
      { alg: 'EdDSA', kid: k8sKeys.pubJwk.kid },
      {
        iss: 'https://k8s.acme.internal',
        sub: 'system:serviceaccount:prod:worker-1',
        jti: `good-pod-${suffix}`,
        aud: 'os-cloud',
        iat: nowSec,
        exp: nowSec + 300,
      },
    );
    const wiEx = await apiJson(anonCtx, 'POST', '/api/cloud/auth/workload-token', {
      org_slug: orgSlug,
      sa_slug: 'pod-runner',
      subject_token: goodPodJwt,
    });
    expect(wiEx.status, wiEx.text).toBe(200);
    expect(wiEx.json.principal).toBe(`serviceAccount:${orgSlug}:pod-runner`);
    expect(wiEx.json.workload_subject).toBe('system:serviceaccount:prod:worker-1');

    // Wrong namespace subject MUST fail 403!
    const badPodJwt = await signEd25519Jwt(
      k8sKeys.privJwk,
      { alg: 'EdDSA', kid: k8sKeys.pubJwk.kid },
      {
        iss: 'https://k8s.acme.internal',
        sub: 'system:serviceaccount:evil:worker-1',
        jti: `bad-pod-${suffix}`,
        aud: 'os-cloud',
        iat: nowSec,
        exp: nowSec + 300,
      },
    );
    expect((await apiJson(anonCtx, 'POST', '/api/cloud/auth/workload-token', {
      org_slug: orgSlug,
      sa_slug: 'pod-runner',
      subject_token: badPodJwt,
    })).status).toBe(403);

    // 2. Layer-2 Org Custom OIDC IdP + verified_domain + OIDC group-claim -> Org group sync!
    const idpKeys = await genEd25519Issuer(`idp-${suffix}`);
    const mkIdp = await apiJson(aliceCtx, 'POST', `/api/cloud/orgs/${orgSlug}/oidc/providers`, {
      slug: 'corp-sso',
      display_name: 'Corp Okta',
      issuer: `https://idp.${orgSlug}.example`,
      client_id: 'os-web-client',
      verified_domain: 'acme.example',
      group_claim: 'groups',
      sync_groups: true,
      auto_provision: true,
      static_jwks: { keys: [idpKeys.pubJwk] },
    });
    expect(mkIdp.status, mkIdp.text).toBe(201);

    // Public discovery lists `corp-sso`.
    const pubList = await apiJson(anonCtx, 'GET', `/api/cloud/oidc/providers?org=${orgSlug}`);
    expect(pubList.status).toBe(200);
    expect(pubList.json.providers.some(p => p.slug === 'corp-sso' && p.layer === 'org')).toBe(true);

    // Wrong domain email MUST fail 403!
    const wrongDomJwt = await signEd25519Jwt(
      idpKeys.privJwk,
      { alg: 'EdDSA', kid: idpKeys.pubJwk.kid },
      {
        iss: `https://idp.${orgSlug}.example`,
        sub: `outsider-${suffix}`,
        aud: 'os-web-client',
        email: 'outsider@evil.example',
        email_verified: true,
        iat: nowSec,
        exp: nowSec + 300,
      },
    );
    expect((await apiJson(anonCtx, 'POST', '/api/cloud/oidc/exchange', {
      provider_slug: 'corp-sso',
      org_slug: orgSlug,
      id_token: wrongDomJwt,
    })).status).toBe(403);

    // Valid Corp SSO ID token auto-provisions user, syncs `sre` group, and issues SSO session cookie!
    const danaJwt = await signEd25519Jwt(
      idpKeys.privJwk,
      { alg: 'EdDSA', kid: idpKeys.pubJwk.kid },
      {
        iss: `https://idp.${orgSlug}.example`,
        sub: `dana-${suffix}`,
        aud: 'os-web-client',
        email: `dana-${suffix}@acme.example`,
        email_verified: true,
        preferred_username: `dana${suffix}`,
        groups: ['sre'],
        iat: nowSec,
        exp: nowSec + 300,
      },
    );
    const ssoLogin = await apiJson(ssoCtx, 'POST', '/api/cloud/oidc/exchange', {
      provider_slug: 'corp-sso',
      org_slug: orgSlug,
      id_token: danaJwt,
    });
    expect(ssoLogin.status, ssoLogin.text).toBe(200);
    expect(ssoLogin.json.auth_method).toBe('oidc');
    expect(ssoLogin.json.provisioned).toBe(true);
    expect(ssoLogin.json.synced_groups).toEqual(['sre']);

    // 3. Enforce `sso_only: true` -> blocks password-authenticated Bob (403), allows SSO Dana (200)!
    const setSsoOnly = await apiJson(aliceCtx, 'PUT', `/api/cloud/orgs/${orgSlug}/security-policy`, {
      sso_only: true,
    });
    expect(setSsoOnly.status, setSsoOnly.text).toBe(200);

    expect((await apiJson(bobCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces`)).status).toBe(403);
    expect((await apiJson(ssoCtx, 'GET', `/api/cloud/orgs/${orgSlug}/namespaces`)).status).toBe(200);

    // 4. Verify Immutable Append-Only Audit Log captured every security event!
    const audit = await apiJson(aliceCtx, 'GET', `/api/cloud/orgs/${orgSlug}/audit?limit=50`);
    expect(audit.status, audit.text).toBe(200);
    const actions = audit.json.events.map(e => e.action);
    expect(actions).toContain('sa.create');
    expect(actions).toContain('sa.workload_identity.bind');
    expect(actions).toContain('sa.token.exchange_workload');
    expect(actions).toContain('oidc.provider.upsert');
    expect(actions).toContain('oidc.session.login');
    expect(actions).toContain('org.security_policy.update');
  } finally {
    await aliceCtx.dispose();
    await bobCtx.dispose();
    await ssoCtx.dispose();
    await anonCtx.dispose();
  }
});

test('B3-03: iamctl Phase B3 CLI and Settings Cloud IAM Admin UI (Members, Explain Simulator, Service Accounts, Audit Log)', async ({ page }) => {
  test.setTimeout(150_000);
  const suffix = randomUUID().slice(0, 8);
  const cliSaSlug = `cli-sa-${suffix}`;
  const guiSaSlug = `gui-sa-${suffix}`;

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

  // Verify `/usr/bin/iamctl` Phase B3 commands (`sa create`, `sa token`, `oslogin passwd`, `audit`).
  const mkSa = await execCmd(page, ['iamctl', 'sa', 'create', 'default', cliSaSlug, '--json']);
  expect(mkSa.status, mkSa.stderr).toBe(0);
  const saPosixUid = JSON.parse(mkSa.stdout).service_account.posix_uid;
  expect(saPosixUid).toBeGreaterThanOrEqual(200_000);

  const mintTok = await execCmd(page, ['iamctl', 'sa', 'token', 'default', cliSaSlug, '--json']);
  expect(mintTok.status, mintTok.stderr).toBe(0);
  expect(JSON.parse(mintTok.stdout).access_token).toMatch(/^ossa_/);

  const nssPasswd = await execCmd(page, ['iamctl', 'oslogin', 'passwd', 'default']);
  expect(nssPasswd.status, nssPasswd.stderr).toBe(0);
  expect(nssPasswd.stdout).toContain(`sa-${cliSaSlug}:x:${saPosixUid}:${saPosixUid}:`);

  const auditCli = await execCmd(page, ['iamctl', 'audit', 'default', '--limit', '10', '--json']);
  expect(auditCli.status, auditCli.stderr).toBe(0);
  expect(JSON.parse(auditCli.stdout).events.some(e => e.action === 'sa.token.impersonate_actAs')).toBe(true);

  // Open graphical `Cloud IAM` section in Settings!
  await frame.locator('#settings-tab-iam').click();
  await expect(frame.locator('[data-iam-admin-wrap]')).toBeVisible({ timeout: 15_000 });
  await expect(frame.locator('[data-iam-members-list]')).toContainText('root', { timeout: 15_000 });

  // Test interactive IAM Explain Simulator in `Policies & Tags` tab!
  await frame.locator('[data-iam-tab="policies"]').click();
  await frame.locator('[data-iam-exp-res]').fill('org:default');
  await frame.locator('[data-iam-exp-perm]').fill('sysroot.roots.mount_rw');
  await frame.locator('[data-iam-exp-run]').click();
  await expect(frame.locator('[data-iam-explain-result]')).toContainText('ALLOW', { timeout: 10_000 });

  // Create a Service Account and mint an actAs token live in `Service Accounts & SSO` tab!
  await frame.locator('[data-iam-tab="sa"]').click();
  await frame.locator('[data-iam-sa-slug]').fill(guiSaSlug);
  await frame.locator('[data-iam-sa-create]').click();
  await expect(frame.locator('[data-iam-sa-list]')).toContainText(guiSaSlug, { timeout: 15_000 });

  await frame.locator(`[data-iam-sa-token="${guiSaSlug}"]`).click();
  await expect(frame.locator('[data-iam-sa-token-box]')).toContainText('ossa_', { timeout: 10_000 });

  // Disable the SA via PATCH over /dev/cloud-ctl and confirm status updates!
  await frame.locator(`[data-iam-sa-toggle="${guiSaSlug}"]`).click();
  await expect(frame.locator('[data-iam-sa-list]')).toContainText(`${guiSaSlug} (disabled)`, { timeout: 10_000 });

  // Verify live immutable Audit Log renders in `Audit Log` tab and supports live filtering!
  await frame.locator('[data-iam-tab="audit"]').click();
  await expect(frame.locator('[data-iam-audit-list]')).toContainText('sa.token.impersonate_actAs', { timeout: 10_000 });
  await expect(frame.locator('[data-iam-audit-list]')).toContainText('sa.disable', { timeout: 10_000 });
  await frame.locator('[data-iam-audit-filter]').fill('sa.disable');
  await expect(frame.locator('[data-iam-audit-list]')).toContainText('sa.disable');
  await expect(frame.locator('[data-iam-audit-list]')).not.toContainText('sa.token.impersonate_actAs');
  await frame.locator('[data-iam-audit-filter]').fill('');

  // Verify GCP-style Resource Scope Picker, Role Catalog, Guided Grant Access, Tag Attachment, and Explicit Deny UI (#124).
  await frame.locator('[data-iam-tab="members"]').click();
  await expect(frame.locator('[data-iam-kpi-grid]')).toContainText('Org Members');
  await frame.locator('.iam-catalog-summary').click();
  await expect(frame.locator('[data-iam-roles-catalog]')).toContainText('roles/sysroot.writer');

  // Switch Resource Scope Picker from Organization -> Namespace -> Sysroot and verify live sync.
  const nsOptions = await frame.locator('[data-iam-ns] option').evaluateAll(opts => opts.map(o => o.value).filter(Boolean));
  expect(nsOptions.length).toBeGreaterThan(0);
  const pickedNs = nsOptions.includes('default') ? 'default' : nsOptions[0];
  const pickedNsId = `ns:default:${pickedNs}`;
  await frame.locator('[data-iam-ns]').selectOption(pickedNs);
  await expect(frame.locator('[data-iam-scope-id]')).toHaveText(pickedNsId);
  await expect(frame.locator('[data-iam-breadcrumb]')).toContainText('Org: default');
  await expect(frame.locator('[data-iam-breadcrumb]')).toContainText(`Namespace: ${pickedNs}`);
  await expect(frame.locator('[data-iam-exp-res]')).toHaveValue(pickedNsId);
  await expect(frame.locator('[data-iam-bind-res]')).toHaveValue(pickedNsId);
  await expect(frame.locator('[data-iam-deny-res]')).toHaveValue(pickedNsId);

  // Cascade down to Sysroot level (`sr:default:<ns>:<sr>`) and verify breadcrumb, canonical ID, auto-synced inputs & Copy ID.
  await expect(frame.locator('[data-iam-sr]')).toBeEnabled();
  const srOptions = await frame.locator('[data-iam-sr] option').evaluateAll(opts => opts.map(o => o.value).filter(Boolean));
  expect(srOptions.length).toBeGreaterThan(0);
  const pickedSr = srOptions.includes('default') ? 'default' : srOptions[0];
  const pickedSrId = `sr:default:${pickedNs}:${pickedSr}`;
  await frame.locator('[data-iam-sr]').selectOption(pickedSr);
  await expect(frame.locator('[data-iam-scope-id]')).toHaveText(pickedSrId);
  await expect(frame.locator('[data-iam-breadcrumb]')).toContainText('Org: default');
  await expect(frame.locator('[data-iam-breadcrumb]')).toContainText(`Namespace: ${pickedNs}`);
  await expect(frame.locator('[data-iam-breadcrumb]')).toContainText(`Sysroot: ${pickedSr}`);
  await expect(frame.locator('[data-iam-exp-res]')).toHaveValue(pickedSrId);
  await expect(frame.locator('[data-iam-bind-res]')).toHaveValue(pickedSrId);
  await expect(frame.locator('[data-iam-deny-res]')).toHaveValue(pickedSrId);

  await frame.locator('[data-iam-copy-scope]').click();
  await expect(frame.locator('[data-notice]')).toContainText(`Copied ${pickedSrId}`, { timeout: 10_000 });

  await frame.locator('[data-iam-tab="policies"]').click();

  // Guided Grant Access: `user` principal normalization + CEL condition preset + `scope` vs `all` binding filter.
  await frame.locator('[data-iam-bind-ptype]').selectOption('user');
  await frame.locator('[data-iam-bind-principal]').fill('root');
  await frame.locator('[data-iam-bind-role]').selectOption('roles/sysroot.reader');
  await frame.locator('[data-iam-cond-preset=\'resource.backing == "cowfs"\']').click();
  await expect(frame.locator('[data-iam-bind-cond]')).toHaveValue('resource.backing == "cowfs"');
  await frame.locator('[data-iam-bind-add]').click();
  const condBindRow = frame.locator('[data-iam-bindings-list] .iam-row', { hasText: 'resource.backing == "cowfs"' });
  await expect(condBindRow).toContainText('User', { timeout: 10_000 });
  await expect(condBindRow).toContainText('root');
  await expect(condBindRow).toContainText('roles/sysroot.reader');
  await expect(condBindRow).toContainText(`scope: ${pickedSrId}`);

  // Clear condition preset empties the CEL input.
  await frame.locator('[data-iam-cond-preset=""]').click();
  await expect(frame.locator('[data-iam-bind-cond]')).toHaveValue('');

  // Binding scope filter: at Organization scope, `"scope"` hides Sysroot-scoped bindings while `"all"` reveals them.
  await frame.locator('[data-iam-ns]').selectOption('');
  await expect(frame.locator('[data-iam-scope-id]')).toHaveText('org:default');
  await expect(frame.locator('[data-iam-bind-filter="scope"]')).toHaveClass(/active/);
  await expect(frame.locator('[data-iam-bindings-list]')).not.toContainText('resource.backing == "cowfs"');

  await frame.locator('[data-iam-bind-filter="all"]').click();
  await expect(frame.locator('[data-iam-bind-filter="all"]')).toHaveClass(/active/);
  await expect(condBindRow).toContainText(`scope: ${pickedSrId}`, { timeout: 10_000 });
  await condBindRow.locator('[data-iam-unbind-id]').click();
  await expect(frame.locator('[data-iam-bindings-list]')).not.toContainText('resource.backing == "cowfs"', { timeout: 10_000 });
  await frame.locator('[data-iam-bind-filter="scope"]').click();
  await expect(frame.locator('[data-iam-bind-filter="scope"]')).toHaveClass(/active/);

  // Guided Grant Access: `allUsers` principal normalization locks principal input to `allUsers`, grants & revokes cleanly.
  await frame.locator('[data-iam-ns]').selectOption(pickedNs);
  await expect(frame.locator('[data-iam-scope-id]')).toHaveText(pickedNsId);
  await frame.locator('[data-iam-bind-ptype]').selectOption('allUsers');
  await expect(frame.locator('[data-iam-bind-principal]')).toHaveValue('allUsers');
  await expect(frame.locator('[data-iam-bind-principal]')).toBeDisabled();
  await frame.locator('[data-iam-bind-role]').selectOption('roles/sysroot.reader');
  await frame.locator('[data-iam-bind-add]').click();
  const publicBindRow = frame.locator('[data-iam-bindings-list] .iam-row', { hasText: 'allUsers' }).filter({ hasText: `scope: ${pickedNsId}` });
  await expect(publicBindRow).toContainText('Public', { timeout: 10_000 });
  await expect(publicBindRow).toContainText('roles/sysroot.reader');
  await publicBindRow.locator('[data-iam-unbind-id]').click();
  await expect(publicBindRow).toHaveCount(0, { timeout: 10_000 });

  // Guided Grant Access: select Service Account principal type + SA slug + role -> bind & revoke.
  await frame.locator('[data-iam-bind-ptype]').selectOption('serviceAccount');
  await expect(frame.locator('[data-iam-bind-principal]')).toBeEnabled();
  await expect(frame.locator('[data-iam-bind-principal]')).toHaveValue('');
  await frame.locator('[data-iam-bind-principal]').fill(cliSaSlug);
  await frame.locator('[data-iam-bind-role]').selectOption('roles/sysroot.reader');
  await expect(frame.locator('[data-iam-bind-role-desc]')).not.toBeEmpty();
  await frame.locator('[data-iam-bind-add]').click();
  await expect(frame.locator('[data-iam-bindings-list]')).toContainText(`default:${cliSaSlug}`, { timeout: 10_000 });
  const revokeBtn = frame.locator('[data-iam-bindings-list] .iam-row', { hasText: `default:${cliSaSlug}` }).locator('[data-iam-unbind-id]');
  await revokeBtn.click();
  await expect(frame.locator('[data-iam-bindings-list]')).not.toContainText(`default:${cliSaSlug}`, { timeout: 10_000 });

  // Governed Tags: create key/value, attach to current namespace scope, verify inheritance on Sysroot & in Policy Troubleshooter, then detach.
  const tagKey = `env${suffix.slice(0, 4)}`;
  const tagVal = 'staging';
  await frame.locator('[data-iam-tag-key]').fill(tagKey);
  await frame.locator('[data-iam-tag-val]').fill(tagVal);
  await frame.locator('[data-iam-tag-create]').click();
  await expect(frame.locator('[data-iam-tags-list]')).toContainText(`${tagKey}=${tagVal}`, { timeout: 10_000 });
  await frame.locator('[data-iam-tag-bind-key]').selectOption(tagKey);
  await frame.locator('[data-iam-tag-bind-val]').selectOption(tagVal);
  await frame.locator('[data-iam-tag-bind-add]').click();
  await expect(frame.locator('[data-iam-tag-attached-list]')).toContainText(`${tagKey}=${tagVal}`, { timeout: 10_000 });
  await expect(frame.locator('[data-iam-tag-attached-list] .iam-row', { hasText: `${tagKey}=${tagVal}` })).toContainText('Direct');

  // Switch down to Sysroot scope and verify the Namespace tag cascades as Inherited (without a Detach button).
  await frame.locator('[data-iam-sr]').selectOption(pickedSr);
  await expect(frame.locator('[data-iam-tag-scope-label]')).toHaveText(pickedSrId);
  const inheritedTagRow = frame.locator('[data-iam-tag-attached-list] .iam-row', { hasText: `${tagKey}=${tagVal}` });
  await expect(inheritedTagRow).toContainText(`Inherited from ${pickedNsId}`, { timeout: 10_000 });
  await expect(inheritedTagRow.locator('[data-iam-tag-unbind-key]')).toHaveCount(0);

  // Return to Namespace scope, verify effective tag in Policy Troubleshooter, and detach.
  await frame.locator('[data-iam-sr]').selectOption('');
  await expect(frame.locator('[data-iam-scope-id]')).toHaveText(pickedNsId);
  await frame.locator('[data-iam-exp-perm]').fill('sysroot.roots.mount_rw');
  await frame.locator('[data-iam-exp-run]').click();
  await expect(frame.locator('[data-iam-explain-result]')).toContainText('ALLOW', { timeout: 10_000 });
  await expect(frame.locator('[data-iam-explain-result]')).toContainText(`${tagKey}=${tagVal}`);

  const detachBtn = frame.locator('[data-iam-tag-attached-list] .iam-row', { hasText: `${tagKey}=${tagVal}` }).locator('[data-iam-tag-unbind-key]');
  await detachBtn.click();
  await expect(frame.locator('[data-iam-tag-attached-list]')).not.toContainText(`${tagKey}=${tagVal}`, { timeout: 10_000 });

  // Explicit Deny Guardrail: create deny rule for sysroot.roots.delete on namespace -> verify DENY in Troubleshooter -> delete -> verify ALLOW restored!
  const denyName = `guard-${suffix}`;
  await frame.locator('[data-iam-deny-name]').fill(denyName);
  await frame.locator('[data-iam-deny-principal]').fill('allUsers');
  await frame.locator('[data-iam-deny-perm]').fill('sysroot.roots.delete');
  await frame.locator('[data-iam-deny-add]').click();
  await expect(frame.locator('[data-iam-deny-list]')).toContainText(denyName, { timeout: 10_000 });

  await frame.locator('[data-iam-exp-preset="sysroot.roots.delete"]').click();
  await frame.locator('[data-iam-exp-run]').click();
  await expect(frame.locator('[data-iam-explain-result]')).toContainText('DENY', { timeout: 10_000 });
  await expect(frame.locator('[data-iam-explain-result]')).toContainText(denyName);

  const delDenyBtn = frame.locator('[data-iam-deny-list] .iam-row', { hasText: denyName }).locator('[data-iam-deny-del]');
  await delDenyBtn.click();
  await expect(frame.locator('[data-iam-deny-list]')).not.toContainText(denyName, { timeout: 10_000 });

  await frame.locator('[data-iam-exp-run]').click();
  await expect(frame.locator('[data-iam-explain-result]')).toContainText('ALLOW', { timeout: 10_000 });

  // Explicit Deny Guardrail with exempt principal (`[data-iam-deny-except]`): exempts `user:root` while blocking non-exempt principals.
  const exemptDenyName = `exempt-${suffix}`;
  await frame.locator('[data-iam-deny-name]').fill(exemptDenyName);
  await frame.locator('[data-iam-deny-principal]').fill('allUsers');
  await frame.locator('[data-iam-deny-perm]').fill('sysroot.roots.delete');
  await frame.locator('[data-iam-deny-except]').fill('user:root');
  await frame.locator('[data-iam-deny-add]').click();
  const exemptDenyRow = frame.locator('[data-iam-deny-list] .iam-row', { hasText: exemptDenyName });
  await expect(exemptDenyRow).toContainText('except user:root', { timeout: 10_000 });

  // Exempt `user:root` remains ALLOW, while non-exempt SA is explicitly DENIED by `exemptDenyName`.
  await frame.locator('[data-iam-exp-principal]').fill('');
  await frame.locator('[data-iam-exp-preset="sysroot.roots.delete"]').click();
  await frame.locator('[data-iam-exp-run]').click();
  await expect(frame.locator('[data-iam-explain-result]')).toContainText('ALLOW', { timeout: 10_000 });

  await frame.locator('[data-iam-exp-principal]').fill(`serviceAccount:default:${cliSaSlug}`);
  await frame.locator('[data-iam-exp-run]').click();
  await expect(frame.locator('[data-iam-explain-result]')).toContainText('DENY', { timeout: 10_000 });
  await expect(frame.locator('[data-iam-explain-result]')).toContainText(exemptDenyName);

  await frame.locator('[data-iam-exp-principal]').fill('');
  await frame.locator('[data-iam-deny-except]').fill('');
  await exemptDenyRow.locator('[data-iam-deny-del]').click();
  await expect(frame.locator('[data-iam-deny-list]')).not.toContainText(exemptDenyName, { timeout: 10_000 });

  // Organization Security Policy switch (`[data-iam-sec-nokeys]`): toggle on & verify persistence, then restore off cleanly.
  await frame.locator('[data-iam-tab="sa"]').click();
  const noKeysSwitch = frame.locator('[data-iam-sec-nokeys]');
  await expect(noKeysSwitch).toBeVisible();
  const initialNoKeys = await noKeysSwitch.getAttribute('aria-checked');
  const nextNoKeys = initialNoKeys === 'true' ? 'false' : 'true';
  try {
    await noKeysSwitch.click();
    await expect(noKeysSwitch).toHaveAttribute('aria-checked', nextNoKeys, { timeout: 10_000 });
    await expect(frame.locator('[data-notice]')).toContainText(
      nextNoKeys === 'true' ? 'Static SA keys disabled' : 'Static SA keys enabled',
      { timeout: 10_000 },
    );
  } finally {
    if ((await noKeysSwitch.getAttribute('aria-checked')) !== initialNoKeys) {
      await noKeysSwitch.click();
      await expect(noKeysSwitch).toHaveAttribute('aria-checked', initialNoKeys ?? 'false', { timeout: 10_000 });
    }
  }
});
