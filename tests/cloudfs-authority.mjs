// Requires the built Worker (`cargo xtask build --worker-only`), then
// node --test tests/cloudfs-authority.mjs. All bindings/storage are disposable.
// Phase 2 (#133): all `cloudfs` calls target explicit named secondary DO claims via
// `X-OS-Sysroot` + monotonic `X-OS-Sysroot-Generation` (implicit `'filesystem'` default DO retired).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Miniflare } from 'miniflare';
import { workerOutDir } from '../scripts/paths.mjs';

const ORIGIN = 'http://localhost';
const TEST_ORG_SLUG = 'acme';
const TEST_ORG_ID = `org:${TEST_ORG_SLUG}`;
const TEST_NS_SLUG = 'default';
const TEST_NS_ID = `ns:${TEST_ORG_SLUG}:${TEST_NS_SLUG}`;
const TEST_SR_SLUG = 'shared';
const TEST_SR_ID = `sr:${TEST_ORG_SLUG}:${TEST_NS_SLUG}:${TEST_SR_SLUG}`;
const TEST_DO_NAME = `sysroot:${TEST_SR_ID}`;
const DEFAULT_SR_ID = 'sr:default:default:default';
const TEST_INSTANCE_ID = 'inst-test';
const TEST_BROWSER_PLACEMENT = JSON.stringify({
  kind: 'browser',
  instance_id: TEST_INSTANCE_ID,
  cgroup: '/',
  scope: { cloud_fs: true },
  pin_provenance_v2: true,
});

function makeWorkerConfig(name, { adminPassword = randomUUID(), extraExports = {}, extraEnv = {}, assetsHandler } = {}) {
  const machineImport = extraExports.Machine ? ', Machine as M' : '';
  const machineExport = extraExports.Machine ? 'export { M as Machine };' : '';
  const storageImport = extraExports.StorageVolume ? ', StorageVolume as StorageService' : '';
  const storageExport = extraExports.StorageVolume ? `
                export class StorageVolume extends DurableObject {
                  constructor(ctx, env) { super(ctx, env); this.service = new StorageService(ctx, env); }
                  fetch(request) { return this.service.fetch(request); }
                  alarm() { return this.service.alarm(); }
                  async triggerAlarm() { await this.service.alarm(); }
                }` : '';
  return {
    port: 0,
    unsafeInspectDurableObjects: true,
    workers: [{
      config: {
        name,
        compatibilityDate: '2026-10-24',
        manifest: {
          mainModule: 'harness.js',
          modules: {
            // Miniflare's storage inspector needs an RPC-capable DO. Delegate service requests
            // unchanged to the actual WASM authority, exposing inspection only in this runtime.
            'harness.js': {
              type: 'esm',
              contents: `
                import { DurableObject } from 'cloudflare:workers';
                import { OsAuthority as Service${machineImport}${storageImport} } from './index.js';
                export { default } from './index.js';
                ${machineExport}
                ${storageExport}
                export class OsAuthority extends DurableObject {
                  constructor(ctx, env) { super(ctx, env); this.service = new Service(ctx, env); }
                  fetch(request) { return this.service.fetch(request); }
                  alarm() { return this.service.alarm(); }
                  async triggerAlarm() { await this.service.alarm(); }
                }
              `,
            },
            'index.js': { type: 'esm', contents: readFileSync(join(workerOutDir(), 'index.js'), 'utf8') },
            'index_bg.wasm': { type: 'wasm', contents: readFileSync(join(workerOutDir(), 'index_bg.wasm')) },
          },
        },
        exports: {
          OsAuthority: { type: 'durable-object', storage: 'sqlite' },
          ...extraExports,
        },
        env: {
          AUTHORITY: { type: 'durable-object', worker: name, exportName: 'OsAuthority' },
          FILES: { type: 'r2', name: 'files' },
          ADMIN_PASSWORD: { type: 'text', value: adminPassword },
          SESSION_SECRET: { type: 'text', value: randomUUID() },
          REGISTRATION_MODE: { type: 'text', value: 'open' },
          MAX_ORGS_PER_USER: { type: 'text', value: '16' },
          OFFLINE_METADATA_TTL_SECS: { type: 'text', value: '86400' },
          ASSETS: {
            type: 'fetcher',
            handler: assetsHandler || (() => new Response('{}', { headers: { 'Content-Type': 'application/json' } })),
          },
          ...extraEnv,
        },
      },
    }],
  };
}

async function seedNamedCloudfsClaim(primarySql, {
  orgSlug = TEST_ORG_SLUG,
  nsSlug = TEST_NS_SLUG,
  srSlug = TEST_SR_SLUG,
  claimGen = 1,
  hexGen = randomBytes(16).toString('hex'),
  ownerUid = 0,
  members = [[0, 'owner']],
  posixRootUids = [0],
} = {}) {
  const now = Math.floor(Date.now() / 1000);
  const orgId = `org:${orgSlug}`;
  const nsId = `ns:${orgSlug}:${nsSlug}`;
  const srId = `sr:${orgSlug}:${nsSlug}:${srSlug}`;
  const doName = `sysroot:${srId}`;
  await primarySql.exec(
    'INSERT OR IGNORE INTO orgs(id, slug, display_name, created_at, is_personal, owner_uid, discoverable) VALUES(?, ?, ?, ?, 0, NULL, 0)',
    orgId, orgSlug, `Org ${orgSlug}`, now,
  );
  await primarySql.exec(
    'INSERT OR IGNORE INTO namespaces(id, org_id, slug, display_name, created_at) VALUES(?, ?, ?, ?, ?)',
    nsId, orgId, nsSlug, nsSlug, now,
  );
  for (const [uid, role] of members) {
    await primarySql.exec(
      'INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, ?, ?)',
      orgId, uid, role, now,
    );
  }
  await primarySql.exec(
    `INSERT OR REPLACE INTO cloudfs_claims(id, org_id, namespace_id, slug, do_name, generation, state, created_by, created_at, deleted_at)
     VALUES(?, ?, ?, ?, ?, ?, 'active', ?, ?, NULL)`,
    srId, orgId, nsId, srSlug, doName, claimGen, ownerUid, now,
  );
  await primarySql.exec(
    `INSERT OR REPLACE INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, do_name, labels_json, created_by, created_at, generation, state)
     VALUES(?, ?, ?, ?, ?, 'cloudfs', ?, '{}', ?, ?, ?, 'ready')`,
    srId, orgId, nsId, srSlug, srSlug, doName, ownerUid, now, hexGen,
  );
  for (const uid of posixRootUids) {
    const fallbackName = uid === 0 ? 'root' : String(uid);
    await primarySql.exec(
      `INSERT OR IGNORE INTO iam_bindings(id, org_id, resource_id, role, principal, condition_json, created_by, created_at)
       VALUES(?, ?, ?, 'roles/oslogin.admin', 'user:' || COALESCE((SELECT name FROM users WHERE id = ?), ?), NULL, ?, ?)`,
      `bind-root-${srSlug}-${uid}`, orgId, srId, uid, fallbackName, ownerUid, now,
    );
  }
  return { orgId, nsId, srId, doName, claimGen, hexGen };
}

async function seedSessionNs(primarySql, uid, expires) {
  const key = createHash('sha384').update(randomBytes(32)).digest('base64url');
  await primarySql.exec(
    'INSERT INTO sessions(key, uid, expires, sudo_until) VALUES(?, ?, ?, 0)',
    key, uid, expires,
  );
  return `session.${key}`;
}

async function mintServiceCred(mf, primarySql, uid, expires, { sudo = false, scope = {} } = {}) {
  const sessionToken = randomBytes(32).toString('hex');
  const sessionKey = createHash('sha384').update(sessionToken).digest('base64url');
  await primarySql.exec(
    'INSERT INTO sessions(key, uid, expires, sudo_until) VALUES(?, ?, ?, ?)',
    sessionKey, uid, expires, sudo ? expires : 0,
  );
  const cookie = `os_session=${sessionToken}`;
  const instanceId = `inst-${uid}-${randomUUID()}`;
  const hostProof = randomBytes(32).toString('hex');
  const postAuth = async payload => {
    const res = await mf.dispatchFetch(`${ORIGIN}/api/service-auth`, {
      method: 'POST',
      headers: { Origin: ORIGIN, Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return { status: res.status, body: await res.json() };
  };
  const attached = await postAuth({
    attach_instance: { instance: { instance: instanceId, host: `test-${uid}` }, host_proof: hostProof },
  });
  assert.equal(attached.status, 200, JSON.stringify(attached));
  const minted = await postAuth({
    mint_service_cred: {
      instance_id: instanceId,
      host_proof: hostProof,
      scope: { cloud_fs: true, devices: [], containers: false, relay: false, ...scope },
      cloud_access: true,
      sudo,
    },
  });
  assert.equal(minted.status, 200, JSON.stringify(minted));
  return { token: minted.body.cred.token, instanceId, cookie, ns: `session.${sessionKey}` };
}

function claimHeaders(srId, claimGen, extra = {}) {
  return {
    Origin: ORIGIN,
    'X-OS-Instance': TEST_INSTANCE_ID,
    'X-OS-Sysroot': srId,
    'X-OS-Sysroot-Generation': String(claimGen),
    ...extra,
  };
}

async function edgePostRaw(mf, path, body, headers = {}) {
  const response = await mf.dispatchFetch(`${ORIGIN}${path}`, {
    method: 'POST',
    headers: {
      Origin: ORIGIN,
      'Content-Type': 'application/json',
      'Content-Length': String(Buffer.byteLength(body)),
      ...headers,
    },
    body,
  });
  return { status: response.status, text: await response.text() };
}

async function edgePostJson(mf, path, value, headers = {}) {
  const res = await edgePostRaw(mf, path, JSON.stringify(value), headers);
  return { status: res.status, body: JSON.parse(res.text) };
}

async function edgeFsData(mf, srId, claimGen, requestObj, bytes = new Uint8Array(), extraHeaders = {}) {
  const response = await mf.dispatchFetch(`${ORIGIN}/api/fs/data`, {
    method: 'POST',
    headers: {
      ...claimHeaders(srId, claimGen),
      'Content-Length': String(bytes.byteLength),
      'X-OS-Filesystem': typeof requestObj === 'string' ? requestObj : JSON.stringify(requestObj),
      ...extraHeaders,
    },
    body: bytes,
  });
  return response;
}

test('named cloudfs claim enforces IAM and rejects missing, default, and stale generation (409/ESTALE) across delete+recreate (1 -> 2)', async t => {
  const mf = new Miniflare(makeWorkerConfig('cloudfs-claim-gen-test', {
    extraExports: { Machine: { type: 'durable-object', storage: 'sqlite' } },
    extraEnv: { MACHINE: { type: 'durable-object', worker: 'cloudfs-claim-gen-test', exportName: 'Machine' } },
  }));
  t.after(() => mf.dispose());
  const namespace = await mf.getDurableObjectNamespace('AUTHORITY');
  const primary = namespace.get(namespace.idFromName('filesystem'));

  await primary.fetch('https://authority/api/sys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ calls: ['getcreds'] }),
  });
  const primarySql = await mf.unsafeGetDurableObjectStorage('cloudfs-claim-gen-test', 'OsAuthority', { name: 'filesystem' });
  const now = Math.floor(Date.now() / 1000);
  await primarySql.exec(
    "INSERT INTO users(id,name,gid,groups,home,locked,salt,hash) VALUES(1001,'alice',1001,'[1001]','/home/alice',0,'','')",
  );
  const aliceCred = await mintServiceCred(mf, primarySql, 1001, now + 600);
  const rootCred = await mintServiceCred(mf, primarySql, 0, now + 600);
  const aliceToken = aliceCred.token;
  const rootToken = rootCred.token;
  const aliceHdrs = (srId, gen) => claimHeaders(srId, gen, { 'X-OS-Instance': aliceCred.instanceId });
  const rootHdrs = (srId, gen) => claimHeaders(srId, gen, { 'X-OS-Instance': rootCred.instanceId });

  // Seed Alice's private org claim (root uid==0 is NOT a member!).
  const claim1 = await seedNamedCloudfsClaim(primarySql, {
    orgSlug: 'aliceorg',
    srSlug: 'files',
    claimGen: 1,
    ownerUid: 1001,
    members: [[1001, 'owner']],
    posixRootUids: [],
  });

  // 1. Missing X-OS-Sysroot -> 400; retired sr:default:default:default -> 403.
  const noHeader = await edgePostJson(mf, '/api/fs', { version: 2, credential: aliceToken, session: null, call: 'connect' });
  assert.equal(noHeader.status, 400);
  const retired = await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: null, call: 'connect' },
    aliceHdrs(DEFAULT_SR_ID, 1),
  );
  assert.equal(retired.status, 403);

  // 2. Missing / zero / malformed X-OS-Sysroot-Generation -> 400.
  for (const badGen of [null, '', '0', '-1', '01', 'abc']) {
    const hdrs = { Origin: ORIGIN, 'X-OS-Instance': aliceCred.instanceId, 'X-OS-Sysroot': claim1.srId };
    if (badGen !== null) hdrs['X-OS-Sysroot-Generation'] = badGen;
    const res = await edgePostJson(mf, '/api/fs', { version: 2, credential: aliceToken, session: null, call: 'connect' }, hdrs);
    assert.equal(res.status, 400, `expected 400 for gen=${JSON.stringify(badGen)}, got ${res.status}`);
  }

  // 3. Cloud root (uid == 0) has ZERO cross-tenant bypass on Alice's claim -> 403 EACCES.
  const rootDenied = await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: rootToken, session: null, call: 'connect' },
    rootHdrs(claim1.srId, 1),
  );
  assert.equal(rootDenied.status, 403);
  assert.equal(rootDenied.body.errno, 'EACCES');

  // 4. Alice connects at generation 1, creates file, writes data via /api/fs/data.
  const conn1 = await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: null, call: 'connect' },
    aliceHdrs(claim1.srId, 1),
  );
  assert.equal(conn1.status, 200, JSON.stringify(conn1));
  assert.equal(conn1.body.root.node.generation, 1);
  const sess1 = conn1.body.session;
  const tmp1 = (await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: sess1, call: { lookup: { dir: conn1.body.root, name: 'tmp' } } },
    aliceHdrs(claim1.srId, 1),
  )).body;
  const rwOpts = { read: true, write: true, append: false, append_implies_write: false, truncate: false, create: true, create_new: true, exec: false, path: false };
  const [entry1, open1] = (await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: sess1, call: { create: { ticket: randomUUID(), dir: tmp1.handle, name: 'gen1.txt', mode: 0o600, umask: 0o022, options: rwOpts } } },
    aliceHdrs(claim1.srId, 1),
  )).body;
  assert.equal(entry1.handle.node.generation, 1);
  assert.equal(open1.node.generation, 1);
  const wr1 = await edgeFsData(
    mf, claim1.srId, 1,
    { version: 2, credential: aliceToken, pid: 1, session: sess1, open: open1, operation: { write: { at: { offset: 0 }, length: 4 } } },
    Buffer.from('gen1'),
    { 'X-OS-Instance': aliceCred.instanceId },
  );
  assert.equal(wr1.status, 200, await wr1.clone().text());

  // Wrong future generation (2 while active is 1) -> 409 stale_claim_generation.
  const wrongGen = await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: sess1, call: { metadata: { handle: entry1.handle } } },
    aliceHdrs(claim1.srId, 2),
  );
  assert.equal(wrongGen.status, 409);
  assert.equal(wrongGen.body.errno, 'ESTALE');
  assert.equal(wrongGen.body.error, 'stale_claim_generation');
  assert.equal(wrongGen.body.expected, 1);
  assert.equal(wrongGen.body.received, 2);

  // 5. Retire gen 1 (purge secondary DO) and recreate claim at monotonic gen 2 (1 -> 2).
  const secondary = namespace.get(namespace.idFromName(claim1.doName));
  const purgeRes = await secondary.fetch('https://authority/internal/sysroot-purge', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-OS-Internal-Sysroot': claim1.srId,
      'X-OS-Internal-Claim-Generation': '1',
    },
    body: JSON.stringify({
      id: claim1.srId,
      generation: claim1.hexGen,
      tenant: null,
      volume_id: null,
      do_name: claim1.doName,
      claim_generation: 1,
    }),
  });
  assert.equal(purgeRes.status, 200);
  await primarySql.exec("UPDATE cloudfs_claims SET state = 'deleted', deleted_at = ? WHERE id = ?", now, claim1.srId);
  await primarySql.exec('DELETE FROM sysroots WHERE id = ?', claim1.srId);
  const claim2 = await seedNamedCloudfsClaim(primarySql, {
    orgSlug: 'aliceorg',
    srSlug: 'files',
    claimGen: 2,
    ownerUid: 1001,
    members: [[1001, 'owner']],
    posixRootUids: [],
  });

  // Stale gen-1 header fails 409 stale_claim_generation on metadata & binary I/O.
  const staleMeta = await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: sess1, call: { metadata: { handle: entry1.handle } } },
    aliceHdrs(claim2.srId, 1),
  );
  assert.equal(staleMeta.status, 409);
  assert.equal(staleMeta.body.error, 'stale_claim_generation');
  assert.equal(staleMeta.body.expected, 2);
  assert.equal(staleMeta.body.received, 1);

  const staleData = await edgeFsData(
    mf, claim2.srId, 1,
    { version: 2, credential: aliceToken, pid: 1, session: sess1, open: open1, operation: { read: { offset: 0, length: 4 } } },
    new Uint8Array(),
    { 'X-OS-Instance': aliceCred.instanceId },
  );
  assert.equal(staleData.status, 409);
  assert.equal((await staleData.json()).error, 'stale_claim_generation');

  // Even presenting header gen=2 with stale gen-1 open handle/session fails closed with ESTALE/EACCES.
  const staleHandleWithGen2 = await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: sess1, call: { open_metadata: { open: open1 } } },
    aliceHdrs(claim2.srId, 2),
  );
  assert.ok(['ESTALE', 'ENOTCONN', 'EACCES'].includes(staleHandleWithGen2.body.errno), JSON.stringify(staleHandleWithGen2));

  // Fresh connect at gen 2 succeeds cleanly with generation === 2 and empty /tmp (no gen-1 leak).
  const conn2 = await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: null, call: 'connect' },
    aliceHdrs(claim2.srId, 2),
  );
  assert.equal(conn2.status, 200, JSON.stringify(conn2));
  assert.equal(conn2.body.root.node.generation, 2);
  const staleOpenOnSess2 = await edgeFsData(
    mf, claim2.srId, 2,
    { version: 2, credential: aliceToken, pid: 1, session: conn2.body.session, open: open1, operation: { read: { offset: 0, length: 4 } } },
    new Uint8Array(),
    { 'X-OS-Instance': aliceCred.instanceId },
  );
  assert.notEqual(staleOpenOnSess2.status, 200);
  const tmp2 = (await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: conn2.body.session, call: { lookup: { dir: conn2.body.root, name: 'tmp' } } },
    aliceHdrs(claim2.srId, 2),
  )).body;
  const oldLookup = await edgePostJson(
    mf, '/api/fs',
    { version: 2, credential: aliceToken, session: conn2.body.session, call: { lookup: { dir: tmp2.handle, name: 'gen1.txt' } } },
    aliceHdrs(claim2.srId, 2),
  );
  assert.equal(oldLookup.body.errno, 'ENOENT');
});

test('authority binding rejects job credentials for v2 control and data on named claims while path grants remain scoped', async t => {
  const mf = new Miniflare(makeWorkerConfig('cloudfs-test'));
  t.after(() => mf.dispose());
  const namespace = await mf.getDurableObjectNamespace('AUTHORITY');
  const authority = namespace.get(namespace.idFromName('filesystem'));
  const postPrimary = async (path, value) => {
    const body = JSON.stringify(value);
    const response = await authority.fetch('https://authority' + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(body)) },
      body,
    });
    return response.json();
  };
  await postPrimary('/api/sys', { calls: ['getcreds'] });
  const primarySql = await mf.unsafeGetDurableObjectStorage('cloudfs-test', 'OsAuthority', { name: 'filesystem' });
  const claim = await seedNamedCloudfsClaim(primarySql);
  const token = randomUUID(), hash = createHash('sha384').update(token).digest('base64url');
  const job = randomUUID(), now = Math.floor(Date.now() / 1000);
  const rootNs = await seedSessionNs(primarySql, 0, now + 300);
  await primarySql.exec(
    'INSERT INTO credentials(token,ns,pid,uid,gid,groups,umask,started,owner,expires,placement,cloud_access) VALUES(?,?,?,?,?,?,?,?,?,?,?,1)',
    hash, rootNs, 42, 0, 0, '[0]', 18, now, 'fixture process', now + 300, TEST_BROWSER_PLACEMENT,
  );
  const rpc = async (session, call) =>
    (await edgePostJson(mf, '/api/fs', { version: 2, credential: token, session, call }, claimHeaders(claim.srId, claim.claimGen))).body;
  const connected = await rpc(null, 'connect');
  assert.ok(connected.session, connected.errno);
  const { session, root } = connected;
  const dir = await rpc(session, { mkdir: { dir: root, name: 'job-scope', mode: 0o700, umask: 0o022 } });
  const options = { read: true, write: true, append: false, append_implies_write: false, truncate: false, create: false, create_new: true, exec: false, path: false };
  const created = await rpc(session, { create: { ticket: randomUUID(), dir: dir.handle, name: 'unrelated', mode: 0o600, umask: 0o022, options } });
  assert.ok(Array.isArray(created), created.errno);
  const [entry, open] = created;
  await rpc(session, { create: { ticket: randomUUID(), dir: dir.handle, name: 'output', mode: 0o600, umask: 0o022, options } });

  const secondarySql = await mf.unsafeGetDurableObjectStorage('cloudfs-test', 'OsAuthority', { name: claim.doName });
  await primarySql.exec(
    'INSERT INTO device_tasks(id,lineage,request,device,digest,sid,fd,owner,grants) VALUES(?,?,?,?,?,?,?,?,?)',
    job, 'job ' + job, randomUUID(), '/dev/archive', '', 'job ' + job, 1, 0,
    JSON.stringify([{ directory: '/job-scope', inode: dir.handle.node.ino, name: 'output' }]),
  );
  // Represent a session/open issued before the caller becomes a restricted job credential.
  await primarySql.exec('UPDATE credentials SET ns = ?, owner = ? WHERE token = ?', 'jobs', 'job ' + job, hash);
  await secondarySql.exec('UPDATE vfs_sessions SET ns = ? WHERE id = ?', 'jobs', session.id);

  assert.equal((await rpc(null, 'connect')).errno, 'EACCES');
  for (const call of [
    'renew', { metadata: { handle: entry.handle } }, { open_metadata: { open } }, { unlink: { dir: dir.handle, name: 'unrelated' } },
    { open: { ticket: randomUUID(), handle: entry.handle, options } },
    { set_len: { open, size: 0 } }, { sync: { open, data_only: false } },
    { try_lock: { open, family: 'flock', kind: 'exclusive', range: { start: 0, end: null } } },
    { release: { open } },
  ]) {
    assert.equal((await rpc(session, call)).errno, 'EACCES');
  }
  for (const operation of [{ read: { offset: 0, length: 1 } }, { write: { at: 'end', length: 1 } }]) {
    const request = { version: 2, credential: token, pid: null, session, open, operation };
    const r = await edgeFsData(mf, claim.srId, claim.claimGen, request, operation.write ? Buffer.from('x') : new Uint8Array());
    assert.notEqual(r.status, 200);
    assert.equal((await r.json()).errno, 'EACCES');
  }
  assert.equal((await secondarySql.exec('SELECT ino FROM nodes WHERE path = ?', '/job-scope/unrelated'))[0].ino, entry.handle.node.ino);
  for (const table of ['vfs_reads', 'vfs_uploads']) {
    assert.equal((await secondarySql.exec(`SELECT count(*) AS n FROM ${table}`))[0].n, 0);
  }
});

test('late upload expiry never discards an already-committed extent and empty writes skip upload state', async t => {
  const mf = new Miniflare(makeWorkerConfig('cloudfs-expiry-test'));
  t.after(() => mf.dispose());
  const namespace = await mf.getDurableObjectNamespace('AUTHORITY');
  const primary = namespace.get(namespace.idFromName('filesystem'));
  const bucket = await mf.getR2Bucket('FILES');
  await primary.fetch('https://authority/api/sys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ calls: ['getcreds'] }),
  });
  const primarySql = await mf.unsafeGetDurableObjectStorage('cloudfs-expiry-test', 'OsAuthority', { name: 'filesystem' });
  const claim = await seedNamedCloudfsClaim(primarySql);
  const secondary = namespace.get(namespace.idFromName(claim.doName));
  const token = randomUUID(), hash = createHash('sha384').update(token).digest('base64url');
  const now = Math.floor(Date.now() / 1000);
  const rootNs = await seedSessionNs(primarySql, 0, now + 300);
  await primarySql.exec(
    'INSERT INTO credentials(token,ns,pid,uid,gid,groups,umask,started,owner,expires,placement,cloud_access) VALUES(?,?,?,?,?,?,?,?,?,?,?,1)',
    hash, rootNs, 7, 0, 0, '[0]', 18, now, 'fixture process', now + 300, TEST_BROWSER_PLACEMENT,
  );
  const rpc = async (session, call) =>
    (await edgePostJson(mf, '/api/fs', { version: 2, credential: token, session, call }, claimHeaders(claim.srId, claim.claimGen))).body;
  const { session, root } = await rpc(null, 'connect');
  const options = { read: true, write: true, append: false, append_implies_write: false, truncate: false, create: false, create_new: true, exec: false, path: false };
  const [, open] = await rpc(session, { create: { ticket: randomUUID(), dir: root, name: 'upload-race', mode: 0o600, umask: 0o022, options } });
  const sql = await mf.unsafeGetDurableObjectStorage('cloudfs-expiry-test', 'OsAuthority', { name: claim.doName });

  // Authorize caller JSON once for direct internal secondary DO calls.
  const authResp = await primary.fetch('https://authority/internal/cloud/authorize-sysroot', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-OS-Instance': TEST_INSTANCE_ID },
    body: JSON.stringify({ sysroot_id: claim.srId, credential: token, expected_generation: claim.claimGen }),
  });
  assert.equal(authResp.status, 200);
  const callerJson = await authResp.text();
  const postInternal = async (path, value) => {
    const body = JSON.stringify(value);
    const response = await secondary.fetch('https://authority' + path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': String(Buffer.byteLength(body)),
        'X-OS-Instance': TEST_INSTANCE_ID,
        'X-OS-Internal-Sysroot': claim.srId,
        'X-OS-Internal-Claim-Generation': String(claim.claimGen),
        'X-OS-Internal-Caller': callerJson,
      },
      body,
    });
    return response.json();
  };

  // 1. Empty write allocates no vfs_uploads or vfs_upload expiry row.
  const emptyPrep = await postInternal('/internal/fs/data', { request: { version: 2, credential: token, pid: 7, session, open, operation: { write: { at: 'end', length: 0 } } } });
  assert.deepEqual(emptyPrep.written, { offset: 0, len: 0 });
  assert.equal((await sql.exec('SELECT count(*) AS n FROM vfs_uploads'))[0].n, 0);
  assert.equal((await sql.exec("SELECT count(*) AS n FROM expiries WHERE kind = 'vfs_upload'"))[0].n, 0);

  // 2. Committed upload survives a stale/racing vfs_upload expiry alarm, while an uncommitted expired upload is discarded.
  const writeReq = { version: 2, credential: token, pid: 7, session, open, operation: { write: { at: 'end', length: 4 } } };
  const prep = await postInternal('/internal/fs/data', { request: writeReq });
  await bucket.put(prep.key, 'kept');
  const committed = await postInternal('/internal/fs/commit', { request: writeReq, id: prep.id });
  assert.deepEqual(committed, { offset: 0, len: 4 });

  const stalePrep = await postInternal('/internal/fs/data', { request: writeReq });
  await bucket.put(stalePrep.key, 'drop');
  await sql.exec("INSERT OR REPLACE INTO expiries(kind, id, due) VALUES('vfs_upload', ?, 0)", prep.id);
  await sql.exec('UPDATE vfs_uploads SET expires = 0 WHERE id = ?', stalePrep.id);
  await sql.exec("UPDATE expiries SET due = 0 WHERE kind = 'vfs_upload' AND id = ?", stalePrep.id);
  await secondary.triggerAlarm();
  assert.equal((await sql.exec("SELECT count(*) AS n FROM expiries WHERE kind = 'vfs_upload'"))[0].n, 0);
  assert.equal(await (await bucket.get(prep.key))?.text(), 'kept');
  assert.equal(await bucket.get(stalePrep.key), null);
});

test('large >2^53 sparse files stream over /api/file with explicit claim headers, upload leases follow renew/release/disconnect, and flock ENOSPC stays consistent', async t => {
  const mf = new Miniflare(makeWorkerConfig('cloudfs-regressions', {
    extraExports: { Machine: { type: 'durable-object', storage: 'sqlite' } },
    extraEnv: { MACHINE: { type: 'durable-object', worker: 'cloudfs-regressions', exportName: 'Machine' } },
  }));
  t.after(() => mf.dispose());
  const namespace = await mf.getDurableObjectNamespace('AUTHORITY');
  const primary = namespace.get(namespace.idFromName('filesystem'));
  const bucket = await mf.getR2Bucket('FILES');
  await primary.fetch('https://authority/api/sys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ calls: ['getcreds'] }),
  });
  const primarySql = await mf.unsafeGetDurableObjectStorage('cloudfs-regressions', 'OsAuthority', { name: 'filesystem' });
  const claim = await seedNamedCloudfsClaim(primarySql);
  const secondary = namespace.get(namespace.idFromName(claim.doName));
  const now = Math.floor(Date.now() / 1000);
  const rootCred = await mintServiceCred(mf, primarySql, 0, now + 600);
  const token = rootCred.token;
  const rootHdrs = claimHeaders(claim.srId, claim.claimGen, { 'X-OS-Instance': rootCred.instanceId });
  const rpc = async (session, call) =>
    (await edgePostJson(mf, '/api/fs', { version: 2, credential: token, session, call }, rootHdrs)).body;
  const { session, root } = await rpc(null, 'connect');
  const tmp = await rpc(session, { lookup: { dir: root, name: 'tmp' } });
  const rwOpts = { read: true, write: true, append: false, append_implies_write: false, truncate: false, create: true, create_new: true, exec: false, path: false };
  const sql = await mf.unsafeGetDurableObjectStorage('cloudfs-regressions', 'OsAuthority', { name: claim.doName });

  const authResp = await primary.fetch('https://authority/internal/cloud/authorize-sysroot', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-OS-Instance': rootCred.instanceId },
    body: JSON.stringify({ sysroot_id: claim.srId, credential: token, expected_generation: claim.claimGen }),
  });
  const callerJson = await authResp.text();
  const postInternalRaw = async (path, body) => {
    const response = await secondary.fetch('https://authority' + path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': String(Buffer.byteLength(body)),
        'X-OS-Instance': rootCred.instanceId,
        'X-OS-Internal-Sysroot': claim.srId,
        'X-OS-Internal-Claim-Generation': String(claim.claimGen),
        'X-OS-Internal-Caller': callerJson,
      },
      body,
    });
    return response.text();
  };
  const postInternal = async (path, value) => JSON.parse(await postInternalRaw(path, JSON.stringify(value)));

  // 1. >2^53 sparse file streams cleanly over HEAD, Range GET, and un-ranged GET /api/file with claim headers.
  const [, bigOpen] = await rpc(session, { create: { ticket: randomUUID(), dir: tmp.handle, name: 'huge', mode: 0o644, umask: 0o022, options: rwOpts } });
  const setLen = await edgePostRaw(
    mf, '/api/fs',
    `{"version":2,"credential":${JSON.stringify(token)},"session":${JSON.stringify(session)},"call":{"set_len":{"open":${JSON.stringify(bigOpen)},"size":9007199254741007}}}`,
    rootHdrs,
  );
  assert.equal(setLen.text, 'null');
  const tailReqRaw = `{"request":{"version":2,"credential":${JSON.stringify(token)},"pid":9,"session":${JSON.stringify(session)},"open":${JSON.stringify(bigOpen)},"operation":{"write":{"at":{"offset":9007199254741005},"length":2}}}}`;
  const tailPrep = JSON.parse(await postInternalRaw('/internal/fs/data', tailReqRaw));
  await bucket.put(tailPrep.key, 'hi');
  const tailCommitRaw = `{"request":{"version":2,"credential":${JSON.stringify(token)},"pid":9,"session":${JSON.stringify(session)},"open":${JSON.stringify(bigOpen)},"operation":{"write":{"at":{"offset":9007199254741005},"length":2}}},"id":${JSON.stringify(tailPrep.id)}}`;
  assert.equal(await postInternalRaw('/internal/fs/commit', tailCommitRaw), '{"len":2,"offset":9007199254741005}');

  const fileHeaders = { Cookie: rootCred.cookie, 'X-Process-Token': token, 'X-OS-Instance': rootCred.instanceId, 'X-OS-Sysroot': claim.srId, 'X-OS-Sysroot-Generation': String(claim.claimGen) };
  // Missing X-OS-Sysroot fails closed (403).
  assert.equal((await mf.dispatchFetch(`${ORIGIN}/api/file?path=/tmp/huge`, { method: 'HEAD', headers: { Cookie: rootCred.cookie, 'X-Process-Token': token, 'X-OS-Instance': rootCred.instanceId } })).status, 403);
  const headRes = await mf.dispatchFetch(`${ORIGIN}/api/file?path=/tmp/huge`, { method: 'HEAD', headers: fileHeaders });
  assert.equal(headRes.status, 200);
  assert.equal(headRes.headers.get('content-length'), '9007199254741007');

  const rangeRes = await mf.dispatchFetch(`${ORIGIN}/api/file?path=/tmp/huge`, {
    method: 'GET',
    headers: { ...fileHeaders, Range: 'bytes=9007199254741003-9007199254741006' },
  });
  assert.equal(rangeRes.status, 206);
  assert.equal(rangeRes.headers.get('content-range'), 'bytes 9007199254741003-9007199254741006/9007199254741007');
  assert.deepEqual(Buffer.from(await rangeRes.arrayBuffer()), Buffer.from([0, 0, 0x68, 0x69]));

  const fullRes = await mf.dispatchFetch(`${ORIGIN}/api/file?path=/tmp/huge`, {
    method: 'GET',
    headers: {
      Cookie: rootCred.cookie,
      'X-OS-Sysroot': claim.srId,
      'X-OS-Sysroot-Generation': String(claim.claimGen),
      'Accept-Encoding': 'identity',
    },
  });
  assert.equal(fullRes.status, 200);
  const reader = fullRes.body.getReader();
  const firstChunk = await reader.read();
  assert.equal(firstChunk.done, false);
  assert.ok(firstChunk.value.byteLength > 0);
  assert.ok(firstChunk.value.every(b => b === 0));
  await reader.cancel();
  await rpc(session, { release: { open: bigOpen } });

  // 2. Renew extends vfs_uploads + expiries; release and disconnect clean up pending vfs_uploads + R2 objects.
  const [, upOpen1] = await rpc(session, { create: { ticket: randomUUID(), dir: tmp.handle, name: 'up1', mode: 0o600, umask: 0o022, options: rwOpts } });
  const prep1 = await postInternal('/internal/fs/data', { request: { version: 2, credential: token, pid: 9, session, open: upOpen1, operation: { write: { at: 'end', length: 3 } } } });
  await bucket.put(prep1.key, 'abc');
  await sql.exec('UPDATE vfs_uploads SET expires = 100 WHERE id = ?', prep1.id);
  await sql.exec("UPDATE expiries SET due = 100 WHERE kind = 'vfs_upload' AND id = ?", prep1.id);
  assert.equal(await rpc(session, 'renew'), 120);
  assert.ok((await sql.exec('SELECT expires FROM vfs_uploads WHERE id = ?', prep1.id))[0].expires > now);
  assert.ok((await sql.exec("SELECT due FROM expiries WHERE kind = 'vfs_upload' AND id = ?", prep1.id))[0].due > now);
  await rpc(session, { release: { open: upOpen1 } });
  assert.equal((await sql.exec('SELECT count(*) AS n FROM vfs_uploads WHERE id = ?', prep1.id))[0].n, 0);
  assert.equal((await sql.exec("SELECT count(*) AS n FROM expiries WHERE kind = 'vfs_upload' AND id = ?", prep1.id))[0].n, 0);
  assert.equal((await sql.exec('SELECT count(*) AS n FROM garbage WHERE key = ?', prep1.key))[0].n, 1);
  await secondary.triggerAlarm();
  assert.equal(await bucket.get(prep1.key), null);

  const conn2 = await rpc(null, 'connect');
  const [, upOpen2] = await rpc(conn2.session, { create: { ticket: randomUUID(), dir: conn2.root, name: 'up2', mode: 0o600, umask: 0o022, options: rwOpts } });
  const prep2 = await postInternal('/internal/fs/data', { request: { version: 2, credential: token, pid: 9, session: conn2.session, open: upOpen2, operation: { write: { at: 'end', length: 3 } } } });
  await bucket.put(prep2.key, 'xyz');
  await rpc(conn2.session, 'disconnect');
  assert.equal((await sql.exec('SELECT count(*) AS n FROM vfs_uploads WHERE id = ?', prep2.id))[0].n, 0);
  assert.equal((await sql.exec("SELECT count(*) AS n FROM expiries WHERE kind = 'vfs_upload' AND id = ?", prep2.id))[0].n, 0);
  assert.equal((await sql.exec('SELECT count(*) AS n FROM garbage WHERE key = ?', prep2.key))[0].n, 1);
  await secondary.triggerAlarm();
  assert.equal(await bucket.get(prep2.key), null);

  // 3. Blocking flock conversion commits release of the caller's old flock even when wait queue hits ENOSPC (4096).
  const [flockEntry, flockA] = await rpc(session, { create: { ticket: randomUUID(), dir: tmp.handle, name: 'flock-full', mode: 0o600, umask: 0o022, options: rwOpts } });
  const openOpts = { ...rwOpts, create: false, create_new: false };
  const flockB = await rpc(session, { open: { ticket: randomUUID(), handle: flockEntry.handle, options: openOpts } });
  const flockC = await rpc(session, { open: { ticket: randomUUID(), handle: flockEntry.handle, options: openOpts } });
  const whole = { start: 0, end: null };
  assert.equal(await rpc(session, { try_lock: { open: flockA, family: 'flock', kind: 'shared', range: whole } }), null);
  assert.equal(await rpc(session, { try_lock: { open: flockB, family: 'flock', kind: 'shared', range: whole } }), null);
  const lockRow = JSON.parse((await sql.exec('SELECT state FROM vfs_locks WHERE ino = ?', flockEntry.handle.node.ino))[0].state);
  lockRow.waits = Array.from({ length: 4096 }, (_, i) => ({
    ticket: `w-${i}`,
    granted: false,
    lock: { owner: 900000 + i, family: 'posix', kind: 'exclusive', range: { start: 0, end: 1 }, ticket: `w-${i}` },
  }));
  await sql.exec('UPDATE vfs_locks SET state = ? WHERE ino = ?', JSON.stringify(lockRow), flockEntry.handle.node.ino);
  assert.equal((await rpc(session, { lock: { ticket: randomUUID(), open: flockA, family: 'flock', kind: 'exclusive', range: whole } })).errno, 'ENOSPC');
  await rpc(session, { unlock: { open: flockB, family: 'flock', range: whole } });
  assert.equal(await rpc(session, { try_lock: { open: flockC, family: 'flock', kind: 'exclusive', range: whole } }), null);
  for (const o of [flockA, flockB, flockC]) await rpc(session, { release: { open: o } });
});

test('L2 root seeding + EROFS, v2 statfs + non-root mknod, v2 FICLONE, and ServiceAuth v2 self-scoped sudo boundary enforcement', async t => {
  const adminPassword = 'admin-secret-password-' + randomUUID();
  const mf = new Miniflare(makeWorkerConfig('cloudfs-l2-boundary', {
    adminPassword,
    extraExports: { Machine: { type: 'durable-object', storage: 'sqlite' } },
    extraEnv: { MACHINE: { type: 'durable-object', worker: 'cloudfs-l2-boundary', exportName: 'Machine' } },
    assetsHandler: req => {
      const url = new URL(req.url);
      if (url.pathname === '/usr/manifest.json') {
        return new Response(JSON.stringify({ '/usr/bin/coreutils.wasm': 64 }), { headers: { 'Content-Type': 'application/json' } });
      }
      return new Response(new Uint8Array(64));
    },
  }));
  t.after(() => mf.dispose());
  const namespace = await mf.getDurableObjectNamespace('AUTHORITY');
  const authority = namespace.get(namespace.idFromName('filesystem'));
  const bucket = await mf.getR2Bucket('FILES');

  const guestKey = randomBytes(32).toString('hex');
  const guestCookie = `os_guest=${guestKey}`;
  const nsHash = 'guest.' + createHash('sha384').update(guestKey).digest('base64url');
  const postAuthority = async (path, value, headers = {}) => {
    const body = JSON.stringify(value);
    const response = await authority.fetch('https://authority' + path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': String(Buffer.byteLength(body)),
        Cookie: guestCookie,
        ...headers,
      },
      body,
    });
    return response.json();
  };

  await postAuthority('/api/sys', { calls: ['getcreds'] });
  const sql = await mf.unsafeGetDurableObjectStorage('cloudfs-l2-boundary', 'OsAuthority', { name: 'filesystem' });
  assert.equal((await sql.exec("SELECT v FROM meta WHERE k = 'schema'"))[0].v, '11');

  const now = Math.floor(Date.now() / 1000);
  await sql.exec(
    "INSERT INTO users(id,name,gid,groups,home,locked,salt,hash) VALUES(1000,'alice',1000,'[1000,27]','/home/alice',0,'','')",
  );
  await sql.exec("INSERT INTO unix_groups(id,name) VALUES(1000,'alice')");
  const claim = await seedNamedCloudfsClaim(sql, {
    ownerUid: 0,
    members: [[0, 'owner'], [1000, 'member']],
    posixRootUids: [0],
  });
  const secondary = namespace.get(namespace.idFromName(claim.doName));

  const rootCred = await mintServiceCred(mf, sql, 0, now + 600);
  const aliceCred = await mintServiceCred(mf, sql, 1000, now + 600);
  const rootToken = rootCred.token;
  const aliceToken = aliceCred.token;
  const guestToken = randomUUID(), guestHash = createHash('sha384').update(guestToken).digest('base64url');
  await sql.exec(
    'INSERT INTO credentials(token,ns,pid,uid,gid,groups,umask,started,owner,expires,placement,cloud_access) VALUES(?,?,?,?,?,?,?,?,?,?,?,1)',
    guestHash, nsHash, 12, 1000001, 65534, '[65534]', 0o022, now, `${nsHash} 12 ${guestHash}`, now + 600, TEST_BROWSER_PLACEMENT,
  );

  const instanceFor = cred => (cred === rootToken ? rootCred.instanceId : cred === aliceToken ? aliceCred.instanceId : TEST_INSTANCE_ID);
  const rpcAs = async (cred, session, call, extraHeaders = {}) =>
    (await edgePostJson(
      mf,
      '/api/fs',
      { version: 2, credential: cred, session, call },
      claimHeaders(claim.srId, claim.claimGen, { 'X-OS-Instance': instanceFor(cred), ...extraHeaders }),
    )).body;
  const rpc = (session, call) => rpcAs(rootToken, session, call);
  const { session, root } = await rpc(null, 'connect');
  assert.equal(root.node.generation, claim.claimGen);

  // (a) Seeded primary L2 root layout & isolated secondary cloudfs claim root layout.
  const primaryRootPaths = new Set((await sql.exec('SELECT path FROM nodes WHERE path IN (\'/usr\',\'/sys\',\'/proc\',\'/dev\',\'/etc\',\'/boot\',\'/mnt\',\'/opt\',\'/run\',\'/srv\',\'/tmp\',\'/var\',\'/bin\',\'/sbin\',\'/lib\',\'/lib64\',\'/etc/passwd\')')).map(r => r.path));
  for (const dirName of ['usr', 'sys', 'proc', 'dev', 'etc', 'boot', 'mnt', 'opt', 'run', 'srv', 'tmp', 'var', 'bin', 'sbin', 'lib', 'lib64']) {
    assert.ok(primaryRootPaths.has(`/${dirName}`), `missing primary seeded entry /${dirName}`);
  }
  assert.ok(primaryRootPaths.has('/etc/passwd'), 'missing primary seeded /etc/passwd');

  const rootEntries = await rpc(session, { read_dir: { dir: root } });
  const rootNames = new Map(rootEntries.map(e => [e.name, e.file_type]));
  for (const dirName of ['home', 'workspace', 'tmp', 'etc', 'var', 'srv']) {
    assert.equal(rootNames.get(dirName), 'dir', `missing secondary seeded directory /${dirName}`);
  }
  assert.equal(rootNames.has('usr'), false, 'secondary cloudfs claim must not implicitly expose host /usr');
  assert.equal(rootNames.has('proc'), false, 'secondary cloudfs claim must not implicitly expose host /proc');

  // (b) v2 Statfs free blocks > 0, and guest rejected on named claim.
  const statfs = await rpc(session, 'statfs');
  const expectedFree = Number((1n << 50n) / 4096n);
  assert.equal(statfs.block_size, 4096);
  assert.equal(statfs.blocks_free, expectedFree);
  assert.equal((await rpcAs(guestToken, null, 'connect', { Cookie: guestCookie })).errno, 'EACCES');

  // (c) remote_fs::Call::Clone (FICLONE) over v2 OpenRefs + access & type denials.
  const tmp = await rpc(session, { lookup: { dir: root, name: 'tmp' } });
  const opts = (overrides = {}) => ({
    read: false, write: false, append: false, append_implies_write: false,
    truncate: false, create: false, create_new: false, exec: false, path: false,
    ...overrides,
  });
  const [srcEntry, srcInit] = await rpc(session, {
    create: { ticket: randomUUID(), dir: tmp.handle, name: 'clone-src', mode: 0o700, umask: 0, options: opts({ read: true, write: true, create: true, create_new: true }) },
  });
  const wrSrc = await edgeFsData(
    mf, claim.srId, claim.claimGen,
    { version: 2, credential: rootToken, pid: 10, session, open: srcInit, operation: { write: { at: 'end', length: 12 } } },
    Buffer.from('hello world!'),
    { 'X-OS-Instance': rootCred.instanceId },
  );
  assert.equal(wrSrc.status, 200, await wrSrc.clone().text());
  await rpc(session, { release: { open: srcInit } });

  const aliceConn = await rpcAs(aliceToken, null, 'connect');
  assert.ok(aliceConn.session, JSON.stringify(aliceConn));
  const aliceSess = aliceConn.session;
  const aliceTmp = await rpcAs(aliceToken, aliceSess, { lookup: { dir: aliceConn.root, name: 'tmp' } });
  const aliceSrc = await rpcAs(aliceToken, aliceSess, { lookup: { dir: aliceTmp.handle, name: 'clone-src' } });
  const dstCreated = await rpcAs(aliceToken, aliceSess, {
    create: { ticket: randomUUID(), dir: aliceTmp.handle, name: 'clone-dst', mode: 0o600, umask: 0, options: opts({ write: true, create: true, create_new: true }) },
  });
  assert.ok(Array.isArray(dstCreated), JSON.stringify(dstCreated));
  const [dstEntry, dstWrite] = dstCreated;
  assert.equal((await rpcAs(aliceToken, aliceSess, { open: { ticket: randomUUID(), handle: aliceSrc.handle, options: opts({ read: true }) } })).errno, 'EACCES');
  await rpc(session, { setattr: { handle: srcEntry.handle, attr: { mode: 0o755, uid: null, gid: null, size: null, atime: 'omit', mtime: 'omit' } } });

  const srcExec = await rpcAs(aliceToken, aliceSess, { open: { ticket: randomUUID(), handle: aliceSrc.handle, options: opts({ exec: true }) } });
  assert.equal((await rpcAs(aliceToken, aliceSess, { clone: { source: srcExec, target: dstWrite } })).errno, 'EBADF');
  const srcRead = await rpcAs(aliceToken, aliceSess, { open: { ticket: randomUUID(), handle: aliceSrc.handle, options: opts({ read: true }) } });
  const dstRead = await rpcAs(aliceToken, aliceSess, { open: { ticket: randomUUID(), handle: dstEntry.handle, options: opts({ read: true }) } });
  assert.equal((await rpcAs(aliceToken, aliceSess, { clone: { source: srcRead, target: dstRead } })).errno, 'EBADF');
  const tmpRead = await rpcAs(aliceToken, aliceSess, { open: { ticket: randomUUID(), handle: aliceTmp.handle, options: opts({ read: true }) } });
  assert.equal((await rpcAs(aliceToken, aliceSess, { clone: { source: tmpRead, target: dstWrite } })).errno, 'EISDIR');
  assert.equal((await rpcAs(aliceToken, aliceSess, { clone: { source: dstRead, target: dstWrite } })).errno, 'EINVAL');

  assert.equal(await rpcAs(aliceToken, aliceSess, { clone: { source: srcRead, target: dstWrite } }), null);
  assert.equal((await rpcAs(aliceToken, aliceSess, { open_metadata: { open: dstWrite } })).size, 12);
  await rpcAs(aliceToken, aliceSess, { setattr: { handle: dstEntry.handle, attr: { mode: 0o644, uid: null, gid: null, size: null, atime: 'omit', mtime: 'omit' } } });
  const readCloned = await mf.dispatchFetch(`${ORIGIN}/api/file?path=/tmp/clone-dst`, {
    headers: { Cookie: aliceCred.cookie, 'X-Process-Token': aliceToken, 'X-OS-Instance': aliceCred.instanceId, 'X-OS-Sysroot': claim.srId, 'X-OS-Sysroot-Generation': String(claim.claimGen) },
  });
  assert.equal(readCloned.status, 200);
  assert.equal(await readCloned.text(), 'hello world!');
  for (const o of [srcExec, srcRead, dstRead, tmpRead]) {
    await rpcAs(aliceToken, aliceSess, { release: { open: o } });
  }
  await rpc(session, { unlink: { dir: tmp.handle, name: 'clone-src' } });
  await secondary.triggerAlarm();
  const readAfterUnlink = await mf.dispatchFetch(`${ORIGIN}/api/file?path=/tmp/clone-dst`, {
    headers: { Cookie: aliceCred.cookie, 'X-Process-Token': aliceToken, 'X-OS-Instance': aliceCred.instanceId, 'X-OS-Sysroot': claim.srId, 'X-OS-Sysroot-Generation': String(claim.claimGen) },
  });
  assert.equal(readAfterUnlink.status, 200);
  assert.equal(await readAfterUnlink.text(), 'hello world!');
  await rpcAs(aliceToken, aliceSess, { release: { open: dstWrite } });
  assert.ok(bucket);

  // (d) Retired X-Registry rejection + ServiceAuth v2 minting + X-Process-Token v1 boundary.
  const retiredRegistry = await mf.dispatchFetch(`${ORIGIN}/api/sys`, {
    method: 'POST',
    headers: { Origin: ORIGIN, Cookie: guestCookie, 'Content-Type': 'application/json', 'X-Registry': '1' },
    body: JSON.stringify({ calls: [{ proc_init: { boot: 'boot-1' } }] }),
  });
  assert.equal(retiredRegistry.status, 403);
  assert.equal((await retiredRegistry.json()).errno, 'EPERM');

  const serviceAuth = async (payload, cookie = guestCookie) => {
    const res = await mf.dispatchFetch(`${ORIGIN}/api/service-auth`, {
      method: 'POST',
      headers: { Origin: ORIGIN, Cookie: cookie, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return { status: res.status, body: await res.json() };
  };

  // Phase 2 (#133): wheel account with active sudo_until retains its OWN uid (1000), never uid 0!
  const aliceSessionToken = randomBytes(32).toString('hex');
  const aliceSessionKey = createHash('sha384').update(aliceSessionToken).digest('base64url');
  await sql.exec(
    'INSERT INTO sessions(key, uid, expires, sudo_until) VALUES(?, 1000, ?, ?)',
    aliceSessionKey, now + 600, now + 300,
  );
  const aliceCookie = `os_session=${aliceSessionToken}; ${guestCookie}`;

  // Delegated X-Fs-Target rejects missing or direct-primary X-OS-Sysroot (EACCES), and routes
  // explicit named-claim + generation through edge `/api/sys` to the secondary claim DO (H1).
  const primaryTmpIno = (await sql.exec("SELECT ino FROM nodes WHERE path = '/tmp'"))[0].ino;
  const secondaryTmpIno = tmp.handle.node.ino;
  const noSrTarget = (await postAuthority('/api/sys', { calls: [{ open: { path: '/tmp/denied', flags: 0o1101, mode: 0o600, size: 0 } }] }, {
    Cookie: aliceCookie,
    'X-Fs-Target': JSON.stringify({ missing_in: primaryTmpIno }),
  })).results[0];
  assert.equal(noSrTarget.err.errno, 'EACCES');
  const directPrimaryNamed = (await postAuthority('/api/sys', { calls: [{ open: { path: '/tmp/denied-primary', flags: 0o1101, mode: 0o600, size: 0 } }] }, {
    Cookie: aliceCookie,
    'X-OS-Sysroot': claim.srId,
    'X-OS-Sysroot-Generation': String(claim.claimGen),
    'X-Fs-Target': JSON.stringify({ missing_in: secondaryTmpIno }),
  })).results[0];
  assert.equal(directPrimaryNamed.err.errno, 'EACCES');
  const guarded = async (call, target, epoch) => {
    const body = JSON.stringify({ calls: [call] });
    const res = await mf.dispatchFetch(`${ORIGIN}/api/sys`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Content-Type': 'application/json',
        'Content-Length': String(Buffer.byteLength(body)),
        Cookie: aliceCookie,
        'X-OS-Sysroot': claim.srId,
        'X-OS-Sysroot-Generation': String(claim.claimGen),
        ...(epoch ? { 'X-Fd-Epoch': epoch } : {}),
        ...(target ? { 'X-Fs-Target': JSON.stringify(target) } : {}),
      },
      body,
    });
    assert.equal(res.status, 200, `edge /api/sys returned ${res.status}`);
    return (await res.json()).results[0];
  };
  const gOpen = await guarded({ open: { path: '/tmp/client-guarded-upload', flags: 0o1101, mode: 0o600, size: 0 } }, { missing_in: secondaryTmpIno });
  assert.ok(gOpen.ok, JSON.stringify(gOpen));
  assert.match(gOpen.ok.fd_epoch, /^[a-f0-9]{96}$/);
  assert.equal((await guarded({ close: { fd: gOpen.ok.fd } }, null, '0'.repeat(96))).err.errno, 'EBADF');
  assert.ok('ok' in await guarded({ close: { fd: gOpen.ok.fd } }, null, gOpen.ok.fd_epoch));
  // H1 proof: the file MUST exist on the secondary claim DO, NEVER in primary `filesystem` SQLite!
  assert.equal(
    (await sql.exec("SELECT ino FROM nodes WHERE path = '/tmp/client-guarded-upload'")).length,
    0,
    'named-claim /api/sys open must not mutate primary filesystem DO',
  );
  const uploadedOnSecondary = await rpc(session, { lookup: { dir: tmp.handle, name: 'client-guarded-upload' } });
  assert.equal(uploadedOnSecondary.metadata.file_type, 'file');

  const sudoInstId = 'inst-sudo-' + randomUUID();
  const sudoHostProof = randomBytes(32).toString('hex');
  assert.equal((await serviceAuth(
    { attach_instance: { instance: { instance: sudoInstId, host: 'authority-sudo' }, host_proof: sudoHostProof } },
    aliceCookie,
  )).status, 200);
  const sudoMint = await serviceAuth(
    {
      mint_service_cred: {
        instance_id: sudoInstId,
        host_proof: sudoHostProof,
        scope: { cloud_fs: true, devices: [], containers: false, relay: false },
        cloud_access: true,
        sudo: true,
      },
    },
    aliceCookie,
  );
  assert.equal(sudoMint.status, 200, JSON.stringify(sudoMint));
  const sudoProc = sudoMint.body.cred;
  assert.ok(sudoProc?.token);
  assert.equal(sudoProc.uid, 1000, 'Phase 2 self step-up sudo must retain caller uid 1000 (no uid 0 escalation)');
  const sudoCreds = await postAuthority(
    '/api/sys',
    { calls: ['getcreds'] },
    { Cookie: aliceCookie, 'X-Process-Token': sudoProc.token, 'X-OS-Instance': sudoInstId },
  );
  assert.equal(sudoCreds.results[0].ok.uid, 1000);
  const sudoNoInst = await postAuthority(
    '/api/sys',
    { calls: ['getcreds'] },
    { Cookie: aliceCookie, 'X-Process-Token': sudoProc.token },
  );
  assert.equal(sudoNoInst.results[0].err.errno, 'EACCES');
  assert.equal((await serviceAuth(
    { detach_instance: { instance_id: sudoInstId, host_proof: sudoHostProof } },
    aliceCookie,
  )).status, 200);
  const afterDetach = await postAuthority(
    '/api/sys',
    { calls: ['getcreds'] },
    { Cookie: aliceCookie, 'X-Process-Token': sudoProc.token, 'X-OS-Instance': sudoInstId },
  );
  assert.equal(afterDetach.results[0].err.errno, 'EPERM');

  // Stale schema "9" is refused without SQL migration (contract §2.12).
  const freshStale = namespace.get(namespace.idFromName('stale-schema-9-cold'));
  const coldSql = await mf.unsafeGetDurableObjectStorage('cloudfs-l2-boundary', 'OsAuthority', { name: 'stale-schema-9-cold' });
  await coldSql.exec('CREATE TABLE users(id INTEGER PRIMARY KEY)');
  await coldSql.exec('CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)');
  await coldSql.exec("INSERT INTO meta(k, v) VALUES('schema', '9')");
  await assert.rejects(
    () =>
      freshStale.fetch('https://authority/api/sys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': '22' },
        body: '{"calls":["getcreds"]}',
      }),
    /older version|not migrated/i,
  );
});

test('R9-R1 / R8-H1: POST /api/cloud/catalog/verify-backing pre-body HTTP gate admits explicit volume_ids and rejects narrow pins before JSON parsing', async t => {
  const mf = new Miniflare(makeWorkerConfig('catalog-verify-backing-gate', {
    extraExports: { Machine: { type: 'durable-object', storage: 'sqlite' } },
    extraEnv: { MACHINE: { type: 'durable-object', worker: 'catalog-verify-backing-gate', exportName: 'Machine' } },
  }));
  t.after(() => mf.dispose());
  const namespace = await mf.getDurableObjectNamespace('AUTHORITY');
  const authority = namespace.get(namespace.idFromName('filesystem'));
  await authority.fetch('https://authority/api/sys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Content-Length': '22' },
    body: '{"calls":["getcreds"]}',
  });
  const sql = await mf.unsafeGetDurableObjectStorage('catalog-verify-backing-gate', 'OsAuthority', { name: 'filesystem' });
  const now = Math.floor(Date.now() / 1000);
  const expires = now + 300;
  const sessionToken = randomBytes(32).toString('hex');
  const sessionKey = createHash('sha384').update(sessionToken).digest('base64url');
  await sql.exec(
    'INSERT INTO sessions(key, uid, expires, sudo_until) VALUES(?, ?, ?, 0)',
    sessionKey, 0, expires,
  );
  const cookie = `os_session=${sessionToken}`;
  const instId = `inst-vb-${randomUUID()}`;
  const hostProof = randomBytes(32).toString('hex');
  const attachRes = await mf.dispatchFetch(`${ORIGIN}/api/service-auth`, {
    method: 'POST',
    headers: { Origin: ORIGIN, Cookie: cookie, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      attach_instance: { instance: { instance: instId, host: 'vb-gate' }, host_proof: hostProof },
    }),
  });
  assert.equal(attachRes.status, 200, await attachRes.text());

  const insertBrowserCred = async (scope, { volumePinRestricted = false } = {}) => {
    const token = randomBytes(32).toString('hex');
    const hash = createHash('sha384').update(token).digest('base64url');
    const placement = JSON.stringify({
      kind: 'browser',
      instance_id: instId,
      cgroup: '/user.slice',
      scope,
      volume_pin_restricted: volumePinRestricted,
      pin_provenance_v2: true,
    });
    await sql.exec(
      'INSERT INTO credentials(token,ns,pid,uid,gid,groups,umask,started,owner,expires,placement,cloud_access) VALUES(?,?,?,?,?,?,?,?,?,?,?,1)',
      hash, `session.${sessionKey}`, 0, 0, 0, '[0]', 18, now, `session.${sessionKey}`, expires, placement,
    );
    return token;
  };

  // Unauthenticated request fails pre-body with 401 before JSON parsing.
  const unauth = await edgePostRaw(mf, '/api/cloud/catalog/verify-backing', '{not-json');
  assert.equal(unauth.status, 401, unauth.text);

  // Eligible explicit positive `volume_ids` desktop token (`volumes: true`, no ns/sr pin, not
  // `volume_pin_restricted`) passes the pre-body HTTP gate and hits JSON parsing (`400`).
  const explicitVolTok = await insertBrowserCred({
    cloud_fs: true,
    registry_push: true,
    volumes: true,
    volume_ids: ['vol-allowed'],
  });
  const okVol = await edgePostRaw(mf, '/api/cloud/catalog/verify-backing', '{not-json', {
    'X-Process-Token': explicitVolTok,
    'X-OS-Instance': instId,
  });
  assert.equal(okVol.status, 400, `explicit volume_ids token must pass pre-body gate to 400 parse error: ${okVol.text}`);

  // Unpinned stripped `CloudControl` token (`volumes: false, volume_ids: []`) also passes to `400`.
  const ctrlTok = await insertBrowserCred({ cloud_fs: true, volumes: false, volume_ids: [] });
  const okCtrl = await edgePostRaw(mf, '/api/cloud/catalog/verify-backing', '{not-json', {
    'X-Process-Token': ctrlTok,
    'X-OS-Instance': instId,
  });
  assert.equal(okCtrl.status, 400, `unpinned CloudControl token must pass pre-body gate: ${okCtrl.text}`);

  // Narrow / restricted / malformed / read-only pins MUST fail pre-body with `403` before parsing.
  for (const [label, scope, opts] of [
    ['namespace_id pin', { cloud_fs: true, registry_push: true, volumes: true, volume_ids: ['vol-allowed'], namespace_id: 'ns:acme:default' }, {}],
    ['sysroot_id pin', { cloud_fs: true, registry_push: true, volumes: true, volume_ids: ['vol-allowed'], sysroot_id: 'sr:acme:default:src' }, {}],
    ['volume_pin_restricted', { cloud_fs: true, registry_push: true, volumes: true, volume_ids: ['vol-allowed'] }, { volumePinRestricted: true }],
    ['volumes=false with volume_ids', { cloud_fs: true, registry_push: true, volumes: false, volume_ids: ['vol-allowed'] }, {}],
    ['sysroot_ro', { cloud_fs: true, registry_push: true, volumes: true, volume_ids: ['vol-allowed'], sysroot_ro: true }, {}],
  ]) {
    const tok = await insertBrowserCred(scope, opts);
    const res = await edgePostRaw(mf, '/api/cloud/catalog/verify-backing', '{not-json', {
      'X-Process-Token': tok,
      'X-OS-Instance': instId,
    });
    assert.equal(res.status, 403, `R9-R1 (${label}) must fail pre-body with 403 before JSON parse: ${res.text}`);
  }
});

test('Phase 5 (#136): POST /api/volumes/factory-reset purges wraps, keyrings, snapshots, and pins atomically', async t => {
  const workerName = 'p5-factory-reset-test';
  const mf = new Miniflare(makeWorkerConfig(workerName, {
    extraExports: {
      Machine: { type: 'durable-object', storage: 'sqlite' },
      StorageVolume: { type: 'durable-object', storage: 'sqlite' },
    },
    extraEnv: {
      MACHINE: { type: 'durable-object', worker: workerName, exportName: 'Machine' },
      STORAGE: { type: 'durable-object', worker: workerName, exportName: 'StorageVolume' },
    },
  }));
  t.after(() => mf.dispose());

  const authorityNs = await mf.getDurableObjectNamespace('AUTHORITY');
  const authority = authorityNs.get(authorityNs.idFromName('filesystem'));
  await authority.fetch('https://authority/api/sys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Content-Length': '22' },
    body: '{"calls":["getcreds"]}',
  });
  const authSql = await mf.unsafeGetDurableObjectStorage(workerName, 'OsAuthority', { name: 'filesystem' });
  const now = Math.floor(Date.now() / 1000);
  const expires = now + 600;
  await authSql.exec(
    "INSERT INTO users(id,name,gid,groups,home,locked,salt,hash) VALUES(1001,'alice',1001,'[1001]','/home/alice',0,'','')",
  );
  // Seed org `org:acme` (`org-acme` tenant): uid 0 is `owner` (`volume.admin`), while uid 1001
  // is `member` (`roles/sysroot.writer`, RW volume access without `volume.admin`).
  await seedNamedCloudfsClaim(authSql, {
    members: [[0, 'owner'], [1001, 'member']],
  });

  // Mint credentials properly via POST /api/service-auth so Machine DO registers `service_tokens`.
  const ownerCred = await mintServiceCred(mf, authSql, 0, expires, {
    scope: {
      volumes: true,
      volume_ids: [],
      volumes_ro: false,
      org_id: TEST_ORG_ID,
    },
  });
  const memberCred = await mintServiceCred(mf, authSql, 1001, expires, {
    scope: {
      volumes: true,
      volume_ids: [],
      volumes_ro: false,
      org_id: TEST_ORG_ID,
    },
  });

  const volId = 'vol-var-reset';
  const authHeaders = {
    'X-Process-Token': ownerCred.token,
    'X-OS-Instance': ownerCred.instanceId,
  };
  const memberHeaders = {
    'X-Process-Token': memberCred.token,
    'X-OS-Instance': memberCred.instanceId,
  };

  // Bootstrap StorageVolume DO via FormatVersion RPC and discover exact tenant ID.
  const fmtRes = await edgePostJson(
    mf,
    '/api/volumes/rpc',
    { version: 2, volume: volId, call: { op: 'format_version' } },
    authHeaders,
  );
  assert.equal(fmtRes.status, 200, JSON.stringify(fmtRes));
  const tenant = fmtRes.body?.version?.tenant;
  assert.equal(tenant, `org-${TEST_ORG_SLUG}`);

  // Seed encrypted volume head, wraps, keyring, snapshots, pins, receipt, and pack owner.
  const storageSql = await mf.unsafeGetDurableObjectStorage(workerName, 'StorageVolume', {
    name: `tenant:${tenant}`,
  });
  const rootHex = '11'.repeat(48);
  const linHex = '22'.repeat(16);
  const packHex = '33'.repeat(48);
  const kid1 = 'a'.repeat(96);
  const kid2 = 'b'.repeat(96);
  const granterKid = 'c'.repeat(96);
  await storageSql.exec(
    'INSERT INTO volumes(volume,format_version,incarnation,fence,epoch,root,parent_volume,ephemeral,modified,updated_at) VALUES(?,2,1,1,1,?,NULL,0,1,?)',
    volId, rootHex, now,
  );
  await storageSql.exec(
    "INSERT INTO volume_encryption(volume_id,mode,origin_lineage_id,key_epoch,min_write_epoch,rekey_required,ancestor_lineages_json,wraps_initialized,active_wrap_lineage,active_wrap_epoch) VALUES(?,'encrypted',?,1,1,0,'[]',1,?,1)",
    volId, linHex, linHex,
  );
  await storageSql.exec(
    'INSERT INTO volume_dek_wraps(volume_id,origin_lineage_id,key_epoch,recipient_kid_hex,granter_kid_hex,wrap_json,pending_rotation_handoff) VALUES(?,?,1,?,?,?,0)',
    volId, linHex, kid1, granterKid, '{}',
  );
  await storageSql.exec(
    'INSERT INTO volume_dek_wraps(volume_id,origin_lineage_id,key_epoch,recipient_kid_hex,granter_kid_hex,wrap_json,pending_rotation_handoff) VALUES(?,?,1,?,?,?,0)',
    volId, linHex, kid2, granterKid, '{}',
  );
  await storageSql.exec(
    'INSERT INTO volume_keyrings(volume_id,origin_lineage_id,key_epoch,sealed_keyring) VALUES(?,?,1,?)',
    volId, linHex, 'AAAA',
  );
  await storageSql.exec(
    "INSERT INTO volume_dek_request_receipts(request_id,volume_id,volume_incarnation,origin_lineage_id,key_epoch,recipient_kid_hex,granter_kid_hex,dek_commit_b64,wrap_sha384_hex,status,attempt_seq,installed_at) VALUES('req-p5',?,1,?,1,?,?,?,'','installed',1,?)",
    volId, linHex, kid2, granterKid, 'commit', now,
  );
  await storageSql.exec(
    "INSERT INTO snapshots(volume,name,root,epoch,created_at) VALUES(?,'snap-a',?,1,?)",
    volId, rootHex, now,
  );
  await storageSql.exec(
    "INSERT INTO snapshots(volume,name,root,epoch,created_at) VALUES(?,'snap-b',?,1,?)",
    volId, rootHex, now,
  );
  await storageSql.exec(
    "INSERT INTO ro_pins(pin_id,volume,owner,root,expires) VALUES('pin-1',?,'reader',?,?)",
    volId, rootHex, now + 120,
  );
  await storageSql.exec(
    'INSERT INTO grace_pins(volume,root,expires) VALUES(?,?,?)',
    volId, rootHex, now + 600,
  );
  await storageSql.exec(
    "INSERT INTO packs(pack_id,size,entry_count,status,etag,created_at,retain_until,owner_volume) VALUES(?,64,1,'sealed','e',?,0,?)",
    packHex, now, volId,
  );

  // Wrong confirmation string MUST fail closed with 400 (EINVAL).
  const badConfirm = await edgePostRaw(
    mf,
    '/api/volumes/factory-reset',
    JSON.stringify({ volume_id: volId, tenant, confirm: 'NOPE', force_evict_readers: true }),
    authHeaders,
  );
  assert.equal(badConfirm.status, 400, badConfirm.text);

  // Unauthorized non-admin caller without an active matching KEM wrap MUST fail closed with 403!
  const unauthRes = await edgePostRaw(
    mf,
    '/api/volumes/factory-reset',
    JSON.stringify({ volume_id: volId, tenant, confirm: 'FACTORY-RESET', force_evict_readers: true }),
    memberHeaders,
  );
  assert.equal(unauthRes.status, 403, unauthRes.text);
  const wrapsAfterUnauth = (await storageSql.exec(
    'SELECT count(*) AS n FROM volume_dek_wraps WHERE volume_id = ?',
    volId,
  ))[0].n;
  assert.equal(wrapsAfterUnauth, 2, 'denied factory-reset must leave volume wraps untouched');

  // Active reader pin without force_evict_readers MUST fail with 409 (EBUSY).
  const busyRes = await edgePostRaw(
    mf,
    '/api/volumes/factory-reset',
    JSON.stringify({ volume_id: volId, tenant, confirm: 'FACTORY-RESET', force_evict_readers: false }),
    authHeaders,
  );
  assert.equal(busyRes.status, 409, busyRes.text);

  // Valid factory-reset purges all wraps, keyrings, snapshots, pins, receipts, and clears pack ownership!
  const resetRes = await edgePostJson(
    mf,
    '/api/volumes/factory-reset',
    { volume_id: volId, tenant, confirm: 'FACTORY-RESET', force_evict_readers: true },
    authHeaders,
  );
  assert.equal(resetRes.status, 200, JSON.stringify(resetRes));
  assert.equal(resetRes.body.ok, true);
  assert.equal(resetRes.body.tenant, tenant);
  assert.equal(resetRes.body.volume_id, volId);
  assert.equal(resetRes.body.purged_wraps, 2);
  assert.equal(resetRes.body.purged_snapshots, 2);
  assert.equal(resetRes.body.purged_keyrings, 1);
  assert.ok(Number.isInteger(resetRes.body.new_incarnation) && resetRes.body.new_incarnation >= 2);
  assert.equal(resetRes.body.new_origin_lineage_id, null);

  for (const [table, col] of [
    ['volume_dek_wraps', 'volume_id'],
    ['volume_keyrings', 'volume_id'],
    ['volume_dek_request_receipts', 'volume_id'],
    ['volume_encryption', 'volume_id'],
    ['snapshots', 'volume'],
    ['ro_pins', 'volume'],
    ['grace_pins', 'volume'],
    ['volumes', 'volume'],
  ]) {
    const cnt = (await storageSql.exec(`SELECT count(*) AS n FROM ${table} WHERE ${col} = ?`, volId))[0].n;
    assert.equal(cnt, 0, `expected 0 remaining rows in ${table} after factory-reset`);
  }
  const ownerRow = (await storageSql.exec('SELECT owner_volume FROM packs WHERE pack_id = ?', packHex))[0];
  assert.equal(ownerRow.owner_volume, '');
});

test('Phase 5 (#136): GET /api/cloud/catalog returns feed envelope with OFFLINE_METADATA_TTL_SECS and fails closed (503) on invalid TTL', async t => {
  const mf = new Miniflare(makeWorkerConfig('p5-catalog-feed-ok', {
    extraExports: { Machine: { type: 'durable-object', storage: 'sqlite' } },
    extraEnv: {
      MACHINE: { type: 'durable-object', worker: 'p5-catalog-feed-ok', exportName: 'Machine' },
      OFFLINE_METADATA_TTL_SECS: { type: 'text', value: '7200' },
    },
  }));
  t.after(() => mf.dispose());

  const authorityNs = await mf.getDurableObjectNamespace('AUTHORITY');
  const authority = authorityNs.get(authorityNs.idFromName('filesystem'));
  await authority.fetch('https://authority/api/sys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Content-Length': '22' },
    body: '{"calls":["getcreds"]}',
  });
  const sql = await mf.unsafeGetDurableObjectStorage('p5-catalog-feed-ok', 'OsAuthority', { name: 'filesystem' });
  const now = Math.floor(Date.now() / 1000);
  await seedNamedCloudfsClaim(sql);
  const cred = await mintServiceCred(mf, sql, 0, now + 600, {
    scope: { registry_pull: true, volumes: true },
  });
  const headers = {
    'X-Process-Token': cred.token,
    'X-OS-Instance': cred.instanceId,
  };

  const catRes = await mf.dispatchFetch(`${ORIGIN}/api/cloud/catalog`, { headers });
  assert.equal(catRes.status, 200);
  const catBody = await catRes.json();
  assert.ok(Array.isArray(catBody.items));
  assert.equal(catBody.feed.schema_version, 1);
  assert.equal(catBody.feed.metadata_ttl_secs, 7200);
  assert.equal(catBody.feed.expires_at, catBody.feed.generated_at + 7200);
  assert.equal(catBody.feed.min_release_seq, 0);
  assert.equal(catBody.feed.trust_epoch, 0);
  assert.equal(catBody.feed.trust_sha384, null);

  const orgCatRes = await mf.dispatchFetch(`${ORIGIN}/api/cloud/orgs/${TEST_ORG_SLUG}/catalog`, { headers });
  assert.equal(orgCatRes.status, 200);
  const orgCatBody = await orgCatRes.json();
  assert.ok(Array.isArray(orgCatBody.items));
  assert.equal(orgCatBody.feed.schema_version, 1);
  assert.equal(orgCatBody.feed.metadata_ttl_secs, 7200);

  // Invalid OFFLINE_METADATA_TTL_SECS=0 MUST fail closed with HTTP 503!
  const mfBad = new Miniflare(makeWorkerConfig('p5-catalog-feed-bad-ttl', {
    extraExports: { Machine: { type: 'durable-object', storage: 'sqlite' } },
    extraEnv: {
      MACHINE: { type: 'durable-object', worker: 'p5-catalog-feed-bad-ttl', exportName: 'Machine' },
      OFFLINE_METADATA_TTL_SECS: { type: 'text', value: '0' },
    },
  }));
  t.after(() => mfBad.dispose());

  const badNs = await mfBad.getDurableObjectNamespace('AUTHORITY');
  const badAuth = badNs.get(badNs.idFromName('filesystem'));
  await badAuth.fetch('https://authority/api/sys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Content-Length': '22' },
    body: '{"calls":["getcreds"]}',
  });
  const badSql = await mfBad.unsafeGetDurableObjectStorage('p5-catalog-feed-bad-ttl', 'OsAuthority', { name: 'filesystem' });
  const badCred = await mintServiceCred(mfBad, badSql, 0, now + 600, {
    scope: { registry_pull: true },
  });
  const badRes = await mfBad.dispatchFetch(`${ORIGIN}/api/cloud/catalog`, {
    headers: {
      'X-Process-Token': badCred.token,
      'X-OS-Instance': badCred.instanceId,
    },
  });
  assert.equal(badRes.status, 503, await badRes.text());
});

test('Phase 6 (#137): POST /api/varlink/authorize enforces ML-DSA-87 SA JWT + Cloud IAM RBAC + explicit Deny & GET /api/varlink/openapi returns OpenAPI 3.1.0', async t => {
  const { pqcGenerateSaKeypair, pqcSignSaJwt } = await import('../web/pqc-auth-client.js');

  const workerName = 'p6-varlink-iam-rbac-test';
  const mf = new Miniflare(makeWorkerConfig(workerName, {
    extraExports: { Machine: { type: 'durable-object', storage: 'sqlite' } },
    extraEnv: {
      MACHINE: { type: 'durable-object', worker: workerName, exportName: 'Machine' },
      SA_TOKEN_AUDIENCE: { type: 'text', value: ORIGIN },
    },
  }));
  t.after(() => mf.dispose());

  // 1. GET /api/varlink/openapi returns deterministic OpenAPI 3.1.0 JSON for all 8 io.systemd.* interfaces!
  const openapiRes = await mf.dispatchFetch(`${ORIGIN}/api/varlink/openapi`);
  assert.equal(openapiRes.status, 200);
  const openapi = await openapiRes.json();
  assert.equal(openapi.openapi, '3.1.0');
  for (const expectedPath of [
    '/v1/io.systemd.Manager/RestartUnit',
    '/v1/io.systemd.Boot/GetStatus',
    '/v1/io.systemd.Boot/FactoryReset',
    '/v1/io.systemd.SysUpdate/List',
    '/v1/io.systemd.Sysext/Status',
    '/v1/io.systemd.Confext/Status',
    '/v1/io.systemd.Home/List',
    '/v1/io.systemd.Credentials/HasTpm2',
    '/v1/io.systemd.Repart/List',
    '/v1/org.varlink.service/GetInfo',
  ]) {
    assert.ok(openapi.paths?.[expectedPath]?.post, `missing OpenAPI path ${expectedPath}`);
  }
  assert.equal(
    openapi.paths['/v1/io.systemd.Boot/FactoryReset'].post['x-varlink-authz'].remote.permission,
    'varlink.boot.factory_reset',
  );

  // Filtered interface & unknown interface 404.
  const bootSpecRes = await mf.dispatchFetch(`${ORIGIN}/api/varlink/openapi?interface=io.systemd.Boot`);
  assert.equal(bootSpecRes.status, 200);
  const bootSpec = await bootSpecRes.json();
  assert.ok(bootSpec.paths['/v1/io.systemd.Boot/GetStatus']);
  assert.equal(bootSpec.paths['/v1/io.systemd.Manager/RestartUnit'], undefined);
  const badSpecRes = await mf.dispatchFetch(`${ORIGIN}/api/varlink/openapi?interface=io.systemd.Unknown`);
  assert.equal(badSpecRes.status, 404);

  // 2. Bootstrap primary OsAuthority SQLite schema and seed org:acme, org:other, and ML-DSA-87 Service Accounts.
  const authorityNs = await mf.getDurableObjectNamespace('AUTHORITY');
  const authority = authorityNs.get(authorityNs.idFromName('filesystem'));
  await authority.fetch('https://authority/api/sys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Content-Length': '22' },
    body: '{"calls":["getcreds"]}',
  });
  const sql = await mf.unsafeGetDurableObjectStorage(workerName, 'OsAuthority', { name: 'filesystem' });
  const now = Math.floor(Date.now() / 1000);
  await seedNamedCloudfsClaim(sql, { orgSlug: 'acme', srSlug: 'shared' });
  await seedNamedCloudfsClaim(sql, { orgSlug: 'other', srSlug: 'other-sr' });

  async function seedSa(orgSlug, saSlug, posixUid, role) {
    const orgId = `org:${orgSlug}`;
    const saId = `sa:${orgSlug}:${saSlug}`;
    const saEmail = `${saSlug}@${orgSlug}.sa.os`;
    const principal = `serviceAccount:${orgSlug}:${saSlug}`;
    const kp = await pqcGenerateSaKeypair();
    await sql.exec(
      `INSERT INTO service_accounts(id, org_id, slug, display_name, description, posix_uid, disabled, created_by, created_at)
       VALUES(?, ?, ?, ?, '', ?, 0, 0, ?)`,
      saId, orgId, saSlug, saSlug, posixUid, now,
    );
    await sql.exec(
      `INSERT INTO service_account_keys(kid, sa_id, org_id, algorithm, public_jwk, kem_public_key_b64, label, created_by, created_at, expires_at, revoked)
       VALUES(?, ?, ?, 'ML-DSA-87', ?, ?, 'p6-test', 0, ?, NULL, 0)`,
      kp.kid, saId, orgId, JSON.stringify(kp.public_jwk), kp.kem_public_key_b64 || '', now,
    );
    if (role) {
      await sql.exec(
        `INSERT INTO iam_bindings(id, org_id, resource_id, role, principal, condition_json, created_by, created_at)
         VALUES(?, ?, ?, ?, ?, NULL, 0, ?)`,
        `bind-${orgSlug}-${saSlug}`, orgId, orgId, role, principal, now,
      );
    }
    return { orgId, saId, saEmail, principal, kp };
  }

  const ownerSa = await seedSa('acme', 'owner-bot', 200101, 'roles/owner');
  const operatorSa = await seedSa('acme', 'op-bot', 200102, 'roles/cluster.operator');
  const viewerSa = await seedSa('acme', 'view-bot', 200103, 'roles/sysroot.reader');
  const otherOrgSa = await seedSa('other', 'other-owner', 200104, 'roles/owner');

  const signFor = (sa, overrides = {}) => pqcSignSaJwt(sa.kp.private_jwk, {
    iss: sa.saEmail,
    sub: sa.saEmail,
    aud: ORIGIN,
    iat: now,
    exp: now + 300,
    jti: `jti-${randomUUID()}`,
    ...overrides,
  });

  const ownerJwt = await signFor(ownerSa);
  const opJwt = await signFor(operatorSa);
  const viewerJwt = await signFor(viewerSa);
  const otherOrgJwt = await signFor(otherOrgSa);

  // 3. Owner allowed on io.systemd.Boot.FactoryReset (tested via Authorization: Bearer header!).
  const ownerReset = await edgePostJson(
    mf,
    '/api/varlink/authorize',
    { org_id: 'org:acme', method: 'io.systemd.Boot.FactoryReset', target: 'var', host: 'browser-1' },
    { Authorization: `Bearer ${ownerJwt}` },
  );
  assert.equal(ownerReset.status, 200, JSON.stringify(ownerReset));
  assert.equal(ownerReset.body.allowed, true);
  assert.equal(ownerReset.body.principal, ownerSa.principal);
  assert.equal(ownerReset.body.permission, 'varlink.boot.factory_reset');
  assert.equal(ownerReset.body.target, 'browser-1');

  // 4. Operator allowed on io.systemd.Manager.RestartUnit, denied 403 on io.systemd.Boot.FactoryReset.
  const opRestart = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: opJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Manager.RestartUnit',
    target: 'nginx.service',
    host: 'browser-1',
  });
  assert.equal(opRestart.status, 200, JSON.stringify(opRestart));
  assert.equal(opRestart.body.allowed, true);
  assert.equal(opRestart.body.permission, 'varlink.manager.manage');
  assert.equal(opRestart.body.target, 'nginx.service');

  const opReset = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: opJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Boot.FactoryReset',
    host: 'browser-1',
  });
  assert.equal(opReset.status, 403, JSON.stringify(opReset));
  assert.equal(opReset.body.allowed, false);
  assert.equal(opReset.body.error, 'org.varlink.service.PermissionDenied');

  // 5. Viewer allowed on io.systemd.Boot.GetStatus, denied 403 on mutating methods.
  const viewerRead = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: viewerJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Boot.GetStatus',
    host: 'browser-1',
  });
  assert.equal(viewerRead.status, 200, JSON.stringify(viewerRead));
  assert.equal(viewerRead.body.allowed, true);
  assert.equal(viewerRead.body.permission, 'varlink.boot.read');

  const viewerMutate = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: viewerJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Manager.RestartUnit',
    target: 'nginx.service',
  });
  assert.equal(viewerMutate.status, 403, JSON.stringify(viewerMutate));
  assert.equal(viewerMutate.body.allowed, false);
  assert.equal(viewerMutate.body.error, 'org.varlink.service.PermissionDenied');

  // 6. Cross-org isolation: org:other owner MUST be denied 403 on org:acme!
  const crossOrg = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: otherOrgJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Boot.GetStatus',
  });
  assert.equal(crossOrg.status, 403, JSON.stringify(crossOrg));
  assert.equal(crossOrg.body.allowed, false);
  assert.equal(crossOrg.body.error, 'org.varlink.service.PermissionDenied');

  // 7. Unknown method fails closed with 403!
  const unknownMethod = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: ownerJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Boot.UnknownBackdoor',
  });
  assert.equal(unknownMethod.status, 403, JSON.stringify(unknownMethod));
  assert.equal(unknownMethod.body.error, 'org.varlink.service.PermissionDenied');

  // 8. Explicit IAM Deny overrides Owner Allow!
  await sql.exec(
    `INSERT INTO iam_deny_policies(id, org_id, resource_id, display_name, rules_json, created_by, created_at)
     VALUES('deny-p6-reset', 'org:acme', 'org:acme', 'Deny FactoryReset', ?, 0, ?)`,
    JSON.stringify([{
      denied_principals: [ownerSa.principal],
      denied_permissions: ['varlink.boot.factory_reset'],
    }]),
    now,
  );
  const deniedOwnerReset = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: ownerJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Boot.FactoryReset',
    target: 'var',
  });
  assert.equal(deniedOwnerReset.status, 403, JSON.stringify(deniedOwnerReset));
  assert.equal(deniedOwnerReset.body.allowed, false);
  assert.equal(deniedOwnerReset.body.error, 'org.varlink.service.PermissionDenied');

  // 9. Tampered & expired JWTs MUST fail with HTTP 401!
  const tamperedJwt = ownerJwt.slice(0, -1) + (ownerJwt.endsWith('A') ? 'B' : 'A');
  const tamperedRes = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: tamperedJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Boot.GetStatus',
  });
  assert.equal(tamperedRes.status, 401, JSON.stringify(tamperedRes));
  assert.equal(tamperedRes.body.allowed, false);

  const expiredJwt = await signFor(ownerSa, { iat: now - 400, exp: now - 120 });
  const expiredRes = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: expiredJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Boot.GetStatus',
  });
  assert.equal(expiredRes.status, 401, JSON.stringify(expiredRes));
  assert.equal(expiredRes.body.allowed, false);

  // 10. B1 regression: explicit `parameters` object MUST NEVER synthesize missing/null target param
  //     from `target` (400 InvalidParameter), preventing varlink_targets bypass on optional-target methods.
  const unitScopedJwt = await signFor(ownerSa, {
    varlink_targets: { units: ['app.service'] },
  });
  const synthAttempt = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: unitScopedJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Credentials.Decrypt',
    parameters: { ciphertext_b64: 'AAAA' },
    target: 'app.service',
    host: 'browser-1',
  });
  assert.equal(synthAttempt.status, 400, JSON.stringify(synthAttempt));
  assert.equal(synthAttempt.body.allowed, false);
  assert.equal(synthAttempt.body.error, 'org.varlink.service.InvalidParameter');
  assert.equal(synthAttempt.body.parameters?.parameter, 'unit');

  const omittedUnitAttempt = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: unitScopedJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Credentials.Decrypt',
    parameters: { ciphertext_b64: 'AAAA' },
    host: 'app.service',
  });
  assert.equal(omittedUnitAttempt.status, 403, JSON.stringify(omittedUnitAttempt));
  assert.equal(omittedUnitAttempt.body.allowed, false);
  assert.equal(omittedUnitAttempt.body.error, 'org.varlink.service.PermissionDenied');

  const matchingUnitRes = await edgePostJson(mf, '/api/varlink/authorize', {
    bearer_jwt: unitScopedJwt,
    org_id: 'org:acme',
    method: 'io.systemd.Credentials.Decrypt',
    parameters: { ciphertext_b64: 'AAAA', unit: 'app.service' },
    target: 'app.service',
    host: 'browser-1',
  });
  assert.equal(matchingUnitRes.status, 200, JSON.stringify(matchingUnitRes));
  assert.equal(matchingUnitRes.body.allowed, true);
  assert.equal(matchingUnitRes.body.target, 'app.service');
});
