
import { strict as assert } from 'node:assert';
import { timingSafeEqual } from 'node:crypto';
import test from 'node:test';
import { MountRelay, mountRoute } from './mount-relay.js';

// workerd extends SubtleCrypto with this primitive.
crypto.subtle.timingSafeEqual ??= timingSafeEqual;

function storage() {
  const records = new Map();
  return {
    get: async key => structuredClone(records.get(key)),
    put: async (key, value) => records.set(key, structuredClone(value)),
    setAlarm: async () => {},
  };
}
function request(path, args, uid = 7) {
  return new Request('https://mount/api/mounts/' + path, {
    method: 'POST', body: JSON.stringify(args),
    headers: { 'X-OS-Mount-Identity': JSON.stringify({ id: uid, read_only: false }) },
  });
}

test('publish recovers a lost configure response and only prunes authoritative inactivity', async () => {
  const peer = new MountRelay({ storage: storage() }, {});
  const account = new MountRelay({ storage: storage() }, {});
  let interrupted = true;
  let status;
  account.relay = () => ({
    fetch: async req => {
      if (typeof req === 'string' && status) return status.clone();
      const response = await peer.fetch(new Request(req));
      if (interrupted) { interrupted = false; throw Error('lost response'); }
      return response;
    },
  });
  const id = crypto.randomUUID();
  const args = { op_id: id, name: 'share', seconds: 60, write: true, execute: false, password: 'secret' };
  assert.equal((await account.fetch(request('publish', args))).ok, false);
  assert.equal((await peer.state.storage.get('export')).id, id);
  status = Response.json({ active: false }, { status: 503 });
  const published = await (await account.fetch(request('publish', args))).json();
  assert.equal(published.id, id);
  const replay = await (await account.fetch(request('publish', args))).json();
  assert.equal(replay.id, id);
  assert.equal(replay.expires, published.expires);
  const list = async () => (await (await account.fetch(request('list', {}))).json()).exports;
  assert.equal((await list()).length, 1);
  status = Response.json({});
  assert.equal((await list()).length, 1);
  const other = { ...await peer.state.storage.get('export'), owner: { id: 8 } };
  assert.equal((await peer.fetch(new Request('https://mount/internal/configure', {method:'POST',body:JSON.stringify(other)}))).ok, false);
  peer.listener = { send() {} };
  const connect = async password => peer.fetch(request('connect/' + id, { password, write: false, execute: false }, 8));
  for (const password of ['', 'wrong']) assert.equal((await (await connect(password)).json()).errno, 'EACCES');
  const connected = await (await connect('secret')).json();
  assert.ok(connected.ticket);
  peer.closeSession(connected.session, 'done');
  status = Response.json({ active: false });
  assert.deepEqual(await list(), []);
});

test('mount edge requires a verified identity and honors forced read-only', async () => {
  const owner = 'https://mount';
  let seen;
  const env = { AUTHORITY: { idFromName: name => name, get: () => ({ fetch: async req => {
    seen = req.headers.get('X-Process-Token');
    return Response.json({ uid: 7, ns: 'session.s', principal_id: 'a'.repeat(64), read_only: true });
  } }) } };
  const r = new Request(owner + '/api/mounts/publish', {method:'POST',headers:{ Origin: owner, 'X-Process-Token':'token', 'X-OS-Instance':'inst' }});
  assert.equal((await mountRoute(r,env)).status,403);
  assert.equal(seen,'token');
});


test('global mounts require a human session and distinguish principals with the same uid', async () => {
  const origin = 'https://mount';
  const a = 'a'.repeat(64), b = 'b'.repeat(64);
  let identity, name, forwarded;
  const env = {
    AUTHORITY: { idFromName: x => x, get: () => ({ fetch: () => Response.json(identity) }) },
    MOUNTS: { idFromName: x => x, get: x => ({ fetch: req => {
      name = x;
      forwarded = JSON.parse(req.headers.get('X-OS-Mount-Identity'));
      return Response.json({});
    } }) },
  };
  const list = () => mountRoute(new Request(origin + '/api/mounts/list', {
    method: 'POST', headers: { Origin: origin, 'X-Process-Token': 'token', 'X-OS-Instance': 'inst' }, body: '{}',
  }), env);
  for (const ns of ['sa.default', 'node.enrolled', 'bootstrap']) {
    identity = { uid: 7, ns, principal_id: a, read_only: false };
    assert.equal((await list()).status, 403);
  }
  for (const principal_id of [a, b]) {
    identity = { uid: 7, ns: 'session.s', principal_id, read_only: false };
    assert.equal((await list()).status, 200);
    assert.equal(name, `account:7:${principal_id}`);
    assert.equal(forwarded.principal_id, principal_id);
  }
  const peer = new MountRelay({ storage: storage() }, {});
  const id = crypto.randomUUID();
  await peer.state.storage.put('export', { version: 3, id, owner: { id: 7, principal_id: a }, expires: Date.now() + 60000 });
  const revoke = request('revoke/' + id, {});
  revoke.headers.set('X-OS-Mount-Identity', JSON.stringify({ id: 7, principal_id: b }));
  assert.equal((await peer.fetch(revoke)).status, 403);
});
