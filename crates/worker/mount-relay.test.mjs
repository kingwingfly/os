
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
  let listenerEvent = null;
  peer.listener = { send(msg) { listenerEvent = JSON.parse(msg); } };
  const connect = async password => peer.fetch(request('connect/' + id, { password, write: false, execute: false }, 8));
  for (const password of ['', 'wrong']) assert.equal((await (await connect(password)).json()).errno, 'EACCES');
  const connected = await (await connect('secret')).json();
  assert.ok(connected.ticket);
  assert.ok(listenerEvent?.admission);
  assert.equal(peer.sessions.get(connected.session).admission.length, 96);
  // SHA-384 admission ticket verification: wrong ticket rejected, exact admission accepted once.
  assert.equal((await peer.fetch(request(`admit/${id}/${connected.session}`, { ticket: 'wrong' }, 7))).status, 403);
  const admitted = await peer.fetch(request(`admit/${id}/${connected.session}`, { ticket: listenerEvent.admission }, 7));
  assert.equal(admitted.status, 200);
  assert.equal((await admitted.json()).session, connected.session);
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
  // `auth::token_hash` produces 64-char unpadded base64url SHA-384 digests.
  const b64urlHash = 'ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP_W-2AhgcroefMI1i67KE0yCWn';
  identity = { uid: 7, ns: 'session.s', principal_id: a, cred_hash: b64urlHash, instance_id: 'inst-1', read_only: false };
  assert.equal((await list()).status, 200);
  assert.equal(forwarded.cred_hash, b64urlHash);
  // Legacy 43-char SHA-256 base64url digests and invalid hashes must be rejected.
  const legacySha256Hash = 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U-_';
  identity = { uid: 7, ns: 'session.s', principal_id: a, cred_hash: legacySha256Hash, instance_id: 'inst-1', read_only: false };
  assert.equal((await list()).status, 403);
  identity = { uid: 7, ns: 'session.s', principal_id: a, cred_hash: 'not-a-valid-hash', instance_id: 'inst-1', read_only: false };
  assert.equal((await list()).status, 403);
  const peer = new MountRelay({ storage: storage() }, {});
  const id = crypto.randomUUID();
  await peer.state.storage.put('export', { version: 3, id, owner: { id: 7, principal_id: a }, expires: Date.now() + 60000 });
  const revoke = request('revoke/' + id, {});
  revoke.headers.set('X-OS-Mount-Identity', JSON.stringify({ id: 7, principal_id: b }));
  assert.equal((await peer.fetch(revoke)).status, 403);
});

test('mount relay clamps deadlines to credential expiry and closes sessions on live revocation', async () => {
  const revokedHashes = new Set();
  const env = {
    AUTHORITY: {
      idFromName: x => x,
      get: () => ({
        fetch: async req => {
          const body = await req.json();
          const revoked = body.items.filter(i => revokedHashes.has(i.cred_hash)).map(i => i.cred_hash);
          return Response.json({ revoked });
        },
      }),
    },
  };
  const ownerHash = '1'.repeat(64), peerHash = '2'.repeat(64);
  const nowSec = Math.floor(Date.now() / 1000);
  const owner = { id: 7, principal_id: 'a'.repeat(64), ns: 'session.o', cred_hash: ownerHash, instance_id: 'i1', expires_at: nowSec + 10, read_only: false };
  const target = { id: 8, principal_id: 'b'.repeat(64), ns: 'session.p', cred_hash: peerHash, instance_id: 'i2', expires_at: nowSec + 5, read_only: false };
  const exportDo = new MountRelay({ storage: storage() }, env);
  const accountDo = new MountRelay({ storage: storage() }, env);
  accountDo.relay = () => exportDo;
  const exportId = crypto.randomUUID();
  const pubReq = new Request('https://mount/api/mounts/publish', {
    method: 'POST',
    headers: { 'X-OS-Mount-Identity': JSON.stringify(owner) },
    body: JSON.stringify({ op_id: exportId, name: 'share', seconds: 3600, write: false, execute: false, password: '' }),
  });
  const pub = await (await accountDo.fetch(pubReq)).json();
  // Export expiry must be clamped to owner's credential expiry (+10s), NOT 3600s!
  assert.ok(pub.expires <= owner.expires_at * 1000);

  exportDo.listener = { send() {}, close() {} };
  const connReq = new Request('https://mount/api/mounts/connect/' + exportId, {
    method: 'POST',
    headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
    body: JSON.stringify({ password: '', write: false, execute: false }),
  });
  const conn = await (await exportDo.fetch(connReq)).json();
  // Session expiry must be clamped to peer's earlier credential expiry (+5s)!
  assert.ok(conn.expires <= target.expires_at * 1000);

  // Attach mock sockets and verify live revocation closes the session immediately on revalidation.
  const closedEvents = [];
  const state = exportDo.sessions.get(conn.session);
  state.sockets.set('owner', { send(m) { closedEvents.push(['owner', m]); }, close() {} });
  state.sockets.set('target', { send(m) { closedEvents.push(['target', m]); }, close() {} });
  revokedHashes.add(peerHash);
  const grant = await exportDo.state.storage.get('export');
  assert.equal(await exportDo.revalidateSession(grant, conn.session, true), false);
  assert.equal(exportDo.sessions.has(conn.session), false);
  assert.ok(closedEvents.some(([, m]) => JSON.parse(m).errno === 'EACCES'));
});

function createMockSocket() {
  const listeners = new Map();
  return {
    sent: [],
    closed: false,
    accepted: false,
    accept() { this.accepted = true; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    emit(type, event) {
      for (const fn of listeners.get(type) ?? []) fn(event);
    },
    send(data) { this.sent.push(data); },
    close(code, reason) { this.closed = { code, reason }; },
  };
}

async function withMockWorkerdSockets(fn) {
  const OrigPair = globalThis.WebSocketPair;
  const OrigResponse = globalThis.Response;
  const pairs = [];
  globalThis.WebSocketPair = class {
    constructor() {
      const client = createMockSocket();
      const server = createMockSocket();
      pairs.push({ client, server });
      return { 0: client, 1: server };
    }
  };
  globalThis.Response = class extends OrigResponse {
    constructor(body, init) {
      if (init?.status === 101 && init?.webSocket) {
        super(null, { status: 200 });
        this.wsStatus = 101;
        this.webSocket = init.webSocket;
        return;
      }
      super(body, init);
    }
  };
  try {
    return await fn(pairs);
  } finally {
    globalThis.WebSocketPair = OrigPair;
    globalThis.Response = OrigResponse;
  }
}

async function flushMicrotasks(turns = 10) {
  for (let i = 0; i < turns; i++) await Promise.resolve();
}

test('socket message handling serializes frames and coalesces revalidation without leapfrogging revocation', async () => {
  await withMockWorkerdSockets(async pairs => {
    let checkCalls = 0;
    let deferred = null;
    const makeDeferred = () => {
      let resolve;
      const promise = new Promise(r => { resolve = r; });
      return { promise, resolve };
    };
    const env = {
      AUTHORITY: {
        idFromName: x => x,
        get: () => ({
          fetch: async () => {
            checkCalls++;
            const d = deferred;
            const revoked = d ? await d.promise : [];
            return Response.json({ revoked });
          },
        }),
      },
    };
    const ownerHash = '1'.repeat(64), peerHash = '2'.repeat(64);
    const nowSec = Math.floor(Date.now() / 1000);
    const owner = { id: 7, principal_id: 'a'.repeat(64), ns: 'session.o', cred_hash: ownerHash, instance_id: 'i1', expires_at: nowSec + 300, read_only: false };
    const target = { id: 8, principal_id: 'b'.repeat(64), ns: 'session.p', cred_hash: peerHash, instance_id: 'i2', expires_at: nowSec + 300, read_only: false };
    const exportDo = new MountRelay({ storage: storage() }, env);
    const exportId = crypto.randomUUID();
    const grant = { version: 3, id: exportId, owner, name: 'share', write: true, execute: false, expires: Date.now() + 300_000, password: false };
    await exportDo.state.storage.put('export', grant);
    exportDo.listener = { send() {}, close() {} };

    const connReq = new Request('https://mount/api/mounts/connect/' + exportId, {
      method: 'POST',
      headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
      body: JSON.stringify({ password: '', write: false, execute: false }),
    });
    const conn = await (await exportDo.fetch(connReq)).json();
    const session = conn.session;

    // Open owner & target sockets through the real socket() handler.
    exportDo.socket(grant, session, 'owner', null);
    exportDo.socket(grant, session, 'target', null);
    const ownerServer = pairs[0].server;
    const targetServer = pairs[1].server;
    // Clear initial ready/peer handshake messages.
    ownerServer.sent.length = 0;
    targetServer.sent.length = 0;

    // 1. Trigger revalidation RTT: backdate lastCheck and send two target frames + one owner frame while check is pending.
    const state = exportDo.sessions.get(session);
    state.lastCheck = 0;
    checkCalls = 0;
    deferred = makeDeferred();

    const frame1 = JSON.stringify({ type: 'request', seq: 1 });
    const frame2 = JSON.stringify({ type: 'request', seq: 2 });
    const reply1 = JSON.stringify({ type: 'reply', seq: 10 });
    targetServer.emit('message', { data: frame1 });
    targetServer.emit('message', { data: frame2 });
    ownerServer.emit('message', { data: reply1 });
    await flushMicrotasks();

    // While /internal/relay-check is still in flight:
    // - ZERO frames may be forwarded (Frame 2 must NOT leapfrog Frame 1!)
    // - Only ONE coalesced /internal/relay-check call was made
    // - state.lastCheck has NOT been prematurely updated
    assert.equal(ownerServer.sent.length, 0);
    assert.equal(targetServer.sent.length, 0);
    assert.equal(checkCalls, 1);
    assert.equal(state.lastCheck, 0);

    // Complete check as valid: frames MUST arrive in exact FIFO order and lastCheck updates.
    deferred.resolve([]);
    await flushMicrotasks();
    assert.deepEqual(ownerServer.sent, [frame1, frame2]);
    assert.deepEqual(targetServer.sent, [reply1]);
    assert.ok(state.lastCheck > 0);
    assert.equal(checkCalls, 1);

    // 2. Now simulate revocation during RTT: Frame 2 MUST NOT bypass revocation while Frame 1 awaits check!
    ownerServer.sent.length = 0;
    targetServer.sent.length = 0;
    state.lastCheck = 0;
    checkCalls = 0;
    deferred = makeDeferred();

    const revokedFrame1 = JSON.stringify({ type: 'request', seq: 3 });
    const revokedFrame2 = JSON.stringify({ type: 'request', seq: 4 });
    targetServer.emit('message', { data: revokedFrame1 });
    targetServer.emit('message', { data: revokedFrame2 });
    await flushMicrotasks();
    assert.equal(ownerServer.sent.length, 0);
    assert.equal(checkCalls, 1);

    deferred.resolve([peerHash]);
    await flushMicrotasks();
    // Neither frame was forwarded; only the closed(EACCES) control frame was sent.
    assert.equal(exportDo.sessions.has(session), false);
    const forwardedRequests = ownerServer.sent.filter(m => JSON.parse(m).type === 'request');
    assert.deepEqual(forwardedRequests, []);
    assert.ok(ownerServer.sent.some(m => JSON.parse(m).type === 'closed' && JSON.parse(m).errno === 'EACCES'));
  });
});

test('alarm revalidation coalesces with incoming socket frames and blocks revoked delivery', async () => {
  await withMockWorkerdSockets(async pairs => {
    let checkCalls = 0;
    let resolveCheck;
    let checkPromise = null;
    const env = {
      AUTHORITY: {
        idFromName: x => x,
        get: () => ({
          fetch: async () => {
            checkCalls++;
            const revoked = checkPromise ? await checkPromise : [];
            return Response.json({ revoked });
          },
        }),
      },
    };
    const ownerHash = '3'.repeat(64), peerHash = '4'.repeat(64);
    const nowSec = Math.floor(Date.now() / 1000);
    const owner = { id: 7, principal_id: 'c'.repeat(64), ns: 'session.o', cred_hash: ownerHash, instance_id: 'i1', expires_at: nowSec + 300, read_only: false };
    const target = { id: 8, principal_id: 'd'.repeat(64), ns: 'session.p', cred_hash: peerHash, instance_id: 'i2', expires_at: nowSec + 300, read_only: false };
    const exportDo = new MountRelay({ storage: storage() }, env);
    const exportId = crypto.randomUUID();
    const grant = { version: 3, id: exportId, owner, name: 'share', write: true, execute: false, expires: Date.now() + 300_000, password: false };
    await exportDo.state.storage.put('export', grant);
    exportDo.listener = { send() {}, close() {} };

    const connReq = new Request('https://mount/api/mounts/connect/' + exportId, {
      method: 'POST',
      headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
      body: JSON.stringify({ password: '', write: false, execute: false }),
    });
    const conn = await (await exportDo.fetch(connReq)).json();
    exportDo.socket(grant, conn.session, 'owner', null);
    exportDo.socket(grant, conn.session, 'target', null);
    const ownerServer = pairs[0].server;
    const targetServer = pairs[1].server;
    ownerServer.sent.length = 0;
    targetServer.sent.length = 0;

    // Kick off alarm() forced revalidation while holding the authority RPC.
    checkCalls = 0;
    checkPromise = new Promise(r => { resolveCheck = r; });
    const alarmDone = exportDo.alarm();
    await flushMicrotasks();
    assert.equal(checkCalls, 1);

    // A target frame arrives during alarm() RTT — must coalesce onto state.revalidating, NOT skip!
    targetServer.emit('message', { data: JSON.stringify({ type: 'request', seq: 99 }) });
    await flushMicrotasks();
    assert.equal(checkCalls, 1);
    assert.equal(ownerServer.sent.length, 0);

    resolveCheck([ownerHash]);
    await alarmDone;
    await flushMicrotasks();
    assert.equal(exportDo.sessions.has(conn.session), false);
    assert.equal(ownerServer.sent.filter(m => JSON.parse(m).type === 'request').length, 0);
  });
});
