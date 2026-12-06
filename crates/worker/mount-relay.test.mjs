import { strict as assert } from 'node:assert';
import { timingSafeEqual } from 'node:crypto';
import test from 'node:test';
import { MAX_RELAY_FRAME_BYTES, MountRelay, mountRoute } from './mount-relay.js';

// workerd extends SubtleCrypto with this primitive.
crypto.subtle.timingSafeEqual ??= timingSafeEqual;

function randomSaltB64Url() {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
}

function storage() {
  const records = new Map();
  return {
    records,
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

test('publish recovers a lost configure response, stores only public export_salt, and rejects passwords', async () => {
  const peerStore = storage();
  const accountStore = storage();
  const peer = new MountRelay({ storage: peerStore }, {});
  const account = new MountRelay({ storage: accountStore }, {});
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
  const exportSalt = randomSaltB64Url();

  // Relay MUST reject any password field on publish.
  const badPw = await account.fetch(request('publish', {
    op_id: id, name: 'share', seconds: 60, write: true, execute: false, password: 'secret',
  }));
  assert.equal(badPw.status, 403);
  assert.equal((await badPw.json()).errno, 'EINVAL');

  // Password-protected publish without valid 32-byte canonical base64url salt is rejected.
  for (const badSalt of [undefined, '', 'short', 'A'.repeat(42) + 'B', exportSalt + '=']) {
    const r = await account.fetch(request('publish', {
      op_id: id, name: 'share', seconds: 60, write: true, execute: false,
      password_protected: true, export_salt: badSalt,
    }));
    assert.equal(r.status, 403);
    assert.equal((await r.json()).errno, 'EINVAL');
  }
  // Unprotected publish MUST reject stray export_salt.
  const straySalt = await account.fetch(request('publish', {
    op_id: id, name: 'share', seconds: 60, write: true, execute: false,
    password_protected: false, export_salt: exportSalt,
  }));
  assert.equal(straySalt.status, 403);
  assert.equal((await straySalt.json()).errno, 'EINVAL');

  const args = {
    op_id: id, name: 'share', seconds: 60, write: true, execute: false,
    password_protected: true, export_salt: exportSalt,
  };
  assert.equal((await account.fetch(request('publish', args))).ok, false);
  const stored = await peer.state.storage.get('export');
  assert.equal(stored.id, id);
  assert.equal(stored.password_protected, true);
  assert.equal(stored.export_salt, exportSalt);
  assert.equal(Object.hasOwn(stored, 'password'), false);
  assert.equal(Object.hasOwn(stored, 'verifier'), false);

  status = Response.json({ active: false }, { status: 503 });
  const published = await (await account.fetch(request('publish', args))).json();
  assert.equal(published.id, id);
  assert.equal(published.password_protected, true);
  assert.equal(published.export_salt, exportSalt);
  const replay = await (await account.fetch(request('publish', args))).json();
  assert.equal(replay.id, id);
  assert.equal(replay.expires, published.expires);
  const list = async () => (await (await account.fetch(request('list', {}))).json()).exports;
  assert.equal((await list()).length, 1);
  status = Response.json({});
  assert.equal((await list()).length, 1);
  const other = { ...await peer.state.storage.get('export'), owner: { id: 8 } };
  assert.equal((await peer.fetch(new Request('https://mount/internal/configure', { method: 'POST', body: JSON.stringify(other) }))).ok, false);
  // /internal/configure also refuses password or verifier properties.
  const withVerifier = { ...await peer.state.storage.get('export'), verifier: { salt: 'x', hash: 'y' } };
  assert.equal((await peer.fetch(new Request('https://mount/internal/configure', { method: 'POST', body: JSON.stringify(withVerifier) }))).ok, false);

  let listenerEvent = null;
  peer.listener = { send(msg) { listenerEvent = JSON.parse(msg); } };

  // Relay MUST reject any password field on connect (even empty string).
  for (const pw of ['', 'wrong', 'secret']) {
    const resp = await peer.fetch(request('connect/' + id, { password: pw, write: false, execute: false }, 8));
    assert.equal(resp.status, 403);
    assert.equal((await resp.json()).errno, 'EINVAL');
  }

  // Connect without password returns public export_salt + fresh 32-byte relay_session_nonce to both peers.
  const connected = await (await peer.fetch(request('connect/' + id, { write: false, execute: false }, 8))).json();
  assert.ok(connected.ticket);
  assert.equal(connected.password_protected, true);
  assert.equal(connected.export_salt, exportSalt);
  assert.equal(Buffer.from(connected.relay_session_nonce, 'base64url').length, 32);
  assert.equal(listenerEvent?.relay_session_nonce, connected.relay_session_nonce);
  assert.equal(listenerEvent?.exporter_id, connected.exporter_id);
  assert.equal(listenerEvent?.mounter_id, connected.mounter_id);
  assert.equal(listenerEvent?.password_protected, true);
  assert.equal(listenerEvent?.export_salt, exportSalt);
  assert.ok(listenerEvent?.admission);
  assert.equal(peer.sessions.get(connected.session).admission.length, 96);

  // Second connect yields a distinct fresh 32-byte relay_session_nonce.
  const connected2 = await (await peer.fetch(request('connect/' + id, { write: false, execute: false }, 8))).json();
  assert.notEqual(connected2.relay_session_nonce, connected.relay_session_nonce);
  peer.closeSession(connected2.session, 'done');

  // SHA-384 admission ticket verification: wrong ticket rejected, exact admission accepted once.
  assert.equal((await peer.fetch(request(`admit/${id}/${connected.session}`, { ticket: 'wrong' }, 7))).status, 403);
  const admitted = await peer.fetch(request(`admit/${id}/${connected.session}`, { ticket: listenerEvent.admission }, 7));
  // Note: listenerEvent was overwritten by connected2 above; re-test with a fresh session.
  assert.equal(admitted.status, 403);
  const connected3 = await (await peer.fetch(request('connect/' + id, { write: false, execute: false }, 8))).json();
  const admitted3 = await peer.fetch(request(`admit/${id}/${connected3.session}`, { ticket: listenerEvent.admission }, 7));
  assert.equal(admitted3.status, 200);
  const claim = await admitted3.json();
  assert.equal(claim.session, connected3.session);
  assert.equal(claim.password_auth, true);
  // Claim keeps the exact 8 fields expected by export_bridge::RelayClaim (deny_unknown_fields).
  assert.deepEqual(Object.keys(claim).sort(), [
    'expires_at', 'export_id', 'password_auth', 'peer_identity', 'publisher_account', 'rule', 'session', 'transport',
  ]);
  // Admission ticket is single-use.
  assert.equal((await peer.fetch(request(`admit/${id}/${connected3.session}`, { ticket: listenerEvent.admission }, 7))).status, 403);

  peer.closeSession(connected.session, 'done');
  peer.closeSession(connected3.session, 'done');
  status = Response.json({ active: false });
  assert.deepEqual(await list(), []);
});

test('legacy stored password-verified export fails closed with ESTALE', async () => {
  const peer = new MountRelay({ storage: storage() }, {});
  const id = crypto.randomUUID();
  await peer.state.storage.put('export', {
    version: 3, id, owner: { id: 7, read_only: false }, name: 'legacy',
    write: false, execute: false, expires: Date.now() + 60_000, password: true,
    verifier: { salt: 'dead', hash: 'beef' },
  });
  peer.listener = { send() {}, close() {} };
  const resp = await peer.fetch(request('connect/' + id, { write: false, execute: false }, 8));
  assert.equal(resp.status, 403);
  assert.equal((await resp.json()).errno, 'ESTALE');
});

test('mount edge requires a verified identity and honors forced read-only', async () => {
  const owner = 'https://mount';
  let seen;
  const env = { AUTHORITY: { idFromName: name => name, get: () => ({ fetch: async req => {
    seen = req.headers.get('X-Process-Token');
    return Response.json({ uid: 7, ns: 'session.s', principal_id: 'a'.repeat(64), read_only: true });
  } }) } };
  const r = new Request(owner + '/api/mounts/publish', { method: 'POST', headers: { Origin: owner, 'X-Process-Token': 'token', 'X-OS-Instance': 'inst' } });
  assert.equal((await mountRoute(r, env)).status, 403);
  assert.equal(seen, 'token');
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
    body: JSON.stringify({ op_id: exportId, name: 'share', seconds: 3600, write: false, execute: false, password_protected: false }),
  });
  const pub = await (await accountDo.fetch(pubReq)).json();
  // Export expiry must be clamped to owner's credential expiry (+10s), NOT 3600s!
  assert.ok(pub.expires <= owner.expires_at * 1000);

  exportDo.listener = { send() {}, close() {} };
  const connReq = new Request('https://mount/api/mounts/connect/' + exportId, {
    method: 'POST',
    headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
    body: JSON.stringify({ write: false, execute: false }),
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

function makeBinaryFrame(tag, size = 64) {
  const buf = new Uint8Array(size);
  buf[0] = tag;
  return buf.buffer;
}

test('socket rejects plaintext JSON request/reply, allows signal + 384 KiB binary frames, and rejects 384 KiB + 1', async () => {
  await withMockWorkerdSockets(async pairs => {
    const owner = { id: 7, principal_id: 'a'.repeat(64), read_only: false };
    const target = { id: 8, principal_id: 'b'.repeat(64), read_only: false };
    const exportDo = new MountRelay({ storage: storage() }, {});
    const exportId = crypto.randomUUID();
    const grant = { version: 3, id: exportId, owner, name: 'share', write: true, execute: false, expires: Date.now() + 300_000, password_protected: false };
    await exportDo.state.storage.put('export', grant);
    exportDo.listen(grant);
    const listenerServer = pairs[0].server;

    const openPair = async () => {
      const conn = await (await exportDo.fetch(new Request('https://mount/api/mounts/connect/' + exportId, {
        method: 'POST',
        headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
        body: JSON.stringify({ write: false, execute: false }),
      }))).json();
      const base = pairs.length;
      exportDo.socket(grant, conn.session, 'owner', null);
      exportDo.socket(grant, conn.session, 'target', null);
      const ownerServer = pairs[base].server;
      const targetServer = pairs[base + 1].server;
      const ownerReady = JSON.parse(ownerServer.sent[0]);
      const targetReady = JSON.parse(targetServer.sent[0]);
      assert.equal(ownerReady.relay_session_nonce, conn.relay_session_nonce);
      assert.equal(targetReady.relay_session_nonce, conn.relay_session_nonce);
      assert.equal(ownerReady.exporter_id, conn.exporter_id);
      assert.equal(targetReady.mounter_id, conn.mounter_id);
      ownerServer.sent.length = 0;
      targetServer.sent.length = 0;
      return { session: conn.session, ownerServer, targetServer };
    };

    // 1. Plaintext JSON `request` from target MUST be rejected (EACCES) and NEVER forwarded.
    {
      const { session, ownerServer, targetServer } = await openPair();
      targetServer.emit('message', { data: JSON.stringify({ type: 'request', request_id: 1, request: { op: 'stat' } }) });
      await flushMicrotasks();
      assert.equal(exportDo.sessions.has(session), false);
      assert.equal(ownerServer.sent.filter(m => typeof m === 'string' && JSON.parse(m).type === 'request').length, 0);
      assert.ok(targetServer.sent.some(m => typeof m === 'string' && JSON.parse(m).errno === 'EACCES'));
    }

    // 2. Plaintext JSON `reply` from owner MUST be rejected (EACCES) and NEVER forwarded.
    {
      const { session, ownerServer, targetServer } = await openPair();
      ownerServer.emit('message', { data: JSON.stringify({ type: 'reply', request_id: 1, result: { Ok: {} } }) });
      await flushMicrotasks();
      assert.equal(exportDo.sessions.has(session), false);
      assert.equal(targetServer.sent.filter(m => typeof m === 'string' && JSON.parse(m).type === 'reply').length, 0);
      assert.ok(ownerServer.sent.some(m => typeof m === 'string' && JSON.parse(m).errno === 'EACCES'));
    }

    // 3. WebRTC `signal`, ~10 KiB pqc-tunnel handshake, and exact MAX_RELAY_FRAME_BYTES (384 KiB) binary frames succeed.
    {
      const { session, ownerServer, targetServer } = await openPair();
      const sig = JSON.stringify({ type: 'signal', data: { candidate: { candidate: 'candidate:1' } } });
      targetServer.emit('message', { data: sig });
      const hello10k = makeBinaryFrame(0x01, 10 * 1024);
      targetServer.emit('message', { data: hello10k });
      const exactMax = makeBinaryFrame(0x10, MAX_RELAY_FRAME_BYTES);
      ownerServer.emit('message', { data: exactMax });
      await flushMicrotasks();
      assert.equal(exportDo.sessions.has(session), true);
      assert.equal(ownerServer.sent[0], sig);
      assert.equal(ownerServer.sent[1].byteLength, 10 * 1024);
      assert.equal(targetServer.sent[0].byteLength, MAX_RELAY_FRAME_BYTES);

      // 384 KiB + 1 byte MUST be rejected with E2BIG and close the session.
      const oversized = makeBinaryFrame(0x10, MAX_RELAY_FRAME_BYTES + 1);
      targetServer.emit('message', { data: oversized });
      await flushMicrotasks();
      assert.equal(exportDo.sessions.has(session), false);
      assert.ok(ownerServer.sent.some(m => typeof m === 'string' && JSON.parse(m).errno === 'E2BIG'));
    }

    // 4. Listener `reject` forwards EAGAIN (exporter failed-PSK rate limit) and EACCES cleanly.
    {
      const conn = await (await exportDo.fetch(new Request('https://mount/api/mounts/connect/' + exportId, {
        method: 'POST',
        headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
        body: JSON.stringify({ write: false, execute: false }),
      }))).json();
      listenerServer.emit('message', { data: JSON.stringify({ type: 'reject', session: conn.session, errno: 'EAGAIN' }) });
      await flushMicrotasks();
      assert.equal(exportDo.sessions.has(conn.session), false);
      const base = pairs.length;
      const wsResp = await exportDo.fetch(new Request(`https://mount/api/mounts/channel/${exportId}/${conn.session}?ticket=${conn.ticket}`, {
        method: 'GET',
        headers: { Upgrade: 'websocket' },
      }));
      assert.equal(wsResp.wsStatus, 101);
      const closedMsg = JSON.parse(pairs[base].server.sent[0]);
      assert.deepEqual(closedMsg, { type: 'closed', errno: 'EAGAIN' });
    }
  });
});

test('socket message handling serializes binary frames and coalesces revalidation without leapfrogging revocation', async () => {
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
    const grant = { version: 3, id: exportId, owner, name: 'share', write: true, execute: false, expires: Date.now() + 300_000, password_protected: false };
    await exportDo.state.storage.put('export', grant);
    exportDo.listener = { send() {}, close() {} };

    const connReq = new Request('https://mount/api/mounts/connect/' + exportId, {
      method: 'POST',
      headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
      body: JSON.stringify({ write: false, execute: false }),
    });
    const conn = await (await exportDo.fetch(connReq)).json();
    const session = conn.session;

    // Open owner & target sockets through the real socket() handler.
    exportDo.socket(grant, session, 'owner', null);
    exportDo.socket(grant, session, 'target', null);
    const ownerServer = pairs[0].server;
    const targetServer = pairs[1].server;
    ownerServer.sent.length = 0;
    targetServer.sent.length = 0;

    // 1. Trigger revalidation RTT: backdate lastCheck and send two target binary frames + one owner binary frame while check is pending.
    const state = exportDo.sessions.get(session);
    state.lastCheck = 0;
    checkCalls = 0;
    deferred = makeDeferred();

    const frame1 = makeBinaryFrame(0x10, 48);
    new Uint8Array(frame1)[1] = 1;
    const frame2 = makeBinaryFrame(0x10, 48);
    new Uint8Array(frame2)[1] = 2;
    const reply1 = makeBinaryFrame(0x10, 48);
    new Uint8Array(reply1)[1] = 10;
    targetServer.emit('message', { data: frame1 });
    targetServer.emit('message', { data: frame2 });
    ownerServer.emit('message', { data: reply1 });
    await flushMicrotasks();

    assert.equal(ownerServer.sent.length, 0);
    assert.equal(targetServer.sent.length, 0);
    assert.equal(checkCalls, 1);
    assert.equal(state.lastCheck, 0);

    deferred.resolve([]);
    await flushMicrotasks();
    assert.deepEqual(ownerServer.sent, [frame1, frame2]);
    assert.deepEqual(targetServer.sent, [reply1]);
    assert.ok(state.lastCheck > 0);
    assert.equal(checkCalls, 1);

    // 2. Simulate revocation during RTT: Frame 2 MUST NOT bypass revocation while Frame 1 awaits check!
    ownerServer.sent.length = 0;
    targetServer.sent.length = 0;
    state.lastCheck = 0;
    checkCalls = 0;
    deferred = makeDeferred();

    const revokedFrame1 = makeBinaryFrame(0x10, 48);
    const revokedFrame2 = makeBinaryFrame(0x10, 48);
    targetServer.emit('message', { data: revokedFrame1 });
    targetServer.emit('message', { data: revokedFrame2 });
    await flushMicrotasks();
    assert.equal(ownerServer.sent.length, 0);
    assert.equal(checkCalls, 1);

    deferred.resolve([peerHash]);
    await flushMicrotasks();
    assert.equal(exportDo.sessions.has(session), false);
    const forwardedBinary = ownerServer.sent.filter(m => m instanceof ArrayBuffer);
    assert.deepEqual(forwardedBinary, []);
    assert.ok(ownerServer.sent.some(m => typeof m === 'string' && JSON.parse(m).type === 'closed' && JSON.parse(m).errno === 'EACCES'));
  });
});

test('alarm revalidation coalesces with incoming binary socket frames and blocks revoked delivery', async () => {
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
    const grant = { version: 3, id: exportId, owner, name: 'share', write: true, execute: false, expires: Date.now() + 300_000, password_protected: false };
    await exportDo.state.storage.put('export', grant);
    exportDo.listener = { send() {}, close() {} };

    const connReq = new Request('https://mount/api/mounts/connect/' + exportId, {
      method: 'POST',
      headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
      body: JSON.stringify({ write: false, execute: false }),
    });
    const conn = await (await exportDo.fetch(connReq)).json();
    exportDo.socket(grant, conn.session, 'owner', null);
    exportDo.socket(grant, conn.session, 'target', null);
    const ownerServer = pairs[0].server;
    const targetServer = pairs[1].server;
    ownerServer.sent.length = 0;
    targetServer.sent.length = 0;

    checkCalls = 0;
    checkPromise = new Promise(r => { resolveCheck = r; });
    const alarmDone = exportDo.alarm();
    await flushMicrotasks();
    assert.equal(checkCalls, 1);

    targetServer.emit('message', { data: makeBinaryFrame(0x10, 48) });
    await flushMicrotasks();
    assert.equal(checkCalls, 1);
    assert.equal(ownerServer.sent.length, 0);

    resolveCheck([ownerHash]);
    await alarmDone;
    await flushMicrotasks();
    assert.equal(exportDo.sessions.has(conn.session), false);
    assert.equal(ownerServer.sent.filter(m => m instanceof ArrayBuffer).length, 0);
  });
});

test('publish validates exporter_key_id, omits relay pin on connect, and preserves ordered close frame + owner close errno', async () => {
  await withMockWorkerdSockets(async pairs => {
    const owner = { id: 7, principal_id: 'a'.repeat(64), read_only: false };
    const target = { id: 8, principal_id: 'b'.repeat(64), read_only: false };
    const exportDo = new MountRelay({ storage: storage() }, {});
    const accountDo = new MountRelay({ storage: storage() }, {});
    accountDo.relay = () => exportDo;
    const exportId = crypto.randomUUID();
    const validKid = '0123456789abcdef'.repeat(6);

    for (const badKid of ['', 'abc', 'A'.repeat(96), 'g'.repeat(96), '0'.repeat(95), '0'.repeat(97), 123]) {
      const resp = await accountDo.fetch(new Request('https://mount/api/mounts/publish', {
        method: 'POST',
        headers: { 'X-OS-Mount-Identity': JSON.stringify(owner) },
        body: JSON.stringify({
          op_id: exportId, name: 'share', seconds: 60, write: false, execute: false,
          password_protected: false, exporter_key_id: badKid,
        }),
      }));
      assert.equal(resp.status, 403);
      assert.equal((await resp.json()).errno, 'EINVAL');
    }

    const pubResp = await accountDo.fetch(new Request('https://mount/api/mounts/publish', {
      method: 'POST',
      headers: { 'X-OS-Mount-Identity': JSON.stringify(owner) },
      body: JSON.stringify({
        op_id: exportId, name: 'share', seconds: 120, write: false, execute: false,
        password_protected: false, exporter_key_id: validKid,
      }),
    }));
    assert.equal(pubResp.status, 200);
    const pub = await pubResp.json();
    assert.equal(pub.exporter_key_id, validKid);

    // /internal/configure also rejects malformed exporter_key_id.
    const badCfg = await exportDo.fetch(new Request('https://mount/internal/configure', {
      method: 'POST',
      body: JSON.stringify({ ...(await exportDo.state.storage.get('export')), exporter_key_id: 'BAD' }),
    }));
    assert.equal(badCfg.status, 403);
    assert.equal((await badCfg.json()).errno, 'EINVAL');

    const grant = await exportDo.state.storage.get('export');
    exportDo.listen(grant);

    const conn = await (await exportDo.fetch(new Request('https://mount/api/mounts/connect/' + exportId, {
      method: 'POST',
      headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
      body: JSON.stringify({ write: false, execute: false }),
    }))).json();
    // Relay must NOT supply exporter_key_id on /connect as a trust anchor.
    assert.equal(Object.hasOwn(conn, 'exporter_key_id'), false);

    // Final binary frame (e.g. encrypted PSK_CTRL_REJECT) followed immediately by owner close(EACCES)
    // is forwarded in order before the closed(EACCES) notification.
    const base = pairs.length;
    exportDo.socket(grant, conn.session, 'owner', null);
    exportDo.socket(grant, conn.session, 'target', null);
    const ownerServer = pairs[base].server;
    const targetServer = pairs[base + 1].server;
    targetServer.sent.length = 0;

    const finalReject = makeBinaryFrame(0x10, 32);
    ownerServer.emit('message', { data: finalReject });
    ownerServer.emit('close', { code: 1000, reason: 'EACCES' });
    await flushMicrotasks();

    assert.equal(exportDo.sessions.has(conn.session), false);
    assert.equal(targetServer.sent[0] instanceof ArrayBuffer, true);
    assert.equal(targetServer.sent[0].byteLength, 32);
    assert.deepEqual(JSON.parse(targetServer.sent[1]), { type: 'closed', errno: 'EACCES' });

    // Target close reason MUST NOT spoof EACCES/EAGAIN; clamped to ENODEV.
    const conn2 = await (await exportDo.fetch(new Request('https://mount/api/mounts/connect/' + exportId, {
      method: 'POST',
      headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
      body: JSON.stringify({ write: false, execute: false }),
    }))).json();
    const base2 = pairs.length;
    exportDo.socket(grant, conn2.session, 'owner', null);
    exportDo.socket(grant, conn2.session, 'target', null);
    const ownerServer2 = pairs[base2].server;
    const targetServer2 = pairs[base2 + 1].server;
    ownerServer2.sent.length = 0;
    targetServer2.emit('close', { code: 1000, reason: 'EAGAIN' });
    await flushMicrotasks();
    assert.deepEqual(JSON.parse(ownerServer2.sent[0]), { type: 'closed', errno: 'ENODEV' });

    // Owner close and listener reject forward safe errno reasons (EACCES, EAGAIN, EPERM, ESTALE)
    // and clamp unknown/arbitrary close reasons to ENODEV.
    for (const [rawReason, expectedErrno] of [
      ['EACCES', 'EACCES'],
      ['EAGAIN', 'EAGAIN'],
      ['EPERM', 'EPERM'],
      ['ESTALE', 'ESTALE'],
      ['CUSTOM_REASON', 'ENODEV'],
      ['', 'ENODEV'],
    ]) {
      const c = await (await exportDo.fetch(new Request('https://mount/api/mounts/connect/' + exportId, {
        method: 'POST',
        headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
        body: JSON.stringify({ write: false, execute: false }),
      }))).json();
      const idx = pairs.length;
      exportDo.socket(grant, c.session, 'owner', null);
      exportDo.socket(grant, c.session, 'target', null);
      const oSrv = pairs[idx].server;
      const tSrv = pairs[idx + 1].server;
      tSrv.sent.length = 0;
      oSrv.emit('close', { code: 1000, reason: rawReason });
      await flushMicrotasks();
      assert.deepEqual(JSON.parse(tSrv.sent[0]), { type: 'closed', errno: expectedErrno });
      assert.equal(tSrv.closed?.reason, expectedErrno);
    }

    // Listener reject forwards EPERM and ESTALE as well as EACCES/EAGAIN, clamping unknown errnos.
    const listenerSrv = pairs[0].server;
    for (const [rawErrno, expectedErrno] of [
      ['EPERM', 'EPERM'],
      ['ESTALE', 'ESTALE'],
      ['EBADF', 'ENODEV'],
    ]) {
      const c = await (await exportDo.fetch(new Request('https://mount/api/mounts/connect/' + exportId, {
        method: 'POST',
        headers: { 'X-OS-Mount-Identity': JSON.stringify(target) },
        body: JSON.stringify({ write: false, execute: false }),
      }))).json();
      const idx = pairs.length;
      exportDo.socket(grant, c.session, 'owner', null);
      exportDo.socket(grant, c.session, 'target', null);
      const tSrv = pairs[idx + 1].server;
      tSrv.sent.length = 0;
      listenerSrv.emit('message', { data: JSON.stringify({ type: 'reject', session: c.session, errno: rawErrno }) });
      await flushMicrotasks();
      assert.deepEqual(JSON.parse(tSrv.sent[0]), { type: 'closed', errno: expectedErrno });
    }
  });
});
