import test from 'node:test';
import assert from 'node:assert/strict';
import { timingSafeEqual } from 'node:crypto';
import { loadPqcTunnel } from '../web/pqc-tunnel-client.js';
import {
  CLIENT_FINISHED_BYTES,
  KEY_ID_HEX_RE,
  MAX_OSFS_PLAINTEXT_BYTES,
  MAX_PIGGYBACK_PLAINTEXT_BYTES,
  MAX_RELAY_FRAME_BYTES,
  MAX_TUNNEL_FRAME_BYTES,
  MAX_TUNNEL_PLAINTEXT_BYTES,
  PQC_FRAME_OVERHEAD,
  PSK_ACK_FRAME_BYTES,
  PSK_CTRL_ACK,
  PSK_CTRL_PROOF,
  PSK_CTRL_REJECT,
  PSK_CTRL_VERSION,
  PSK_PROOF_FRAME_BYTES,
  PSK_REJECT_FRAME_BYTES,
  WIRE_FRAME_HEADER_BYTES,
  attachPortTransport,
  connectExportTransport,
  createPskRateLimiter,
  encodeCanonicalFields,
  exportRelayAdapter,
  exportRelayRpc,
  formatKeyIdHex,
  formatShareAddress,
  mountConnector,
  mountListener,
  mountTransport,
  parseKeyId,
  parseMounterEndpointId,
  parseShareAddress,
  resolveAnnouncedClientPrincipal,
  validateAdmittedClaimPrincipal,
} from '../web/mount-transport.js';
import { MountRelay } from '../crates/worker/mount-relay.js';

crypto.subtle.timingSafeEqual ??= timingSafeEqual;

const ORIGIN = 'https://mount.test';
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const SAS_RE = /^[0-9A-F]{4}(-[0-9A-F]{4}){5}$/;
const KID_RE = /^[0-9a-f]{96}$/;

function createStorage() {
  const records = new Map();
  return {
    records,
    async get(key) { return structuredClone(records.get(key)); },
    async put(key, value) { records.set(key, structuredClone(value)); },
    async setAlarm() {},
  };
}

function makeLinkedWsPair(wireLog, label) {
  const mkEndpoint = () => {
    const listeners = new Map();
    const pendingEvents = [];
    let onMessageFn = null;
    let onCloseFn = null;
    let onErrorFn = null;
    const flushPending = () => {
      if (!pendingEvents.length) return;
      const keep = [];
      for (const item of pendingEvents.splice(0)) {
        const hasListener = (item.type === 'message' && typeof onMessageFn === 'function')
          || (item.type === 'close' && typeof onCloseFn === 'function')
          || (item.type === 'error' && typeof onErrorFn === 'function')
          || (listeners.get(item.type)?.length ?? 0) > 0;
        if (hasListener) ep._dispatch(item.type, item.event);
        else keep.push(item);
      }
      pendingEvents.push(...keep);
    };
    const ep = {
      readyState: 1,
      bufferedAmount: 0,
      binaryType: 'arraybuffer',
      peer: null,
      get onmessage() { return onMessageFn; },
      set onmessage(fn) { onMessageFn = fn; if (typeof fn === 'function') queueMicrotask(flushPending); },
      get onclose() { return onCloseFn; },
      set onclose(fn) { onCloseFn = fn; if (typeof fn === 'function') queueMicrotask(flushPending); },
      get onerror() { return onErrorFn; },
      set onerror(fn) { onErrorFn = fn; if (typeof fn === 'function') queueMicrotask(flushPending); },
      closed: false,
      accepted: false,
      accept() { this.accepted = true; },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
        queueMicrotask(flushPending);
      },
      _dispatch(type, event) {
        const handler = type === 'message' ? onMessageFn : type === 'close' ? onCloseFn : onErrorFn;
        if (typeof handler === 'function') handler(event);
        for (const fn of listeners.get(type) ?? []) fn(event);
      },
      _emit(type, event) {
        const hasListener = (type === 'message' && typeof onMessageFn === 'function')
          || (type === 'close' && typeof onCloseFn === 'function')
          || (type === 'error' && typeof onErrorFn === 'function')
          || (listeners.get(type)?.length ?? 0) > 0;
        if (!hasListener) { pendingEvents.push({ type, event }); return; }
        ep._dispatch(type, event);
      },
      send(data) {
        if (ep.closed || ep.readyState !== 1) throw new Error('socket closed');
        const cloned = data instanceof ArrayBuffer
          ? data.slice(0)
          : ArrayBuffer.isView(data)
            ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
            : String(data);
        wireLog?.push({ carrier: 'ws', label, data: cloned instanceof ArrayBuffer ? new Uint8Array(cloned.slice(0)) : cloned });
        const target = ep.peer;
        queueMicrotask(() => {
          if (!target || target.closed) return;
          target._emit('message', { data: cloned });
        });
      },
      close(code = 1000, reason = '') {
        if (ep.closed) return;
        ep.closed = true;
        ep.readyState = 3;
        const target = ep.peer;
        queueMicrotask(() => {
          if (target && !target.closed) {
            target.closed = true;
            target.readyState = 3;
            target._emit('close', { code, reason });
          }
        });
      },
    };
    return ep;
  };
  const client = mkEndpoint();
  const server = mkEndpoint();
  client.peer = server;
  server.peer = client;
  return { client, server };
}

function createRelayHarness() {
  const doMap = new Map();
  const storages = new Map();
  const httpLog = [];
  const wireLog = [];

  const getDo = name => {
    if (!doMap.has(name)) {
      const store = createStorage();
      storages.set(name, store);
      const relay = new MountRelay({ storage: store }, {
        MOUNTS: { idFromName: n => n, get: n => getDo(n) },
      });
      doMap.set(name, relay);
    }
    return doMap.get(name);
  };

  let workerdDepth = 0;
  let origPair, origResponse;
  const withWorkerd = async fn => {
    if (workerdDepth++ === 0) {
      origPair = globalThis.WebSocketPair;
      origResponse = globalThis.Response;
      globalThis.WebSocketPair = class {
        constructor() {
          const pair = makeLinkedWsPair(wireLog, 'relay');
          return { 0: pair.client, 1: pair.server };
        }
      };
      globalThis.Response = class extends origResponse {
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
    }
    try { return await fn(); }
    finally {
      if (--workerdDepth === 0) {
        globalThis.WebSocketPair = origPair;
        globalThis.Response = origResponse;
      }
    }
  };

  const fetchFn = async (urlStr, init = {}) => {
    const url = new URL(urlStr, ORIGIN);
    const bodyText = typeof init.body === 'string' ? init.body : '';
    httpLog.push({ method: init.method ?? 'GET', path: url.pathname, bodyText });
    const parts = url.pathname.slice('/api/mounts/'.length).split('/');
    const [action, exportId] = parts;
    const headers = new Headers(init.headers ?? {});
    const identity = JSON.parse(headers.get('X-Test-Identity') ?? 'null');
    headers.delete('X-Test-Identity');
    headers.set('Origin', ORIGIN);
    if (identity) headers.set('X-OS-Mount-Identity', JSON.stringify(identity));
    const isAccount = (action === 'publish' || action === 'list') && !exportId;
    const targetName = isAccount ? `account:${identity.id}:${identity.principal_id}` : `export:${exportId}`;
    return withWorkerd(() => getDo(targetName).fetch(new Request(url.href, {
      method: init.method ?? 'POST',
      headers,
      body: init.body,
    })));
  };

  class MockWebSocket {
    static OPEN = 1;
    static CLOSED = 3;
    constructor(wsUrl) {
      this.url = wsUrl;
      this.readyState = 0;
      this.bufferedAmount = 0;
      this.binaryType = 'arraybuffer';
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      this._inner = null;
      this._closedEarly = false;
      this._queuedSends = [];
      const httpUrl = wsUrl.replace(/^wss:/, 'https:').replace(/^ws:/, 'http:');
      const parsed = new URL(httpUrl);
      const [, exportId] = parsed.pathname.slice('/api/mounts/'.length).split('/');
      void withWorkerd(() => getDo(`export:${exportId}`).fetch(new Request(httpUrl, {
        method: 'GET',
        headers: { Origin: ORIGIN, Upgrade: 'websocket' },
      }))).then(resp => {
        if (resp.wsStatus !== 101 || !resp.webSocket) {
          this.readyState = 3;
          this.onerror?.({});
          this.onclose?.({ code: 1006 });
          return;
        }
        const inner = resp.webSocket;
        this._inner = inner;
        if (this._closedEarly) { inner.close(); return; }
        this.readyState = 1;
        inner.onmessage = ev => this.onmessage?.(ev);
        inner.onclose = ev => { this.readyState = 3; this.onclose?.(ev); };
        inner.onerror = ev => this.onerror?.(ev);
        for (const msg of this._queuedSends.splice(0)) inner.send(msg);
      }).catch(() => {
        this.readyState = 3;
        this.onerror?.({});
        this.onclose?.({ code: 1006 });
      });
    }
    send(data) {
      if (this.readyState === 3) throw new Error('closed');
      if (!this._inner) { this._queuedSends.push(data); return; }
      this._inner.send(data);
    }
    close(code, reason) {
      this.readyState = 3;
      this._closedEarly = true;
      this._inner?.close(code, reason);
    }
  }

  return { fetchFn, MockWebSocket, httpLog, wireLog, storages, getDo };
}

function createMockRtcClass(dcLog, maxMessageSize = 16384) {
  const peersByOffer = new Map();
  let seq = 0;

  function makeChannel(label) {
    const dc = {
      label,
      ordered: true,
      binaryType: 'arraybuffer',
      readyState: 'connecting',
      bufferedAmount: 0,
      everOpened: false,
      onopen: null,
      onmessage: null,
      onerror: null,
      onclose: null,
      _peer: null,
      send(data) {
        if (dc.readyState !== 'open') throw new Error('datachannel not open');
        const copy = data instanceof ArrayBuffer
          ? data.slice(0)
          : ArrayBuffer.isView(data)
            ? data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength)
            : String(data);
        dcLog?.push({ carrier: 'p2p', data: copy instanceof ArrayBuffer ? new Uint8Array(copy.slice(0)) : copy });
        const other = dc._peer;
        queueMicrotask(() => {
          if (!other || other.readyState !== 'open') return;
          other.onmessage?.({ data: copy });
        });
      },
      close() {
        if (dc.readyState === 'closed') return;
        dc.readyState = 'closed';
        const other = dc._peer;
        queueMicrotask(() => {
          if (other && other.readyState !== 'closed') {
            other.readyState = 'closed';
            other.onclose?.({});
          }
        });
      },
    };
    return dc;
  }

  return class MockRTCPeerConnection {
    constructor() {
      this._id = `pc-${++seq}`;
      this.sctp = { maxMessageSize };
      this.localDescription = null;
      this.remoteDescription = null;
      this.onicecandidate = null;
      this.ondatachannel = null;
      this._dc = null;
      this._closed = false;
    }
    createDataChannel(label) {
      this._dc = makeChannel(label);
      return this._dc;
    }
    async createOffer() {
      return { type: 'offer', sdp: `mock-offer:${this._id}`, toJSON() { return { type: this.type, sdp: this.sdp }; } };
    }
    async createAnswer() {
      return { type: 'answer', sdp: `mock-answer:${this._id}`, toJSON() { return { type: this.type, sdp: this.sdp }; } };
    }
    async setLocalDescription(desc) {
      this.localDescription = { type: desc.type, sdp: desc.sdp, toJSON() { return { type: desc.type, sdp: desc.sdp }; } };
      if (desc.type === 'offer') peersByOffer.set(desc.sdp, this);
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
      if (desc.type === 'offer') {
        const offerer = peersByOffer.get(desc.sdp);
        if (offerer && !offerer._closed && offerer._dc) {
          const answerDc = makeChannel(offerer._dc.label);
          answerDc._peer = offerer._dc;
          offerer._dc._peer = answerDc;
          this._dc = answerDc;
          queueMicrotask(() => {
            if (this._closed || offerer._closed) return;
            this.ondatachannel?.({ channel: answerDc });
            offerer._dc.readyState = 'open';
            answerDc.readyState = 'open';
            offerer._dc.onopen?.({});
            answerDc.onopen?.({});
          });
        }
      }
    }
    async addIceCandidate() {}
    close() {
      this._closed = true;
      this._dc?.close();
    }
  };
}

function attachMockOsfsServer(port, handler) {
  let partial = new Uint8Array(0);
  const ops = [];
  port.onmessage = ({ data }) => {
    if (data.type !== 'frame') return;
    const chunk = new Uint8Array(data.bytes);
    const buf = new Uint8Array(partial.length + chunk.length);
    buf.set(partial);
    buf.set(chunk, partial.length);
    let at = 0;
    while (buf.length - at >= 4) {
      const len = new DataView(buf.buffer).getUint32(at);
      if (buf.length - at - 4 < len) break;
      const msg = JSON.parse(dec.decode(buf.subarray(at + 4, at + 4 + len)));
      at += 4 + len;
      ops.push(msg.request);
      const result = handler(msg.request, msg.request_id);
      const replyBytes = enc.encode(JSON.stringify({ type: 'reply', request_id: msg.request_id, result }));
      const out = new Uint8Array(4 + replyBytes.length);
      new DataView(out.buffer).setUint32(0, replyBytes.length);
      out.set(replyBytes, 4);
      port.postMessage({ type: 'frame', bytes: out.buffer }, [out.buffer]);
    }
    partial = buf.slice(at);
  };
  port.start();
  return { ops };
}

function containsNeedleInWire(entries, needle) {
  const needleBytes = enc.encode(needle);
  for (const entry of entries) {
    if (typeof entry.data === 'string') {
      if (entry.data.includes(needle)) return true;
      continue;
    }
    if (entry.data instanceof Uint8Array && Buffer.from(entry.data).includes(needleBytes)) {
      return true;
    }
  }
  return false;
}

function makeDirectWsFactory() {
  const waiting = new Map();
  const captured = [];
  class DirectWS {
    static OPEN = 1;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.bufferedAmount = 0;
      this.binaryType = 'arraybuffer';
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      this._peer = null;
      this._closed = false;
      const key = new URL(url.replace(/^wss?:/, 'https:')).pathname;
      const other = waiting.get(key);
      if (other) {
        waiting.delete(key);
        this._peer = other;
        other._peer = this;
        const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
        const readyMeta = {
          type: 'ready',
          expires: Date.now() + 60_000,
          relay_session_nonce: nonce,
          exporter_id: 'exporter:1:owner',
          mounter_id: 'mounter:2:peer',
          password_protected: false,
        };
        queueMicrotask(() => {
          other.onmessage?.({ data: JSON.stringify({ ...readyMeta, role: 'owner' }) });
          this.onmessage?.({ data: JSON.stringify({ ...readyMeta, role: 'target' }) });
          other.onmessage?.({ data: JSON.stringify({ type: 'peer' }) });
          this.onmessage?.({ data: JSON.stringify({ type: 'peer' }) });
        });
      } else {
        waiting.set(key, this);
      }
    }
    send(data) {
      if (this._closed) throw new Error('closed');
      const copy = data instanceof ArrayBuffer ? data.slice(0) : String(data);
      captured.push({ url: this.url, data: copy instanceof ArrayBuffer ? new Uint8Array(copy.slice(0)) : copy });
      const p = this._peer;
      queueMicrotask(() => {
        if (!p || p._closed) return;
        p.onmessage?.({ data: copy });
      });
    }
    close() {
      if (this._closed) return;
      this._closed = true;
      this.readyState = 3;
      const p = this._peer;
      queueMicrotask(() => {
        if (p && !p._closed) {
          p._closed = true;
          p.readyState = 3;
          p.onclose?.({ code: 1000 });
        }
      });
    }
  }
  return { DirectWS, captured };
}

function wrapWire(bytes) {
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length);
  out.set(bytes, 4);
  return out.buffer;
}

const ownerIdentity = { id: 101, principal_id: 'a'.repeat(64), read_only: false };
const mounterIdentity = { id: 202, principal_id: 'b'.repeat(64), read_only: false };
const strangerIdentity = { id: 303, principal_id: 'c'.repeat(64), read_only: false };
const credHeader = who => () => ({ 'X-Test-Identity': JSON.stringify(who) });

async function makePeerKeypairs() {
  const pqc = await loadPqcTunnel();
  return {
    ownerKp: pqc.wasm_generate_identity_keypair(),
    mounterKp: pqc.wasm_generate_identity_keypair(),
    strangerKp: pqc.wasm_generate_identity_keypair(),
  };
}

test('frame budget constants match wasm_frame_overhead() and fit strictly inside 384 KiB', async () => {
  const pqc = await loadPqcTunnel();
  assert.equal(pqc.wasm_frame_overhead(), 29);
  assert.equal(PQC_FRAME_OVERHEAD, pqc.wasm_frame_overhead());
  assert.equal(MAX_RELAY_FRAME_BYTES, 384 * 1024);
  assert.equal(WIRE_FRAME_HEADER_BYTES + PQC_FRAME_OVERHEAD + MAX_TUNNEL_PLAINTEXT_BYTES, MAX_RELAY_FRAME_BYTES);
  assert.equal(MAX_TUNNEL_FRAME_BYTES, MAX_RELAY_FRAME_BYTES - 4);
  assert.equal(MAX_OSFS_PLAINTEXT_BYTES, MAX_TUNNEL_PLAINTEXT_BYTES - 4);
  assert.equal(MAX_PIGGYBACK_PLAINTEXT_BYTES, MAX_TUNNEL_PLAINTEXT_BYTES - CLIENT_FINISHED_BYTES);
});

test('Relay pqc-tunnel E2EE: 3-flight handshake, encrypted RPCs, zero plaintext on wire, and matching SAS + CustomEvent', async t => {
  const relay = createRelayHarness();
  const exportId = crypto.randomUUID();
  const ownerSasEvents = [];
  const mounterSasEvents = [];
  const domSasEvents = [];
  const bus = new EventTarget();
  bus.addEventListener('os:mount-sas', ev => domSasEvents.push(ev.detail));
  const origDispatch = globalThis.dispatchEvent;
  globalThis.dispatchEvent = ev => bus.dispatchEvent(ev);
  t.after(() => {
    if (origDispatch === undefined) delete globalThis.dispatchEvent;
    else globalThis.dispatchEvent = origDispatch;
  });

  const { mounterKp } = await makePeerKeypairs();
  const listener = mountListener({
    p2p: false,
    origin: ORIGIN,
    WebSocket: relay.MockWebSocket,
    expectedClientKeyIds: { [mounterIdentity.id]: mounterKp.key_id_hex },
    onSasFingerprint: d => ownerSasEvents.push(d),
  });
  let serverOps = null;
  let ownerPort = null;
  const adapter = exportRelayAdapter(
    async () => ({ port: listener.port, session: 'sess-owner', credential: credHeader(ownerIdentity) }),
    async ({ export_id, session, ticket, port }) => {
      const claim = await exportRelayRpc({ op: 'admit', id: export_id, session, ticket }, credHeader(ownerIdentity)(), { fetchFn: relay.fetchFn });
      assert.equal(claim.password_auth, false);
      ownerPort = port;
      serverOps = attachMockOsfsServer(port, req => {
        if (req.op === 'stat') return { Ok: { mode: 0o100644, size: 18 } };
        if (req.op === 'read') return { Ok: { data: 'TOP_SECRET_PAYLOAD_9911' } };
        if (req.op === 'write') return { Ok: { written: req.data.length } };
        if (req.op === 'readdir') return { Ok: { entries: ['alpha.txt', 'beta.txt'] } };
        return { Err: 'ENOSYS' };
      });
    },
    { fetchFn: relay.fetchFn },
  );
  t.after(async () => {
    try { await adapter({ op: 'revoke', id: exportId }); } catch {}
    listener.close();
    ownerPort?.close();
  });

  const pub = await adapter({
    op: 'publish', publisher_pid: 1, owner_uid: 101,
    id: exportId, name: 'docs', expires_at: Date.now() + 120_000,
    transports: ['relay'], write: true, execute: false, password: '',
  });
  assert.equal(pub.id, exportId);
  assert.match(pub.exporter_key_id, KID_RE);
  assert.equal(pub.address, `osfs:${exportId}.${pub.exporter_key_id}`);
  const parsedAddr = parseShareAddress(pub.address);
  assert.equal(parsedAddr.id, exportId);
  assert.equal(parsedAddr.exporterKeyIdHex, pub.exporter_key_id);

  const connector = mountConnector({
    p2p: false,
    origin: ORIGIN,
    WebSocket: relay.MockWebSocket,
  });
  const client = await connectExportTransport(
    connector.port,
    {
      id: parsedAddr.id,
      writable: true,
      execute: false,
      transport: 'relay',
      identitySeed: mounterKp.seed.slice(),
      expectedPeerKeyId: parsedAddr.exporterKeyIdHex,
      fetchFn: relay.fetchFn,
      onSasFingerprint: d => mounterSasEvents.push(d),
    },
    credHeader(mounterIdentity),
  );
  t.after(() => client.close());

  assert.equal(client.mode, 'relay');
  assert.match(client.sasFingerprint, SAS_RE);
  assert.match(client.peerKeyIdHex, KID_RE);

  assert.deepEqual(await client.request({ op: 'stat', path: '/alpha.txt' }), { mode: 0o100644, size: 18 });
  assert.deepEqual(await client.request({ op: 'read', path: '/alpha.txt' }), { data: 'TOP_SECRET_PAYLOAD_9911' });
  assert.deepEqual(await client.request({ op: 'write', data: 'SUPER_CONFIDENTIAL_WRITE_7733' }), { written: 29 });
  assert.deepEqual(await client.request({ op: 'readdir', path: '/' }), { entries: ['alpha.txt', 'beta.txt'] });
  assert.equal(serverOps.ops.length, 4);

  // Confirm matching SAS across both peers and `os:mount-sas` CustomEvent dispatch.
  assert.equal(ownerSasEvents.length, 1);
  assert.equal(mounterSasEvents.length, 1);
  assert.equal(ownerSasEvents[0].shareId, exportId);
  assert.equal(mounterSasEvents[0].shareId, exportId);
  assert.equal(ownerSasEvents[0].sasFingerprint, mounterSasEvents[0].sasFingerprint);
  assert.equal(ownerSasEvents[0].sasFingerprint, client.sasFingerprint);
  assert.notEqual(ownerSasEvents[0].peerKeyIdHex, mounterSasEvents[0].peerKeyIdHex);
  const matchingDom = domSasEvents.filter(e => e.shareId === exportId);
  assert.equal(matchingDom.length, 2);
  assert.equal(matchingDom[0].sasFingerprint, matchingDom[1].sasFingerprint);

  // Confirm zero plaintext leaked across MountRelay WebSocket wire log.
  for (const secret of ['TOP_SECRET_PAYLOAD_9911', 'SUPER_CONFIDENTIAL_WRITE_7733', 'alpha.txt', 'readdir']) {
    assert.equal(containsNeedleInWire(relay.wireLog, secret), false, `wire leaked ${secret}`);
  }
  // Confirm handshake flight bytes (0x01 ClientHello, 0x02 ServerHello, 0x03 ClientFinished) + 0x10 Data traversed wire.
  const binaryTypes = new Set(
    relay.wireLog
      .filter(e => e.data instanceof Uint8Array && e.data.byteLength >= 5)
      .map(e => e.data[4]),
  );
  assert.ok(binaryTypes.has(0x01), 'expected ClientHello (0x01)');
  assert.ok(binaryTypes.has(0x02), 'expected ServerHello (0x02)');
  assert.ok(binaryTypes.has(0x03), 'expected ClientFinished (0x03)');
  assert.ok(binaryTypes.has(0x10), 'expected FRAME_DATA (0x10)');
});

test('WebRTC DataChannel pqc-tunnel E2EE: chunked handshake + data over P2P, matching SAS, cross-carrier injection rejected', async t => {
  const relay = createRelayHarness();
  const dcLog = [];
  const MockRTC = createMockRtcClass(dcLog, 4096); // Force multi-chunk SCTP fragmentation of ~9 KiB hellos!
  const exportId = crypto.randomUUID();
  const ownerSas = [];
  const mounterSas = [];

  const { mounterKp } = await makePeerKeypairs();
  const listener = mountListener({
    p2p: true,
    origin: ORIGIN,
    WebSocket: relay.MockWebSocket,
    RTCPeerConnection: MockRTC,
    expectedClientKeyId: { uid: mounterIdentity.id, keyIdHex: mounterKp.key_id_hex },
    onSasFingerprint: d => ownerSas.push(d),
  });
  let ownerPort = null;
  const adapter = exportRelayAdapter(
    async () => ({ port: listener.port, session: 'sess-p2p', credential: credHeader(ownerIdentity) }),
    async ({ export_id, session, ticket, port }) => {
      await exportRelayRpc({ op: 'admit', id: export_id, session, ticket }, credHeader(ownerIdentity)(), { fetchFn: relay.fetchFn });
      ownerPort = port;
      attachMockOsfsServer(port, req => ({ Ok: { echo: req.payload } }));
    },
    { fetchFn: relay.fetchFn },
  );
  t.after(async () => {
    try { await adapter({ op: 'revoke', id: exportId }); } catch {}
    listener.close();
    ownerPort?.close();
  });

  const pub = await adapter({
    op: 'publish', publisher_pid: 2, owner_uid: 101,
    id: exportId, name: 'p2p-docs', expires_at: Date.now() + 120_000,
    transports: ['p2p', 'relay'], write: true, execute: false,
  });

  const connector = mountConnector({
    p2p: true,
    origin: ORIGIN,
    WebSocket: relay.MockWebSocket,
    RTCPeerConnection: MockRTC,
    onSasFingerprint: d => mounterSas.push(d),
  });
  const client = await connectExportTransport(
    connector.port,
    {
      id: exportId,
      writable: true,
      execute: false,
      transport: 'p2p',
      identitySeed: mounterKp.seed.slice(),
      expectedPeerKeyId: pub.exporter_key_id,
      fetchFn: relay.fetchFn,
    },
    credHeader(mounterIdentity),
  );
  t.after(() => client.close());

  assert.equal(client.mode, 'p2p');
  const bigPayload = 'P2P_SECRET_CHUNK_'.repeat(1200);
  const reply = await client.request({ op: 'write', payload: bigPayload });
  assert.equal(reply.echo, bigPayload);

  assert.equal(ownerSas.length, 1);
  assert.equal(mounterSas.length, 1);
  assert.equal(ownerSas[0].sasFingerprint, mounterSas[0].sasFingerprint);
  assert.match(ownerSas[0].sasFingerprint, SAS_RE);

  // Zero binary frames traversed the relay WebSocket (only JSON signaling!).
  const wsBinary = relay.wireLog.filter(e => e.data instanceof Uint8Array);
  assert.equal(wsBinary.length, 0, 'P2P session must keep tunnel frames on DataChannel');
  assert.ok(dcLog.length > 4, 'expected fragmented SCTP DataChannel chunks');
  assert.equal(containsNeedleInWire(dcLog, 'P2P_SECRET_CHUNK_'), false, 'DataChannel leaked plaintext');
  assert.equal(containsNeedleInWire(relay.wireLog, 'P2P_SECRET_CHUNK_'), false, 'WebSocket leaked plaintext');

  // Injecting a binary frame over the relay WebSocket while pinned to `p2p` fails closed!
  const exportDo = relay.getDo(`export:${exportId}`);
  const activeSession = [...exportDo.sessions.values()][0];
  activeSession.sockets.get('target').send(new Uint8Array([0, 0, 0, 1, 0x10]).buffer);
  await assert.rejects(client.request({ op: 'read' }), err => err.errno === 'EIO' || err.errno === 'ENOTCONN');
});

test('Argon2id export password PSK: relay never sees password, valid succeeds, wrong fails cryptographically + 5/min rate limit', async t => {
  const relay = createRelayHarness();
  const exportId = crypto.randomUUID();
  const realPassword = 'ultra-secret-export-passphrase-2026!';
  const wrongPassword = 'definitely-wrong-passphrase-9999!';
  let admitCount = 0;
  const openOwnerPorts = [];
  const ownerSas = [];
  const mounterSas = [];

  const { mounterKp, strangerKp } = await makePeerKeypairs();
  const listener = mountListener({
    p2p: false,
    origin: ORIGIN,
    WebSocket: relay.MockWebSocket,
    expectedClientKeyIds: {
      [mounterIdentity.id]: mounterKp.key_id_hex,
      [strangerIdentity.id]: strangerKp.key_id_hex,
    },
    onSasFingerprint: d => ownerSas.push(d),
  });
  const adapter = exportRelayAdapter(
    async () => ({ port: listener.port, session: 'sess-pw', credential: credHeader(ownerIdentity) }),
    async ({ export_id, session, ticket, port }) => {
      admitCount++;
      const claim = await exportRelayRpc({ op: 'admit', id: export_id, session, ticket }, credHeader(ownerIdentity)(), { fetchFn: relay.fetchFn });
      assert.equal(claim.password_auth, true);
      openOwnerPorts.push(port);
      attachMockOsfsServer(port, req => ({ Ok: { op: req.op, secret: 'PW_PROTECTED_FILE' } }));
    },
    { fetchFn: relay.fetchFn },
  );
  t.after(async () => {
    try { await adapter({ op: 'revoke', id: exportId }); } catch {}
    listener.close();
    for (const p of openOwnerPorts) p.close();
  });

  const pub = await adapter({
    op: 'publish', publisher_pid: 3, owner_uid: 101,
    id: exportId, name: 'vault-share', expires_at: Date.now() + 120_000,
    transports: ['relay'], write: true, execute: false, password: realPassword,
  });
  assert.match(pub.exporter_key_id, KID_RE);

  // Verify stored relay metadata contains ONLY public `password_protected: true` + 32-byte `export_salt` + `exporter_key_id`.
  const storedExport = await relay.getDo(`export:${exportId}`).state.storage.get('export');
  assert.equal(storedExport.password_protected, true);
  assert.equal(Buffer.from(storedExport.export_salt, 'base64url').length, 32);
  assert.equal(storedExport.exporter_key_id, pub.exporter_key_id);
  assert.equal(Object.hasOwn(storedExport, 'password'), false);
  assert.equal(Object.hasOwn(storedExport, 'verifier'), false);

  // 1. Empty password rejected with EACCES and zero /admit calls.
  const cEmpty = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
  await assert.rejects(
    connectExportTransport(cEmpty.port, {
      id: exportId, password: '', transport: 'relay',
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: pub.exporter_key_id,
      fetchFn: relay.fetchFn,
    }, credHeader(mounterIdentity)),
    err => err.errno === 'EACCES',
  );
  assert.equal(admitCount, 0);

  // 2. Valid password succeeds via in-tunnel mutual HMAC-SHA-384 PSK_PROOF/PSK_ACK and matching SAS.
  // First RPC also verifies `deferAccept` buffers decrypted requests until exporter verifies PSK_PROOF + redeems /admit.
  const cOk = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket, onSasFingerprint: d => mounterSas.push(d) });
  const client = await connectExportTransport(
    cOk.port,
    {
      id: exportId, password: realPassword, writable: true, transport: 'relay',
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: pub.exporter_key_id,
      fetchFn: relay.fetchFn,
    },
    credHeader(mounterIdentity),
  );
  t.after(() => client.close());
  assert.deepEqual(await client.request({ op: 'read' }), { op: 'read', secret: 'PW_PROTECTED_FILE' });
  assert.equal(admitCount, 1);
  assert.equal(ownerSas[0].sasFingerprint, mounterSas[0].sasFingerprint);

  // 3. 5 wrong password attempts by stranger fail in-tunnel PSK_PROOF verification (-> EACCES), NEVER calling /admit!
  for (let i = 0; i < 5; i++) {
    const cBad = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    await assert.rejects(
      connectExportTransport(
        cBad.port,
        {
          id: exportId, password: wrongPassword, transport: 'relay',
          identitySeed: strangerKp.seed.slice(), expectedPeerKeyId: pub.exporter_key_id,
          fetchFn: relay.fetchFn,
        },
        credHeader(strangerIdentity),
      ),
      err => err.errno === 'EACCES',
    );
  }
  assert.equal(admitCount, 1, 'wrong-password peers must NEVER be admitted to exportd');

  // 4. 6th attempt by stranger is immediately rate-limited with EAGAIN by the exporter!
  const cLimited = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
  await assert.rejects(
    connectExportTransport(
      cLimited.port,
      {
        id: exportId, password: wrongPassword, transport: 'relay',
        identitySeed: strangerKp.seed.slice(), expectedPeerKeyId: pub.exporter_key_id,
        fetchFn: relay.fetchFn,
      },
      credHeader(strangerIdentity),
    ),
    err => err.errno === 'EAGAIN',
  );
  assert.equal(admitCount, 1);

  // 5. Legitimate peer (mounterIdentity) with the correct password STILL succeeds (successful attempts are refunded).
  const cOk2 = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
  const client2 = await connectExportTransport(
    cOk2.port,
    {
      id: exportId, password: realPassword, transport: 'relay',
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: pub.exporter_key_id,
      fetchFn: relay.fetchFn,
    },
    credHeader(mounterIdentity),
  );
  t.after(() => client2.close());
  assert.deepEqual(await client2.request({ op: 'stat' }), { op: 'stat', secret: 'PW_PROTECTED_FILE' });
  assert.equal(admitCount, 2);

  // 6. Verify neither realPassword nor wrongPassword EVER appeared in any HTTP request, WS frame, or DO storage!
  for (const req of relay.httpLog) {
    assert.equal(req.bodyText.includes(realPassword), false, `HTTP ${req.path} leaked real password`);
    assert.equal(req.bodyText.includes(wrongPassword), false, `HTTP ${req.path} leaked wrong password`);
    if (req.bodyText) {
      const parsed = JSON.parse(req.bodyText);
      assert.equal(Object.hasOwn(parsed, 'password'), false, `HTTP ${req.path} included password key`);
    }
  }
  assert.equal(containsNeedleInWire(relay.wireLog, realPassword), false);
  assert.equal(containsNeedleInWire(relay.wireLog, wrongPassword), false);
  for (const [name, store] of relay.storages) {
    const dump = JSON.stringify([...store.records.entries()]);
    assert.equal(dump.includes(realPassword), false, `storage ${name} leaked password`);
    assert.equal(dump.includes(wrongPassword), false, `storage ${name} leaked wrong password`);
  }

  // 7. Defense-in-depth: exportRelayRpc directly refuses non-empty password.
  await assert.rejects(
    exportRelayRpc({ op: 'publish', id: exportId, password: 'leak', expires_at: Date.now() + 60_000 }, {}, { fetchFn: relay.fetchFn }),
    err => err.errno === 'EINVAL',
  );
});

test('supplying password for unprotected share and relay PSK-stripping downgrade both fail closed', async t => {
  const relay = createRelayHarness();
  const exportId = crypto.randomUUID();
  const listener = mountListener({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
  const adapter = exportRelayAdapter(
    async () => ({ port: listener.port, session: 'sess-open', credential: credHeader(ownerIdentity) }),
    async ({ export_id, session, ticket }) => {
      await exportRelayRpc({ op: 'admit', id: export_id, session, ticket }, credHeader(ownerIdentity)(), { fetchFn: relay.fetchFn });
    },
    { fetchFn: relay.fetchFn },
  );
  t.after(async () => {
    try { await adapter({ op: 'revoke', id: exportId }); } catch {}
    listener.close();
  });
  await adapter({
    op: 'publish', publisher_pid: 4, owner_uid: 101,
    id: exportId, name: 'open', expires_at: Date.now() + 60_000,
    transports: ['relay'], write: false, execute: false, password: '',
  });
  const c = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
  await assert.rejects(
    connectExportTransport(c.port, { id: exportId, password: 'unexpected', transport: 'relay', fetchFn: relay.fetchFn }, credHeader(mounterIdentity)),
    err => err.errno === 'EACCES',
  );

  // Tampered relay `ready` flipping `password_protected: true -> false` fails closed with EACCES!
  const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
  class DowngradeWS {
    static OPEN = 1;
    constructor() {
      this.readyState = 1;
      this.bufferedAmount = 0;
      queueMicrotask(() => {
        this.onmessage?.({
          data: JSON.stringify({
            type: 'ready',
            role: 'target',
            expires: Date.now() + 60_000,
            relay_session_nonce: nonce,
            exporter_id: 'exporter:1:a',
            mounter_id: 'mounter:2:b',
            password_protected: false,
          }),
        });
      });
    }
    send() {}
    close() { this.readyState = 3; }
  }
  const mt = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: DowngradeWS });
  const client = attachPortTransport(mt.port);
  await assert.rejects(
    client.connect({
      transport: 'relay',
      expires: Date.now() + 60_000,
      url: `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=t`,
      relaySessionNonce: nonce,
      exporterId: 'exporter:1:a',
      mounterId: 'mounter:2:b',
      passwordProtected: true,
      psk: new Uint8Array(48).fill(7),
    }),
    err => err.errno === 'EACCES',
  );
});

test('pre-ClientFinished gate rejects bare FRAME_DATA, forged ClientFinished, and pre-ClientHello ops', async () => {
  const pqc = await loadPqcTunnel();
  const exportId = crypto.randomUUID();

  async function runRogueAttempt(mode) {
    const nonceBytes = crypto.getRandomValues(new Uint8Array(32));
    const nonceB64 = pqc.wasm_encode_base64url(nonceBytes);
    const exporterId = 'exporter:1:owner';
    const mounterId = 'mounter:2:rogue';
    const prologue = pqc.wasm_build_prologue('shared-mount', exportId, nonceBytes, mounterId, exporterId);
    const rogueId = pqc.wasm_generate_identity_keypair();
    const ownerId = pqc.wasm_generate_identity_keypair();

    let serverWs = null;
    let resolveWsReady;
    const wsReadyPromise = new Promise(r => { resolveWsReady = r; });
    const ownerReceivedFrames = [];
    let closedErrno = null;
    let resolveClosed;
    const closedDone = new Promise(r => { resolveClosed = r; });
    let resolveServerHello;
    const serverHelloPromise = new Promise(r => { resolveServerHello = r; });

    class HarnessWS {
      static OPEN = 1;
      constructor() {
        this.readyState = 1;
        this.bufferedAmount = 0;
        serverWs = this;
        queueMicrotask(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: 'ready', role: 'owner', expires: Date.now() + 60_000,
              relay_session_nonce: nonceB64, exporter_id: exporterId, mounter_id: mounterId,
              password_protected: false,
            }),
          });
          resolveWsReady();
        });
      }
      send(data) {
        if (data instanceof ArrayBuffer) {
          const u8 = new Uint8Array(data);
          const len = new DataView(u8.buffer).getUint32(0);
          resolveServerHello(u8.slice(4, 4 + len));
        }
      }
      close() { this.readyState = 3; }
    }

    const owner = mountTransport({
      p2p: false,
      origin: ORIGIN,
      WebSocket: HarnessWS,
      identitySeed: ownerId.seed,
      nonceCache: new pqc.WasmNonceReplayCache(16),
    });
    owner.port.onmessage = ({ data }) => {
      if (data.type === 'frame') ownerReceivedFrames.push(data.bytes);
      if (data.type === 'closed') { closedErrno = data.errno; resolveClosed(); }
    };
    owner.port.start();
    owner.port.postMessage({
      type: 'connect',
      role: 'owner',
      transport: 'relay',
      expires: Date.now() + 60_000,
      url: `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=t`,
    });

    await wsReadyPromise;

    if (mode === 'pre-client-hello-data') {
      serverWs.onmessage({ data: wrapWire(new Uint8Array([0x10, 0, 0, 0, 0])) });
      await closedDone;
      assert.equal(closedErrno, 'EACCES');
      assert.equal(ownerReceivedFrames.length, 0);
      assert.equal(owner.established, false);
      return;
    }

    const init = new pqc.WasmTunnelInitiator(rogueId.seed.slice(), prologue, 'stream', ownerId.public_key, null, true, null);
    const ch = init.client_hello();
    serverWs.onmessage({ data: wrapWire(ch) });
    const sh = await serverHelloPromise;
    assert.equal(sh[0], 0x02);
    assert.equal(owner.established, false, 'responder MUST NOT be established before ClientFinished');

    const rogueSession = init.finish(sh);
    init.free();
    const statPayload = enc.encode(JSON.stringify({ type: 'request', request_id: 1, request: { op: 'stat', path: '/secret' } }));
    const piggybacked = rogueSession.seal_with_client_finished(statPayload);
    rogueSession.close();
    rogueSession.free();

    if (mode === 'bare-data-without-cf') {
      // Strip the 49-byte ClientFinished and send the validly encrypted FRAME_DATA alone!
      const bareDataFrame = piggybacked.slice(CLIENT_FINISHED_BYTES);
      assert.equal(bareDataFrame[0], 0x10);
      serverWs.onmessage({ data: wrapWire(bareDataFrame) });
    } else if (mode === 'forged-standalone-cf') {
      const badCf = piggybacked.slice(0, CLIENT_FINISHED_BYTES);
      badCf[10] ^= 0x01;
      serverWs.onmessage({ data: wrapWire(badCf) });
    } else if (mode === 'forged-piggybacked-cf') {
      const badPiggy = piggybacked.slice();
      badPiggy[20] ^= 0x80;
      serverWs.onmessage({ data: wrapWire(badPiggy) });
    }

    await closedDone;
    assert.equal(closedErrno, 'EACCES');
    assert.equal(ownerReceivedFrames.length, 0, `${mode}: ZERO mount ops may execute before valid ClientFinished`);
    assert.equal(owner.established, false);
  }

  await runRogueAttempt('pre-client-hello-data');
  await runRogueAttempt('bare-data-without-cf');
  await runRogueAttempt('forged-standalone-cf');
  await runRogueAttempt('forged-piggybacked-cf');
});

test('piggybacked ClientFinished || first_frame succeeds (and splits cleanly above MAX_PIGGYBACK_PLAINTEXT_BYTES)', async t => {
  const { ownerKp, mounterKp } = await makePeerKeypairs();
  const { DirectWS, captured } = makeDirectWsFactory();
  const exportId = crypto.randomUUID();
  const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=t`;

  const owner = mountTransport({
    p2p: false, origin: ORIGIN, WebSocket: DirectWS,
    identitySeed: ownerKp.seed.slice(), expectedPeerKeyId: mounterKp.key_id_hex,
  });
  const target = mountTransport({
    p2p: false, origin: ORIGIN, WebSocket: DirectWS, piggybackClientFinished: true,
    identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
  });
  t.after(() => { owner.close(); target.close(); });

  const server = attachMockOsfsServer(owner.port, req => ({ Ok: { got: req.tag } }));
  owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });

  const client = attachPortTransport(target.port);
  await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });

  // Responder is NOT established yet until the piggybacked first frame arrives!
  assert.equal(owner.established, false);
  const res1 = await client.request({ op: 'stat', tag: 'first-piggybacked' });
  assert.deepEqual(res1, { got: 'first-piggybacked' });
  assert.equal(owner.established, true);
  assert.equal(owner.sasFingerprint, client.sasFingerprint);

  // Confirm Flight 3 on wire was combined (length > 49 bytes starting with 0x03).
  const cfFrames = captured.filter(e => e.data instanceof Uint8Array && e.data[4] === 0x03);
  assert.equal(cfFrames.length, 1);
  assert.ok(cfFrames[0].data.byteLength > 4 + CLIENT_FINISHED_BYTES, 'expected piggybacked ClientFinished || FRAME_DATA');

  // Subsequent frame flows cleanly on seq = 1.
  const res2 = await client.request({ op: 'read', tag: 'second-normal' });
  assert.deepEqual(res2, { got: 'second-normal' });
  assert.equal(server.ops.length, 2);

  // Also test boundary where first piggybacked raw payload is MAX_PIGGYBACK_PLAINTEXT_BYTES + 1
  // (must auto-split into standalone 49B ClientFinished + data frame <= 384 KiB!).
  const { DirectWS: DirectWS2, captured: cap2 } = makeDirectWsFactory();
  const url2 = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=t2`;
  const owner2 = mountTransport({
    p2p: false, origin: ORIGIN, WebSocket: DirectWS2,
    identitySeed: ownerKp.seed.slice(), expectedPeerKeyId: mounterKp.key_id_hex,
  });
  const target2 = mountTransport({
    p2p: false, origin: ORIGIN, WebSocket: DirectWS2, piggybackClientFinished: true,
    identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
  });
  t.after(() => { owner2.close(); target2.close(); });
  let gotBytes;
  const gotDone = new Promise(r => { gotBytes = r; });
  owner2.port.onmessage = ({ data }) => { if (data.type === 'frame') gotBytes(new Uint8Array(data.bytes)); };
  owner2.port.start();
  owner2.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url: url2 });
  const targetReady = new Promise(r => { target2.port.onmessage = ({ data }) => { if (data.type === 'ready') r(); }; });
  target2.port.start();
  target2.port.postMessage({ type: 'connect', role: 'target', transport: 'relay', expires: Date.now() + 60_000, url: url2 });
  await targetReady;

  const big = new Uint8Array(MAX_PIGGYBACK_PLAINTEXT_BYTES + 1).fill(0x5a);
  target2.port.postMessage({ type: 'frame', bytes: big.slice().buffer });
  const recv = await gotDone;
  assert.equal(recv.byteLength, big.byteLength);
  assert.equal(recv[0], 0x5a);
  assert.equal(recv[recv.byteLength - 1], 0x5a);
  for (const frame of cap2) {
    if (frame.data instanceof Uint8Array) {
      assert.ok(frame.data.byteLength <= MAX_RELAY_FRAME_BYTES);
    }
  }
});

test('shared WasmNonceReplayCache rejects replayed ClientHello nonces on exporter', async () => {
  const pqc = await loadPqcTunnel();
  const sharedCache = new pqc.WasmNonceReplayCache(64);
  const ownerId = pqc.wasm_generate_identity_keypair();
  const clientId = pqc.wasm_generate_identity_keypair();
  const exportId = crypto.randomUUID();
  const nonceBytes = crypto.getRandomValues(new Uint8Array(32));
  const nonceB64 = pqc.wasm_encode_base64url(nonceBytes);
  const prologue = pqc.wasm_build_prologue('shared-mount', exportId, nonceBytes, 'mounter:2:b', 'exporter:1:a');

  const init = new pqc.WasmTunnelInitiator(clientId.seed.slice(), prologue, 'stream', ownerId.public_key, null, true, null);
  const clientHello = init.client_hello();
  init.free();

  const runWithHello = async () => {
    let ws;
    let resolveWsReady;
    const wsReadyPromise = new Promise(r => { resolveWsReady = r; });
    let outcome;
    const done = new Promise(r => { outcome = r; });
    class OneWS {
      static OPEN = 1;
      constructor() {
        this.readyState = 1;
        this.bufferedAmount = 0;
        ws = this;
        queueMicrotask(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: 'ready', role: 'owner', expires: Date.now() + 60_000,
              relay_session_nonce: nonceB64, exporter_id: 'exporter:1:a', mounter_id: 'mounter:2:b',
              password_protected: false,
            }),
          });
          resolveWsReady();
        });
      }
      send(data) {
        if (data instanceof ArrayBuffer) outcome({ ok: true, len: data.byteLength });
      }
      close() { this.readyState = 3; }
    }
    const mt = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: OneWS,
      identitySeed: ownerId.seed, nonceCache: sharedCache,
    });
    mt.port.onmessage = ({ data }) => { if (data.type === 'closed') outcome({ ok: false, errno: data.errno }); };
    mt.port.start();
    mt.port.postMessage({
      type: 'connect', role: 'owner', transport: 'relay',
      expires: Date.now() + 60_000, url: `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=t`,
    });
    await wsReadyPromise;
    ws.onmessage({ data: wrapWire(clientHello) });
    const res = await done;
    mt.close();
    return res;
  };

  const first = await runWithHello();
  assert.equal(first.ok, true);
  assert.equal(sharedCache.len(), 1);

  const replayed = await runWithHello();
  assert.deepEqual(replayed, { ok: false, errno: 'EACCES' });
  sharedCache.free();
});

test('plaintext fallback frames and tampered ciphertext are rejected fail-closed on negotiated sessions', async t => {
  const { ownerKp, mounterKp } = await makePeerKeypairs();
  const ownerPin = () => ({ identitySeed: ownerKp.seed.slice(), expectedPeerKeyId: mounterKp.key_id_hex });
  const targetPin = () => ({ identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex });
  const exportId = crypto.randomUUID();

  // 1. Plaintext JSON `send` command on mountTransport port rejected with EACCES.
  {
    const { DirectWS } = makeDirectWsFactory();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=1`;
    const owner = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: DirectWS, ...ownerPin() });
    const target = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: DirectWS, ...targetPin() });
    t.after(() => { owner.close(); target.close(); });
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    const closed = new Promise(r => {
      const p = client.takePort();
      p.onmessage = ({ data }) => { if (data.type === 'closed') r(data.errno); };
      p.start();
      p.postMessage({ type: 'send', message: { type: 'request', request_id: 1, request: { op: 'stat' } } });
    });
    assert.equal(await closed, 'EACCES');
  }

  // 2. Plaintext JSON `request` / `reply` injected onto WebSocket rejected with EACCES.
  {
    const wsInstances = [];
    const { DirectWS } = makeDirectWsFactory();
    class SpyWS extends DirectWS {
      constructor(u) { super(u); wsInstances.push(this); }
    }
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=2`;
    const owner = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: SpyWS, ...ownerPin() });
    const target = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: SpyWS, ...targetPin() });
    t.after(() => { owner.close(); target.close(); });
    let ownerErrno;
    const ownerClosed = new Promise(r => { ownerErrno = r; });
    owner.port.onmessage = ({ data }) => { if (data.type === 'closed') ownerErrno(data.errno); };
    owner.port.start();
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    wsInstances[0].onmessage({ data: JSON.stringify({ type: 'request', request_id: 1, request: { op: 'stat' } }) });
    assert.equal(await ownerClosed, 'EACCES');
  }

  // 3. Unencrypted binary JSON frame `[len][{"type":"request"}]` injected onto established stream rejected with EACCES.
  {
    const wsInstances = [];
    const { DirectWS } = makeDirectWsFactory();
    class SpyWS extends DirectWS {
      constructor(u) { super(u); wsInstances.push(this); }
    }
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=3`;
    const owner = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: SpyWS, ...ownerPin() });
    const target = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: SpyWS, ...targetPin() });
    t.after(() => { owner.close(); target.close(); });
    let ownerErrno;
    const ownerClosed = new Promise(r => { ownerErrno = r; });
    const leakedFrames = [];
    owner.port.onmessage = ({ data }) => {
      if (data.type === 'frame') leakedFrames.push(data.bytes);
      if (data.type === 'closed') ownerErrno(data.errno);
    };
    owner.port.start();
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    await new Promise(r => setTimeout(r, 10));
    wsInstances[0].onmessage({ data: wrapWire(enc.encode(JSON.stringify({ type: 'request', request_id: 9 }))) });
    assert.equal(await ownerClosed, 'EACCES');
    assert.equal(leakedFrames.length, 0);
  }

  // 4. 1-bit flip in encrypted FRAME_DATA fails AEAD authentication and closes session with EACCES.
  {
    const { DirectWS } = makeDirectWsFactory();
    class FlipFirstDataWS extends DirectWS {
      send(data) {
        if (data instanceof ArrayBuffer) {
          const u8 = new Uint8Array(data.slice(0));
          if (u8.byteLength > 20 && u8[4] === 0x10) {
            u8[u8.byteLength - 1] ^= 0x01; // flip last bit of GCM tag
            super.send(u8.buffer);
            return;
          }
        }
        super.send(data);
      }
    }
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=4`;
    const owner = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: FlipFirstDataWS, ...ownerPin() });
    const target = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: FlipFirstDataWS, ...targetPin() });
    t.after(() => { owner.close(); target.close(); });
    let ownerErrno;
    const ownerClosed = new Promise(r => { ownerErrno = r; });
    owner.port.onmessage = ({ data }) => { if (data.type === 'closed') ownerErrno(data.errno); };
    owner.port.start();
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    const [errno] = await Promise.all([
      ownerClosed,
      assert.rejects(client.request({ op: 'stat', path: '/x' })),
    ]);
    assert.equal(errno, 'EACCES');
  }

  // 5. Negotiated `attachPortTransport` rejects `{ type: 'message' }` plaintext JSON with EACCES.
  {
    const { port1, port2 } = new MessageChannel();
    t.after(() => { port1.close(); port2.close(); });
    const client = attachPortTransport(port2);
    port1.onmessage = ({ data }) => {
      if (data.type === 'connect') port1.postMessage({ type: 'ready', mode: 'relay', sasFingerprint: 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF', peerKeyIdHex: '0'.repeat(96) });
    };
    port1.start();
    await client.connect({ url: '/api/mounts/channel/x/y', expires: Date.now() + 60_000, transport: 'relay' });
    const pending = client.request({ op: 'stat' });
    port1.postMessage({ type: 'message', message: { type: 'reply', request_id: 1, result: { Ok: {} } } });
    await assert.rejects(pending, err => err.errno === 'EACCES');
  }

  // 6. Plaintext JSON string injected onto WebRTC DataChannel rejected fail-closed with EACCES.
  {
    const { DirectWS } = makeDirectWsFactory();
    const pcs = [];
    const BaseRTC = createMockRtcClass([], 65536);
    class SpyRTC extends BaseRTC {
      constructor() { super(); pcs.push(this); }
    }
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=6`;
    const owner = mountTransport({ p2p: true, origin: ORIGIN, WebSocket: DirectWS, RTCPeerConnection: SpyRTC, ...ownerPin() });
    const target = mountTransport({ p2p: true, origin: ORIGIN, WebSocket: DirectWS, RTCPeerConnection: SpyRTC, ...targetPin() });
    t.after(() => { owner.close(); target.close(); });
    let ownerErrno;
    const ownerClosed = new Promise(r => { ownerErrno = r; });
    owner.port.onmessage = ({ data }) => { if (data.type === 'closed') ownerErrno(data.errno); };
    owner.port.start();
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'p2p', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'p2p', expires: Date.now() + 60_000, url });
    pcs[0]._dc.onmessage({ data: JSON.stringify({ type: 'request', request_id: 1, request: { op: 'stat' } }) });
    assert.equal(await ownerClosed, 'EACCES');
  }
});

test('384 KiB frame budget boundary: exact MAX_TUNNEL_PLAINTEXT_BYTES succeeds over relay + p2p; +1 byte rejects with E2BIG', async t => {
  const { ownerKp, mounterKp } = await makePeerKeypairs();
  // 1. Relay exact boundary: 393,183 plaintext -> 393,212 sealed -> 393,216 wire (exact 384 KiB!)
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    const listener = mountListener({
      p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
      expectedClientKeyId: { uid: mounterIdentity.id, keyIdHex: mounterKp.key_id_hex },
    });
    let receivedBuf = null;
    let resolveRecv;
    const recvDone = new Promise(r => { resolveRecv = r; });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-b', credential: credHeader(ownerIdentity) }),
      async ({ export_id, session, ticket, port }) => {
        await exportRelayRpc({ op: 'admit', id: export_id, session, ticket }, credHeader(ownerIdentity)(), { fetchFn: relay.fetchFn });
        port.onmessage = ({ data }) => {
          if (data.type === 'frame') { receivedBuf = new Uint8Array(data.bytes); resolveRecv(); }
        };
        port.start();
      },
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => {
      try { await adapter({ op: 'revoke', id: exportId }); } catch {}
      listener.close();
    });
    const pub = await adapter({
      op: 'publish', publisher_pid: 5, owner_uid: 101,
      id: exportId, name: 'budget', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: true, execute: false,
    });
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const client = await connectExportTransport(
      connector.port,
      {
        id: exportId, writable: true, transport: 'relay',
        identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: pub.exporter_key_id,
        fetchFn: relay.fetchFn,
      },
      credHeader(mounterIdentity),
    );
    // Also verifies `takePort()` handoff preserves full pqc-tunnel E2EE!
    const rawPort = client.takePort();
    let closedErrno;
    const closedDone = new Promise(r => { closedErrno = r; });
    rawPort.onmessage = ({ data }) => { if (data.type === 'closed') closedErrno(data.errno); };
    rawPort.start();
    t.after(() => rawPort.close());

    const exact = new Uint8Array(MAX_TUNNEL_PLAINTEXT_BYTES);
    for (let i = 0; i < exact.length; i++) exact[i] = (i * 31) & 0xff;
    rawPort.postMessage({ type: 'frame', bytes: exact.slice().buffer });
    await recvDone;
    assert.equal(receivedBuf.byteLength, MAX_TUNNEL_PLAINTEXT_BYTES);
    assert.deepEqual(receivedBuf, exact);
    const maxWireSeen = Math.max(...relay.wireLog.filter(e => e.data instanceof Uint8Array).map(e => e.data.byteLength));
    assert.equal(maxWireSeen, MAX_RELAY_FRAME_BYTES, 'wire frame must equal exact 384 KiB');

    // +1 byte (393,184 bytes) MUST fail with E2BIG on sender before touching the relay!
    const over = new Uint8Array(MAX_TUNNEL_PLAINTEXT_BYTES + 1);
    const logCountBefore = relay.wireLog.length;
    rawPort.postMessage({ type: 'frame', bytes: over.buffer });
    assert.equal(await closedDone, 'E2BIG');
    const newBigFrames = relay.wireLog.slice(logCountBefore).filter(e => e.data instanceof Uint8Array && e.data.byteLength > MAX_RELAY_FRAME_BYTES);
    assert.equal(newBigFrames.length, 0);
  }

  // 2. attachPortTransport.request() exact MAX_OSFS_PLAINTEXT_BYTES (393,179) vs +1 (393,180 -> E2BIG).
  {
    const { DirectWS, captured } = makeDirectWsFactory();
    const exportId = crypto.randomUUID();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=b`;
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: ownerKp.seed.slice(), expectedPeerKeyId: mounterKp.key_id_hex,
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => { owner.close(); target.close(); });
    attachMockOsfsServer(owner.port, req => ({ Ok: { len: req.data.length } }));
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });

    const overheadJson = enc.encode(JSON.stringify({ type: 'request', request_id: 1, request: { op: 'write', data: '' } })).byteLength;
    const exactStr = 'x'.repeat(MAX_OSFS_PLAINTEXT_BYTES - overheadJson);
    const okReply = await client.request({ op: 'write', data: exactStr });
    assert.equal(okReply.len, exactStr.length);
    const maxWire = Math.max(...captured.filter(e => e.data instanceof Uint8Array).map(e => e.data.byteLength));
    assert.equal(maxWire, MAX_RELAY_FRAME_BYTES);

    const overheadJson2 = enc.encode(JSON.stringify({ type: 'request', request_id: 2, request: { op: 'write', data: '' } })).byteLength;
    const overStr = 'x'.repeat(MAX_OSFS_PLAINTEXT_BYTES - overheadJson2 + 1);
    await assert.rejects(client.request({ op: 'write', data: overStr }), err => err.errno === 'E2BIG');
  }

  // 3. WebRTC P2P exact 384 KiB boundary (393,183 plaintext -> 393,216 wire fragmented into 6x 65536 SCTP chunks).
  {
    const { DirectWS } = makeDirectWsFactory();
    const dcLog = [];
    const MockRTC = createMockRtcClass(dcLog, 65536);
    const exportId = crypto.randomUUID();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=p2p-max`;
    const owner = mountTransport({
      p2p: true, origin: ORIGIN, WebSocket: DirectWS, RTCPeerConnection: MockRTC,
      identitySeed: ownerKp.seed.slice(), expectedPeerKeyId: mounterKp.key_id_hex,
    });
    const target = mountTransport({
      p2p: true, origin: ORIGIN, WebSocket: DirectWS, RTCPeerConnection: MockRTC,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => { owner.close(); target.close(); });
    let got = null, resolveGot;
    const gotDone = new Promise(r => { resolveGot = r; });
    owner.port.onmessage = ({ data }) => { if (data.type === 'frame') { got = new Uint8Array(data.bytes); resolveGot(); } };
    owner.port.start();
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'p2p', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'p2p', expires: Date.now() + 60_000, url });
    const rawPort = client.takePort();
    t.after(() => rawPort.close());
    const exact = new Uint8Array(MAX_TUNNEL_PLAINTEXT_BYTES);
    for (let i = 0; i < exact.length; i++) exact[i] = (i * 17) & 0xff;
    dcLog.length = 0;
    rawPort.postMessage({ type: 'frame', bytes: exact.slice().buffer });
    await gotDone;
    assert.deepEqual(got, exact);
    const totalDcBytes = dcLog.reduce((acc, e) => acc + e.data.byteLength, 0);
    assert.equal(totalDcBytes, MAX_RELAY_FRAME_BYTES);
    assert.equal(dcLog.length, 6);
  }
});

test('PCS rekeying: explicit bidirectional epoch 0 -> 1 -> 2 AND automatic needs_rekey() queue+flush', async t => {
  const { ownerKp, mounterKp } = await makePeerKeypairs();
  // 1. Explicit bidirectional PCS rekey across epochs 0 -> 1 -> 2 with wire epoch verification.
  {
    const { DirectWS, captured } = makeDirectWsFactory();
    const exportId = crypto.randomUUID();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=rk1`;
    const ownerRekeys = [];
    const targetRekeys = [];
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: ownerKp.seed.slice(), expectedPeerKeyId: mounterKp.key_id_hex,
      onRekey: d => ownerRekeys.push(d),
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
      onRekey: d => targetRekeys.push(d),
    });
    t.after(() => { owner.close(); target.close(); });
    attachMockOsfsServer(owner.port, req => ({ Ok: { seq: req.seq } }));
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });

    assert.deepEqual(await client.request({ op: 'stat', seq: 0 }), { seq: 0 });
    assert.equal(target.sendEpoch, 0);
    assert.equal(owner.sendEpoch, 0);

    // Mounter initiates rekey 0 -> 1
    const rk1 = await client.rekey();
    assert.equal(rk1.epoch, 1);
    assert.equal(target.sendEpoch, 1);
    assert.equal(owner.sendEpoch, 1);
    assert.deepEqual(await client.request({ op: 'stat', seq: 1 }), { seq: 1 });

    // Exporter initiates rekey 1 -> 2
    const ownerRk2Done = new Promise(resolve => {
      const check = () => (owner.sendEpoch === 2 && target.sendEpoch === 2 ? resolve() : setTimeout(check, 5));
      check();
    });
    assert.equal(owner.rekey(), true);
    await ownerRk2Done;
    assert.deepEqual(await client.request({ op: 'stat', seq: 2 }), { seq: 2 });
    assert.equal(ownerRekeys.map(r => r.epoch).join(','), '1,2');
    assert.equal(targetRekeys.map(r => r.epoch).join(','), '1,2');

    // Confirm real encrypted 0x11 (RekeyInit), 0x12 (RekeyResp), and epoch 0, 1, 2 data frames on wire!
    const dataEpochs = new Set();
    let sawRekeyInit = false, sawRekeyResp = false;
    for (const entry of captured) {
      if (!(entry.data instanceof Uint8Array) || entry.data.byteLength < 17) continue;
      const ft = entry.data[4];
      const ep = new DataView(entry.data.buffer, entry.data.byteOffset, entry.data.byteLength).getUint32(5);
      if (ft === 0x10) dataEpochs.add(ep);
      if (ft === 0x11) sawRekeyInit = true;
      if (ft === 0x12) sawRekeyResp = true;
    }
    assert.equal(sawRekeyInit, true);
    assert.equal(sawRekeyResp, true);
    assert.deepEqual([...dataEpochs].sort(), [0, 1, 2]);
  }

  // 2. Automatic `needs_rekey()` path using real WASM crypto wrapped with a low record threshold (2 frames).
  {
    const realPqc = await loadPqcTunnel();
    function wrapSession(inner) {
      let epochFrames = 0;
      let lastEpoch = inner.send_epoch();
      return {
        is_established: () => inner.is_established(),
        is_initiator: () => inner.is_initiator(),
        send_epoch: () => inner.send_epoch(),
        recv_epoch: () => inner.recv_epoch(),
        needs_rekey: () => {
          if (inner.send_epoch() !== lastEpoch) { lastEpoch = inner.send_epoch(); epochFrames = 0; }
          return epochFrames >= 2 || inner.needs_rekey();
        },
        has_pending_rekey: () => inner.has_pending_rekey(),
        sas_fingerprint: () => inner.sas_fingerprint(),
        peer_key_id_hex: () => inner.peer_key_id_hex(),
        take_client_finished: () => inner.take_client_finished(),
        seal: pt => {
          if (inner.send_epoch() !== lastEpoch) { lastEpoch = inner.send_epoch(); epochFrames = 0; }
          const out = inner.seal(pt);
          epochFrames++;
          return out;
        },
        seal_with_client_finished: pt => { epochFrames++; return inner.seal_with_client_finished(pt); },
        open: frame => {
          const out = inner.open(frame);
          if (inner.send_epoch() !== lastEpoch) { lastEpoch = inner.send_epoch(); epochFrames = 0; }
          return out;
        },
        initiate_rekey: () => inner.initiate_rekey(),
        close: () => inner.close(),
        free: () => inner.free(),
      };
    }
    const wrappedPqc = {
      wasm_frame_overhead: () => realPqc.wasm_frame_overhead(),
      wasm_build_prologue: (...a) => realPqc.wasm_build_prologue(...a),
      wasm_decode_base64url: s => realPqc.wasm_decode_base64url(s),
      wasm_encode_base64url: b => realPqc.wasm_encode_base64url(b),
      wasm_generate_identity_keypair: () => realPqc.wasm_generate_identity_keypair(),
      WasmNonceReplayCache: realPqc.WasmNonceReplayCache,
      WasmTunnelInitiator: class {
        constructor(...a) { this._i = new realPqc.WasmTunnelInitiator(...a); }
        client_hello() { return this._i.client_hello(); }
        finish(sh) { return wrapSession(this._i.finish(sh)); }
        free() { this._i.free(); }
      },
      WasmTunnelResponder: realPqc.WasmTunnelResponder,
    };

    const { DirectWS } = makeDirectWsFactory();
    const exportId = crypto.randomUUID();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=rk2`;
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: ownerKp.seed.slice(), expectedPeerKeyId: mounterKp.key_id_hex,
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
      pqcOptions: { wasmModule: wrappedPqc },
    });
    t.after(() => { owner.close(); target.close(); });
    const receivedSeqs = [];
    attachMockOsfsServer(owner.port, req => {
      receivedSeqs.push(req.seq);
      return { Ok: { seq: req.seq } };
    });
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });

    // Send 4 pipelined frames in one burst: frame 1 & 2 hit `needs_rekey() === true`, triggering
    // `initiate_rekey()`; frames 3 & 4 queue in `pendingAfterRekey` and flush cleanly in FIFO order on epoch 1!
    const replies = await Promise.all([
      client.request({ op: 'read', seq: 1 }),
      client.request({ op: 'read', seq: 2 }),
      client.request({ op: 'read', seq: 3 }),
      client.request({ op: 'read', seq: 4 }),
    ]);
    assert.deepEqual(replies.map(r => r.seq), [1, 2, 3, 4]);
    assert.deepEqual(receivedSeqs, [1, 2, 3, 4]);
    assert.ok(target.sendEpoch >= 1, `expected automatic rekey epoch >= 1, got ${target.sendEpoch}`);
    assert.ok(owner.sendEpoch >= 1);
  }
});

test('pinned ML-DSA-87 peer identity succeeds when matched and fails closed on mismatch or wrong relay nonce', async t => {
  const pqc = await loadPqcTunnel();
  const ownerId = pqc.wasm_generate_identity_keypair();
  const mounterId = pqc.wasm_generate_identity_keypair();
  const wrongId = pqc.wasm_generate_identity_keypair();
  const exportId = crypto.randomUUID();

  // Matching pinned key IDs succeed.
  {
    const { DirectWS } = makeDirectWsFactory();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=pin1`;
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: ownerId.seed, peerKeyId: mounterId.key_id,
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterId.seed, peerPublicKey: ownerId.public_key,
    });
    t.after(() => { owner.close(); target.close(); });
    attachMockOsfsServer(owner.port, () => ({ Ok: { pinned: true } }));
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    assert.equal(client.peerKeyIdHex, ownerId.key_id_hex);
    assert.deepEqual(await client.request({ op: 'stat' }), { pinned: true });
    assert.equal(owner.peerKeyIdHex, mounterId.key_id_hex);
  }

  // Wrong pinned peerPublicKey causes responder to reject expected_id_kid_r mismatch (EACCES) and fail connect.
  {
    const { DirectWS } = makeDirectWsFactory();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=pin2`;
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: ownerId.seed,
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterId.seed, peerPublicKey: wrongId.public_key,
    });
    t.after(() => { owner.close(); target.close(); });
    let ownerErrno;
    const ownerClosed = new Promise(r => { ownerErrno = r; });
    owner.port.onmessage = ({ data }) => { if (data.type === 'closed') ownerErrno(data.errno); };
    owner.port.start();
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await Promise.all([
      assert.rejects(
        client.connect({ transport: 'relay', expires: Date.now() + 60_000, url }),
        err => err.errno === 'EACCES' || err.errno === 'ENOTCONN',
      ),
      ownerClosed.then(e => assert.equal(e, 'EACCES')),
    ]);
    assert.equal(owner.established, false);
    assert.equal(target.established, false);
  }

  // Mismatched relay_session_nonce between connect command and WS ready fails closed with EACCES.
  {
    const { DirectWS } = makeDirectWsFactory();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=pin3`;
    const owner = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: DirectWS });
    const target = mountTransport({ p2p: false, origin: ORIGIN, WebSocket: DirectWS });
    t.after(() => { owner.close(); target.close(); });
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    const otherNonce = pqc.wasm_encode_base64url(crypto.getRandomValues(new Uint8Array(32)));
    await assert.rejects(
      client.connect({ transport: 'relay', expires: Date.now() + 60_000, url, relaySessionNonce: otherNonce }),
      err => err.errno === 'EACCES',
    );
  }
});

test('share address and key-id helpers format/parse pinned osfs:<id>.<96hex> and reject malformed pins', () => {
  const id = crypto.randomUUID();
  const kidBytes = crypto.getRandomValues(new Uint8Array(48));
  const kidHex = formatKeyIdHex(kidBytes);
  assert.match(kidHex, KEY_ID_HEX_RE);
  assert.deepEqual(parseKeyId(kidHex), kidBytes);
  assert.deepEqual(parseKeyId(kidBytes), kidBytes);

  assert.equal(formatShareAddress(id), `osfs:${id}`);
  assert.equal(formatShareAddress(id, null), `osfs:${id}`);
  const pinned = formatShareAddress(id, kidHex);
  assert.equal(pinned, `osfs:${id}.${kidHex}`);
  assert.deepEqual(parseShareAddress(`osfs:${id}`), { id, exporterKeyIdHex: null });
  assert.deepEqual(parseShareAddress(pinned), { id, exporterKeyIdHex: kidHex });

  for (const bad of ['', 'osfs:', 'http://x', `osfs:${id}.`, `osfs:${id}.deadbeef`, `osfs:${id}.${'A'.repeat(96)}`, `osfs:.${kidHex}`]) {
    assert.throws(() => parseShareAddress(bad), err => err.errno === 'EINVAL');
  }
  for (const badKid of ['', 'short', 'A'.repeat(96), 'z'.repeat(96), new Uint8Array(32), new Uint8Array(49)]) {
    assert.throws(() => parseKeyId(badKid), err => err.errno === 'EINVAL');
  }
  const fields = encodeCanonicalFields(['os.mount.psk-proof.v2', 'abc', new Uint8Array([1, 2])]);
  assert.equal(new DataView(fields.buffer).getUint32(0), 'os.mount.psk-proof.v2'.length);
});

test('B1: active relay MITM substituting ML-DSA-87 server or client keys is rejected (EACCES) with zero /admit', async t => {
  const pqc = await loadPqcTunnel();
  const { ownerKp, mounterKp, strangerKp: mitmKp } = await makePeerKeypairs();
  const exportId = crypto.randomUUID();

  // 1. Active relay MITM terminates ClientHello using its own substituted ML-DSA-87 keypair while
  //    mounter pins `exporter_key_id` out-of-band. Mounter rejects ServerHello with EACCES before
  //    sending ClientFinished, before `ready`, and with zero OSFS ops.
  {
    const nonceBytes = crypto.getRandomValues(new Uint8Array(32));
    const nonceB64 = pqc.wasm_encode_base64url(nonceBytes);
    const exporterId = 'exporter:101:' + ownerIdentity.principal_id;
    const mounterId = 'mounter:202:' + mounterIdentity.principal_id;
    const prologue = pqc.wasm_build_prologue('shared-mount', exportId, nonceBytes, mounterId, exporterId);
    let clientSentFrames = 0;
    let clientSentCf = false;
    class MitmServerWS {
      static OPEN = 1;
      constructor() {
        this.readyState = 1;
        this.bufferedAmount = 0;
        queueMicrotask(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: 'ready', role: 'target', expires: Date.now() + 60_000,
              relay_session_nonce: nonceB64, exporter_id: exporterId, mounter_id: mounterId,
              password_protected: false,
            }),
          });
        });
      }
      send(raw) {
        if (!(raw instanceof ArrayBuffer)) return;
        const u8 = new Uint8Array(raw);
        const len = new DataView(u8.buffer).getUint32(0);
        const msg = u8.slice(4, 4 + len);
        clientSentFrames++;
        if (msg[0] === 0x03) { clientSentCf = true; return; }
        if (msg[0] === 0x01) {
          // Rogue relay ignores expected_id_kid_r by clearing bytes or responding directly with MITM key.
          // Construct a valid ServerHello signed by mitmKp by running a responder against a ClientHello
          // carrying mitmKp's key ID? Even stronger: rewrite the 48-byte expected_id_kid_r if responder checks it,
          // or accept a fresh initiator — here test real ClientHello rejected when mitmKp != ownerKp:
          let sh;
          try {
            const cache = new pqc.WasmNonceReplayCache(4);
            const r = pqc.WasmTunnelResponder.accept_with_cache(
              mitmKp.seed.slice(), prologue, 'stream', null, null, true, null, msg, cache,
            );
            sh = r.server_hello();
            r.free();
            cache.free();
          } catch {
            // Even a rogue MITM responder that bypasses expected_id_kid_r cannot pass initiator.finish;
            // simulate a crafted ServerHello signed by mitmKp on an unpinned ClientHello copy.
            const fakeInit = new pqc.WasmTunnelInitiator(mounterKp.seed.slice(), prologue, 'stream', null, null, true, null);
            const cache = new pqc.WasmNonceReplayCache(4);
            const r = pqc.WasmTunnelResponder.accept_with_cache(
              mitmKp.seed.slice(), prologue, 'stream', null, null, true, null, fakeInit.client_hello(), cache,
            );
            sh = r.server_hello();
            fakeInit.free();
            r.free();
            cache.free();
          }
          queueMicrotask(() => this.onmessage?.({ data: wrapWire(sh) }));
        }
      }
      close() { this.readyState = 3; }
    }

    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: MitmServerWS,
      identitySeed: mounterKp.seed.slice(),
      expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => target.close());
    const client = attachPortTransport(target.port);
    await assert.rejects(
      client.connect({
        transport: 'relay', expires: Date.now() + 60_000,
        url: `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=mitm`,
      }),
      err => err.errno === 'EACCES',
    );
    assert.equal(target.established, false);
    assert.equal(clientSentFrames, 1, 'only ClientHello sent before rejecting MITM ServerHello');
    assert.equal(clientSentCf, false, 'mounter must NOT send ClientFinished to MITM key');
  }

  // 2. Relay substituting client's ML-DSA-87 key when exporter pins `expectedClientKeyIds`:
  //    rejected with EACCES and ZERO /admit calls!
  {
    const relay = createRelayHarness();
    let admitCount = 0;
    const listener = mountListener({
      p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
      identitySeed: ownerKp.seed.slice(),
      expectedClientKeyIds: { [mounterIdentity.id]: mounterKp.key_id_hex },
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-mitm', credential: credHeader(ownerIdentity) }),
      async ({ export_id, session, ticket }) => {
        admitCount++;
        await exportRelayRpc({ op: 'admit', id: export_id, session, ticket }, credHeader(ownerIdentity)(), { fetchFn: relay.fetchFn });
      },
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => {
      try { await adapter({ op: 'revoke', id: exportId }); } catch {}
      listener.close();
    });
    const pub = await adapter({
      op: 'publish', publisher_pid: 10, owner_uid: 101,
      id: exportId, name: 'pinned-acl', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    // Attacker connects under mounterIdentity (e.g. rogue relay terminating tunnel) with mitmKp instead of mounterKp!
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    await assert.rejects(
      connectExportTransport(connector.port, {
        id: exportId, transport: 'relay',
        identitySeed: mitmKp.seed.slice(),
        expectedPeerKeyId: pub.exporter_key_id,
        fetchFn: relay.fetchFn,
      }, credHeader(mounterIdentity)),
      err => err.errno === 'EACCES',
    );
    assert.equal(admitCount, 0, 'substituted client ML-DSA-87 key must NEVER be admitted');

    // 3. A tampered relay injecting `exporter_key_id` into `/connect` MUST NOT satisfy pinning!
    const tamperedFetch = async (url, init) => {
      const resp = await relay.fetchFn(url, init);
      if (String(url).includes('/api/mounts/connect/') && resp.ok) {
        const body = await resp.json();
        return Response.json({ ...body, exporter_key_id: pub.exporter_key_id });
      }
      return resp;
    };
    const cUnpinned = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    await assert.rejects(
      connectExportTransport(cUnpinned.port, {
        id: exportId, transport: 'relay',
        identitySeed: mounterKp.seed.slice(),
        fetchFn: tamperedFetch,
      }, credHeader(mounterIdentity)),
      err => err.errno === 'EACCES',
    );
    assert.equal(admitCount, 0, 'relay-injected exporter_key_id must NEVER auto-pin an unpinned mounter');

    // And if caller has an out-of-band pin that conflicts with a relay-injected exporter_key_id -> immediate EACCES.
    const cConflict = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    await assert.rejects(
      connectExportTransport(cConflict.port, {
        id: exportId, transport: 'relay',
        identitySeed: mounterKp.seed.slice(),
        expectedPeerKeyId: mitmKp.key_id_hex,
        fetchFn: tamperedFetch,
      }, credHeader(mounterIdentity)),
      err => err.errno === 'EACCES',
    );
    assert.equal(admitCount, 0);
  }
});

test('B1: unpinned mount without SAS confirmation fails closed (EACCES); pending SAS blocks ready/admit; rejecting SAS aborts; matching SAS succeeds', async t => {
  const { ownerKp, mounterKp, strangerKp: mitmKp } = await makePeerKeypairs();

  // 1. Both unpinned, NO onConfirmSas -> fails closed (EACCES) before ready and before /admit.
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    let admitCount = 0;
    const listener = mountListener({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-unpin1', credential: credHeader(ownerIdentity) }),
      async () => { admitCount++; },
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    await adapter({
      op: 'publish', publisher_pid: 11, owner_uid: 101,
      id: exportId, name: 'u1', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    await assert.rejects(
      connectExportTransport(connector.port, { id: exportId, transport: 'relay', fetchFn: relay.fetchFn }, credHeader(mounterIdentity)),
      err => err.errno === 'EACCES',
    );
    assert.equal(admitCount, 0);
  }

  // 2. Mounter pinned, exporter unpinned without SAS confirmation -> exporter rejects (EACCES), zero /admit!
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    let admitCount = 0;
    const listener = mountListener({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-unpin2', credential: credHeader(ownerIdentity) }),
      async () => { admitCount++; },
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    const pub = await adapter({
      op: 'publish', publisher_pid: 12, owner_uid: 101,
      id: exportId, name: 'u2', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const client = await connectExportTransport(connector.port, {
      id: exportId, transport: 'relay', expectedPeerKeyId: pub.exporter_key_id, fetchFn: relay.fetchFn,
    }, credHeader(mounterIdentity));
    t.after(() => client.close());
    await assert.rejects(client.request({ op: 'stat' }), err => err.errno === 'EACCES');
    assert.equal(admitCount, 0);
  }

  // 3. Rejecting SAS (false, truthy non-boolean 'yes'/1, undefined, throwing) aborts before ready & /admit.
  for (const verdict of [false, 'yes', 1, undefined, null, 'THROW']) {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    let admitCount = 0;
    const ownerReady = [];
    const listener = mountListener({
      p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
      onSasFingerprint: d => ownerReady.push(d),
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-rej', credential: credHeader(ownerIdentity) }),
      async () => { admitCount++; },
      {
        fetchFn: relay.fetchFn,
        onConfirmSas: async () => {
          if (verdict === 'THROW') throw new Error('user cancelled');
          return verdict;
        },
      },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    await adapter({
      op: 'publish', publisher_pid: 13, owner_uid: 101,
      id: exportId, name: 'rej', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    await assert.rejects(
      connectExportTransport(connector.port, {
        id: exportId, transport: 'relay', fetchFn: relay.fetchFn,
        onConfirmSas: async () => {
          if (verdict === 'THROW') throw new Error('user cancelled');
          return verdict;
        },
      }, credHeader(mounterIdentity)),
      err => err.errno === 'EACCES',
    );
    assert.equal(admitCount, 0, `verdict=${String(verdict)} must not call /admit`);
    assert.equal(ownerReady.length, 0, `verdict=${String(verdict)} must not emit ready/os:mount-sas`);
  }

  // 4. Pending SAS holds established === false, blocks ready and /admit; resolving true completes cleanly!
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    let admitCount = 0;
    let ownerPort = null;
    let ownerPrompt = null;
    let targetPrompt = null;
    let resolveOwnerPrompt, resolveTargetPrompt;
    const ownerPrompted = new Promise(r => { resolveOwnerPrompt = r; });
    const targetPrompted = new Promise(r => { resolveTargetPrompt = r; });

    const listener = mountListener({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-sas-ok', credential: credHeader(ownerIdentity) }),
      async ({ export_id, session, ticket, port }) => {
        admitCount++;
        await exportRelayRpc({ op: 'admit', id: export_id, session, ticket }, credHeader(ownerIdentity)(), { fetchFn: relay.fetchFn });
        ownerPort = port;
        attachMockOsfsServer(port, () => ({ Ok: { sasConfirmed: true } }));
      },
      {
        fetchFn: relay.fetchFn,
        onConfirmSas: detail => new Promise(resolve => {
          ownerPrompt = { detail, resolve };
          resolveOwnerPrompt();
        }),
      },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); ownerPort?.close(); });
    await adapter({
      op: 'publish', publisher_pid: 14, owner_uid: 101,
      id: exportId, name: 'sas-ok', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    let connected = false;
    const connectPromise = connectExportTransport(connector.port, {
      id: exportId, transport: 'relay', fetchFn: relay.fetchFn,
      onConfirmSas: detail => new Promise(resolve => {
        targetPrompt = { detail, resolve };
        resolveTargetPrompt();
      }),
    }, credHeader(mounterIdentity)).then(c => { connected = true; return c; });

    await Promise.all([ownerPrompted, targetPrompted]);
    assert.equal(connected, false, 'mounter must stay blocked while SAS is pending');
    assert.equal(admitCount, 0, 'exporter must NOT call /admit while SAS is pending');
    assert.equal(ownerPrompt.detail.role, 'owner');
    assert.equal(targetPrompt.detail.role, 'target');
    assert.equal(ownerPrompt.detail.shareId, exportId);
    assert.equal(targetPrompt.detail.shareId, exportId);
    assert.match(ownerPrompt.detail.sasFingerprint, SAS_RE);
    assert.equal(ownerPrompt.detail.sasFingerprint, targetPrompt.detail.sasFingerprint);

    // Out-of-band confirmation matches -> both return true!
    targetPrompt.resolve(true);
    ownerPrompt.resolve(true);
    const client = await connectPromise;
    t.after(() => client.close());
    assert.deepEqual(await client.request({ op: 'stat' }), { sasConfirmed: true });
    assert.equal(admitCount, 1);
  }

  // 5. Unpinned active 2-tunnel relay MITM produces DISTINCT SAS fingerprints; comparison rejects both!
  {
    const { DirectWS: LegA } = makeDirectWsFactory();
    const { DirectWS: LegB } = makeDirectWsFactory();
    const exportId = crypto.randomUUID();
    const urlA = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=a`;
    const urlB = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=b`;
    let ownerSas, targetSas;
    let rOwner, rTarget;
    const gotBoth = Promise.all([new Promise(r => { rOwner = r; }), new Promise(r => { rTarget = r; })]);
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: LegB, identitySeed: ownerKp.seed.slice(),
      onConfirmSas: async d => { ownerSas = d.sasFingerprint; rOwner(); await gotBoth; return ownerSas === targetSas; },
    });
    const mitmToOwner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: LegB, identitySeed: mitmKp.seed.slice(),
      onConfirmSas: async () => true,
    });
    const mitmToTarget = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: LegA, identitySeed: mitmKp.seed.slice(),
      onConfirmSas: async () => true,
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: LegA, identitySeed: mounterKp.seed.slice(),
      onConfirmSas: async d => { targetSas = d.sasFingerprint; rTarget(); await gotBoth; return ownerSas === targetSas; },
    });
    t.after(() => { owner.close(); mitmToOwner.close(); mitmToTarget.close(); target.close(); });
    let ownerErrno;
    const ownerClosed = new Promise(r => { ownerErrno = r; });
    owner.port.onmessage = ({ data }) => { if (data.type === 'closed') ownerErrno(data.errno); };
    owner.port.start();
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url: urlB });
    mitmToOwner.port.postMessage({ type: 'connect', role: 'target', transport: 'relay', expires: Date.now() + 60_000, url: urlB });
    mitmToTarget.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url: urlA });
    const client = attachPortTransport(target.port);
    await Promise.all([
      assert.rejects(client.connect({ transport: 'relay', expires: Date.now() + 60_000, url: urlA }), err => err.errno === 'EACCES'),
      ownerClosed.then(e => assert.equal(e, 'EACCES')),
    ]);
    assert.notEqual(ownerSas, targetSas, 'MITM two-tunnel relay must produce mismatched SAS fingerprints');
    assert.equal(owner.established, false);
    assert.equal(target.established, false);
  }

  // 6. `os:mount-sas-confirm` CustomEvent hook: fails closed if unhandled; accepts only when detail.respond(true).
  {
    const bus = new EventTarget();
    const origDispatch = globalThis.dispatchEvent;
    globalThis.dispatchEvent = ev => bus.dispatchEvent(ev);
    t.after(() => {
      if (origDispatch === undefined) delete globalThis.dispatchEvent;
      else globalThis.dispatchEvent = origDispatch;
    });
    const seen = [];
    bus.addEventListener('os:mount-sas-confirm', ev => {
      seen.push(ev.detail.role);
      ev.detail.respond(Promise.resolve(true));
    });
    const { DirectWS } = makeDirectWsFactory();
    const exportId = crypto.randomUUID();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=ev`;
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS, identitySeed: ownerKp.seed.slice(),
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => { owner.close(); target.close(); });
    attachMockOsfsServer(owner.port, () => ({ Ok: { viaEvent: true } }));
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    assert.deepEqual(await client.request({ op: 'stat' }), { viaEvent: true });
    assert.deepEqual(seen, ['owner']);
  }
});

test('H1: ACL-only mount defers /admit until ClientFinished verifies (zero /admit on early disconnect or bad ClientFinished)', async t => {
  const pqc = await loadPqcTunnel();
  const { ownerKp, mounterKp } = await makePeerKeypairs();
  const relay = createRelayHarness();
  const exportId = crypto.randomUUID();
  let admitCount = 0;
  let ownerSasAtAdmit = 0;
  const openOwnerPorts = [];

  const listener = mountListener({
    p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
    identitySeed: ownerKp.seed.slice(),
    expectedClientKeyId: { uid: mounterIdentity.id, keyIdHex: mounterKp.key_id_hex },
    onSasFingerprint: () => { ownerSasAtAdmit++; },
  });
  const adapter = exportRelayAdapter(
    async () => ({ port: listener.port, session: 's-h1', credential: credHeader(ownerIdentity) }),
    async ({ export_id, session, ticket, port }) => {
      assert.ok(ownerSasAtAdmit > admitCount, 'ClientFinished + peer auth MUST finish before /admit runs');
      admitCount++;
      const claim = await exportRelayRpc({ op: 'admit', id: export_id, session, ticket }, credHeader(ownerIdentity)(), { fetchFn: relay.fetchFn });
      assert.equal(claim.password_auth, false);
      openOwnerPorts.push(port);
      attachMockOsfsServer(port, req => ({ Ok: { echo: req.tag } }));
    },
    { fetchFn: relay.fetchFn },
  );
  t.after(async () => {
    try { await adapter({ op: 'revoke', id: exportId }); } catch {}
    listener.close();
    for (const p of openOwnerPorts) p.close();
  });
  const pub = await adapter({
    op: 'publish', publisher_pid: 20, owner_uid: 101,
    id: exportId, name: 'h1-acl', expires_at: Date.now() + 60_000,
    transports: ['relay'], write: false, execute: false, password: '',
  });

  const openRawTargetWs = async () => {
    const resp = await relay.fetchFn(`/api/mounts/connect/${exportId}`, {
      method: 'POST',
      headers: { ...credHeader(mounterIdentity)(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ write: false, execute: false, transport: 'relay' }),
    });
    const grant = await resp.json();
    const ws = new relay.MockWebSocket(`wss://mount.test/api/mounts/channel/${exportId}/${grant.session}?ticket=${grant.ticket}`);
    let resolveReady, resolveBinary, resolveClosed;
    const readyP = new Promise(r => { resolveReady = r; });
    const binaryP = new Promise(r => { resolveBinary = r; });
    const closedP = new Promise(r => { resolveClosed = r; });
    ws.onmessage = ({ data }) => {
      if (data instanceof ArrayBuffer) {
        const u8 = new Uint8Array(data);
        resolveBinary(u8.slice(4, 4 + new DataView(u8.buffer).getUint32(0)));
        return;
      }
      const m = JSON.parse(data);
      if (m.type === 'ready') resolveReady(m);
      if (m.type === 'closed') resolveClosed(m.errno);
    };
    ws.onclose = () => resolveClosed('ENODEV');
    const readyMeta = await readyP;
    return { grant, ws, readyMeta, binaryP, closedP };
  };

  // 1. Client disconnects BEFORE ClientHello -> ZERO /admit calls!
  {
    const { ws } = await openRawTargetWs();
    await new Promise(r => setTimeout(r, 20));
    assert.equal(admitCount, 0, 'ACL-only mount must NOT call /admit on WS ready before ClientHello');
    ws.close();
    await new Promise(r => setTimeout(r, 20));
    assert.equal(admitCount, 0);
  }

  // 2. Client sends valid ClientHello, receives ServerHello, disconnects BEFORE ClientFinished -> ZERO /admit calls!
  {
    const { grant, ws, binaryP } = await openRawTargetWs();
    const prologue = pqc.wasm_build_prologue(
      'shared-mount', exportId, pqc.wasm_decode_base64url(grant.relay_session_nonce),
      grant.mounter_id, grant.exporter_id,
    );
    const init = new pqc.WasmTunnelInitiator(mounterKp.seed.slice(), prologue, 'stream', null, ownerKp.key_id.slice(), true, null);
    ws.send(wrapWire(init.client_hello()));
    const sh = await binaryP;
    assert.equal(sh[0], 0x02);
    init.free();
    assert.equal(admitCount, 0, 'ACL-only mount must NOT call /admit after ServerHello before ClientFinished');
    ws.close();
    await new Promise(r => setTimeout(r, 20));
    assert.equal(admitCount, 0);
  }

  // 3. Client sends forged ClientFinished -> closed with EACCES, ZERO /admit calls!
  {
    const { grant, ws, binaryP, closedP } = await openRawTargetWs();
    const prologue = pqc.wasm_build_prologue(
      'shared-mount', exportId, pqc.wasm_decode_base64url(grant.relay_session_nonce),
      grant.mounter_id, grant.exporter_id,
    );
    const init = new pqc.WasmTunnelInitiator(mounterKp.seed.slice(), prologue, 'stream', null, ownerKp.key_id.slice(), true, null);
    ws.send(wrapWire(init.client_hello()));
    const sh = await binaryP;
    const sess = init.finish(sh);
    init.free();
    const cf = sess.take_client_finished();
    sess.close();
    sess.free();
    cf[12] ^= 0xff;
    ws.send(wrapWire(cf));
    const errno = await closedP;
    assert.equal(errno, 'EACCES');
    await new Promise(r => setTimeout(r, 20));
    assert.equal(admitCount, 0, 'ACL-only mount must NOT call /admit on forged ClientFinished');
  }

  // 4. Legitimate pinned client completing ClientFinished (including piggybacked first RPC) IS admitted!
  const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
  const client = await connectExportTransport(connector.port, {
    id: exportId, transport: 'relay',
    identitySeed: mounterKp.seed.slice(),
    expectedPeerKeyId: pub.exporter_key_id,
    piggybackClientFinished: true,
    fetchFn: relay.fetchFn,
  }, credHeader(mounterIdentity));
  t.after(() => client.close());
  assert.equal(admitCount, 0, 'with piggybacked ClientFinished, /admit stays deferred until first flight arrives');
  assert.deepEqual(await client.request({ op: 'stat', tag: 'deferred-ok' }), { echo: 'deferred-ok' });
  assert.equal(admitCount, 1);
  const admitHttp = relay.httpLog.filter(r => r.path.startsWith(`/api/mounts/admit/${exportId}/`));
  assert.equal(admitHttp.length, 1);
});

test('H2: zero offline password verifier in ServerHello, in-tunnel mutual PSK_PROOF/PSK_ACK, forged PSK_ACK rejected, 32/min total rate limit, and no PSK_PROOF before SAS confirm', async t => {
  const realPqc = await loadPqcTunnel();
  const { ownerKp, mounterKp } = await makePeerKeypairs();
  const exportId = crypto.randomUUID();

  // 1. Prove ServerHello carries ZERO password-derived bits: spy on `psk` argument passed to
  //    WasmTunnelInitiator & WasmTunnelResponder, AND verify an initiator with `psk = null`
  //    validates ServerHello identically for two completely different export passwords!
  {
    const seenPskArgs = [];
    const spyPqc = {
      ...realPqc,
      wasm_frame_overhead: () => realPqc.wasm_frame_overhead(),
      wasm_build_prologue: (...a) => realPqc.wasm_build_prologue(...a),
      wasm_decode_base64url: s => realPqc.wasm_decode_base64url(s),
      wasm_encode_base64url: b => realPqc.wasm_encode_base64url(b),
      wasm_derive_export_psk: (pw, salt) => realPqc.wasm_derive_export_psk(pw, salt),
      wasm_generate_identity_keypair: () => realPqc.wasm_generate_identity_keypair(),
      wasm_identity_from_seed: s => realPqc.wasm_identity_from_seed(s),
      WasmNonceReplayCache: realPqc.WasmNonceReplayCache,
      WasmTunnelInitiator: class {
        constructor(seed, prologue, mode, pk, kid, incPk, psk) {
          seenPskArgs.push({ role: 'initiator', psk });
          this._inner = new realPqc.WasmTunnelInitiator(seed, prologue, mode, pk, kid, incPk, psk);
        }
        client_hello() { return this._inner.client_hello(); }
        finish(sh) { return this._inner.finish(sh); }
        free() { this._inner.free(); }
      },
      WasmTunnelResponder: {
        accept_with_cache(seed, prologue, mode, pk, kid, incPk, psk, ch, cache) {
          seenPskArgs.push({ role: 'responder', psk });
          return realPqc.WasmTunnelResponder.accept_with_cache(seed, prologue, mode, pk, kid, incPk, psk, ch, cache);
        },
      },
    };

    const runServerHelloProbe = async pskFillByte => {
      const nonceBytes = crypto.getRandomValues(new Uint8Array(32));
      const nonceB64 = realPqc.wasm_encode_base64url(nonceBytes);
      const saltB64 = realPqc.wasm_encode_base64url(crypto.getRandomValues(new Uint8Array(32)));
      const exporterId = 'exporter:1:a';
      const mounterId = 'mounter:2:b';
      const prologue = realPqc.wasm_build_prologue('shared-mount', exportId, nonceBytes, mounterId, exporterId);
      let ws, resolveWs, resolveSh;
      const wsReady = new Promise(r => { resolveWs = r; });
      const shDone = new Promise(r => { resolveSh = r; });
      class ProbeWS {
        static OPEN = 1;
        constructor() {
          this.readyState = 1;
          this.bufferedAmount = 0;
          ws = this;
          queueMicrotask(() => {
            this.onmessage?.({
              data: JSON.stringify({
                type: 'ready', role: 'owner', expires: Date.now() + 60_000,
                relay_session_nonce: nonceB64, exporter_id: exporterId, mounter_id: mounterId,
                password_protected: true, export_salt: saltB64,
              }),
            });
            resolveWs();
          });
        }
        send(raw) {
          if (raw instanceof ArrayBuffer) {
            const u8 = new Uint8Array(raw);
            resolveSh(u8.slice(4, 4 + new DataView(u8.buffer).getUint32(0)));
          }
        }
        close() { this.readyState = 3; }
      }
      const owner = mountTransport({
        p2p: false, origin: ORIGIN, WebSocket: ProbeWS,
        identitySeed: ownerKp.seed.slice(), expectedPeerKeyId: mounterKp.key_id_hex,
        pqcOptions: { wasmModule: spyPqc },
      });
      t.after(() => owner.close());
      owner.port.postMessage({
        type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000,
        url: `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=p`,
        passwordProtected: true, exportSalt: saltB64, psk: new Uint8Array(48).fill(pskFillByte),
      });
      await wsReady;
      // Initiator constructed with ZERO knowledge of password (`psk = null`) MUST verify ServerHello.confirm_r!
      const init = new realPqc.WasmTunnelInitiator(mounterKp.seed.slice(), prologue, 'stream', ownerKp.public_key, null, true, null);
      ws.onmessage({ data: wrapWire(init.client_hello()) });
      const sh = await shDone;
      assert.equal(sh[0], 0x02);
      const sess = init.finish(sh); // Throws if ServerHello.confirm_r depended on PSK!
      assert.equal(sess.is_established(), true);
      sess.close();
      sess.free();
      init.free();
      owner.close();
    };

    await runServerHelloProbe(0x11);
    await runServerHelloProbe(0xee);
    assert.equal(seenPskArgs.length, 2);
    assert.deepEqual(seenPskArgs.map(x => x.psk), [null, null], 'tunnel handshake MUST pass psk=null');
  }

  // 2. Wrong password sends ZERO password-derived bytes from exporter (only 3-byte PSK_CTRL_REJECT = 32B FRAME_DATA),
  //    enforces 5/min per-peer + 32/min total online rate limit, and skips crypto.subtle.verify once rate-limited!
  {
    const limiter = createPskRateLimiter();
    const realPsk = crypto.getRandomValues(new Uint8Array(48));
    const wrongPsk = crypto.getRandomValues(new Uint8Array(48));
    const saltB64 = realPqc.wasm_encode_base64url(crypto.getRandomValues(new Uint8Array(32)));
    let verifyCalls = 0;
    const origVerify = crypto.subtle.verify.bind(crypto.subtle);
    crypto.subtle.verify = (...args) => { verifyCalls++; return origVerify(...args); };
    t.after(() => { crypto.subtle.verify = origVerify; });

    const attempt = async (peerLabel, clientPsk) => {
      const nonceB64 = realPqc.wasm_encode_base64url(crypto.getRandomValues(new Uint8Array(32)));
      const serverDataLengths = [];
      let ownerWs = null, targetWs = null;
      class PairWS {
        static OPEN = 1;
        constructor(u) {
          this.readyState = 1;
          this.bufferedAmount = 0;
          this.isOwner = u.includes('role=owner');
          if (this.isOwner) ownerWs = this; else targetWs = this;
          if (ownerWs && targetWs) {
            const meta = {
              type: 'ready', expires: Date.now() + 60_000,
              relay_session_nonce: nonceB64, exporter_id: 'exporter:1:o', mounter_id: `mounter:${peerLabel}`,
              password_protected: true, export_salt: saltB64,
            };
            queueMicrotask(() => {
              ownerWs.onmessage?.({ data: JSON.stringify({ ...meta, role: 'owner' }) });
              targetWs.onmessage?.({ data: JSON.stringify({ ...meta, role: 'target' }) });
            });
          }
        }
        send(raw) {
          const other = this.isOwner ? targetWs : ownerWs;
          if (this.isOwner && raw instanceof ArrayBuffer) {
            const u8 = new Uint8Array(raw);
            if (u8[4] === 0x10) serverDataLengths.push(u8.byteLength - 4);
          }
          queueMicrotask(() => other?.onmessage?.({ data: raw instanceof ArrayBuffer ? raw.slice(0) : raw }));
        }
        close() {
          this.readyState = 3;
          const other = this.isOwner ? targetWs : ownerWs;
          queueMicrotask(() => other?.onclose?.({ code: 1000 }));
        }
      }
      const owner = mountTransport({
        p2p: false, origin: ORIGIN, WebSocket: PairWS,
        identitySeed: ownerKp.seed.slice(), expectedPeerKeyId: mounterKp.key_id_hex,
        pskRateLimiter: limiter,
      });
      const target = mountTransport({
        p2p: false, origin: ORIGIN, WebSocket: PairWS,
        identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
      });
      let ownerClosedErrno = null;
      owner.port.onmessage = ({ data }) => { if (data.type === 'closed') ownerClosedErrno = data.errno; };
      owner.port.start();
      const sid = crypto.randomUUID();
      owner.port.postMessage({
        type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000,
        url: `/api/mounts/channel/${exportId}/${sid}?role=owner`,
        passwordProtected: true, exportSalt: saltB64, psk: realPsk.slice(),
      });
      const client = attachPortTransport(target.port);
      try {
        await client.connect({
          transport: 'relay', expires: Date.now() + 60_000,
          url: `/api/mounts/channel/${exportId}/${sid}?role=target`,
          passwordProtected: true, exportSalt: saltB64, psk: clientPsk.slice(),
        });
        client.close();
        owner.close();
        return { ok: true, serverDataLengths };
      } catch (err) {
        client.close();
        owner.close();
        return { ok: false, errno: err.errno, ownerClosedErrno, serverDataLengths };
      }
    };

    // Valid mutual PSK_PROOF + PSK_ACK sends exact 50-byte PSK_ACK (79-byte FRAME_DATA) and refunds slot.
    const okRes = await attempt('good-user', realPsk);
    assert.equal(okRes.ok, true);
    assert.deepEqual(okRes.serverDataLengths, [PQC_FRAME_OVERHEAD + PSK_ACK_FRAME_BYTES]);

    // 5 wrong attempts from peer-0 -> EACCES, ONLY 3-byte PSK_CTRL_REJECT (32B FRAME_DATA), ZERO 50-byte PSK_ACK!
    for (let i = 0; i < 5; i++) {
      const r = await attempt('peer-0', wrongPsk);
      assert.equal(r.ok, false);
      assert.equal(r.errno, 'EACCES');
      assert.deepEqual(r.serverDataLengths, [PQC_FRAME_OVERHEAD + PSK_REJECT_FRAME_BYTES]);
    }
    // 6th attempt from peer-0 -> EAGAIN and ZERO crypto.subtle.verify calls!
    const verifyBeforeLimit = verifyCalls;
    const limitedPeer = await attempt('peer-0', wrongPsk);
    assert.equal(limitedPeer.ok, false);
    assert.equal(limitedPeer.errno, 'EAGAIN');
    assert.equal(verifyCalls, verifyBeforeLimit, 'rate-limited attempt MUST NOT call crypto.subtle.verify');
    assert.deepEqual(limitedPeer.serverDataLengths, [PQC_FRAME_OVERHEAD + PSK_REJECT_FRAME_BYTES]);

    // Exhaust the remaining 27 slots across distinct peers (total 32/min), verify 33rd hits global EAGAIN!
    for (let i = 5; i < 32; i++) {
      assert.ok(limiter.reserve(`burst-peer-${Math.floor(i / 5)}`));
    }
    const verifyBeforeGlobal = verifyCalls;
    const limitedGlobal = await attempt('fresh-peer', wrongPsk);
    assert.equal(limitedGlobal.ok, false);
    assert.equal(limitedGlobal.errno, 'EAGAIN');
    assert.equal(verifyCalls, verifyBeforeGlobal, 'global 32/min limit MUST trigger before crypto.subtle.verify');
  }

  // 3. Rogue exporter sending forged PSK_ACK (1-bit flipped HMAC) is rejected by mounter with EACCES before `ready`!
  {
    const psk = crypto.getRandomValues(new Uint8Array(48));
    const nonceBytes = crypto.getRandomValues(new Uint8Array(32));
    const nonceB64 = realPqc.wasm_encode_base64url(nonceBytes);
    const saltB64 = realPqc.wasm_encode_base64url(crypto.getRandomValues(new Uint8Array(32)));
    const exporterId = 'exporter:1:o';
    const mounterId = 'mounter:2:m';
    const prologue = realPqc.wasm_build_prologue('shared-mount', exportId, nonceBytes, mounterId, exporterId);
    let respHandle = null;
    let respSession = null;
    let sawPostAckData = false;
    class ForgedAckWS {
      static OPEN = 1;
      constructor() {
        this.readyState = 1;
        this.bufferedAmount = 0;
        queueMicrotask(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: 'ready', role: 'target', expires: Date.now() + 60_000,
              relay_session_nonce: nonceB64, exporter_id: exporterId, mounter_id: mounterId,
              password_protected: true, export_salt: saltB64,
            }),
          });
        });
      }
      send(raw) {
        if (!(raw instanceof ArrayBuffer)) return;
        const u8 = new Uint8Array(raw);
        const msg = u8.slice(4, 4 + new DataView(u8.buffer).getUint32(0));
        if (msg[0] === 0x01) {
          const cache = new realPqc.WasmNonceReplayCache(4);
          respHandle = realPqc.WasmTunnelResponder.accept_with_cache(
            ownerKp.seed.slice(), prologue, 'stream', null, mounterKp.key_id.slice(), true, null, msg, cache,
          );
          const sh = respHandle.server_hello();
          cache.free();
          queueMicrotask(() => this.onmessage?.({ data: wrapWire(sh) }));
        } else if (msg[0] === 0x03) {
          respSession = respHandle.finish(msg);
          respHandle.free();
          respHandle = null;
        } else if (msg[0] === 0x10 && respSession) {
          const opened = respSession.open(msg);
          if (opened.plaintext[0] === PSK_CTRL_PROOF && opened.plaintext[1] === PSK_CTRL_VERSION) {
            assert.equal(opened.plaintext.byteLength, PSK_PROOF_FRAME_BYTES);
            // Send a 50-byte PSK_ACK with bogus MAC bytes!
            const badAck = new Uint8Array(PSK_ACK_FRAME_BYTES);
            badAck[0] = PSK_CTRL_ACK;
            badAck[1] = PSK_CTRL_VERSION;
            badAck.fill(0xaa, 2);
            const sealed = respSession.seal(badAck);
            queueMicrotask(() => this.onmessage?.({ data: wrapWire(sealed) }));
          } else {
            sawPostAckData = true;
          }
        }
      }
      close() {
        this.readyState = 3;
        try { respSession?.close(); respSession?.free(); } catch {}
        try { respHandle?.free(); } catch {}
      }
    }
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: ForgedAckWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => target.close());
    const client = attachPortTransport(target.port);
    await assert.rejects(
      client.connect({
        transport: 'relay', expires: Date.now() + 60_000,
        url: `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=fa`,
        passwordProtected: true, exportSalt: saltB64, psk: psk.slice(),
      }),
      err => err.errno === 'EACCES',
    );
    assert.equal(target.established, false);
    assert.equal(sawPostAckData, false);
  }

  // 4. Unpinned mounter on a password-protected share MUST NOT derive Argon2id or send PSK_PROOF before SAS confirms!
  {
    const relay = createRelayHarness();
    const pwExportId = crypto.randomUUID();
    let deriveCount = 0;
    let admitCount = 0;
    const spyPqc = {
      wasm_frame_overhead: () => realPqc.wasm_frame_overhead(),
      wasm_build_prologue: (...a) => realPqc.wasm_build_prologue(...a),
      wasm_decode_base64url: s => realPqc.wasm_decode_base64url(s),
      wasm_encode_base64url: b => realPqc.wasm_encode_base64url(b),
      wasm_derive_export_psk: (pw, salt) => { deriveCount++; return realPqc.wasm_derive_export_psk(pw, salt); },
      wasm_generate_identity_keypair: () => realPqc.wasm_generate_identity_keypair(),
      wasm_identity_from_seed: s => realPqc.wasm_identity_from_seed(s),
      WasmNonceReplayCache: realPqc.WasmNonceReplayCache,
      WasmTunnelInitiator: realPqc.WasmTunnelInitiator,
      WasmTunnelResponder: realPqc.WasmTunnelResponder,
    };
    const listener = mountListener({
      p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
      identitySeed: ownerKp.seed.slice(),
      expectedClientKeyId: { uid: mounterIdentity.id, keyIdHex: mounterKp.key_id_hex },
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-pw-sas', credential: credHeader(ownerIdentity) }),
      async () => { admitCount++; },
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: pwExportId }); } catch {} listener.close(); });
    await adapter({
      op: 'publish', publisher_pid: 21, owner_uid: 101,
      id: pwExportId, name: 'pw-sas', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false, password: 'do-not-leak-before-sas',
    });

    const wireBefore = relay.wireLog.length;
    let sawSasPrompt = false;
    const connector = mountConnector({
      p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
      pqcOptions: { wasmModule: spyPqc },
    });
    await assert.rejects(
      connectExportTransport(connector.port, {
        id: pwExportId, password: 'do-not-leak-before-sas', transport: 'relay',
        identitySeed: mounterKp.seed.slice(),
        pqcOptions: { wasmModule: spyPqc },
        fetchFn: relay.fetchFn,
        onConfirmSas: async detail => {
          sawSasPrompt = true;
          assert.equal(detail.role, 'target');
          assert.equal(deriveCount, 0, 'Argon2id MUST NOT run before SAS confirmation');
          const dataFrames = relay.wireLog.slice(wireBefore)
            .filter(e => e.data instanceof Uint8Array && e.data.byteLength >= 5 && e.data[4] === 0x10);
          assert.equal(dataFrames.length, 0, 'PSK_PROOF (FRAME_DATA) MUST NOT be sent before SAS confirmation');
          return false; // Reject SAS!
        },
      }, credHeader(mounterIdentity)),
      err => err.errno === 'EACCES',
    );
    assert.equal(sawSasPrompt, true);
    assert.equal(deriveCount, 0, 'rejected SAS MUST never derive Argon2id PSK');
    const dataFramesAfter = relay.wireLog.slice(wireBefore)
      .filter(e => e.data instanceof Uint8Array && e.data.byteLength >= 5 && e.data[4] === 0x10);
    assert.equal(dataFramesAfter.length, 0, 'rejected SAS MUST never transmit PSK_PROOF');
    assert.equal(admitCount, 0);
  }
});

test('B1: strict principal binding rejects pinned or SAS-confirmed /admit UID mismatch and inconsistent announcements with EACCES', async t => {
  const { ownerKp, mounterKp, strangerKp } = await makePeerKeypairs();

  // Helper unit checks for parseMounterEndpointId / resolveAnnouncedClientPrincipal / validateAdmittedClaimPrincipal.
  assert.deepEqual(parseMounterEndpointId('mounter:202:' + 'b'.repeat(64)), { uid: 202, principalId: 'b'.repeat(64) });
  assert.deepEqual(parseMounterEndpointId('mounter:0:'), { uid: 0, principalId: '' });
  for (const bad of ['', 'exporter:202:', 'mounter:01:', 'mounter:-1:', 'mounter:2147483648:', 'mounter:202:a:b', 'mounter:abc:']) {
    assert.equal(parseMounterEndpointId(bad), null, `expected invalid mounterId: ${bad}`);
  }
  assert.throws(
    () => resolveAnnouncedClientPrincipal({
      mounterId: 'mounter:202:' + 'b'.repeat(64),
      peerIdentity: { uid: 303 },
      identity: { id: 202, principal_id: 'b'.repeat(64) },
    }),
    err => err.errno === 'EACCES',
  );
  assert.throws(
    () => resolveAnnouncedClientPrincipal({
      mounterId: 'mounter:202:' + 'b'.repeat(64),
      peerIdentity: { uid: 202 },
      identity: { id: 303, principal_id: 'b'.repeat(64) },
    }),
    err => err.errno === 'EACCES',
  );
  assert.throws(
    () => resolveAnnouncedClientPrincipal({
      mounterId: 'mounter:202:' + 'b'.repeat(64),
      peerIdentity: { uid: 202 },
      identity: { id: 202, principal_id: 'c'.repeat(64) },
    }),
    err => err.errno === 'EACCES',
  );
  assert.throws(
    () => validateAdmittedClaimPrincipal(
      {
        export_id: 'e1', session: 's1', transport: 'relay', password_auth: false,
        peer_identity: { uid: 202, gid: 202, groups: [] },
      },
      {
        exportId: 'e1', session: 's1', transport: 'relay', passwordProtected: false,
        uid: 202, mounterId: 'mounter:202:', peerKeyIdHex: mounterKp.key_id_hex,
        authMode: 'sas', sasFingerprint: 'ABCD-1234-5678-90AB-CDEF-0123', sasConfirmedUid: 303,
      },
    ),
    err => err.errno === 'EACCES',
  );

  // 1. Pinned client (uid 202) completes ML-DSA-87 handshake, active malicious relay swaps
  //    `/admit` response to uid 303 -> adapter rejects with EACCES and closes the mount immediately!
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    let seenAttach = null;
    let admitErr = null;
    let serverServed = 0;

    const swappingFetch = async (url, init) => {
      const resp = await relay.fetchFn(url, init);
      if (String(url).includes(`/api/mounts/admit/${exportId}/`) && resp.ok) {
        const claim = await resp.json();
        return Response.json({
          ...claim,
          peer_identity: { uid: strangerIdentity.id, gid: strangerIdentity.id, groups: [] },
        });
      }
      return resp;
    };

    const listener = mountListener({
      p2p: false,
      origin: ORIGIN,
      WebSocket: relay.MockWebSocket,
      identitySeed: ownerKp.seed.slice(),
      expectedClientKeyIds: {
        [mounterIdentity.id]: mounterKp.key_id_hex,
        [strangerIdentity.id]: strangerKp.key_id_hex,
      },
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-b1-pin', credential: credHeader(ownerIdentity) }),
      async header => {
        seenAttach = header;
        try {
          await adapter({ op: 'admit', id: header.export_id, session: header.session, ticket: header.ticket });
        } catch (err) {
          admitErr = err;
          throw err;
        }
        serverServed++;
      },
      { fetchFn: swappingFetch },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    const pub = await adapter({
      op: 'publish', publisher_pid: 31, owner_uid: 101,
      id: exportId, name: 'b1-pin', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });

    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const client = await connectExportTransport(connector.port, {
      id: exportId, transport: 'relay',
      identitySeed: mounterKp.seed.slice(),
      expectedPeerKeyId: pub.exporter_key_id,
      fetchFn: swappingFetch,
    }, credHeader(mounterIdentity));
    t.after(() => client.close());

    await assert.rejects(client.request({ op: 'stat' }), err => err.errno === 'EACCES');
    assert.equal(admitErr?.errno, 'EACCES', 'mismatched /admit UID must throw EACCES');
    assert.equal(serverServed, 0, 'mount with swapped /admit UID must NEVER be served');
    assert.equal(seenAttach?.expected_peer_uid, mounterIdentity.id);
    assert.equal(seenAttach?.expected_mounter_id, `mounter:${mounterIdentity.id}:${mounterIdentity.principal_id}`);
    assert.equal(seenAttach?.peer_key_id_hex, mounterKp.key_id_hex);
    assert.equal(seenAttach?.auth_mode, 'pinned');
  }

  // 2. Unpinned SAS-confirmed mount presents client identity (uid/relayUid/mounterId) to owner
  //    AND rejects with EACCES if `/admit` returns a different UID than the owner confirmed!
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    let sasDetail = null;
    let seenAttach = null;
    let admitErr = null;

    const swappingFetch = async (url, init) => {
      const resp = await relay.fetchFn(url, init);
      if (String(url).includes(`/api/mounts/admit/${exportId}/`) && resp.ok) {
        const claim = await resp.json();
        return Response.json({
          ...claim,
          peer_identity: { uid: strangerIdentity.id, gid: strangerIdentity.id, groups: [] },
        });
      }
      return resp;
    };

    const listener = mountListener({
      p2p: false,
      origin: ORIGIN,
      WebSocket: relay.MockWebSocket,
      identitySeed: ownerKp.seed.slice(),
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-b1-sas', credential: credHeader(ownerIdentity) }),
      async header => {
        seenAttach = header;
        try {
          await adapter({ op: 'admit', id: header.export_id, session: header.session, ticket: header.ticket });
        } catch (err) {
          admitErr = err;
          throw err;
        }
      },
      {
        fetchFn: swappingFetch,
        onConfirmSas: detail => {
          sasDetail = detail;
          return true;
        },
      },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    const pub = await adapter({
      op: 'publish', publisher_pid: 32, owner_uid: 101,
      id: exportId, name: 'b1-sas', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });

    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const client = await connectExportTransport(connector.port, {
      id: exportId, transport: 'relay',
      identitySeed: mounterKp.seed.slice(),
      expectedPeerKeyId: pub.exporter_key_id,
      fetchFn: swappingFetch,
    }, credHeader(mounterIdentity));
    t.after(() => client.close());

    await assert.rejects(client.request({ op: 'stat' }), err => err.errno === 'EACCES');
    assert.equal(sasDetail?.peerUid, mounterIdentity.id);
    assert.equal(sasDetail?.relayUid, 0x80000000 + mounterIdentity.id);
    assert.equal(sasDetail?.mounterId, `mounter:${mounterIdentity.id}:${mounterIdentity.principal_id}`);
    assert.equal(seenAttach?.auth_mode, 'sas');
    assert.equal(seenAttach?.sas_confirmed_uid, mounterIdentity.id);
    assert.equal(seenAttach?.sas_fingerprint, sasDetail?.sasFingerprint);
    assert.equal(admitErr?.errno, 'EACCES');
  }

  // 3. Calling adapter({ op: 'admit' }) without a completed verified handshake fails closed with EACCES.
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    const listener = mountListener({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-b1-unver', credential: credHeader(ownerIdentity) }),
      async () => {},
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    await adapter({
      op: 'publish', publisher_pid: 33, owner_uid: 101,
      id: exportId, name: 'b1-unver', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    await assert.rejects(
      adapter({ op: 'admit', id: exportId, session: crypto.randomUUID(), ticket: 'fake' }),
      err => err.errno === 'EACCES',
    );
  }
});

test('New High 1: default owner SAS confirmer precedence, preventDefault suppression, and dismiss event', async t => {
  const { ownerKp, mounterKp } = await makePeerKeypairs();

  const withBus = () => {
    const bus = new EventTarget();
    const origDispatch = globalThis.dispatchEvent;
    globalThis.dispatchEvent = ev => bus.dispatchEvent(ev);
    return {
      bus,
      restore() {
        if (origDispatch === undefined) delete globalThis.dispatchEvent;
        else globalThis.dispatchEvent = origDispatch;
      },
    };
  };

  // 1. Default owner SAS confirmer fires when no `os:mount-sas-confirm` handler claims it.
  {
    const { restore } = withBus();
    t.after(restore);
    const { DirectWS } = makeDirectWsFactory();
    const exportId = crypto.randomUUID();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=def1`;
    let defaultSeen = null;
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS, identitySeed: ownerKp.seed.slice(),
      defaultConfirmSas: detail => { defaultSeen = detail; return Promise.resolve(true); },
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => { owner.close(); target.close(); });
    attachMockOsfsServer(owner.port, () => ({ Ok: { viaDefault: true } }));
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    assert.deepEqual(await client.request({ op: 'stat' }), { viaDefault: true });
    assert.equal(defaultSeen?.shareId, exportId);
    assert.equal(defaultSeen?.role, 'owner');
    assert.match(defaultSeen?.sasFingerprint ?? '', SAS_RE);
    assert.equal(defaultSeen?.peerKeyIdHex, mounterKp.key_id_hex);
    assert.equal(defaultSeen?.peerUid, 2);
    assert.equal(defaultSeen?.relayUid, 0x80000002);
  }

  // 2. Higher-priority `os:mount-sas-confirm` handler takes precedence over default handler.
  {
    const { bus, restore } = withBus();
    t.after(restore);
    let defaultCalls = 0;
    let customCalls = 0;
    bus.addEventListener('os:mount-sas-confirm-default', ev => {
      defaultCalls++;
      ev.detail.respond(false);
    });
    bus.addEventListener('os:mount-sas-confirm', ev => {
      customCalls++;
      ev.preventDefault();
      ev.detail.respond(Promise.resolve(true));
    });
    const { DirectWS } = makeDirectWsFactory();
    const exportId = crypto.randomUUID();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=def2`;
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS, identitySeed: ownerKp.seed.slice(),
      defaultConfirmSas: () => { defaultCalls++; return false; },
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => { owner.close(); target.close(); });
    attachMockOsfsServer(owner.port, () => ({ Ok: { customWon: true } }));
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    assert.deepEqual(await client.request({ op: 'stat' }), { customWon: true });
    assert.equal(customCalls, 1);
    assert.equal(defaultCalls, 0);
  }

  // 3. `os:mount-sas-confirm` calling `preventDefault()` without `respond()` suppresses default and fails closed (EACCES).
  {
    const { bus, restore } = withBus();
    t.after(restore);
    let defaultCalls = 0;
    bus.addEventListener('os:mount-sas-confirm', ev => { ev.preventDefault(); });
    const { DirectWS } = makeDirectWsFactory();
    const exportId = crypto.randomUUID();
    const url = `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=def3`;
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS, identitySeed: ownerKp.seed.slice(),
      defaultConfirmSas: () => { defaultCalls++; return true; },
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => { owner.close(); target.close(); });
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    await assert.rejects(client.request({ op: 'stat' }), err => err.errno === 'EACCES');
    assert.equal(defaultCalls, 0);
  }

  // 4. `os:mount-sas-dismiss` fires when the transport closes while awaiting owner SAS decision.
  {
    const { bus, restore } = withBus();
    t.after(restore);
    const dismissed = [];
    bus.addEventListener('os:mount-sas-dismiss', ev => dismissed.push(ev.detail));
    let promptShown;
    const waited = new Promise(r => { promptShown = r; });
    const { DirectWS } = makeDirectWsFactory();
    const exportId = crypto.randomUUID();
    const sessionId = crypto.randomUUID();
    const url = `/api/mounts/channel/${exportId}/${sessionId}?ticket=def4`;
    const owner = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS, identitySeed: ownerKp.seed.slice(),
      defaultConfirmSas: () => { promptShown(); return new Promise(() => {}); },
    });
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: DirectWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => { owner.close(); target.close(); });
    owner.port.postMessage({ type: 'connect', role: 'owner', transport: 'relay', expires: Date.now() + 60_000, url });
    const client = attachPortTransport(target.port);
    await client.connect({ transport: 'relay', expires: Date.now() + 60_000, url });
    await waited;
    owner.close();
    assert.equal(dismissed.length, 1);
    assert.equal(dismissed[0].shareId, exportId);
    assert.equal(dismissed[0].sessionId, sessionId);
  }
});

test('#850: immediate empty-reason WS onclose racing behind encrypted closedFrame(EACCES) delivers EACCES (never ENOTCONN)', async t => {
  const realPqc = await loadPqcTunnel();
  const { ownerKp, mounterKp } = await makePeerKeypairs();
  const exportId = crypto.randomUUID();
  const nonceBytes = crypto.getRandomValues(new Uint8Array(32));
  const nonceB64 = realPqc.wasm_encode_base64url(nonceBytes);
  const exporterId = 'exporter:1:o';
  const mounterId = 'mounter:2:m';
  const prologue = realPqc.wasm_build_prologue('shared-mount', exportId, nonceBytes, mounterId, exporterId);

  // 1. Target receives encrypted closedFrame('EACCES') immediately followed by empty-reason WS onclose
  //    (both synchronously and after a microtask when `pendingWireBytes` is already decremented to 0).
  for (const closeMode of ['sync', 'mid-chain']) {
    let respHandle = null;
    let respSession = null;
    let targetWs = null;
    class RacingWS {
      static OPEN = 1;
      constructor() {
        this.readyState = 1;
        this.bufferedAmount = 0;
        targetWs = this;
        queueMicrotask(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: 'ready', role: 'target', expires: Date.now() + 60_000,
              relay_session_nonce: nonceB64, exporter_id: exporterId, mounter_id: mounterId,
              password_protected: false,
            }),
          });
        });
      }
      send(raw) {
        if (!(raw instanceof ArrayBuffer)) return;
        const u8 = new Uint8Array(raw);
        const msg = u8.slice(4, 4 + new DataView(u8.buffer).getUint32(0));
        if (msg[0] === 0x01) {
          const cache = new realPqc.WasmNonceReplayCache(4);
          respHandle = realPqc.WasmTunnelResponder.accept_with_cache(
            ownerKp.seed.slice(), prologue, 'stream', null, mounterKp.key_id.slice(), true, null, msg, cache,
          );
          const sh = respHandle.server_hello();
          cache.free();
          queueMicrotask(() => this.onmessage?.({ data: wrapWire(sh) }));
        } else if (msg[0] === 0x03) {
          respSession = respHandle.finish(msg);
          respHandle.free();
          respHandle = null;
          // Simulate owner rejecting SAS: emit encrypted closedFrame('EACCES') then empty-reason WS close!
          const jsonBytes = enc.encode(JSON.stringify({ type: 'closed', errno: 'EACCES' }));
          const plain = new Uint8Array(4 + jsonBytes.length);
          new DataView(plain.buffer).setUint32(0, jsonBytes.length);
          plain.set(jsonBytes, 4);
          const sealed = wrapWire(respSession.seal(plain));
          queueMicrotask(() => {
            this.onmessage?.({ data: sealed });
            if (closeMode === 'sync') {
              this.readyState = 3;
              this.onclose?.({ code: 1000, reason: '' });
            } else {
              queueMicrotask(() => {
                this.readyState = 3;
                this.onclose?.({ code: 1000, reason: '' });
              });
            }
          });
        }
      }
      close() {
        this.readyState = 3;
        try { respSession?.close(); respSession?.free(); } catch {}
        try { respHandle?.free(); } catch {}
      }
    }
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: RacingWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => target.close());
    const client = attachPortTransport(target.port);
    await client.connect({
      transport: 'relay', expires: Date.now() + 60_000,
      url: `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=race-${closeMode}`,
    });
    await assert.rejects(
      client.request({ op: 'stat' }),
      err => err.errno === 'EACCES',
      `closeMode=${closeMode}: expected EACCES, never ENOTCONN`,
    );
    assert.ok(targetWs);
  }

  // 2. socket.onclose honors safe errno event.reason (EACCES/EAGAIN/EPERM/ESTALE) and clamps unknown to ENODEV -> ENOTCONN.
  for (const [reason, expected] of [
    ['EACCES', 'EACCES'],
    ['EAGAIN', 'EAGAIN'],
    ['EPERM', 'EPERM'],
    ['ESTALE', 'ESTALE'],
    ['UNSAFE_REASON', 'ENOTCONN'],
    ['', 'ENOTCONN'],
  ]) {
    class CloseReasonWS {
      static OPEN = 1;
      constructor() {
        this.readyState = 1;
        this.bufferedAmount = 0;
        queueMicrotask(() => {
          this.readyState = 3;
          this.onclose?.({ code: 1000, reason });
        });
      }
      send() {}
      close() { this.readyState = 3; }
    }
    const target = mountTransport({
      p2p: false, origin: ORIGIN, WebSocket: CloseReasonWS,
      identitySeed: mounterKp.seed.slice(), expectedPeerKeyId: ownerKp.key_id_hex,
    });
    t.after(() => target.close());
    const client = attachPortTransport(target.port);
    await assert.rejects(
      client.connect({
        transport: 'relay', expires: Date.now() + 60_000,
        url: `/api/mounts/channel/${exportId}/${crypto.randomUUID()}?ticket=cr`,
      }),
      err => err.errno === expected,
      `reason=${reason}: expected ${expected}`,
    );
  }

  // 3. Owner rejecting SAS sends encrypted closedFrame + listener reject BEFORE channel socket.close runs.
  {
    const events = [];
    const relay = createRelayHarness();
    class SpyWS extends relay.MockWebSocket {
      send(data) {
        if (this.url.includes('/api/mounts/listen/') && typeof data === 'string') {
          const parsed = JSON.parse(data);
          if (parsed.type === 'reject') events.push(`listener-reject:${parsed.errno}`);
        } else if (this.url.includes('/api/mounts/channel/') && data instanceof ArrayBuffer) {
          const u8 = new Uint8Array(data);
          if (u8.byteLength >= 5 && u8[4] === 0x10) events.push('channel-encrypted-frame');
        }
        return super.send(data);
      }
      close(code, reason) {
        if (this.url.includes('/api/mounts/channel/') && reason === 'EACCES') {
          events.push(`channel-close:${reason}`);
        }
        return super.close(code, reason);
      }
    }
    const listener = mountListener({
      p2p: false, origin: ORIGIN, WebSocket: SpyWS,
      identitySeed: ownerKp.seed.slice(),
      onConfirmSas: async () => false,
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-order', credential: credHeader(ownerIdentity) }),
      async () => { throw new Error('must not admit rejected SAS'); },
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    const pub = await adapter({
      op: 'publish', publisher_pid: 34, owner_uid: 101,
      id: exportId, name: 'order-sas', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const client = await connectExportTransport(connector.port, {
      id: exportId, transport: 'relay',
      expectedPeerKeyId: pub.exporter_key_id,
      fetchFn: relay.fetchFn,
    }, credHeader(mounterIdentity));
    t.after(() => client.close());
    await assert.rejects(client.request({ op: 'stat' }), err => err.errno === 'EACCES');
    assert.ok(events.includes('channel-encrypted-frame'), `missing encrypted closedFrame: ${events}`);
    assert.ok(events.includes('listener-reject:EACCES'), `missing listener reject: ${events}`);
    const frameIdx = events.indexOf('channel-encrypted-frame');
    const rejectIdx = events.indexOf('listener-reject:EACCES');
    const closeIdx = events.indexOf('channel-close:EACCES');
    assert.ok(frameIdx < rejectIdx, `closedFrame should queue before listener reject: ${events}`);
    if (closeIdx !== -1) {
      assert.ok(rejectIdx < closeIdx, `listener reject must precede channel close: ${events}`);
    }
  }
});

test('B1 R2: bare key-only and username-only client pins never auto-authorize relay-announced UID; /connect validates expectedLocalUid', async t => {
  const { ownerKp, mounterKp } = await makePeerKeypairs();

  // 1. Bare key-only `expectedClientKeyId` (no trusted UID) fails closed without SAS confirmation,
  //    even when the verified ML-DSA-87 key matches, so a mislabeled UID is NEVER auto-admitted!
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    let admitCount = 0;
    const listener = mountListener({
      p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
      identitySeed: ownerKp.seed.slice(),
      expectedClientKeyId: mounterKp.key_id_hex,
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-b1-bare', credential: credHeader(ownerIdentity) }),
      async () => { admitCount++; },
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    const pub = await adapter({
      op: 'publish', publisher_pid: 41, owner_uid: 101,
      id: exportId, name: 'bare-pin', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const client = await connectExportTransport(connector.port, {
      id: exportId, transport: 'relay',
      identitySeed: mounterKp.seed.slice(),
      expectedPeerKeyId: pub.exporter_key_id,
      expectedLocalUid: mounterIdentity.id,
      fetchFn: relay.fetchFn,
    }, credHeader(mounterIdentity));
    t.after(() => client.close());
    await assert.rejects(client.request({ op: 'stat' }), err => err.errno === 'EACCES');
    assert.equal(admitCount, 0);
  }

  // 2. Username-only table entry `{ [user]: keyIdHex }` without an explicit trusted UID also
  //    refuses `pinned` auto-admission and requires explicit SAS confirmation displaying peerUid!
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    let seenAttach = null;
    const sasPrompts = [];
    const listener = mountListener({
      p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
      identitySeed: ownerKp.seed.slice(),
      expectedClientKeyIds: { [mounterIdentity.username]: mounterKp.key_id_hex },
      onConfirmSas: async detail => { sasPrompts.push(detail); return true; },
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-b1-user', credential: credHeader(ownerIdentity) }),
      async header => {
        seenAttach = header;
        await adapter({ op: 'admit', id: header.export_id, session: header.session, ticket: header.ticket });
        attachMockOsfsServer(header.port, () => ({ Ok: { ok: true } }));
      },
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    const pub = await adapter({
      op: 'publish', publisher_pid: 42, owner_uid: 101,
      id: exportId, name: 'user-pin', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    const client = await connectExportTransport(connector.port, {
      id: exportId, transport: 'relay',
      identitySeed: mounterKp.seed.slice(),
      expectedPeerKeyId: pub.exporter_key_id,
      expectedLocalUid: mounterIdentity.id,
      fetchFn: relay.fetchFn,
    }, credHeader(mounterIdentity));
    t.after(() => client.close());
    const resp = await client.request({ op: 'stat' });
    assert.deepEqual(resp, { ok: true });
    assert.equal(sasPrompts.length, 1);
    assert.equal(sasPrompts[0].peerUid, mounterIdentity.id);
    assert.equal(seenAttach.auth_mode, 'sas');
    assert.equal(seenAttach.sas_confirmed_uid, mounterIdentity.id);
    assert.equal(seenAttach.pinned_uid, undefined);
  }

  // 3. Explicit `{ uid, keyIdHex }` pin rejects a mislabeled relay announcement before admission.
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    let admitCount = 0;
    const listener = mountListener({
      p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
      identitySeed: ownerKp.seed.slice(),
      expectedClientKeyId: { uid: mounterIdentity.id, keyIdHex: mounterKp.key_id_hex },
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-b1-mismatch', credential: credHeader(ownerIdentity) }),
      async () => { admitCount++; },
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    const pub = await adapter({
      op: 'publish', publisher_pid: 43, owner_uid: 101,
      id: exportId, name: 'uid-pin', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    // Stranger's account presents mounter's key (simulating relay mislabeling mounter as stranger).
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    await assert.rejects(
      connectExportTransport(connector.port, {
        id: exportId, transport: 'relay',
        identitySeed: mounterKp.seed.slice(),
        expectedPeerKeyId: pub.exporter_key_id,
        expectedLocalUid: strangerIdentity.id,
        fetchFn: relay.fetchFn,
      }, credHeader(strangerIdentity)),
      err => err.errno === 'EACCES',
    );
    assert.equal(admitCount, 0);
  }

  // 4. `connectExportTransport` rejects a relay-mislabeled `mounter_id` when `expectedLocalUid` disagrees.
  {
    const relay = createRelayHarness();
    const exportId = crypto.randomUUID();
    const listener = mountListener({
      p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
      identitySeed: ownerKp.seed.slice(),
      expectedClientKeyIds: { [mounterIdentity.id]: mounterKp.key_id_hex },
    });
    const adapter = exportRelayAdapter(
      async () => ({ port: listener.port, session: 's-b1-conn', credential: credHeader(ownerIdentity) }),
      async () => {},
      { fetchFn: relay.fetchFn },
    );
    t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
    const pub = await adapter({
      op: 'publish', publisher_pid: 44, owner_uid: 101,
      id: exportId, name: 'conn-uid', expires_at: Date.now() + 60_000,
      transports: ['relay'], write: false, execute: false,
    });
    const mislabelFetch = async (url, init) => {
      const resp = await relay.fetchFn(url, init);
      if (String(url).includes(`/api/mounts/connect/${exportId}`) && resp.ok) {
        const grant = await resp.json();
        return Response.json({
          ...grant,
          uid: strangerIdentity.id,
          mounter_id: `mounter:${strangerIdentity.id}:forged`,
        });
      }
      return resp;
    };
    const connector = mountConnector({ p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket });
    await assert.rejects(
      connectExportTransport(connector.port, {
        id: exportId, transport: 'relay',
        identitySeed: mounterKp.seed.slice(),
        expectedPeerKeyId: pub.exporter_key_id,
        expectedLocalUid: mounterIdentity.id,
        fetchFn: mislabelFetch,
      }, credHeader(mounterIdentity)),
      err => err.errno === 'EACCES',
    );
  }

  // 5. `validateAdmittedClaimPrincipal` requires `pinnedUid === claim.peer_identity.uid` in pinned mode.
  assert.throws(
    () => validateAdmittedClaimPrincipal(
      {
        export_id: 'e1', session: 's1', transport: 'relay', password_auth: false,
        peer_identity: { uid: 202, gid: 202, groups: [] },
      },
      {
        exportId: 'e1', session: 's1', transport: 'relay', passwordProtected: false,
        uid: 202, mounterId: 'mounter:202:', peerKeyIdHex: mounterKp.key_id_hex,
        authMode: 'pinned',
      },
    ),
    err => err.errno === 'EACCES',
  );
});

test('NH1 R2: password-protected share emits mounter SAS immediately after ServerHello (before owner releases PSK_ACK)', async t => {
  const { ownerKp, mounterKp } = await makePeerKeypairs();
  const relay = createRelayHarness();
  const exportId = crypto.randomUUID();
  let resolveOwnerPrompt;
  const ownerPrompted = new Promise(r => { resolveOwnerPrompt = r; });
  let resolveOwnerDecision;
  const ownerDecision = new Promise(r => { resolveOwnerDecision = r; });
  let resolveMounterSas;
  const mounterSasSeen = new Promise(r => { resolveMounterSas = r; });
  const mounterSasEvents = [];

  const listener = mountListener({
    p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
    identitySeed: ownerKp.seed.slice(),
    onConfirmSas: async detail => {
      resolveOwnerPrompt(detail);
      return await ownerDecision;
    },
  });
  const adapter = exportRelayAdapter(
    async () => ({ port: listener.port, session: 's-nh1-pw', credential: credHeader(ownerIdentity) }),
    async header => {
      await adapter({ op: 'admit', id: header.export_id, session: header.session, ticket: header.ticket });
      attachMockOsfsServer(header.port, () => ({ Ok: { secret: 'unlocked' } }));
    },
    { fetchFn: relay.fetchFn },
  );
  t.after(async () => { try { await adapter({ op: 'revoke', id: exportId }); } catch {} listener.close(); });
  const pub = await adapter({
    op: 'publish', publisher_pid: 45, owner_uid: 101,
    id: exportId, name: 'pw-early-sas', expires_at: Date.now() + 60_000,
    transports: ['relay'], write: false, execute: false,
    password: 'correct-horse-battery-staple',
  });

  const connector = mountConnector({
    p2p: false, origin: ORIGIN, WebSocket: relay.MockWebSocket,
    onSasFingerprint: d => {
      mounterSasEvents.push(d);
      resolveMounterSas(d);
    },
  });
  const connectPromise = connectExportTransport(connector.port, {
    id: exportId, transport: 'relay',
    password: 'correct-horse-battery-staple',
    identitySeed: mounterKp.seed.slice(),
    expectedPeerKeyId: pub.exporter_key_id,
    expectedLocalUid: mounterIdentity.id,
    fetchFn: relay.fetchFn,
  }, credHeader(mounterIdentity));

  // BOTH owner SAS prompt AND mounter SAS event MUST fire while owner is STILL holding
  // the SAS decision (i.e. strictly BEFORE owner verifies PSK_PROOF or sends PSK_ACK!).
  const [ownerDetail, mounterDetail] = await Promise.all([ownerPrompted, mounterSasSeen]);
  assert.equal(ownerDetail.sasFingerprint, mounterDetail.sasFingerprint);
  assert.equal(mounterDetail.role, 'target');
  assert.equal(mounterDetail.shareId, exportId);
  assert.equal(mounterSasEvents.length, 1);

  // Now owner confirms the matching out-of-band SAS -> PSK_PROOF/PSK_ACK complete cleanly
  // and mounter SAS is NOT emitted a second time on finalizeEstablished.
  resolveOwnerDecision(true);
  const client = await connectPromise;
  t.after(() => client.close());
  assert.equal(mounterSasEvents.length, 1);
  assert.deepEqual(await client.request({ op: 'stat' }), { secret: 'unlocked' });
});
