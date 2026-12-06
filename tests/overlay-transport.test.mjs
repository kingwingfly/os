import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import {
  FRAME_L3_PACKET_LEGACY,
  FRAME_PQC_DATAGRAM,
  OVERLAY_ENDPOINT_ID_MAX_LEN,
  OVERLAY_MAX_PQC_DATAGRAM_BYTES,
  OVERLAY_MIN_OUTER_WIRE_MTU,
  OVERLAY_OUTER_WIRE_MAX_BYTES,
  OVERLAY_PQC_ENVELOPE_HEADER_BUDGET,
  OVERLAY_PQC_FRAME_OVERHEAD,
  OVERLAY_PQC_MTU_OVERHEAD,
  OVERLAY_SIGNAL_MAX_BYTES,
  attachOverlay,
  bindTunId,
  checkedPqcInnerMtu,
  computePqcInnerMtu,
  configureOverlayTransport,
  decodePqcEnvelope,
  derivePqcOuterWireMtu,
  detachAllOverlays,
  encodePqcEnvelope,
  flushOverlayDetaches,
  getOverlayDebugState,
  initiatePeerRekey,
  ipAllowedByCidrs,
  negotiatePqcInnerMtu,
  parseIpCidr,
  sendOverlayTx,
  validateDecryptedInnerPacket,
} from '../web/kernel/overlay-transport.js';
import { loadPqcTunnel, resetPqcTunnelLoaderForTests } from '../web/pqc-tunnel-client.js';

const enc = new TextEncoder();

function buildIpv4Packet(srcStr, dstStr, payloadBytes, { ttl = 64, proto = 17 } = {}) {
  const payload = payloadBytes instanceof Uint8Array ? payloadBytes : enc.encode(payloadBytes);
  const totalLen = 20 + payload.length;
  const pkt = new Uint8Array(totalLen);
  pkt[0] = 0x45; // v4, ihl=5 (20B)
  pkt[2] = (totalLen >> 8) & 0xff;
  pkt[3] = totalLen & 0xff;
  pkt[6] = 0x40; // DF
  pkt[8] = ttl;
  pkt[9] = proto;
  const src = srcStr.split('.').map(Number);
  const dst = dstStr.split('.').map(Number);
  pkt.set(src, 12);
  pkt.set(dst, 16);
  pkt.set(payload, 20);
  return pkt;
}

function buildIpv6Packet(srcBytes, dstBytes, payloadBytes, { hopLimit = 64, nextHeader = 17 } = {}) {
  const payload = payloadBytes instanceof Uint8Array ? payloadBytes : enc.encode(payloadBytes);
  const pkt = new Uint8Array(40 + payload.length);
  pkt[0] = 0x60;
  pkt[4] = (payload.length >> 8) & 0xff;
  pkt[5] = payload.length & 0xff;
  pkt[6] = nextHeader;
  pkt[7] = hopLimit;
  pkt.set(srcBytes, 8);
  pkt.set(dstBytes, 24);
  pkt.set(payload, 40);
  return pkt;
}

function containsSubslice(haystack, needle) {
  if (needle.length === 0 || needle.length > haystack.length) return false;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

function tick(ms = 10) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function b64uToBuf(str) {
  return Buffer.from(str, 'base64url');
}

/**
 * In-memory faithful mock of `OverlayRelay` DO supporting:
 * - `hello` with required 2592B `ml_dsa_87_pk_b64` + SHA-384 `key_id_hex`
 * - fresh 32B `relay_session_nonce`
 * - `32 KiB` signal framing with optional interception/hold hooks (to test pre-ClientFinished!)
 * - strict `[0x02]` envelope routing + legacy `[0x01]` rejection + wire capture
 * - optional mock WebTransport datagram bridge (with configurable `maxDatagramSize`)
 */
function createMockOverlayRelay({
  tenant = 'u1000',
  network = 'default',
  outerMtu = 1420,
  advertiseWebTransport = false,
  wtMaxDatagramSize = 1400,
} = {}) {
  const relaySessionNonce = randomBytes(32).toString('base64url');
  const endpoints = new Map(); // endpoint_id -> record
  const capturedWsBinary = [];
  const capturedWtBinary = [];
  const capturedSignals = [];
  let holdSignals = null; // optional predicate (from, to, payload) => boolean
  const heldSignals = [];
  let rejectSignalWithEagain = null; // optional predicate (from, to, payload) => boolean
  let dropWsBinary = null; // optional predicate (from, env) => boolean
  let omitWelcomeNonce = false;
  let throwOnLocalSignalSend = null; // optional predicate (from, msg) => boolean

  const allocSpecs = new Map(); // token -> { endpoint_id, ip, ipv6 }

  function registerToken(token, spec) {
    allocSpecs.set(token, spec);
  }

  function makePeerInfo(rec, recipient = null) {
    const info = {
      endpoint_id: rec.endpoint_id,
      ...(rec.ip ? { ip: rec.ip } : {}),
      ...(rec.ipv6 ? { ipv6: rec.ipv6 } : {}),
      host_kind: 'browser',
      mtu: outerMtu,
      ml_dsa_87_pk_b64: rec.pkB64,
      key_id_hex: rec.kidHex,
      relay_session_nonce: relaySessionNonce,
    };
    if (typeof rec.transformPeerInfo === 'function') {
      return rec.transformPeerInfo(info, recipient);
    }
    return info;
  }

  function deliverSignal(fromId, toId, payload) {
    const dst = endpoints.get(toId);
    if (!dst || !dst.ws || dst.ws.readyState !== 1) return;
    queueMicrotask(() => {
      if (dst.ws.readyState === 1) {
        dst.ws.onmessage?.({
          data: JSON.stringify({
            kind: 'signal',
            from_endpoint_id: fromId,
            payload,
          }),
        });
      }
    });
  }

  function flushHeldSignals() {
    const items = heldSignals.splice(0, heldSignals.length);
    for (const item of items) {
      deliverSignal(item.from, item.to, item.payload);
    }
  }

  class MockWebSocket {
    static OPEN = 1;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.binaryType = 'arraybuffer';
      this.readyState = 0;
      this.bufferedAmount = 0;
      const m = /[?&]ep=([^&]+)/.exec(url);
      this.endpointId = m ? decodeURIComponent(m[1]) : null;
      const rec = endpoints.get(this.endpointId);
      if (rec) rec.ws = this;
      queueMicrotask(() => {
        if (this.readyState !== 0) return;
        this.readyState = 1;
        this.onopen?.({});
      });
    }
    send(data) {
      if (this.readyState !== 1) throw new Error('ws not open');
      const rec = endpoints.get(this.endpointId);
      if (!rec) return;
      if (typeof data === 'string') {
        const msg = JSON.parse(data);
        if (msg.kind === 'hello') {
          if (typeof msg.ml_dsa_87_pk_b64 !== 'string') {
            this.onmessage?.({ data: JSON.stringify({ kind: 'error', errno: 'EINVAL', message: 'missing pk' }) });
            this.close(1008, 'missing pk');
            return;
          }
          const pkBytes = b64uToBuf(msg.ml_dsa_87_pk_b64);
          assert.equal(pkBytes.length, 2592, 'Hello ml_dsa_87_pk_b64 must decode to 2592 bytes');
          rec.pkB64 = msg.ml_dsa_87_pk_b64;
          rec.kidHex = createHash('sha384').update(pkBytes).digest('hex');
          const peers = [];
          for (const other of endpoints.values()) {
            if (other.endpoint_id !== rec.endpoint_id && other.pkB64 && other.ws?.readyState === 1) {
              const pi = makePeerInfo(other, rec);
              if (pi) peers.push(pi);
            }
          }
          const welcome = {
            kind: 'welcome',
            version: 1,
            tenant,
            network,
            endpoint_id: rec.endpoint_id,
            ip: rec.ip,
            cidr: '10.64.10.0/24',
            gateway: '10.64.10.1',
            mtu: outerMtu,
            lease_id: rec.lease_id,
            ...(omitWelcomeNonce ? {} : { relay_session_nonce: relaySessionNonce }),
            ...(rec.allowed_peer_cidrs ? { allowed_peer_cidrs: rec.allowed_peer_cidrs } : {}),
            peers,
          };
          queueMicrotask(() => {
            if (this.readyState !== 1) return;
            this.onmessage?.({ data: JSON.stringify(welcome) });
            if (!omitWelcomeNonce) {
              for (const other of endpoints.values()) {
                if (other.endpoint_id !== rec.endpoint_id && other.ws?.readyState === 1) {
                  const pi = makePeerInfo(rec, other);
                  if (pi) {
                    other.ws.onmessage?.({ data: JSON.stringify({ kind: 'peer_joined', ...pi }) });
                  }
                }
              }
            }
          });
        } else if (msg.kind === 'signal') {
          if (throwOnLocalSignalSend && throwOnLocalSignalSend(rec.endpoint_id, msg)) {
            throw new Error('simulated transient local ws send failure');
          }
          const rawBytes = Buffer.byteLength(data, 'utf8');
          assert.ok(
            rawBytes <= OVERLAY_SIGNAL_MAX_BYTES,
            `raw signal frame ${rawBytes} exceeds exact 32 KiB`,
          );
          if (rejectSignalWithEagain && rejectSignalWithEagain(rec.endpoint_id, msg.to_endpoint_id, msg.payload)) {
            const sigKind =
              typeof msg.payload?.type === 'string'
                ? msg.payload.type
                : typeof msg.payload?.sdp?.type === 'string'
                  ? msg.payload.sdp.type
                  : msg.payload?.candidate !== undefined
                    ? 'candidate'
                    : undefined;
            queueMicrotask(() => {
              if (this.readyState === 1) {
                this.onmessage?.({
                  data: JSON.stringify({
                    kind: 'error',
                    errno: 'EAGAIN',
                    message: 'overlay signal rate limit exceeded',
                    to_endpoint_id: msg.to_endpoint_id,
                    ...(sigKind ? { signal_kind: sigKind } : {}),
                  }),
                });
              }
            });
            return;
          }
          capturedSignals.push({ from: rec.endpoint_id, to: msg.to_endpoint_id, payload: msg.payload });
          if (holdSignals && holdSignals(rec.endpoint_id, msg.to_endpoint_id, msg.payload)) {
            heldSignals.push({ from: rec.endpoint_id, to: msg.to_endpoint_id, payload: msg.payload });
          } else {
            deliverSignal(rec.endpoint_id, msg.to_endpoint_id, msg.payload);
          }
        }
        return;
      }
      const bytes = data instanceof Uint8Array ? data.slice() : new Uint8Array(data).slice();
      capturedWsBinary.push({ from: rec.endpoint_id, bytes });
      const env = decodePqcEnvelope(bytes);
      assert.ok(env, 'relay must only ever receive valid [0x02] envelopes');
      assert.equal(env.srcId, rec.endpoint_id, 'relay src_id must match authenticated socket');
      if (dropWsBinary && dropWsBinary(rec.endpoint_id, env)) {
        return;
      }
      const dst = endpoints.get(env.dstId);
      if (dst?.ws?.readyState === 1) {
        const ab = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
        queueMicrotask(() => {
          if (dst.ws.readyState === 1) {
            dst.ws.onmessage?.({ data: ab });
          }
        });
      }
    }
    close(code = 1000, reason = '') {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.onclose?.({ code, reason });
    }
  }

  // Mock WebTransport datagram hub routing `[0x02]` envelopes by `dstId`.
  const wtControllers = new Map();
  class MockWebTransport {
    constructor(url) {
      const m = /[?&]ep=([^&]+)/.exec(url);
      this.endpointId = m ? decodeURIComponent(m[1]) : null;
      this.ready = Promise.resolve();
      const epId = this.endpointId;
      const readable = new ReadableStream({
        start(controller) {
          wtControllers.set(epId, controller);
        },
      });
      const writable = new WritableStream({
        write(chunk) {
          const bytes = chunk instanceof Uint8Array ? chunk.slice() : new Uint8Array(chunk).slice();
          capturedWtBinary.push({ from: epId, bytes });
          const env = decodePqcEnvelope(bytes);
          if (!env || env.srcId !== epId) return;
          const targetCtrl = wtControllers.get(env.dstId);
          if (targetCtrl) targetCtrl.enqueue(bytes);
        },
      });
      this.datagrams = {
        readable,
        writable,
        maxDatagramSize: wtMaxDatagramSize,
      };
    }
    close() {
      const ctrl = wtControllers.get(this.endpointId);
      if (ctrl) {
        wtControllers.delete(this.endpointId);
        try { ctrl.close(); } catch {}
      }
    }
  }

  let nextLease = 1;
  async function fetchFn(url, init = {}) {
    const token = init.headers?.['X-Process-Token'];
    if (url === '/api/overlay/attach') {
      const spec = allocSpecs.get(token);
      if (!spec) {
        return { ok: false, status: 403, headers: new Headers(), async json() { return { error: 'denied' }; } };
      }
      const lease_id = nextLease++;
      const rec = {
        endpoint_id: spec.endpoint_id,
        ip: spec.ip,
        ipv6: spec.ipv6 || null,
        allowed_peer_cidrs: spec.allowed_peer_cidrs || null,
        lease_id,
        pkB64: null,
        kidHex: null,
        ws: null,
      };
      endpoints.set(spec.endpoint_id, rec);
      const reply = {
        version: 1,
        ticket: `tkt_${spec.endpoint_id}`,
        tenant,
        network,
        endpoint_id: spec.endpoint_id,
        ip: spec.ip,
        prefix_len: 24,
        gateway: '10.64.10.1',
        cidr: '10.64.10.0/24',
        ...(spec.ipv6 ? { ipv6: spec.ipv6 } : {}),
        mtu: outerMtu,
        lease_id,
        lease_ttl_secs: 60,
        expires_at: Math.floor(Date.now() / 1000) + 60,
        ws_url: `ws://relay.test/api/overlay/connect?ep=${encodeURIComponent(spec.endpoint_id)}`,
        ...(advertiseWebTransport
          ? { webtransport_url: `https://relay.test/wt?ep=${encodeURIComponent(spec.endpoint_id)}` }
          : {}),
      };
      return { ok: true, status: 200, headers: new Headers(), async json() { return reply; } };
    }
    if (url === '/api/overlay/detach' || url === '/api/overlay/renew') {
      if (url === '/api/overlay/detach' && init.body) {
        const body = JSON.parse(init.body);
        endpoints.delete(body.endpoint_id);
      }
      return { ok: true, status: 200, headers: new Headers(), async json() { return { ok: true }; } };
    }
    throw new Error(`unexpected fetch url: ${url}`);
  }

  return {
    relaySessionNonce,
    endpoints,
    capturedWsBinary,
    capturedWtBinary,
    capturedSignals,
    wtControllers,
    heldSignals,
    registerToken,
    deliverSignal,
    flushHeldSignals,
    setHoldSignals(fn) { holdSignals = fn; },
    setRejectSignalWithEagain(fn) { rejectSignalWithEagain = fn; },
    setDropWsBinary(fn) { dropWsBinary = fn; },
    setThrowOnLocalSignalSend(fn) { throwOnLocalSignalSend = fn; },
    setOmitWelcomeNonce(v) { omitWelcomeNonce = v; },
    fetchFn,
    MockWebSocket,
    MockWebTransport,
  };
}

test('envelope codec, legacy 0x01 rejection, MTU lowering, and inner IP validation', () => {
  assert.equal(OVERLAY_SIGNAL_MAX_BYTES, 32 * 1024);
  assert.equal(OVERLAY_PQC_FRAME_OVERHEAD, 29);

  const payload = new Uint8Array(48).fill(0x10);
  const wire = encodePqcEnvelope('ep_alpha', 'ep_beta', payload);
  assert.equal(wire[0], FRAME_PQC_DATAGRAM);
  const dec = decodePqcEnvelope(wire);
  assert.equal(dec.srcId, 'ep_alpha');
  assert.equal(dec.dstId, 'ep_beta');
  assert.deepEqual(dec.payload, payload);

  // Legacy plaintext [0x01] frame rejected!
  const legacy = new Uint8Array([FRAME_L3_PACKET_LEGACY, 0x45, 0x00, 0x00, 0x14]);
  assert.equal(decodePqcEnvelope(legacy), null);

  // Invalid IDs, self-loop, oversized rejected.
  assert.throws(() => encodePqcEnvelope('ep_a', 'ep_a', payload));
  assert.throws(() => encodePqcEnvelope('', 'ep_b', payload));
  assert.throws(() => encodePqcEnvelope('ep_a\n', 'ep_b', payload));
  assert.throws(() => encodePqcEnvelope('ep_a', 'ep_b', new Uint8Array(OVERLAY_MAX_PQC_DATAGRAM_BYTES)));
  assert.equal(decodePqcEnvelope(new Uint8Array(OVERLAY_MAX_PQC_DATAGRAM_BYTES + 1).fill(0x02)), null);

  // Exact worst-case envelope overhead (288 B) AND RFC 8200 §5 IPv6 minimum inner MTU (1280 B)
  // over `OVERLAY_OUTER_WIRE_MAX_BYTES = 2048` B!
  assert.equal(OVERLAY_PQC_ENVELOPE_HEADER_BUDGET, 259);
  assert.equal(OVERLAY_PQC_MTU_OVERHEAD, 288);
  assert.equal(OVERLAY_OUTER_WIRE_MAX_BYTES, 2048);
  assert.equal(OVERLAY_MIN_OUTER_WIRE_MTU, 1568);
  assert.equal(computePqcInnerMtu(1420, 27), 1132);
  assert.equal(computePqcInnerMtu(1568, 128), 1280);
  assert.equal(computePqcInnerMtu(1708, 128), 1420);
  assert.equal(computePqcInnerMtu(1788, 128), 1500);
  assert.equal(computePqcInnerMtu(2048, 128), 1500);
  assert.equal(computePqcInnerMtu(288, 27), 0);
  assert.equal(computePqcInnerMtu(200, 27), 0);
  assert.equal(computePqcInnerMtu(2048, OVERLAY_ENDPOINT_ID_MAX_LEN + 1), 0);

  // Checked outer wire ceiling MUST be >= 1280 + 288 = 1568 B!
  assert.equal(checkedPqcInnerMtu(1420, 27), 0);
  assert.equal(checkedPqcInnerMtu(1567, 27), 0);
  assert.equal(checkedPqcInnerMtu(1568, 128), 1280);
  assert.equal(checkedPqcInnerMtu(1708, 128), 1420);
  assert.equal(checkedPqcInnerMtu(2048, 128), 1500);

  // Negotiated inner MTU (`1280..=1500`) & worst-case outer wire ceiling (`1568..=1788 <= 2048`).
  assert.equal(derivePqcOuterWireMtu(1279, 27), 0);
  assert.equal(derivePqcOuterWireMtu(1280, 128), 1568);
  assert.equal(derivePqcOuterWireMtu(1420, 128), 1708);
  assert.equal(derivePqcOuterWireMtu(1500, 128), 1788);
  assert.equal(derivePqcOuterWireMtu(1501, 27), 0);
  assert.equal(negotiatePqcInnerMtu(1132, 27), 0);
  assert.equal(negotiatePqcInnerMtu(1279, 27), 0);
  assert.equal(negotiatePqcInnerMtu(1280, 128), 1280);
  assert.equal(negotiatePqcInnerMtu(1420, 128), 1420);
  assert.equal(negotiatePqcInnerMtu(1500, 128), 1500);
  assert.equal(negotiatePqcInnerMtu(1420, 128, 1600), 1312);
  assert.equal(negotiatePqcInnerMtu(1420, 128, 1567), 0);

  // Worst-case 128B src + 128B dst + innerMtu + 29B AEAD fits strictly <= derived outer & <= 2048.
  const maxSrc = 's'.repeat(OVERLAY_ENDPOINT_ID_MAX_LEN);
  const maxDst = 'd'.repeat(OVERLAY_ENDPOINT_ID_MAX_LEN);
  for (const reqInner of [1280, 1360, 1420, 1500]) {
    const inner = negotiatePqcInnerMtu(reqInner, maxSrc.length, OVERLAY_OUTER_WIRE_MAX_BYTES);
    assert.ok(inner >= 1280, 'every valid overlay config must satisfy RFC 8200 §5 min MTU');
    const outer = derivePqcOuterWireMtu(inner, maxSrc.length);
    const sealed = new Uint8Array(inner + OVERLAY_PQC_FRAME_OVERHEAD).fill(0x10);
    const env = encodePqcEnvelope(maxSrc, maxDst, sealed);
    assert.equal(env.length, outer);
    assert.ok(env.length <= OVERLAY_OUTER_WIRE_MAX_BYTES);
  }

  // CIDR parser & per-family check (including disjoint local + credential policies failing closed).
  assert.equal(parseIpCidr('not-a-cidr'), null);
  assert.equal(parseIpCidr('10.64.10.1/33'), null);
  assert.equal(parseIpCidr('fd50::/129'), null);
  assert.equal(ipAllowedByCidrs(['fd50:6f73::/32'], 4, new Uint8Array([10, 64, 10, 2])), false);
  assert.equal(ipAllowedByCidrs(['10.64.10.0/24'], 4, new Uint8Array([10, 64, 10, 2])), true);
  assert.equal(ipAllowedByCidrs(['bad/cidr'], 4, new Uint8Array([10, 64, 10, 2])), false);
  const dualPeer = { ip: '10.64.10.2', ipv6: 'fd50:6f73:1111:2222::2' };
  const sampleV4 = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'cidr-v4');
  const sampleV6 = buildIpv6Packet(
    new Uint8Array([0xfd, 0x50, 0x6f, 0x73, 0x11, 0x11, 0x22, 0x22, 0, 0, 0, 0, 0, 0, 0, 2]),
    new Uint8Array([0xfd, 0x50, 0x6f, 0x73, 0x11, 0x11, 0x22, 0x22, 0, 0, 0, 0, 0, 0, 0, 3]),
    'cidr-v6',
  );
  assert.equal(
    validateDecryptedInnerPacket(
      sampleV4,
      dualPeer,
      '10.64.10.3',
      'fd50:6f73:1111:2222::3',
      1132,
      ['10.64.10.0/24'],
      ['fd50:6f73:1111:2222::/64'],
    ),
    false,
  );
  assert.equal(
    validateDecryptedInnerPacket(
      sampleV6,
      dualPeer,
      '10.64.10.3',
      'fd50:6f73:1111:2222::3',
      1132,
      ['10.64.10.0/24'],
      ['fd50:6f73:1111:2222::/64'],
    ),
    false,
  );
  assert.equal(
    validateDecryptedInnerPacket(
      sampleV6,
      dualPeer,
      '10.64.10.3',
      'fd50:6f73:1111:2222::3',
      1132,
      [],
      ['fd50:6f73:1111:2222::/64'],
    ),
    true,
  );

  // Inner IP validation (v4 + v6 + anti-spoofing + bogons + trailing-byte smuggling).
  const peer = { ip: '10.64.10.2', ipv6: 'fd50:6f73:1111:2222::2' };
  const okV4 = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'hi');
  assert.equal(validateDecryptedInnerPacket(okV4, peer, '10.64.10.3', 'fd50:6f73:1111:2222::3', 1292), true);
  assert.equal(validateDecryptedInnerPacket(buildIpv4Packet('10.64.10.99', '10.64.10.3', 'spoof'), peer, '10.64.10.3', null, 1292), false);
  assert.equal(validateDecryptedInnerPacket(buildIpv4Packet('10.64.10.2', '10.64.10.99', 'spoof-dst'), peer, '10.64.10.3', null, 1292), false);
  assert.equal(validateDecryptedInnerPacket(buildIpv4Packet('10.64.10.2', '10.64.10.3', 'ttl0', { ttl: 0 }), peer, '10.64.10.3', null, 1292), false);
  assert.equal(validateDecryptedInnerPacket(buildIpv4Packet('169.254.169.254', '10.64.10.3', 'imds'), { ip: '169.254.169.254' }, '10.64.10.3', null, 1292), false);
  const smuggled = new Uint8Array(okV4.length + 1);
  smuggled.set(okV4);
  assert.equal(validateDecryptedInnerPacket(smuggled, peer, '10.64.10.3', null, 1292), false);
  assert.equal(validateDecryptedInnerPacket(okV4, peer, '10.64.10.3', null, okV4.length - 1), false);
});

test('browser overlay-transport: real pqc-tunnel WASM handshake, glare tie-break, pre-ClientFinished drop, WS/WebTransport/WebRTC framing, and PCS rekey', async () => {
  resetPqcTunnelLoaderForTests();
  const pqcMod = await loadPqcTunnel();

  const relay = createMockOverlayRelay({
    outerMtu: 1420,
    advertiseWebTransport: true,
    wtMaxDatagramSize: 512, // forces 1597B+ PCS rekey frames to fall back cleanly to WS!
  });
  relay.registerToken('tok_alpha', {
    endpoint_id: 'ep_alpha',
    ip: '10.64.10.2',
    ipv6: 'fd50:6f73:1111:2222::2',
  });
  relay.registerToken('tok_beta', {
    endpoint_id: 'ep_beta',
    ip: '10.64.10.3',
    ipv6: 'fd50:6f73:1111:2222::3',
  });

  const rxByTun = new Map([[1, []], [2, []]]);
  const dropsByTun = new Map([[1, []], [2, []]]);
  const mockKernel = {
    tun_inject_rx(tunId, pkt) {
      rxByTun.get(tunId)?.push(new Uint8Array(pkt));
      return true;
    },
    tun_record_drop(tunId, reason) {
      dropsByTun.get(tunId)?.push(reason);
    },
    tun_mark_hungup() {},
  };

  // Hold `pqc_client_finished` initially so we can prove Responder drops bare frames before Flight 3!
  relay.setHoldSignals((_from, _to, payload) => payload?.type === 'pqc_client_finished');

  // Wire an optional in-memory mock WebRTC DataChannel broker (activated manually below).
  const rtcChannels = new Map(); // role -> { portLocal, portPeer }
  let rtcEnabled = false;
  let capturedRtcPackets = [];

  configureOverlayTransport({
    kernel: mockKernel,
    wake: () => {},
    openWebRtcBroker: async (role) => {
      if (!rtcEnabled) return null;
      const mc = new MessageChannel();
      rtcChannels.set(role, mc);
      return mc.port2;
    },
    fetchFn: relay.fetchFn,
    WebSocketCtor: relay.MockWebSocket,
    WebTransportCtor: relay.MockWebTransport,
  });

  try {
    // 1. Attach Responder (`ep_beta` > `ep_alpha`) first, then Initiator (`ep_alpha`).
    const repB = await attachOverlay({ token: 'tok_beta', instance_id: 'i-b', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_beta', 2);
    assert.equal(repB.mtu, 1420, 'inner TUN MTU must preserve RFC 8200 >= 1280 B default 1420 B');
    assert.equal(repB.outer_mtu, 1708, 'worst-case outer wire envelope = 1420 + 288 = 1708 <= 2048');
    assert.equal(repB.key_id_hex.length, 96);

    const repA = await attachOverlay({ token: 'tok_alpha', instance_id: 'i-a', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_alpha', 1);
    assert.equal(repA.mtu, 1420);
    assert.equal(repA.outer_mtu, 1708);

    await tick(30);

    // Deterministic glare tie-break: ONLY `ep_alpha` (< `ep_beta`) emitted `pqc_hello`.
    const hellos = relay.capturedSignals.filter(s => s.payload?.type === 'pqc_hello');
    assert.equal(hellos.length, 1);
    assert.equal(hellos[0].from, 'ep_alpha');
    assert.equal(hellos[0].to, 'ep_beta');
    assert.equal(relay.heldSignals.length, 1, 'pqc_client_finished should be held');

    // Inject illicit glare `pqc_hello` from `ep_beta` -> `ep_alpha`; `ep_alpha` MUST ignore it!
    relay.deliverSignal('ep_beta', 'ep_alpha', { type: 'pqc_hello', data: pqcMod.wasm_encode_base64url(new Uint8Array(64)) });
    await tick(10);
    let dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
    let dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.equal(dbgA.glareIgnored, 1);
    assert.equal(dbgA.pqcEstablishedPeers, 1);
    assert.equal(dbgB.pqcEstablishedPeers, 0, 'responder MUST NOT be established before ClientFinished');

    // Replay `ep_alpha`'s `pqc_hello` at `ep_beta`; `WasmNonceReplayCache` MUST reject it!
    const beforeAuthFails = dbgB.authFailures;
    relay.deliverSignal('ep_alpha', 'ep_beta', hellos[0].payload);
    await tick(10);
    dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.equal(dbgB.authFailures, beforeAuthFails + 1);

    // Send an encrypted packet from `ep_alpha` -> `ep_beta` BEFORE `pqc_client_finished` is delivered:
    // `ep_beta` MUST drop it and inject ZERO packets into TUN!
    const preFinPkt = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'SECRET_BEFORE_FINISHED');
    assert.equal(sendOverlayTx(1, preFinPkt), true);
    await tick(20);
    assert.equal(rxByTun.get(2).length, 0, 'no packet may be injected before ClientFinished verifies');
    dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.ok(dbgB.preEstablishedDropped >= 1);

    // Release `pqc_client_finished` -> Responder verifies in constant time and establishes!
    relay.setHoldSignals(null);
    relay.flushHeldSignals();
    await tick(20);
    dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
    dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.equal(dbgA.pqcEstablishedPeers, 1);
    assert.equal(dbgB.pqcEstablishedPeers, 1);
    assert.equal(
      dbgA.peerEpochs.ep_beta.sas,
      dbgB.peerEpochs.ep_alpha.sas,
      'both peers must derive identical SAS fingerprint',
    );

    // 2. WebTransport datagrams path (active right now with `maxDatagramSize = 512`)!
    const wtPkt = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'TOP_SECRET_WEBTRANSPORT_PAYLOAD');
    assert.equal(sendOverlayTx(1, wtPkt), true);
    await tick(20);
    assert.equal(rxByTun.get(2).length, 1);
    assert.deepEqual(rxByTun.get(2)[0], wtPkt);
    assert.ok(relay.capturedWtBinary.length >= 1);
    for (const entry of relay.capturedWtBinary) {
      assert.equal(entry.bytes[0], FRAME_PQC_DATAGRAM);
      assert.equal(containsSubslice(entry.bytes, enc.encode('TOP_SECRET_WEBTRANSPORT_PAYLOAD')), false);
    }

    // 3. Legacy plaintext `[0x01]` packets MUST be dropped on BOTH WS and WebTransport!
    const legacyPlain = new Uint8Array(1 + wtPkt.length);
    legacyPlain[0] = FRAME_L3_PACKET_LEGACY;
    legacyPlain.set(wtPkt, 1);
    relay.endpoints.get('ep_beta').ws.onmessage({ data: legacyPlain.buffer.slice(0) });
    relay.wtControllers.get('ep_beta').enqueue(legacyPlain.slice());
    await tick(20);
    assert.equal(rxByTun.get(2).length, 1, 'legacy [0x01] must never inject into TUN');
    dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.equal(dbgB.plaintextDropped, 2);

    // 4. OverlayRelay WS fallback path (packet > 512B maxDatagramSize routes via WS encrypted `[0x02]`)!
    const bigPayload = new Uint8Array(600).fill(0x41);
    bigPayload.set(enc.encode('SECRET_WS_MARKER'), 0);
    const wsPkt = buildIpv4Packet('10.64.10.3', '10.64.10.2', bigPayload);
    assert.equal(sendOverlayTx(2, wsPkt), true);
    await tick(20);
    assert.equal(rxByTun.get(1).length, 1);
    assert.deepEqual(rxByTun.get(1)[0], wsPkt);
    assert.ok(relay.capturedWsBinary.length >= 1);
    for (const entry of relay.capturedWsBinary) {
      assert.equal(entry.bytes[0], FRAME_PQC_DATAGRAM);
      assert.equal(containsSubslice(entry.bytes, enc.encode('SECRET_WS_MARKER')), false);
    }

    // Dual-stack IPv6 round-trip over WebTransport + full 1,280-byte RFC 8200 §5 IPv6 packet
    // falling back cleanly to OverlayRelay WS when wire length > wtMaxDatagramSize (512)!
    const v6A = new Uint8Array([0xfd, 0x50, 0x6f, 0x73, 0x11, 0x11, 0x22, 0x22, 0, 0, 0, 0, 0, 0, 0, 2]);
    const v6B = new Uint8Array([0xfd, 0x50, 0x6f, 0x73, 0x11, 0x11, 0x22, 0x22, 0, 0, 0, 0, 0, 0, 0, 3]);
    const pktV6 = buildIpv6Packet(v6A, v6B, 'SECRET_IPV6_HELLO');
    assert.equal(sendOverlayTx(1, pktV6), true);
    await tick(20);
    assert.equal(rxByTun.get(2).length, 2);
    assert.deepEqual(rxByTun.get(2)[1], pktV6);

    const wsCountBeforeV6 = relay.capturedWsBinary.length;
    const pktV6Full = buildIpv6Packet(v6A, v6B, new Uint8Array(1240).fill(0x6b));
    assert.equal(pktV6Full.length, 1280, 'RFC 8200 §5 exact 1280-byte IPv6 packet');
    assert.equal(sendOverlayTx(1, pktV6Full), true);
    await tick(20);
    assert.equal(rxByTun.get(2).length, 3, 'full 1280B IPv6 packet MUST pass TUN validation & delivery');
    assert.deepEqual(rxByTun.get(2)[2], pktV6Full);
    assert.ok(
      relay.capturedWsBinary.length > wsCountBeforeV6,
      '1280B IPv6 packet exceeding wtMaxDatagramSize must fall back cleanly to WS',
    );
    assert.ok(relay.capturedWsBinary.at(-1).bytes.length <= OVERLAY_OUTER_WIRE_MAX_BYTES);

    // 5. PCS Rekey (`0 -> 1 -> 2`) with 2-epoch datagram receive window!
    // Capture two epoch-0 encrypted datagrams from the WS capture stream by pausing delivery?
    // Even cleaner: intercept `wtControllers` for `ep_beta` on two epoch-0 packets, rekey twice,
    // then replay one during epoch 1 (must succeed!) and the second during epoch 2 (must fail!).
    const delayedE0 = [];
    const origBetaCtrl = relay.wtControllers.get('ep_beta');
    relay.wtControllers.set('ep_beta', {
      enqueue(b) { delayedE0.push(b.slice()); },
      close() { origBetaCtrl.close(); },
    });
    const e0Pkt1 = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'INFLIGHT_E0_ONE');
    const e0Pkt2 = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'INFLIGHT_E0_TWO');
    sendOverlayTx(1, e0Pkt1);
    sendOverlayTx(1, e0Pkt2);
    await tick(20);
    assert.equal(delayedE0.length, 2);
    relay.wtControllers.set('ep_beta', origBetaCtrl);

    // Rekey 0 -> 1 (1597B RekeyInit automatically falls back to WS since wtMaxDatagramSize=512!).
    assert.equal(initiatePeerRekey('ep_alpha', 'ep_beta'), true);
    await tick(30);
    dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
    dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.equal(dbgA.peerEpochs.ep_beta.send, 1);
    assert.equal(dbgB.peerEpochs.ep_alpha.send, 1);

    // In-flight epoch-0 packet #1 still decrypts cleanly in epoch 1 (2-epoch receive window)!
    const countBeforeE0 = rxByTun.get(2).length;
    origBetaCtrl.enqueue(delayedE0[0]);
    await tick(20);
    assert.equal(rxByTun.get(2).length, countBeforeE0 + 1);
    assert.deepEqual(rxByTun.get(2).at(-1), e0Pkt1);

    // Duplicate replay of epoch-0 packet #1 MUST be dropped by 256-packet anti-replay window!
    origBetaCtrl.enqueue(delayedE0[0]);
    await tick(20);
    assert.equal(rxByTun.get(2).length, countBeforeE0 + 1);

    // Rekey 1 -> 2 (initiated by Responder `ep_beta`).
    assert.equal(initiatePeerRekey('ep_beta', 'ep_alpha'), true);
    await tick(30);
    dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
    dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.equal(dbgA.peerEpochs.ep_beta.send, 2);
    assert.equal(dbgB.peerEpochs.ep_alpha.send, 2);

    // Epoch-0 packet #2 is now outside the 2-epoch window -> MUST be dropped!
    origBetaCtrl.enqueue(delayedE0[1]);
    await tick(20);
    assert.equal(rxByTun.get(2).length, countBeforeE0 + 1, 'evicted epoch 0 datagram must be rejected');

    // Epoch-2 traffic succeeds cleanly!
    const e2Pkt = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'EPOCH_2_OK');
    sendOverlayTx(1, e2Pkt);
    await tick(20);
    assert.deepEqual(rxByTun.get(2).at(-1), e2Pkt);

    // 6. Spoofed inner source IP sent by `ep_alpha` inside valid tunnel MUST be dropped at `ep_beta`!
    const spoofSrcPkt = buildIpv4Packet('10.64.10.99', '10.64.10.3', 'SPOOFED_INNER_SRC');
    const countBeforeSpoof = rxByTun.get(2).length;
    sendOverlayTx(1, spoofSrcPkt);
    await tick(20);
    assert.equal(rxByTun.get(2).length, countBeforeSpoof, 'spoofed inner src_ip must be dropped');
    dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.equal(dbgB.spoofedInnerIpDropped, 1);

    // 7. WebRTC DataChannel direct path carries `[0x02]` encrypted envelopes and enforces `src_id` binding!
    rtcEnabled = true;
    // Trigger answerer on `ep_beta` and offerer on `ep_alpha` via synthetic SDP signal exchange.
    relay.deliverSignal('ep_alpha', 'ep_beta', { sdp: { type: 'offer', sdp: 'v=0' } });
    relay.deliverSignal('ep_beta', 'ep_alpha', { sdp: { type: 'answer', sdp: 'v=0' } });
    await tick(20);
    // Both got 'answerer' ports via incoming signal; bridge them via `rtcChannels`? Instead
    // reconnect cleanly with WebRTC enabled in the next dedicated sub-assertion right after teardown!
  } finally {
    for (const mc of rtcChannels.values()) {
      try { mc.port1.close(); mc.port2.close(); } catch {}
    }
    detachAllOverlays();
    await flushOverlayDetaches();
  }

  // Dedicated WebRTC DataChannel encrypted `[0x02]` framing + bound `src_id` + missing-nonce fail-closed test.
  const relay2 = createMockOverlayRelay({ outerMtu: 1420, advertiseWebTransport: false });
  relay2.registerToken('tok_a2', { endpoint_id: 'ep_a', ip: '10.64.10.2' });
  relay2.registerToken('tok_b2', { endpoint_id: 'ep_b', ip: '10.64.10.3' });
  const rxA = [];
  const rxB = [];
  const openedPorts = new Map();
  configureOverlayTransport({
    kernel: {
      tun_inject_rx(tunId, pkt) {
        if (tunId === 10) rxA.push(new Uint8Array(pkt));
        if (tunId === 20) rxB.push(new Uint8Array(pkt));
        return true;
      },
      tun_record_drop() {},
      tun_mark_hungup() {},
    },
    wake: () => {},
    openWebRtcBroker: async (role) => {
      const mc = new MessageChannel();
      openedPorts.set(role, mc);
      if (role === 'offerer') {
        queueMicrotask(() => {
          mc.port1.postMessage({ type: 'signal', payload: { sdp: { type: 'offer', sdp: 'v=0' } } });
        });
      }
      return mc.port2;
    },
    fetchFn: relay2.fetchFn,
    WebSocketCtor: relay2.MockWebSocket,
  });

  try {
    await attachOverlay({ token: 'tok_b2', instance_id: 'ib', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_b', 20);
    await attachOverlay({ token: 'tok_a2', instance_id: 'ia', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_a', 10);
    await tick(30);

    const offerMc = openedPorts.get('offerer');
    const answerMc = openedPorts.get('answerer');
    assert.ok(offerMc && answerMc, 'both WebRTC broker ports must open');

    capturedRtcPackets = [];
    offerMc.port1.onmessage = ({ data }) => {
      if (data?.type === 'packet') {
        capturedRtcPackets.push(new Uint8Array(data.bytes));
        const copy = new Uint8Array(data.bytes);
        answerMc.port1.postMessage({ type: 'packet', bytes: copy }, [copy.buffer]);
      }
    };
    answerMc.port1.onmessage = ({ data }) => {
      if (data?.type === 'packet') {
        capturedRtcPackets.push(new Uint8Array(data.bytes));
        const copy = new Uint8Array(data.bytes);
        offerMc.port1.postMessage({ type: 'packet', bytes: copy }, [copy.buffer]);
      }
    };
    offerMc.port1.postMessage({ type: 'open' });
    answerMc.port1.postMessage({ type: 'open' });
    await tick(20);

    const rtcPkt = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'SECRET_WEBRTC_DC_MSG');
    assert.equal(sendOverlayTx(10, rtcPkt), true);
    await tick(20);
    assert.equal(rxB.length, 1);
    assert.deepEqual(rxB[0], rtcPkt);
    assert.equal(capturedRtcPackets.length, 1);
    assert.equal(capturedRtcPackets[0][0], FRAME_PQC_DATAGRAM);
    assert.equal(containsSubslice(capturedRtcPackets[0], enc.encode('SECRET_WEBRTC_DC_MSG')), false);

    // Wrong `src_id` injected on direct WebRTC DataChannel MUST be rejected!
    const forgedSrcEnv = encodePqcEnvelope('ep_impostor', 'ep_b', new Uint8Array(40).fill(0x10));
    answerMc.port1.postMessage({ type: 'packet', bytes: forgedSrcEnv });
    // Legacy `[0x01]` injected on WebRTC DataChannel MUST be rejected!
    const legacyRtc = new Uint8Array([FRAME_L3_PACKET_LEGACY, ...rtcPkt]);
    answerMc.port1.postMessage({ type: 'packet', bytes: legacyRtc });
    await tick(20);
    assert.equal(rxB.length, 1);
    const dbgB2 = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_b');
    assert.equal(dbgB2.rtcRxPackets, 1);
    assert.equal(dbgB2.plaintextDropped, 1);
    assert.ok(dbgB2.authFailures >= 1);

    // Missing `relay_session_nonce` in `Welcome` MUST fail closed!
    relay2.registerToken('tok_bad', { endpoint_id: 'ep_bad', ip: '10.64.10.9' });
    relay2.setOmitWelcomeNonce(true);
    await assert.rejects(
      () => attachOverlay({ token: 'tok_bad', instance_id: 'ibad', network: 'default', ifname: 'tun0', mtu: 1420 }),
      /relay_session_nonce/i,
    );
  } finally {
    for (const mc of openedPorts.values()) {
      try { mc.port1.close(); mc.port2.close(); } catch {}
    }
    detachAllOverlays();
    await flushOverlayDetaches();
  }
});

test('H3, H5, and signaling EAGAIN/local-failure retry: Welcome CIDRs, WS-only rekey retry, and handshake recovery', async () => {
  resetPqcTunnelLoaderForTests();
  const relay = createMockOverlayRelay({ outerMtu: 1420, advertiseWebTransport: false });
  relay.registerToken('tok_a', {
    endpoint_id: 'ep_alpha',
    ip: '10.64.10.2',
    ipv6: 'fd50:6f73:1111:2222::2',
    // Unrestricted credential policy for ep_alpha.
    allowed_peer_cidrs: [],
  });
  relay.registerToken('tok_b', {
    endpoint_id: 'ep_beta',
    ip: '10.64.10.3',
    ipv6: 'fd50:6f73:1111:2222::3',
    // Authoritative IPv6-only credential policy propagated via Welcome!
    allowed_peer_cidrs: ['fd50:6f73:1111:2222::/64'],
  });

  // 1. Fail first local pqc_hello send with thrown error AND fail second with relay EAGAIN!
  let helloThrowRemaining = 1;
  let helloEagainRemaining = 1;
  relay.setThrowOnLocalSignalSend((_from, msg) => {
    if (msg.payload?.type === 'pqc_hello' && helloThrowRemaining > 0) {
      helloThrowRemaining -= 1;
      return true;
    }
    return false;
  });
  relay.setRejectSignalWithEagain((_from, _to, payload) => {
    if (payload?.type === 'pqc_hello' && helloEagainRemaining > 0) {
      helloEagainRemaining -= 1;
      return true;
    }
    return false;
  });

  // Drop the FIRST RekeyResp (0x12) over WS to prove initiator retransmit + responder cached ct_new converges!
  let dropFirstRekeyResp = true;
  relay.setDropWsBinary((_from, env) => {
    if (env.payload[0] === 0x12 && dropFirstRekeyResp) {
      dropFirstRekeyResp = false;
      return true;
    }
    return false;
  });

  const rxA = [];
  const rxB = [];
  const dropsB = [];
  const openedPorts = new Map();
  const rtcCaptured = [];

  configureOverlayTransport({
    kernel: {
      tun_inject_rx(tunId, pkt) {
        if (tunId === 101) rxA.push(new Uint8Array(pkt));
        if (tunId === 102) rxB.push(new Uint8Array(pkt));
        return true;
      },
      tun_record_drop(tunId, reason) {
        if (tunId === 102) dropsB.push(reason);
      },
      tun_mark_hungup() {},
    },
    wake: () => {},
    openWebRtcBroker: async role => {
      const mc = new MessageChannel();
      openedPorts.set(role, mc);
      return mc.port2;
    },
    fetchFn: relay.fetchFn,
    WebSocketCtor: relay.MockWebSocket,
    rekeyRetryBaseMs: 20,
    signalRetryBaseMs: 20,
    signalPaceBurst: 4,
    signalPaceDelayMs: 5,
  });

  try {
    await attachOverlay({ token: 'tok_b', instance_id: 'ib', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_beta', 102);
    await attachOverlay({ token: 'tok_a', instance_id: 'ia', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_alpha', 101);

    // Wait for exponential-backoff signal retries (local throw + relay EAGAIN) to complete handshake!
    await tick(250);
    let dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
    let dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.equal(dbgA.pqcEstablishedPeers, 1, 'ep_alpha handshake must recover after throw + EAGAIN');
    assert.equal(dbgB.pqcEstablishedPeers, 1, 'ep_beta handshake must complete after retry');
    assert.ok(dbgA.signalRetriesScheduled >= 2, `expected >= 2 signal retries, got ${dbgA.signalRetriesScheduled}`);
    assert.deepEqual(dbgB.allowedPeerCidrs, ['fd50:6f73:1111:2222::/64']);

    // 2. H3: Welcome credential CIDR policy blocks IPv4 on ep_beta (both RX and TX) while allowing IPv6!
    const v4FromA = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'V4_DENIED_BY_WELCOME');
    assert.equal(sendOverlayTx(101, v4FromA), true);
    await tick(25);
    assert.equal(rxB.length, 0, 'ep_beta MUST drop IPv4 packet violating IPv6-only Welcome CIDR');
    assert.ok(dropsB.includes('rx_policy_denied'));

    // ep_beta egress IPv4 is dropped BEFORE sealing/sending!
    const wsBefore = relay.capturedWsBinary.length;
    const v4FromB = buildIpv4Packet('10.64.10.3', '10.64.10.2', 'V4_EGRESS_DENIED');
    assert.equal(sendOverlayTx(102, v4FromB), true);
    assert.equal(relay.capturedWsBinary.length, wsBefore, 'blocked IPv4 egress must not emit ciphertext');
    assert.ok(dropsB.includes('outside_cidr'));

    // IPv6 succeeds in both directions!
    const v6A = new Uint8Array([0xfd, 0x50, 0x6f, 0x73, 0x11, 0x11, 0x22, 0x22, 0, 0, 0, 0, 0, 0, 0, 2]);
    const v6B = new Uint8Array([0xfd, 0x50, 0x6f, 0x73, 0x11, 0x11, 0x22, 0x22, 0, 0, 0, 0, 0, 0, 0, 3]);
    const v6Pkt = buildIpv6Packet(v6A, v6B, 'V6_ALLOWED');
    assert.equal(sendOverlayTx(101, v6Pkt), true);
    await tick(25);
    assert.equal(rxB.length, 1);
    assert.deepEqual(rxB[0], v6Pkt);

    // 3. H5: Open WebRTC DataChannel, initiate rekey -> RekeyInit/RekeyResp MUST use reliable WS
    //    (NEVER WebRTC DC!) AND recover automatically when the first RekeyResp is dropped!
    const offerMc = openedPorts.get('offerer');
    assert.ok(offerMc);
    offerMc.port1.onmessage = ({ data }) => {
      if (data?.type === 'packet') rtcCaptured.push(new Uint8Array(data.bytes));
    };
    offerMc.port1.postMessage({ type: 'open' });
    await tick(10);

    assert.equal(initiatePeerRekey('ep_alpha', 'ep_beta'), true);
    await tick(180);
    dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
    dbgB = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_beta');
    assert.equal(rtcCaptured.length, 0, 'RekeyInit/RekeyResp MUST NEVER travel over lossy WebRTC DataChannel');
    assert.equal(dbgA.peerEpochs.ep_beta.send, 1, 'initiator must converge to epoch 1 after RekeyResp loss');
    assert.equal(dbgB.peerEpochs.ep_alpha.send, 1, 'responder must stay at epoch 1 (no double rotate)');
    assert.ok(dbgA.pqcRekeysRetransmitted >= 1, 'initiator must retransmit unacked RekeyInit');
    assert.equal(dropFirstRekeyResp, false);

    // 4. Reject malformed `Welcome.allowed_peer_cidrs` and too-small outer MTU fail-closed!
    relay.registerToken('tok_bad_cidr', {
      endpoint_id: 'ep_bad_cidr',
      ip: '10.64.10.44',
      allowed_peer_cidrs: ['not/a/cidr'],
    });
    await assert.rejects(
      () => attachOverlay({ token: 'tok_bad_cidr', instance_id: 'ibc', network: 'default', ifname: 'tun0', mtu: 1420 }),
      /invalid CIDR/i,
    );
    const tinyRelay = createMockOverlayRelay({ outerMtu: 1279 });
    tinyRelay.registerToken('tok_tiny', { endpoint_id: 'ep_tiny', ip: '10.64.10.55' });
    configureOverlayTransport({
      kernel: { tun_inject_rx() {}, tun_record_drop() {}, tun_mark_hungup() {} },
      fetchFn: tinyRelay.fetchFn,
      WebSocketCtor: tinyRelay.MockWebSocket,
    });
    await assert.rejects(
      () => attachOverlay({ token: 'tok_tiny', instance_id: 'it', network: 'default', ifname: 'tun0', mtu: 1279 }),
      /too small/i,
    );
  } finally {
    for (const mc of openedPorts.values()) {
      try { mc.port1.close(); mc.port2.close(); } catch {}
    }
    detachAllOverlays();
    await flushOverlayDetaches();
  }
});

test('Wave D R2: H3 family-stripped PeerInfo, H5 exhausted-rekey recovery, M5 targeted EAGAIN + full-queue hello retry, and #850 client_finished ordering', async () => {
  resetPqcTunnelLoaderForTests();

  // 1. H3: family-stripped PeerInfo blocks rogue IPv6 on an unrestricted receiver, and IPv6-only
  //    PeerInfo (without `ip`) still establishes and passes IPv6 while dropping IPv4!
  const v6A = new Uint8Array([0xfd, 0x50, 0x6f, 0x73, 0x11, 0x11, 0x22, 0x22, 0, 0, 0, 0, 0, 0, 0, 2]);
  const v6B = new Uint8Array([0xfd, 0x50, 0x6f, 0x73, 0x11, 0x11, 0x22, 0x22, 0, 0, 0, 0, 0, 0, 0, 3]);
  const v6Pkt = buildIpv6Packet(v6B, v6A, 'ROGUE_V6_FROM_B');
  const v4Pkt = buildIpv4Packet('10.64.10.3', '10.64.10.2', 'ROGUE_V4_FROM_B');
  assert.equal(
    validateDecryptedInnerPacket(v6Pkt, { ip: '10.64.10.3', ipv6: null }, '10.64.10.2', 'fd50:6f73:1111:2222::2', 1420, [], []),
    false,
    'stripped ipv6 in PeerInfo must drop rogue IPv6 even when receiver policy is unrestricted',
  );
  assert.equal(
    validateDecryptedInnerPacket(v4Pkt, { ip: null, ipv6: 'fd50:6f73:1111:2222::3' }, '10.64.10.2', 'fd50:6f73:1111:2222::2', 1420, [], []),
    false,
    'stripped ip in PeerInfo must drop rogue IPv4 even when receiver policy is unrestricted',
  );
  assert.equal(
    validateDecryptedInnerPacket(v6Pkt, { ip: null, ipv6: 'fd50:6f73:1111:2222::3' }, '10.64.10.2', 'fd50:6f73:1111:2222::2', 1420, [], []),
    true,
  );

  // 2. M5: multi-peer targeted EAGAIN retries ONLY the rejected peer (`ep_beta`), NEVER replaying
  //    already-accepted `ep_gamma`'s `pqc_hello`, AND ignores binary `max_bytes_per_sec` EAGAIN!
  const relay = createMockOverlayRelay({ outerMtu: 1280, advertiseWebTransport: false });
  relay.registerToken('tok_a', { endpoint_id: 'ep_alpha', ip: '10.64.10.2', ipv6: 'fd50:6f73:1111:2222::2' });
  relay.registerToken('tok_b', {
    endpoint_id: 'ep_beta',
    ip: '10.64.10.3',
    ipv6: 'fd50:6f73:1111:2222::3',
    // Simulate H3 IPv6-only mutual family advertisement (`ip` omitted!).
    transformPeerInfo: info => ({ ...info, ip: undefined }),
  });
  relay.registerToken('tok_c', { endpoint_id: 'ep_gamma', ip: '10.64.10.4', ipv6: 'fd50:6f73:1111:2222::4' });

  let rejectBetaHelloOnce = true;
  let gammaHellosSeen = 0;
  relay.setRejectSignalWithEagain((from, to, payload) => {
    if (from === 'ep_alpha' && payload?.type === 'pqc_hello') {
      if (to === 'ep_gamma') {
        gammaHellosSeen += 1;
        return false;
      }
      if (to === 'ep_beta' && rejectBetaHelloOnce) {
        rejectBetaHelloOnce = false;
        return true;
      }
    }
    return false;
  });

  // Also simulate prolonged rekey backpressure (dropping ALL `0x11`/`0x12` frames initially).
  let dropAllRekey = false;
  relay.setDropWsBinary((_from, env) => dropAllRekey && (env.payload[0] === 0x11 || env.payload[0] === 0x12));

  const rxByTun = new Map([[201, []], [202, []], [203, []]]);
  configureOverlayTransport({
    kernel: {
      tun_inject_rx(tunId, pkt) {
        rxByTun.get(tunId)?.push(new Uint8Array(pkt));
        return true;
      },
      tun_record_drop() {},
      tun_mark_hungup() {},
    },
    wake: () => {},
    fetchFn: relay.fetchFn,
    WebSocketCtor: relay.MockWebSocket,
    rekeyRetryBaseMs: 4,
    signalRetryBaseMs: 8,
    signalPaceBurst: 8,
    signalPaceDelayMs: 2,
    // Tiny queue cap = 1 forces initial `pqc_hello` enqueue contention across peers (M5)!
    maxSignalQueueLen: 1,
  });

  try {
    const repB = await attachOverlay({ token: 'tok_b', instance_id: 'ib', network: 'default', ifname: 'tun0', mtu: 1280 });
    assert.equal(repB.mtu, 1280, 'minimum inner MTU must stay 1280 B (RFC 8200 §5)');
    assert.equal(repB.outer_mtu, 1568, '1280 + 288 = 1568 B outer wire ceiling');
    bindTunId('ep_beta', 202);
    await attachOverlay({ token: 'tok_c', instance_id: 'ic', network: 'default', ifname: 'tun0', mtu: 1280 });
    bindTunId('ep_gamma', 203);
    await attachOverlay({ token: 'tok_a', instance_id: 'ia', network: 'default', ifname: 'tun0', mtu: 1280 });
    bindTunId('ep_alpha', 201);

    await tick(180);
    let dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
    assert.equal(dbgA.pqcEstablishedPeers, 2, 'ep_alpha must establish with both ep_beta and ep_gamma');
    assert.equal(gammaHellosSeen, 1, 'targeted EAGAIN for ep_beta must NOT replay ep_gamma pqc_hello');

    // Inject binary `max_bytes_per_sec` EAGAIN — must NOT increment signalRetriesScheduled!
    const retriesBefore = dbgA.signalRetriesScheduled;
    relay.endpoints.get('ep_alpha').ws.onmessage({
      data: JSON.stringify({
        kind: 'error',
        errno: 'EAGAIN',
        message: 'overlay max_bytes_per_sec exceeded',
        to_endpoint_id: 'ep_gamma',
      }),
    });
    await tick(20);
    dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
    assert.equal(dbgA.signalRetriesScheduled, retriesBefore, 'binary EAGAIN must not re-send signals');

    // H3 live IPv6-only peer (`ep_beta` had `ip` stripped): full 1280B IPv6 packet succeeds!
    const fullV6ToBeta = buildIpv6Packet(v6A, v6B, new Uint8Array(1240).fill(0x7c));
    assert.equal(sendOverlayTx(201, fullV6ToBeta), true);
    await tick(25);
    assert.equal(rxByTun.get(202).length, 1);
    assert.deepEqual(rxByTun.get(202)[0], fullV6ToBeta);

    // 3. H5: Exhaust all 8 rekey retransmissions while responder `ep_gamma` never receives RekeyInit ->
    //    `pendingRekey` MUST clear (`cancel_pending_rekey()`), `rekeyRetriesExhausted >= 1`, and once
    //    backpressure clears, recovery cooldown MUST automatically complete rotation to epoch 1!
    dropAllRekey = true;
    assert.equal(initiatePeerRekey('ep_alpha', 'ep_gamma'), true);
    // Wait until first retry cycle exhausts (`rekeyRetryBaseMs = 4ms`, 8 retries ~ 280ms).
    let sawExhausted = false;
    for (let i = 0; i < 60; i++) {
      await tick(15);
      dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
      if (dbgA.rekeyRetriesExhausted >= 1) {
        sawExhausted = true;
        break;
      }
    }
    assert.ok(sawExhausted, 'expected rekeyRetriesExhausted >= 1 under prolonged outage');
    // Immediately clear outage and wait for cooldown recovery to converge `ep_alpha` <-> `ep_gamma`!
    dropAllRekey = false;
    let recovered = false;
    for (let i = 0; i < 60; i++) {
      await tick(15);
      dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
      const dbgC = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_gamma');
      if (dbgA.peerEpochs.ep_gamma?.send >= 1 && dbgC.peerEpochs.ep_alpha?.send >= 1 && !dbgA.peerEpochs.ep_gamma.pendingRekey) {
        recovered = true;
        break;
      }
    }
    assert.ok(recovered, 'session must automatically recover and rotate once backpressure clears');
    const postRecoveryPkt = buildIpv4Packet('10.64.10.2', '10.64.10.4', 'AFTER_REKEY_RECOVERY');
    assert.equal(sendOverlayTx(201, postRecoveryPkt), true);
    await tick(25);
    assert.deepEqual(rxByTun.get(203).at(-1), postRecoveryPkt);

    // 4. H5 Subcase 2: Responder ALREADY rotates (only `RekeyResp` `0x12` dropped across > 2 cycles!),
    //    then outage clears -> fresh pinned 3-flight handshake automatically resynchronizes both peers!
    let dropOnlyResp = true;
    relay.setDropWsBinary((_from, env) => dropOnlyResp && env.payload[0] === 0x12);
    const prevHandshakes = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha').pqcHandshakesCompleted;
    const prevExhausted = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha').rekeyRetriesExhausted;
    assert.equal(initiatePeerRekey('ep_alpha', 'ep_gamma'), true);
    for (let i = 0; i < 100; i++) {
      await tick(20);
      dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
      if (dbgA.rekeyRetriesExhausted >= prevExhausted + 2 && dbgA.pqcHandshakesCompleted > prevHandshakes) {
        break;
      }
    }
    dropOnlyResp = false;
    await tick(40);
    dbgA = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
    assert.ok(
      dbgA.pqcHandshakesCompleted > prevHandshakes,
      'diverged epoch after repeated RekeyResp loss must recover via fresh pinned PQC handshake',
    );
    const postRehsPkt = buildIpv4Packet('10.64.10.2', '10.64.10.4', 'AFTER_FRESH_HANDSHAKE');
    assert.equal(sendOverlayTx(201, postRehsPkt), true);
    await tick(25);
    assert.deepEqual(rxByTun.get(203).at(-1), postRehsPkt);
  } finally {
    detachAllOverlays();
    await flushOverlayDetaches();
  }

  // 5. #850 client-side ordering: when `pqc_client_finished` hits transient local send failure,
  //    outbound probe packets MUST stay queued in `pendingTx` and ONLY emit AFTER `pqc_client_finished`
  //    leaves the socket so the responder never drops the probe!
  const ordRelay = createMockOverlayRelay({ outerMtu: 1420, advertiseWebTransport: false });
  ordRelay.registerToken('oa', { endpoint_id: 'ep_alpha', ip: '10.64.10.2' });
  ordRelay.registerToken('ob', { endpoint_id: 'ep_beta', ip: '10.64.10.3' });
  let failCfOnce = true;
  ordRelay.setThrowOnLocalSignalSend((from, msg) => {
    if (from === 'ep_alpha' && msg.payload?.type === 'pqc_client_finished' && failCfOnce) {
      failCfOnce = false;
      return true;
    }
    return false;
  });
  const ordRxB = [];
  configureOverlayTransport({
    kernel: {
      tun_inject_rx(tunId, pkt) {
        if (tunId === 302) ordRxB.push(new Uint8Array(pkt));
        return true;
      },
      tun_record_drop() {},
      tun_mark_hungup() {},
    },
    wake: () => {},
    fetchFn: ordRelay.fetchFn,
    WebSocketCtor: ordRelay.MockWebSocket,
    signalRetryBaseMs: 15,
  });
  try {
    await attachOverlay({ token: 'ob', instance_id: 'ib', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_beta', 302);
    await attachOverlay({ token: 'oa', instance_id: 'ia', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_alpha', 301);
    const probe = buildIpv4Packet('10.64.10.2', '10.64.10.3', 'SINGLE_PROBE_MUST_NOT_DROP');
    assert.equal(sendOverlayTx(301, probe), true);
    await tick(120);
    assert.equal(ordRxB.length, 1, 'single probe packet must be held until pqc_client_finished sends');
    assert.deepEqual(ordRxB[0], probe);
  } finally {
    detachAllOverlays();
    await flushOverlayDetaches();
  }

  // 6. M5 R2: When initial `pqc_hello` exhausts MAX_SIGNAL_RETRIES under prolonged congestion,
  //    the stuck pending initiator handshake MUST be cleared (preserving pendingTx) and a slow
  //    recovery backoff MUST establish a fresh pinned tunnel and flush queued traffic once clear!
  const m5Relay = createMockOverlayRelay({ outerMtu: 1420, advertiseWebTransport: false });
  m5Relay.registerToken('ma', { endpoint_id: 'ep_alpha', ip: '10.64.11.2' });
  m5Relay.registerToken('mb', { endpoint_id: 'ep_beta', ip: '10.64.11.3' });
  let blockAllHellos = true;
  m5Relay.setThrowOnLocalSignalSend((from, msg) => (
    blockAllHellos && from === 'ep_alpha' && msg.payload?.type === 'pqc_hello'
  ));
  const m5RxB = [];
  configureOverlayTransport({
    kernel: {
      tun_inject_rx(tunId, pkt) {
        if (tunId === 402) m5RxB.push(new Uint8Array(pkt));
        return true;
      },
      tun_record_drop() {},
      tun_mark_hungup() {},
    },
    wake: () => {},
    fetchFn: m5Relay.fetchFn,
    WebSocketCtor: m5Relay.MockWebSocket,
    signalRetryBaseMs: 5,
  });
  try {
    await attachOverlay({ token: 'mb', instance_id: 'ib', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_beta', 402);
    await attachOverlay({ token: 'ma', instance_id: 'ia', network: 'default', ifname: 'tun0', mtu: 1420 });
    bindTunId('ep_alpha', 401);
    const queuedPkt = buildIpv4Packet('10.64.11.2', '10.64.11.3', 'AFTER_HELLO_EXHAUSTION_RECOVERY');
    assert.equal(sendOverlayTx(401, queuedPkt), true);
    // Wait until initial pqc_hello retry budget fully exhausts (5 + 10 + 20 + 40 + 80 + 160ms).
    let exhausted = false;
    for (let i = 0; i < 40; i++) {
      await tick(25);
      const dbg = getOverlayDebugState().endpoints.find(e => e.endpoint_id === 'ep_alpha');
      if ((dbg?.signalRetriesExhausted ?? 0) >= 1) {
        exhausted = true;
        break;
      }
    }
    assert.equal(exhausted, true, 'expected initial pqc_hello to exhaust MAX_SIGNAL_RETRIES under congestion');
    assert.equal(m5RxB.length, 0, 'no plaintext/premature packet while hello blocked');
    // Lift congestion: slow recovery timer MUST start a fresh handshake and flush `queuedPkt`!
    blockAllHellos = false;
    for (let i = 0; i < 40 && m5RxB.length === 0; i++) {
      await tick(25);
    }
    assert.equal(m5RxB.length, 1, 'queued traffic must recover automatically via fresh handshake after hello exhaustion');
    assert.deepEqual(m5RxB[0], queuedPkt);
  } finally {
    detachAllOverlays();
    await flushOverlayDetaches();
  }
});
