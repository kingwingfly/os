// WebRTC is a Window API. This broker owns transport and Pure-PQC `pqc-tunnel`
// (ML-KEM-1024 + ML-DSA-87 + AES-256-GCM + HKDF-SHA-384) E2EE framing over both
// WebRTC DataChannels and `MountRelay` WebSockets; the execution host retains
// the filesystem grant and validates every operation received after handshake
// completion (`ClientFinished` verified in constant time).
import { loadPqcTunnel } from './pqc-tunnel-client.js';

export const MAX_RELAY_FRAME_BYTES = 384 * 1024;
export const WIRE_FRAME_HEADER_BYTES = 4;
export const PQC_FRAME_OVERHEAD = 29;
export const CLIENT_FINISHED_BYTES = 49;
export const MAX_TUNNEL_FRAME_BYTES = MAX_RELAY_FRAME_BYTES - WIRE_FRAME_HEADER_BYTES;
export const MAX_TUNNEL_PLAINTEXT_BYTES = MAX_TUNNEL_FRAME_BYTES - PQC_FRAME_OVERHEAD;
export const MAX_OSFS_PLAINTEXT_BYTES = MAX_TUNNEL_PLAINTEXT_BYTES - 4;
export const MAX_PIGGYBACK_PLAINTEXT_BYTES = MAX_TUNNEL_PLAINTEXT_BYTES - CLIENT_FINISHED_BYTES;

const MSG_CLIENT_HELLO = 0x01;
const MSG_SERVER_HELLO = 0x02;
const MSG_CLIENT_FINISHED = 0x03;
const FRAME_DATA = 0x10;
const FRAME_REKEY_INIT = 0x11;
const FRAME_REKEY_RESP = 0x12;

const MAX_HANDSHAKE_MSG_BYTES = 16 * 1024;
const EXPORT_SALT_BYTES = 32;
const RELAY_NONCE_BYTES = 32;
const EXPORT_PSK_BYTES = 48;
const IDENTITY_SEED_BYTES = 32;
const MAX_PENDING_WIRE_BYTES = 4 * MAX_RELAY_FRAME_BYTES;
const MAX_DEFERRED_INBOUND_BYTES = 4 * MAX_RELAY_FRAME_BYTES;
const MAX_PENDING_REKEY_FRAMES = 64;
const MAX_PENDING_REKEY_BYTES = 4 * 1024 * 1024;
const PSK_RATE_LIMIT_WINDOW_MS = 60_000;
const PSK_RATE_LIMIT_PER_USER = 5;
const PSK_RATE_LIMIT_TOTAL = 32;
const EMPTY_U8 = new Uint8Array(0);

const frameError = errno => Object.assign(new Error(errno === 'ENOTCONN' ? 'The shared folder is disconnected.' : errno), { errno });
const textEncoder = new TextEncoder(), textDecoder = new TextDecoder('utf-8', { fatal: true });

let defaultNonceCacheMod = null;
let defaultNonceCache = null;

function getDefaultNonceCache(pqc) {
  if (defaultNonceCacheMod !== pqc || !defaultNonceCache) {
    defaultNonceCache = new pqc.WasmNonceReplayCache(0);
    defaultNonceCacheMod = pqc;
  }
  return defaultNonceCache;
}

function toUint8Array(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  return null;
}

function toTransferableBuffer(bytes) {
  if (bytes.byteOffset === 0 && bytes.byteLength === bytes.buffer.byteLength) return bytes.buffer;
  return bytes.slice().buffer;
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

function wrapWireFrame(payload) {
  const bytes = toUint8Array(payload);
  if (!bytes || !bytes.byteLength || bytes.byteLength > MAX_TUNNEL_FRAME_BYTES) {
    throw frameError('E2BIG');
  }
  const out = new Uint8Array(WIRE_FRAME_HEADER_BYTES + bytes.byteLength);
  new DataView(out.buffer).setUint32(0, bytes.byteLength);
  out.set(bytes, WIRE_FRAME_HEADER_BYTES);
  return out.buffer;
}

function dispatchMountSas(detail, callback) {
  if (typeof callback === 'function') {
    try { callback(detail); } catch {}
  }
  if (typeof globalThis.dispatchEvent === 'function' && typeof globalThis.CustomEvent === 'function') {
    try { globalThis.dispatchEvent(new globalThis.CustomEvent('os:mount-sas', { detail })); } catch {}
  }
}

export function mountTransport(options = {}) {
  const {
    p2p = true,
    ipcPort,
    pqcOptions,
    onSasFingerprint,
    onRekey,
    rekeyAfterFrames,
    WebSocket: wsOverride,
    RTCPeerConnection: rtcOverride,
    origin: originOverride,
  } = options;
  if (ipcPort) return { port: ipcPort, close: () => ipcPort.close() };

  const channel = new MessageChannel(), port = channel.port1;
  const WsCtor = () => wsOverride ?? globalThis.WebSocket;
  const RtcCtor = () => rtcOverride ?? globalThis.RTCPeerConnection;

  let socket, peer, data, role, closed = false, expires, readyTimer, leaseTimer;
  const candidates = [];
  let frameRoute, requiredRoute;
  let wsReady = false, dcOpen = false;
  let exportId = '', sessionId = '';
  let relaySessionNonce = null, exporterId = null, mounterId = null;
  let passwordProtected = undefined, exportSalt = null;
  let pskBytes = null, rawPassword = '';
  let suppliedIdentitySeed = null, peerPublicKey = null, peerKeyId = null;
  let includeLocalPk = options.includeLocalPk;
  let piggybackClientFinished = Boolean(options.piggybackClientFinished);
  let deferAccept = false, accepted = true;

  let tunnelState = 'idle'; // idle | connecting | handshaking-init | await-server-hello | await-client-hello | await-client-finished | established
  let handshakeStarted = false;
  let handshakeLaunched = false;
  let pendingPiggyback = false;
  let pqcOverhead = PQC_FRAME_OVERHEAD;
  let maxPlaintextBytes = MAX_TUNNEL_PLAINTEXT_BYTES;
  let initiator = null, responder = null, session = null;
  let sasFingerprint = null, peerKeyIdHex = null;
  let sendEpoch = 0, recvEpoch = 0, sentInEpoch = 0;

  let wirePartial = EMPTY_U8;
  let pendingWireBytes = 0;
  let tunnelChain = Promise.resolve();
  let resolveCarrierReady = null;
  const carrierReady = new Promise(resolve => { resolveCarrierReady = resolve; });

  const deferredInbound = [];
  let deferredInboundBytes = 0;
  const pendingAfterRekey = [];
  let pendingAfterRekeyBytes = 0;

  const tell = message => { if (!closed) port.postMessage(message); };

  const wipeSecrets = () => {
    if (pskBytes) { pskBytes.fill(0); pskBytes = null; }
    rawPassword = '';
    if (suppliedIdentitySeed) { suppliedIdentitySeed.fill(0); suppliedIdentitySeed = null; }
  };

  const freeWasmHandles = () => {
    if (session) {
      try { session.close(); } catch {}
      try { session.free(); } catch {}
      session = null;
    }
    if (initiator) {
      try { initiator.free(); } catch {}
      initiator = null;
    }
    if (responder) {
      try { responder.free(); } catch {}
      responder = null;
    }
  };

  const close = errno => {
    if (closed) return;
    const reason = errno ?? 'ENODEV';
    tell({ type: 'closed', errno: reason, handshakeStarted });
    closed = true;
    clearTimeout(readyTimer);
    clearTimeout(leaseTimer);
    resolveCarrierReady?.();
    resolveCarrierReady = null;
    wirePartial = EMPTY_U8;
    pendingWireBytes = 0;
    deferredInbound.length = 0;
    deferredInboundBytes = 0;
    pendingAfterRekey.length = 0;
    pendingAfterRekeyBytes = 0;
    wipeSecrets();
    freeWasmHandles();
    try { socket?.close(); } catch {}
    try { data?.close(); } catch {}
    try { peer?.close(); } catch {}
    try { port.close(); } catch {}
  };

  const sendRawWire = (buffer, carrier) => {
    if (closed) throw frameError('ENOTCONN');
    if (Date.now() >= expires) throw frameError('ESTALE');
    if (!(buffer instanceof ArrayBuffer) || !buffer.byteLength || buffer.byteLength > MAX_RELAY_FRAME_BYTES) {
      throw frameError('E2BIG');
    }
    if (carrier === 'p2p') {
      if (data?.readyState !== 'open' || data.bufferedAmount > 512 * 1024) {
        throw frameError('ENOTCONN');
      }
      const max = Math.min(peer?.sctp?.maxMessageSize || 65536, 65536);
      for (let start = 0; start < buffer.byteLength; start += max) {
        data.send(buffer.slice(start, start + max));
      }
    } else {
      const wsOpen = WsCtor()?.OPEN ?? 1;
      if (socket?.readyState !== wsOpen || socket.bufferedAmount > 512 * 1024) {
        throw frameError('ENOTCONN');
      }
      socket.send(buffer);
    }
  };

  const deliverInboundPlaintext = plaintext => {
    if (closed) return;
    const bytes = toUint8Array(plaintext);
    if (!bytes) { close('EIO'); return; }
    if (deferAccept && !accepted) {
      if (deferredInboundBytes + bytes.byteLength > MAX_DEFERRED_INBOUND_BYTES) {
        close('E2BIG');
        return;
      }
      deferredInbound.push(bytes);
      deferredInboundBytes += bytes.byteLength;
      return;
    }
    const buf = toTransferableBuffer(bytes);
    port.postMessage({ type: 'frame', bytes: buf }, [buf]);
  };

  const flushDeferredInbound = () => {
    accepted = true;
    while (!closed && deferredInbound.length > 0) {
      const bytes = deferredInbound.shift();
      deferredInboundBytes -= bytes.byteLength;
      const buf = toTransferableBuffer(bytes);
      port.postMessage({ type: 'frame', bytes: buf }, [buf]);
    }
  };

  const queueForRekey = plain => {
    if (pendingAfterRekey.length >= MAX_PENDING_REKEY_FRAMES
      || pendingAfterRekeyBytes + plain.byteLength > MAX_PENDING_REKEY_BYTES) {
      throw frameError('ENOTCONN');
    }
    pendingAfterRekey.push(plain.slice());
    pendingAfterRekeyBytes += plain.byteLength;
  };

  const maybeInitiateAutoRekey = () => {
    if (closed || !session || pendingPiggyback || session.has_pending_rekey()) return;
    const thresholdHit = Number.isInteger(rekeyAfterFrames) && rekeyAfterFrames > 0 && sentInEpoch >= rekeyAfterFrames;
    if (session.needs_rekey() || thresholdHit) {
      const rekeyInit = session.initiate_rekey();
      sendRawWire(wrapWireFrame(rekeyInit), frameRoute);
    }
  };

  const flushPendingAfterRekey = () => {
    sentInEpoch = 0;
    while (!closed && session && pendingAfterRekey.length > 0 && !session.needs_rekey()) {
      const nextPlain = pendingAfterRekey.shift();
      pendingAfterRekeyBytes -= nextPlain.byteLength;
      const sealed = session.seal(nextPlain);
      sendRawWire(wrapWireFrame(sealed), frameRoute);
      sentInEpoch += 1;
    }
    maybeInitiateAutoRekey();
  };

  const triggerRekey = () => {
    if (closed || tunnelState !== 'established' || !session || !session.is_established()) {
      return false;
    }
    if (pendingPiggyback) {
      const cf = session.take_client_finished();
      if (!cf) throw frameError('EIO');
      sendRawWire(wrapWireFrame(cf), frameRoute);
      pendingPiggyback = false;
    }
    if (session.has_pending_rekey()) return true;
    const rekeyInit = session.initiate_rekey();
    sendRawWire(wrapWireFrame(rekeyInit), frameRoute);
    return true;
  };

  const sendEncryptedFrame = plain => {
    if (closed) return;
    if (tunnelState !== 'established' || !session || !session.is_established()) {
      close('ENOTCONN');
      return;
    }
    if (Date.now() >= expires) {
      close('ESTALE');
      return;
    }
    if (!plain.byteLength || plain.byteLength > maxPlaintextBytes) {
      close('E2BIG');
      return;
    }
    if (pendingPiggyback) {
      pendingPiggyback = false;
      const maxPiggyback = maxPlaintextBytes - CLIENT_FINISHED_BYTES;
      if (plain.byteLength <= maxPiggyback) {
        const combined = session.seal_with_client_finished(plain);
        sendRawWire(wrapWireFrame(combined), frameRoute);
      } else {
        const cf = session.take_client_finished();
        if (!cf) throw frameError('EIO');
        sendRawWire(wrapWireFrame(cf), frameRoute);
        const sealed = session.seal(plain);
        sendRawWire(wrapWireFrame(sealed), frameRoute);
      }
      sentInEpoch += 1;
      maybeInitiateAutoRekey();
      return;
    }
    if (pendingAfterRekey.length > 0 || session.needs_rekey()) {
      queueForRekey(plain);
      if (!session.has_pending_rekey()) {
        const rekeyInit = session.initiate_rekey();
        sendRawWire(wrapWireFrame(rekeyInit), frameRoute);
      }
      return;
    }
    let sealed;
    try {
      sealed = session.seal(plain);
    } catch (err) {
      if (/epoch limit reached/i.test(String(err ?? ''))) {
        queueForRekey(plain);
        if (!session.has_pending_rekey()) {
          const rekeyInit = session.initiate_rekey();
          sendRawWire(wrapWireFrame(rekeyInit), frameRoute);
        }
        return;
      }
      throw frameError('EIO');
    }
    sendRawWire(wrapWireFrame(sealed), frameRoute);
    sentInEpoch += 1;
    maybeInitiateAutoRekey();
  };

  const mergeRelayMetadata = meta => {
    const nextNonce = meta.relay_session_nonce ?? meta.relaySessionNonce;
    const nextExporter = meta.exporter_id ?? meta.exporterId;
    const nextMounter = meta.mounter_id ?? meta.mounterId;
    const nextPw = meta.password_protected ?? meta.passwordProtected;
    const nextSalt = meta.export_salt ?? meta.exportSalt;

    if (nextNonce !== undefined && nextNonce !== null) {
      if (typeof nextNonce !== 'string' || !nextNonce) throw frameError('EACCES');
      if (relaySessionNonce !== null && relaySessionNonce !== nextNonce) throw frameError('EACCES');
      relaySessionNonce = nextNonce;
    }
    if (nextExporter !== undefined && nextExporter !== null) {
      if (typeof nextExporter !== 'string' || !nextExporter) throw frameError('EACCES');
      if (exporterId !== null && exporterId !== nextExporter) throw frameError('EACCES');
      exporterId = nextExporter;
    }
    if (nextMounter !== undefined && nextMounter !== null) {
      if (typeof nextMounter !== 'string' || !nextMounter) throw frameError('EACCES');
      if (mounterId !== null && mounterId !== nextMounter) throw frameError('EACCES');
      mounterId = nextMounter;
    }
    if (nextPw !== undefined) {
      if (typeof nextPw !== 'boolean') throw frameError('EACCES');
      if (passwordProtected !== undefined && passwordProtected !== nextPw) throw frameError('EACCES');
      passwordProtected = nextPw;
    }
    if (nextSalt !== undefined && nextSalt !== null) {
      if (typeof nextSalt !== 'string' || !nextSalt) throw frameError('EACCES');
      if (exportSalt !== null && exportSalt !== nextSalt) throw frameError('EACCES');
      exportSalt = nextSalt;
    }
  };

  const loadCryptoAndParams = async () => {
    const pqc = await loadPqcTunnel(pqcOptions);
    if (closed) return null;
    const overhead = pqc.wasm_frame_overhead();
    if (!Number.isInteger(overhead) || overhead !== PQC_FRAME_OVERHEAD) {
      throw frameError('EIO');
    }
    pqcOverhead = overhead;
    maxPlaintextBytes = MAX_RELAY_FRAME_BYTES - WIRE_FRAME_HEADER_BYTES - pqcOverhead;

    if (!exportId || !relaySessionNonce || !mounterId || !exporterId) {
      throw frameError('EACCES');
    }
    let nonceBytes;
    try {
      nonceBytes = pqc.wasm_decode_base64url(relaySessionNonce);
    } catch {
      throw frameError('EACCES');
    }
    if (nonceBytes.byteLength !== RELAY_NONCE_BYTES) {
      throw frameError('EACCES');
    }
    const prologue = pqc.wasm_build_prologue('shared-mount', exportId, nonceBytes, mounterId, exporterId);

    let pskArg = null;
    if (pskBytes) {
      if (passwordProtected === false) throw frameError('EACCES');
      if (pskBytes.byteLength !== EXPORT_PSK_BYTES) throw frameError('EACCES');
      pskArg = pskBytes.slice();
      pskBytes.fill(0);
      pskBytes = null;
    } else if (rawPassword) {
      if (passwordProtected === false || !exportSalt) throw frameError('EACCES');
      let saltBytes;
      try {
        saltBytes = pqc.wasm_decode_base64url(exportSalt);
      } catch {
        throw frameError('EACCES');
      }
      if (saltBytes.byteLength !== EXPORT_SALT_BYTES) throw frameError('EACCES');
      const pw = rawPassword;
      rawPassword = '';
      pskArg = pqc.wasm_derive_export_psk(pw, saltBytes);
    } else if (passwordProtected === true) {
      throw frameError('EACCES');
    }

    let seedArg;
    if (suppliedIdentitySeed) {
      if (suppliedIdentitySeed.byteLength !== IDENTITY_SEED_BYTES) {
        pskArg?.fill(0);
        throw frameError('EINVAL');
      }
      seedArg = suppliedIdentitySeed.slice();
      suppliedIdentitySeed.fill(0);
      suppliedIdentitySeed = null;
    } else if (typeof options.getIdentitySeed === 'function') {
      seedArg = options.getIdentitySeed(pqc);
      if (!(seedArg instanceof Uint8Array) || seedArg.byteLength !== IDENTITY_SEED_BYTES) {
        pskArg?.fill(0);
        throw frameError('EINVAL');
      }
    } else {
      const kp = pqc.wasm_generate_identity_keypair();
      seedArg = kp.seed;
    }

    const peerPkArg = peerPublicKey ? peerPublicKey.slice() : null;
    const peerKidArg = peerKeyId ? peerKeyId.slice() : null;
    const sendLocalPk = includeLocalPk !== undefined ? Boolean(includeLocalPk) : true;
    return { pqc, prologue, seedArg, pskArg, peerPkArg, peerKidArg, sendLocalPk };
  };

  const finalizeEstablished = activeSession => {
    session = activeSession;
    if (!session || session.is_established() !== true) {
      throw frameError('EACCES');
    }
    sendEpoch = session.send_epoch();
    recvEpoch = session.recv_epoch();
    sentInEpoch = 0;
    sasFingerprint = session.sas_fingerprint();
    peerKeyIdHex = session.peer_key_id_hex();
    tunnelState = 'established';
    clearTimeout(readyTimer);
    dispatchMountSas({ shareId: exportId, sasFingerprint, peerKeyIdHex }, onSasFingerprint);
    tell({ type: 'ready', mode: frameRoute, shareId: exportId, sasFingerprint, peerKeyIdHex });
    tell({ type: 'transport', mode: frameRoute });
  };

  const beginInitiatorHandshake = async () => {
    if (closed || tunnelState !== 'handshaking-init') return;
    const params = await loadCryptoAndParams();
    if (!params || closed) {
      params?.seedArg?.fill(0);
      params?.pskArg?.fill(0);
      return;
    }
    const { pqc, prologue, seedArg, pskArg, peerPkArg, peerKidArg, sendLocalPk } = params;
    try {
      initiator = new pqc.WasmTunnelInitiator(
        seedArg,
        prologue,
        'stream',
        peerPkArg,
        peerKidArg,
        sendLocalPk,
        pskArg,
      );
    } catch {
      throw frameError('EACCES');
    } finally {
      seedArg.fill(0);
      pskArg?.fill(0);
    }
    handshakeStarted = true;
    tell({ type: 'handshake-started' });
    const clientHello = initiator.client_hello();
    tunnelState = 'await-server-hello';
    sendRawWire(wrapWireFrame(clientHello), frameRoute);
  };

  const maybeStartHandshake = () => {
    if (closed || handshakeLaunched) return;
    const ready = requiredRoute === 'p2p' ? (wsReady && dcOpen) : wsReady;
    if (!ready) return;
    handshakeLaunched = true;
    frameRoute ??= requiredRoute === 'p2p' ? 'p2p' : 'relay';
    if (role === 'target') {
      tunnelState = 'handshaking-init';
      resolveCarrierReady?.();
      resolveCarrierReady = null;
      tunnelChain = tunnelChain.then(() => beginInitiatorHandshake()).catch(err => {
        close(err?.errno ?? 'EACCES');
      });
    } else if (role === 'owner') {
      tunnelState = 'await-client-hello';
      resolveCarrierReady?.();
      resolveCarrierReady = null;
    } else {
      close('EINVAL');
    }
  };

  const handleTunnelMessage = async msg => {
    pendingWireBytes = Math.max(0, pendingWireBytes - msg.byteLength);
    if (closed) return;
    if (Date.now() >= expires) { close('ESTALE'); return; }
    if (tunnelState === 'connecting') {
      await carrierReady;
      if (closed) return;
    }
    if (!msg.byteLength) { close('EACCES'); return; }
    const msgType = msg[0];

    if (tunnelState === 'await-client-hello') {
      if (msgType !== MSG_CLIENT_HELLO || msg.byteLength > MAX_HANDSHAKE_MSG_BYTES) {
        close('EACCES');
        return;
      }
      const params = await loadCryptoAndParams();
      if (!params || closed) {
        params?.seedArg?.fill(0);
        params?.pskArg?.fill(0);
        return;
      }
      const { pqc, prologue, seedArg, pskArg, peerPkArg, peerKidArg, sendLocalPk } = params;
      const nonceCache = typeof options.getNonceCache === 'function'
        ? options.getNonceCache(pqc)
        : (options.nonceCache ?? getDefaultNonceCache(pqc));
      try {
        responder = pqc.WasmTunnelResponder.accept_with_cache(
          seedArg,
          prologue,
          'stream',
          peerPkArg,
          peerKidArg,
          sendLocalPk,
          pskArg,
          msg,
          nonceCache,
        );
      } catch {
        throw frameError('EACCES');
      } finally {
        seedArg.fill(0);
        pskArg?.fill(0);
      }
      // Invariant: responder MUST NOT be established before ClientFinished verifies.
      if (responder.is_established() !== false) {
        throw frameError('EACCES');
      }
      handshakeStarted = true;
      tell({ type: 'handshake-started' });
      const serverHello = responder.server_hello();
      tunnelState = 'await-client-finished';
      sendRawWire(wrapWireFrame(serverHello), frameRoute);
      return;
    }

    if (tunnelState === 'await-server-hello') {
      if (msgType !== MSG_SERVER_HELLO || msg.byteLength > MAX_HANDSHAKE_MSG_BYTES || !initiator) {
        close('EACCES');
        return;
      }
      let nextSession;
      try {
        nextSession = initiator.finish(msg);
      } catch {
        throw frameError('EACCES');
      } finally {
        try { initiator.free(); } catch {}
        initiator = null;
      }
      if (piggybackClientFinished) {
        pendingPiggyback = true;
      } else {
        const cf = nextSession.take_client_finished();
        if (!cf || cf.byteLength !== CLIENT_FINISHED_BYTES) {
          try { nextSession.close(); nextSession.free(); } catch {}
          throw frameError('EACCES');
        }
        sendRawWire(wrapWireFrame(cf), frameRoute);
      }
      finalizeEstablished(nextSession);
      return;
    }

    if (tunnelState === 'await-client-finished') {
      // Strictly reject any application data (0x10), rekey frame (0x11/0x12),
      // or plaintext payload until Flight 3 ClientFinished (0x03) verifies.
      if (!responder || responder.is_established() !== false) {
        close('EACCES');
        return;
      }
      if (msgType !== MSG_CLIENT_FINISHED || msg.byteLength < CLIENT_FINISHED_BYTES) {
        close('EACCES');
        return;
      }
      let nextSession = null;
      let firstPlaintext = null;
      try {
        if (msg.byteLength === CLIENT_FINISHED_BYTES) {
          nextSession = responder.finish(msg);
        } else {
          const opened = responder.open_after_client_finished(msg);
          nextSession = opened.session;
          firstPlaintext = opened.plaintext;
        }
      } catch {
        throw frameError('EACCES');
      } finally {
        try { responder.free(); } catch {}
        responder = null;
      }
      finalizeEstablished(nextSession);
      if (firstPlaintext !== null && firstPlaintext.byteLength > 0) {
        deliverInboundPlaintext(firstPlaintext);
      }
      return;
    }

    if (tunnelState === 'established') {
      if (!session || session.is_established() !== true) {
        close('EACCES');
        return;
      }
      if (msg.byteLength < pqcOverhead
        || (msgType !== FRAME_DATA && msgType !== FRAME_REKEY_INIT && msgType !== FRAME_REKEY_RESP)) {
        close('EACCES');
        return;
      }
      let opened;
      try {
        opened = session.open(msg);
      } catch {
        throw frameError('EACCES');
      }
      if (opened.kind === 'data') {
        deliverInboundPlaintext(opened.plaintext);
      } else if (opened.kind === 'rekey_response') {
        sendRawWire(wrapWireFrame(opened.response_frame), frameRoute);
        sendEpoch = session.send_epoch();
        recvEpoch = session.recv_epoch();
        const detail = { shareId: exportId, epoch: opened.new_epoch, sendEpoch, recvEpoch };
        if (typeof onRekey === 'function') { try { onRekey(detail); } catch {} }
        tell({ type: 'rekey', ...detail });
        flushPendingAfterRekey();
      } else if (opened.kind === 'rekey_completed') {
        sendEpoch = session.send_epoch();
        recvEpoch = session.recv_epoch();
        const detail = { shareId: exportId, epoch: opened.new_epoch, sendEpoch, recvEpoch };
        if (typeof onRekey === 'function') { try { onRekey(detail); } catch {} }
        tell({ type: 'rekey', ...detail });
        flushPendingAfterRekey();
      } else if (opened.kind === 'rekey_ignored') {
        // Deterministic glare tie-break: Initiator awaits peer's RekeyResp.
      } else {
        close('EACCES');
      }
      return;
    }

    close('EACCES');
  };

  const feedWireChunk = (raw, transport) => {
    if (closed) return;
    const chunk = toUint8Array(raw);
    if (!chunk) {
      // Plaintext strings or non-binary data frames are strictly forbidden.
      close('EACCES');
      return;
    }
    if (!chunk.byteLength || chunk.byteLength > MAX_RELAY_FRAME_BYTES) {
      close('E2BIG');
      return;
    }
    if ((requiredRoute && requiredRoute !== transport) || (frameRoute && frameRoute !== transport)) {
      close('EIO');
      return;
    }
    frameRoute ??= transport;
    if (wirePartial.byteLength + chunk.byteLength > MAX_RELAY_FRAME_BYTES * 2) {
      close('E2BIG');
      return;
    }
    const buffer = wirePartial.byteLength === 0 ? chunk : concatBytes(wirePartial, chunk);
    const view = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    let at = 0;
    while (buffer.byteLength - at >= WIRE_FRAME_HEADER_BYTES) {
      const count = view.getUint32(at);
      const maxAllowed = (tunnelState === 'connecting' || tunnelState === 'await-client-hello' || tunnelState === 'await-server-hello' || tunnelState === 'handshaking-init')
        ? MAX_HANDSHAKE_MSG_BYTES
        : MAX_TUNNEL_FRAME_BYTES;
      if (!count || count > maxAllowed) {
        close(count > MAX_TUNNEL_FRAME_BYTES ? 'E2BIG' : 'EACCES');
        return;
      }
      if (buffer.byteLength - at - WIRE_FRAME_HEADER_BYTES < count) break;
      const msg = buffer.slice(at + WIRE_FRAME_HEADER_BYTES, at + WIRE_FRAME_HEADER_BYTES + count);
      at += WIRE_FRAME_HEADER_BYTES + count;
      pendingWireBytes += msg.byteLength;
      if (pendingWireBytes > MAX_PENDING_WIRE_BYTES) {
        close('E2BIG');
        return;
      }
      tunnelChain = tunnelChain.then(() => handleTunnelMessage(msg)).catch(err => {
        close(err?.errno ?? 'EACCES');
      });
    }
    wirePartial = at === buffer.byteLength ? EMPTY_U8 : buffer.slice(at);
  };

  const sendSignal = message => {
    const wsOpen = WsCtor()?.OPEN ?? 1;
    if (socket?.readyState === wsOpen) socket.send(JSON.stringify({ type: 'signal', data: message }));
  };

  const configure = dc => {
    data = dc;
    dc.binaryType = 'arraybuffer';
    dc.onopen = () => {
      if (dc.everOpened || closed) return;
      dc.everOpened = true;
      dcOpen = true;
      if (requiredRoute === 'p2p') {
        frameRoute = 'p2p';
        maybeStartHandshake();
      }
    };
    dc.onmessage = event => feedWireChunk(event.data, 'p2p');
    dc.onerror = () => close('ENOTCONN');
    dc.onclose = () => { if (dc.everOpened) close('ENODEV'); };
    if (dc.readyState === 'open') dc.onopen();
  };

  const connection = () => {
    const PeerConn = RtcCtor();
    if (peer || !p2p || requiredRoute === 'relay' || typeof PeerConn !== 'function') return peer;
    // Direct candidates only. No implicit third-party STUN/TURN disclosure; when
    // direct connectivity is unavailable the authenticated relay stays in use.
    peer = new PeerConn({ iceServers: [] });
    peer.onicecandidate = event => { if (event.candidate) sendSignal({ candidate: event.candidate.toJSON() }); };
    peer.ondatachannel = event => configure(event.channel);
    return peer;
  };

  let signaling = Promise.resolve();
  const signal = message => {
    signaling = signaling.then(async () => {
      const pc = connection(); if (!pc || closed) return;
      if (message.description) {
        if (!['offer', 'answer'].includes(message.description.type) || (role === 'owner') !== (message.description.type === 'answer')) return;
        await pc.setRemoteDescription(message.description);
        for (const candidate of candidates.splice(0)) await pc.addIceCandidate(candidate);
        if (message.description.type === 'offer') {
          await pc.setLocalDescription(await pc.createAnswer());
          sendSignal({ description: pc.localDescription.toJSON() });
        }
      } else if (message.candidate) {
        if (pc.remoteDescription) await pc.addIceCandidate(message.candidate);
        else if (candidates.length < 32) candidates.push(message.candidate);
      }
    }).catch(() => { if (!data?.everOpened) { peer?.close(); peer = null; } else close('ENOTCONN'); });
  };

  port.onmessage = ({ data: command }) => {
    if (!command || typeof command !== 'object') { close('EIO'); return; }
    if (command.type === 'close') { close(command.errno ?? 'ENODEV'); return; }
    if (command.type === 'accept' && !closed) { flushDeferredInbound(); return; }
    if (command.type === 'rekey' && !closed) {
      try { if (!triggerRekey()) close('ENOTCONN'); }
      catch (err) { close(err?.errno ?? 'EIO'); }
      return;
    }
    if (command.type === 'send') {
      // Plaintext JSON `request`/`reply` fallback is forbidden on negotiated mounts.
      close('EACCES');
      return;
    }
    if (command.type === 'connect' && !socket) {
      const baseOrigin = originOverride ?? globalThis.location?.origin;
      const baseHref = originOverride ?? globalThis.location?.href;
      if (!baseOrigin || !baseHref) { close('EACCES'); return; }
      let url;
      try { url = new URL(command.url, baseHref); } catch { close('EINVAL'); return; }
      if (url.origin !== baseOrigin || !url.pathname.startsWith('/api/mounts/channel/')) { close('EACCES'); return; }
      const pathParts = url.pathname.slice('/api/mounts/channel/'.length).split('/');
      const pathExportId = pathParts[0] || '';
      const pathSessionId = pathParts[1] || '';
      exportId = command.exportId ?? pathExportId;
      sessionId = command.sessionId ?? pathSessionId;
      if (!exportId || (command.exportId && pathExportId && command.exportId !== pathExportId)) {
        close('EACCES');
        return;
      }
      role = command.role;
      expires = command.expires;
      requiredRoute = command.transport;
      if (role !== 'owner' && role !== 'target') { close('EINVAL'); return; }
      if (!Number.isFinite(expires) || expires <= Date.now() || expires > Date.now() + 3600000) { close('ESTALE'); return; }
      if (requiredRoute === 'p2p' && (!p2p || typeof RtcCtor() !== 'function')) { close('EPROTONOSUPPORT'); return; }

      try {
        mergeRelayMetadata(command);
        const rawPsk = command.psk ?? options.psk;
        if (rawPsk != null) {
          const pskView = toUint8Array(rawPsk);
          if (!pskView || pskView.byteLength !== EXPORT_PSK_BYTES) throw frameError('EACCES');
          pskBytes = pskView.slice();
          if (command.psk instanceof Uint8Array) command.psk.fill(0);
        }
        const pw = command.password ?? options.password ?? '';
        if (typeof pw !== 'string' || pw.length > 256) throw frameError('EINVAL');
        rawPassword = pw;
        const rawSeed = command.identitySeed ?? options.identitySeed;
        if (rawSeed != null) {
          const seedView = toUint8Array(rawSeed);
          if (!seedView || seedView.byteLength !== IDENTITY_SEED_BYTES) throw frameError('EINVAL');
          suppliedIdentitySeed = seedView.slice();
          if (command.identitySeed instanceof Uint8Array) command.identitySeed.fill(0);
        }
        const rawPeerPk = command.peerPublicKey ?? options.peerPublicKey;
        if (rawPeerPk != null) {
          const view = toUint8Array(rawPeerPk);
          if (!view) throw frameError('EINVAL');
          peerPublicKey = view.slice();
        }
        const rawPeerKid = command.peerKeyId ?? options.peerKeyId;
        if (rawPeerKid != null) {
          const view = toUint8Array(rawPeerKid);
          if (!view) throw frameError('EINVAL');
          peerKeyId = view.slice();
        }
        if (command.includeLocalPk !== undefined) includeLocalPk = Boolean(command.includeLocalPk);
        if (command.piggybackClientFinished !== undefined) {
          piggybackClientFinished = Boolean(command.piggybackClientFinished);
        }
        deferAccept = Boolean(command.deferAccept);
        accepted = !deferAccept;
      } catch (err) {
        close(err?.errno ?? 'EACCES');
        return;
      }

      const WebSocketClass = WsCtor();
      if (typeof WebSocketClass !== 'function') { close('EPROTONOSUPPORT'); return; }
      url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
      tunnelState = 'connecting';
      socket = new WebSocketClass(url.href);
      socket.binaryType = 'arraybuffer';
      readyTimer = setTimeout(() => close('ETIMEDOUT'), 15000);
      leaseTimer = setTimeout(() => close('ESTALE'), expires - Date.now());
      socket.onmessage = ({ data: payload }) => {
        try {
          if (payload instanceof ArrayBuffer || ArrayBuffer.isView(payload)) {
            feedWireChunk(payload, 'relay');
            return;
          }
          if (typeof payload !== 'string' || payload.length > 32768) {
            close('E2BIG');
            return;
          }
          const message = JSON.parse(payload);
          if (message.type === 'ready') {
            mergeRelayMetadata(message);
            wsReady = true;
            maybeStartHandshake();
          } else if (message.type === 'closed') {
            close(message.errno);
          } else if (message.type === 'peer') {
            if (role === 'owner' && connection()) {
              configure(peer.createDataChannel('filesystem', { ordered: true }));
              signaling = signaling.then(async () => {
                if (closed || !peer) return;
                await peer.setLocalDescription(await peer.createOffer());
                sendSignal({ description: peer.localDescription.toJSON() });
              }).catch(() => {});
            }
          } else if (message.type === 'signal') {
            signal(message.data);
          } else {
            // Plaintext `request`/`reply` or unknown text messages are strictly forbidden.
            close('EACCES');
          }
        } catch (err) {
          close(err?.errno ?? 'EIO');
        }
      };
      socket.onerror = () => close('ENODEV');
      socket.onclose = () => close('ENODEV');
    } else if (command.type === 'frame' && !closed) {
      try {
        const plain = toUint8Array(command.bytes);
        if (!plain) throw frameError('EIO');
        sendEncryptedFrame(plain);
      } catch (err) {
        close(err?.errno ?? 'ENOTCONN');
      }
    }
  };

  port.start();
  return {
    port: channel.port2,
    close: () => close('ENODEV'),
    rekey: () => triggerRekey(),
    get sasFingerprint() { return sasFingerprint; },
    get peerKeyIdHex() { return peerKeyIdHex; },
    get sendEpoch() { return session ? session.send_epoch() : sendEpoch; },
    get recvEpoch() { return session ? session.recv_epoch() : recvEpoch; },
    get established() { return tunnelState === 'established' && !closed; },
    get mode() { return frameRoute; },
  };
}

// One listener publishes a service. Each explicitly requested client mount gets
// its own transport, credits, and lifetime, while sharing the listener's ML-DSA-87
// identity keypair and bounded `WasmNonceReplayCache` across peer connections.
export function mountListener(options = {}) {
  const channel = new MessageChannel(), port = channel.port1, clients = new Map();
  const WsCtor = options.WebSocket ?? globalThis.WebSocket;
  let socket, closed = false, timer;
  let sharedIdentitySeed = null;
  let sharedNonceCache = null;

  const getIdentitySeed = pqc => {
    if (options.identitySeed != null) {
      const view = toUint8Array(options.identitySeed);
      if (!view || view.byteLength !== IDENTITY_SEED_BYTES) throw frameError('EINVAL');
      return view.slice();
    }
    if (!sharedIdentitySeed) {
      sharedIdentitySeed = pqc.wasm_generate_identity_keypair().seed;
    }
    return sharedIdentitySeed.slice();
  };

  const getNonceCache = pqc => {
    if (options.nonceCache) return options.nonceCache;
    if (!sharedNonceCache) sharedNonceCache = new pqc.WasmNonceReplayCache(0);
    return sharedNonceCache;
  };

  const close = errno => {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    port.postMessage({ type: 'closed', errno });
    try { socket?.close(); } catch {}
    for (const transport of clients.values()) transport.close();
    clients.clear();
    if (sharedIdentitySeed) { sharedIdentitySeed.fill(0); sharedIdentitySeed = null; }
    if (sharedNonceCache) { try { sharedNonceCache.free(); } catch {} sharedNonceCache = null; }
    try { port.close(); } catch {}
  };

  port.onmessage = ({ data }) => {
    if (data.type === 'close') { close('ENODEV'); return; }
    if (data.type === 'reject') {
      const wsOpen = (options.WebSocket ?? globalThis.WebSocket)?.OPEN ?? 1;
      if (socket?.readyState === wsOpen) {
        socket.send(JSON.stringify({ type: 'reject', session: data.session, errno: data.errno }));
      }
      return;
    }
    if (data.type !== 'listen' || socket || closed) return;
    const baseOrigin = options.origin ?? globalThis.location?.origin;
    const baseHref = options.origin ?? globalThis.location?.href;
    if (!baseOrigin || !baseHref) { close('EACCES'); return; }
    const url = new URL(data.url, baseHref);
    if (url.origin !== baseOrigin || !url.pathname.startsWith('/api/mounts/listen/')) { close('EACCES'); return; }
    const WebSocketClass = WsCtor ?? globalThis.WebSocket;
    if (typeof WebSocketClass !== 'function') { close('EPROTONOSUPPORT'); return; }
    url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
    socket = new WebSocketClass(url.href);
    timer = setTimeout(() => close('ESTALE'), Math.max(0, Math.min(3600000, data.expires - Date.now())));
    socket.onmessage = ({ data: text }) => {
      try {
        if (typeof text !== 'string' || text.length > 16384) throw new Error('invalid listener message');
        const message = JSON.parse(text);
        if (message.type === 'ready') port.postMessage(message);
        else if (message.type === 'closed') close(message.errno);
        else if (message.type === 'client') {
          if (clients.size >= 16 || clients.has(message.session)) throw new Error('too many clients');
          const transport = mountTransport({ ...options, getIdentitySeed, getNonceCache });
          clients.set(message.session, transport);
          port.postMessage({ ...message, port: transport.port }, [transport.port]);
        } else if (message.type === 'disconnected') {
          clients.get(message.session)?.close();
          clients.delete(message.session);
          port.postMessage(message);
        }
      } catch { close('EIO'); }
    };
    socket.onerror = () => close('ENODEV');
    socket.onclose = () => close('ENODEV');
  };
  port.start();
  return { port: channel.port2, close: () => close('ENODEV') };
}

function encodeFrame(frame, maxPayload = MAX_OSFS_PLAINTEXT_BYTES) {
  const bytes = textEncoder.encode(JSON.stringify(frame));
  if (bytes.length > maxPayload) throw frameError('E2BIG');
  const result = new Uint8Array(bytes.length + 4);
  new DataView(result.buffer).setUint32(0, bytes.length);
  result.set(bytes, 4);
  return result.buffer;
}

// Applies only to requests the receiver has handed to the stream.
function isMutation(request) {
  const { op, options, flags } = request.call ?? request;
  if (op === 'open' || op === 'create') {
    return options ? !options.path && (options.create || options.create_new || options.truncate)
      : Number.isSafeInteger(flags) && !(flags & 0o10000000) && !!(flags & 0o1100);
  }
  return ['write', 'ftruncate', 'mkdir', 'remove', 'unlink', 'rmdir', 'unlink_if', 'removeIf', 'remove_if', 'rename', 'link', 'symlink', 'mknod', 'setattr', 'setxattr', 'removexattr'].includes(op);
}

// Client for PortShareTransport. The same port can come from a `pqc-tunnel`
// WebRTC or relay `mountTransport`, or an explicitly transferred same-host IPC MessageChannel.
export function attachPortTransport(port, initialMode, options = {}) {
  const pending = new Map();
  const rekeyWaiters = [];
  let next = 0, terminal, uncertain = false, partial = new Uint8Array(0), handshake;
  let mode = initialMode;
  let negotiated = false;
  let sasFingerprint = null, peerKeyIdHex = null;
  let sendEpoch = 0, recvEpoch = 0;

  const close = (errno = 'ENOTCONN') => {
    if (terminal) return;
    const lost = ['ENOTCONN', 'ENODEV', 'ETIMEDOUT', 'EPIPE', 'ECONNRESET'].includes(errno);
    terminal = lost ? 'ENOTCONN' : errno;
    handshake?.reject(frameError(terminal));
    handshake = null;
    for (const waiter of rekeyWaiters.splice(0)) waiter.reject(frameError(terminal));
    for (const { reject, mutation, timer } of pending.values()) {
      clearTimeout(timer);
      if (lost && mutation) {
        uncertain = true;
        reject(Object.assign(new Error('Connection lost before the file change was confirmed. It may already have been saved.'), { errno: 'EIO', uncertain_writes: true }));
      } else reject(Object.assign(frameError(terminal), { uncertain_writes: false }));
    }
    pending.clear();
    try { port.postMessage({ type: 'close', errno: terminal }); } catch {}
    try { port.close(); } catch {}
  };

  const accept = frame => {
    if (frame.type === 'closed') { close(frame.errno); return; }
    const waiting = pending.get(frame.request_id);
    if (frame.type !== 'reply' || !waiting || !frame.result) throw frameError('EIO');
    clearTimeout(waiting.timer);
    pending.delete(frame.request_id);
    if (Object.hasOwn(frame.result, 'Err')) waiting.reject(frameError(frame.result.Err));
    else if (Object.hasOwn(frame.result, 'Ok')) waiting.resolve(frame.result.Ok);
    else { waiting.reject(frameError('EIO')); throw frameError('EIO'); }
  };

  port.onmessage = ({ data }) => {
    try {
      if (data.type === 'closed') { close(data.errno); return; }
      if (data.type === 'handshake-started') return;
      if (data.type === 'ready') {
        mode = data.mode;
        sasFingerprint = data.sasFingerprint ?? null;
        peerKeyIdHex = data.peerKeyIdHex ?? null;
        if (sasFingerprint && typeof options.onSasFingerprint === 'function') {
          try { options.onSasFingerprint({ shareId: data.shareId ?? null, sasFingerprint, peerKeyIdHex }); } catch {}
        }
        handshake?.resolve({ mode, sasFingerprint, peerKeyIdHex });
        handshake = null;
        return;
      }
      if (data.type === 'transport') { mode = data.mode; return; }
      if (data.type === 'rekey') {
        if (Number.isInteger(data.sendEpoch)) sendEpoch = data.sendEpoch;
        if (Number.isInteger(data.recvEpoch)) recvEpoch = data.recvEpoch;
        for (const waiter of rekeyWaiters.splice(0)) waiter.resolve(data);
        return;
      }
      if (data.type === 'message') {
        // Plaintext JSON message fallback is strictly rejected on negotiated tunnel sessions.
        if (negotiated) throw frameError('EACCES');
        accept(data.message);
        return;
      }
      if (data.type !== 'frame') return;
      const chunk = new Uint8Array(data.bytes);
      const maxChunk = negotiated ? MAX_TUNNEL_PLAINTEXT_BYTES : MAX_RELAY_FRAME_BYTES + 4;
      if (chunk.length > maxChunk) throw frameError('E2BIG');
      const buffer = new Uint8Array(partial.length + chunk.length);
      buffer.set(partial);
      buffer.set(chunk, partial.length);
      let at = 0;
      while (buffer.length - at >= 4) {
        const count = new DataView(buffer.buffer).getUint32(at);
        if (!count || count > MAX_RELAY_FRAME_BYTES) throw frameError('E2BIG');
        if (buffer.length - at - 4 < count) break;
        accept(JSON.parse(textDecoder.decode(buffer.subarray(at + 4, at + 4 + count))));
        at += count + 4;
      }
      partial = buffer.slice(at);
    } catch (e) { close(e.errno ?? 'EIO'); }
  };
  port.onmessageerror = () => close();
  const onClose = () => close();
  port.addEventListener('close', onClose);
  port.start();
  return {
    close,
    // A Rust receiver can take the negotiated stream before its first RPC.
    // It then owns framing, all request IDs and the terminal notification;
    // the underlying `mountTransport` continues encrypting every wire frame.
    takePort() {
      if (terminal || handshake || next || partial.length) throw frameError(terminal ?? 'EBUSY');
      terminal = 'ENOTCONN';
      port.removeEventListener('close', onClose);
      port.onmessage = port.onmessageerror = null;
      return port;
    },
    get uncertain_writes() { return uncertain; },
    get mode() { return mode; },
    get sasFingerprint() { return sasFingerprint; },
    get peerKeyIdHex() { return peerKeyIdHex; },
    get sendEpoch() { return sendEpoch; },
    get recvEpoch() { return recvEpoch; },
    connect(args) {
      if (terminal || handshake) return Promise.reject(frameError(terminal ?? 'EBUSY'));
      negotiated = true;
      return new Promise((resolve, reject) => {
        handshake = { resolve, reject };
        const payload = { ...args, type: 'connect', role: args.role ?? 'target' };
        const transfer = [];
        if (payload.psk instanceof Uint8Array) {
          const copy = payload.psk.slice();
          payload.psk = copy;
          transfer.push(copy.buffer);
        }
        if (payload.identitySeed instanceof Uint8Array) {
          const copy = payload.identitySeed.slice();
          payload.identitySeed = copy;
          transfer.push(copy.buffer);
        }
        port.postMessage(payload, transfer);
      });
    },
    rekey() {
      if (terminal) return Promise.reject(frameError(terminal));
      return new Promise((resolve, reject) => {
        rekeyWaiters.push({ resolve, reject });
        port.postMessage({ type: 'rekey' });
      });
    },
    request(request) {
      if (terminal) return Promise.reject(frameError(terminal));
      if (pending.size >= (request.op === 'cancel' ? 5 : 4)) return Promise.reject(frameError('EAGAIN'));
      const id = ++next;
      const maxPayload = mode === 'ipc' && !negotiated ? MAX_RELAY_FRAME_BYTES : MAX_OSFS_PLAINTEXT_BYTES;
      const answer = new Promise((resolve, reject) => {
        const bytes = encodeFrame({ type: 'request', request_id: id, request }, maxPayload);
        port.postMessage({ type: 'frame', bytes }, [bytes]);
        const timer = setTimeout(() => close('ETIMEDOUT'), 15000);
        pending.set(id, { resolve, reject, timer, mutation: isMutation(request) });
      });
      answer.request_id = id;
      return answer;
    },
  };
}

// Host I/O for the kernel's relay adapter. An admission is redeemed using
// the local login's relay credential and a one-use listener ticket.
// Export passwords are NEVER transmitted to the relay.
export async function exportRelayRpc({ op, id, session, ticket, expires_at, password, ...args }, headers, options = {}) {
  if (password !== undefined && password !== null && password !== '') {
    throw frameError('EINVAL');
  }
  const action = op === 'publish' ? 'publish' : op === 'admit' ? `admit/${encodeURIComponent(id)}/${encodeURIComponent(session)}` : op === 'revoke' ? `revoke/${encodeURIComponent(id)}` : null;
  if (!action) throw frameError('EINVAL');
  const body = op === 'publish'
    ? { ...args, id, seconds: Math.max(1, Math.ceil((expires_at - Date.now()) / 1000)) }
    : op === 'admit' ? { ticket } : { reason: args.reason };
  const fetchFn = options.fetchFn ?? globalThis.fetch;
  let response;
  try {
    response = await fetchFn('/api/mounts/' + action, {
      method: 'POST',
      credentials: 'omit',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15000),
    });
  } catch { throw frameError('ENOTCONN'); }
  const value = await response.json();
  if (!response.ok) throw Object.assign(new Error(value.error ?? value.errno), { errno: value.errno });
  return value;
}

function prunePskAttempts(state, now) {
  state.totalAttempts = state.totalAttempts.filter(entry => now - entry.ts < PSK_RATE_LIMIT_WINDOW_MS);
  for (const [uid, list] of state.byUser) {
    const kept = list.filter(entry => now - entry.ts < PSK_RATE_LIMIT_WINDOW_MS);
    if (kept.length) state.byUser.set(uid, kept);
    else state.byUser.delete(uid);
  }
}

function reservePskAttempt(state, peerUid) {
  const now = Date.now();
  prunePskAttempts(state, now);
  const userList = state.byUser.get(peerUid) ?? [];
  if (state.totalAttempts.length >= PSK_RATE_LIMIT_TOTAL || userList.length >= PSK_RATE_LIMIT_PER_USER) {
    return null;
  }
  const token = { id: ++state.nextToken, ts: now, peerUid };
  state.totalAttempts.push(token);
  userList.push(token);
  state.byUser.set(peerUid, userList);
  return token;
}

function refundPskAttempt(state, token) {
  if (!state || !token) return;
  state.totalAttempts = state.totalAttempts.filter(entry => entry.id !== token.id);
  const userList = state.byUser.get(token.peerUid);
  if (!userList) return;
  const kept = userList.filter(entry => entry.id !== token.id);
  if (kept.length) state.byUser.set(token.peerUid, kept);
  else state.byUser.delete(token.peerUid);
}

// Construct in the trusted worker with the listener port obtained from the
// publisher. CLI publications use a window listener supplied by the same host.
export function exportRelayAdapter(listenerFor, attachClient, options = {}) {
  const listeners = new Map();
  const exportSecrets = new Map();
  const clearSecret = id => {
    const entry = exportSecrets.get(id);
    if (entry?.psk) entry.psk.fill(0);
    exportSecrets.delete(id);
  };

  const rpc = async args => {
    const { publisher_pid, owner_uid, password: rawPassword, ...rest } = args;
    const listener = args.op === 'publish' ? await listenerFor({ publisher_pid, owner_uid }) : listeners.get(args.id);
    if (!listener) throw frameError('EACCES');
    const { port, credential } = listener;
    if (args.op === 'revoke') {
      listeners.delete(args.id);
      clearSecret(args.id);
      try { return await exportRelayRpc(args, credential(), options); }
      finally { port.postMessage({ type: 'close' }); port.close(); }
    }
    if (args.op !== 'publish') return exportRelayRpc(args, credential(), options);
    if (rawPassword !== undefined && rawPassword !== null && typeof rawPassword !== 'string') {
      port.postMessage({ type: 'close' }); port.close();
      throw frameError('EINVAL');
    }
    const password = rawPassword ?? '';
    if (password.length > 256) {
      port.postMessage({ type: 'close' }); port.close();
      throw frameError('EINVAL');
    }

    // Derive the Argon2id export PSK strictly locally; only public `export_salt`
    // and `password_protected` metadata are published to `MountRelay`.
    let secretState;
    let registration;
    try {
      if (password.length > 0) {
        const pqc = await loadPqcTunnel(options.pqcOptions);
        const saltBytes = crypto.getRandomValues(new Uint8Array(EXPORT_SALT_BYTES));
        const exportSalt = pqc.wasm_encode_base64url(saltBytes);
        const psk = pqc.wasm_derive_export_psk(password, saltBytes);
        secretState = {
          passwordProtected: true,
          exportSalt,
          psk,
          nextToken: 0,
          totalAttempts: [],
          byUser: new Map(),
        };
        registration = { ...rest, password_protected: true, export_salt: exportSalt };
      } else {
        secretState = { passwordProtected: false, exportSalt: null, psk: null };
        registration = { ...rest, password_protected: false };
      }
    } catch (e) {
      port.postMessage({ type: 'close' }); port.close();
      throw e;
    }

    let grant;
    try { grant = await exportRelayRpc(registration, credential(), options); }
    catch (e) { secretState.psk?.fill(0); port.postMessage({ type: 'close' }); port.close(); throw e; }
    try { credential(); }
    catch (e) { secretState.psk?.fill(0); port.postMessage({ type: 'close' }); port.close(); throw e; }
    listeners.set(args.id, listener);
    exportSecrets.set(args.id, secretState);
    try {
      await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(frameError('ETIMEDOUT')), 15000);
        port.onmessage = ({ data }) => {
          if (data.type === 'ready') { clearTimeout(timer); resolve(); }
          else if (data.type === 'closed') {
            clearTimeout(timer);
            listeners.delete(args.id);
            clearSecret(args.id);
            reject(frameError(data.errno));
          } else if (data.type === 'client') {
            const channel = data.port;
            const kind = data.transport ?? 'relay';
            const currentSecret = exportSecrets.get(args.id);
            const isPw = Boolean(currentSecret?.passwordProtected);
            if (!currentSecret || Boolean(data.password_protected) !== isPw) {
              port.postMessage({ type: 'reject', session: data.session, errno: 'EACCES' });
              channel.postMessage({ type: 'close', errno: 'EACCES' });
              channel.close();
              return;
            }
            const sessionExpires = Math.min(grant.expires, Number.isFinite(data.expires) ? data.expires : grant.expires);
            const baseConnect = {
              type: 'connect',
              role: 'owner',
              transport: kind,
              expires: sessionExpires,
              url: `/api/mounts/channel/${args.id}/${data.session}?ticket=${data.ticket}`,
              exportId: args.id,
              sessionId: data.session,
              relaySessionNonce: data.relay_session_nonce,
              exporterId: data.exporter_id,
              mounterId: data.mounter_id,
              passwordProtected: isPw,
              exportSalt: currentSecret.exportSalt ?? null,
            };

            if (isPw) {
              // Password-protected export: enforce local failed-PSK rate limit (5/min per peer,
              // 32/min total) and NEVER redeem `/admit` until `WasmTunnelResponder` verifies the
              // PSK-bound `ClientFinished` in constant time!
              const peerUid = String(data.peer_identity?.uid ?? data.identity?.id ?? '');
              const attemptToken = reservePskAttempt(currentSecret, peerUid);
              if (!attemptToken) {
                port.postMessage({ type: 'reject', session: data.session, errno: 'EAGAIN' });
                channel.postMessage({ type: 'close', errno: 'EAGAIN' });
                channel.close();
                return;
              }
              let handshakeStarted = false;
              let established = false;
              const waitReady = new Promise((resReady, rejReady) => {
                channel.onmessage = ({ data: msg }) => {
                  if (msg.type === 'handshake-started') { handshakeStarted = true; return; }
                  if (msg.type === 'ready') {
                    established = true;
                    channel.onmessage = null;
                    resReady(msg);
                  } else if (msg.type === 'closed') {
                    if (msg.handshakeStarted) handshakeStarted = true;
                    channel.onmessage = null;
                    rejReady(frameError(msg.errno ?? 'EACCES'));
                  }
                };
                channel.start();
                const pskCopy = currentSecret.psk.slice();
                channel.postMessage({ ...baseConnect, deferAccept: true, psk: pskCopy }, [pskCopy.buffer]);
              });
              void waitReady.then(async readyMsg => {
                refundPskAttempt(currentSecret, attemptToken);
                if (typeof options.onSasFingerprint === 'function' && readyMsg.sasFingerprint) {
                  try {
                    options.onSasFingerprint({
                      shareId: args.id,
                      session: data.session,
                      sasFingerprint: readyMsg.sasFingerprint,
                      peerKeyIdHex: readyMsg.peerKeyIdHex,
                    });
                  } catch {}
                }
                await attachClient({
                  publisherSession: listener.session,
                  export_id: args.id,
                  session: data.session,
                  ticket: data.admission,
                  transport: kind,
                  port: channel,
                });
                try { channel.postMessage({ type: 'accept' }); } catch {}
              }).catch(error => {
                if (!established && !handshakeStarted) {
                  refundPskAttempt(currentSecret, attemptToken);
                }
                const errno = error?.errno === 'EAGAIN' ? 'EAGAIN' : (error?.errno === 'EACCES' ? 'EACCES' : 'ENODEV');
                try { port.postMessage({ type: 'reject', session: data.session, errno }); } catch {}
                try { channel.postMessage({ type: 'close', errno }); } catch {}
                try { channel.close(); } catch {}
              });
              return;
            }

            // ACL-protected export: redeem `/admit` & check root ACL before spending PQC handshake CPU.
            // `mountTransport` strictly refuses to forward ANY filesystem op until `ClientFinished` verifies.
            void attachClient({
              publisherSession: listener.session,
              export_id: args.id,
              session: data.session,
              ticket: data.admission,
              transport: kind,
              port: channel,
            }).then(() => {
              channel.postMessage(baseConnect);
            }).catch(error => {
              port.postMessage({ type: 'reject', session: data.session, errno: error.errno });
              channel.postMessage({ type: 'close', errno: error.errno });
              channel.close();
            });
          }
        };
        port.start();
        port.postMessage({ type: 'listen', expires: grant.expires, url: `/api/mounts/listen/${args.id}?ticket=${grant.ticket}` });
      });
      return { id: grant.id, uid: grant.uid };
    } catch (e) {
      listeners.delete(args.id);
      clearSecret(args.id);
      port.postMessage({ type: 'close' });
      port.close();
      await exportRelayRpc({ op: 'revoke', id: args.id }, credential(), options);
      throw e;
    }
  };
  rpc.endSession = session => {
    for (const [id, listener] of listeners) {
      if (listener.session !== session) continue;
      listeners.delete(id);
      clearSecret(id);
      listener.port.postMessage({ type: 'close' });
      listener.port.close();
    }
  };
  return rpc;
}

// One window-side broker can allocate a fresh connection if ICE fails before
// admission. An established stream never retries a filesystem request.
export function mountConnector(options = {}) {
  if (options.ipcPort) return mountTransport({ ipcPort: options.ipcPort });
  const { port1, port2 } = new MessageChannel(), active = new Set();
  const close = () => { for (const t of active) t.close(); active.clear(); port1.close(); };
  port1.onmessage = ({ data }) => {
    if (data.type === 'close') { close(); return; }
    if (data.type === 'connected') { active.clear(); port1.close(); return; }
    if (data.type !== 'open') return;
    const t = mountTransport({ ...options, p2p: data.transport === 'p2p' });
    active.add(t);
    port1.postMessage({ type: 'port', port: t.port }, [t.port]);
  };
  port1.start();
  return { port: port2, close };
}

export async function connectExportTransport(
  broker,
  {
    id,
    password = '',
    writable = false,
    execute = false,
    transport,
    identitySeed,
    peerPublicKey,
    peerKeyId,
    onSasFingerprint,
    piggybackClientFinished,
    pqcOptions,
    fetchFn,
  },
  credential,
) {
  // A connected cross-tab port is supplied only by the authenticated host.
  // Same-instance IPC uses connect_share_ipc directly in the kernel.
  if (transport === 'ipc') return attachPortTransport(broker, 'ipc');
  const candidates = transport ? [transport] : ['p2p', 'relay'];
  const doFetch = fetchFn ?? globalThis.fetch;
  let cachedPsk = null;
  let cachedSalt = null;
  try {
    for (const kind of candidates) {
      // NEVER transmit the export password to `MountRelay`; only fetch public
      // `export_salt` + `relay_session_nonce` and authenticate end-to-end via PSK.
      const reply = await doFetch('/api/mounts/connect/' + encodeURIComponent(id), {
        method: 'POST',
        credentials: 'omit',
        headers: { ...credential(), 'Content-Type': 'application/json' },
        body: JSON.stringify({ write: writable, execute, transport: kind }),
      });
      const grant = await reply.json();
      if (!reply.ok) {
        if (grant.errno === 'EPROTONOSUPPORT' && kind !== candidates.at(-1)) continue;
        throw Object.assign(new Error(grant.error ?? grant.errno), { errno: grant.errno });
      }
      if (typeof grant.relay_session_nonce !== 'string' || !grant.relay_session_nonce
        || typeof grant.exporter_id !== 'string' || !grant.exporter_id
        || typeof grant.mounter_id !== 'string' || !grant.mounter_id) {
        throw frameError('EACCES');
      }
      if (grant.password_protected === true) {
        if (typeof grant.export_salt !== 'string' || !grant.export_salt) throw frameError('ESTALE');
        if (!password) throw frameError('EACCES');
        if (!cachedPsk || cachedSalt !== grant.export_salt) {
          cachedPsk?.fill(0);
          const pqc = await loadPqcTunnel(pqcOptions);
          let saltBytes;
          try { saltBytes = pqc.wasm_decode_base64url(grant.export_salt); }
          catch { throw frameError('ESTALE'); }
          if (saltBytes.byteLength !== EXPORT_SALT_BYTES) throw frameError('ESTALE');
          cachedPsk = pqc.wasm_derive_export_psk(password, saltBytes);
          cachedSalt = grant.export_salt;
        }
      } else if (password) {
        throw frameError('EACCES');
      }

      const port = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(frameError('ETIMEDOUT')), 15000);
        broker.addEventListener('message', ({ data }) => { clearTimeout(timer); resolve(data.port); }, { once: true });
        broker.start();
        broker.postMessage({ type: 'open', transport: kind });
      });
      const client = attachPortTransport(port, undefined, { onSasFingerprint });
      try {
        await client.connect({
          transport: kind,
          expires: grant.expires,
          url: `/api/mounts/channel/${id}/${grant.session}?ticket=${grant.ticket}`,
          exportId: id,
          sessionId: grant.session,
          relaySessionNonce: grant.relay_session_nonce,
          exporterId: grant.exporter_id,
          mounterId: grant.mounter_id,
          passwordProtected: Boolean(grant.password_protected),
          exportSalt: grant.export_salt ?? null,
          ...(cachedPsk ? { psk: cachedPsk } : {}),
          ...(identitySeed ? { identitySeed } : {}),
          ...(peerPublicKey ? { peerPublicKey } : {}),
          ...(peerKeyId ? { peerKeyId } : {}),
          ...(piggybackClientFinished !== undefined ? { piggybackClientFinished } : {}),
        });
        client.expires_at = grant.expires;
        broker.postMessage({ type: 'connected' });
        broker.close();
        return client;
      } catch (e) {
        client.close();
        if (kind === candidates.at(-1) || !['ENOTCONN', 'ETIMEDOUT', 'EPROTONOSUPPORT'].includes(e.errno)) throw e;
      }
    }
    throw frameError('ENOTCONN');
  } catch (e) {
    broker.postMessage({ type: 'close' });
    broker.close();
    throw e;
  } finally {
    if (cachedPsk) { cachedPsk.fill(0); cachedPsk = null; }
  }
}
