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
export const KEY_ID_BYTES = 48;
export const ML_DSA_87_PUBLIC_KEY_LEN = 2592;
export const KEY_ID_HEX_RE = /^[0-9a-f]{96}$/;

export const PSK_CTRL_PROOF = 0x50;
export const PSK_CTRL_ACK = 0x51;
export const PSK_CTRL_REJECT = 0x52;
export const PSK_CTRL_VERSION = 0x02;
export const PSK_PROOF_FRAME_BYTES = 50;
export const PSK_ACK_FRAME_BYTES = 50;
export const PSK_REJECT_FRAME_BYTES = 3;

const PSK_REJECT_EACCES = 0x01;
const PSK_REJECT_EAGAIN = 0x02;
const PSK_PROOF_DOMAIN = 'os.mount.psk-proof.v2';
const PSK_ACK_DOMAIN = 'os.mount.psk-ack.v2';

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
const RELAY_ID_BASE = 0x80000000;
const SAS_CONFIRM_TIMEOUT_MS = 120_000;
const SAFE_CLOSE_ERRNOS = new Set(['EACCES', 'EAGAIN', 'EPERM', 'ESTALE']);
const OWNER_REJECT_CLOSE_DELAY_MS = 50;
const EMPTY_U8 = new Uint8Array(0);

const safeCloseErrno = value => (typeof value === 'string' && SAFE_CLOSE_ERRNOS.has(value) ? value : 'ENODEV');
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

function constantTimeEqualBytes(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function formatKeyIdHex(bytes) {
  const view = toUint8Array(bytes);
  if (!view || view.byteLength !== KEY_ID_BYTES) throw frameError('EINVAL');
  let out = '';
  for (let i = 0; i < view.byteLength; i++) out += view[i].toString(16).padStart(2, '0');
  return out;
}

export function parseKeyId(value) {
  if (typeof value === 'string') {
    if (!KEY_ID_HEX_RE.test(value)) throw frameError('EINVAL');
    const out = new Uint8Array(KEY_ID_BYTES);
    for (let i = 0; i < KEY_ID_BYTES; i++) {
      out[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  const view = toUint8Array(value);
  if (!view || view.byteLength !== KEY_ID_BYTES) throw frameError('EINVAL');
  return view.slice();
}

export function formatShareAddress(id, exporterKeyIdHex = null) {
  if (typeof id !== 'string' || !id) throw frameError('EINVAL');
  if (exporterKeyIdHex === undefined || exporterKeyIdHex === null) return 'osfs:' + id;
  if (typeof exporterKeyIdHex !== 'string' || !KEY_ID_HEX_RE.test(exporterKeyIdHex)) {
    throw frameError('EINVAL');
  }
  return `osfs:${id}.${exporterKeyIdHex}`;
}

export function parseShareAddress(address) {
  if (typeof address !== 'string' || !address.startsWith('osfs:')) throw frameError('EINVAL');
  const raw = address.slice(5);
  if (!raw) throw frameError('EINVAL');
  const dot = raw.indexOf('.');
  if (dot === -1) return { id: raw, exporterKeyIdHex: null };
  const id = raw.slice(0, dot);
  const pin = raw.slice(dot + 1);
  if (!id || !KEY_ID_HEX_RE.test(pin)) throw frameError('EINVAL');
  return { id, exporterKeyIdHex: pin };
}

export function encodeCanonicalFields(fields) {
  const encoded = fields.map(field => {
    const view = toUint8Array(field);
    return view ? view : textEncoder.encode(String(field));
  });
  let total = 0;
  for (const part of encoded) total += 4 + part.byteLength;
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let at = 0;
  for (const part of encoded) {
    view.setUint32(at, part.byteLength, false);
    at += 4;
    out.set(part, at);
    at += part.byteLength;
  }
  return out;
}

function normalizeTrustedCloudUid(raw) {
  let num = raw;
  if (typeof raw === 'string' && /^(0|[1-9][0-9]*)$/.test(raw)) {
    num = Number(raw);
  }
  if (typeof num !== 'number' || !Number.isSafeInteger(num) || num < 0) {
    throw frameError('EACCES');
  }
  if (num < RELAY_ID_BASE) return num;
  if (num < RELAY_ID_BASE * 2) return num - RELAY_ID_BASE;
  throw frameError('EACCES');
}

function parseClientPinEntry(value, implicitUid = null) {
  if (value === undefined || value === null) return null;
  if (
    typeof value === 'string'
    || value instanceof Uint8Array
    || value instanceof ArrayBuffer
    || ArrayBuffer.isView(value)
  ) {
    return { keyId: parseKeyId(value), trustedUid: implicitUid };
  }
  if (typeof value === 'object' && !Array.isArray(value)) {
    const rawKey = value.keyIdHex ?? value.key_id_hex ?? value.keyId ?? value.key_id;
    if (rawKey === undefined || rawKey === null) throw frameError('EACCES');
    const keyId = parseKeyId(rawKey);
    const rawUid = value.uid ?? value.expectedPeerUid ?? value.expected_peer_uid;
    let trustedUid = implicitUid;
    if (rawUid !== undefined && rawUid !== null) {
      const explicitUid = normalizeTrustedCloudUid(rawUid);
      if (trustedUid !== null && trustedUid !== explicitUid) throw frameError('EACCES');
      trustedUid = explicitUid;
    }
    return { keyId, trustedUid };
  }
  throw frameError('EACCES');
}

function resolvePinnedIdentity(command, options, role) {
  const pkCandidates = [
    command.expectedPeerPublicKey,
    command.peerPublicKey,
    options.expectedPeerPublicKey,
    options.peerPublicKey,
  ];
  let resolvedPk = null;
  for (const candidate of pkCandidates) {
    if (candidate === undefined || candidate === null) continue;
    const view = toUint8Array(candidate);
    if (!view || view.byteLength !== ML_DSA_87_PUBLIC_KEY_LEN) throw frameError('EINVAL');
    const copy = view.slice();
    if (resolvedPk && !constantTimeEqualBytes(resolvedPk, copy)) throw frameError('EACCES');
    resolvedPk = copy;
  }

  const kidCandidates = [
    command.expectedPeerKeyId,
    command.peerKeyId,
    options.expectedPeerKeyId,
    options.peerKeyId,
  ];
  if (role === 'owner') {
    kidCandidates.push(command.expectedClientKeyId, options.expectedClientKeyId);
  }
  let resolvedKid = null;
  let resolvedPinnedUid = null;
  const mergeUid = rawUid => {
    if (rawUid === undefined || rawUid === null) return;
    const uid = normalizeTrustedCloudUid(rawUid);
    if (resolvedPinnedUid !== null && resolvedPinnedUid !== uid) throw frameError('EACCES');
    resolvedPinnedUid = uid;
  };
  if (role === 'owner') {
    mergeUid(command.expectedPinnedUid);
    mergeUid(options.expectedPinnedUid);
  }
  for (const candidate of kidCandidates) {
    if (candidate === undefined || candidate === null) continue;
    const parsed = role === 'owner'
      ? parseClientPinEntry(candidate, null)
      : { keyId: parseKeyId(candidate), trustedUid: null };
    if (resolvedKid && !constantTimeEqualBytes(resolvedKid, parsed.keyId)) throw frameError('EACCES');
    resolvedKid = parsed.keyId;
    if (role === 'owner' && parsed.trustedUid !== null) {
      mergeUid(parsed.trustedUid);
    }
  }
  return { peerPublicKey: resolvedPk, peerKeyId: resolvedKid, pinnedUid: resolvedPinnedUid };
}

export function parseMounterEndpointId(mounterId) {
  if (typeof mounterId !== 'string') return null;
  const match = /^mounter:(0|[1-9][0-9]*):([^:]*)$/.exec(mounterId);
  if (!match) return null;
  const uid = Number(match[1]);
  if (!Number.isSafeInteger(uid) || uid < 0 || uid >= RELAY_ID_BASE) return null;
  return { uid, principalId: match[2] };
}

function extractOptionalUsername(obj) {
  if (!obj || typeof obj !== 'object') return null;
  const raw = obj.username !== undefined ? obj.username : obj.user;
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== 'string' || !raw || raw.length > 128) throw frameError('EACCES');
  if (obj.username !== undefined && obj.user !== undefined && obj.username !== obj.user) {
    throw frameError('EACCES');
  }
  return raw;
}

export function resolveAnnouncedClientPrincipal(info) {
  if (!info || typeof info !== 'object') throw frameError('EACCES');
  const parsed = parseMounterEndpointId(info.mounterId);
  if (!parsed) throw frameError('EACCES');
  const hasPeerIdentity = info.peerIdentity !== undefined && info.peerIdentity !== null;
  const hasIdentity = info.identity !== undefined && info.identity !== null;
  if (!hasPeerIdentity && !hasIdentity) throw frameError('EACCES');
  if (hasPeerIdentity) {
    const uid = info.peerIdentity?.uid;
    if (!Number.isSafeInteger(uid) || uid !== parsed.uid) throw frameError('EACCES');
  }
  if (hasIdentity) {
    const id = info.identity?.id;
    if (!Number.isSafeInteger(id) || id !== parsed.uid) throw frameError('EACCES');
    if (info.identity.principal_id !== undefined && info.identity.principal_id !== null) {
      if (typeof info.identity.principal_id !== 'string' || info.identity.principal_id !== parsed.principalId) {
        throw frameError('EACCES');
      }
    }
  }
  const peerUser = hasPeerIdentity ? extractOptionalUsername(info.peerIdentity) : null;
  const identUser = hasIdentity ? extractOptionalUsername(info.identity) : null;
  if (peerUser !== null && identUser !== null && peerUser !== identUser) {
    throw frameError('EACCES');
  }
  return {
    uid: parsed.uid,
    relayUid: RELAY_ID_BASE + parsed.uid,
    principalId: parsed.principalId || null,
    user: peerUser ?? identUser ?? null,
    mounterId: info.mounterId,
  };
}

export function validateAdmittedClaimPrincipal(claim, expected) {
  if (!claim || typeof claim !== 'object' || !expected || typeof expected !== 'object') {
    throw frameError('EACCES');
  }
  if (expected.authMode !== 'pinned' && expected.authMode !== 'sas') {
    throw frameError('EACCES');
  }
  if (typeof expected.peerKeyIdHex !== 'string' || !KEY_ID_HEX_RE.test(expected.peerKeyIdHex)) {
    throw frameError('EACCES');
  }
  const parsedMounter = parseMounterEndpointId(expected.mounterId);
  if (!parsedMounter || !Number.isSafeInteger(expected.uid) || parsedMounter.uid !== expected.uid) {
    throw frameError('EACCES');
  }
  if (claim.export_id !== expected.exportId
    || claim.session !== expected.session
    || claim.transport !== expected.transport
    || claim.password_auth !== expected.passwordProtected) {
    throw frameError('EACCES');
  }
  const claimUid = claim.peer_identity?.uid;
  if (!Number.isSafeInteger(claimUid) || claimUid < 0 || claimUid >= RELAY_ID_BASE || claimUid !== expected.uid) {
    throw frameError('EACCES');
  }
  if (expected.authMode === 'pinned') {
    if (!Number.isSafeInteger(expected.pinnedUid) || expected.pinnedUid !== claimUid) {
      throw frameError('EACCES');
    }
  }
  if (expected.authMode === 'sas') {
    if (expected.sasConfirmedUid !== claimUid
      || typeof expected.sasFingerprint !== 'string'
      || !expected.sasFingerprint) {
      throw frameError('EACCES');
    }
  }
  const claimUser = extractOptionalUsername(claim.peer_identity);
  if (claimUser !== null && claimUser !== expected.user) {
    throw frameError('EACCES');
  }
  if (claim.mounter_id !== undefined && claim.mounter_id !== expected.mounterId) {
    throw frameError('EACCES');
  }
}

function lookupClientPinInTable(table, info) {
  if (!table) return null;
  const peerUid = info.peerIdentity?.uid;
  const identUid = info.identity?.id;
  if (peerUid !== undefined && identUid !== undefined && peerUid !== identUid) {
    throw frameError('EACCES');
  }
  const uid = peerUid ?? identUid;
  const parsedMounter = parseMounterEndpointId(info.mounterId);
  if (parsedMounter && uid !== undefined && parsedMounter.uid !== uid) {
    throw frameError('EACCES');
  }
  const peerUser = extractOptionalUsername(info.peerIdentity);
  const identUser = extractOptionalUsername(info.identity);
  if (peerUser !== null && identUser !== null && peerUser !== identUser) {
    throw frameError('EACCES');
  }
  const user = peerUser ?? identUser;
  // Only canonical numeric UID / `mounter:<uid>:<principal>` table keys carry an
  // implicit trusted UID binding. Username keys MUST NEVER produce a trusted UID
  // unless the pin entry itself explicitly supplies `{ uid, keyIdHex }`.
  const candidates = [];
  if (parsedMounter && typeof info.mounterId === 'string' && info.mounterId) {
    candidates.push({ key: info.mounterId, implicitUid: parsedMounter.uid });
  }
  if (Number.isSafeInteger(uid) && uid >= 0 && uid < RELAY_ID_BASE) {
    candidates.push({ key: String(uid), implicitUid: uid });
    candidates.push({ key: String(RELAY_ID_BASE + uid), implicitUid: uid });
  }
  if (typeof user === 'string' && user) {
    candidates.push({ key: user, implicitUid: null });
  }
  let resolvedKeyId = null;
  let resolvedUid = null;
  for (const { key, implicitUid } of candidates) {
    let val;
    if (table instanceof Map) {
      if (!table.has(key)) continue;
      val = table.get(key);
    } else if (typeof table === 'object' && Object.hasOwn(table, key)) {
      val = table[key];
    } else {
      continue;
    }
    if (val === undefined || val === null) continue;
    const entry = parseClientPinEntry(val, implicitUid);
    if (!entry) continue;
    if (resolvedKeyId && !constantTimeEqualBytes(resolvedKeyId, entry.keyId)) throw frameError('EACCES');
    resolvedKeyId = entry.keyId;
    if (entry.trustedUid !== null) {
      if (resolvedUid !== null && resolvedUid !== entry.trustedUid) throw frameError('EACCES');
      resolvedUid = entry.trustedUid;
    }
  }
  if (!resolvedKeyId) return null;
  if (resolvedUid !== null && Number.isSafeInteger(uid) && resolvedUid !== uid) {
    throw frameError('EACCES');
  }
  return { keyId: resolvedKeyId, trustedUid: resolvedUid };
}

function resolveExpectedClientPin(source, info) {
  if (!source) return null;
  const announcedUid = info?.peerIdentity?.uid ?? info?.identity?.id;
  let resolvedKeyId = null;
  let resolvedUid = null;
  const mergeEntry = entry => {
    if (!entry) return;
    if (resolvedKeyId && !constantTimeEqualBytes(resolvedKeyId, entry.keyId)) throw frameError('EACCES');
    resolvedKeyId = entry.keyId;
    if (entry.trustedUid !== null) {
      if (resolvedUid !== null && resolvedUid !== entry.trustedUid) throw frameError('EACCES');
      resolvedUid = entry.trustedUid;
    }
  };
  if (typeof source.getExpectedClientKeyId === 'function') {
    mergeEntry(parseClientPinEntry(source.getExpectedClientKeyId(info), null));
  }
  mergeEntry(lookupClientPinInTable(source.expectedClientKeyIds, info));
  mergeEntry(parseClientPinEntry(source.expectedClientKeyId, null));
  if (!resolvedKeyId) return null;
  if (resolvedUid !== null && Number.isSafeInteger(announcedUid) && resolvedUid !== announcedUid) {
    throw frameError('EACCES');
  }
  return { keyId: resolvedKeyId, trustedUid: resolvedUid };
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

function dispatchMountSasDismiss(detail, eventName = 'os:mount-sas-dismiss') {
  if (typeof globalThis.dispatchEvent === 'function' && typeof globalThis.CustomEvent === 'function') {
    try { globalThis.dispatchEvent(new globalThis.CustomEvent(eventName, { detail })); } catch {}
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
  let passwordProtected = undefined, exportSalt = null, exportSaltBytes = null;
  let usePasswordAuth = false;
  let pskBytes = null, rawPassword = '';
  let pendingPskHmacKey = null, pendingPskAckInput = null;
  let suppliedIdentitySeed = null, peerPublicKey = null, peerKeyId = null, pinnedUid = null;
  let includeLocalPk = options.includeLocalPk;
  let piggybackClientFinished = Boolean(options.piggybackClientFinished);
  let deferAccept = false, accepted = true;
  let hasPortConfirmSas = false;
  let sasRequestSeq = 0;
  let pendingSasDecision = null;
  let activeSasDismissDetail = null;
  let sasEmitted = false;
  let pqcMod = null;
  let requirePeerPrincipal = Boolean(options.requirePeerPrincipal);
  let peerUid = null, peerRelayUid = null, peerUser = null, peerPrincipalId = null;
  let authMode = null, sasConfirmedUid = null;
  let peerNoticeSent = false;
  let peerSocketClosed = false;
  let pendingCloseHandles = null;

  let tunnelState = 'idle'; // idle | connecting | handshaking-init | await-server-hello | await-client-hello | await-client-finished | await-sas-confirm | await-psk-proof | await-psk-ack | established
  let handshakeStarted = false;
  let handshakeLaunched = false;
  let pskAttempted = false;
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
    if (exportSaltBytes) { exportSaltBytes.fill(0); exportSaltBytes = null; }
    rawPassword = '';
    pendingPskHmacKey = null;
    pendingPskAckInput = null;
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

  const flushPendingSocketClose = () => {
    if (!pendingCloseHandles) return;
    const { timer, ws, dc, pc, reason, useReason } = pendingCloseHandles;
    pendingCloseHandles = null;
    if (timer !== null) clearTimeout(timer);
    try {
      if (ws && (ws.readyState === undefined || ws.readyState < 2)) {
        if (useReason) ws.close(1000, reason);
        else ws.close();
      }
    } catch {}
    try { dc?.close(); } catch {}
    try { pc?.close(); } catch {}
  };

  const close = errno => {
    if (closed) return;
    const reason = errno ?? 'ENODEV';
    const isOwnerReject = role === 'owner' && SAFE_CLOSE_ERRNOS.has(reason);
    const shouldDelayClose = isOwnerReject && (peerNoticeSent || typeof options.onOwnerReject === 'function');
    tell({ type: 'closed', errno: reason, handshakeStarted, pskAttempted });
    closed = true;
    clearTimeout(readyTimer);
    clearTimeout(leaseTimer);
    resolveCarrierReady?.();
    resolveCarrierReady = null;
    if (pendingSasDecision) {
      const { resolve } = pendingSasDecision;
      pendingSasDecision = null;
      try { resolve(false); } catch {}
    }
    if (activeSasDismissDetail) {
      const dismissDetail = activeSasDismissDetail;
      activeSasDismissDetail = null;
      dispatchMountSasDismiss(dismissDetail);
    } else if (sasEmitted && exportId && role) {
      dispatchMountSasDismiss({ shareId: exportId, sessionId, role }, 'os:mount-sas-banner-dismiss');
    }
    wirePartial = EMPTY_U8;
    pendingWireBytes = 0;
    deferredInbound.length = 0;
    deferredInboundBytes = 0;
    pendingAfterRekey.length = 0;
    pendingAfterRekeyBytes = 0;
    wipeSecrets();
    freeWasmHandles();
    const ws = socket, dc = data, pc = peer;
    socket = null; data = null; peer = null;
    if (ws) { ws.onmessage = ws.onerror = ws.onclose = null; }
    if (dc) { dc.onopen = dc.onmessage = dc.onerror = dc.onclose = null; }
    if (shouldDelayClose) {
      if (typeof options.onOwnerReject === 'function') {
        const notify = options.onOwnerReject;
        queueMicrotask(() => { try { notify(reason); } catch {} });
      }
      const wsOpen = ws && (ws.readyState === undefined || ws.readyState < 2);
      if (wsOpen || dc || pc) {
        const timer = setTimeout(flushPendingSocketClose, OWNER_REJECT_CLOSE_DELAY_MS);
        timer?.unref?.();
        pendingCloseHandles = { timer, ws, dc, pc, reason, useReason: true };
      }
    } else {
      try {
        if (isOwnerReject) {
          ws?.close(1000, reason);
        } else {
          ws?.close();
        }
      } catch {}
      try { dc?.close(); } catch {}
      try { pc?.close(); } catch {}
    }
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

  let sasBannerDismissed = false;
  const deliverInboundPlaintext = plaintext => {
    if (closed) return;
    if (role === 'target' && sasEmitted && !sasBannerDismissed) {
      sasBannerDismissed = true;
      dispatchMountSasDismiss({ shareId: exportId, sessionId, role }, 'os:mount-sas-banner-dismiss');
    }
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
      const parsedMounter = parseMounterEndpointId(nextMounter);
      if (peerUid !== null) {
        if (!parsedMounter || parsedMounter.uid !== peerUid) throw frameError('EACCES');
        if (peerPrincipalId !== null && parsedMounter.principalId !== peerPrincipalId) throw frameError('EACCES');
      } else if (role === 'owner' && requirePeerPrincipal) {
        throw frameError('EACCES');
      } else if (role === 'owner' && parsedMounter) {
        peerUid = parsedMounter.uid;
        peerRelayUid = RELAY_ID_BASE + parsedMounter.uid;
        peerPrincipalId = parsedMounter.principalId || null;
      }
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
    pqcMod = pqc;
    const prologue = pqc.wasm_build_prologue('shared-mount', exportId, nonceBytes, mounterId, exporterId);

    // Export passwords / Argon2id PSKs are NEVER mixed into the `pqc-tunnel`
    // handshake (`ServerHello` carries zero password-derived bits). Validate
    // presence and salt shape here; derive lazily ONLY after peer identity is
    // pinned or explicitly SAS-confirmed, then authenticate inside the tunnel.
    if (pskBytes) {
      if (passwordProtected === false) throw frameError('EACCES');
      if (pskBytes.byteLength !== EXPORT_PSK_BYTES) throw frameError('EACCES');
      usePasswordAuth = true;
    } else if (rawPassword) {
      if (passwordProtected === false || !exportSalt) throw frameError('EACCES');
      let saltBytes;
      try {
        saltBytes = pqc.wasm_decode_base64url(exportSalt);
      } catch {
        throw frameError('EACCES');
      }
      if (saltBytes.byteLength !== EXPORT_SALT_BYTES) throw frameError('EACCES');
      exportSaltBytes = saltBytes.slice();
      usePasswordAuth = true;
    } else if (passwordProtected === true) {
      throw frameError('EACCES');
    } else {
      usePasswordAuth = false;
    }

    let seedArg;
    if (suppliedIdentitySeed) {
      if (suppliedIdentitySeed.byteLength !== IDENTITY_SEED_BYTES) {
        throw frameError('EINVAL');
      }
      seedArg = suppliedIdentitySeed.slice();
      suppliedIdentitySeed.fill(0);
      suppliedIdentitySeed = null;
    } else if (typeof options.getIdentitySeed === 'function') {
      seedArg = options.getIdentitySeed(pqc);
      if (!(seedArg instanceof Uint8Array) || seedArg.byteLength !== IDENTITY_SEED_BYTES) {
        throw frameError('EINVAL');
      }
    } else {
      const kp = pqc.wasm_generate_identity_keypair();
      seedArg = kp.seed;
    }

    const peerPkArg = peerPublicKey ? peerPublicKey.slice() : null;
    const peerKidArg = peerKeyId ? peerKeyId.slice() : null;
    const sendLocalPk = includeLocalPk !== undefined ? Boolean(includeLocalPk) : true;
    return { pqc, prologue, seedArg, peerPkArg, peerKidArg, sendLocalPk };
  };

  const startSasConfirmation = detail => {
    const localConfirm = options.onConfirmSas ?? options.confirmSas;
    if (typeof localConfirm === 'function') {
      return Promise.resolve().then(() => localConfirm(detail)).then(ok => ok === true, () => false);
    }
    if (hasPortConfirmSas) {
      const requestId = ++sasRequestSeq;
      const decision = new Promise(resolve => {
        pendingSasDecision = { requestId, resolve };
      });
      tell({ type: 'confirm-sas', requestId, ...detail });
      return decision.then(ok => ok === true, () => false).finally(() => {
        if (pendingSasDecision?.requestId === requestId) pendingSasDecision = null;
      });
    }
    let defaultSuppressed = false;
    if (typeof globalThis.dispatchEvent === 'function' && typeof globalThis.CustomEvent === 'function') {
      let claimed = false;
      let responsePromise = null;
      let activeEvent = null;
      const eventDetail = {
        ...detail,
        get claimed() { return claimed; },
        respond(value) {
          if (claimed) return;
          claimed = true;
          try { activeEvent?.preventDefault?.(); } catch {}
          responsePromise = Promise.resolve(value);
        },
      };
      try {
        activeEvent = new globalThis.CustomEvent('os:mount-sas-confirm', { detail: eventDetail, cancelable: true });
        globalThis.dispatchEvent(activeEvent);
      } catch {
        return null;
      }
      if (claimed && responsePromise) {
        return responsePromise.then(ok => ok === true, () => false);
      }
      if (activeEvent.defaultPrevented) {
        defaultSuppressed = true;
      }
      if (!defaultSuppressed && typeof options.defaultConfirmSas === 'function') {
        const defaultResult = options.defaultConfirmSas(detail);
        if (defaultResult === null || defaultResult === undefined) return null;
        return Promise.resolve(defaultResult).then(ok => ok === true, () => false);
      }
      if (!defaultSuppressed) {
        try {
          activeEvent = new globalThis.CustomEvent('os:mount-sas-confirm-default', { detail: eventDetail, cancelable: true });
          globalThis.dispatchEvent(activeEvent);
        } catch {
          return null;
        }
        if (claimed && responsePromise) {
          return responsePromise.then(ok => ok === true, () => false);
        }
      }
      return null;
    }
    if (typeof options.defaultConfirmSas === 'function') {
      const defaultResult = options.defaultConfirmSas(detail);
      if (defaultResult === null || defaultResult === undefined) return null;
      return Promise.resolve(defaultResult).then(ok => ok === true, () => false);
    }
    return null;
  };

  const sendOwnerClosedNotice = errno => {
    if (role !== 'owner' || !session || session.is_established() !== true) return;
    if (usePasswordAuth) {
      sendPskReject(errno);
    } else {
      try {
        const closedFrame = new Uint8Array(encodeFrame({ type: 'closed', errno }));
        sendRawWire(wrapWireFrame(session.seal(closedFrame)), frameRoute);
        peerNoticeSent = true;
      } catch {}
    }
  };

  const emitSasOnce = () => {
    if (sasEmitted || typeof sasFingerprint !== 'string' || !sasFingerprint || !KEY_ID_HEX_RE.test(peerKeyIdHex)) {
      return;
    }
    sasEmitted = true;
    const detail = { shareId: exportId, sessionId, role, sasFingerprint, peerKeyIdHex };
    dispatchMountSas(detail, onSasFingerprint);
    tell({ type: 'sas', ...detail });
  };

  const ensurePeerAuthenticated = async (activeSession, beforeAwaitSas = null) => {
    if (!activeSession || activeSession.is_established() !== true) {
      throw frameError('EACCES');
    }
    sasFingerprint = activeSession.sas_fingerprint();
    peerKeyIdHex = activeSession.peer_key_id_hex();
    if (typeof sasFingerprint !== 'string' || !sasFingerprint || !KEY_ID_HEX_RE.test(peerKeyIdHex)) {
      throw frameError('EACCES');
    }
    if (role === 'owner' && requirePeerPrincipal) {
      const parsedMounter = parseMounterEndpointId(mounterId);
      if (!Number.isSafeInteger(peerUid) || !parsedMounter || parsedMounter.uid !== peerUid) {
        sendOwnerClosedNotice('EACCES');
        throw frameError('EACCES');
      }
    }
    const actualKidBytes = parseKeyId(peerKeyIdHex);
    if (peerPublicKey || peerKeyId) {
      if (peerKeyId && !constantTimeEqualBytes(actualKidBytes, peerKeyId)) {
        sendOwnerClosedNotice('EACCES');
        throw frameError('EACCES');
      }
      if (peerPublicKey) {
        const expectedPkKid = new Uint8Array(await crypto.subtle.digest('SHA-384', peerPublicKey));
        if (closed) return false;
        if (!constantTimeEqualBytes(actualKidBytes, expectedPkKid)) {
          sendOwnerClosedNotice('EACCES');
          throw frameError('EACCES');
        }
      }
      if (role === 'owner' && requirePeerPrincipal) {
        // B1: Under relay principal binding, a key-only or username-only pin WITHOUT
        // an explicitly bound trusted numeric UID MUST NOT auto-authorize a relay-announced
        // UID as `pinned`. Fall through to explicit SAS confirmation displaying `peerUid`!
        if (pinnedUid !== null) {
          if (pinnedUid !== peerUid) {
            sendOwnerClosedNotice('EACCES');
            throw frameError('EACCES');
          }
          authMode = 'pinned';
          sasConfirmedUid = null;
          emitSasOnce();
          if (typeof beforeAwaitSas === 'function') beforeAwaitSas();
          return true;
        }
      } else {
        authMode = 'pinned';
        sasConfirmedUid = null;
        // New High 1: publish SAS immediately after ServerHello verification (BEFORE
        // deriving/sending PSK_PROOF or awaiting PSK_ACK) so password-protected peers
        // can compare SAS out-of-band before the owner releases PSK_ACK!
        emitSasOnce();
        if (typeof beforeAwaitSas === 'function') beforeAwaitSas();
        return true;
      }
    }
    // Unpinned peer identity (or owner key-only pin without a trusted UID binding):
    // MUST obtain explicit out-of-band SAS confirmation before emitting `ready`,
    // deriving/sending PSK_PROOF, calling `/admit`, or unlocking any filesystem traffic.
    // Fail closed (`EACCES`) BEFORE sending `ClientFinished` when no SAS confirmer exists.
    if (peerSocketClosed) {
      throw frameError('ENODEV');
    }
    tunnelState = 'await-sas-confirm';
    const sasDetail = {
      shareId: exportId,
      sessionId,
      role,
      sasFingerprint,
      peerKeyIdHex,
      ...(role === 'owner' ? {
        peerUid,
        relayUid: peerRelayUid,
        mounterId,
        ...(peerUser ? { peerUser } : {}),
        ...(peerPrincipalId ? { peerPrincipalId } : {}),
      } : {}),
    };
    const pendingConfirm = startSasConfirmation(sasDetail);
    if (!pendingConfirm) {
      sendOwnerClosedNotice('EACCES');
      throw frameError('EACCES');
    }
    activeSasDismissDetail = { shareId: exportId, sessionId, role };
    clearTimeout(readyTimer);
    readyTimer = setTimeout(
      () => close('ETIMEDOUT'),
      Math.max(1000, Math.min(SAS_CONFIRM_TIMEOUT_MS, expires - Date.now())),
    );
    if (typeof beforeAwaitSas === 'function') beforeAwaitSas();
    let confirmed = false;
    try {
      confirmed = await pendingConfirm;
    } finally {
      activeSasDismissDetail = null;
    }
    if (closed) return false;
    if (confirmed !== true) {
      sendOwnerClosedNotice('EACCES');
      throw frameError('EACCES');
    }
    clearTimeout(readyTimer);
    readyTimer = setTimeout(() => close('ETIMEDOUT'), 15000);
    authMode = 'sas';
    sasConfirmedUid = role === 'owner' ? peerUid : null;
    emitSasOnce();
    return true;
  };

  const buildPskInputs = () => ({
    proofInput: encodeCanonicalFields([
      PSK_PROOF_DOMAIN, exportId, relaySessionNonce, mounterId, exporterId, sasFingerprint,
    ]),
    ackInput: encodeCanonicalFields([
      PSK_ACK_DOMAIN, exportId, relaySessionNonce, mounterId, exporterId, sasFingerprint,
    ]),
  });

  const importPskHmacKey = async () => {
    let rawKey = null;
    try {
      if (pskBytes) {
        rawKey = pskBytes;
        pskBytes = null;
      } else if (rawPassword) {
        if (!pqcMod || !exportSaltBytes || exportSaltBytes.byteLength !== EXPORT_SALT_BYTES) {
          throw frameError('EACCES');
        }
        const pw = rawPassword;
        rawPassword = '';
        const salt = exportSaltBytes;
        exportSaltBytes = null;
        try {
          rawKey = pqcMod.wasm_derive_export_psk(pw, salt);
        } finally {
          salt.fill(0);
        }
      } else {
        throw frameError('EACCES');
      }
      if (!(rawKey instanceof Uint8Array) || rawKey.byteLength !== EXPORT_PSK_BYTES) {
        throw frameError('EACCES');
      }
      return await crypto.subtle.importKey(
        'raw',
        rawKey,
        { name: 'HMAC', hash: 'SHA-384' },
        false,
        ['sign', 'verify'],
      );
    } catch (err) {
      throw err?.errno ? err : frameError('EACCES');
    } finally {
      if (rawKey instanceof Uint8Array) rawKey.fill(0);
    }
  };

  const sendPskReject = errno => {
    if (closed || !session || session.is_established() !== true) return;
    try {
      const code = errno === 'EAGAIN' ? PSK_REJECT_EAGAIN : PSK_REJECT_EACCES;
      const rejectFrame = new Uint8Array([PSK_CTRL_REJECT, PSK_CTRL_VERSION, code]);
      sendRawWire(wrapWireFrame(session.seal(rejectFrame)), frameRoute);
      peerNoticeSent = true;
    } catch {}
  };

  const verifyOwnerPskProof = async (plaintext, rateToken) => {
    const pt = toUint8Array(plaintext);
    if (!pt || pt.byteLength !== PSK_PROOF_FRAME_BYTES
      || pt[0] !== PSK_CTRL_PROOF || pt[1] !== PSK_CTRL_VERSION) {
      sendPskReject('EACCES');
      close('EACCES');
      return;
    }
    let hmacKey = null;
    try {
      hmacKey = await importPskHmacKey();
      if (closed) return;
      const { proofInput, ackInput } = buildPskInputs();
      const valid = await crypto.subtle.verify('HMAC', hmacKey, pt.subarray(2), proofInput);
      if (closed) return;
      if (valid !== true) {
        sendPskReject('EACCES');
        close('EACCES');
        return;
      }
      if (options.pskRateLimiter && rateToken) {
        options.pskRateLimiter.refund(rateToken);
      }
      const ackMac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, ackInput));
      if (closed) return;
      const ackFrame = new Uint8Array(PSK_ACK_FRAME_BYTES);
      ackFrame[0] = PSK_CTRL_ACK;
      ackFrame[1] = PSK_CTRL_VERSION;
      ackFrame.set(ackMac, 2);
      sendRawWire(wrapWireFrame(session.seal(ackFrame)), frameRoute);
    } finally {
      hmacKey = null;
    }
    finalizeEstablished();
  };

  const finalizeEstablished = () => {
    if (closed || !session || session.is_established() !== true) {
      throw frameError('EACCES');
    }
    sendEpoch = session.send_epoch();
    recvEpoch = session.recv_epoch();
    sentInEpoch = 0;
    tunnelState = 'established';
    clearTimeout(readyTimer);
    emitSasOnce();
    tell({
      type: 'ready',
      mode: frameRoute,
      shareId: exportId,
      role,
      sasFingerprint,
      peerKeyIdHex,
      authMode,
      ...(role === 'owner' ? {
        peerUid,
        relayUid: peerRelayUid,
        mounterId,
        peerUser,
        peerPrincipalId,
        pinnedUid: authMode === 'pinned' ? pinnedUid : null,
        sasConfirmedUid,
      } : {}),
    });
    tell({ type: 'transport', mode: frameRoute });
  };

  const beginInitiatorHandshake = async () => {
    if (closed || tunnelState !== 'handshaking-init') return;
    const params = await loadCryptoAndParams();
    if (!params || closed) {
      params?.seedArg?.fill(0);
      return;
    }
    const { pqc, prologue, seedArg, peerPkArg, peerKidArg, sendLocalPk } = params;
    try {
      initiator = new pqc.WasmTunnelInitiator(
        seedArg,
        prologue,
        'stream',
        peerPkArg,
        peerKidArg,
        sendLocalPk,
        null,
      );
    } catch {
      throw frameError('EACCES');
    } finally {
      seedArg.fill(0);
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
        return;
      }
      const { pqc, prologue, seedArg, peerPkArg, peerKidArg, sendLocalPk } = params;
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
          null,
          msg,
          nonceCache,
        );
      } catch {
        throw frameError('EACCES');
      } finally {
        seedArg.fill(0);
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
      session = nextSession;
      const peerPinned = Boolean(peerPublicKey || peerKeyId);
      const sendClientFinishedIfStandalone = () => {
        if (piggybackClientFinished && peerPinned && !usePasswordAuth) {
          pendingPiggyback = true;
          return;
        }
        // Only send standalone 49-byte ClientFinished once pinned OR a real SAS
        // confirmer has claimed the request (so an unpinned responder verifies
        // ClientFinished and computes the matching SAS without deadlock, while
        // an unpinned mounter with no confirmer fails closed without admitting).
        const cf = session.take_client_finished();
        if (!cf || cf.byteLength !== CLIENT_FINISHED_BYTES) {
          throw frameError('EACCES');
        }
        sendRawWire(wrapWireFrame(cf), frameRoute);
      };
      if (!(await ensurePeerAuthenticated(session, sendClientFinishedIfStandalone))) return;
      if (usePasswordAuth) {
        // Exporter's identity is now verified (pinned or SAS-confirmed); safely
        // derive Argon2id PSK and send encrypted PSK_PROOF inside the tunnel.
        const hmacKey = await importPskHmacKey();
        if (closed) return;
        const { proofInput, ackInput } = buildPskInputs();
        const proofMac = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, proofInput));
        if (closed) return;
        const proofFrame = new Uint8Array(PSK_PROOF_FRAME_BYTES);
        proofFrame[0] = PSK_CTRL_PROOF;
        proofFrame[1] = PSK_CTRL_VERSION;
        proofFrame.set(proofMac, 2);
        pendingPskHmacKey = hmacKey;
        pendingPskAckInput = ackInput;
        tunnelState = 'await-psk-ack';
        sendRawWire(wrapWireFrame(session.seal(proofFrame)), frameRoute);
        return;
      }
      finalizeEstablished();
      return;
    }

    if (tunnelState === 'await-psk-ack') {
      if (!session || session.is_established() !== true || !pendingPskHmacKey || !pendingPskAckInput) {
        close('EACCES');
        return;
      }
      if (msgType !== FRAME_DATA
        || (msg.byteLength !== pqcOverhead + PSK_ACK_FRAME_BYTES && msg.byteLength !== pqcOverhead + PSK_REJECT_FRAME_BYTES)) {
        close('EACCES');
        return;
      }
      let opened;
      try {
        opened = session.open(msg);
      } catch {
        throw frameError('EACCES');
      }
      if (opened.kind !== 'data') {
        close('EACCES');
        return;
      }
      const pt = toUint8Array(opened.plaintext);
      const hmacKey = pendingPskHmacKey;
      const ackInput = pendingPskAckInput;
      pendingPskHmacKey = null;
      pendingPskAckInput = null;
      if (pt && pt.byteLength === PSK_REJECT_FRAME_BYTES
        && pt[0] === PSK_CTRL_REJECT && pt[1] === PSK_CTRL_VERSION) {
        close(pt[2] === PSK_REJECT_EAGAIN ? 'EAGAIN' : 'EACCES');
        return;
      }
      if (!pt || pt.byteLength !== PSK_ACK_FRAME_BYTES
        || pt[0] !== PSK_CTRL_ACK || pt[1] !== PSK_CTRL_VERSION) {
        close('EACCES');
        return;
      }
      const valid = await crypto.subtle.verify('HMAC', hmacKey, pt.subarray(2), ackInput);
      if (closed) return;
      if (valid !== true) {
        close('EACCES');
        return;
      }
      finalizeEstablished();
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
      session = nextSession;
      if (!(await ensurePeerAuthenticated(session))) return;
      if (usePasswordAuth) {
        tunnelState = 'await-psk-proof';
        if (firstPlaintext !== null && firstPlaintext.byteLength > 0) {
          pskAttempted = true;
          tell({ type: 'psk-attempted' });
          const rateToken = options.pskRateLimiter
            ? options.pskRateLimiter.reserve(mounterId || sessionId || 'peer')
            : undefined;
          if (options.pskRateLimiter && !rateToken) {
            sendPskReject('EAGAIN');
            close('EAGAIN');
            return;
          }
          await verifyOwnerPskProof(firstPlaintext, rateToken);
        }
        return;
      }
      finalizeEstablished();
      if (firstPlaintext !== null && firstPlaintext.byteLength > 0) {
        deliverInboundPlaintext(firstPlaintext);
      }
      return;
    }

    if (tunnelState === 'await-psk-proof') {
      if (!session || session.is_established() !== true) {
        close('EACCES');
        return;
      }
      pskAttempted = true;
      tell({ type: 'psk-attempted' });
      const rateToken = options.pskRateLimiter
        ? options.pskRateLimiter.reserve(mounterId || sessionId || 'peer')
        : undefined;
      if (options.pskRateLimiter && !rateToken) {
        sendPskReject('EAGAIN');
        close('EAGAIN');
        return;
      }
      if (msgType !== FRAME_DATA || msg.byteLength !== pqcOverhead + PSK_PROOF_FRAME_BYTES) {
        sendPskReject('EACCES');
        close('EACCES');
        return;
      }
      let opened;
      try {
        opened = session.open(msg);
      } catch {
        sendPskReject('EACCES');
        close('EACCES');
        return;
      }
      if (opened.kind !== 'data') {
        sendPskReject('EACCES');
        close('EACCES');
        return;
      }
      await verifyOwnerPskProof(opened.plaintext, rateToken);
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

  const closeAfterPendingInbound = errno => {
    if (closed) return;
    const reason = errno ?? 'ENODEV';
    // Always chain `ENODEV` onto `tunnelChain` (except while waiting on user SAS
    // input or initial carrier readiness) because `handleTunnelMessage` decrements
    // `pendingWireBytes` before async completion; otherwise an immediate WS close
    // with an empty reason can race past an already-received encrypted `closedFrame`.
    if (reason === 'ENODEV' && tunnelState !== 'await-sas-confirm' && tunnelState !== 'connecting') {
      peerSocketClosed = true;
      tunnelChain = tunnelChain.then(() => close('ENODEV'));
      return;
    }
    close(reason);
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
    dc.onclose = () => { if (dc.everOpened) closeAfterPendingInbound('ENODEV'); };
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
    if (command.type === 'close') {
      if (command.notifyPeer === true && !closed && tunnelState === 'established'
        && session?.is_established() && SAFE_CLOSE_ERRNOS.has(command.errno)) {
        try {
          const closedFrame = new Uint8Array(encodeFrame({ type: 'closed', errno: command.errno }));
          sendRawWire(wrapWireFrame(session.seal(closedFrame)), frameRoute);
          peerNoticeSent = true;
        } catch {}
      }
      close(command.errno ?? 'ENODEV');
      return;
    }
    if (command.type === 'sas-decision' && !closed) {
      if (pendingSasDecision && command.requestId === pendingSasDecision.requestId) {
        const { resolve } = pendingSasDecision;
        pendingSasDecision = null;
        resolve(command.confirmed === true);
      }
      return;
    }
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
        if (command.requirePeerPrincipal === true) requirePeerPrincipal = true;
        if (role === 'owner') {
          const optPrincipal = options.expectedPeerPrincipal;
          if (optPrincipal) {
            if (!Number.isSafeInteger(optPrincipal.uid) || optPrincipal.uid < 0 || optPrincipal.uid >= RELAY_ID_BASE) {
              throw frameError('EACCES');
            }
            peerUid = optPrincipal.uid;
            peerRelayUid = RELAY_ID_BASE + optPrincipal.uid;
            peerUser = optPrincipal.user ?? null;
            peerPrincipalId = optPrincipal.principalId ?? null;
            if (typeof optPrincipal.mounterId === 'string' && optPrincipal.mounterId) {
              mounterId = optPrincipal.mounterId;
            }
          }
          if (command.expectedPeerUid !== undefined && command.expectedPeerUid !== null) {
            if (!Number.isSafeInteger(command.expectedPeerUid) || command.expectedPeerUid < 0 || command.expectedPeerUid >= RELAY_ID_BASE) {
              throw frameError('EACCES');
            }
            if (peerUid !== null && peerUid !== command.expectedPeerUid) throw frameError('EACCES');
            peerUid = command.expectedPeerUid;
            peerRelayUid = RELAY_ID_BASE + command.expectedPeerUid;
          }
          if (command.expectedPeerUser !== undefined && command.expectedPeerUser !== null) {
            if (typeof command.expectedPeerUser !== 'string' || !command.expectedPeerUser || command.expectedPeerUser.length > 128) {
              throw frameError('EACCES');
            }
            if (peerUser !== null && peerUser !== command.expectedPeerUser) throw frameError('EACCES');
            peerUser = command.expectedPeerUser;
          }
          if (command.expectedPeerPrincipalId !== undefined && command.expectedPeerPrincipalId !== null) {
            if (typeof command.expectedPeerPrincipalId !== 'string') throw frameError('EACCES');
            if (peerPrincipalId !== null && peerPrincipalId !== command.expectedPeerPrincipalId) throw frameError('EACCES');
            peerPrincipalId = command.expectedPeerPrincipalId || null;
          }
          if (requirePeerPrincipal && peerUid === null) throw frameError('EACCES');
        }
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
        const pinned = resolvePinnedIdentity(command, options, role);
        peerPublicKey = pinned.peerPublicKey;
        peerKeyId = pinned.peerKeyId;
        pinnedUid = pinned.pinnedUid;
        if (role === 'owner' && pinnedUid !== null && peerUid !== null && pinnedUid !== peerUid) {
          throw frameError('EACCES');
        }
        hasPortConfirmSas = Boolean(command.hasPortConfirmSas);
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
            closeAfterPendingInbound(message.errno);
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
      socket.onclose = event => closeAfterPendingInbound(safeCloseErrno(event?.reason));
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
    close: () => {
      if (closed) { flushPendingSocketClose(); return; }
      close('ENODEV');
    },
    rekey: () => triggerRekey(),
    get sasFingerprint() { return sasFingerprint; },
    get peerKeyIdHex() { return peerKeyIdHex; },
    get authMode() { return authMode; },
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
  const {
    expectedClientKeyId: _ignoredClientKeyId,
    expectedClientKeyIds: _ignoredClientKeyIds,
    expectedPinnedUid: _ignoredPinnedUid,
    getExpectedClientKeyId: _ignoredClientKeyFn,
    identitySeed: _ignoredSeed,
    ...transportBaseOptions
  } = options;
  const channel = new MessageChannel(), port = channel.port1, clients = new Map(), rejectedSessions = new Set();
  const WsCtor = options.WebSocket ?? globalThis.WebSocket;
  let socket, closed = false, timer, listenExportId = '';
  const sendReject = (session, errno) => {
    if (!session || rejectedSessions.has(session)) return;
    const reason = safeCloseErrno(errno);
    const wsOpen = (options.WebSocket ?? globalThis.WebSocket)?.OPEN ?? 1;
    if (socket?.readyState === wsOpen) {
      rejectedSessions.add(session);
      try {
        socket.send(JSON.stringify({ type: 'reject', session, errno: reason }));
      } catch {}
    }
  };
  let sharedIdentitySeed = null;
  let sharedKeyIdHex = null;
  let sharedNonceCache = null;

  const getIdentitySeed = pqc => {
    if (options.identitySeed != null) {
      const view = toUint8Array(options.identitySeed);
      if (!view || view.byteLength !== IDENTITY_SEED_BYTES) throw frameError('EINVAL');
      if (!sharedKeyIdHex) {
        const info = pqc.wasm_identity_from_seed(view.slice());
        sharedKeyIdHex = info.key_id_hex;
      }
      return view.slice();
    }
    if (!sharedIdentitySeed) {
      const kp = pqc.wasm_generate_identity_keypair();
      sharedIdentitySeed = kp.seed;
      sharedKeyIdHex = kp.key_id_hex;
    }
    return sharedIdentitySeed.slice();
  };

  const loadKeyIdHex = async () => {
    if (closed) throw frameError('ENODEV');
    if (sharedKeyIdHex) return sharedKeyIdHex;
    const pqc = await loadPqcTunnel(options.pqcOptions);
    if (closed) throw frameError('ENODEV');
    const seed = getIdentitySeed(pqc);
    seed.fill(0);
    if (!KEY_ID_HEX_RE.test(sharedKeyIdHex ?? '')) throw frameError('EIO');
    return sharedKeyIdHex;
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
    rejectedSessions.clear();
    if (sharedIdentitySeed) { sharedIdentitySeed.fill(0); sharedIdentitySeed = null; }
    sharedKeyIdHex = null;
    if (sharedNonceCache) { try { sharedNonceCache.free(); } catch {} sharedNonceCache = null; }
    try { port.close(); } catch {}
  };

  port.onmessage = ({ data }) => {
    if (data.type === 'close') { close('ENODEV'); return; }
    if (data.type === 'identity') {
      void loadKeyIdHex().then(
        keyIdHex => { if (!closed) port.postMessage({ type: 'identity', keyIdHex }); },
        err => { if (!closed) port.postMessage({ type: 'identity-error', errno: err?.errno ?? 'EIO' }); },
      );
      return;
    }
    if (data.type === 'reject') {
      sendReject(data.session, data.errno);
      return;
    }
    if (data.type !== 'listen' || socket || closed) return;
    const baseOrigin = options.origin ?? globalThis.location?.origin;
    const baseHref = options.origin ?? globalThis.location?.href;
    if (!baseOrigin || !baseHref) { close('EACCES'); return; }
    const url = new URL(data.url, baseHref);
    if (url.origin !== baseOrigin || !url.pathname.startsWith('/api/mounts/listen/')) { close('EACCES'); return; }
    listenExportId = url.pathname.slice('/api/mounts/listen/'.length).split('/')[0] || '';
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
          let announcedPrincipal = null;
          let resolvedClientPin = null;
          const clientInfo = {
            exportId: listenExportId,
            session: message.session,
            peerIdentity: message.peer_identity,
            identity: message.identity,
            mounterId: message.mounter_id,
          };
          try {
            announcedPrincipal = resolveAnnouncedClientPrincipal(clientInfo);
            resolvedClientPin = resolveExpectedClientPin(options, clientInfo);
          } catch {
            sendReject(message.session, 'EACCES');
            return;
          }
          const transport = mountTransport({
            ...transportBaseOptions,
            ...(resolvedClientPin ? { expectedClientKeyId: resolvedClientPin.keyId } : {}),
            ...(resolvedClientPin?.trustedUid != null ? { expectedPinnedUid: resolvedClientPin.trustedUid } : {}),
            expectedPeerPrincipal: announcedPrincipal,
            requirePeerPrincipal: true,
            onOwnerReject: errno => sendReject(message.session, errno),
            getIdentitySeed,
            getNonceCache,
          });
          clients.set(message.session, transport);
          port.postMessage({ ...message, port: transport.port }, [transport.port]);
        } else if (message.type === 'disconnected') {
          clients.get(message.session)?.close();
          clients.delete(message.session);
          rejectedSessions.delete(message.session);
          port.postMessage(message);
        }
      } catch { close('EIO'); }
    };
    socket.onerror = () => close('ENODEV');
    socket.onclose = () => close('ENODEV');
  };
  port.start();
  return {
    port: channel.port2,
    close: () => close('ENODEV'),
    get keyIdHex() { return sharedKeyIdHex; },
    getKeyIdHex: loadKeyIdHex,
  };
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
  let sasFingerprint = null, peerKeyIdHex = null, sasNotified = false;
  let sendEpoch = 0, recvEpoch = 0;
  let activeConfirmSas = typeof (options.onConfirmSas ?? options.confirmSas) === 'function'
    ? (options.onConfirmSas ?? options.confirmSas)
    : null;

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
      if (data.type === 'handshake-started' || data.type === 'psk-attempted') return;
      if (data.type === 'sas') {
        sasFingerprint = data.sasFingerprint ?? sasFingerprint;
        peerKeyIdHex = data.peerKeyIdHex ?? peerKeyIdHex;
        if (!sasNotified && sasFingerprint && typeof options.onSasFingerprint === 'function') {
          sasNotified = true;
          try {
            options.onSasFingerprint({
              shareId: data.shareId ?? null,
              role: data.role ?? 'target',
              sasFingerprint,
              peerKeyIdHex,
            });
          } catch {}
        }
        return;
      }
      if (data.type === 'confirm-sas') {
        const fn = activeConfirmSas;
        if (typeof fn !== 'function') {
          port.postMessage({ type: 'sas-decision', requestId: data.requestId, confirmed: false });
          return;
        }
        void Promise.resolve().then(() => fn({
          shareId: data.shareId ?? null,
          sessionId: data.sessionId ?? null,
          role: data.role ?? 'target',
          sasFingerprint: data.sasFingerprint,
          peerKeyIdHex: data.peerKeyIdHex,
        })).then(
          ok => { if (!terminal) port.postMessage({ type: 'sas-decision', requestId: data.requestId, confirmed: ok === true }); },
          () => { if (!terminal) port.postMessage({ type: 'sas-decision', requestId: data.requestId, confirmed: false }); },
        );
        return;
      }
      if (data.type === 'ready') {
        mode = data.mode;
        sasFingerprint = data.sasFingerprint ?? null;
        peerKeyIdHex = data.peerKeyIdHex ?? null;
        if (!sasNotified && sasFingerprint && typeof options.onSasFingerprint === 'function') {
          sasNotified = true;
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
      const {
        onConfirmSas: argOnConfirmSas,
        confirmSas: argConfirmSas,
        onSasFingerprint: _argOnSas,
        ...restArgs
      } = args;
      const confirmFn = argOnConfirmSas ?? argConfirmSas ?? options.onConfirmSas ?? options.confirmSas;
      activeConfirmSas = typeof confirmFn === 'function' ? confirmFn : null;
      return new Promise((resolve, reject) => {
        handshake = { resolve, reject };
        const payload = {
          ...restArgs,
          type: 'connect',
          role: restArgs.role ?? 'target',
          hasPortConfirmSas: Boolean(activeConfirmSas),
        };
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

export function createPskRateLimiter({
  windowMs = PSK_RATE_LIMIT_WINDOW_MS,
  maxPerPeer = PSK_RATE_LIMIT_PER_USER,
  maxTotal = PSK_RATE_LIMIT_TOTAL,
  nowFn = () => Date.now(),
} = {}) {
  const state = { nextToken: 0, totalAttempts: [], byUser: new Map() };
  const prune = now => {
    state.totalAttempts = state.totalAttempts.filter(entry => now - entry.ts < windowMs);
    for (const [uid, list] of state.byUser) {
      const kept = list.filter(entry => now - entry.ts < windowMs);
      if (kept.length) state.byUser.set(uid, kept);
      else state.byUser.delete(uid);
    }
  };
  return {
    reserve(peerKey) {
      const key = String(peerKey ?? '');
      const now = nowFn();
      prune(now);
      const userList = state.byUser.get(key) ?? [];
      if (state.totalAttempts.length >= maxTotal || userList.length >= maxPerPeer) {
        return null;
      }
      const token = { id: ++state.nextToken, ts: now, peerKey: key };
      state.totalAttempts.push(token);
      userList.push(token);
      state.byUser.set(key, userList);
      return token;
    },
    refund(token) {
      if (!token) return;
      state.totalAttempts = state.totalAttempts.filter(entry => entry.id !== token.id);
      const userList = state.byUser.get(token.peerKey);
      if (!userList) return;
      const kept = userList.filter(entry => entry.id !== token.id);
      if (kept.length) state.byUser.set(token.peerKey, kept);
      else state.byUser.delete(token.peerKey);
    },
  };
}

function queryListenerIdentity(port) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      port.onmessage = null;
      reject(frameError('ETIMEDOUT'));
    }, 15000);
    port.onmessage = ({ data }) => {
      if (data?.type === 'identity') {
        clearTimeout(timer);
        port.onmessage = null;
        if (typeof data.keyIdHex !== 'string' || !KEY_ID_HEX_RE.test(data.keyIdHex)) {
          reject(frameError('EIO'));
          return;
        }
        resolve(data.keyIdHex);
      } else if (data?.type === 'identity-error' || data?.type === 'closed') {
        clearTimeout(timer);
        port.onmessage = null;
        reject(frameError(data.errno ?? 'EIO'));
      }
    };
    port.start();
    port.postMessage({ type: 'identity' });
  });
}

// Construct in the trusted worker with the listener port obtained from the
// publisher. CLI publications use a window listener supplied by the same host.
export function exportRelayAdapter(listenerFor, attachClient, options = {}) {
  const listeners = new Map();
  const exportSecrets = new Map();
  const verifiedSessions = new Map();
  const clearVerifiedForExport = id => {
    const prefix = `${id}:`;
    for (const key of verifiedSessions.keys()) {
      if (key.startsWith(prefix)) verifiedSessions.delete(key);
    }
  };
  const clearSecret = id => {
    const entry = exportSecrets.get(id);
    if (entry?.psk) entry.psk.fill(0);
    exportSecrets.delete(id);
    clearVerifiedForExport(id);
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
    if (args.op === 'admit') {
      const sessionKey = `${args.id}:${args.session}`;
      const expected = verifiedSessions.get(sessionKey);
      if (!expected) throw frameError('EACCES');
      verifiedSessions.delete(sessionKey);
      const claim = await exportRelayRpc(args, credential(), options);
      validateAdmittedClaimPrincipal(claim, expected);
      return claim;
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

    // Obtain the listener's ML-DSA-87 SHA-384 `exporter_key_id` (96 lowercase hex)
    // so share links/grants embed an out-of-band pin relative to the relay, and
    // derive the Argon2id export PSK strictly locally (only public `export_salt`,
    // `password_protected`, and `exporter_key_id` metadata are sent on publish).
    let exporterKeyId;
    let secretState;
    let registration;
    try {
      exporterKeyId = await queryListenerIdentity(port);
      if (password.length > 0) {
        const pqc = await loadPqcTunnel(options.pqcOptions);
        const saltBytes = crypto.getRandomValues(new Uint8Array(EXPORT_SALT_BYTES));
        const exportSalt = pqc.wasm_encode_base64url(saltBytes);
        const psk = pqc.wasm_derive_export_psk(password, saltBytes);
        secretState = {
          passwordProtected: true,
          exportSalt,
          exporterKeyId,
          psk,
          rateLimiter: createPskRateLimiter(),
        };
        registration = {
          ...rest,
          password_protected: true,
          export_salt: exportSalt,
          exporter_key_id: exporterKeyId,
        };
      } else {
        secretState = {
          passwordProtected: false,
          exportSalt: null,
          exporterKeyId,
          psk: null,
          rateLimiter: null,
        };
        registration = {
          ...rest,
          password_protected: false,
          exporter_key_id: exporterKeyId,
        };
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
            let announcedPrincipal = null;
            let expectedClientPin = null;
            const clientInfo = {
              exportId: args.id,
              session: data.session,
              peerIdentity: data.peer_identity,
              identity: data.identity,
              mounterId: data.mounter_id,
            };
            try {
              announcedPrincipal = resolveAnnouncedClientPrincipal(clientInfo);
              expectedClientPin = resolveExpectedClientPin(options, clientInfo);
            } catch {
              port.postMessage({ type: 'reject', session: data.session, errno: 'EACCES' });
              channel.postMessage({ type: 'close', errno: 'EACCES' });
              channel.close();
              return;
            }
            let attemptToken = null;
            if (isPw) {
              // Enforce strict online PSK rate limit (5/min per peer, 32/min total)
              // before comparing any PSK_PROOF.
              const peerKey = announcedPrincipal.mounterId;
              attemptToken = currentSecret.rateLimiter.reserve(peerKey);
              if (!attemptToken) {
                port.postMessage({ type: 'reject', session: data.session, errno: 'EAGAIN' });
                channel.postMessage({ type: 'close', errno: 'EAGAIN' });
                channel.close();
                return;
              }
            }
            const confirmSasFn = options.onConfirmSas ?? options.confirmSas ?? listener.onConfirmSas;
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
              mounterId: announcedPrincipal.mounterId,
              expectedPeerUid: announcedPrincipal.uid,
              expectedPeerUser: announcedPrincipal.user,
              expectedPeerPrincipalId: announcedPrincipal.principalId,
              requirePeerPrincipal: true,
              passwordProtected: isPw,
              exportSalt: currentSecret.exportSalt ?? null,
              deferAccept: true,
              hasPortConfirmSas: typeof confirmSasFn === 'function',
              ...(expectedClientPin ? { expectedClientKeyId: expectedClientPin.keyId } : {}),
              ...(expectedClientPin?.trustedUid != null ? { expectedPinnedUid: expectedClientPin.trustedUid } : {}),
            };

            // Unified deferred `/admit` for BOTH ACL-only and password-protected
            // exports: NEVER call `attachClient` / redeem `/admit` until
            // `ClientFinished` verifies (`is_established() === true`), peer identity
            // passes pin or explicit SAS confirmation, and (if `isPw`) in-tunnel
            // `PSK_PROOF` verifies in constant time!
            let pskAttempted = false;
            let established = false;
            let portSasConfirmedUid = null;
            let ownerSasNotified = false;
            let activeSasAbort = null;
            const sessionKey = `${args.id}:${data.session}`;
            const waitReady = new Promise((resReady, rejReady) => {
              channel.onmessage = ({ data: msg }) => {
                if (msg.type === 'handshake-started') return;
                if (msg.type === 'psk-attempted') { pskAttempted = true; return; }
                if (msg.type === 'sas') {
                  if (!ownerSasNotified && typeof options.onSasFingerprint === 'function' && msg.sasFingerprint) {
                    ownerSasNotified = true;
                    try {
                      options.onSasFingerprint({
                        shareId: args.id,
                        session: data.session,
                        role: 'owner',
                        sasFingerprint: msg.sasFingerprint,
                        peerKeyIdHex: msg.peerKeyIdHex,
                      });
                    } catch {}
                  }
                  return;
                }
                if (msg.type === 'confirm-sas') {
                  if (typeof confirmSasFn !== 'function'
                    || (msg.peerUid !== undefined && msg.peerUid !== announcedPrincipal.uid)
                    || (msg.mounterId !== undefined && msg.mounterId !== announcedPrincipal.mounterId)) {
                    try { channel.postMessage({ type: 'sas-decision', requestId: msg.requestId, confirmed: false }); } catch {}
                    return;
                  }
                  const sasPromptDetail = {
                    shareId: msg.shareId ?? args.id,
                    sessionId: msg.sessionId ?? data.session,
                    role: msg.role ?? 'owner',
                    sasFingerprint: msg.sasFingerprint,
                    peerKeyIdHex: msg.peerKeyIdHex,
                    peerUid: announcedPrincipal.uid,
                    relayUid: announcedPrincipal.relayUid,
                    mounterId: announcedPrincipal.mounterId,
                    ...(announcedPrincipal.user ? { peerUser: announcedPrincipal.user } : {}),
                    ...(announcedPrincipal.principalId ? { peerPrincipalId: announcedPrincipal.principalId } : {}),
                  };
                  const controller = new AbortController();
                  activeSasAbort = controller;
                  void Promise.resolve().then(() => confirmSasFn(sasPromptDetail, { signal: controller.signal })).then(
                    ok => {
                      if (activeSasAbort === controller) activeSasAbort = null;
                      const approved = ok === true && !controller.signal.aborted;
                      if (approved) portSasConfirmedUid = announcedPrincipal.uid;
                      try { channel.postMessage({ type: 'sas-decision', requestId: msg.requestId, confirmed: approved }); } catch {}
                    },
                    () => {
                      if (activeSasAbort === controller) activeSasAbort = null;
                      try { channel.postMessage({ type: 'sas-decision', requestId: msg.requestId, confirmed: false }); } catch {}
                    },
                  );
                  return;
                }
                if (msg.type === 'ready') {
                  activeSasAbort = null;
                  established = true;
                  channel.onmessage = null;
                  resReady(msg);
                } else if (msg.type === 'closed') {
                  if (activeSasAbort) { activeSasAbort.abort(); activeSasAbort = null; }
                  if (msg.pskAttempted) pskAttempted = true;
                  channel.onmessage = null;
                  rejReady(frameError(msg.errno ?? 'EACCES'));
                }
              };
              channel.start();
              if (isPw) {
                const pskCopy = currentSecret.psk.slice();
                channel.postMessage({ ...baseConnect, psk: pskCopy }, [pskCopy.buffer]);
              } else {
                channel.postMessage(baseConnect);
              }
            });
            void waitReady.then(async readyMsg => {
              if (isPw && attemptToken) currentSecret.rateLimiter.refund(attemptToken);
              const mode = readyMsg.authMode;
              if ((mode !== 'pinned' && mode !== 'sas')
                || typeof readyMsg.peerKeyIdHex !== 'string'
                || !KEY_ID_HEX_RE.test(readyMsg.peerKeyIdHex)
                || readyMsg.peerUid !== announcedPrincipal.uid
                || readyMsg.mounterId !== announcedPrincipal.mounterId) {
                throw frameError('EACCES');
              }
              if (expectedClientPin) {
                if (!constantTimeEqualBytes(parseKeyId(readyMsg.peerKeyIdHex), expectedClientPin.keyId)) {
                  throw frameError('EACCES');
                }
                if (expectedClientPin.trustedUid !== null) {
                  if (mode !== 'pinned' || readyMsg.pinnedUid !== expectedClientPin.trustedUid) {
                    throw frameError('EACCES');
                  }
                }
              }
              let resolvedPinnedUid = null;
              let confirmedUid = null;
              let authorizedUid = null;
              if (mode === 'pinned') {
                // B1: Require an explicitly bound trusted UID from the pin configuration
                // (never adopt an unpinned relay-announced UID from a bare key-only pin).
                if (!Number.isSafeInteger(readyMsg.pinnedUid)
                  || readyMsg.pinnedUid < 0
                  || readyMsg.pinnedUid >= RELAY_ID_BASE
                  || readyMsg.pinnedUid !== announcedPrincipal.uid) {
                  throw frameError('EACCES');
                }
                if (expectedClientPin?.trustedUid != null && readyMsg.pinnedUid !== expectedClientPin.trustedUid) {
                  throw frameError('EACCES');
                }
                resolvedPinnedUid = expectedClientPin?.trustedUid ?? readyMsg.pinnedUid;
                authorizedUid = resolvedPinnedUid;
              } else if (mode === 'sas') {
                if (typeof readyMsg.sasFingerprint !== 'string' || !readyMsg.sasFingerprint
                  || readyMsg.sasConfirmedUid !== announcedPrincipal.uid) {
                  throw frameError('EACCES');
                }
                if (typeof confirmSasFn === 'function' && portSasConfirmedUid !== announcedPrincipal.uid) {
                  throw frameError('EACCES');
                }
                confirmedUid = readyMsg.sasConfirmedUid;
                authorizedUid = confirmedUid;
              }
              if (!ownerSasNotified && typeof options.onSasFingerprint === 'function' && readyMsg.sasFingerprint) {
                ownerSasNotified = true;
                try {
                  options.onSasFingerprint({
                    shareId: args.id,
                    session: data.session,
                    role: 'owner',
                    sasFingerprint: readyMsg.sasFingerprint,
                    peerKeyIdHex: readyMsg.peerKeyIdHex,
                  });
                } catch {}
              }
              verifiedSessions.set(sessionKey, {
                exportId: args.id,
                session: data.session,
                transport: kind,
                passwordProtected: isPw,
                uid: authorizedUid,
                relayUid: RELAY_ID_BASE + authorizedUid,
                user: announcedPrincipal.user,
                principalId: announcedPrincipal.principalId,
                mounterId: announcedPrincipal.mounterId,
                peerKeyIdHex: readyMsg.peerKeyIdHex,
                authMode: mode,
                pinnedUid: resolvedPinnedUid,
                sasFingerprint: readyMsg.sasFingerprint ?? null,
                sasConfirmedUid: confirmedUid,
              });
              try {
                await attachClient({
                  publisherSession: listener.session,
                  export_id: args.id,
                  session: data.session,
                  ticket: data.admission,
                  transport: kind,
                  port: channel,
                  expected_peer_uid: authorizedUid,
                  expected_mounter_id: announcedPrincipal.mounterId,
                  ...(announcedPrincipal.user ? { expected_peer_user: announcedPrincipal.user } : {}),
                  peer_key_id_hex: readyMsg.peerKeyIdHex,
                  auth_mode: mode,
                  ...(mode === 'pinned' ? { pinned_uid: resolvedPinnedUid } : {}),
                  ...(mode === 'sas' ? {
                    sas_fingerprint: readyMsg.sasFingerprint,
                    sas_confirmed_uid: confirmedUid,
                  } : {}),
                });
              } finally {
                verifiedSessions.delete(sessionKey);
              }
              try { channel.postMessage({ type: 'accept' }); } catch {}
            }).catch(error => {
              verifiedSessions.delete(sessionKey);
              if (isPw && attemptToken && !established && !pskAttempted) {
                currentSecret.rateLimiter.refund(attemptToken);
              }
              const errno = SAFE_CLOSE_ERRNOS.has(error?.errno) ? error.errno : 'ENODEV';
              if (activeSasAbort) { activeSasAbort.abort(); activeSasAbort = null; }
              try { channel.postMessage({ type: 'close', errno, notifyPeer: established }); } catch {}
              if (established) {
                queueMicrotask(() => {
                  try { port.postMessage({ type: 'reject', session: data.session, errno }); } catch {}
                });
              } else {
                try { port.postMessage({ type: 'reject', session: data.session, errno }); } catch {}
              }
              try { channel.close(); } catch {}
            });
          }
        };
        port.start();
        port.postMessage({ type: 'listen', expires: grant.expires, url: `/api/mounts/listen/${args.id}?ticket=${grant.ticket}` });
      });
      return {
        id: grant.id,
        uid: grant.uid,
        exporter_key_id: exporterKeyId,
        address: formatShareAddress(grant.id, exporterKeyId),
      };
    } catch (e) {
      listeners.delete(args.id);
      clearSecret(args.id);
      port.postMessage({ type: 'close' });
      port.close();
      await exportRelayRpc({ op: 'revoke', id: args.id }, credential(), options);
      throw e;
    }
  };
  rpc.exporterKeyId = id => exportSecrets.get(id)?.exporterKeyId ?? null;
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
    expectedPeerPublicKey,
    peerPublicKey,
    expectedPeerKeyId,
    peerKeyId,
    expectedLocalUid,
    localUid,
    onConfirmSas,
    confirmSas,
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
  const confirmSasFn = onConfirmSas ?? confirmSas;
  try {
    const callerPin = resolvePinnedIdentity(
      { expectedPeerPublicKey, peerPublicKey, expectedPeerKeyId, peerKeyId },
      {},
      'target',
    );
    const callerLocalUid = (expectedLocalUid ?? localUid) !== undefined && (expectedLocalUid ?? localUid) !== null
      ? normalizeTrustedCloudUid(expectedLocalUid ?? localUid)
      : null;
    for (const kind of candidates) {
      // NEVER transmit the export password to `MountRelay`; only fetch public
      // `export_salt` + `relay_session_nonce` and authenticate end-to-end INSIDE
      // the server-authenticated `pqc-tunnel` (zero offline verifier).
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
      // B1: Never accept an arbitrary relay-mislabeled `mounter_id` from `/connect`.
      // Always validate canonical `mounter:<uid>:<principal>` format, consistency with
      // `grant.uid`, and (when the caller supplies its authenticated local cloud UID)
      // exact equality with the local account UID before signing `ClientHello`.
      const parsedGrantMounter = parseMounterEndpointId(grant.mounter_id);
      if (!parsedGrantMounter) throw frameError('EACCES');
      if (grant.uid !== undefined && grant.uid !== null) {
        if (!Number.isSafeInteger(grant.uid) || grant.uid !== parsedGrantMounter.uid) {
          throw frameError('EACCES');
        }
      }
      if (callerLocalUid !== null && parsedGrantMounter.uid !== callerLocalUid) {
        throw frameError('EACCES');
      }
      // NEVER trust a relay-supplied `exporter_key_id` as a pin! If the relay
      // sends one anyway and it disagrees with the caller's out-of-band pin,
      // fail closed immediately.
      if (grant.exporter_key_id !== undefined && grant.exporter_key_id !== null && callerPin.peerKeyId) {
        let relayKid;
        try { relayKid = parseKeyId(grant.exporter_key_id); } catch { throw frameError('EACCES'); }
        if (!constantTimeEqualBytes(relayKid, callerPin.peerKeyId)) throw frameError('EACCES');
      }
      if (grant.password_protected === true) {
        if (typeof grant.export_salt !== 'string' || !grant.export_salt) throw frameError('ESTALE');
        if (!password) throw frameError('EACCES');
        // Validate canonical 32-byte base64url salt shape here, but defer the
        // 64 MiB Argon2id derivation until `mountTransport` has verified the
        // exporter's pinned ML-DSA-87 key (or explicit SAS confirmation!).
        const pqc = await loadPqcTunnel(pqcOptions);
        let saltBytes;
        try { saltBytes = pqc.wasm_decode_base64url(grant.export_salt); }
        catch { throw frameError('ESTALE'); }
        if (saltBytes.byteLength !== EXPORT_SALT_BYTES) throw frameError('ESTALE');
      } else if (password) {
        throw frameError('EACCES');
      }

      const port = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(frameError('ETIMEDOUT')), 15000);
        broker.addEventListener('message', ({ data }) => { clearTimeout(timer); resolve(data.port); }, { once: true });
        broker.start();
        broker.postMessage({ type: 'open', transport: kind });
      });
      const client = attachPortTransport(port, undefined, {
        onSasFingerprint,
        ...(typeof confirmSasFn === 'function' ? { onConfirmSas: confirmSasFn } : {}),
      });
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
          ...(password ? { password } : {}),
          ...(identitySeed ? { identitySeed } : {}),
          ...(callerPin.peerPublicKey ? { expectedPeerPublicKey: callerPin.peerPublicKey } : {}),
          ...(callerPin.peerKeyId ? { expectedPeerKeyId: callerPin.peerKeyId } : {}),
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
  }
}
