// Lazy-loaded browser L3 overlay Pure-PQC (CNSA 2.0) datagram transport (`Phase 10b #87`, Wave D).
//
// NEVER imported at boot (zero `/api/overlay/*`, WASM, or WebRTC calls on default page load).
// Loaded strictly on first `ioctl(/dev/net/tun, TUNSETIFF, ...)`.
//
// Layered end-to-end encrypted datagram transport (`pqc-tunnel` Datagram mode:
// ML-KEM-1024 + ML-DSA-87 + HKDF-SHA-384 + AES-256-GCM; 256-packet sliding replay window;
// 2-epoch PCS rekey receive window; canonical `[0x02][src_id_len][src_id][dst_id_len][dst_id][ct]`):
//   1. Window-brokered WebRTC unordered DataChannel (`ordered: false, maxRetransmits: 0`,
//      `new RTCPeerConnection({ iceServers: [] })`) signaled strictly intra-tenant via `OverlayRelay`.
//   2. Opportunistic `WebTransport` datagrams when `typeof WebTransport === 'function'` and
//      `reply.webtransport_url` is advertised on HTTPS/HTTP3.
//   3. Authenticated `OverlayRelay` WebSocket (`/api/overlay/attach` -> `/api/overlay/connect?ticket=...`,
//      `binaryType = 'arraybuffer'`, `[0x02]` encrypted envelopes + JSON control/signaling `<= 32 KiB`).
//
// Legacy plaintext `[0x01]` binary frames are strictly rejected (zero backwards compatibility).

import { loadPqcTunnel } from '../pqc-tunnel-client.js';

export const FRAME_L3_PACKET_LEGACY = 0x01;
export const FRAME_PQC_DATAGRAM = 0x02;
export const OVERLAY_PROLOGUE_CHANNEL_KIND = 'overlay';
export const OVERLAY_PQC_FRAME_OVERHEAD = 29;
export const OVERLAY_ENDPOINT_ID_MAX_LEN = 128;
export const OVERLAY_PQC_ENVELOPE_HEADER_BUDGET =
  1 + 1 + OVERLAY_ENDPOINT_ID_MAX_LEN + 1 + OVERLAY_ENDPOINT_ID_MAX_LEN; // 259 B
export const OVERLAY_PQC_MTU_OVERHEAD =
  OVERLAY_PQC_ENVELOPE_HEADER_BUDGET + OVERLAY_PQC_FRAME_OVERHEAD; // 288 B
export const OVERLAY_MAX_PQC_DATAGRAM_BYTES = 2048;
export const OVERLAY_OUTER_WIRE_MAX_BYTES = OVERLAY_MAX_PQC_DATAGRAM_BYTES;
export const OVERLAY_SIGNAL_MAX_BYTES = 32 * 1024;
export const OVERLAY_MAX_PEER_CIDRS = 16;
export const ML_DSA_87_PUBLIC_KEY_LEN = 2592;
export const TUN_MIN_MTU = 1280;
export const TUN_DEFAULT_MTU = 1420;
export const TUN_MAX_MTU = 1500;
export const OVERLAY_MIN_OUTER_WIRE_MTU = TUN_MIN_MTU + OVERLAY_PQC_MTU_OVERHEAD; // 1568 B

const PQC_MSG_CLIENT_FINISHED = 0x03;
const PQC_FRAME_REKEY_INIT = 0x11;
const PQC_FRAME_REKEY_RESP = 0x12;
const MAX_WS_BUFFERED_BYTES = 1024 * 1024; // 1 MiB backpressure threshold
const MAX_PENDING_TX_PER_PEER = 16;
const MAX_PENDING_CONTROL_ENVELOPES = 64;
const MAX_REKEY_RETRANSMITS = 8;
const DEFAULT_REKEY_RETRY_BASE_MS = 250;
const MAX_REKEY_RETRY_MS = 4000;
const MAX_SIGNAL_QUEUE_LEN = 256;
const MAX_RECENT_SIGNALS = 64;
const RECENT_SIGNAL_TTL_MS = 5000;
const MAX_SIGNAL_RETRIES = 6;
const DEFAULT_SIGNAL_RETRY_BASE_MS = 150;
const MAX_SIGNAL_RETRY_MS = 4000;
const DEFAULT_SIGNAL_PACE_BURST = 8;
const DEFAULT_SIGNAL_PACE_DELAY_MS = 25;
const NONCE_REPLAY_CACHE_CAPACITY = 4096;
const HEX96_RE = /^[0-9a-fA-F]{96}$/;
const ENVELOPE_ID_RE = /^[A-Za-z0-9._:@-]{1,128}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

const byEndpoint = new Map();
const byTunId = new Map();
const pendingDetaches = new Set();

let hostCtx = {
  kernel: null,
  wake: () => {},
  openWebRtcBroker: null,
  pqcOptions: null,
  fetchFn: null,
  WebSocketCtor: null,
  WebTransportCtor: null,
  rekeyRetryBaseMs: DEFAULT_REKEY_RETRY_BASE_MS,
  signalRetryBaseMs: DEFAULT_SIGNAL_RETRY_BASE_MS,
  signalPaceBurst: DEFAULT_SIGNAL_PACE_BURST,
  signalPaceDelayMs: DEFAULT_SIGNAL_PACE_DELAY_MS,
  maxSignalQueueLen: MAX_SIGNAL_QUEUE_LEN,
};

export function configureOverlayTransport({
  kernel,
  wake,
  openWebRtcBroker,
  pqcOptions,
  fetchFn,
  WebSocketCtor,
  WebTransportCtor,
  rekeyRetryBaseMs,
  signalRetryBaseMs,
  signalPaceBurst,
  signalPaceDelayMs,
  maxSignalQueueLen,
}) {
  hostCtx = {
    kernel,
    wake: typeof wake === 'function' ? wake : () => {},
    openWebRtcBroker: typeof openWebRtcBroker === 'function' ? openWebRtcBroker : null,
    pqcOptions: pqcOptions || null,
    fetchFn: typeof fetchFn === 'function' ? fetchFn : null,
    WebSocketCtor: typeof WebSocketCtor === 'function' ? WebSocketCtor : null,
    WebTransportCtor: typeof WebTransportCtor === 'function' ? WebTransportCtor : null,
    rekeyRetryBaseMs:
      Number.isFinite(rekeyRetryBaseMs) && rekeyRetryBaseMs > 0
        ? Math.trunc(rekeyRetryBaseMs)
        : DEFAULT_REKEY_RETRY_BASE_MS,
    signalRetryBaseMs:
      Number.isFinite(signalRetryBaseMs) && signalRetryBaseMs > 0
        ? Math.trunc(signalRetryBaseMs)
        : DEFAULT_SIGNAL_RETRY_BASE_MS,
    signalPaceBurst:
      Number.isFinite(signalPaceBurst) && signalPaceBurst > 0
        ? Math.trunc(signalPaceBurst)
        : DEFAULT_SIGNAL_PACE_BURST,
    signalPaceDelayMs:
      Number.isFinite(signalPaceDelayMs) && signalPaceDelayMs >= 0
        ? Math.trunc(signalPaceDelayMs)
        : DEFAULT_SIGNAL_PACE_DELAY_MS,
    maxSignalQueueLen:
      Number.isFinite(maxSignalQueueLen) && maxSignalQueueLen > 0
        ? Math.trunc(maxSignalQueueLen)
        : MAX_SIGNAL_QUEUE_LEN,
  };
}

function getFetch() {
  return hostCtx.fetchFn || globalThis.fetch;
}

function getWebSocketCtor() {
  return hostCtx.WebSocketCtor || globalThis.WebSocket;
}

function getWebTransportCtor() {
  return hostCtx.WebTransportCtor || globalThis.WebTransport;
}

function wsIsOpen(ws) {
  const openState = getWebSocketCtor()?.OPEN ?? 1;
  return Boolean(ws && ws.readyState === openState);
}

function errnoFromHttp(status, hdrErrno) {
  if (hdrErrno && /^[A-Z0-9_]+$/.test(hdrErrno)) return hdrErrno;
  if (status === 400) return 'EINVAL';
  if (status === 401 || status === 403) return 'EACCES';
  if (status === 404) return 'ENOENT';
  if (status === 409) return 'EBUSY';
  if (status === 412) return 'ESTALE';
  if (status === 413) return 'E2BIG';
  if (status === 429) return 'EAGAIN';
  if (status === 507) return 'ENOSPC';
  return 'EIO';
}

function wsUrlFor(wsPath) {
  if (wsPath.startsWith('ws://') || wsPath.startsWith('wss://')) return wsPath;
  const origin = globalThis.location?.origin || '';
  const wsOrigin = origin.replace(/^http:\/\//, 'ws://').replace(/^https:\/\//, 'wss://');
  return wsPath.startsWith('/') ? `${wsOrigin}${wsPath}` : `${wsOrigin}/${wsPath}`;
}

export function overlayChannelId(tenant, network) {
  return `${tenant}/${network}`;
}

export function validEnvelopeId(id) {
  return typeof id === 'string' && id !== '.' && id !== '..' && ENVELOPE_ID_RE.test(id);
}

/**
 * Compute the exact inner TUN MTU ceiling guaranteeing that an encrypted `[0x02]` envelope
 * fits within `min(outerMtu, OVERLAY_MAX_PQC_DATAGRAM_BYTES)` even for worst-case
 * `OVERLAY_ENDPOINT_ID_MAX_LEN` (`128` B) source and destination endpoint IDs
 * (`1 + 1 + 128 + 1 + 128 + 29 = 288` B), matching `abi::overlay::effective_pqc_inner_mtu`.
 *
 * NEVER returns a value exceeding `outerMtu - OVERLAY_PQC_MTU_OVERHEAD` (returns `0` when
 * `localIdLen > 128` or `outerMtu <= 288`).
 */
export function computePqcInnerMtu(outerMtu, localIdLen = 27) {
  const localLen = Number.isFinite(localIdLen) ? Math.trunc(localIdLen) : 0;
  if (localLen < 0 || localLen > OVERLAY_ENDPOINT_ID_MAX_LEN) return 0;
  const base = Number.isFinite(outerMtu) ? Math.trunc(outerMtu) : OVERLAY_OUTER_WIRE_MAX_BYTES;
  if (base <= OVERLAY_PQC_MTU_OVERHEAD) return 0;
  const clampedOuter = Math.min(OVERLAY_OUTER_WIRE_MAX_BYTES, base);
  return Math.min(TUN_MAX_MTU, clampedOuter - OVERLAY_PQC_MTU_OVERHEAD);
}

/**
 * Checked outer-wire-MTU to inner-TUN-MTU conversion matching `abi::overlay::checked_pqc_inner_mtu`:
 * returns `0` unless `outerWireMtu >= OVERLAY_MIN_OUTER_WIRE_MTU` (`1280 + 288 = 1568` B) so every
 * dual-stack overlay link honors RFC 8200 §5's mandatory 1,280-byte IPv6 minimum inner MTU.
 */
export function checkedPqcInnerMtu(outerWireMtu, localIdLen = 27) {
  const inner = computePqcInnerMtu(outerWireMtu, localIdLen);
  return inner >= TUN_MIN_MTU ? inner : 0;
}

/**
 * Derive the worst-case `[0x02]` outer wire envelope byte size (`innerMtu + 288`) for an inner L3
 * TUN MTU in `1280..=1500`, matching `abi::overlay::pqc_outer_wire_mtu_for_inner` (`0` if invalid).
 */
export function derivePqcOuterWireMtu(innerMtu, localIdLen = 27) {
  const localLen = Number.isFinite(localIdLen) ? Math.trunc(localIdLen) : -1;
  if (localLen < 0 || localLen > OVERLAY_ENDPOINT_ID_MAX_LEN) return 0;
  if (!Number.isFinite(innerMtu)) return 0;
  const inner = Math.trunc(innerMtu);
  if (inner < TUN_MIN_MTU || inner > TUN_MAX_MTU) return 0;
  const outer = inner + OVERLAY_PQC_MTU_OVERHEAD;
  return outer <= OVERLAY_OUTER_WIRE_MAX_BYTES ? outer : 0;
}

/**
 * Negotiate an effective inner L3 TUN MTU from a requested/authorized inner MTU (`1280..=1500`)
 * and carrier outer wire ceiling (default `OVERLAY_OUTER_WIRE_MAX_BYTES = 2048` B), matching
 * `abi::overlay::negotiated_pqc_inner_mtu`. Returns `0` when invalid or `< 1280` (RFC 8200 §5).
 */
export function negotiatePqcInnerMtu(
  requestedInnerMtu,
  localIdLen = 27,
  carrierOuterMax = OVERLAY_OUTER_WIRE_MAX_BYTES,
) {
  if (!Number.isFinite(requestedInnerMtu)) return 0;
  const req = Math.trunc(requestedInnerMtu);
  if (req < TUN_MIN_MTU || req > TUN_MAX_MTU) return 0;
  const cap = checkedPqcInnerMtu(carrierOuterMax, localIdLen);
  if (cap < TUN_MIN_MTU) return 0;
  return Math.min(req, cap);
}

/**
 * Encode an encrypted `pqc-tunnel` datagram into `[0x02][src_id_len: u8][src_id][dst_id_len: u8][dst_id][payload]`.
 */
export function encodePqcEnvelope(srcId, dstId, payload) {
  if (!validEnvelopeId(srcId) || !validEnvelopeId(dstId)) {
    throw Object.assign(new Error('invalid overlay envelope endpoint id'), { errno: 'EINVAL' });
  }
  if (srcId === dstId) {
    throw Object.assign(new Error('overlay envelope self-loop rejected'), { errno: 'EINVAL' });
  }
  const ct = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
  if (ct.length === 0) {
    throw Object.assign(new Error('overlay envelope payload must be non-empty'), { errno: 'EINVAL' });
  }
  const srcBytes = textEncoder.encode(srcId);
  const dstBytes = textEncoder.encode(dstId);
  const total = 3 + srcBytes.length + dstBytes.length + ct.length;
  if (total > OVERLAY_MAX_PQC_DATAGRAM_BYTES) {
    throw Object.assign(new Error(`overlay envelope ${total} B exceeds max ${OVERLAY_MAX_PQC_DATAGRAM_BYTES} B`), {
      errno: 'EMSGSIZE',
    });
  }
  const out = new Uint8Array(total);
  out[0] = FRAME_PQC_DATAGRAM;
  out[1] = srcBytes.length;
  out.set(srcBytes, 2);
  const dstLenPos = 2 + srcBytes.length;
  out[dstLenPos] = dstBytes.length;
  out.set(dstBytes, dstLenPos + 1);
  out.set(ct, dstLenPos + 1 + dstBytes.length);
  return out;
}

/**
 * Decode a Wave D `[0x02]` encrypted relay envelope. Returns `null` on legacy `[0x01]` or malformed bytes.
 */
export function decodePqcEnvelope(raw) {
  if (!(raw instanceof Uint8Array)) return null;
  if (raw.length < 4 || raw.length > OVERLAY_MAX_PQC_DATAGRAM_BYTES) return null;
  if (raw[0] !== FRAME_PQC_DATAGRAM) return null;
  const srcLen = raw[1];
  if (srcLen === 0 || srcLen > OVERLAY_ENDPOINT_ID_MAX_LEN) return null;
  const dstLenPos = 2 + srcLen;
  if (dstLenPos >= raw.length) return null;
  let srcId;
  try {
    srcId = textDecoder.decode(raw.subarray(2, dstLenPos));
  } catch {
    return null;
  }
  if (!validEnvelopeId(srcId)) return null;
  const dstLen = raw[dstLenPos];
  if (dstLen === 0 || dstLen > OVERLAY_ENDPOINT_ID_MAX_LEN) return null;
  const payloadPos = dstLenPos + 1 + dstLen;
  if (payloadPos >= raw.length) return null;
  let dstId;
  try {
    dstId = textDecoder.decode(raw.subarray(dstLenPos + 1, payloadPos));
  } catch {
    return null;
  }
  if (!validEnvelopeId(dstId)) return null;
  return {
    srcId,
    dstId,
    payload: raw.subarray(payloadPos),
  };
}

function ipv6ToBytes(str) {
  if (typeof str !== 'string' || !str.includes(':')) return null;
  const halves = str.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...left, ...new Array(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;
  const out = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) return null;
    const v = parseInt(groups[i], 16);
    out[i * 2] = (v >> 8) & 0xff;
    out[i * 2 + 1] = v & 0xff;
  }
  return out;
}

function bytesToHexKey(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function isForbiddenIpv4(a, b) {
  return a === 0 || a === 127 || (a === 169 && b === 254) || a >= 224;
}

function isForbiddenIpv6(bytes) {
  let allZero = true;
  for (let i = 0; i < 16; i++) {
    if (bytes[i] !== 0) {
      allZero = false;
      break;
    }
  }
  if (allZero) return true;
  // ::1 loopback
  let loopback = bytes[15] === 1;
  for (let i = 0; i < 15 && loopback; i++) {
    if (bytes[i] !== 0) loopback = false;
  }
  if (loopback) return true;
  const s0 = (bytes[0] << 8) | bytes[1];
  const s1 = (bytes[2] << 8) | bytes[3];
  // fe80::/10 link-local or ff00::/8 multicast
  if ((s0 & 0xffc0) === 0xfe80 || (s0 & 0xff00) === 0xff00) return true;
  // ::ffff:0:0/96 IPv4-mapped IPv6
  if (
    s0 === 0 && s1 === 0 &&
    bytes[4] === 0 && bytes[5] === 0 &&
    bytes[6] === 0 && bytes[7] === 0 &&
    bytes[8] === 0 && bytes[9] === 0 &&
    bytes[10] === 0xff && bytes[11] === 0xff
  ) return true;
  // 64:ff9b::/96 NAT64 well-known prefix
  if (
    s0 === 0x0064 && s1 === 0xff9b &&
    bytes[4] === 0 && bytes[5] === 0 &&
    bytes[6] === 0 && bytes[7] === 0 &&
    bytes[8] === 0 && bytes[9] === 0 &&
    bytes[10] === 0 && bytes[11] === 0
  ) return true;
  return false;
}

function ipv4ToBytes(str) {
  if (typeof str !== 'string') return null;
  const parts = str.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i];
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    out[i] = v;
  }
  return out;
}

function maskPrefixBytes(bytes, prefixLen) {
  const out = new Uint8Array(bytes.length);
  const full = Math.floor(prefixLen / 8);
  const rem = prefixLen % 8;
  for (let i = 0; i < full; i++) out[i] = bytes[i];
  if (rem > 0 && full < bytes.length) {
    out[full] = bytes[full] & ((0xff << (8 - rem)) & 0xff);
  }
  return out;
}

export function parseIpCidr(raw) {
  if (typeof raw !== 'string') return null;
  const slash = raw.indexOf('/');
  if (slash <= 0 || slash !== raw.lastIndexOf('/')) return null;
  const ipStr = raw.slice(0, slash);
  const pfxStr = raw.slice(slash + 1);
  if (!/^(0|[1-9][0-9]{0,2})$/.test(pfxStr)) return null;
  const prefixLen = Number(pfxStr);
  if (ipStr.includes(':')) {
    if (prefixLen > 128) return null;
    const bytes = ipv6ToBytes(ipStr);
    if (!bytes) return null;
    return { version: 6, net: maskPrefixBytes(bytes, prefixLen), prefixLen };
  }
  if (prefixLen > 32) return null;
  const bytes = ipv4ToBytes(ipStr);
  if (!bytes) return null;
  return { version: 4, net: maskPrefixBytes(bytes, prefixLen), prefixLen };
}

function parseAllowedPeerCidrsStrict(raw, label = 'allowed_peer_cidrs') {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) {
    throw Object.assign(new Error(`${label} must be an array of CIDRs`), { errno: 'EINVAL' });
  }
  if (raw.length > OVERLAY_MAX_PEER_CIDRS) {
    throw Object.assign(new Error(`${label} exceeds max ${OVERLAY_MAX_PEER_CIDRS} entries`), {
      errno: 'EINVAL',
    });
  }
  const out = [];
  for (const entry of raw) {
    const parsed = parseIpCidr(entry);
    if (!parsed) {
      throw Object.assign(new Error(`invalid CIDR '${String(entry)}' in ${label}`), {
        errno: 'EINVAL',
      });
    }
    out.push(parsed);
  }
  return out;
}

function cidrContainsBytes(cidr, version, ipBytes) {
  if (!cidr || cidr.version !== version) return false;
  const full = Math.floor(cidr.prefixLen / 8);
  const rem = cidr.prefixLen % 8;
  for (let i = 0; i < full; i++) {
    if (ipBytes[i] !== cidr.net[i]) return false;
  }
  if (rem > 0) {
    const mask = (0xff << (8 - rem)) & 0xff;
    if ((ipBytes[full] & mask) !== cidr.net[full]) return false;
  }
  return true;
}

/**
 * Check whether an IP address (`version` 4 or 6, raw byte slice) is permitted by a parsed (or raw
 * string) CIDR allowlist strictly matching the SAME IP family. Empty/null list means unrestricted.
 * Any malformed string CIDR fails closed (`false`).
 */
export function ipAllowedByCidrs(cidrs, version, ipBytes) {
  if (!cidrs || cidrs.length === 0) return true;
  if (!Array.isArray(cidrs)) return false;
  for (const entry of cidrs) {
    const parsed = typeof entry === 'string' ? parseIpCidr(entry) : entry;
    if (!parsed) return false;
    if (cidrContainsBytes(parsed, version, ipBytes)) return true;
  }
  return false;
}

function packetIpInfo(pkt) {
  if (!pkt || pkt.length < 20) return null;
  const ver = pkt[0] >> 4;
  if (ver === 4) {
    return {
      version: 4,
      srcBytes: pkt.subarray(12, 16),
      dstBytes: pkt.subarray(16, 20),
      dstKey: `4:${pkt[16]}.${pkt[17]}.${pkt[18]}.${pkt[19]}`,
    };
  }
  if (ver === 6 && pkt.length >= 40) {
    const dstBytes = pkt.subarray(24, 40);
    return {
      version: 6,
      srcBytes: pkt.subarray(8, 24),
      dstBytes,
      dstKey: `6:${bytesToHexKey(dstBytes)}`,
    };
  }
  return null;
}

/**
 * Strict inner L3 header + anti-spoofing + per-family CIDR check on decrypted datagrams BEFORE
 * TUN injection: enforces `src_ip == peer_assigned_lease_ip`, `dst_ip == local_assigned_lease_ip`,
 * exact IPv4/IPv6 total length (no trailing-byte smuggling), non-zero TTL/hop limit, non-bogon,
 * `pkt.length <= innerMtu`, and optional local + credential `allowed_peer_cidrs` allowlists.
 */
export function validateDecryptedInnerPacket(
  pkt,
  peer,
  localIp,
  localIpv6,
  innerMtu,
  localAllowedCidrs = null,
  credentialAllowedCidrs = null,
) {
  if (!(pkt instanceof Uint8Array) || !peer || pkt.length === 0 || pkt.length > innerMtu) {
    return false;
  }
  const ver = pkt[0] >> 4;
  if (ver === 4) {
    if (pkt.length < 20 || !peer.ip || !localIp) return false;
    const ihl = (pkt[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > pkt.length) return false;
    const totalLen = (pkt[2] << 8) | pkt[3];
    if (totalLen < ihl || totalLen !== pkt.length) return false;
    if (pkt[8] === 0) return false; // TTL == 0
    if (isForbiddenIpv4(pkt[12], pkt[13]) || isForbiddenIpv4(pkt[16], pkt[17])) return false;
    const src = `${pkt[12]}.${pkt[13]}.${pkt[14]}.${pkt[15]}`;
    const dst = `${pkt[16]}.${pkt[17]}.${pkt[18]}.${pkt[19]}`;
    if (!(src === peer.ip && dst === localIp && src !== dst)) return false;
    const srcBytes = pkt.subarray(12, 16);
    return (
      ipAllowedByCidrs(localAllowedCidrs, 4, srcBytes) &&
      ipAllowedByCidrs(credentialAllowedCidrs, 4, srcBytes)
    );
  }
  if (ver === 6) {
    if (pkt.length < 40 || !peer.ipv6 || !localIpv6) return false;
    const payloadLen = (pkt[4] << 8) | pkt[5];
    if (40 + payloadLen !== pkt.length) return false;
    if (pkt[7] === 0) return false; // hop_limit == 0
    const srcBytes = pkt.subarray(8, 24);
    const dstBytes = pkt.subarray(24, 40);
    if (isForbiddenIpv6(srcBytes) || isForbiddenIpv6(dstBytes)) return false;
    const wantSrc = ipv6ToBytes(peer.ipv6);
    const wantDst = ipv6ToBytes(localIpv6);
    if (
      !(
        wantSrc !== null &&
        wantDst !== null &&
        bytesEqual(srcBytes, wantSrc) &&
        bytesEqual(dstBytes, wantDst) &&
        !bytesEqual(srcBytes, dstBytes)
      )
    ) {
      return false;
    }
    return (
      ipAllowedByCidrs(localAllowedCidrs, 6, srcBytes) &&
      ipAllowedByCidrs(credentialAllowedCidrs, 6, srcBytes)
    );
  }
  return false;
}

function recordDrop(ep, reason) {
  if (ep.tunId != null && hostCtx.kernel?.tun_record_drop) {
    try { hostCtx.kernel.tun_record_drop(ep.tunId, reason); } catch {}
  }
}

function clearPeerRekeyTimer(state) {
  if (state?.rekeyTimer) {
    clearTimeout(state.rekeyTimer);
    state.rekeyTimer = null;
  }
  if (state?.rekeyRecoveryTimer) {
    clearTimeout(state.rekeyRecoveryTimer);
    state.rekeyRecoveryTimer = null;
  }
  if (state) state.rekeyAttempts = 0;
}

function clearPeerHandshakeRetryTimer(state) {
  if (state?.handshakeRetryTimer) {
    clearTimeout(state.handshakeRetryTimer);
    state.handshakeRetryTimer = null;
  }
  if (state) {
    state.handshakeRetryKind = null;
    state.handshakeRetryAttempts = 0;
  }
}

function clearPeerHandshakeRecoveryTimer(state) {
  if (state?.handshakeRecoveryTimer) {
    clearTimeout(state.handshakeRecoveryTimer);
    state.handshakeRecoveryTimer = null;
  }
}

function disposePeerTunnel(state) {
  if (!state) return;
  clearPeerRekeyTimer(state);
  clearPeerHandshakeRetryTimer(state);
  clearPeerHandshakeRecoveryTimer(state);
  if (state.pendingClientFinished) {
    state.pendingClientFinished.fill(0);
    state.pendingClientFinished = null;
  }
  if (state.session) {
    try { state.session.close(); } catch {}
    try { state.session.free(); } catch {}
    state.session = null;
  }
  if (state.initiator) {
    try { state.initiator.free(); } catch {}
    state.initiator = null;
  }
  if (state.responder) {
    try { state.responder.free(); } catch {}
    state.responder = null;
  }
  state.pendingTx.length = 0;
}

function clearPeerSignals(ep, peerEndpointId) {
  ep.signalQueue = ep.signalQueue.filter(item => item.toEndpointId !== peerEndpointId);
  ep.recentSentSignals = ep.recentSentSignals.filter(item => item.toEndpointId !== peerEndpointId);
  const st = ep.pqcPeers.get(peerEndpointId);
  if (st) clearPeerHandshakeRetryTimer(st);
}

function ackPeerSignals(ep, peerEndpointId, pqcTypes) {
  const dropSet = new Set(pqcTypes);
  ep.recentSentSignals = ep.recentSentSignals.filter(
    item => !(item.toEndpointId === peerEndpointId && item.pqcType && dropSet.has(item.pqcType)),
  );
  ep.signalQueue = ep.signalQueue.filter(
    item => !(item.toEndpointId === peerEndpointId && item.pqcType && dropSet.has(item.pqcType)),
  );
  const st = ep.pqcPeers.get(peerEndpointId);
  if (st) {
    if (st.handshakeRetryKind && dropSet.has(st.handshakeRetryKind)) {
      clearPeerHandshakeRetryTimer(st);
    }
    if (dropSet.has('pqc_client_finished') && st.pendingClientFinished) {
      st.pendingClientFinished.fill(0);
      st.pendingClientFinished = null;
    }
  }
}

function hasPendingClientFinished(ep, peerEndpointId) {
  const st = ep.pqcPeers.get(peerEndpointId);
  if (st?.handshakeRetryKind === 'pqc_client_finished') return true;
  return ep.signalQueue.some(
    item => item.toEndpointId === peerEndpointId && item.pqcType === 'pqc_client_finished',
  );
}

function inferSignalKind(payload, pqcType) {
  if (typeof pqcType === 'string' && pqcType.length > 0) return pqcType;
  if (payload && typeof payload === 'object') {
    if (typeof payload.type === 'string' && payload.type.length > 0) return payload.type;
    if (typeof payload.sdp?.type === 'string' && payload.sdp.type.length > 0) return payload.sdp.type;
    if (payload.candidate !== undefined) return 'candidate';
  }
  return null;
}

function isSignalStillRelevant(ep, item) {
  if (!ep.peersById.has(item.toEndpointId)) return false;
  if (!item.pqcType) return true;
  const st = ep.pqcPeers.get(item.toEndpointId);
  if (!st) return false;
  if (item.pqcType === 'pqc_hello') return Boolean(st.initiator && !st.session);
  if (item.pqcType === 'pqc_server_hello') return Boolean(st.responder && !st.session);
  if (item.pqcType === 'pqc_client_finished') return Boolean(st.session && st.session.is_established());
  if (item.pqcType === 'pqc_rehandshake') {
    return Boolean(st.role === 'responder' && (st.session || !st.responder));
  }
  return true;
}

function insertSignalPrioritized(queue, item) {
  if (!item.pqcType) {
    queue.push(item);
    return;
  }
  // Keep critical PQC handshake signals strictly FIFO ahead of opportunistic WebRTC SDP/ICE signals.
  const firstNonPqc = queue.findIndex(entry => !entry.pqcType);
  if (firstNonPqc < 0) queue.push(item);
  else queue.splice(firstNonPqc, 0, item);
}

function materializeHandshakeBytes(state, pqcType) {
  if (!state) return null;
  try {
    if (pqcType === 'pqc_hello' && state.initiator && !state.session) {
      return state.initiator.client_hello();
    }
    if (pqcType === 'pqc_server_hello' && state.responder && !state.session) {
      return state.responder.server_hello();
    }
    if (pqcType === 'pqc_client_finished' && state.session?.is_established() && state.pendingClientFinished) {
      return state.pendingClientFinished.slice();
    }
  } catch {
    return null;
  }
  return null;
}

function handleExhaustedHandshakeSignal(ep, peerEndpointId, pqcType) {
  if (
    pqcType !== 'pqc_hello' &&
    pqcType !== 'pqc_server_hello' &&
    pqcType !== 'pqc_client_finished'
  ) {
    return;
  }
  if (ep.closed || !peerEndpointId || !ep.peersById.has(peerEndpointId)) return;
  const state = ep.pqcPeers.get(peerEndpointId);
  if (!state) return;
  clearPeerHandshakeRetryTimer(state);
  clearPeerSignals(ep, peerEndpointId);
  // Codex M5: Clear the stuck pending handshake state on retry exhaustion while
  // preserving `state.pendingTx`, then schedule a slow recovery backoff so queued
  // traffic automatically initiates a fresh pinned handshake once congestion clears.
  if (pqcType === 'pqc_hello' && !state.session && state.initiator) {
    try { state.initiator.free(); } catch {}
    state.initiator = null;
  } else if (pqcType === 'pqc_server_hello' && !state.session && state.responder) {
    try { state.responder.free(); } catch {}
    state.responder = null;
  } else if (pqcType === 'pqc_client_finished') {
    if (state.session) {
      try { state.session.close(); } catch {}
      try { state.session.free(); } catch {}
      state.session = null;
    }
    if (state.pendingClientFinished) {
      state.pendingClientFinished.fill(0);
      state.pendingClientFinished = null;
    }
    if (state.initiator) {
      try { state.initiator.free(); } catch {}
      state.initiator = null;
    }
  }
  if (state.session || state.initiator || state.responder || state.handshakeRecoveryTimer) {
    return;
  }
  const delay = Math.min(MAX_SIGNAL_RETRY_MS, Math.max(10, ep.signalRetryBaseMs * 8));
  state.handshakeRecoveryTimer = setTimeout(() => {
    state.handshakeRecoveryTimer = null;
    if (ep.closed || ep.pqcPeers.get(peerEndpointId) !== state || !ep.peersById.has(peerEndpointId)) {
      return;
    }
    if (state.session || state.initiator || state.responder) return;
    if (state.role === 'initiator') {
      beginPeerInitiatorHandshake(ep, state);
    } else {
      enqueueSignal(ep, state.peerId, { type: 'pqc_rehandshake' }, 'pqc_rehandshake');
    }
  }, delay);
  state.handshakeRecoveryTimer.unref?.();
}

function schedulePeerHandshakeRetry(ep, state, pqcType) {
  if (ep.closed || !state || ep.pqcPeers.get(state.peerId) !== state) return false;
  if (state.handshakeRetryKind === pqcType && state.handshakeRetryTimer) return true;
  if (state.handshakeRetryKind !== pqcType) {
    clearPeerHandshakeRetryTimer(state);
    state.handshakeRetryKind = pqcType;
  }
  state.handshakeRetryAttempts += 1;
  if (state.handshakeRetryAttempts > MAX_SIGNAL_RETRIES) {
    clearPeerHandshakeRetryTimer(state);
    ep.debug.signalRetriesExhausted += 1;
    ep.debug.signalErrors.push({
      errno: 'EAGAIN',
      message: `${pqcType} local enqueue retry budget exhausted`,
      to_endpoint_id: state.peerId,
      signal_kind: pqcType,
    });
    handleExhaustedHandshakeSignal(ep, state.peerId, pqcType);
    return false;
  }
  const delay = Math.min(
    MAX_SIGNAL_RETRY_MS,
    ep.signalRetryBaseMs * (2 ** Math.min(state.handshakeRetryAttempts - 1, 5)),
  );
  ep.debug.signalRetriesScheduled += 1;
  state.handshakeRetryTimer = setTimeout(() => {
    state.handshakeRetryTimer = null;
    if (ep.closed || ep.pqcPeers.get(state.peerId) !== state) return;
    const raw = materializeHandshakeBytes(state, pqcType);
    if (!raw) {
      clearPeerHandshakeRetryTimer(state);
      return;
    }
    const res = sendPqcSignalDetailed(ep, state.peerId, pqcType, raw);
    if (res.ok) {
      clearPeerHandshakeRetryTimer(state);
      if (pqcType === 'pqc_client_finished' && !hasPendingClientFinished(ep, state.peerId)) {
        flushPendingTx(ep, state);
      }
    } else if (res.errno !== 'E2BIG') {
      schedulePeerHandshakeRetry(ep, state, pqcType);
    } else {
      clearPeerHandshakeRetryTimer(state);
    }
  }, delay);
  state.handshakeRetryTimer.unref?.();
  return true;
}

function scheduleSignalDrain(ep, delayMs) {
  if (ep.closed || ep.signalQueue.length === 0) return;
  const clamped = Math.max(0, Math.trunc(delayMs));
  const targetAt = Date.now() + clamped;
  if (ep.signalTimer && ep.signalTimerAt <= targetAt) return;
  if (ep.signalTimer) clearTimeout(ep.signalTimer);
  ep.signalTimerAt = targetAt;
  ep.signalTimer = setTimeout(() => {
    ep.signalTimer = null;
    ep.signalTimerAt = Infinity;
    drainSignalQueue(ep);
  }, clamped);
  ep.signalTimer.unref?.();
}

function drainSignalQueue(ep) {
  if (ep.closed || ep.signalQueue.length === 0) return;
  const now = Date.now();
  if (ep.signalBackoffUntil > now) {
    scheduleSignalDrain(ep, ep.signalBackoffUntil - now);
    return;
  }
  const paceBurst = ep.signalPaceBurst;
  let sentThisBurst = 0;
  const flushedFinishedPeers = [];
  while (ep.signalQueue.length > 0) {
    const item = ep.signalQueue[0];
    if (!isSignalStillRelevant(ep, item)) {
      ep.signalQueue.shift();
      continue;
    }
    if (sentThisBurst >= paceBurst) {
      scheduleSignalDrain(ep, ep.signalPaceDelayMs);
      break;
    }
    let sent = false;
    if (wsIsOpen(ep.ws) && (ep.ws.bufferedAmount || 0) <= MAX_WS_BUFFERED_BYTES) {
      try {
        ep.ws.send(item.serialized);
        sent = true;
      } catch {
        sent = false;
      }
    }
    if (!sent) {
      item.attempts += 1;
      if (item.attempts > MAX_SIGNAL_RETRIES) {
        ep.signalQueue.shift();
        ep.debug.signalRetriesExhausted += 1;
        ep.debug.signalErrors.push({
          errno: 'EAGAIN',
          message: `${item.pqcType || 'signal'} local send retry budget exhausted`,
          to_endpoint_id: item.toEndpointId,
          ...(item.signalKind ? { signal_kind: item.signalKind } : {}),
        });
        handleExhaustedHandshakeSignal(ep, item.toEndpointId, item.pqcType);
        continue;
      }
      const delay = Math.min(
        MAX_SIGNAL_RETRY_MS,
        ep.signalRetryBaseMs * (2 ** Math.min(item.attempts - 1, 5)),
      );
      ep.signalBackoffUntil = Date.now() + delay;
      ep.debug.signalRetriesScheduled += 1;
      scheduleSignalDrain(ep, delay);
      break;
    }
    ep.signalQueue.shift();
    ep.debug.signalsSent += 1;
    sentThisBurst += 1;
    if (item.pqcType === 'pqc_client_finished') {
      flushedFinishedPeers.push(item.toEndpointId);
    }
    const sentAt = Date.now();
    ep.recentSentSignals.push({ ...item, sentAt });
    while (
      ep.recentSentSignals.length > MAX_RECENT_SIGNALS ||
      (ep.recentSentSignals.length > 0 && sentAt - ep.recentSentSignals[0].sentAt > RECENT_SIGNAL_TTL_MS)
    ) {
      ep.recentSentSignals.shift();
    }
  }
  for (const peerId of flushedFinishedPeers) {
    const st = ep.pqcPeers.get(peerId);
    if (st && !hasPendingClientFinished(ep, peerId)) {
      flushPendingTx(ep, st);
    }
  }
}

function requeueSignalWithBackoff(ep, cand, now) {
  cand.attempts += 1;
  if (cand.attempts > MAX_SIGNAL_RETRIES) {
    ep.debug.signalRetriesExhausted += 1;
    handleExhaustedHandshakeSignal(ep, cand.toEndpointId, cand.pqcType);
    return;
  }
  const delay = Math.min(
    MAX_SIGNAL_RETRY_MS,
    ep.signalRetryBaseMs * (2 ** Math.min(cand.attempts - 1, 5)),
  );
  ep.signalQueue.unshift(cand);
  ep.signalBackoffUntil = Math.max(ep.signalBackoffUntil, now + delay);
  ep.debug.signalRetriesScheduled += 1;
  scheduleSignalDrain(ep, ep.signalBackoffUntil - now);
}

function handleRelaySignalBackpressure(ep, msg = null) {
  if (ep.closed) return;
  const targetPeer =
    typeof msg?.to_endpoint_id === 'string' && msg.to_endpoint_id.length > 0
      ? msg.to_endpoint_id
      : null;
  const targetKind =
    typeof msg?.signal_kind === 'string' && msg.signal_kind.length > 0 ? msg.signal_kind : null;
  // Ignore binary datagram `max_bytes_per_sec` EAGAIN notices so we never replay unrelated signals.
  if (!targetKind && typeof msg?.message === 'string' && msg.message.includes('max_bytes_per_sec')) {
    return;
  }
  const now = Date.now();
  while (ep.recentSentSignals.length > 0 && now - ep.recentSentSignals[0].sentAt > RECENT_SIGNAL_TTL_MS) {
    ep.recentSentSignals.shift();
  }

  // Prefer exact `(to_endpoint_id, signal_kind)` targeting from `OverlayRelay` EAGAIN metadata (M5)
  // so another peer's already-accepted `pqc_hello` nonce is NEVER blindly replayed!
  if (targetPeer !== null) {
    for (let i = ep.recentSentSignals.length - 1; i >= 0; i--) {
      const entry = ep.recentSentSignals[i];
      if (entry.toEndpointId !== targetPeer) continue;
      if (targetKind && entry.signalKind !== targetKind && entry.pqcType !== targetKind) continue;
      const [cand] = ep.recentSentSignals.splice(i, 1);
      if (!isSignalStillRelevant(ep, cand)) return;
      requeueSignalWithBackoff(ep, cand, now);
      return;
    }
    // Even if evicted from `recentSentSignals` under a >64-peer burst, recover live PQC flights!
    if (
      targetKind === 'pqc_hello' ||
      targetKind === 'pqc_server_hello' ||
      targetKind === 'pqc_client_finished'
    ) {
      const st = ep.pqcPeers.get(targetPeer);
      if (st && materializeHandshakeBytes(st, targetKind)) {
        schedulePeerHandshakeRetry(ep, st, targetKind);
        return;
      }
    }
    if (ep.signalQueue.length > 0) {
      const delay = Math.min(MAX_SIGNAL_RETRY_MS, ep.signalRetryBaseMs);
      ep.signalBackoffUntil = Math.max(ep.signalBackoffUntil, now + delay);
      scheduleSignalDrain(ep, ep.signalBackoffUntil - now);
    }
    return;
  }

  // Fallback for legacy relays omitting `to_endpoint_id` / `signal_kind`.
  while (ep.recentSentSignals.length > 0) {
    const cand = ep.recentSentSignals.pop();
    if (!isSignalStillRelevant(ep, cand)) continue;
    requeueSignalWithBackoff(ep, cand, now);
    return;
  }
  if (ep.signalQueue.length > 0) {
    const delay = Math.min(MAX_SIGNAL_RETRY_MS, ep.signalRetryBaseMs);
    ep.signalBackoffUntil = Math.max(ep.signalBackoffUntil, now + delay);
    scheduleSignalDrain(ep, ep.signalBackoffUntil - now);
  }
}

function enqueueSignalDetailed(ep, toEndpointId, payload, pqcType = null) {
  if (ep.closed) return { ok: false, errno: 'ENOTCONN' };
  const signalKind = inferSignalKind(payload, pqcType);
  const serialized = JSON.stringify({
    kind: 'signal',
    to_endpoint_id: toEndpointId,
    payload,
  });
  if (textEncoder.encode(serialized).length > OVERLAY_SIGNAL_MAX_BYTES) {
    ep.debug.signalErrors.push({
      errno: 'E2BIG',
      message: `${signalKind || 'signal'} exceeds 32 KiB raw frame limit`,
      to_endpoint_id: toEndpointId,
      ...(signalKind ? { signal_kind: signalKind } : {}),
    });
    return { ok: false, errno: 'E2BIG' };
  }
  if (pqcType) {
    const existingIdx = ep.signalQueue.findIndex(
      item => item.toEndpointId === toEndpointId && item.pqcType === pqcType,
    );
    if (existingIdx >= 0) {
      ep.signalQueue.splice(existingIdx, 1);
    }
  }
  const maxLen = ep.maxSignalQueueLen || MAX_SIGNAL_QUEUE_LEN;
  if (ep.signalQueue.length >= maxLen && pqcType) {
    // Evict the oldest opportunistic non-PQC signal (e.g. WebRTC ICE) to admit PQC handshake flights.
    const dropIdx = ep.signalQueue.findIndex(item => !item.pqcType);
    if (dropIdx >= 0) {
      ep.signalQueue.splice(dropIdx, 1);
    }
  }
  if (ep.signalQueue.length >= maxLen) {
    ep.debug.signalErrors.push({
      errno: 'EAGAIN',
      message: 'overlay signal queue full',
      to_endpoint_id: toEndpointId,
      ...(signalKind ? { signal_kind: signalKind } : {}),
    });
    return { ok: false, errno: 'EAGAIN' };
  }
  insertSignalPrioritized(ep.signalQueue, {
    toEndpointId,
    pqcType,
    signalKind,
    serialized,
    attempts: 0,
  });
  drainSignalQueue(ep);
  return { ok: true, errno: null };
}

function enqueueSignal(ep, toEndpointId, payload, pqcType = null) {
  return enqueueSignalDetailed(ep, toEndpointId, payload, pqcType).ok;
}

function removePeerTunnel(ep, peerEndpointId) {
  clearPeerSignals(ep, peerEndpointId);
  const prev = ep.pqcPeers.get(peerEndpointId);
  if (prev) {
    ep.pqcPeers.delete(peerEndpointId);
    disposePeerTunnel(prev);
  }
}

function parsePeerIdentity(mod, peer) {
  if (!peer || typeof peer.key_id_hex !== 'string' || !HEX96_RE.test(peer.key_id_hex)) {
    return null;
  }
  const keyIdHex = peer.key_id_hex.toLowerCase();
  if (typeof peer.ml_dsa_87_pk_b64 === 'string' && peer.ml_dsa_87_pk_b64.length > 0) {
    let pk;
    try {
      pk = mod.wasm_decode_base64url(peer.ml_dsa_87_pk_b64);
    } catch {
      return null;
    }
    if (pk.length !== ML_DSA_87_PUBLIC_KEY_LEN) return null;
    const derived = mod.wasm_identity_key_id(pk);
    if (bytesToHexKey(derived) !== keyIdHex) return null;
    return { peerPublicKey: pk, peerKeyId: derived, peerKeyIdHex: keyIdHex };
  }
  return { peerPublicKey: null, peerKeyId: hexToBytes(keyIdHex), peerKeyIdHex: keyIdHex };
}

function sendPqcSignalDetailed(ep, toEndpointId, type, rawBytes) {
  const payload = {
    type,
    data: ep.pqcMod.wasm_encode_base64url(rawBytes),
  };
  return enqueueSignalDetailed(ep, toEndpointId, payload, type);
}

function sendOrRetryHandshakeSignal(ep, state, type, rawBytes) {
  if (type === 'pqc_client_finished') {
    if (state.pendingClientFinished) state.pendingClientFinished.fill(0);
    state.pendingClientFinished = rawBytes.slice();
  }
  const res = sendPqcSignalDetailed(ep, state.peerId, type, rawBytes);
  if (res.ok) {
    if (state.handshakeRetryKind === type) clearPeerHandshakeRetryTimer(state);
    return true;
  }
  if (res.errno === 'E2BIG' || ep.closed) {
    return false;
  }
  return schedulePeerHandshakeRetry(ep, state, type);
}

function beginPeerInitiatorHandshake(ep, state) {
  const seedCopy = ep.identitySeed.slice();
  let initiator;
  try {
    const includeLocalPk = !state.peerPublicKey;
    initiator = new ep.pqcMod.WasmTunnelInitiator(
      seedCopy,
      state.prologue,
      'datagram',
      state.peerPublicKey,
      state.peerPublicKey ? null : state.peerKeyId,
      includeLocalPk,
      null,
    );
  } catch (err) {
    ep.debug.authFailures += 1;
    ep.debug.signalErrors.push({ errno: 'EACCES', message: String(err) });
    return false;
  } finally {
    seedCopy.fill(0);
  }
  clearPeerHandshakeRecoveryTimer(state);
  if (state.initiator) {
    try { state.initiator.free(); } catch {}
  }
  state.initiator = initiator;
  const msg1 = initiator.client_hello();
  return sendOrRetryHandshakeSignal(ep, state, 'pqc_hello', msg1);
}

function recoverPeerViaFreshHandshake(ep, state) {
  if (ep.closed || !state || ep.pqcPeers.get(state.peerId) !== state) return false;
  const cooldownMs = Math.min(MAX_REKEY_RETRY_MS, ep.rekeyRetryBaseMs * 4);
  state.lastRehandshakeAt = Date.now();
  if (state.role === 'initiator') {
    clearPeerRekeyTimer(state);
    clearPeerHandshakeRetryTimer(state);
    clearPeerSignals(ep, state.peerId);
    if (state.pendingClientFinished) {
      state.pendingClientFinished.fill(0);
      state.pendingClientFinished = null;
    }
    if (state.session) {
      try { state.session.close(); } catch {}
      try { state.session.free(); } catch {}
      state.session = null;
    }
    if (state.responder) {
      try { state.responder.free(); } catch {}
      state.responder = null;
    }
    state.rekeyExhaustedCycles = 0;
    state.rekeyDesired = false;
    state.rekeyCooldownUntil = 0;
    state.lastCompletedRekeyEpoch = 0;
    return beginPeerInitiatorHandshake(ep, state);
  }
  // Responder respects deterministic initiator tie-break by requesting a fresh handshake from initiator.
  state.rekeyCooldownUntil = Date.now() + cooldownMs;
  return enqueueSignal(ep, state.peerId, { type: 'pqc_rehandshake' }, 'pqc_rehandshake');
}

function startPeerPqcState(ep, peer) {
  if (ep.closed || !ep.relaySessionNonceBytes) return;
  if (peer.relay_session_nonce && peer.relay_session_nonce !== ep.relaySessionNonce) {
    ep.debug.authFailures += 1;
    return;
  }
  const id = parsePeerIdentity(ep.pqcMod, peer);
  if (!id) {
    ep.debug.authFailures += 1;
    return;
  }
  let localIsInit;
  try {
    localIsInit = ep.pqcMod.wasm_is_initiator(ep.endpoint_id, peer.endpoint_id);
  } catch {
    return;
  }
  const initiatorId = localIsInit ? ep.endpoint_id : peer.endpoint_id;
  const responderId = localIsInit ? peer.endpoint_id : ep.endpoint_id;
  const prologue = ep.pqcMod.wasm_build_prologue(
    OVERLAY_PROLOGUE_CHANNEL_KIND,
    overlayChannelId(ep.tenant, ep.network),
    ep.relaySessionNonceBytes,
    initiatorId,
    responderId,
  );

  removePeerTunnel(ep, peer.endpoint_id);
  const state = {
    peerId: peer.endpoint_id,
    peerPublicKey: id.peerPublicKey,
    peerKeyId: id.peerKeyId,
    peerKeyIdHex: id.peerKeyIdHex,
    role: localIsInit ? 'initiator' : 'responder',
    prologue,
    initiator: null,
    responder: null,
    session: null,
    pendingTx: [],
    pendingClientFinished: null,
    handshakeRetryTimer: null,
    handshakeRecoveryTimer: null,
    handshakeRetryKind: null,
    handshakeRetryAttempts: 0,
    rekeyTimer: null,
    rekeyRecoveryTimer: null,
    rekeyAttempts: 0,
    rekeyCooldownUntil: 0,
    rekeyExhaustedCycles: 0,
    rekeyDesired: false,
    lastRehandshakeAt: 0,
    lastCompletedRekeyEpoch: 0,
  };
  ep.pqcPeers.set(peer.endpoint_id, state);

  if (localIsInit) {
    beginPeerInitiatorHandshake(ep, state);
  }
}

function isRekeyControlEnvelope(framed) {
  const env = decodePqcEnvelope(framed);
  if (!env || env.payload.length === 0) return false;
  const ft = env.payload[0];
  return ft === PQC_FRAME_REKEY_INIT || ft === PQC_FRAME_REKEY_RESP;
}

function dispatchReliableControlEnvelope(ep, framed) {
  if (ep.closed || !wsIsOpen(ep.ws)) return false;
  if ((ep.ws.bufferedAmount || 0) > MAX_WS_BUFFERED_BYTES) {
    return false;
  }
  try {
    ep.ws.send(framed);
    ep.debug.wsTxPackets += 1;
    return true;
  } catch {
    return false;
  }
}

function scheduleControlEnvelopeDrain(ep, delayMs) {
  if (ep.closed || ep.pendingControlEnvelopes.length === 0) return;
  if (ep.controlTimer) return;
  ep.controlTimer = setTimeout(() => {
    ep.controlTimer = null;
    drainPendingControlEnvelopes(ep);
  }, Math.max(0, Math.trunc(delayMs)));
  ep.controlTimer.unref?.();
}

function drainPendingControlEnvelopes(ep) {
  if (ep.closed) return;
  while (ep.pendingControlEnvelopes.length > 0) {
    const entry = ep.pendingControlEnvelopes[0];
    if (dispatchReliableControlEnvelope(ep, entry.framed)) {
      ep.pendingControlEnvelopes.shift();
      continue;
    }
    entry.attempts += 1;
    ep.debug.rekeyDispatchFailures += 1;
    if (entry.attempts > MAX_REKEY_RETRANSMITS) {
      ep.pendingControlEnvelopes.shift();
      ep.debug.rekeyRetriesExhausted += 1;
      continue;
    }
    const delay = Math.min(
      MAX_REKEY_RETRY_MS,
      ep.rekeyRetryBaseMs * (2 ** Math.min(entry.attempts - 1, 4)),
    );
    scheduleControlEnvelopeDrain(ep, delay);
    return;
  }
}

function enqueueReliableControlEnvelope(ep, framed) {
  if (ep.closed || ep.pendingControlEnvelopes.length >= MAX_PENDING_CONTROL_ENVELOPES) {
    ep.debug.rekeyRetriesExhausted += 1;
    return false;
  }
  ep.pendingControlEnvelopes.push({ framed, attempts: 1 });
  scheduleControlEnvelopeDrain(ep, ep.rekeyRetryBaseMs);
  return true;
}

function handleRekeyRetriesExhausted(ep, state, { forceFreshHandshake = false } = {}) {
  if (!state) return;
  if (state.rekeyTimer) {
    clearTimeout(state.rekeyTimer);
    state.rekeyTimer = null;
  }
  if (state.session && state.session.has_pending_rekey()) {
    try { state.session.cancel_pending_rekey(); } catch {}
  }
  state.rekeyAttempts = 0;
  state.rekeyExhaustedCycles += 1;
  ep.debug.rekeyRetriesExhausted += 1;
  if (ep.closed || ep.pqcPeers.get(state.peerId) !== state) return;

  const cooldownMs = Math.min(MAX_REKEY_RETRY_MS, ep.rekeyRetryBaseMs * 4);
  state.rekeyCooldownUntil = Date.now() + cooldownMs;
  if (state.rekeyRecoveryTimer) {
    clearTimeout(state.rekeyRecoveryTimer);
    state.rekeyRecoveryTimer = null;
  }
  const shouldFresh = forceFreshHandshake || state.rekeyExhaustedCycles >= 2;
  state.rekeyRecoveryTimer = setTimeout(() => {
    state.rekeyRecoveryTimer = null;
    if (ep.closed || ep.pqcPeers.get(state.peerId) !== state) return;
    if (!state.session || !state.session.is_established() || state.session.has_pending_rekey()) {
      return;
    }
    const needRecovery =
      shouldFresh ||
      state.rekeyDesired ||
      state.pendingTx.length > 0 ||
      state.session.needs_rekey();
    if (!needRecovery) return;
    if (shouldFresh) {
      recoverPeerViaFreshHandshake(ep, state);
      return;
    }
    try {
      initiatePeerRekeyInternal(ep, state, { explicit: state.rekeyDesired });
    } catch {
      recoverPeerViaFreshHandshake(ep, state);
    }
  }, cooldownMs);
  state.rekeyRecoveryTimer.unref?.();
}

function scheduleRekeyRetransmit(ep, state) {
  if (ep.closed || !state?.session || !state.session.is_established() || !state.session.has_pending_rekey()) {
    if (state?.rekeyTimer) {
      clearTimeout(state.rekeyTimer);
      state.rekeyTimer = null;
    }
    if (state) state.rekeyAttempts = 0;
    return;
  }
  if (state.rekeyTimer) return;
  const shift = Math.min(Math.max(0, state.rekeyAttempts - 1), 4);
  const delay = Math.min(MAX_REKEY_RETRY_MS, ep.rekeyRetryBaseMs * (2 ** shift));
  state.rekeyTimer = setTimeout(() => {
    state.rekeyTimer = null;
    if (
      ep.closed ||
      !state.session ||
      !state.session.is_established() ||
      !state.session.has_pending_rekey() ||
      ep.pqcPeers.get(state.peerId) !== state
    ) {
      return;
    }
    if (state.rekeyAttempts >= MAX_REKEY_RETRANSMITS) {
      // Cancel pending rekey immediately and schedule cooldown recovery (H5) so transient
      // backpressure never leaves the session permanently stranded with `pending_rekey`!
      handleRekeyRetriesExhausted(ep, state);
      return;
    }
    if (typeof state.session.retransmit_rekey !== 'function') {
      handleRekeyRetriesExhausted(ep, state);
      return;
    }
    let frame;
    try {
      frame = state.session.retransmit_rekey();
    } catch {
      ep.debug.authFailures += 1;
      handleRekeyRetriesExhausted(ep, state, { forceFreshHandshake: true });
      return;
    }
    if (!frame) return;
    let framed;
    try {
      framed = encodePqcEnvelope(ep.endpoint_id, state.peerId, frame);
    } catch {
      ep.debug.rekeyDispatchFailures += 1;
      handleRekeyRetriesExhausted(ep, state);
      return;
    }
    state.rekeyAttempts += 1;
    if (dispatchReliableControlEnvelope(ep, framed)) {
      ep.debug.pqcRekeysRetransmitted += 1;
    } else {
      ep.debug.rekeyDispatchFailures += 1;
    }
    scheduleRekeyRetransmit(ep, state);
  }, delay);
  state.rekeyTimer.unref?.();
}

function dispatchEncryptedEnvelope(ep, peerId, framed, { allowWebTransport = true } = {}) {
  // PCS rekey control frames (`0x11` / `0x12`) MUST ALWAYS traverse the reliable `OverlayRelay`
  // WebSocket — never the `maxRetransmits: 0` WebRTC DataChannel or lossy WebTransport datagrams!
  if (isRekeyControlEnvelope(framed)) {
    return dispatchReliableControlEnvelope(ep, framed);
  }

  // 1. Prefer direct unordered WebRTC DataChannel when open for `peerId`.
  const rtc = ep.rtcPeers.get(peerId);
  if (rtc && rtc.open) {
    try {
      const copy = framed.slice();
      rtc.port.postMessage({ type: 'packet', bytes: copy }, [copy.buffer]);
      ep.debug.rtcTxPackets += 1;
      return true;
    } catch {
      ep.debug.fallbackToWs = true;
    }
  }

  // 2. Opportunistic WebTransport datagrams if ready and within QUIC maxDatagramSize.
  if (allowWebTransport && ep.wtWriter) {
    const maxDg = ep.wt?.datagrams?.maxDatagramSize;
    if (!Number.isFinite(maxDg) || framed.length <= maxDg) {
      try {
        void ep.wtWriter.write(framed).catch(() => {});
        ep.debug.wtTxPackets += 1;
        return true;
      } catch { /* fall through to WS */ }
    }
  }

  // 3. Deterministic authenticated OverlayRelay WebSocket fallback.
  if (!wsIsOpen(ep.ws)) return false;
  if (ep.ws.bufferedAmount > MAX_WS_BUFFERED_BYTES) {
    return false; // signals EAGAIN backpressure to TunRegistry
  }
  ep.ws.send(framed);
  ep.debug.wsTxPackets += 1;
  return true;
}

function initiatePeerRekeyInternal(ep, state, { explicit = false } = {}) {
  if (!state?.session || !state.session.is_established()) {
    throw Object.assign(new Error('peer tunnel not established'), { errno: 'ENOTCONN' });
  }
  if (state.rekeyRecoveryTimer) {
    clearTimeout(state.rekeyRecoveryTimer);
    state.rekeyRecoveryTimer = null;
  }
  if (explicit) {
    state.rekeyDesired = true;
    state.rekeyCooldownUntil = 0;
  }
  if (!wsIsOpen(ep.ws)) {
    ep.debug.rekeyDispatchFailures += 1;
    return false;
  }
  const rkInit = state.session.initiate_rekey();
  const framed = encodePqcEnvelope(ep.endpoint_id, state.peerId, rkInit);
  const ok = dispatchReliableControlEnvelope(ep, framed);
  ep.debug.pqcRekeysInitiated += 1;
  state.rekeyAttempts = 1;
  if (!ok) {
    ep.debug.rekeyDispatchFailures += 1;
    if (!wsIsOpen(ep.ws)) {
      state.session.cancel_pending_rekey();
      clearPeerRekeyTimer(state);
      return false;
    }
  }
  scheduleRekeyRetransmit(ep, state);
  return ok;
}

function sessionWouldExceedEpoch(session, pktLen) {
  return typeof session?.would_exceed_epoch === 'function' && session.would_exceed_epoch(pktLen);
}

function isEpochLimitError(err) {
  return /epoch|limit|rekey required/i.test(String(err));
}

function flushPendingTx(ep, state) {
  if (!state?.session || !state.session.is_established() || state.pendingTx.length === 0) return;
  if (hasPendingClientFinished(ep, state.peerId)) return;
  while (state.pendingTx.length > 0) {
    if (ep.closed || !state.session || !state.session.is_established()) break;
    if (hasPendingClientFinished(ep, state.peerId)) break;
    const pkt = state.pendingTx[0];
    const atHardLimit = sessionWouldExceedEpoch(state.session, pkt.length);
    if (
      (state.session.needs_rekey() || atHardLimit) &&
      !state.session.has_pending_rekey() &&
      Date.now() >= state.rekeyCooldownUntil
    ) {
      try {
        initiatePeerRekeyInternal(ep, state);
      } catch {
        ep.debug.rekeyDispatchFailures += 1;
        recoverPeerViaFreshHandshake(ep, state);
        break;
      }
    }
    if (atHardLimit) break;
    let ct;
    try {
      ct = state.session.seal(pkt);
    } catch (err) {
      if (isEpochLimitError(err)) {
        if (!state.session.has_pending_rekey() && Date.now() >= state.rekeyCooldownUntil) {
          try {
            initiatePeerRekeyInternal(ep, state);
          } catch {
            recoverPeerViaFreshHandshake(ep, state);
          }
        }
        break;
      }
      state.pendingTx.shift();
      ep.debug.authFailures += 1;
      break;
    }
    state.pendingTx.shift();
    try {
      const framed = encodePqcEnvelope(ep.endpoint_id, state.peerId, ct);
      dispatchEncryptedEnvelope(ep, state.peerId, framed);
    } catch {
      ep.debug.authFailures += 1;
      break;
    }
  }
}

function handleInboundBinaryFrame(ep, rawBytes, transport, boundPeerId = null) {
  if (ep.closed || !rawBytes) return;
  const raw = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
  if (raw.length === 0) return;

  // Reject legacy plaintext `[0x01]` packets strictly (zero backwards compatibility!).
  if (raw[0] === FRAME_L3_PACKET_LEGACY) {
    ep.debug.plaintextDropped += 1;
    recordDrop(ep, 'rx_policy_denied');
    return;
  }

  const env = decodePqcEnvelope(raw);
  if (!env) {
    recordDrop(ep, 'malformed_header');
    return;
  }
  if (env.dstId !== ep.endpoint_id) {
    recordDrop(ep, 'rx_policy_denied');
    return;
  }
  if (boundPeerId !== null && env.srcId !== boundPeerId) {
    // Direct per-peer WebRTC DataChannel MUST carry only that peer's authenticated `src_id`.
    ep.debug.authFailures += 1;
    recordDrop(ep, 'rx_policy_denied');
    return;
  }

  const peer = ep.peersById.get(env.srcId);
  const state = ep.pqcPeers.get(env.srcId);
  if (!peer || !state) {
    ep.debug.preEstablishedDropped += 1;
    recordDrop(ep, 'rx_policy_denied');
    return;
  }

  let plaintext = null;
  if (state.session) {
    let opened;
    try {
      opened = state.session.open(env.payload);
    } catch {
      ep.debug.authFailures += 1;
      recordDrop(ep, 'rx_policy_denied');
      if (state.session && !state.session.is_established()) {
        try { state.session.free(); } catch {}
        state.session = null;
      }
      return;
    }
    ackPeerSignals(ep, env.srcId, ['pqc_hello', 'pqc_server_hello', 'pqc_client_finished']);
    if (opened.kind === 'data') {
      plaintext = opened.plaintext;
    } else if (opened.kind === 'rekey_response') {
      clearPeerRekeyTimer(state);
      state.rekeyExhaustedCycles = 0;
      state.rekeyDesired = false;
      state.rekeyCooldownUntil = 0;
      if (opened.new_epoch > state.lastCompletedRekeyEpoch) {
        state.lastCompletedRekeyEpoch = opened.new_epoch;
        ep.debug.pqcRekeysCompleted += 1;
      }
      try {
        const respFramed = encodePqcEnvelope(ep.endpoint_id, env.srcId, opened.response_frame);
        const ok = dispatchReliableControlEnvelope(ep, respFramed);
        if (!ok) {
          ep.debug.rekeyDispatchFailures += 1;
          enqueueReliableControlEnvelope(ep, respFramed);
        }
      } catch {
        ep.debug.rekeyDispatchFailures += 1;
        ep.debug.authFailures += 1;
      }
      flushPendingTx(ep, state);
      return;
    } else if (opened.kind === 'rekey_completed') {
      clearPeerRekeyTimer(state);
      state.rekeyExhaustedCycles = 0;
      state.rekeyDesired = false;
      state.rekeyCooldownUntil = 0;
      if (opened.new_epoch > state.lastCompletedRekeyEpoch) {
        state.lastCompletedRekeyEpoch = opened.new_epoch;
        ep.debug.pqcRekeysCompleted += 1;
      }
      flushPendingTx(ep, state);
      return;
    } else if (opened.kind === 'rekey_ignored') {
      return;
    } else {
      return;
    }
  } else if (state.responder) {
    // Mandatory `ClientFinished` verification BEFORE decrypting/injecting ANY overlay packet!
    if (env.payload[0] !== PQC_MSG_CLIENT_FINISHED) {
      ep.debug.preEstablishedDropped += 1;
      recordDrop(ep, 'rx_policy_denied');
      return;
    }
    try {
      const opened = state.responder.open_after_client_finished(env.payload);
      try { state.responder.free(); } catch {}
      state.responder = null;
      state.session = opened.session;
      ep.debug.pqcHandshakesCompleted += 1;
      plaintext = opened.plaintext;
      flushPendingTx(ep, state);
    } catch {
      ep.debug.preEstablishedDropped += 1;
      ep.debug.authFailures += 1;
      recordDrop(ep, 'rx_policy_denied');
      return;
    }
  } else {
    ep.debug.preEstablishedDropped += 1;
    recordDrop(ep, 'rx_policy_denied');
    return;
  }

  if (!plaintext) return;

  // Strict decrypted inner IP anti-spoofing check: `src_ip == peer.ip`, `dst_ip == local.ip`.
  if (!validateDecryptedInnerPacket(plaintext, peer, ep.ip, ep.ipv6, ep.mtu)) {
    ep.debug.spoofedInnerIpDropped += 1;
    recordDrop(ep, 'rx_policy_denied');
    return;
  }

  // Enforce BOTH local firewall config AND authoritative Welcome credential `allowed_peer_cidrs`
  // against the packet's actual inner source IP family BEFORE TUN injection!
  const pktInfo = packetIpInfo(plaintext);
  if (
    !pktInfo ||
    !ipAllowedByCidrs(ep.localAllowedPeerCidrs, pktInfo.version, pktInfo.srcBytes) ||
    !ipAllowedByCidrs(ep.credentialAllowedPeerCidrs, pktInfo.version, pktInfo.srcBytes)
  ) {
    ep.debug.cidrPolicyDropped += 1;
    recordDrop(ep, 'rx_policy_denied');
    return;
  }

  if (transport === 'webrtc') ep.debug.rtcRxPackets += 1;
  else if (transport === 'webtransport') ep.debug.wtRxPackets += 1;
  else ep.debug.wsRxPackets += 1;

  if (ep.tunId != null && hostCtx.kernel) {
    hostCtx.kernel.tun_inject_rx(ep.tunId, plaintext);
    hostCtx.wake();
  }
}

function cleanupPeerRtc(ep, peerEndpointId) {
  const rtc = ep.rtcPeers.get(peerEndpointId);
  if (!rtc) return;
  ep.rtcPeers.delete(peerEndpointId);
  try { rtc.port.postMessage({ type: 'close' }); } catch {}
  try { rtc.port.close(); } catch {}
}

async function ensureRtcPeer(ep, peerEndpointId, role) {
  if (ep.closed || !hostCtx.openWebRtcBroker) return null;
  const existing = ep.rtcPeers.get(peerEndpointId);
  if (existing) return existing;
  const inflight = ep.pendingRtcPeers.get(peerEndpointId);
  if (inflight) return inflight;

  const promise = (async () => {
    let port = null;
    try {
      port = await hostCtx.openWebRtcBroker(role, peerEndpointId);
    } catch {
      ep.debug.fallbackToWs = true;
      return null;
    }
    if (!port || ep.closed) {
      if (port) {
        try { port.postMessage({ type: 'close' }); } catch {}
        try { port.close(); } catch {}
      }
      ep.debug.fallbackToWs = true;
      return null;
    }

    const rtc = {
      peerEndpointId,
      role,
      port,
      open: false,
      dcConfig: null,
      state: 'connecting',
    };
    ep.rtcPeers.set(peerEndpointId, rtc);
    ep.debug.webrtcAttempts += 1;

    port.onmessage = ({ data }) => {
      if (ep.closed || !data) return;
      if (data.type === 'dc-config') {
        rtc.dcConfig = data.config;
        ep.debug.dcConfig = data.config;
        return;
      }
      if (data.type === 'signal') {
        enqueueSignal(ep, peerEndpointId, data.payload, null);
        return;
      }
      if (data.type === 'open') {
        rtc.open = true;
        rtc.state = 'open';
        ep.debug.activeMode = 'webrtc';
        return;
      }
      if (data.type === 'packet' && data.bytes) {
        handleInboundBinaryFrame(ep, data.bytes, 'webrtc', peerEndpointId);
        return;
      }
      if (data.type === 'closed' || data.type === 'failed') {
        rtc.open = false;
        rtc.state = data.type;
        ep.debug.fallbackToWs = true;
        if (ep.debug.activeMode === 'webrtc') {
          ep.debug.activeMode = ep.wtWriter ? 'webtransport' : 'ws';
        }
        cleanupPeerRtc(ep, peerEndpointId);
      }
    };
    port.start?.();
    return rtc;
  })().finally(() => {
    ep.pendingRtcPeers.delete(peerEndpointId);
  });

  ep.pendingRtcPeers.set(peerEndpointId, promise);
  return promise;
}

async function startWebTransportIfAvailable(ep, url) {
  const WtCtor = getWebTransportCtor();
  if (!url || typeof WtCtor !== 'function' || ep.closed) return;
  try {
    const wt = new WtCtor(url);
    await wt.ready;
    if (ep.closed) {
      wt.close();
      return;
    }
    ep.wt = wt;
    ep.wtWriter = wt.datagrams.writable.getWriter();
    if (ep.debug.activeMode !== 'webrtc') {
      ep.debug.activeMode = 'webtransport';
    }
    const reader = wt.datagrams.readable.getReader();
    (async () => {
      try {
        while (!ep.closed) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value) {
            handleInboundBinaryFrame(ep, value, 'webtransport', null);
          }
        }
      } catch {
        /* fallback transparently to WS */
      } finally {
        ep.wt = null;
        ep.wtWriter = null;
        if (ep.debug.activeMode === 'webtransport') ep.debug.activeMode = 'ws';
      }
    })();
  } catch {
    ep.wt = null;
    ep.wtWriter = null;
  }
}

export async function attachOverlay({
  token,
  instance_id,
  network,
  ifname,
  mtu,
  static_ip,
  allowed_peer_cidrs,
  identity_seed,
  pqcOptions,
}) {
  const localAllowedPeerCidrs = parseAllowedPeerCidrsStrict(
    allowed_peer_cidrs,
    'local allowed_peer_cidrs',
  );
  const fetchFn = getFetch();
  const WsCtor = getWebSocketCtor();
  const pqcMod = await loadPqcTunnel(pqcOptions || hostCtx.pqcOptions || {});

  let identitySeed;
  let publicKey;
  let keyIdHex;
  if (identity_seed) {
    identitySeed = new Uint8Array(identity_seed);
    if (identitySeed.length !== 32) {
      identitySeed.fill(0);
      throw Object.assign(new Error('identity_seed must be 32 bytes'), { errno: 'EINVAL' });
    }
    const seedCopy = identitySeed.slice();
    try {
      const derived = pqcMod.wasm_identity_from_seed(seedCopy);
      publicKey = derived.public_key;
      keyIdHex = derived.key_id_hex;
    } finally {
      seedCopy.fill(0);
    }
  } else {
    const kp = pqcMod.wasm_generate_identity_keypair();
    identitySeed = kp.seed;
    publicKey = kp.public_key;
    keyIdHex = kp.key_id_hex;
  }
  const mlDsa87PkB64 = pqcMod.wasm_encode_base64url(publicKey);

  let reply;
  try {
    const res = await fetchFn('/api/overlay/attach', {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'X-Process-Token': token,
        'X-OS-Instance': instance_id,
      },
      body: JSON.stringify({
        network: network || 'default',
        ifname,
        mtu,
        ...(static_ip ? { static_ip } : {}),
        host_kind: 'browser',
      }),
    });
    if (!res.ok) {
      const errHdr = res.headers?.get?.('X-OS-Errno');
      let detail = `overlay attach failed (${res.status})`;
      try {
        const body = await res.json();
        if (body?.message || body?.detail || body?.error) {
          detail = body.message || body.detail || body.error;
        }
      } catch {}
      throw Object.assign(new Error(detail), { errno: errnoFromHttp(res.status, errHdr) });
    }
    reply = await res.json();
  } catch (err) {
    identitySeed.fill(0);
    throw err;
  }

  const idLen = typeof reply.endpoint_id === 'string' ? reply.endpoint_id.length : 0;
  const carrierOuterMax = Number.isFinite(reply.outer_mtu)
    ? Math.trunc(reply.outer_mtu)
    : OVERLAY_OUTER_WIRE_MAX_BYTES;
  const requestedInnerMtu = reply.mtu ?? TUN_DEFAULT_MTU;
  const innerMtu = negotiatePqcInnerMtu(requestedInnerMtu, idLen, carrierOuterMax);
  const outerMtu = derivePqcOuterWireMtu(innerMtu, idLen);
  if (innerMtu < TUN_MIN_MTU || outerMtu < OVERLAY_MIN_OUTER_WIRE_MTU) {
    identitySeed.fill(0);
    throw Object.assign(
      new Error(
        `overlay MTU ${requestedInnerMtu} B (carrier ${carrierOuterMax} B) too small for RFC 8200 IPv6 minimum ${TUN_MIN_MTU} B + ${OVERLAY_PQC_MTU_OVERHEAD} B PQC envelope overhead`,
      ),
      { errno: 'EINVAL' },
    );
  }
  const wsAbs = wsUrlFor(reply.ws_url);
  const ws = new WsCtor(wsAbs);
  ws.binaryType = 'arraybuffer';

  const ep = {
    token,
    instance_id,
    endpoint_id: reply.endpoint_id,
    tenant: reply.tenant,
    network: reply.network,
    ip: reply.ip,
    ipv6: reply.ipv6 || null,
    outerMtu,
    mtu: innerMtu,
    localAllowedPeerCidrs,
    credentialAllowedPeerCidrs: [],
    lease_id: reply.lease_id,
    lease_ttl_secs: reply.lease_ttl_secs || 60,
    tunId: null,
    ws,
    wt: null,
    wtWriter: null,
    renewTimer: null,
    signalQueue: [],
    recentSentSignals: [],
    signalTimer: null,
    signalTimerAt: Infinity,
    signalBackoffUntil: 0,
    signalRetryBaseMs: hostCtx.signalRetryBaseMs,
    signalPaceBurst: hostCtx.signalPaceBurst,
    signalPaceDelayMs: hostCtx.signalPaceDelayMs,
    maxSignalQueueLen: hostCtx.maxSignalQueueLen,
    carrierOuterMax,
    pendingControlEnvelopes: [],
    controlTimer: null,
    rekeyRetryBaseMs: hostCtx.rekeyRetryBaseMs,
    closed: false,
    pqcMod,
    identitySeed,
    publicKey,
    mlDsa87PkB64,
    keyIdHex,
    nonceCache: new pqcMod.WasmNonceReplayCache(NONCE_REPLAY_CACHE_CAPACITY),
    relaySessionNonce: null,
    relaySessionNonceBytes: null,
    peersById: new Map(),
    peerIdByIp: new Map(),
    pqcPeers: new Map(),
    rtcPeers: new Map(),
    pendingRtcPeers: new Map(),
    debug: {
      endpoint_id: reply.endpoint_id,
      tenant: reply.tenant,
      network: reply.network,
      ip: reply.ip,
      ipv6: reply.ipv6 || null,
      outerMtu,
      innerMtu,
      allowedPeerCidrs: [],
      keyIdHex,
      relaySessionNonce: null,
      activeMode: 'ws',
      fallbackToWs: true,
      webrtcAttempts: 0,
      dcConfig: null,
      signalsSent: 0,
      signalsReceived: 0,
      signalErrors: [],
      signalRetriesScheduled: 0,
      signalRetriesExhausted: 0,
      rtcRxPackets: 0,
      rtcTxPackets: 0,
      wtRxPackets: 0,
      wtTxPackets: 0,
      wsRxPackets: 0,
      wsTxPackets: 0,
      pqcHandshakesCompleted: 0,
      pqcRekeysInitiated: 0,
      pqcRekeysRetransmitted: 0,
      pqcRekeysCompleted: 0,
      rekeyDispatchFailures: 0,
      rekeyRetriesExhausted: 0,
      glareIgnored: 0,
      plaintextDropped: 0,
      preEstablishedDropped: 0,
      spoofedInnerIpDropped: 0,
      cidrPolicyDropped: 0,
      authFailures: 0,
    },
  };

  try {
    await new Promise((resolve, reject) => {
      let settled = false;
      const preWelcomeFrames = [];
      const timeout = setTimeout(() => {
        if (!settled) {
          settled = true;
          try { ws.close(); } catch {}
          reject(Object.assign(new Error('overlay welcome timed out'), { errno: 'ETIMEDOUT' }));
        }
      }, 8000);

      ws.onopen = () => {
        try {
          ws.send(JSON.stringify({
            kind: 'hello',
            versions: [1],
            ml_dsa_87_pk_b64: ep.mlDsa87PkB64,
          }));
        } catch (e) {
          if (!settled) {
            settled = true;
            clearTimeout(timeout);
            reject(Object.assign(new Error(String(e)), { errno: 'EIO' }));
          }
        }
      };

      ws.onerror = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timeout);
          reject(Object.assign(new Error('overlay websocket error'), { errno: 'EIO' }));
        }
      };

      ws.onclose = ev => {
        if (!settled) {
          settled = true;
          clearTimeout(timeout);
          const errno = ev?.code === 1008 ? 'EACCES' : 'ECONNRESET';
          reject(Object.assign(new Error(`overlay websocket closed (${ev?.code ?? 1006})`), { errno }));
          return;
        }
        if (!ep.closed) {
          const errno = ev?.code === 1008 ? 'EACCES' : 'ENOTCONN';
          if (ep.tunId != null && hostCtx.kernel) {
            hostCtx.kernel.tun_mark_hungup(ep.tunId, errno);
            hostCtx.wake();
          }
          teardownEndpoint(ep, false);
        }
      };

      ws.onmessage = ev => {
        if (ep.closed) return;
        if (ev.data instanceof ArrayBuffer || ArrayBuffer.isView(ev.data)) {
          const raw = ev.data instanceof Uint8Array
            ? ev.data
            : ev.data instanceof ArrayBuffer
              ? new Uint8Array(ev.data)
              : new Uint8Array(ev.data.buffer, ev.data.byteOffset, ev.data.byteLength);
          handleInboundBinaryFrame(ep, raw, 'ws', null);
          return;
        }
        if (typeof ev.data !== 'string') return;
        let msg;
        try { msg = JSON.parse(ev.data); } catch { return; }

        if (!settled) {
          if (msg.kind === 'welcome') {
            if (typeof msg.relay_session_nonce !== 'string' || !msg.relay_session_nonce) {
              settled = true;
              clearTimeout(timeout);
              reject(Object.assign(new Error('overlay welcome missing relay_session_nonce'), { errno: 'EPROTO' }));
              return;
            }
            let nonceBytes;
            try {
              nonceBytes = ep.pqcMod.wasm_decode_base64url(msg.relay_session_nonce);
            } catch {
              settled = true;
              clearTimeout(timeout);
              reject(Object.assign(new Error('overlay welcome invalid relay_session_nonce'), { errno: 'EINVAL' }));
              return;
            }
            if (nonceBytes.length < 16) {
              settled = true;
              clearTimeout(timeout);
              reject(Object.assign(new Error('overlay welcome relay_session_nonce too short'), { errno: 'EINVAL' }));
              return;
            }
            let credCidrs;
            try {
              credCidrs = parseAllowedPeerCidrsStrict(
                msg.allowed_peer_cidrs,
                'welcome allowed_peer_cidrs',
              );
            } catch (err) {
              settled = true;
              clearTimeout(timeout);
              reject(err);
              return;
            }
            if (Number.isFinite(msg.mtu)) {
              const nextInner = negotiatePqcInnerMtu(
                msg.mtu,
                ep.endpoint_id.length,
                ep.carrierOuterMax,
              );
              const nextOuter = derivePqcOuterWireMtu(nextInner, ep.endpoint_id.length);
              if (nextInner < TUN_MIN_MTU || nextOuter < OVERLAY_MIN_OUTER_WIRE_MTU) {
                settled = true;
                clearTimeout(timeout);
                reject(
                  Object.assign(
                    new Error(
                      `overlay welcome MTU ${msg.mtu} B too small for RFC 8200 IPv6 minimum ${TUN_MIN_MTU} B + ${OVERLAY_PQC_MTU_OVERHEAD} B PQC envelope overhead`,
                    ),
                    { errno: 'EINVAL' },
                  ),
                );
                return;
              }
              ep.mtu = nextInner;
              ep.outerMtu = nextOuter;
              ep.debug.outerMtu = ep.outerMtu;
              ep.debug.innerMtu = ep.mtu;
            }
            ep.credentialAllowedPeerCidrs = credCidrs;
            ep.debug.allowedPeerCidrs = Array.isArray(msg.allowed_peer_cidrs)
              ? msg.allowed_peer_cidrs.slice()
              : [];
            ep.relaySessionNonce = msg.relay_session_nonce;
            ep.relaySessionNonceBytes = nonceBytes;
            ep.debug.relaySessionNonce = msg.relay_session_nonce;
            settled = true;
            clearTimeout(timeout);
            for (const peer of msg.peers || []) {
              recordPeerJoined(ep, peer);
            }
            for (const queued of preWelcomeFrames.splice(0, preWelcomeFrames.length)) {
              if (queued.kind === 'peer_joined') {
                recordPeerJoined(ep, queued);
              } else if (queued.kind === 'peer_left') {
                const prev = ep.peersById.get(queued.endpoint_id);
                if (prev) removePeerIpIndex(ep, prev);
                ep.peersById.delete(queued.endpoint_id);
                removePeerTunnel(ep, queued.endpoint_id);
                cleanupPeerRtc(ep, queued.endpoint_id);
              } else if (queued.kind === 'signal') {
                ep.debug.signalsReceived += 1;
                void handleIncomingSignal(ep, queued.from_endpoint_id, queued.payload);
              }
            }
            resolve();
            return;
          }
          if (msg.kind === 'error') {
            settled = true;
            clearTimeout(timeout);
            reject(Object.assign(new Error(msg.message || 'overlay error'), { errno: msg.errno || 'EIO' }));
            return;
          }
          if (msg.kind === 'peer_joined' || msg.kind === 'peer_left' || msg.kind === 'signal') {
            preWelcomeFrames.push(msg);
          }
          return;
        }

        if (msg.kind === 'peer_joined') {
          recordPeerJoined(ep, msg);
        } else if (msg.kind === 'peer_left') {
          const prev = ep.peersById.get(msg.endpoint_id);
          if (prev) removePeerIpIndex(ep, prev);
          ep.peersById.delete(msg.endpoint_id);
          removePeerTunnel(ep, msg.endpoint_id);
          cleanupPeerRtc(ep, msg.endpoint_id);
        } else if (msg.kind === 'signal') {
          ep.debug.signalsReceived += 1;
          void handleIncomingSignal(ep, msg.from_endpoint_id, msg.payload);
        } else if (msg.kind === 'drop_notice') {
          if (msg.reason) recordDrop(ep, msg.reason);
        } else if (msg.kind === 'error') {
          ep.debug.signalErrors.push({
            errno: msg.errno || 'EIO',
            message: msg.message || '',
            ...(typeof msg.to_endpoint_id === 'string' ? { to_endpoint_id: msg.to_endpoint_id } : {}),
            ...(typeof msg.signal_kind === 'string' ? { signal_kind: msg.signal_kind } : {}),
          });
          if (msg.errno === 'EAGAIN') {
            handleRelaySignalBackpressure(ep, msg);
          }
        }
      };
    });
  } catch (err) {
    // Best-effort detach so failed WS connect / welcome never leaks the newly leased IPAM slot.
    teardownEndpoint(ep, true);
    throw err;
  }

  byEndpoint.set(ep.endpoint_id, ep);

  // Periodic lease renewal (`ttl / 3`, min 5s).
  const renewMs = Math.max(5, Math.floor(ep.lease_ttl_secs / 3)) * 1000;
  ep.renewTimer = setInterval(async () => {
    if (ep.closed) return;
    try {
      const r = await fetchFn('/api/overlay/renew', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          'X-Process-Token': ep.token,
          'X-OS-Instance': ep.instance_id,
        },
        body: JSON.stringify({
          endpoint_id: ep.endpoint_id,
          lease_id: ep.lease_id,
          network: ep.network,
        }),
      });
      if (!r.ok && ep.tunId != null && hostCtx.kernel) {
        const errno = r.status === 401 || r.status === 403 ? 'EACCES' : r.status === 404 || r.status === 412 ? 'ESTALE' : null;
        if (errno) {
          hostCtx.kernel.tun_mark_hungup(ep.tunId, errno);
          hostCtx.wake();
          teardownEndpoint(ep, false);
        }
      }
    } catch { /* transient network failure; retry next tick */ }
  }, renewMs);
  ep.renewTimer.unref?.();

  if (reply.webtransport_url) {
    void startWebTransportIfAvailable(ep, reply.webtransport_url);
  }

  return {
    ...reply,
    mtu: ep.mtu,
    outer_mtu: ep.outerMtu,
    key_id_hex: ep.keyIdHex,
  };
}

function removePeerIpIndex(ep, peer) {
  if (peer.ip) ep.peerIdByIp.delete(`4:${peer.ip}`);
  if (peer.ipv6) {
    const v6 = ipv6ToBytes(peer.ipv6);
    if (v6) ep.peerIdByIp.delete(`6:${bytesToHexKey(v6)}`);
  }
}

function recordPeerJoined(ep, peer) {
  if (!peer || !peer.endpoint_id || peer.endpoint_id === ep.endpoint_id) return;
  const peerIp = typeof peer.ip === 'string' && peer.ip.length > 0 ? peer.ip : null;
  const peerIpv6 = typeof peer.ipv6 === 'string' && peer.ipv6.length > 0 ? peer.ipv6 : null;
  const prev = ep.peersById.get(peer.endpoint_id);
  if (
    (!peerIp && !peerIpv6) ||
    (peerIp !== null && ipv4ToBytes(peerIp) === null) ||
    (peerIpv6 !== null && ipv6ToBytes(peerIpv6) === null)
  ) {
    // Fail closed if peer has no mutually allowed (or malformed) IP address families (H3).
    if (prev) removePeerIpIndex(ep, prev);
    ep.peersById.delete(peer.endpoint_id);
    removePeerTunnel(ep, peer.endpoint_id);
    cleanupPeerRtc(ep, peer.endpoint_id);
    return;
  }
  if (prev) removePeerIpIndex(ep, prev);
  const normalizedPeer = { ...peer, ip: peerIp, ipv6: peerIpv6 };
  ep.peersById.set(peer.endpoint_id, normalizedPeer);
  if (peerIp) ep.peerIdByIp.set(`4:${peerIp}`, peer.endpoint_id);
  if (peerIpv6) {
    const v6 = ipv6ToBytes(peerIpv6);
    if (v6) ep.peerIdByIp.set(`6:${bytesToHexKey(v6)}`, peer.endpoint_id);
  }

  // Start (if initiator) or prepare (if responder) the pinned Pure-PQC Datagram tunnel.
  startPeerPqcState(ep, normalizedPeer);

  // Organically initiate an opportunistic unordered WebRTC DataChannel (`os-overlay-l3`):
  // - browser-to-browser uses deterministic offerer tie-break (`ep.endpoint_id < peer.endpoint_id`)
  // - browser-to-native opportunistically offers and falls back transparently to OverlayRelay WS
  //   when the native peer does not complete ICE.
  if (
    hostCtx.openWebRtcBroker &&
    (peer.host_kind !== 'browser' || ep.endpoint_id < peer.endpoint_id)
  ) {
    void ensureRtcPeer(ep, peer.endpoint_id, 'offerer');
  }
}

async function handleIncomingSignal(ep, fromEndpointId, payload) {
  if (ep.closed || !payload || typeof payload !== 'object') return;
  if (payload.type === 'pqc_hello' && typeof payload.data === 'string') {
    let remoteIsInit = false;
    try {
      remoteIsInit = ep.pqcMod.wasm_is_initiator(fromEndpointId, ep.endpoint_id);
    } catch {
      return;
    }
    // Deterministic glare tie-break: only the lexicographically lower endpoint ID may initiate!
    if (!remoteIsInit) {
      ep.debug.glareIgnored += 1;
      return;
    }
    const state = ep.pqcPeers.get(fromEndpointId);
    if (!state) {
      ep.debug.authFailures += 1;
      return;
    }
    let msg1;
    try {
      msg1 = ep.pqcMod.wasm_decode_base64url(payload.data);
    } catch {
      ep.debug.authFailures += 1;
      return;
    }
    const seedCopy = ep.identitySeed.slice();
    let responder;
    try {
      const includeLocalPk = !state.peerPublicKey;
      responder = ep.pqcMod.WasmTunnelResponder.accept_with_cache(
        seedCopy,
        state.prologue,
        'datagram',
        state.peerPublicKey,
        state.peerPublicKey ? null : state.peerKeyId,
        includeLocalPk,
        null,
        msg1,
        ep.nonceCache,
      );
    } catch (err) {
      ep.debug.authFailures += 1;
      ep.debug.signalErrors.push({ errno: 'EACCES', message: String(err) });
      return;
    } finally {
      seedCopy.fill(0);
    }
    // Replace any prior responder/session state, remaining unestablished until ClientFinished!
    clearPeerRekeyTimer(state);
    state.rekeyExhaustedCycles = 0;
    state.rekeyDesired = false;
    state.rekeyCooldownUntil = 0;
    state.lastCompletedRekeyEpoch = 0;
    if (state.responder) {
      try { state.responder.free(); } catch {}
      state.responder = null;
    }
    if (state.session) {
      try { state.session.close(); } catch {}
      try { state.session.free(); } catch {}
      state.session = null;
    }
    state.responder = responder;
    sendOrRetryHandshakeSignal(ep, state, 'pqc_server_hello', responder.server_hello());
    return;
  }

  if (payload.type === 'pqc_rehandshake') {
    const state = ep.pqcPeers.get(fromEndpointId);
    const minInterval = Math.min(MAX_REKEY_RETRY_MS, ep.rekeyRetryBaseMs * 4);
    if (
      state &&
      state.role === 'initiator' &&
      Date.now() - state.lastRehandshakeAt >= minInterval
    ) {
      recoverPeerViaFreshHandshake(ep, state);
    }
    return;
  }

  if (payload.type === 'pqc_server_hello' && typeof payload.data === 'string') {
    ackPeerSignals(ep, fromEndpointId, ['pqc_hello']);
    const state = ep.pqcPeers.get(fromEndpointId);
    if (!state || state.role !== 'initiator' || !state.initiator) {
      ep.debug.authFailures += 1;
      return;
    }
    let msg2;
    try {
      msg2 = ep.pqcMod.wasm_decode_base64url(payload.data);
    } catch {
      ep.debug.authFailures += 1;
      return;
    }
    let session;
    try {
      session = state.initiator.finish(msg2);
    } catch (err) {
      ep.debug.authFailures += 1;
      ep.debug.signalErrors.push({ errno: 'EACCES', message: String(err) });
      return;
    } finally {
      try { state.initiator.free(); } catch {}
      state.initiator = null;
    }
    const cf = session.take_client_finished();
    if (!cf) {
      try { session.close(); } catch {}
      try { session.free(); } catch {}
      ep.debug.authFailures += 1;
      return;
    }
    state.session = session;
    if (!sendOrRetryHandshakeSignal(ep, state, 'pqc_client_finished', cf)) {
      state.session = null;
      if (state.pendingClientFinished) {
        state.pendingClientFinished.fill(0);
        state.pendingClientFinished = null;
      }
      try { session.close(); } catch {}
      try { session.free(); } catch {}
      return;
    }
    ep.debug.pqcHandshakesCompleted += 1;
    if (!hasPendingClientFinished(ep, fromEndpointId)) {
      flushPendingTx(ep, state);
    }
    return;
  }

  if (payload.type === 'pqc_client_finished' && typeof payload.data === 'string') {
    ackPeerSignals(ep, fromEndpointId, ['pqc_server_hello']);
    const state = ep.pqcPeers.get(fromEndpointId);
    if (!state || state.role !== 'responder' || !state.responder) {
      ep.debug.authFailures += 1;
      return;
    }
    let cf;
    try {
      cf = ep.pqcMod.wasm_decode_base64url(payload.data);
    } catch {
      ep.debug.authFailures += 1;
      return;
    }
    let session;
    try {
      session = state.responder.finish(cf);
    } catch (err) {
      ep.debug.authFailures += 1;
      ep.debug.signalErrors.push({ errno: 'EACCES', message: String(err) });
      return;
    }
    try { state.responder.free(); } catch {}
    state.responder = null;
    state.session = session;
    ep.debug.pqcHandshakesCompleted += 1;
    flushPendingTx(ep, state);
    return;
  }

  if (payload.sdp || payload.candidate) {
    const rtc = await ensureRtcPeer(ep, fromEndpointId, 'answerer');
    if (rtc) {
      try { rtc.port.postMessage({ type: 'signal', payload }); } catch {}
    }
  }
}

export function bindTunId(endpointId, tunId) {
  const ep = byEndpoint.get(endpointId);
  if (!ep) return;
  ep.tunId = tunId;
  byTunId.set(tunId, ep);
}

/**
 * Explicitly initiate a fresh ephemeral ML-KEM-1024 Post-Compromise Security (PCS) rekey
 * with `peerEndpointId` (retaining the prior epoch in the 2-epoch datagram receive window).
 */
export function initiatePeerRekey(endpointId, peerEndpointId) {
  const ep = byEndpoint.get(endpointId);
  if (!ep || ep.closed) {
    throw Object.assign(new Error('overlay endpoint not active'), { errno: 'ENOTCONN' });
  }
  const state = ep.pqcPeers.get(peerEndpointId);
  if (!state || !state.session || !state.session.is_established()) {
    throw Object.assign(new Error('peer PQC tunnel not established'), { errno: 'ENOTCONN' });
  }
  return initiatePeerRekeyInternal(ep, state, { explicit: true });
}

export function sendOverlayTx(tunId, pktBytes) {
  const ep = byTunId.get(tunId);
  if (!ep || ep.closed || !wsIsOpen(ep.ws)) {
    throw Object.assign(new Error('overlay disconnected'), { errno: 'ENOTCONN' });
  }
  const pkt = pktBytes instanceof Uint8Array ? pktBytes : new Uint8Array(pktBytes);
  if (pkt.length > ep.mtu) {
    recordDrop(ep, 'exceeds_mtu');
    return true;
  }
  const pktInfo = packetIpInfo(pkt);
  if (!pktInfo) {
    recordDrop(ep, 'malformed_header');
    return true;
  }
  if (
    !ipAllowedByCidrs(ep.localAllowedPeerCidrs, pktInfo.version, pktInfo.dstBytes) ||
    !ipAllowedByCidrs(ep.credentialAllowedPeerCidrs, pktInfo.version, pktInfo.dstBytes)
  ) {
    ep.debug.cidrPolicyDropped += 1;
    recordDrop(ep, 'outside_cidr');
    return true;
  }
  const peerId = ep.peerIdByIp.get(pktInfo.dstKey);
  if (!peerId) {
    recordDrop(ep, 'no_route');
    return true;
  }
  const state = ep.pqcPeers.get(peerId);
  if (!state) {
    recordDrop(ep, 'no_route');
    return true;
  }

  // NEVER transmit plaintext before the 3-flight PQC tunnel is established, and do NOT transmit
  // bare `FRAME_DATA` before `pqc_client_finished` has left the local signaling queue (`#850`).
  if (!state.session || !state.session.is_established() || hasPendingClientFinished(ep, peerId)) {
    if (state.pendingTx.length >= MAX_PENDING_TX_PER_PEER) {
      return false; // EAGAIN backpressure while handshake is in flight
    }
    state.pendingTx.push(pkt.slice());
    return true;
  }

  const atHardLimit = sessionWouldExceedEpoch(state.session, pkt.length);
  if (
    (state.session.needs_rekey() || atHardLimit) &&
    !state.session.has_pending_rekey() &&
    Date.now() >= state.rekeyCooldownUntil
  ) {
    try {
      initiatePeerRekeyInternal(ep, state);
    } catch {
      ep.debug.rekeyDispatchFailures += 1;
      recoverPeerViaFreshHandshake(ep, state);
    }
  }
  if (!state.session || !state.session.is_established() || atHardLimit || state.pendingTx.length > 0) {
    if (state.pendingTx.length >= MAX_PENDING_TX_PER_PEER) {
      return false; // EAGAIN backpressure while automatic PCS rekey completes
    }
    state.pendingTx.push(pkt.slice());
    return true;
  }
  let ct;
  try {
    ct = state.session.seal(pkt);
  } catch (err) {
    if (isEpochLimitError(err)) {
      if (!state.session.has_pending_rekey() && Date.now() >= state.rekeyCooldownUntil) {
        try {
          initiatePeerRekeyInternal(ep, state);
        } catch {
          recoverPeerViaFreshHandshake(ep, state);
        }
      }
      if (state.pendingTx.length >= MAX_PENDING_TX_PER_PEER) {
        return false;
      }
      state.pendingTx.push(pkt.slice());
      return true;
    }
    throw err;
  }
  const framed = encodePqcEnvelope(ep.endpoint_id, peerId, ct);
  return dispatchEncryptedEnvelope(ep, peerId, framed);
}

function sendDetachRequest(ep) {
  const fetchFn = getFetch();
  if (typeof fetchFn !== 'function') return Promise.resolve();
  const p = fetchFn('/api/overlay/detach', {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      'X-Process-Token': ep.token,
      'X-OS-Instance': ep.instance_id,
    },
    body: JSON.stringify({
      endpoint_id: ep.endpoint_id,
      lease_id: ep.lease_id,
      network: ep.network,
    }),
  })
    .catch(() => {})
    .finally(() => {
      pendingDetaches.delete(p);
    });
  pendingDetaches.add(p);
  return p;
}

export async function flushOverlayDetaches(timeoutMs = 3000) {
  if (pendingDetaches.size === 0) return;
  const inFlight = Array.from(pendingDetaches);
  let timer = null;
  try {
    await Promise.race([
      Promise.allSettled(inFlight),
      new Promise(resolve => {
        timer = setTimeout(resolve, timeoutMs);
      }),
    ]);
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

function teardownEndpoint(ep, sendDetach) {
  if (ep.closed) return;
  ep.closed = true;
  if (ep.renewTimer) {
    clearInterval(ep.renewTimer);
    ep.renewTimer = null;
  }
  if (ep.signalTimer) {
    clearTimeout(ep.signalTimer);
    ep.signalTimer = null;
  }
  if (ep.controlTimer) {
    clearTimeout(ep.controlTimer);
    ep.controlTimer = null;
  }
  ep.signalQueue.length = 0;
  ep.recentSentSignals.length = 0;
  ep.pendingControlEnvelopes.length = 0;
  byEndpoint.delete(ep.endpoint_id);
  if (ep.tunId != null) byTunId.delete(ep.tunId);
  for (const peerId of Array.from(ep.pqcPeers.keys())) {
    removePeerTunnel(ep, peerId);
  }
  if (ep.nonceCache) {
    try { ep.nonceCache.free(); } catch {}
    ep.nonceCache = null;
  }
  if (ep.identitySeed) {
    ep.identitySeed.fill(0);
  }
  for (const peerId of Array.from(ep.rtcPeers.keys())) {
    cleanupPeerRtc(ep, peerId);
  }
  ep.pendingRtcPeers.clear();
  try { ep.wt?.close(); } catch {}
  try { ep.ws?.close(1000, 'detach'); } catch {}
  if (sendDetach) {
    sendDetachRequest(ep);
  }
}

export function closeOverlayTun(tunId, endpointId) {
  const ep = (tunId != null ? byTunId.get(tunId) : null) || (endpointId ? byEndpoint.get(endpointId) : null);
  if (ep) teardownEndpoint(ep, true);
}

export function detachAllOverlays() {
  for (const ep of Array.from(byEndpoint.values())) {
    teardownEndpoint(ep, true);
  }
}

export function getOverlayDebugState() {
  return {
    loaded: true,
    activeCount: byEndpoint.size,
    endpoints: Array.from(byEndpoint.values()).map(ep => {
      const peerEpochs = {};
      let pqcEstablishedPeers = 0;
      for (const [pid, st] of ep.pqcPeers.entries()) {
        if (st.session && st.session.is_established()) {
          pqcEstablishedPeers += 1;
          peerEpochs[pid] = {
            send: st.session.send_epoch(),
            recv: st.session.recv_epoch(),
            role: st.role,
            sas: st.session.sas_fingerprint(),
            pendingRekey: Boolean(st.session.has_pending_rekey()),
          };
        }
      }
      return {
        endpoint_id: ep.debug.endpoint_id,
        tenant: ep.debug.tenant,
        network: ep.debug.network,
        ip: ep.debug.ip,
        ipv6: ep.debug.ipv6,
        outerMtu: ep.debug.outerMtu,
        innerMtu: ep.debug.innerMtu,
        allowedPeerCidrs: ep.debug.allowedPeerCidrs.slice(),
        keyIdHex: ep.debug.keyIdHex,
        relaySessionNonce: ep.debug.relaySessionNonce,
        activeMode: ep.debug.activeMode,
        fallbackToWs: ep.debug.fallbackToWs,
        webrtcAttempts: ep.debug.webrtcAttempts,
        dcConfig: ep.debug.dcConfig,
        signalsSent: ep.debug.signalsSent,
        signalsReceived: ep.debug.signalsReceived,
        signalErrors: ep.debug.signalErrors.slice(),
        signalRetriesScheduled: ep.debug.signalRetriesScheduled,
        signalRetriesExhausted: ep.debug.signalRetriesExhausted,
        rtcRxPackets: ep.debug.rtcRxPackets,
        rtcTxPackets: ep.debug.rtcTxPackets,
        wtRxPackets: ep.debug.wtRxPackets,
        wtTxPackets: ep.debug.wtTxPackets,
        wsRxPackets: ep.debug.wsRxPackets,
        wsTxPackets: ep.debug.wsTxPackets,
        pqcEstablishedPeers,
        peerEpochs,
        pqcHandshakesCompleted: ep.debug.pqcHandshakesCompleted,
        pqcRekeysInitiated: ep.debug.pqcRekeysInitiated,
        pqcRekeysRetransmitted: ep.debug.pqcRekeysRetransmitted,
        pqcRekeysCompleted: ep.debug.pqcRekeysCompleted,
        rekeyDispatchFailures: ep.debug.rekeyDispatchFailures,
        rekeyRetriesExhausted: ep.debug.rekeyRetriesExhausted,
        glareIgnored: ep.debug.glareIgnored,
        plaintextDropped: ep.debug.plaintextDropped,
        preEstablishedDropped: ep.debug.preEstablishedDropped,
        spoofedInnerIpDropped: ep.debug.spoofedInnerIpDropped,
        cidrPolicyDropped: ep.debug.cidrPolicyDropped,
        authFailures: ep.debug.authFailures,
      };
    }),
  };
}
