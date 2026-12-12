// Browser Remote Varlink over Pure-PQC `pqc-tunnel` Stream E2EE (`Phase 6 #137`).
//
// Security invariants:
// - Lazily loads `dist/pqc-tunnel.js` + `dist/pqc_tunnel_bg.wasm` strictly on demand via
//   `web/pqc-tunnel-client.js::loadPqcTunnel()` (zero `client_kernel_bg.wasm` bloat).
// - Exchanges NUL-delimited (`\0`) Varlink JSON frames exclusively inside authenticated
//   `pqc-tunnel` Stream mode frames (`ML-KEM-1024 + ML-DSA-87 + HKDF-SHA-384 + AES-256-GCM`).
// - Responder ALWAYS requires a bounded `WasmNonceReplayCache` (`accept_with_cache`) and
//   strips `_auth` (`RemoteAuthEnvelope`) from call parameters BEFORE authorization or dispatch.
// - Responder ALWAYS verifies remote calls against `POST /api/varlink/authorize` (or an
//   injected verifier in unit tests) with `credentials: 'omit'` (never ambient cookies) and
//   NEVER touches local `/run/systemd/<iface>` sockets unless authorization returns `allowed === true`.

import { loadPqcTunnel } from '../pqc-tunnel-client.js';

export const MAX_VARLINK_FRAME_BYTES = 4 * 1024 * 1024;
export const REMOTE_AUTH_PARAM_KEY = '_auth';
export const VARLINK_PROLOGUE_KIND = 'varlink';
export const VARLINK_SOCKET_DIR = '/run/systemd';

export const ERR_INTERFACE_NOT_FOUND = 'org.varlink.service.InterfaceNotFound';
export const ERR_METHOD_NOT_FOUND = 'org.varlink.service.MethodNotFound';
export const ERR_INVALID_PARAMETER = 'org.varlink.service.InvalidParameter';
export const ERR_PERMISSION_DENIED = 'org.varlink.service.PermissionDenied';

export const BUILTIN_SYSTEMD_INTERFACES = Object.freeze([
  'io.systemd.Manager',
  'io.systemd.Boot',
  'io.systemd.SysUpdate',
  'io.systemd.Sysext',
  'io.systemd.Confext',
  'io.systemd.Home',
  'io.systemd.Credentials',
  'io.systemd.Repart',
]);

export const ORG_VARLINK_SERVICE_INTERFACE = 'org.varlink.service';

export const AGGREGATED_VARLINK_INTERFACES = Object.freeze([
  ORG_VARLINK_SERVICE_INTERFACE,
  ...BUILTIN_SYSTEMD_INTERFACES,
]);

const ALLOWED_INTROSPECTION_INTERFACES = new Set(AGGREGATED_VARLINK_INTERFACES);
const BUILTIN_SYSTEMD_INTERFACE_SET = new Set(BUILTIN_SYSTEMD_INTERFACES);

function buildAggregatedGetInfoReply(baseInfo = null) {
  const info = isPlainObject(baseInfo) ? baseInfo : {};
  const ifaceSet = new Set(AGGREGATED_VARLINK_INTERFACES);
  if (Array.isArray(info.interfaces)) {
    for (const name of info.interfaces) {
      if (typeof name === 'string' && name) ifaceSet.add(name);
    }
  }
  return {
    ok: true,
    error: null,
    parameters: {
      vendor: typeof info.vendor === 'string' && info.vendor ? info.vendor : 'os',
      product: typeof info.product === 'string' && info.product ? info.product : 'os-varlinkd',
      version: typeof info.version === 'string' && info.version ? info.version : '0.1.0',
      url: typeof info.url === 'string' && info.url ? info.url : 'https://varlink.org',
      interfaces: Array.from(ifaceSet),
    },
  };
}

function resolveIntrospectionSocketInterface(params, defaultSocketInterface = ORG_VARLINK_SERVICE_INTERFACE) {
  const requested = isPlainObject(params) && Object.hasOwn(params, 'interface') ? params.interface : null;
  if (typeof requested !== 'string' || !requested) {
    return {
      ok: false,
      error: ERR_INVALID_PARAMETER,
      parameters: { parameter: 'interface', reason: 'missing required string parameter "interface"' },
    };
  }
  if (!ALLOWED_INTROSPECTION_INTERFACES.has(requested)) {
    return {
      ok: false,
      error: ERR_INTERFACE_NOT_FOUND,
      parameters: { interface: requested },
    };
  }
  if (requested === ORG_VARLINK_SERVICE_INTERFACE) {
    return {
      ok: true,
      socketInterface: BUILTIN_SYSTEMD_INTERFACE_SET.has(defaultSocketInterface)
        ? defaultSocketInterface
        : 'io.systemd.Manager',
    };
  }
  return {
    ok: true,
    socketInterface: requested,
  };
}

// Mirror of `crates/varlink/src/authz.rs` target parameter mapping so the responder
// forwards exact `target` alongside `parameters` to `POST /api/varlink/authorize`.
// Note: `Boot.FactoryReset` and all `Sysext.*` / `Confext.*` methods use `host_target()` in
// `crates/varlink/src/authz.rs` and MUST NOT appear here.
const METHOD_TARGET_PARAMS = Object.freeze({
  'io.systemd.Manager.GetUnitStatus': 'unit',
  'io.systemd.Manager.StartUnit': 'unit',
  'io.systemd.Manager.StopUnit': 'unit',
  'io.systemd.Manager.RestartUnit': 'unit',
  'io.systemd.Manager.ReloadUnit': 'unit',
  'io.systemd.Boot.SoftRebootCheck': 'entry',
  'io.systemd.Boot.SoftRebootPrepare': 'entry',
  'io.systemd.SysUpdate.Update': 'entry',
  'io.systemd.Home.Inspect': 'user',
  'io.systemd.Home.Activate': 'user',
  'io.systemd.Home.Deactivate': 'user',
  'io.systemd.Home.Create': 'user',
  'io.systemd.Home.Remove': 'user',
  'io.systemd.Credentials.List': 'unit',
  'io.systemd.Credentials.Encrypt': 'unit',
  'io.systemd.Credentials.Decrypt': 'unit',
  'io.systemd.Repart.Inspect': 'volume',
  'io.systemd.Repart.Grow': 'volume',
});

const INTERFACE_NAME_RE = /^[a-z](?:[a-z0-9]|-(?=[a-z0-9]))*(?:\.[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9]))*)+$/;
const MEMBER_NAME_RE = /^[A-Z][A-Za-z0-9]*$/;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

let sharedNonceCache = null;

function getSharedNonceCache(pqcMod) {
  if (!sharedNonceCache) {
    sharedNonceCache = new pqcMod.WasmNonceReplayCache(4096);
  }
  return sharedNonceCache;
}

export function resetSharedNonceCacheForTests() {
  if (sharedNonceCache) {
    try { sharedNonceCache.free(); } catch {}
    sharedNonceCache = null;
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function randomBytes(length) {
  const out = new Uint8Array(length);
  if (globalThis.crypto?.getRandomValues) {
    globalThis.crypto.getRandomValues(out);
    return out;
  }
  throw new Error('crypto.getRandomValues is unavailable for Varlink pqc-tunnel nonces.');
}

function randomUuid() {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  const bytes = randomBytes(16);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function toUint8Array(input, label = 'bytes') {
  if (input instanceof Uint8Array) return input;
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (input instanceof ArrayBuffer) {
    return new Uint8Array(input);
  }
  throw new TypeError(`${label} must be a Uint8Array or ArrayBuffer`);
}

function bytesToBase64(bytes) {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function isValidInterfaceName(name) {
  return typeof name === 'string'
    && name.length > 0
    && name.length <= 255
    && INTERFACE_NAME_RE.test(name);
}

export function splitQualifiedMethod(qualified) {
  if (typeof qualified !== 'string' || !qualified || qualified.includes('\0')) return null;
  const dot = qualified.lastIndexOf('.');
  if (dot <= 0 || dot >= qualified.length - 1) return null;
  const iface = qualified.slice(0, dot);
  const member = qualified.slice(dot + 1);
  if (!isValidInterfaceName(iface) || !MEMBER_NAME_RE.test(member)) return null;
  return { interfaceName: iface, memberName: member };
}

/**
 * Normalize `(interfaceName, method)` into `{ socketInterface, methodInterface, qualifiedMethod }`.
 *
 * Accepts either:
 * - `method = "io.systemd.Boot.GetStatus"` (with `interfaceName` optional or `"io.systemd.Boot"`)
 * - `interfaceName = "io.systemd.Boot", method = "GetStatus"`
 * - `interfaceName = "io.systemd.Boot", method = "org.varlink.service.GetInfo"`
 */
export function resolveQualifiedCall(interfaceName, method) {
  if (typeof method !== 'string' || !method.trim()) {
    throw new TypeError('Varlink method name must be a non-empty string.');
  }
  const trimmedMethod = method.trim();
  const trimmedIface = typeof interfaceName === 'string' && interfaceName.trim()
    ? interfaceName.trim()
    : null;
  if (trimmedIface !== null && !isValidInterfaceName(trimmedIface)) {
    throw new TypeError(`Invalid Varlink interface name: '${trimmedIface}'`);
  }

  const split = splitQualifiedMethod(trimmedMethod);
  if (split) {
    if (
      trimmedIface
      && trimmedIface !== split.interfaceName
      && split.interfaceName !== 'org.varlink.service'
    ) {
      throw new TypeError(
        `Varlink interfaceName '${trimmedIface}' conflicts with method '${trimmedMethod}'`,
      );
    }
    const socketInterface = trimmedIface ?? split.interfaceName;
    return {
      socketInterface,
      methodInterface: split.interfaceName,
      qualifiedMethod: trimmedMethod,
    };
  }

  if (!trimmedIface) {
    throw new TypeError(
      `Varlink method '${trimmedMethod}' must be fully-qualified (<interface>.<Method>) or paired with interfaceName`,
    );
  }
  if (!MEMBER_NAME_RE.test(trimmedMethod)) {
    throw new TypeError(`Invalid Varlink method member name: '${trimmedMethod}'`);
  }
  return {
    socketInterface: trimmedIface,
    methodInterface: trimmedIface,
    qualifiedMethod: `${trimmedIface}.${trimmedMethod}`,
  };
}

export function socketPathForInterface(interfaceName) {
  if (!isValidInterfaceName(interfaceName)) {
    throw new TypeError(`Invalid Varlink interface name: '${interfaceName}'`);
  }
  return `${VARLINK_SOCKET_DIR}/${interfaceName}`;
}

/**
 * Encode a Varlink JSON message object into a bounded NUL-delimited (`\0`) UTF-8 wire frame.
 */
export function encodeVarlinkFrame(message) {
  if (!isPlainObject(message)) {
    throw new TypeError('Varlink frame message must be a JSON object.');
  }
  const payload = textEncoder.encode(JSON.stringify(message));
  if (payload.byteLength === 0) {
    throw new Error('Varlink frame payload must not be empty.');
  }
  if (payload.byteLength >= MAX_VARLINK_FRAME_BYTES) {
    throw new Error(`Varlink frame exceeds maximum allowed ${MAX_VARLINK_FRAME_BYTES} bytes.`);
  }
  if (payload.includes(0)) {
    throw new Error('Embedded NUL byte inside Varlink frame payload.');
  }
  const frame = new Uint8Array(payload.byteLength + 1);
  frame.set(payload, 0);
  frame[payload.byteLength] = 0;
  return frame;
}

/**
 * Decode a single complete NUL-delimited (`\0`) Varlink wire frame into a plain JSON object.
 */
export function decodeVarlinkFrame(frameInput) {
  const frame = toUint8Array(frameInput, 'frame');
  if (frame.byteLength === 0) {
    throw new Error('Empty Varlink frame.');
  }
  if (frame.byteLength > MAX_VARLINK_FRAME_BYTES) {
    throw new Error(`Varlink frame exceeds maximum allowed ${MAX_VARLINK_FRAME_BYTES} bytes.`);
  }
  if (frame[frame.byteLength - 1] !== 0) {
    throw new Error('Varlink frame missing trailing NUL (0x00) delimiter.');
  }
  const payload = frame.subarray(0, frame.byteLength - 1);
  if (payload.byteLength === 0) {
    throw new Error('Empty Varlink frame payload.');
  }
  if (payload.includes(0)) {
    throw new Error('Embedded NUL byte inside Varlink frame payload.');
  }
  const jsonText = textDecoder.decode(payload);
  const parsed = JSON.parse(jsonText);
  if (!isPlainObject(parsed)) {
    throw new Error('Varlink wire message must be a JSON object.');
  }
  return parsed;
}

/**
 * Extract and strip `_auth` (`RemoteAuthEnvelope`) from a Varlink call parameter object
 * so method handlers NEVER observe transport authentication metadata.
 */
export function extractAndStripRemoteAuth(parameters) {
  if (parameters === undefined || parameters === null) {
    return { auth: null, parameters: Object.create(null) };
  }
  if (!isPlainObject(parameters)) {
    throw Object.assign(new Error('Varlink call parameters must be a JSON object.'), {
      varlinkError: ERR_INVALID_PARAMETER,
      parameter: 'parameters',
    });
  }
  const stripped = Object.create(null);
  let rawAuth = null;
  for (const [key, val] of Object.entries(parameters)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      throw Object.assign(new Error(`Forbidden Varlink parameter key '${key}'.`), {
        varlinkError: ERR_INVALID_PARAMETER,
        parameter: key,
      });
    }
    if (key === REMOTE_AUTH_PARAM_KEY) {
      rawAuth = val;
    } else {
      stripped[key] = val;
    }
  }
  if (rawAuth === null || rawAuth === undefined) {
    return { auth: null, parameters: stripped };
  }
  if (!isPlainObject(rawAuth)) {
    throw Object.assign(new Error('Varlink _auth envelope must be a JSON object.'), {
      varlinkError: ERR_INVALID_PARAMETER,
      parameter: '_auth',
    });
  }
  const bearerJwt = typeof rawAuth.bearer_jwt === 'string' ? rawAuth.bearer_jwt : '';
  if (!bearerJwt || bearerJwt.length > 16384 || /[\x00-\x20\x7f]/.test(bearerJwt)) {
    throw Object.assign(new Error('Invalid or missing bearer_jwt in _auth envelope.'), {
      varlinkError: ERR_PERMISSION_DENIED,
    });
  }
  const orgId = rawAuth.org_id === undefined || rawAuth.org_id === null ? null : String(rawAuth.org_id);
  if (orgId !== null && (!orgId || orgId.length > 128 || /[\x00-\x20\x7f]/.test(orgId))) {
    throw Object.assign(new Error('Invalid _auth.org_id.'), {
      varlinkError: ERR_INVALID_PARAMETER,
      parameter: '_auth.org_id',
    });
  }
  const targetHost = rawAuth.target_host === undefined || rawAuth.target_host === null
    ? null
    : String(rawAuth.target_host);
  if (targetHost !== null && (!targetHost || targetHost.length > 256 || /[\x00-\x20\x7f]/.test(targetHost))) {
    throw Object.assign(new Error('Invalid _auth.target_host.'), {
      varlinkError: ERR_INVALID_PARAMETER,
      parameter: '_auth.target_host',
    });
  }
  // B1 invariant: NEVER extract or trust caller-supplied `_auth.resource_id`.
  // Authorization `resource_id` is derived strictly from the responder's pinned `hostOrgId`.
  return {
    auth: {
      bearer_jwt: bearerJwt,
      ...(orgId ? { org_id: orgId } : {}),
      ...(targetHost ? { target_host: targetHost } : {}),
    },
    parameters: stripped,
  };
}

function extractTargetFromParams(qualifiedMethod, params, fallbackTarget = null) {
  const paramKey = Object.hasOwn(METHOD_TARGET_PARAMS, qualifiedMethod)
    ? METHOD_TARGET_PARAMS[qualifiedMethod]
    : null;
  if (paramKey) {
    if (isPlainObject(params) && Object.hasOwn(params, paramKey) && typeof params[paramKey] === 'string' && params[paramKey]) {
      return params[paramKey];
    }
    return null;
  }
  return typeof fallbackTarget === 'string' && fallbackTarget ? fallbackTarget : null;
}

function normalizeVarlinkResponseObject(decoded) {
  if (typeof decoded.error === 'string') {
    const params = isPlainObject(decoded.parameters) ? decoded.parameters : {};
    return {
      ok: false,
      error: decoded.error,
      parameters: params,
      reason: typeof params.reason === 'string' ? params.reason : decoded.error,
    };
  }
  const params = isPlainObject(decoded.parameters) ? decoded.parameters : {};
  return {
    ok: true,
    error: null,
    parameters: params,
    ...(decoded.continues === true ? { continues: true } : {}),
  };
}

async function defaultAuthorizeRemoteCall(authRequest, { authorizeUrl = '/api/varlink/authorize', fetchFn } = {}) {
  const doFetch = fetchFn ?? globalThis.fetch;
  if (typeof doFetch !== 'function') {
    return {
      allowed: false,
      httpStatus: 503,
      error: ERR_PERMISSION_DENIED,
      reason: 'fetch is unavailable to contact /api/varlink/authorize',
    };
  }
  const resp = await doFetch(authorizeUrl, {
    method: 'POST',
    credentials: 'omit',
    redirect: 'error',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${authRequest.bearer_jwt}`,
    },
    body: JSON.stringify(authRequest),
  });
  let body = null;
  try {
    body = await resp.json();
  } catch {
    body = null;
  }
  if (resp.ok && body?.allowed === true) {
    return { ...body, allowed: true, httpStatus: resp.status };
  }
  const errorName = typeof body?.error === 'string' && body.error.includes('.')
    ? body.error
    : ERR_PERMISSION_DENIED;
  const reason = typeof body?.reason === 'string' && body.reason
    ? body.reason
    : `Varlink authorization denied (HTTP ${resp.status})`;
  return {
    ...(isPlainObject(body) ? body : {}),
    allowed: false,
    httpStatus: resp.status,
    error: errorName,
    parameters: isPlainObject(body?.parameters) ? body.parameters : { reason },
    reason,
  };
}

// ---------------------------------------------------------------------------
// Local AF_UNIX Socket Varlink Client RPC (`/run/systemd/<interface>`)
// ---------------------------------------------------------------------------

/**
 * Execute a NUL-delimited Varlink RPC directly over a local guest Unix-domain socket
 * (`/run/systemd/<interfaceName>`) using the client-kernel `mountSocketOp` adapter.
 */
export async function localVarlinkSocketCall({
  socketOp,
  interfaceName,
  method,
  parameters = {},
  timeoutMs = 15000,
}) {
  if (typeof socketOp !== 'function') {
    throw new TypeError('localVarlinkSocketCall requires a socketOp function.');
  }
  const { socketInterface, qualifiedMethod } = resolveQualifiedCall(interfaceName, method);
  const { parameters: sanitizedParams } = extractAndStripRemoteAuth(parameters);

  if (
    qualifiedMethod === 'org.varlink.service.GetInfo'
    && socketInterface === ORG_VARLINK_SERVICE_INTERFACE
  ) {
    return buildAggregatedGetInfoReply();
  }

  let effectiveSocketInterface = socketInterface;
  if (qualifiedMethod === 'org.varlink.service.GetInterfaceDescription') {
    const routed = resolveIntrospectionSocketInterface(sanitizedParams, socketInterface);
    if (!routed.ok) {
      return {
        ok: false,
        error: routed.error,
        parameters: routed.parameters,
        reason: typeof routed.parameters.reason === 'string' ? routed.parameters.reason : routed.error,
      };
    }
    effectiveSocketInterface = routed.socketInterface;
  } else if (effectiveSocketInterface === ORG_VARLINK_SERVICE_INTERFACE) {
    return {
      ok: false,
      error: ERR_METHOD_NOT_FOUND,
      parameters: { method: qualifiedMethod },
      reason: ERR_METHOD_NOT_FOUND,
    };
  }

  const sockPath = socketPathForInterface(effectiveSocketInterface);
  const requestFrame = encodeVarlinkFrame({
    method: qualifiedMethod,
    parameters: sanitizedParams,
  });

  const created = await socketOp({ op: 'create', sockType: 1 });
  const sockId = created?.sockId;
  if (sockId == null) {
    throw Object.assign(new Error(`Failed to create AF_UNIX socket for ${sockPath}`), { errno: 'EIO' });
  }

  const deadline = Date.now() + Math.max(500, Number(timeoutMs) || 15000);
  try {
    for (;;) {
      try {
        await socketOp({ op: 'connect', sockId, path: sockPath });
        break;
      } catch (err) {
        if (Date.now() >= deadline) throw err;
        if (err?.errno === 'ENOENT' || err?.errno === 'ECONNREFUSED' || err?.errno === 'EAGAIN') {
          await new Promise(r => setTimeout(r, 20));
          continue;
        }
        throw err;
      }
    }

    let sent = 0;
    while (sent < requestFrame.byteLength) {
      const slice = requestFrame.subarray(sent, Math.min(requestFrame.byteLength, sent + 8192));
      try {
        const res = await socketOp({
          op: 'sendmsg',
          sockId,
          fds: [],
          data: bytesToBase64(slice),
        });
        if (!res?.sent) {
          throw Object.assign(new Error(`Short write on ${sockPath}`), { errno: 'EPIPE' });
        }
        sent += res.sent;
      } catch (err) {
        if (err?.errno === 'EAGAIN' && Date.now() < deadline) {
          await new Promise(r => setTimeout(r, 10));
          continue;
        }
        throw err;
      }
    }

    const chunks = [];
    let totalBytes = 0;
    for (;;) {
      if (Date.now() >= deadline) {
        throw Object.assign(new Error(`Timed out waiting for Varlink reply from ${sockPath}`), {
          errno: 'ETIMEDOUT',
        });
      }
      const res = await socketOp({
        op: 'recvmsg',
        sockId,
        sabStream: true,
        bufLen: 16384,
        maxFds: 0,
      });
      if (res?.wouldBlock) {
        await new Promise(r => setTimeout(r, 10));
        continue;
      }
      const chunk = base64ToBytes(res?.data || '');
      if (chunk.byteLength === 0) {
        throw Object.assign(new Error(`Unexpected EOF reading Varlink reply from ${sockPath}`), {
          errno: 'ECONNRESET',
        });
      }
      const nulIdx = chunk.indexOf(0);
      const keep = nulIdx >= 0 ? chunk.subarray(0, nulIdx + 1) : chunk;
      totalBytes += keep.byteLength;
      if (totalBytes > MAX_VARLINK_FRAME_BYTES) {
        throw Object.assign(new Error(`Varlink reply exceeded ${MAX_VARLINK_FRAME_BYTES} bytes`), {
          errno: 'E2BIG',
        });
      }
      chunks.push(keep);
      if (nulIdx >= 0) {
        const combined = new Uint8Array(totalBytes);
        let offset = 0;
        for (const c of chunks) {
          combined.set(c, offset);
          offset += c.byteLength;
        }
        return normalizeVarlinkResponseObject(decodeVarlinkFrame(combined));
      }
    }
  } finally {
    await socketOp({ op: 'close', sockId }).catch(() => {});
  }
}

// ---------------------------------------------------------------------------
// Pure-PQC `pqc-tunnel` Stream Mode Initiator & Responder for Remote Varlink
// ---------------------------------------------------------------------------

/**
 * Initiator endpoint for Browser Remote Varlink over `pqc-tunnel` Stream E2EE.
 */
export class BrowserVarlinkTunnelInitiator {
  constructor({ pqcMod, initiator, identity, channelId, relayNonce, initiatorId, responderId }) {
    this._pqc = pqcMod;
    this._initiator = initiator;
    this._session = null;
    this._identity = identity;
    this.channelId = channelId;
    this.relayNonce = relayNonce;
    this.initiatorId = initiatorId;
    this.responderId = responderId;
    this._closed = false;
  }

  static async create(options = {}) {
    const pqcMod = options.pqcMod ?? await loadPqcTunnel(options.pqcOptions);
    const channelId = options.channelId ?? randomUuid();
    const relayNonce = options.relayNonce
      ? toUint8Array(options.relayNonce, 'relayNonce')
      : randomBytes(16);
    const initiatorId = options.initiatorId ?? `varlink-init-${randomUuid()}`;
    const responderId = options.responderId ?? `varlink-resp-${randomUuid()}`;

    let identity;
    let seedCopy = null;
    let initiator;
    try {
      if (options.identitySeed) {
        const rawSeed = toUint8Array(options.identitySeed, 'identitySeed');
        seedCopy = rawSeed.slice();
        const pub = pqcMod.wasm_identity_from_seed(seedCopy);
        identity = {
          public_key: pub.public_key,
          key_id: pub.key_id,
          key_id_hex: pub.key_id_hex,
        };
      } else {
        const generated = pqcMod.wasm_generate_identity_keypair();
        try {
          seedCopy = generated.seed.slice();
        } finally {
          generated.seed.fill(0);
        }
        identity = {
          public_key: generated.public_key,
          key_id: generated.key_id,
          key_id_hex: generated.key_id_hex,
        };
      }

      const prologue = pqcMod.wasm_build_prologue(
        VARLINK_PROLOGUE_KIND,
        channelId,
        relayNonce,
        initiatorId,
        responderId,
      );

      const peerPublicKey = options.peerPublicKey ? toUint8Array(options.peerPublicKey, 'peerPublicKey') : null;
      const peerKeyId = options.peerKeyId ? toUint8Array(options.peerKeyId, 'peerKeyId') : null;
      const includeLocalPk = options.includeLocalPk !== false;

      initiator = new pqcMod.WasmTunnelInitiator(
        seedCopy,
        prologue,
        'stream',
        peerPublicKey,
        peerPublicKey ? null : peerKeyId,
        includeLocalPk,
        null,
      );
    } finally {
      if (seedCopy) seedCopy.fill(0);
    }

    return new BrowserVarlinkTunnelInitiator({
      pqcMod,
      initiator,
      identity,
      channelId,
      relayNonce,
      initiatorId,
      responderId,
    });
  }

  get publicKey() {
    return this._identity.public_key;
  }

  get keyIdHex() {
    return this._identity.key_id_hex;
  }

  get isEstablished() {
    return Boolean(this._session && this._session.is_established());
  }

  get sasFingerprint() {
    return this._session ? this._session.sas_fingerprint() : null;
  }

  get peerKeyIdHex() {
    return this._session ? this._session.peer_key_id_hex() : null;
  }

  clientHelloBytes() {
    if (this._closed || !this._initiator) {
      throw new Error('BrowserVarlinkTunnelInitiator handshake is no longer pending.');
    }
    return this._initiator.client_hello();
  }

  finishHandshake(serverHelloBytes) {
    if (this._closed || !this._initiator) {
      throw new Error('BrowserVarlinkTunnelInitiator cannot finish handshake in current state.');
    }
    const serverHello = toUint8Array(serverHelloBytes, 'serverHello');
    const session = this._initiator.finish(serverHello);
    try { this._initiator.free(); } catch {}
    this._initiator = null;
    this._session = session;
    return {
      sasFingerprint: session.sas_fingerprint(),
      peerKeyIdHex: session.peer_key_id_hex(),
    };
  }

  takeClientFinished() {
    if (this._closed || !this._session) {
      throw new Error('BrowserVarlinkTunnelInitiator session is not established.');
    }
    return this._session.take_client_finished() ?? null;
  }

  /**
   * Encode a Varlink method call with optional `_auth` envelope as a NUL-delimited wire frame
   * and encrypt it into an authenticated `pqc-tunnel` Stream ciphertext frame.
   */
  sealCall({ interfaceName, method, parameters = {}, auth = null, piggybackClientFinished = false }) {
    if (this._closed || !this._session) {
      throw new Error('BrowserVarlinkTunnelInitiator session is not established.');
    }
    const { qualifiedMethod } = resolveQualifiedCall(interfaceName, method);
    if (!isPlainObject(parameters)) {
      throw new TypeError('Varlink parameters must be a plain JSON object.');
    }
    const wireParams = auth
      ? { ...parameters, [REMOTE_AUTH_PARAM_KEY]: auth }
      : { ...parameters };
    const frame = encodeVarlinkFrame({
      method: qualifiedMethod,
      parameters: wireParams,
    });
    try {
      return piggybackClientFinished
        ? this._session.seal_with_client_finished(frame)
        : this._session.seal(frame);
    } finally {
      frame.fill(0);
    }
  }

  /**
   * Decrypt and authenticate an inbound `pqc-tunnel` Stream frame and decode its NUL-delimited
   * Varlink reply or error payload. Throws on AEAD authentication / tampering / replay errors.
   */
  openResponse(ciphertextFrame) {
    if (this._closed || !this._session) {
      throw new Error('BrowserVarlinkTunnelInitiator session is not established.');
    }
    const raw = toUint8Array(ciphertextFrame, 'ciphertextFrame');
    const opened = this._session.open(raw);
    if (!opened || opened.kind !== 'data') {
      throw new Error(`Unexpected pqc-tunnel frame kind '${opened?.kind}' while awaiting Varlink response.`);
    }
    const pt = opened.plaintext;
    try {
      return normalizeVarlinkResponseObject(decodeVarlinkFrame(pt));
    } finally {
      if (pt instanceof Uint8Array) pt.fill(0);
    }
  }

  close() {
    if (this._closed) return;
    this._closed = true;
    if (this._identity?.seed) {
      try { this._identity.seed.fill(0); } catch {}
    }
    if (this._session) {
      try { this._session.close(); } catch {}
      try { this._session.free(); } catch {}
      this._session = null;
    }
    if (this._initiator) {
      try { this._initiator.free(); } catch {}
      this._initiator = null;
    }
  }
}

/**
 * Responder endpoint for Browser Remote Varlink over `pqc-tunnel` Stream E2EE.
 *
 * Enforces `WasmNonceReplayCache` replay rejection, strips `_auth` before dispatch,
 * authorizes via `POST /api/varlink/authorize` (or injected `authorizeFn`), and ONLY
 * forwards authorized calls to the local browser guest `/run/systemd/<iface>` handler.
 */
export class BrowserVarlinkTunnelResponder {
  constructor({
    pqcMod,
    responder,
    identity,
    channelId,
    relayNonce,
    initiatorId,
    responderId,
    authorizeUrl,
    authorizeFn,
    fetchFn,
    dispatchLocal,
    hostOrgId,
    hostId,
  }) {
    this._pqc = pqcMod;
    this._responder = responder;
    this._session = null;
    this._identity = identity;
    this.channelId = channelId;
    this.relayNonce = relayNonce;
    this.initiatorId = initiatorId;
    this.responderId = responderId;
    this._authorizeUrl = authorizeUrl;
    this._authorizeFn = authorizeFn;
    this._fetchFn = fetchFn;
    this._dispatchLocal = dispatchLocal;
    this._hostOrgId = typeof hostOrgId === 'string' && hostOrgId.trim().length > 0 ? hostOrgId.trim() : null;
    this._hostId = typeof hostId === 'string' && hostId.trim().length > 0 ? hostId.trim() : null;
    this._closed = false;
  }

  static async accept(clientHelloBytes, options = {}) {
    if (typeof options.dispatchLocal !== 'function') {
      throw new TypeError('BrowserVarlinkTunnelResponder.accept requires a dispatchLocal function.');
    }
    const pqcMod = options.pqcMod ?? await loadPqcTunnel(options.pqcOptions);
    const channelId = options.channelId;
    const relayNonce = toUint8Array(options.relayNonce, 'relayNonce');
    const initiatorId = options.initiatorId;
    const responderId = options.responderId;
    if (!channelId || !initiatorId || !responderId) {
      throw new TypeError('channelId, initiatorId, and responderId are required to build the Varlink tunnel prologue.');
    }

    let identity;
    let seedCopy = null;
    let responder;
    try {
      if (options.identitySeed) {
        const rawSeed = toUint8Array(options.identitySeed, 'identitySeed');
        seedCopy = rawSeed.slice();
        const pub = pqcMod.wasm_identity_from_seed(seedCopy);
        identity = {
          public_key: pub.public_key,
          key_id: pub.key_id,
          key_id_hex: pub.key_id_hex,
        };
      } else {
        const generated = pqcMod.wasm_generate_identity_keypair();
        try {
          seedCopy = generated.seed.slice();
        } finally {
          generated.seed.fill(0);
        }
        identity = {
          public_key: generated.public_key,
          key_id: generated.key_id,
          key_id_hex: generated.key_id_hex,
        };
      }

      const prologue = pqcMod.wasm_build_prologue(
        VARLINK_PROLOGUE_KIND,
        channelId,
        relayNonce,
        initiatorId,
        responderId,
      );

      const peerPublicKey = options.peerPublicKey ? toUint8Array(options.peerPublicKey, 'peerPublicKey') : null;
      const peerKeyId = options.peerKeyId ? toUint8Array(options.peerKeyId, 'peerKeyId') : null;
      const includeLocalPk = options.includeLocalPk !== false;
      const nonceCache = options.nonceCache ?? getSharedNonceCache(pqcMod);
      const clientHello = toUint8Array(clientHelloBytes, 'clientHello');

      responder = pqcMod.WasmTunnelResponder.accept_with_cache(
        seedCopy,
        prologue,
        'stream',
        peerPublicKey,
        peerPublicKey ? null : peerKeyId,
        includeLocalPk,
        null,
        clientHello,
        nonceCache,
      );
    } finally {
      if (seedCopy) seedCopy.fill(0);
    }

    return new BrowserVarlinkTunnelResponder({
      pqcMod,
      responder,
      identity,
      channelId,
      relayNonce,
      initiatorId,
      responderId,
      authorizeUrl: options.authorizeUrl ?? '/api/varlink/authorize',
      authorizeFn: options.authorizeFn ?? null,
      fetchFn: options.fetchFn ?? null,
      dispatchLocal: options.dispatchLocal,
      hostOrgId: options.hostOrgId ?? null,
      hostId: options.hostId ?? null,
    });
  }

  get publicKey() {
    return this._identity.public_key;
  }

  get keyIdHex() {
    return this._identity.key_id_hex;
  }

  get isEstablished() {
    return Boolean(this._session && this._session.is_established());
  }

  get sasFingerprint() {
    if (this._session) return this._session.sas_fingerprint();
    return this._responder ? this._responder.sas_fingerprint() : null;
  }

  get peerKeyIdHex() {
    if (this._session) return this._session.peer_key_id_hex();
    return this._responder ? this._responder.peer_key_id_hex() : null;
  }

  serverHelloBytes() {
    if (this._closed || !this._responder) {
      throw new Error('BrowserVarlinkTunnelResponder handshake is no longer pending.');
    }
    return this._responder.server_hello();
  }

  finishHandshake(clientFinishedBytes) {
    if (this._closed || !this._responder) {
      throw new Error('BrowserVarlinkTunnelResponder cannot finish handshake in current state.');
    }
    const cf = toUint8Array(clientFinishedBytes, 'clientFinished');
    const session = this._responder.finish(cf);
    try { this._responder.free(); } catch {}
    this._responder = null;
    this._session = session;
    return {
      sasFingerprint: session.sas_fingerprint(),
      peerKeyIdHex: session.peer_key_id_hex(),
    };
  }

  /**
   * Decrypt an inbound `pqc-tunnel` Stream frame carrying a NUL-delimited `VarlinkCall`,
   * strip `_auth`, enforce remote IAM authorization via `POST /api/varlink/authorize`
   * (or injected `authorizeFn`), dispatch authorized calls to `dispatchLocal`, and return
   * an encrypted NUL-delimited Varlink reply/error frame.
   */
  async handleEncryptedCall(ciphertextFrame, { piggybackedClientFinished = false, defaultSocketInterface = null } = {}) {
    if (this._closed) {
      throw new Error('BrowserVarlinkTunnelResponder is closed.');
    }
    const raw = toUint8Array(ciphertextFrame, 'ciphertextFrame');

    let plaintext;
    if (piggybackedClientFinished && !this._session) {
      if (!this._responder) {
        throw new Error('BrowserVarlinkTunnelResponder has no pending handshake.');
      }
      const res = this._responder.open_after_client_finished(raw);
      try { this._responder.free(); } catch {}
      this._responder = null;
      this._session = res.session;
      plaintext = res.plaintext;
    } else {
      if (!this._session) {
        // Delegates to responder.open() which always fails closed (`NotEstablished`) before ClientFinished.
        if (this._responder) {
          this._responder.open(raw);
        }
        throw new Error('BrowserVarlinkTunnelResponder session is not established.');
      }
      const opened = this._session.open(raw);
      if (!opened || opened.kind !== 'data') {
        throw new Error(`Unexpected pqc-tunnel frame kind '${opened?.kind}' on Varlink responder.`);
      }
      plaintext = opened.plaintext;
    }

    const sealVarlinkResponse = (responseObj, meta = {}) => {
      const frame = encodeVarlinkFrame(responseObj);
      try {
        const ciphertext = this._session.seal(frame);
        return {
          ciphertext,
          response: normalizeVarlinkResponseObject(responseObj),
          ...meta,
        };
      } finally {
        frame.fill(0);
      }
    };

    let callObj;
    try {
      callObj = decodeVarlinkFrame(plaintext);
    } catch (err) {
      return sealVarlinkResponse({
        error: ERR_INVALID_PARAMETER,
        parameters: { parameter: 'frame', reason: String(err?.message || err) },
      }, { allowed: false, authz: null });
    } finally {
      if (plaintext instanceof Uint8Array) plaintext.fill(0);
    }

    let resolved;
    try {
      resolved = resolveQualifiedCall(defaultSocketInterface, callObj.method);
    } catch (err) {
      return sealVarlinkResponse({
        error: ERR_INVALID_PARAMETER,
        parameters: { parameter: 'method', reason: String(err?.message || err) },
      }, { allowed: false, authz: null });
    }

    let auth;
    let strippedParams;
    try {
      const extracted = extractAndStripRemoteAuth(callObj.parameters);
      auth = extracted.auth;
      strippedParams = extracted.parameters;
    } catch (err) {
      const errName = err?.varlinkError ?? ERR_PERMISSION_DENIED;
      return sealVarlinkResponse({
        error: errName,
        parameters: err?.parameter
          ? { parameter: err.parameter, reason: String(err?.message || err) }
          : { reason: String(err?.message || err) },
      }, { allowed: false, authz: null });
    }

    if (!auth || !auth.bearer_jwt || !auth.org_id) {
      return sealVarlinkResponse({
        error: ERR_PERMISSION_DENIED,
        parameters: { reason: 'remote Varlink call missing _auth.bearer_jwt or _auth.org_id' },
      }, { allowed: false, authz: { allowed: false, error: ERR_PERMISSION_DENIED, reason: 'missing _auth credentials' } });
    }

    if (
      typeof this._hostOrgId !== 'string'
      || this._hostOrgId.length === 0
      || auth.org_id !== this._hostOrgId
    ) {
      const reason = typeof this._hostOrgId !== 'string' || this._hostOrgId.length === 0
        ? 'responder hostOrgId is not configured (fail-closed)'
        : `cross-org Varlink call rejected: caller org '${auth.org_id}' != host org '${this._hostOrgId}'`;
      return sealVarlinkResponse({
        error: ERR_PERMISSION_DENIED,
        parameters: { reason },
      }, { allowed: false, authz: { allowed: false, error: ERR_PERMISSION_DENIED, reason } });
    }

    if (typeof this._hostId !== 'string' || this._hostId.length === 0) {
      const reason = 'responder hostId is not configured (fail-closed)';
      return sealVarlinkResponse({
        error: ERR_PERMISSION_DENIED,
        parameters: { reason },
      }, { allowed: false, authz: { allowed: false, error: ERR_PERMISSION_DENIED, reason } });
    }

    if (auth.target_host && auth.target_host !== this._hostId) {
      const reason = `target host mismatch: caller target_host '${auth.target_host}' != host '${this._hostId}'`;
      return sealVarlinkResponse({
        error: ERR_PERMISSION_DENIED,
        parameters: { reason },
      }, { allowed: false, authz: { allowed: false, error: ERR_PERMISSION_DENIED, reason } });
    }

    // B1 invariant: NEVER fall back to untrusted caller `auth.target_host` or forward
    // untrusted caller `_auth.resource_id`. Host identity and IAM `resource_id` are
    // strictly derived from the responder's pinned `this._hostId` and `this._hostOrgId`.
    const host = this._hostId;
    const target = extractTargetFromParams(resolved.qualifiedMethod, strippedParams, host);
    const authorizePayload = {
      bearer_jwt: auth.bearer_jwt,
      org_id: this._hostOrgId,
      method: resolved.qualifiedMethod,
      parameters: strippedParams,
      ...(target ? { target } : {}),
      host,
      resource_id: this._hostOrgId,
    };

    let authz;
    try {
      if (this._authorizeFn) {
        authz = await this._authorizeFn(authorizePayload);
      } else {
        authz = await defaultAuthorizeRemoteCall(authorizePayload, {
          authorizeUrl: this._authorizeUrl,
          fetchFn: this._fetchFn,
        });
      }
    } catch (err) {
      const reason = `Varlink authorization check failed: ${err?.message || err}`;
      return sealVarlinkResponse({
        error: ERR_PERMISSION_DENIED,
        parameters: { reason },
      }, { allowed: false, authz: { allowed: false, error: ERR_PERMISSION_DENIED, reason } });
    }

    if (!authz || authz.allowed !== true) {
      const errorName = typeof authz?.error === 'string' && authz.error.includes('.')
        ? authz.error
        : ERR_PERMISSION_DENIED;
      const reason = typeof authz?.reason === 'string' && authz.reason
        ? authz.reason
        : 'permission denied';
      const errParams = isPlainObject(authz?.parameters)
        ? { ...authz.parameters, reason }
        : { reason };
      return sealVarlinkResponse({
        error: errorName,
        parameters: errParams,
      }, { allowed: false, authz });
    }

    // Authorized! Handle aggregated `org.varlink.service` introspection (H3) and route
    // validated `GetInterfaceDescription` targets before dispatching stripped params locally.
    if (
      resolved.qualifiedMethod === 'org.varlink.service.GetInfo'
      && resolved.socketInterface === ORG_VARLINK_SERVICE_INTERFACE
    ) {
      const aggregated = buildAggregatedGetInfoReply();
      return sealVarlinkResponse({ parameters: aggregated.parameters }, { allowed: true, authz });
    }

    let dispatchSocketInterface = resolved.socketInterface;
    if (resolved.qualifiedMethod === 'org.varlink.service.GetInterfaceDescription') {
      const routed = resolveIntrospectionSocketInterface(strippedParams, resolved.socketInterface);
      if (!routed.ok) {
        return sealVarlinkResponse({
          error: routed.error,
          parameters: routed.parameters,
        }, { allowed: true, authz });
      }
      dispatchSocketInterface = routed.socketInterface;
    } else if (dispatchSocketInterface === ORG_VARLINK_SERVICE_INTERFACE) {
      return sealVarlinkResponse({
        error: ERR_METHOD_NOT_FOUND,
        parameters: { method: resolved.qualifiedMethod },
      }, { allowed: true, authz });
    }

    // Dispatch ONLY the stripped parameters (never `_auth`) to local `varlinkd`.
    let localRes;
    try {
      localRes = await this._dispatchLocal(
        dispatchSocketInterface,
        resolved.qualifiedMethod,
        strippedParams,
        authz,
      );
    } catch (err) {
      const errName = typeof err?.varlinkError === 'string' ? err.varlinkError : 'io.systemd.Error';
      return sealVarlinkResponse({
        error: errName,
        parameters: {
          code: typeof err?.errno === 'string' ? err.errno : 'EIO',
          message: String(err?.detail || err?.message || err),
        },
      }, { allowed: true, authz });
    }

    if (localRes && localRes.ok === false && typeof localRes.error === 'string') {
      return sealVarlinkResponse({
        error: localRes.error,
        parameters: isPlainObject(localRes.parameters) ? localRes.parameters : {},
      }, { allowed: true, authz });
    }
    const replyParams = isPlainObject(localRes?.parameters)
      ? localRes.parameters
      : (isPlainObject(localRes) && !('ok' in localRes) ? localRes : {});
    return sealVarlinkResponse({ parameters: replyParams }, { allowed: true, authz });
  }

  close() {
    if (this._closed) return;
    this._closed = true;
    if (this._identity?.seed) {
      try { this._identity.seed.fill(0); } catch {}
    }
    if (this._session) {
      try { this._session.close(); } catch {}
      try { this._session.free(); } catch {}
      this._session = null;
    }
    if (this._responder) {
      try { this._responder.free(); } catch {}
      this._responder = null;
    }
  }
}

// ---------------------------------------------------------------------------
// High-Level End-to-End Browser Remote Varlink over `pqc-tunnel` Stream Call
// ---------------------------------------------------------------------------

/**
 * Execute a single authenticated Remote Varlink RPC over a fresh mutual-authenticated
 * `pqc-tunnel` Stream E2EE session (`BrowserVarlinkTunnelInitiator` <->
 * `BrowserVarlinkTunnelResponder`), enforcing live `POST /api/varlink/authorize` (or
 * injected `authorizeFn`) before dispatching to the local guest `/run/systemd/<iface>` socket.
 */
export async function callRemotePqcTunnel(options = {}) {
  const {
    interfaceName = null,
    method,
    parameters = {},
    bearerJwt,
    orgId,
    targetHost = null,
    resourceId = null,
    authorizeUrl = '/api/varlink/authorize',
    authorizeFn = null,
    fetchFn = null,
    dispatchLocal = null,
    socketOp = null,
    timeoutMs = 15000,
    channelId = randomUuid(),
    pqcMod: preloadedPqc = null,
    pqcOptions = {},
    nonceCache = null,
    onRequestCiphertext = null,
    onResponseCiphertext = null,
  } = options;
  // B1 invariant: NEVER default responder `hostOrgId` / `hostId` to untrusted caller
  // `orgId` or `targetHost`; unconfigured responder identity MUST fail closed.
  const hostOrgId = typeof options.hostOrgId === 'string' && options.hostOrgId.trim().length > 0
    ? options.hostOrgId.trim()
    : null;
  const hostId = typeof options.hostId === 'string' && options.hostId.trim().length > 0
    ? options.hostId.trim()
    : null;

  const { socketInterface, qualifiedMethod } = resolveQualifiedCall(interfaceName, method);
  if (!isPlainObject(parameters)) {
    throw new TypeError('parameters must be a plain JSON object.');
  }
  const localDispatcher = dispatchLocal ?? (socketOp
    ? (iface, qualified, strippedParams) => localVarlinkSocketCall({
      socketOp,
      interfaceName: iface,
      method: qualified,
      parameters: strippedParams,
      timeoutMs,
    })
    : null);
  if (typeof localDispatcher !== 'function') {
    throw new TypeError('callRemotePqcTunnel requires either dispatchLocal or socketOp.');
  }

  const pqcMod = preloadedPqc ?? await loadPqcTunnel(pqcOptions);
  const relayNonce = randomBytes(16);
  const initiatorId = `browser-varlink-client-${randomUuid()}`;
  const responderId = `browser-varlink-host-${hostId || 'unconfigured'}`;

  // Pre-generate responder identity so the initiator pins responder's exact ML-DSA-87 PK.
  let responderSeed = null;
  let initiator = null;
  let responder = null;
  try {
    const responderIdentity = pqcMod.wasm_generate_identity_keypair();
    try {
      responderSeed = responderIdentity.seed.slice();
    } finally {
      responderIdentity.seed.fill(0);
    }
    initiator = await BrowserVarlinkTunnelInitiator.create({
      pqcMod,
      channelId,
      relayNonce,
      initiatorId,
      responderId,
      peerPublicKey: responderIdentity.public_key,
      includeLocalPk: true,
    });

    const clientHello = initiator.clientHelloBytes();
    responder = await BrowserVarlinkTunnelResponder.accept(clientHello, {
      pqcMod,
      channelId,
      relayNonce,
      initiatorId,
      responderId,
      identitySeed: responderSeed,
      peerPublicKey: initiator.publicKey,
      includeLocalPk: true,
      nonceCache: nonceCache ?? getSharedNonceCache(pqcMod),
      authorizeUrl,
      authorizeFn,
      fetchFn,
      dispatchLocal: localDispatcher,
      hostOrgId,
      hostId,
    });

    const serverHello = responder.serverHelloBytes();
    const initDone = initiator.finishHandshake(serverHello);
    const clientFinished = initiator.takeClientFinished();
    if (!clientFinished) {
      throw new Error('pqc-tunnel initiator did not produce ClientFinished.');
    }
    const respDone = responder.finishHandshake(clientFinished);
    if (initDone.sasFingerprint !== respDone.sasFingerprint) {
      throw new Error('pqc-tunnel SAS fingerprint mismatch between initiator and responder.');
    }

    const authEnvelope = bearerJwt
      ? {
        bearer_jwt: String(bearerJwt),
        ...(orgId ? { org_id: String(orgId) } : {}),
        ...(targetHost ? { target_host: String(targetHost) } : {}),
        ...(resourceId ? { resource_id: String(resourceId) } : {}),
      }
      : null;

    let reqCiphertext = initiator.sealCall({
      interfaceName: socketInterface,
      method: qualifiedMethod,
      parameters,
      auth: authEnvelope,
    });
    if (typeof onRequestCiphertext === 'function') {
      reqCiphertext = await onRequestCiphertext(reqCiphertext);
    }

    const handled = await responder.handleEncryptedCall(reqCiphertext, {
      defaultSocketInterface: socketInterface,
    });
    let respCiphertext = handled.ciphertext;
    if (typeof onResponseCiphertext === 'function') {
      respCiphertext = await onResponseCiphertext(respCiphertext);
    }

    const decodedReply = initiator.openResponse(respCiphertext);
    const tunnelMeta = {
      mode: 'stream',
      channelId,
      sasFingerprint: initDone.sasFingerprint,
      initiatorKeyIdHex: initiator.keyIdHex,
      responderKeyIdHex: responder.keyIdHex,
      ciphertextBytes: {
        request: reqCiphertext.byteLength,
        response: respCiphertext.byteLength,
      },
    };

    if (!decodedReply.ok) {
      return {
        ok: false,
        error: decodedReply.error,
        parameters: decodedReply.parameters,
        reason: decodedReply.reason,
        ...(typeof handled.authz?.httpStatus === 'number' ? { httpStatus: handled.authz.httpStatus } : {}),
        authz: handled.authz ?? null,
        tunnel: tunnelMeta,
      };
    }

    return {
      ok: true,
      error: null,
      parameters: decodedReply.parameters,
      authz: handled.authz ?? null,
      tunnel: tunnelMeta,
    };
  } finally {
    if (responderSeed) responderSeed.fill(0);
    try { initiator?.close(); } catch {}
    try { responder?.close(); } catch {}
  }
}
