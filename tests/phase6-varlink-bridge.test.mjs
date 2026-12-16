import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BUILTIN_SYSTEMD_INTERFACES,
  BrowserVarlinkTunnelInitiator,
  BrowserVarlinkTunnelResponder,
  ERR_INTERFACE_NOT_FOUND,
  ERR_INVALID_PARAMETER,
  ERR_PERMISSION_DENIED,
  callRemotePqcTunnel,
  decodeVarlinkFrame,
  encodeVarlinkFrame,
  extractAndStripRemoteAuth,
  localVarlinkSocketCall,
  resetSharedNonceCacheForTests,
  resolveQualifiedCall,
} from '../web/kernel/varlink-bridge.js';
import { loadPqcTunnel, resetPqcTunnelLoaderForTests } from '../web/pqc-tunnel-client.js';

const pqcOptions = process.env.OS_PQC_TUNNEL_DIST_DIR
  ? { distDir: process.env.OS_PQC_TUNNEL_DIST_DIR }
  : {};

test('Varlink NUL-delimited framing codec & _auth extraction/stripping', () => {
  const frame = encodeVarlinkFrame({
    method: 'io.systemd.Boot.GetStatus',
    parameters: { verbose: true },
  });
  assert.equal(frame[frame.byteLength - 1], 0);
  const decoded = decodeVarlinkFrame(frame);
  assert.deepEqual(decoded, {
    method: 'io.systemd.Boot.GetStatus',
    parameters: { verbose: true },
  });

  // Missing trailing NUL -> rejected.
  assert.throws(() => decodeVarlinkFrame(frame.subarray(0, frame.byteLength - 1)), /missing trailing NUL/i);
  // Empty frame -> rejected.
  assert.throws(() => decodeVarlinkFrame(new Uint8Array(0)), /empty/i);
  assert.throws(() => decodeVarlinkFrame(new Uint8Array([0])), /empty/i);
  // Embedded NUL -> rejected.
  const embedded = new Uint8Array(frame.byteLength + 1);
  embedded.set(frame, 0);
  embedded[frame.byteLength] = 0;
  assert.throws(() => decodeVarlinkFrame(embedded), /embedded NUL/i);

  // _auth stripping guarantees local handlers never see credentials, AND strips caller resource_id.
  const { auth, parameters } = extractAndStripRemoteAuth({
    unit: 'nginx.service',
    _auth: {
      bearer_jwt: 'hdr.pay.sig',
      org_id: 'org:acme',
      target_host: 'browser-1',
      resource_id: 'ns:acme:spoofed',
    },
  });
  assert.deepEqual(auth, {
    bearer_jwt: 'hdr.pay.sig',
    org_id: 'org:acme',
    target_host: 'browser-1',
  });
  assert.equal('resource_id' in auth, false, 'caller _auth.resource_id MUST be stripped');
  assert.equal(Object.getPrototypeOf(parameters), null, 'stripped parameters MUST use null prototype');
  assert.deepEqual({ ...parameters }, { unit: 'nginx.service' });
  assert.equal('_auth' in parameters, false);

  // Method qualification normalization.
  assert.deepEqual(resolveQualifiedCall(null, 'io.systemd.Boot.GetStatus'), {
    socketInterface: 'io.systemd.Boot',
    methodInterface: 'io.systemd.Boot',
    qualifiedMethod: 'io.systemd.Boot.GetStatus',
  });
  assert.deepEqual(resolveQualifiedCall('io.systemd.Boot', 'GetStatus'), {
    socketInterface: 'io.systemd.Boot',
    methodInterface: 'io.systemd.Boot',
    qualifiedMethod: 'io.systemd.Boot.GetStatus',
  });
  assert.deepEqual(resolveQualifiedCall('io.systemd.Boot', 'org.varlink.service.GetInfo'), {
    socketInterface: 'io.systemd.Boot',
    methodInterface: 'org.varlink.service',
    qualifiedMethod: 'org.varlink.service.GetInfo',
  });
  assert.throws(() => resolveQualifiedCall('io.systemd.Boot', 'io.systemd.Manager.ListUnits'), /conflicts/i);
});

test('Phase 6 Browser Remote Varlink over real pqc-tunnel Stream E2EE: allow path, _auth stripping, and unauthorized PermissionDenied', async () => {
  resetPqcTunnelLoaderForTests();
  resetSharedNonceCacheForTests();
  const pqcMod = await loadPqcTunnel(pqcOptions);

  const dispatched = [];
  const authRequests = [];
  const fakeFetch = async (url, init) => {
    assert.equal(url, '/api/varlink/authorize');
    assert.equal(init.method, 'POST');
    assert.equal(init.credentials, 'omit', 'authorize request MUST omit ambient cookies');
    assert.equal(init.redirect, 'error');
    const body = JSON.parse(init.body);
    authRequests.push({ body, authHeader: init.headers.Authorization });

    if (body.bearer_jwt === 'viewer.jwt.token' && body.method === 'io.systemd.Boot.FactoryReset') {
      return new Response(JSON.stringify({
        allowed: false,
        error: ERR_PERMISSION_DENIED,
        parameters: { reason: 'viewer lacks varlink.boot.factory_reset' },
        reason: 'viewer lacks varlink.boot.factory_reset',
      }), { status: 403, headers: { 'Content-Type': 'application/json' } });
    }
    if (body.bearer_jwt === 'owner.jwt.token') {
      return new Response(JSON.stringify({
        allowed: true,
        principal: 'serviceAccount:acme:owner-bot',
        org_id: body.org_id,
        method: body.method,
        permission: 'varlink.boot.read',
        target: body.target ?? null,
      }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    return new Response(JSON.stringify({
      allowed: false,
      error: ERR_PERMISSION_DENIED,
      reason: 'invalid ML-DSA-87 JWT signature',
    }), { status: 401, headers: { 'Content-Type': 'application/json' } });
  };

  let capturedReqCt = null;
  let capturedRespCt = null;

  // 1. Authorized call succeeds over real pqc-tunnel Stream E2EE; local dispatcher never sees `_auth`.
  const allowRes = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.Boot.GetStatus',
    parameters: { detail: 'full' },
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    targetHost: 'browser-tab-1',
    hostId: 'browser-tab-1',
    fetchFn: fakeFetch,
    onRequestCiphertext: ct => { capturedReqCt = ct.slice(); return ct; },
    onResponseCiphertext: ct => { capturedRespCt = ct.slice(); return ct; },
    dispatchLocal: async (iface, method, params, authz) => {
      dispatched.push({ iface, method, params, principal: authz.principal });
      return {
        ok: true,
        parameters: {
          boot_id: 'boot-p6-test',
          active_entry: 'slot-a',
          blessed: true,
        },
      };
    },
  });

  assert.equal(allowRes.ok, true);
  assert.equal(allowRes.error, null);
  assert.deepEqual(allowRes.parameters, {
    boot_id: 'boot-p6-test',
    active_entry: 'slot-a',
    blessed: true,
  });
  assert.equal(allowRes.authz.principal, 'serviceAccount:acme:owner-bot');
  assert.equal(allowRes.tunnel.mode, 'stream');
  assert.ok(allowRes.tunnel.sasFingerprint.length > 0);
  assert.ok(allowRes.tunnel.ciphertextBytes.request > 0);
  assert.ok(allowRes.tunnel.ciphertextBytes.response > 0);
  assert.equal(dispatched.length, 1);
  assert.equal(dispatched[0].iface, 'io.systemd.Boot');
  assert.equal(dispatched[0].method, 'io.systemd.Boot.GetStatus');
  assert.equal(Object.getPrototypeOf(dispatched[0].params), null);
  assert.deepEqual({ ...dispatched[0].params }, { detail: 'full' });
  assert.equal('_auth' in dispatched[0].params, false, '_auth MUST be stripped before local dispatch');
  assert.equal(authRequests[0].authHeader, 'Bearer owner.jwt.token');

  // Wire ciphertexts MUST NOT expose plaintext method, JWT, or reply JSON!
  const reqAscii = Buffer.from(capturedReqCt).toString('latin1');
  const respAscii = Buffer.from(capturedRespCt).toString('latin1');
  assert.equal(reqAscii.includes('owner.jwt.token'), false, 'JWT must be encrypted inside pqc-tunnel');
  assert.equal(reqAscii.includes('io.systemd.Boot.GetStatus'), false, 'method must be encrypted inside pqc-tunnel');
  assert.equal(respAscii.includes('boot-p6-test'), false, 'reply must be encrypted inside pqc-tunnel');

  // 2. Unauthorized call returns PermissionDenied inside E2EE tunnel and NEVER invokes dispatchLocal!
  const denyRes = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.Boot.FactoryReset',
    parameters: { volume: 'var' },
    bearerJwt: 'viewer.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    targetHost: 'browser-tab-1',
    hostId: 'browser-tab-1',
    fetchFn: fakeFetch,
    dispatchLocal: async () => {
      throw new Error('SECURITY VIOLATION: dispatchLocal must NEVER run when unauthorized');
    },
  });

  assert.equal(denyRes.ok, false);
  assert.equal(denyRes.error, ERR_PERMISSION_DENIED);
  assert.equal(denyRes.httpStatus, 403);
  assert.match(denyRes.reason, /factory_reset/i);
  assert.equal(dispatched.length, 1, 'denied call must not reach local varlinkd');

  // 3. Invalid JWT (401) returns PermissionDenied and NEVER invokes dispatchLocal!
  const unauthRes = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.Boot.GetStatus',
    parameters: {},
    bearerJwt: 'tampered.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'browser-tab-1',
    fetchFn: fakeFetch,
    dispatchLocal: async () => {
      throw new Error('SECURITY VIOLATION: dispatchLocal must NEVER run on 401');
    },
  });
  assert.equal(unauthRes.ok, false);
  assert.equal(unauthRes.error, ERR_PERMISSION_DENIED);
  assert.equal(unauthRes.httpStatus, 401);
});

test('Phase 6 pqc-tunnel Stream E2EE rejects tampered request/response ciphertext, replayed ClientHello, and pre-ClientFinished data', async () => {
  resetPqcTunnelLoaderForTests();
  const pqcMod = await loadPqcTunnel(pqcOptions);

  // 1. Tampering with a single byte of request ciphertext fails AEAD authentication (throws).
  await assert.rejects(
    () => callRemotePqcTunnel({
      pqcMod,
      method: 'io.systemd.Boot.GetStatus',
      parameters: {},
      bearerJwt: 'owner.jwt.token',
      orgId: 'org:acme',
      hostOrgId: 'org:acme',
      hostId: 'browser-tab-1',
      authorizeFn: async () => ({ allowed: true, principal: 'serviceAccount:acme:owner-bot' }),
      dispatchLocal: async () => {
        throw new Error('dispatchLocal must not execute on tampered ciphertext');
      },
      onRequestCiphertext: ct => {
        const tampered = ct.slice();
        tampered[tampered.byteLength - 1] ^= 0x01;
        return tampered;
      },
    }),
    /auth|decrypt|aead|tag|invalid/i,
  );

  // 2. Tampering with a single byte of response ciphertext fails AEAD authentication (throws).
  await assert.rejects(
    () => callRemotePqcTunnel({
      pqcMod,
      method: 'io.systemd.Boot.GetStatus',
      parameters: {},
      bearerJwt: 'owner.jwt.token',
      orgId: 'org:acme',
      hostOrgId: 'org:acme',
      hostId: 'browser-tab-1',
      authorizeFn: async () => ({ allowed: true, principal: 'serviceAccount:acme:owner-bot' }),
      dispatchLocal: async () => ({ ok: true, parameters: { active: true } }),
      onResponseCiphertext: ct => {
        const tampered = ct.slice();
        tampered[Math.floor(tampered.byteLength / 2)] ^= 0x80;
        return tampered;
      },
    }),
    /auth|decrypt|aead|tag|invalid/i,
  );

  // 3. Replay of ClientHello against the same WasmNonceReplayCache is rejected, and
  //    responder strictly refuses unestablished data frames before ClientFinished.
  const relayNonce = new TextEncoder().encode('varlink-replay-nonce-16');
  const cache = new pqcMod.WasmNonceReplayCache(64);
  const respId = pqcMod.wasm_generate_identity_keypair();
  const respSeed = respId.seed.slice();
  respId.seed.fill(0);

  const initiator = await BrowserVarlinkTunnelInitiator.create({
    pqcMod,
    channelId: 'varlink-chan-replay',
    relayNonce,
    initiatorId: 'init-a',
    responderId: 'resp-b',
    peerPublicKey: respId.public_key,
  });
  const ch = initiator.clientHelloBytes();

  const responder = await BrowserVarlinkTunnelResponder.accept(ch, {
    pqcMod,
    channelId: 'varlink-chan-replay',
    relayNonce,
    initiatorId: 'init-a',
    responderId: 'resp-b',
    identitySeed: respSeed.slice(),
    peerPublicKey: initiator.publicKey,
    nonceCache: cache,
    hostOrgId: 'org:acme',
    hostId: 'resp-b',
    authorizeFn: async () => ({ allowed: true }),
    dispatchLocal: async () => ({ ok: true, parameters: { ok: true } }),
  });

  // Replaying identical ClientHello MUST fail closed via WasmNonceReplayCache!
  await assert.rejects(
    () => BrowserVarlinkTunnelResponder.accept(ch, {
      pqcMod,
      channelId: 'varlink-chan-replay',
      relayNonce,
      initiatorId: 'init-a',
      responderId: 'resp-b',
      identitySeed: respSeed.slice(),
      peerPublicKey: initiator.publicKey,
      nonceCache: cache,
      hostOrgId: 'org:acme',
      hostId: 'resp-b',
      authorizeFn: async () => ({ allowed: true }),
      dispatchLocal: async () => ({ ok: true, parameters: {} }),
    }),
    /replay/i,
  );

  // Initiator finishes handshake with ServerHello.
  initiator.finishHandshake(responder.serverHelloBytes());
  // Attempting to feed a plain data frame (without ClientFinished) to unestablished responder MUST fail!
  const piggybackedFrame = initiator.sealCall({
    method: 'io.systemd.Boot.GetStatus',
    parameters: {},
    auth: { bearer_jwt: 'tok', org_id: 'org:acme' },
    piggybackClientFinished: true,
  });
  assert.equal(responder.isEstablished, false);
  await assert.rejects(
    () => responder.handleEncryptedCall(piggybackedFrame, { piggybackedClientFinished: false }),
    /not established|handshake/i,
  );

  // Now open WITH piggybacked ClientFinished -> verifies ClientFinished & dispatches cleanly!
  const handled = await responder.handleEncryptedCall(piggybackedFrame, { piggybackedClientFinished: true });
  assert.equal(responder.isEstablished, true);
  assert.equal(handled.allowed, true);
  const reply = initiator.openResponse(handled.ciphertext);
  assert.deepEqual(reply, { ok: true, error: null, parameters: { ok: true } });

  respSeed.fill(0);
  initiator.close();
  responder.close();
  cache.free();
});

test('localVarlinkSocketCall handles fragmented NUL-delimited Unix socket RPCs and strips _auth', async () => {
  let connectedPath = null;
  let sentBytes = Buffer.alloc(0);
  let closed = false;

  const replyFrame = encodeVarlinkFrame({
    parameters: {
      status: { has_tpm2: false, backend: 'software-vault' },
    },
  });
  // Split reply across 3 chunks + a wouldBlock poll to exercise incremental framing.
  const recvQueue = [
    { wouldBlock: true },
    { data: Buffer.from(replyFrame.subarray(0, 12)).toString('base64') },
    { data: Buffer.from(replyFrame.subarray(12, 28)).toString('base64') },
    { data: Buffer.from(replyFrame.subarray(28)).toString('base64') },
  ];

  const socketOp = async args => {
    if (args.op === 'create') return { sockId: 7 };
    if (args.op === 'connect') {
      connectedPath = args.path;
      return { ok: true };
    }
    if (args.op === 'sendmsg') {
      const chunk = Buffer.from(args.data, 'base64');
      sentBytes = Buffer.concat([sentBytes, chunk]);
      return { sent: chunk.byteLength };
    }
    if (args.op === 'recvmsg') {
      return recvQueue.shift() ?? { data: '' };
    }
    if (args.op === 'close') {
      closed = true;
      return { ok: true };
    }
    throw new Error(`unexpected op ${args.op}`);
  };

  const res = await localVarlinkSocketCall({
    socketOp,
    interfaceName: 'io.systemd.Credentials',
    method: 'HasTpm2',
    parameters: { _auth: { bearer_jwt: 'must-be-stripped' }, check: 1 },
  });

  assert.equal(connectedPath, '/run/systemd/io.systemd.Credentials');
  assert.equal(closed, true);
  const sentMsg = decodeVarlinkFrame(sentBytes);
  assert.deepEqual(sentMsg, {
    method: 'io.systemd.Credentials.HasTpm2',
    parameters: { check: 1 },
  });
  assert.equal(res.ok, true);
  assert.deepEqual(res.parameters, {
    status: { has_tpm2: false, backend: 'software-vault' },
  });

  // Also check Varlink error response framing.
  const errFrame = encodeVarlinkFrame({
    error: ERR_INVALID_PARAMETER,
    parameters: { parameter: 'unit' },
  });
  const errRes = await localVarlinkSocketCall({
    socketOp: async args => {
      if (args.op === 'create') return { sockId: 8 };
      if (args.op === 'connect') return { ok: true };
      if (args.op === 'sendmsg') return { sent: Buffer.from(args.data, 'base64').byteLength };
      if (args.op === 'recvmsg') return { data: Buffer.from(errFrame).toString('base64') };
      if (args.op === 'close') return { ok: true };
      throw new Error(`unexpected op ${args.op}`);
    },
    interfaceName: 'io.systemd.Manager',
    method: 'io.systemd.Manager.RestartUnit',
    parameters: {},
  });
  assert.equal(errRes.ok, false);
  assert.equal(errRes.error, ERR_INVALID_PARAMETER);
  assert.deepEqual(errRes.parameters, { parameter: 'unit' });
});

test('Phase 6 B1: BrowserVarlinkTunnelResponder pins hostOrgId, rejects target_host mismatch, and never falls back to host for optional target params', async () => {
  resetPqcTunnelLoaderForTests();
  resetSharedNonceCacheForTests();
  const pqcMod = await loadPqcTunnel(pqcOptions);

  // (a) Cross-org JWT (auth.org_id !== hostOrgId) MUST fail closed BEFORE authorize or dispatch!
  let authorizeCalls = 0;
  let dispatchCalls = 0;
  const crossOrgRes = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.Boot.GetStatus',
    parameters: {},
    bearerJwt: 'attacker.jwt.token',
    orgId: 'org:attacker',
    hostOrgId: 'org:victim',
    targetHost: 'victim-box',
    hostId: 'victim-box',
    authorizeFn: async () => {
      authorizeCalls += 1;
      return { allowed: true, principal: 'serviceAccount:attacker:owner' };
    },
    dispatchLocal: async () => {
      dispatchCalls += 1;
      return { ok: true, parameters: {} };
    },
  });
  assert.equal(crossOrgRes.ok, false);
  assert.equal(crossOrgRes.error, ERR_PERMISSION_DENIED);
  assert.match(crossOrgRes.reason, /cross-org/i);
  assert.equal(authorizeCalls, 0, 'cross-org call MUST NOT contact /api/varlink/authorize');
  assert.equal(dispatchCalls, 0, 'cross-org call MUST NOT reach dispatchLocal');

  // Unconfigured / empty or omitted hostOrgId MUST fail closed BEFORE authorize or dispatch
  // (NEVER silently defaulting to caller's `orgId`)!
  for (const badHostOrgId of ['', undefined, null]) {
    const unconfiguredOrgRes = await callRemotePqcTunnel({
      pqcMod,
      method: 'io.systemd.Boot.GetStatus',
      parameters: {},
      bearerJwt: 'owner.jwt.token',
      orgId: 'org:acme',
      ...(badHostOrgId !== undefined ? { hostOrgId: badHostOrgId } : {}),
      targetHost: 'browser-1',
      hostId: 'browser-1',
      authorizeFn: async () => {
        authorizeCalls += 1;
        return { allowed: true };
      },
      dispatchLocal: async () => {
        dispatchCalls += 1;
        return { ok: true, parameters: {} };
      },
    });
    assert.equal(unconfiguredOrgRes.ok, false);
    assert.equal(unconfiguredOrgRes.error, ERR_PERMISSION_DENIED);
    assert.match(unconfiguredOrgRes.reason, /hostOrgId/i);
    assert.equal(authorizeCalls, 0);
    assert.equal(dispatchCalls, 0);
  }

  // Unconfigured / empty or omitted hostId MUST fail closed BEFORE authorize or dispatch
  // (NEVER silently defaulting or falling back to caller's `targetHost`)!
  for (const badHostId of ['', undefined, null]) {
    const unconfiguredHostRes = await callRemotePqcTunnel({
      pqcMod,
      method: 'io.systemd.Boot.GetStatus',
      parameters: {},
      bearerJwt: 'owner.jwt.token',
      orgId: 'org:acme',
      hostOrgId: 'org:acme',
      targetHost: 'caller-chosen-host',
      ...(badHostId !== undefined ? { hostId: badHostId } : {}),
      authorizeFn: async () => {
        authorizeCalls += 1;
        return { allowed: true };
      },
      dispatchLocal: async () => {
        dispatchCalls += 1;
        return { ok: true, parameters: {} };
      },
    });
    assert.equal(unconfiguredHostRes.ok, false);
    assert.equal(unconfiguredHostRes.error, ERR_PERMISSION_DENIED);
    assert.match(unconfiguredHostRes.reason, /hostId/i);
    assert.equal(authorizeCalls, 0, 'unconfigured hostId MUST NOT contact /api/varlink/authorize');
    assert.equal(dispatchCalls, 0, 'unconfigured hostId MUST NOT reach dispatchLocal');
  }

  // (b) auth.target_host !== hostId MUST fail closed BEFORE authorize or dispatch!
  const hostMismatchRes = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.Boot.GetStatus',
    parameters: {},
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'prod-box',
    targetHost: 'dev-box',
    authorizeFn: async () => {
      authorizeCalls += 1;
      return { allowed: true };
    },
    dispatchLocal: async () => {
      dispatchCalls += 1;
      return { ok: true, parameters: {} };
    },
  });
  assert.equal(hostMismatchRes.ok, false);
  assert.equal(hostMismatchRes.error, ERR_PERMISSION_DENIED);
  assert.match(hostMismatchRes.reason, /target host mismatch/i);
  assert.equal(authorizeCalls, 0, 'target_host mismatch MUST NOT contact /api/varlink/authorize');
  assert.equal(dispatchCalls, 0, 'target_host mismatch MUST NOT reach dispatchLocal');

  // When auth.target_host is omitted, responder MUST authorize against its configured hostId.
  const seenAuthPayloads = [];
  const omittedTargetHostRes = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.Boot.GetStatus',
    parameters: {},
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'prod-box',
    targetHost: null,
    authorizeFn: async payload => {
      seenAuthPayloads.push(payload);
      return { allowed: true, principal: 'serviceAccount:acme:owner-bot' };
    },
    dispatchLocal: async () => ({ ok: true, parameters: { active: true } }),
  });
  assert.equal(omittedTargetHostRes.ok, true);
  assert.equal(seenAuthPayloads.at(-1).host, 'prod-box');
  assert.equal(seenAuthPayloads.at(-1).org_id, 'org:acme');

  // (c) Omitted optional target param (`Credentials.Decrypt` without `unit`, `Sysext.Merge`
  //     without `extension`) MUST NEVER fall back to `host`!
  const decryptNoUnitRes = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.Credentials.Decrypt',
    parameters: { ciphertext_b64: 'AAAA' },
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'app.service',
    targetHost: 'app.service',
    authorizeFn: async payload => {
      seenAuthPayloads.push(payload);
      return { allowed: true, principal: 'serviceAccount:acme:owner-bot' };
    },
    dispatchLocal: async () => ({ ok: true, parameters: { plaintext_b64: 'BBBB' } }),
  });
  assert.equal(decryptNoUnitRes.ok, true);
  const decryptPayload = seenAuthPayloads.at(-1);
  assert.equal(decryptPayload.host, 'app.service');
  assert.equal('target' in decryptPayload, false, 'omitted unit param MUST NOT fall back to host');
  assert.equal(Object.getPrototypeOf(decryptPayload.parameters), null);
  assert.deepEqual({ ...decryptPayload.parameters }, { ciphertext_b64: 'AAAA' });

  // `SysUpdate.Update` has optional `entry` target in `crates/varlink/src/authz.rs` -> omitted entry MUST NOT fall back to host!
  const sysUpdateNoEntryRes = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.SysUpdate.Update',
    parameters: {},
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'dev-tools',
    targetHost: 'dev-tools',
    authorizeFn: async payload => {
      seenAuthPayloads.push(payload);
      return { allowed: true, principal: 'serviceAccount:acme:owner-bot' };
    },
    dispatchLocal: async () => ({ ok: true, parameters: { updated: true } }),
  });
  assert.equal(sysUpdateNoEntryRes.ok, true);
  assert.equal('target' in seenAuthPayloads.at(-1), false, 'omitted entry param MUST NOT fall back to host');

  // F9 / L11: `Sysext.*`, `Confext.*`, and `Boot.FactoryReset` are `host_target()` in
  // `crates/varlink/src/authz.rs`, so responder MUST target `host` (ignoring stale `extension`/`volume` params).
  for (const [hostMethod, params] of [
    ['io.systemd.Sysext.Merge', { extension: 'ignored-ext' }],
    ['io.systemd.Sysext.Unmerge', { extension: 'ignored-ext' }],
    ['io.systemd.Confext.Unmerge', { extension: 'ignored-ext' }],
    ['io.systemd.Boot.FactoryReset', { volume: 'ignored-vol' }],
  ]) {
    const hostTargetRes = await callRemotePqcTunnel({
      pqcMod,
      method: hostMethod,
      parameters: params,
      bearerJwt: 'owner.jwt.token',
      orgId: 'org:acme',
      hostOrgId: 'org:acme',
      hostId: 'dev-tools',
      targetHost: 'dev-tools',
      authorizeFn: async payload => {
        seenAuthPayloads.push(payload);
        return { allowed: true, principal: 'serviceAccount:acme:owner-bot' };
      },
      dispatchLocal: async () => ({ ok: true, parameters: { ok: true } }),
    });
    assert.equal(hostTargetRes.ok, true, `${hostMethod} should succeed`);
    assert.equal(
      seenAuthPayloads.at(-1).target,
      'dev-tools',
      `${hostMethod} is host_target() in authz.rs and must target host`,
    );
  }

  // Explicit `unit` parameter IS forwarded as `target`.
  const decryptWithUnitRes = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.Credentials.Decrypt',
    parameters: { ciphertext_b64: 'AAAA', unit: 'db.service' },
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'prod-box',
    targetHost: 'prod-box',
    authorizeFn: async payload => {
      seenAuthPayloads.push(payload);
      return { allowed: true, principal: 'serviceAccount:acme:owner-bot' };
    },
    dispatchLocal: async () => ({ ok: true, parameters: { plaintext_b64: 'CCCC' } }),
  });
  assert.equal(decryptWithUnitRes.ok, true);
  assert.equal(seenAuthPayloads.at(-1).target, 'db.service');
  assert.equal(seenAuthPayloads.at(-1).host, 'prod-box');
  assert.equal(seenAuthPayloads.at(-1).resource_id, 'org:acme');

  // (d) Caller-supplied `resourceId` / `_auth.resource_id` MUST be stripped/ignored and
  //     NEVER forwarded to `/api/varlink/authorize`; responder pins `resource_id` strictly
  //     to `this._hostOrgId`!
  const spoofedResReply = await callRemotePqcTunnel({
    pqcMod,
    method: 'io.systemd.Boot.GetStatus',
    parameters: {},
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'prod-box',
    targetHost: 'prod-box',
    resourceId: 'ns:acme:sandbox',
    authorizeFn: async payload => {
      seenAuthPayloads.push(payload);
      return { allowed: true, principal: 'serviceAccount:acme:owner-bot' };
    },
    dispatchLocal: async () => ({ ok: true, parameters: { active: true } }),
  });
  assert.equal(spoofedResReply.ok, true);
  assert.equal(seenAuthPayloads.at(-1).org_id, 'org:acme');
  assert.equal(seenAuthPayloads.at(-1).host, 'prod-box');
  assert.equal(
    seenAuthPayloads.at(-1).resource_id,
    'org:acme',
    'caller resourceId MUST NOT override responder pinned hostOrgId',
  );

  // Direct wire-level test: even when a raw `BrowserVarlinkTunnelInitiator` injects
  // `_auth.resource_id` into encrypted ciphertext, `BrowserVarlinkTunnelResponder` strips
  // it and authorizes strictly against `this._hostOrgId` (and fails closed if `hostId` unset).
  const directNonce = new TextEncoder().encode('varlink-b1-direct16');
  const directCache = new pqcMod.WasmNonceReplayCache(32);
  const directRespId = pqcMod.wasm_generate_identity_keypair();
  const directRespSeed = directRespId.seed.slice();
  directRespId.seed.fill(0);
  const directInit = await BrowserVarlinkTunnelInitiator.create({
    pqcMod,
    channelId: 'varlink-b1-direct',
    relayNonce: directNonce,
    initiatorId: 'init-b1',
    responderId: 'resp-b1',
    peerPublicKey: directRespId.public_key,
  });
  const directPayloads = [];
  const directResp = await BrowserVarlinkTunnelResponder.accept(directInit.clientHelloBytes(), {
    pqcMod,
    channelId: 'varlink-b1-direct',
    relayNonce: directNonce,
    initiatorId: 'init-b1',
    responderId: 'resp-b1',
    identitySeed: directRespSeed.slice(),
    peerPublicKey: directInit.publicKey,
    nonceCache: directCache,
    hostOrgId: 'org:acme',
    hostId: 'pinned-host-1',
    authorizeFn: async payload => {
      directPayloads.push(payload);
      return { allowed: true, principal: 'serviceAccount:acme:owner-bot' };
    },
    dispatchLocal: async () => ({ ok: true, parameters: { ok: true } }),
  });
  directInit.finishHandshake(directResp.serverHelloBytes());
  directResp.finishHandshake(directInit.takeClientFinished());
  const spoofedWireFrame = directInit.sealCall({
    method: 'io.systemd.Boot.GetStatus',
    parameters: {},
    auth: {
      bearer_jwt: 'owner.jwt.token',
      org_id: 'org:acme',
      target_host: 'pinned-host-1',
      resource_id: 'sr:acme:sandbox:evil',
    },
  });
  const directHandled = await directResp.handleEncryptedCall(spoofedWireFrame);
  assert.equal(directHandled.allowed, true);
  assert.equal(directPayloads.length, 1);
  assert.equal(directPayloads[0].resource_id, 'org:acme');
  assert.equal(directPayloads[0].host, 'pinned-host-1');

  // Direct wire-level test: responder without pinned `hostId` MUST fail closed BEFORE
  // authorize/dispatch and NEVER fall back to caller `_auth.target_host`!
  const unpinnedNonce = new TextEncoder().encode('varlink-b1-unpin16');
  const unpinnedInit = await BrowserVarlinkTunnelInitiator.create({
    pqcMod,
    channelId: 'varlink-b1-unpinned',
    relayNonce: unpinnedNonce,
    initiatorId: 'init-b1-u',
    responderId: 'resp-b1-u',
    peerPublicKey: directRespId.public_key,
  });
  let unpinnedAuthCalls = 0;
  let unpinnedDispatchCalls = 0;
  const unpinnedResp = await BrowserVarlinkTunnelResponder.accept(unpinnedInit.clientHelloBytes(), {
    pqcMod,
    channelId: 'varlink-b1-unpinned',
    relayNonce: unpinnedNonce,
    initiatorId: 'init-b1-u',
    responderId: 'resp-b1-u',
    identitySeed: directRespSeed.slice(),
    peerPublicKey: unpinnedInit.publicKey,
    nonceCache: directCache,
    hostOrgId: 'org:acme',
    authorizeFn: async () => {
      unpinnedAuthCalls += 1;
      return { allowed: true };
    },
    dispatchLocal: async () => {
      unpinnedDispatchCalls += 1;
      return { ok: true, parameters: {} };
    },
  });
  unpinnedInit.finishHandshake(unpinnedResp.serverHelloBytes());
  unpinnedResp.finishHandshake(unpinnedInit.takeClientFinished());
  const unpinnedFrame = unpinnedInit.sealCall({
    method: 'io.systemd.Boot.GetStatus',
    parameters: {},
    auth: {
      bearer_jwt: 'owner.jwt.token',
      org_id: 'org:acme',
      target_host: 'caller-selected-host',
    },
  });
  const unpinnedHandled = await unpinnedResp.handleEncryptedCall(unpinnedFrame);
  const unpinnedDecoded = unpinnedInit.openResponse(unpinnedHandled.ciphertext);
  assert.equal(unpinnedHandled.allowed, false);
  assert.equal(unpinnedDecoded.ok, false);
  assert.equal(unpinnedDecoded.error, ERR_PERMISSION_DENIED);
  assert.match(unpinnedDecoded.reason, /hostId/i);
  assert.equal(unpinnedAuthCalls, 0);
  assert.equal(unpinnedDispatchCalls, 0);
  unpinnedInit.close();
  unpinnedResp.close();

  directRespSeed.fill(0);
  directInit.close();
  directResp.close();
  directCache.free();
});

test('Phase 6 H3: org.varlink.service.GetInfo aggregation and GetInterfaceDescription allowlist routing (local & remote)', async () => {
  resetPqcTunnelLoaderForTests();
  resetSharedNonceCacheForTests();
  const pqcMod = await loadPqcTunnel(pqcOptions);

  // 1. Local `org.varlink.service.GetInfo` without specific `io.systemd.*` interfaceName
  //    MUST return aggregated interfaces without touching nonexistent `/run/systemd/org.varlink.service`.
  let socketCalls = 0;
  const unexpectedSocketOp = async () => {
    socketCalls += 1;
    throw new Error('socketOp must not be called for aggregated GetInfo or invalid introspection interface');
  };
  const localInfo = await localVarlinkSocketCall({
    socketOp: unexpectedSocketOp,
    interfaceName: null,
    method: 'org.varlink.service.GetInfo',
    parameters: {},
  });
  assert.equal(localInfo.ok, true);
  assert.equal(socketCalls, 0);
  assert.equal(localInfo.parameters.vendor, 'os');
  assert.equal(localInfo.parameters.product, 'os-varlinkd');
  assert.ok(localInfo.parameters.interfaces.includes('org.varlink.service'));
  for (const iface of BUILTIN_SYSTEMD_INTERFACES) {
    assert.ok(localInfo.parameters.interfaces.includes(iface), `aggregated GetInfo missing ${iface}`);
  }

  // 2. Local `org.varlink.service.GetInterfaceDescription` routes allowlisted targets to
  //    `/run/systemd/<interface>` (and `/run/systemd/io.systemd.Manager` for `org.varlink.service`).
  const connectedPaths = [];
  const makeMockSocketOp = description => async args => {
    if (args.op === 'create') return { sockId: 11 };
    if (args.op === 'connect') {
      connectedPaths.push(args.path);
      return { ok: true };
    }
    if (args.op === 'sendmsg') return { sent: Buffer.from(args.data, 'base64').byteLength };
    if (args.op === 'recvmsg') {
      const frame = encodeVarlinkFrame({ parameters: { description } });
      return { data: Buffer.from(frame).toString('base64') };
    }
    if (args.op === 'close') return { ok: true };
    throw new Error(`unexpected op ${args.op}`);
  };

  const bootDesc = await localVarlinkSocketCall({
    socketOp: makeMockSocketOp('interface io.systemd.Boot\nmethod GetStatus() -> ()\n'),
    interfaceName: null,
    method: 'org.varlink.service.GetInterfaceDescription',
    parameters: { interface: 'io.systemd.Boot' },
  });
  assert.equal(bootDesc.ok, true);
  assert.match(bootDesc.parameters.description, /interface io\.systemd\.Boot/);
  assert.equal(connectedPaths.at(-1), '/run/systemd/io.systemd.Boot');

  const svcDesc = await localVarlinkSocketCall({
    socketOp: makeMockSocketOp('interface org.varlink.service\nmethod GetInfo() -> ()\n'),
    interfaceName: null,
    method: 'org.varlink.service.GetInterfaceDescription',
    parameters: { interface: 'org.varlink.service' },
  });
  assert.equal(svcDesc.ok, true);
  assert.match(svcDesc.parameters.description, /interface org\.varlink\.service/);
  assert.equal(connectedPaths.at(-1), '/run/systemd/io.systemd.Manager');

  // Unlisted / traversal / missing interface MUST fail closed without touching sockets.
  const badIface = await localVarlinkSocketCall({
    socketOp: unexpectedSocketOp,
    interfaceName: null,
    method: 'org.varlink.service.GetInterfaceDescription',
    parameters: { interface: '../etc/passwd' },
  });
  assert.equal(badIface.ok, false);
  assert.equal(badIface.error, ERR_INTERFACE_NOT_FOUND);
  assert.equal(socketCalls, 0);

  const missingIface = await localVarlinkSocketCall({
    socketOp: unexpectedSocketOp,
    interfaceName: null,
    method: 'org.varlink.service.GetInterfaceDescription',
    parameters: {},
  });
  assert.equal(missingIface.ok, false);
  assert.equal(missingIface.error, ERR_INVALID_PARAMETER);
  assert.equal(missingIface.parameters.parameter, 'interface');
  assert.equal(socketCalls, 0);

  // 3. Remote `pqc-tunnel` `org.varlink.service.GetInfo` & `GetInterfaceDescription` still enforce
  //    authorization, return aggregated GetInfo, and route GetInterfaceDescription cleanly!
  const remoteAuthMethods = [];
  const remoteDispatches = [];
  const remoteInfo = await callRemotePqcTunnel({
    pqcMod,
    method: 'org.varlink.service.GetInfo',
    parameters: {},
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'browser-local',
    authorizeFn: async payload => {
      remoteAuthMethods.push(payload.method);
      return { allowed: true, principal: 'serviceAccount:acme:owner-bot' };
    },
    dispatchLocal: async () => {
      throw new Error('aggregated remote GetInfo must not hit /run/systemd/org.varlink.service');
    },
  });
  assert.equal(remoteInfo.ok, true);
  assert.equal(remoteAuthMethods.at(-1), 'org.varlink.service.GetInfo');
  assert.ok(remoteInfo.parameters.interfaces.includes('org.varlink.service'));
  for (const iface of BUILTIN_SYSTEMD_INTERFACES) {
    assert.ok(remoteInfo.parameters.interfaces.includes(iface), `remote GetInfo missing ${iface}`);
  }

  const remoteBootDesc = await callRemotePqcTunnel({
    pqcMod,
    method: 'org.varlink.service.GetInterfaceDescription',
    parameters: { interface: 'io.systemd.Boot' },
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'browser-local',
    authorizeFn: async payload => {
      remoteAuthMethods.push(payload.method);
      return { allowed: true, principal: 'serviceAccount:acme:owner-bot' };
    },
    dispatchLocal: async (iface, method, params) => {
      remoteDispatches.push({ iface, method, params });
      return { ok: true, parameters: { description: 'interface io.systemd.Boot\n' } };
    },
  });
  assert.equal(remoteBootDesc.ok, true);
  assert.equal(remoteAuthMethods.at(-1), 'org.varlink.service.GetInterfaceDescription');
  assert.equal(Object.getPrototypeOf(remoteDispatches.at(-1).params), null);
  assert.deepEqual(
    { ...remoteDispatches.at(-1), params: { ...remoteDispatches.at(-1).params } },
    {
      iface: 'io.systemd.Boot',
      method: 'org.varlink.service.GetInterfaceDescription',
      params: { interface: 'io.systemd.Boot' },
    },
  );

  const remoteSvcDesc = await callRemotePqcTunnel({
    pqcMod,
    method: 'org.varlink.service.GetInterfaceDescription',
    parameters: { interface: 'org.varlink.service' },
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'browser-local',
    authorizeFn: async () => ({ allowed: true, principal: 'serviceAccount:acme:owner-bot' }),
    dispatchLocal: async (iface, method, params) => {
      remoteDispatches.push({ iface, method, params });
      return { ok: true, parameters: { description: 'interface org.varlink.service\n' } };
    },
  });
  assert.equal(remoteSvcDesc.ok, true);
  assert.equal(remoteDispatches.at(-1).iface, 'io.systemd.Manager');

  const remoteBadDesc = await callRemotePqcTunnel({
    pqcMod,
    method: 'org.varlink.service.GetInterfaceDescription',
    parameters: { interface: 'io.systemd.Evil' },
    bearerJwt: 'owner.jwt.token',
    orgId: 'org:acme',
    hostOrgId: 'org:acme',
    hostId: 'browser-local',
    authorizeFn: async () => ({ allowed: true, principal: 'serviceAccount:acme:owner-bot' }),
    dispatchLocal: async () => {
      throw new Error('unlisted GetInterfaceDescription target must never reach dispatchLocal');
    },
  });
  assert.equal(remoteBadDesc.ok, false);
  assert.equal(remoteBadDesc.error, ERR_INTERFACE_NOT_FOUND);
});

test('Wave 2A M11 & M12: varlink-bridge blocks __proto__ prototype mutation and zeroizes identity seeds & plaintext frames on all paths', async () => {
  resetPqcTunnelLoaderForTests();
  resetSharedNonceCacheForTests();
  const realPqcMod = await loadPqcTunnel(pqcOptions);

  // M11: Untrusted JSON containing `__proto__`, `constructor`, or `prototype` MUST fail closed
  // with ERR_INVALID_PARAMETER and NEVER mutate prototypes.
  const protoJson = JSON.parse('{"__proto__":{"unit":"nginx.service","interface":"io.systemd.Manager"},"_auth":{"bearer_jwt":"tok","org_id":"org:acme"}}');
  assert.throws(
    () => extractAndStripRemoteAuth(protoJson),
    err => err?.varlinkError === ERR_INVALID_PARAMETER && err?.parameter === '__proto__',
  );
  assert.throws(
    () => extractAndStripRemoteAuth({ constructor: 'evil' }),
    err => err?.varlinkError === ERR_INVALID_PARAMETER && err?.parameter === 'constructor',
  );
  assert.throws(
    () => extractAndStripRemoteAuth({ prototype: 'evil' }),
    err => err?.varlinkError === ERR_INVALID_PARAMETER && err?.parameter === 'prototype',
  );
  assert.equal(({}).unit, undefined, 'Object.prototype must never be polluted');
  assert.equal(({}).interface, undefined, 'Object.prototype must never be polluted');

  // M11 end-to-end over encrypted Responder: raw JSON frame carrying `"__proto__"` MUST return
  // InvalidParameter without reaching authorizeFn or dispatchLocal.
  {
    const nonce = new TextEncoder().encode('varlink-m11-test');
    const cache = new realPqcMod.WasmNonceReplayCache(16);
    const respId = realPqcMod.wasm_generate_identity_keypair();
    const respSeed = respId.seed.slice();
    respId.seed.fill(0);
    const init = await BrowserVarlinkTunnelInitiator.create({
      pqcMod: realPqcMod,
      channelId: 'varlink-m11-chan',
      relayNonce: nonce,
      initiatorId: 'init-m11',
      responderId: 'resp-m11',
      peerPublicKey: respId.public_key,
    });
    let authCalls = 0;
    let dispCalls = 0;
    const resp = await BrowserVarlinkTunnelResponder.accept(init.clientHelloBytes(), {
      pqcMod: realPqcMod,
      channelId: 'varlink-m11-chan',
      relayNonce: nonce,
      initiatorId: 'init-m11',
      responderId: 'resp-m11',
      identitySeed: respSeed,
      peerPublicKey: init.publicKey,
      nonceCache: cache,
      hostOrgId: 'org:acme',
      hostId: 'host-m11',
      authorizeFn: async () => { authCalls += 1; return { allowed: true }; },
      dispatchLocal: async () => { dispCalls += 1; return { ok: true, parameters: {} }; },
    });
    init.finishHandshake(resp.serverHelloBytes());
    resp.finishHandshake(init.takeClientFinished());

    const rawProtoFrame = new TextEncoder().encode(
      '{"method":"org.varlink.service.GetInterfaceDescription","parameters":{"__proto__":{"interface":"io.systemd.Manager"},"_auth":{"bearer_jwt":"tok","org_id":"org:acme"}}}\0',
    );
    const ct = init._session.seal(rawProtoFrame);
    const handled = await resp.handleEncryptedCall(ct);
    const reply = init.openResponse(handled.ciphertext);
    assert.equal(handled.allowed, false);
    assert.equal(reply.ok, false);
    assert.equal(reply.error, ERR_INVALID_PARAMETER);
    assert.equal(authCalls, 0);
    assert.equal(dispCalls, 0);

    respSeed.fill(0);
    init.close();
    resp.close();
    cache.free();
  }

  // M12: `Initiator.create` and `Responder.accept` MUST reuse a single `seedCopy` (zero dangling
  // `rawSeed.slice()` copies) and zeroize `seedCopy` in `finally` even when prologue or constructor throws!
  {
    const seenFromSeedBufs = [];
    const seenCtorSeedBufs = [];
    const seenGeneratedSeeds = [];
    let throwInPrologue = false;
    let throwInCtor = false;

    const spyPqc = {
      wasm_identity_from_seed(seedBuf) {
        seenFromSeedBufs.push(seedBuf);
        return realPqcMod.wasm_identity_from_seed(seedBuf);
      },
      wasm_generate_identity_keypair() {
        const kp = realPqcMod.wasm_generate_identity_keypair();
        seenGeneratedSeeds.push(kp.seed);
        return kp;
      },
      wasm_build_prologue(...args) {
        if (throwInPrologue) throw new Error('injected prologue failure');
        return realPqcMod.wasm_build_prologue(...args);
      },
      WasmTunnelInitiator: class SpyInitiator {
        constructor(seedBuf, ...rest) {
          seenCtorSeedBufs.push(seedBuf);
          if (throwInCtor) throw new Error('injected initiator ctor failure');
          return new realPqcMod.WasmTunnelInitiator(seedBuf, ...rest);
        }
      },
      WasmTunnelResponder: {
        accept_with_cache(seedBuf, ...rest) {
          seenCtorSeedBufs.push(seedBuf);
          if (throwInCtor) throw new Error('injected responder ctor failure');
          return realPqcMod.WasmTunnelResponder.accept_with_cache(seedBuf, ...rest);
        },
      },
      WasmNonceReplayCache: realPqcMod.WasmNonceReplayCache,
    };

    const seed = new Uint8Array(32).fill(0x5a);
    // 1. Throw inside `wasm_build_prologue` (both identitySeed and generated paths):
    throwInPrologue = true;
    await assert.rejects(
      () => BrowserVarlinkTunnelInitiator.create({ pqcMod: spyPqc, identitySeed: seed }),
      /injected prologue failure/,
    );
    assert.equal(seenFromSeedBufs.length, 1);
    assert.equal(seenFromSeedBufs[0].every(b => b === 0), true, 'Initiator seedCopy MUST be zeroed when prologue throws');

    await assert.rejects(
      () => BrowserVarlinkTunnelInitiator.create({ pqcMod: spyPqc }),
      /injected prologue failure/,
    );
    assert.equal(seenGeneratedSeeds[0].every(b => b === 0), true, 'Generated seed MUST be zeroed when prologue throws');

    await assert.rejects(
      () => BrowserVarlinkTunnelResponder.accept(new Uint8Array([1, 2, 3]), {
        pqcMod: spyPqc,
        channelId: 'm12-resp-fail',
        relayNonce: new Uint8Array(16).fill(7),
        initiatorId: 'i',
        responderId: 'r',
        identitySeed: seed,
        dispatchLocal: async () => ({ ok: true }),
      }),
      /injected prologue failure/,
    );
    assert.equal(seenFromSeedBufs.length, 2);
    assert.equal(seenFromSeedBufs[1].every(b => b === 0), true, 'Responder seedCopy MUST be zeroed when prologue throws');

    // 2. Normal path + ctor-throw path: `wasm_identity_from_seed` and constructor MUST receive the
    //    EXACT SAME `seedCopy` instance (zero dangling `rawSeed.slice()`) and zero it in `finally`!
    throwInPrologue = false;
    throwInCtor = true;
    await assert.rejects(
      () => BrowserVarlinkTunnelInitiator.create({ pqcMod: spyPqc, identitySeed: seed }),
      /injected initiator ctor failure/,
    );
    assert.equal(seenFromSeedBufs[2], seenCtorSeedBufs[0], 'must reuse single seedCopy buffer (no dangling slice)');
    assert.equal(seenCtorSeedBufs[0].every(b => b === 0), true, 'seedCopy MUST be zeroed when constructor throws');

    throwInCtor = false;
    const initOk = await BrowserVarlinkTunnelInitiator.create({ pqcMod: spyPqc, identitySeed: seed });
    assert.equal(seenFromSeedBufs[3], seenCtorSeedBufs[1], 'must reuse single seedCopy buffer on success');
    assert.equal(seenCtorSeedBufs[1].every(b => b === 0), true, 'seedCopy MUST be zeroed on success');

    // 3. `sealCall` and `handleEncryptedCall` MUST zeroize plaintext bearer_jwt buffers!
    initOk.close();

    // Verify with a real established pair wrapped with a thin session spy on `seal` & `open`.
    const nonce = new TextEncoder().encode('varlink-m12-zero');
    const cache = new realPqcMod.WasmNonceReplayCache(16);
    const respKp = realPqcMod.wasm_generate_identity_keypair();
    const rSeed = respKp.seed.slice();
    respKp.seed.fill(0);
    const initPair = await BrowserVarlinkTunnelInitiator.create({
      pqcMod: realPqcMod,
      channelId: 'varlink-m12-zero',
      relayNonce: nonce,
      initiatorId: 'i12',
      responderId: 'r12',
      peerPublicKey: respKp.public_key,
    });
    const respPair = await BrowserVarlinkTunnelResponder.accept(initPair.clientHelloBytes(), {
      pqcMod: realPqcMod,
      channelId: 'varlink-m12-zero',
      relayNonce: nonce,
      initiatorId: 'i12',
      responderId: 'r12',
      identitySeed: rSeed,
      peerPublicKey: initPair.publicKey,
      nonceCache: cache,
      hostOrgId: 'org:acme',
      hostId: 'host-12',
      authorizeFn: async () => ({ allowed: true, principal: 'serviceAccount:acme:bot' }),
      dispatchLocal: async () => ({ ok: true, parameters: { status: 'ok' } }),
    });
    initPair.finishHandshake(respPair.serverHelloBytes());
    respPair.finishHandshake(initPair.takeClientFinished());

    const origInitSession = initPair._session;
    const capturedPlainReqFrames = [];
    initPair._session = {
      is_established: () => origInitSession.is_established(),
      seal(frame) {
        capturedPlainReqFrames.push(frame);
        return origInitSession.seal(frame);
      },
      open: ct => origInitSession.open(ct),
      close: () => origInitSession.close(),
      free: () => origInitSession.free(),
    };
    const origRespSession = respPair._session;
    const capturedRespPlaintexts = [];
    respPair._session = {
      is_established: () => origRespSession.is_established(),
      seal: frame => origRespSession.seal(frame),
      open(ct) {
        const opened = origRespSession.open(ct);
        capturedRespPlaintexts.push(opened.plaintext);
        return opened;
      },
      close: () => origRespSession.close(),
      free: () => origRespSession.free(),
    };

    const ctReq = initPair.sealCall({
      method: 'io.systemd.Boot.GetStatus',
      parameters: {},
      auth: { bearer_jwt: 'secret.bearer.jwt.value', org_id: 'org:acme' },
    });
    assert.equal(capturedPlainReqFrames.length, 1);
    assert.equal(
      capturedPlainReqFrames[0].every(b => b === 0),
      true,
      'sealCall MUST zeroize plaintext request frame holding bearer_jwt in finally',
    );

    const handled = await respPair.handleEncryptedCall(ctReq);
    assert.equal(handled.allowed, true);
    assert.equal(capturedRespPlaintexts.length, 1);
    assert.equal(
      capturedRespPlaintexts[0].every(b => b === 0),
      true,
      'handleEncryptedCall MUST zeroize decrypted plaintext buffer holding bearer_jwt',
    );

    seed.fill(0);
    rSeed.fill(0);
    initPair.close();
    respPair.close();
    cache.free();
  }
});
