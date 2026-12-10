import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BrowserVarlinkTunnelInitiator,
  BrowserVarlinkTunnelResponder,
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

  // _auth stripping guarantees local handlers never see credentials.
  const { auth, parameters } = extractAndStripRemoteAuth({
    unit: 'nginx.service',
    _auth: {
      bearer_jwt: 'hdr.pay.sig',
      org_id: 'org:acme',
      target_host: 'browser-1',
    },
  });
  assert.deepEqual(auth, {
    bearer_jwt: 'hdr.pay.sig',
    org_id: 'org:acme',
    target_host: 'browser-1',
  });
  assert.deepEqual(parameters, { unit: 'nginx.service' });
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
    targetHost: 'browser-tab-1',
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
  assert.equal(dispatched.length, 1);
  assert.equal(dispatched[0].iface, 'io.systemd.Boot');
  assert.equal(dispatched[0].method, 'io.systemd.Boot.GetStatus');
  assert.deepEqual(dispatched[0].params, { detail: 'full' });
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
    targetHost: 'browser-tab-1',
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
