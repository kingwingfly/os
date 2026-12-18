import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { defaultDistDir } from '../scripts/paths.mjs';
import { loadPqcTunnel, resetPqcTunnelLoaderForTests } from '../web/pqc-tunnel-client.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

test('pqc-tunnel WASM: pinned, TOFU, piggybacked ClientFinished, replay cache, PCS rekey, PSK & SFrame helpers', async () => {
  resetPqcTunnelLoaderForTests();
  const mod = await loadPqcTunnel();

  assert.equal(mod.wasm_frame_overhead(), 29);
  assert.equal(mod.wasm_is_initiator('ep-a', 'ep-b'), true);
  assert.equal(mod.wasm_is_initiator('ep-b', 'ep-a'), false);
  assert.throws(() => mod.wasm_is_initiator('ep-a', 'ep-a'), /equal endpoint IDs/i);

  const idI = mod.wasm_generate_identity_keypair();
  const idR = mod.wasm_generate_identity_keypair();
  assert.equal(idI.seed.length, 32);
  assert.equal(idI.public_key.length, 2592);
  assert.equal(idI.key_id.length, 48);
  assert.equal(idI.key_id_hex.length, 96);
  assert.deepEqual(mod.wasm_identity_key_id(idI.public_key), idI.key_id);
  const derivedI = mod.wasm_identity_from_seed(idI.seed.slice());
  assert.deepEqual(derivedI.public_key, idI.public_key);
  assert.deepEqual(derivedI.key_id, idI.key_id);

  const prologue = mod.wasm_build_prologue(
    'mount',
    'export-99',
    enc.encode('relay-nonce-0123456789'),
    'ep-a',
    'ep-b',
  );
  const psk = mod.wasm_derive_export_psk('mount-secret-passphrase', enc.encode('salt-0123456789abcdef'));
  assert.equal(psk.length, 48);

  const cache = new mod.WasmNonceReplayCache(8);
  assert.equal(cache.capacity(), 8);
  assert.equal(cache.len(), 0);

  // 1. Pinned + PSK + piggybacked ClientFinished (0 extra RTT)
  const init = new mod.WasmTunnelInitiator(
    idI.seed.slice(),
    prologue,
    'stream',
    idR.public_key,
    null,
    false,
    psk.slice(),
  );
  const msg1 = init.client_hello();
  assert.equal(msg1.length, 6328);

  // Round-trip base64url helper
  const msg1B64 = mod.wasm_encode_base64url(msg1);
  assert.ok(!msg1B64.includes('='));
  assert.deepEqual(mod.wasm_decode_base64url(msg1B64), msg1);

  // Cacheless `WasmTunnelResponder.accept()` shortcut MUST be removed so every caller
  // supplies a shared `WasmNonceReplayCache` via `accept_with_cache(...)`.
  assert.equal(mod.WasmTunnelResponder.accept, undefined);
  assert.equal(typeof mod.WasmTunnelResponder.accept_with_cache, 'function');

  const resp = mod.WasmTunnelResponder.accept_with_cache(
    idR.seed.slice(),
    prologue,
    'stream',
    idI.public_key,
    null,
    false,
    psk.slice(),
    msg1,
    cache,
  );
  assert.equal(cache.len(), 1);
  assert.equal(resp.is_established(), false);
  assert.throws(() => resp.seal(enc.encode('early')), /not established/i);
  assert.throws(() => resp.open(new Uint8Array(40)), /not established/i);

  // Replaying msg1 with corrupted signature MUST fail ReplayDetected BEFORE sig check!
  const replayedBadSig = msg1.slice();
  replayedBadSig[replayedBadSig.length - 1] ^= 0xff;
  assert.throws(
    () => mod.WasmTunnelResponder.accept_with_cache(
      idR.seed.slice(),
      prologue,
      'stream',
      idI.public_key,
      null,
      false,
      psk.slice(),
      replayedBadSig,
      cache,
    ),
    /replay detected/i,
  );

  const msg2 = resp.server_hello();
  assert.equal(msg2.length, 6328);

  const sessI = init.finish(msg2);
  assert.equal(sessI.is_established(), true);
  assert.equal(sessI.is_initiator(), true);
  assert.equal(sessI.sas_fingerprint(), resp.sas_fingerprint());

  // Responder refuses bare app data frame before ClientFinished
  const piggybacked = sessI.seal_with_client_finished(enc.encode('hello-piggybacked'));
  const bareFrame = piggybacked.slice(49);
  assert.throws(() => resp.open_after_client_finished(bareFrame), /not established/i);

  // Unwrap piggybacked ClientFinished + first frame
  const opened = resp.open_after_client_finished(piggybacked);
  assert.equal(dec.decode(opened.plaintext), 'hello-piggybacked');
  const sessR = opened.session;
  assert.equal(sessR.is_established(), true);
  assert.equal(sessR.is_initiator(), false);
  assert.equal(sessI.sas_fingerprint(), sessR.sas_fingerprint());

  // Bidirectional traffic
  const replyFrame = sessR.seal(enc.encode('ack-from-responder'));
  const replyOut = sessI.open(replyFrame);
  assert.equal(replyOut.kind, 'data');
  assert.equal(dec.decode(replyOut.plaintext), 'ack-from-responder');

  // Cleanup stream session
  sessI.close();
  assert.equal(sessI.is_established(), false);
  assert.throws(() => sessI.seal(enc.encode('after-close')), /not established/i);
  sessI.free();
  sessR.close();
  sessR.free();
  init.free();
  resp.free();

  // 2. TOFU + Datagram mode + PCS Rekey (epoch 0 -> 1 -> 2)
  const dInit = new mod.WasmTunnelInitiator(
    idI.seed.slice(),
    prologue,
    'datagram',
    null,
    null,
    true,
    null,
  );
  const dMsg1 = dInit.client_hello();
  const dResp = mod.WasmTunnelResponder.accept_with_cache(
    idR.seed.slice(),
    prologue,
    'datagram',
    null,
    null,
    false,
    null,
    dMsg1,
    cache,
  );
  const dSessI = dInit.finish(dResp.server_hello());
  const dMsg3 = dSessI.take_client_finished();
  assert.equal(dMsg3.length, 49);
  assert.equal(dSessI.take_client_finished(), undefined);
  const dSessR = dResp.finish(dMsg3);
  assert.deepEqual(dSessI.peer_public_key(), idR.public_key);
  assert.deepEqual(dSessR.peer_public_key(), idI.public_key);

  const e0InFlight1 = dSessI.seal(enc.encode('e0-inflight-1'));
  const e0InFlight2 = dSessI.seal(enc.encode('e0-inflight-2'));

  // Rekey 0 -> 1 with simulated RekeyResp drop + retransmit recovery (H5)!
  assert.equal(dSessI.retransmit_rekey(), undefined);
  assert.equal(dSessI.would_exceed_epoch(64), false);
  const rk1Init = dSessI.initiate_rekey();
  const rk1RespLost = dSessR.open(rk1Init);
  assert.equal(rk1RespLost.kind, 'rekey_response');
  assert.equal(rk1RespLost.new_epoch, 1);
  // Retransmit pending RekeyInit -> responder re-seals cached ct_new without re-rotating!
  const rk1InitRetry = dSessI.retransmit_rekey();
  assert.ok(rk1InitRetry instanceof Uint8Array);
  assert.equal(rk1InitRetry.length, 29 + 1568);
  assert.notDeepEqual(rk1InitRetry, rk1Init);
  const rk1Resp = dSessR.open(rk1InitRetry);
  assert.equal(rk1Resp.kind, 'rekey_response');
  assert.equal(rk1Resp.new_epoch, 1);
  assert.equal(dSessR.send_epoch(), 1);
  const rk1Done = dSessI.open(rk1Resp.response_frame);
  assert.equal(rk1Done.kind, 'rekey_completed');
  assert.equal(rk1Done.new_epoch, 1);
  assert.equal(dSessI.send_epoch(), 1);
  assert.equal(dSessR.send_epoch(), 1);
  assert.equal(dSessI.retransmit_rekey(), undefined);
  // Late duplicate original RekeyResp resolves cleanly to rekey_ignored.
  assert.equal(dSessI.open(rk1RespLost.response_frame).kind, 'rekey_ignored');

  // Oversized control frame fails exact 1597-byte check before AEAD.
  const badCtrl = new Uint8Array(29 + 2048);
  badCtrl[0] = 0x11;
  assert.throws(() => dSessR.open(badCtrl), /1597/);

  // In-flight epoch 0 datagram still works in epoch 1
  assert.equal(dec.decode(dSessR.open(e0InFlight1).plaintext), 'e0-inflight-1');

  // Rekey 1 -> 2
  const rk2Init = dSessR.initiate_rekey();
  const rk2Resp = dSessI.open(rk2Init);
  assert.equal(rk2Resp.kind, 'rekey_response');
  assert.equal(rk2Resp.new_epoch, 2);
  const rk2Done = dSessR.open(rk2Resp.response_frame);
  assert.equal(rk2Done.kind, 'rekey_completed');
  assert.equal(rk2Done.new_epoch, 2);

  // Epoch 0 is now evicted and rejected
  assert.throws(() => dSessR.open(e0InFlight2), /unknown or expired tunnel epoch 0/i);

  dSessI.close();
  dSessR.close();
  dSessI.free();
  dSessR.free();
  dInit.free();
  dResp.free();
  cache.free();

  // 3. Standalone Audio E2EE SFrame helpers (ML-KEM-1024 + ML-DSA-87)
  const kem = mod.ml_kem_1024_generate_keypair();
  assert.equal(kem.dk_seed.length, 64);
  assert.equal(kem.ek.length, 1568);
  assert.deepEqual(mod.ml_kem_1024_public_from_seed(kem.dk_seed.slice()), kem.ek);
  const encap = mod.ml_kem_1024_encaps(kem.ek);
  assert.equal(encap.ct.length, 1568);
  assert.equal(encap.ss.length, 32);
  const decapSs = mod.ml_kem_1024_decaps(kem.dk_seed.slice(), encap.ct);
  assert.deepEqual(decapSs, encap.ss);

  const dsa = mod.ml_dsa_87_generate_keypair();
  assert.equal(dsa.seed.length, 32);
  assert.equal(dsa.pk.length, 2592);
  assert.equal(dsa.key_id.length, 48);
  assert.equal(dsa.key_id_hex.length, 96);
  assert.deepEqual(mod.ml_dsa_87_public_from_seed(dsa.seed.slice()), dsa.pk);
  const sig = mod.ml_dsa_87_sign(dsa.seed.slice(), enc.encode('sframe-key-grant'), enc.encode('os.sframe.v1'));
  assert.equal(sig.length, 4627);
  assert.equal(mod.ml_dsa_87_verify(dsa.pk, enc.encode('sframe-key-grant'), enc.encode('os.sframe.v1'), sig), true);
  assert.equal(mod.ml_dsa_87_verify(dsa.pk, enc.encode('sframe-key-grant'), enc.encode('wrong-ctx'), sig), false);
});

test('loadPqcTunnel browser fetch path enforces SHA-384 integrity pins', async () => {
  resetPqcTunnelLoaderForTests();
  const distDir = defaultDistDir();
  const [jsBytes, wasmBytes] = await Promise.all([
    readFile(resolve(distDir, 'pqc-tunnel.js')),
    readFile(resolve(distDir, 'pqc_tunnel_bg.wasm')),
  ]);
  const jsSha = createHash('sha384').update(jsBytes).digest('hex');
  const wasmSha = createHash('sha384').update(wasmBytes).digest('hex');

  const fakeFetch = async url => {
    const bytes = url.includes('pqc_tunnel_bg.wasm') ? wasmBytes : jsBytes;
    return {
      ok: true,
      status: 200,
      async arrayBuffer() {
        return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
      },
    };
  };

  // Tampered WASM pin MUST reject before instantiation
  await assert.rejects(
    () => loadPqcTunnel({
      fetchFn: fakeFetch,
      jsSha384: jsSha,
      wasmSha384: '0'.repeat(96),
    }),
    /pqc_tunnel_bg\.wasm SHA-384 integrity pin mismatch/i,
  );

  // Tampered JS pin MUST reject before evaluation
  await assert.rejects(
    () => loadPqcTunnel({
      fetchFn: fakeFetch,
      jsSha384: 'f'.repeat(96),
      wasmSha384: wasmSha,
    }),
    /pqc-tunnel\.js SHA-384 integrity pin mismatch/i,
  );
  resetPqcTunnelLoaderForTests();
});
