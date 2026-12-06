import test from 'node:test';
import assert from 'node:assert/strict';
import { loadPqcTunnel, resetPqcTunnelLoaderForTests } from '../web/pqc-tunnel-client.js';
import {
  MAX_U64,
  RTP_HDREXT_SSRC_AUDIO_LEVEL,
  SFRAME_BASE_KEY_LEN,
  SFRAME_CIPHER_SUITE,
  SFRAME_CIPHER_SUITE_HEX,
  SFRAME_KEY_LEN,
  SFRAME_SALT_LEN,
  SFRAME_TAG_LEN,
  SFrameReplayWindow,
  assertRtpScriptTransformSupported,
  buildSFrameKeyLabel,
  buildSFrameSaltLabel,
  computeSFrameNonce,
  createSFrameKeyGrant,
  createSFrameProcessor,
  decodeBase64UrlStrict,
  decryptSFrameFrame,
  deriveSFrameKeyMaterial,
  disableAudioRedOnTransceiver,
  encodeBase64Url,
  encodeCanonicalFields,
  encodeSFrameHeader,
  encryptSFrameFrame,
  generateSFrameEpochKey,
  installSFrameWorkerHandlers,
  openSFrameKeyGrant,
  parseCanonicalDecimalU64,
  parseSFrameHeader,
  stripAudioRedFromSdp,
} from '../web/gui/sframe-transform.js';

const enc = new TextEncoder();
const dec = new TextDecoder();
const hexToBytes = hex => new Uint8Array(hex.length ? hex.match(/../g).map(b => parseInt(b, 16)) : []);
const bytesToHex = bytes => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, '0')).join('');

function makeFrame(bytes) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return { data: copy.buffer };
}

test('RFC 9605 §6 official test vector: cipher suite 0x0005 (AES_256_GCM_SHA512_128)', async () => {
  assert.equal(SFRAME_CIPHER_SUITE, 0x0005);
  assert.equal(SFRAME_CIPHER_SUITE_HEX, '0x0005');
  assert.equal(SFRAME_KEY_LEN, 32);
  assert.equal(SFRAME_SALT_LEN, 12);
  assert.equal(SFRAME_TAG_LEN, 16);
  assert.equal(RTP_HDREXT_SSRC_AUDIO_LEVEL, 'urn:ietf:params:rtp-hdrext:ssrc-audio-level');

  const kid = 0x0123n;
  const ctr = 0x4567n;
  const baseKey = hexToBytes('000102030405060708090a0b0c0d0e0f');
  const metadata = hexToBytes('4945544620534672616d65205747'); // "IETF SFrame WG"
  const pt = hexToBytes('64726166742d696574662d736672616d652d656e63'); // "draft-ietf-sframe-enc"

  assert.equal(
    bytesToHex(buildSFrameKeyLabel(kid, 0x0005)),
    '534672616d6520312e3020536563726574206b65792000000000000001230005',
  );
  assert.equal(
    bytesToHex(buildSFrameSaltLabel(kid, 0x0005)),
    '534672616d6520312e30205365637265742073616c742000000000000001230005',
  );

  const header = encodeSFrameHeader(kid, ctr);
  assert.equal(bytesToHex(header), '9901234567');
  const parsed = parseSFrameHeader(header);
  assert.equal(parsed.kid, kid);
  assert.equal(parsed.ctr, ctr);
  assert.equal(parsed.headerLength, 5);
  assert.equal(parsed.extendedKid, true);
  assert.equal(parsed.extendedCtr, true);

  const mat = await deriveSFrameKeyMaterial(kid, baseKey, { extractable: true });
  assert.equal(
    bytesToHex(mat.rawKey),
    'd3e27b0d4a5ae9e55df01a70e6d4d28d969b246e2936f4b7a5d9b494da6b9633',
  );
  assert.equal(bytesToHex(mat.salt), '84991c167b8cd23c93708ec7');
  assert.equal(bytesToHex(computeSFrameNonce(mat.salt, ctr)), '84991c167b8cd23c9370cba0');

  const ct = await encryptSFrameFrame(mat, ctr, pt, { metadata });
  assert.equal(
    bytesToHex(ct),
    '990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279',
  );

  const opened = await decryptSFrameFrame(mat, ct, { metadata });
  assert.equal(opened.kid, kid);
  assert.equal(opened.ctr, ctr);
  assert.equal(opened.headerLength, 5);
  assert.deepEqual(opened.plaintext, pt);

  // Wrong metadata (AAD mismatch) must fail decryption.
  await assert.rejects(() => decryptSFrameFrame(mat, ct, { metadata: enc.encode('wrong') }));
  await assert.rejects(() => decryptSFrameFrame(mat, ct));
});

test('RFC 9605 §4.3 header encoding/decoding across boundaries and strict canonical rejection', () => {
  const values = [
    0n,
    1n,
    7n,
    8n,
    0xffn,
    0x0100n,
    0xffffn,
    0x010000n,
    0xffff_ffffn,
    0x001f_ffff_ffff_ffffn,
    0x0100_0000_0000_0000n,
    MAX_U64,
  ];
  for (const kid of values) {
    for (const ctr of values) {
      const hdr = encodeSFrameHeader(kid, ctr);
      const parsed = parseSFrameHeader(hdr);
      assert.equal(parsed.kid, kid);
      assert.equal(parsed.ctr, ctr);
      assert.equal(parsed.headerLength, hdr.length);
      assert.deepEqual(parsed.header, hdr);
      assert.equal(parsed.extendedKid, kid >= 8n);
      assert.equal(parsed.extendedCtr, ctr >= 8n);
    }
  }

  // Inline 0..7 packs into a single byte: config = (kid << 4) | ctr.
  assert.deepEqual(encodeSFrameHeader(0, 0), new Uint8Array([0x00]));
  assert.deepEqual(encodeSFrameHeader(7, 7), new Uint8Array([0x77]));
  assert.deepEqual(encodeSFrameHeader(8, 0), new Uint8Array([0x80, 0x08]));
  assert.deepEqual(encodeSFrameHeader(0, 8), new Uint8Array([0x08, 0x08]));
  assert.equal(encodeSFrameHeader(MAX_U64, MAX_U64).length, 17);
  assert.equal(encodeSFrameHeader(MAX_U64, MAX_U64)[0], 0xff);

  // Strict canonical minimal-encoding rejections:
  const invalidHeaders = [
    new Uint8Array([]), // empty
    new Uint8Array([0x80]), // X=1 truncated 1-byte KID
    new Uint8Array([0x90, 0x01]), // X=1 truncated 2-byte KID
    new Uint8Array([0x08]), // Y=1 truncated 1-byte CTR
    new Uint8Array([0x09, 0x01]), // Y=1 truncated 2-byte CTR
    new Uint8Array([0x80, 0x00]), // X=1 non-canonical KID=0 (leading zero / < 8)
    new Uint8Array([0x80, 0x01]), // X=1 non-canonical KID=1 (< 8 must be inline)
    new Uint8Array([0x80, 0x07]), // X=1 non-canonical KID=7 (< 8 must be inline)
    new Uint8Array([0x90, 0x00, 0x08]), // X=1 non-canonical leading zero in 2-byte KID
    new Uint8Array([0x90, 0x00, 0xff]), // X=1 non-canonical leading zero in 2-byte KID
    new Uint8Array([0xf0, 0x00, 1, 2, 3, 4, 5, 6, 7]), // X=1 leading zero in 8-byte KID
    new Uint8Array([0x08, 0x00]), // Y=1 non-canonical CTR=0
    new Uint8Array([0x08, 0x07]), // Y=1 non-canonical CTR=7 (< 8 must be inline)
    new Uint8Array([0x09, 0x00, 0x08]), // Y=1 non-canonical leading zero in 2-byte CTR
    new Uint8Array([0x0f, 0x00, 1, 2, 3, 4, 5, 6, 7]), // Y=1 leading zero in 8-byte CTR
  ];
  for (const bad of invalidHeaders) {
    assert.throws(() => parseSFrameHeader(bad), `expected rejection for ${bytesToHex(bad)}`);
  }

  // Out-of-range encode rejections:
  for (const badVal of [-1, -1n, MAX_U64 + 1n, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '1']) {
    assert.throws(() => encodeSFrameHeader(badVal, 0));
    assert.throws(() => encodeSFrameHeader(0, badVal));
  }

  // Canonical decimal u64 parser checks:
  assert.equal(parseCanonicalDecimalU64('0'), 0n);
  assert.equal(parseCanonicalDecimalU64('18446744073709551615'), MAX_U64);
  for (const badDec of ['', '00', '01', '+1', '-1', ' 1', '1 ', '18446744073709551616', '0x05']) {
    assert.throws(() => parseCanonicalDecimalU64(badDec));
  }
});

test('HKDF-SHA-512 domain separation, baseKey zeroization, and strict 32B production length', async () => {
  const keyA = crypto.getRandomValues(new Uint8Array(32));
  const keyB = crypto.getRandomValues(new Uint8Array(32));
  const m1 = await deriveSFrameKeyMaterial(1n, keyA, { extractable: true, strictBaseKeyLen: true });
  const m2 = await deriveSFrameKeyMaterial(2n, keyA, { extractable: true, strictBaseKeyLen: true });
  const m3 = await deriveSFrameKeyMaterial(1n, keyB, { extractable: true, strictBaseKeyLen: true });
  const m4 = await deriveSFrameKeyMaterial(1n, keyA, {
    cipherSuite: 0x0004,
    allowNonDefaultSuite: true,
    extractable: true,
  });

  assert.notEqual(bytesToHex(m1.rawKey), bytesToHex(m2.rawKey));
  assert.notEqual(bytesToHex(m1.salt), bytesToHex(m2.salt));
  assert.notEqual(bytesToHex(m1.rawKey), bytesToHex(m3.rawKey));
  assert.notEqual(bytesToHex(m1.rawKey), bytesToHex(m4.rawKey));

  // Unsupported cipher suite rejected by default.
  await assert.rejects(() => deriveSFrameKeyMaterial(1n, keyA, { cipherSuite: 0x0004 }), /0x0005/);
  // Short baseKey rejected when strictBaseKeyLen is true.
  await assert.rejects(
    () => deriveSFrameKeyMaterial(1n, new Uint8Array(16), { strictBaseKeyLen: true }),
    /32 bytes/,
  );

  // zeroizeBaseKey wipes caller buffer.
  const wipeMe = keyA.slice();
  await deriveSFrameKeyMaterial(1n, wipeMe, { strictBaseKeyLen: true, zeroizeBaseKey: true });
  assert.deepEqual(wipeMe, new Uint8Array(32));

  // Nonce XOR preserves top 4 bytes of salt and XORs low 8 bytes with uint64_be(ctr).
  const salt = hexToBytes('aabbccdd1122334455667788');
  assert.equal(bytesToHex(computeSFrameNonce(salt, 0n)), 'aabbccdd1122334455667788');
  assert.equal(bytesToHex(computeSFrameNonce(salt, MAX_U64)), 'aabbccddeeddccbbaa998877');
});

test('SFrame processor: drop-before-key, round-trip (0B..4KiB), tamper/header/replay rejection, epoch rekey secrecy', async () => {
  const sender = createSFrameProcessor({ role: 'encrypt', streamId: '/dev/snd/alice#1' });
  const receiver = createSFrameProcessor({ role: 'decrypt', streamId: '/dev/snd/alice#1', replayWindowSize: 64 });
  const revoked = createSFrameProcessor({ role: 'decrypt', streamId: '/dev/snd/alice#1' });

  const collect = () => {
    const items = [];
    return { items, controller: { enqueue: f => items.push(new Uint8Array(f.data)) } };
  };

  // Before key installation: both sender and receiver drop fail-closed (NEVER emit plaintext).
  const earlyEnc = collect();
  await sender.transformFrame(makeFrame(enc.encode('secret-before-key')), earlyEnc.controller);
  assert.equal(earlyEnc.items.length, 0);
  assert.equal(sender.getStats().droppedBeforeKey, 1);

  const earlyDec = collect();
  await receiver.transformFrame(makeFrame(enc.encode('plaintext-before-key')), earlyDec.controller);
  assert.equal(earlyDec.items.length, 0);
  assert.equal(receiver.getStats().droppedBeforeKey, 1);

  // Install epoch 0 key (32B random baseKey + random 64-bit kid).
  const ep0 = generateSFrameEpochKey();
  assert.equal(ep0.baseKey.length, SFRAME_BASE_KEY_LEN);
  await sender.setEncryptKey({ baseKey: ep0.baseKey, kid: ep0.kid, epoch: 0 });
  await receiver.setDecryptKey({ baseKey: ep0.baseKey, kid: ep0.kid, epoch: 0 });
  await revoked.setDecryptKey({ baseKey: ep0.baseKey, kid: ep0.kid, epoch: 0 });

  // Duplicate decrypt KID rejected (prevents replay window reset).
  await assert.rejects(
    () => receiver.setDecryptKey({ baseKey: ep0.baseKey, kid: ep0.kid, epoch: 0 }),
    /duplicate/i,
  );
  // Same-KID encrypt rekey rejected (prevents nonce reuse).
  await assert.rejects(
    () => sender.setEncryptKey({ baseKey: crypto.getRandomValues(new Uint8Array(32)), kid: ep0.kid, epoch: 1 }),
    /identical KID/i,
  );

  // Round-trip empty 0B frame, Opus-sized frame, and 4 KiB frame.
  const payloads = [
    new Uint8Array(0),
    enc.encode('opus-frame-20ms-sample'),
    crypto.getRandomValues(new Uint8Array(4096)),
  ];
  const sealed = [];
  for (const pt of payloads) {
    const out = collect();
    await sender.transformFrame(makeFrame(pt), out.controller);
    assert.equal(out.items.length, 1);
    assert.notDeepEqual(out.items[0], pt);
    sealed.push(out.items[0]);
  }
  assert.equal(sender.getStats().encryptedFrames, 3);

  // Out-of-order delivery within sliding replay window succeeds (frame 2, then 0, then 1).
  for (const idx of [2, 0, 1]) {
    const out = collect();
    await receiver.transformFrame(makeFrame(sealed[idx]), out.controller);
    assert.equal(out.items.length, 1);
    assert.deepEqual(out.items[0], payloads[idx]);
  }
  assert.equal(receiver.getStats().decryptedFrames, 3);
  assert.equal(receiver.getStats().decryptFailures, 0);

  // Replay of frame 1 MUST be dropped & counted.
  const replayOut = collect();
  await receiver.transformFrame(makeFrame(sealed[1]), replayOut.controller);
  assert.equal(replayOut.items.length, 0);
  assert.equal(receiver.getStats().replayRejects, 1);
  assert.equal(receiver.getStats().decryptFailures, 1);

  // Tampered ciphertext bit, tampered tag bit, tampered header bit, non-canonical header, truncated, unknown KID.
  const encNext = collect();
  const frame3Pt = enc.encode('frame-3-valid');
  await sender.transformFrame(makeFrame(frame3Pt), encNext.controller);
  const frame3Ct = encNext.items[0];
  const badCt = frame3Ct.slice();
  badCt[badCt.length - 1] ^= 0x01; // flip GCM tag bit
  const badBody = frame3Ct.slice();
  badBody[parseSFrameHeader(frame3Ct).headerLength] ^= 0x80; // flip ciphertext bit
  const badHdr = frame3Ct.slice();
  badHdr[0] ^= 0x01; // alter inline ctr in header (AAD & nonce mismatch)
  const nonCanon = new Uint8Array([0x80, 0x01, ...new Uint8Array(24)]); // X=1 KID=1
  const truncated = new Uint8Array([0x00, 1, 2, 3]);
  const unknownKid = new Uint8Array([0x77, ...new Uint8Array(24)]); // KID=7 not installed

  for (const bad of [badCt, badBody, badHdr, nonCanon, truncated, unknownKid]) {
    const out = collect();
    await receiver.transformFrame(makeFrame(bad), out.controller);
    assert.equal(out.items.length, 0);
  }
  assert.equal(receiver.getStats().decryptedFrames, 3);
  assert.equal(receiver.getStats().decryptFailures, 7);
  assert.equal(receiver.getStats().headerFailures, 2);

  // Crucially: tampered frame 3 MUST NOT have poisoned the replay window! Legitimate frame 3 still decrypts.
  const valid3 = collect();
  await receiver.transformFrame(makeFrame(frame3Pt.length ? frame3Ct : new Uint8Array(0)), valid3.controller);
  assert.equal(valid3.items.length, 1);
  assert.deepEqual(valid3.items[0], frame3Pt);
  assert.equal(receiver.getStats().decryptedFrames, 4);

  // Also grab an in-flight epoch 0 frame before rekey.
  const inflight0 = collect();
  await sender.transformFrame(makeFrame(enc.encode('inflight-epoch-0')), inflight0.controller);

  // Rotate sender & authorized receiver to epoch 1 (fresh 32B baseKey + fresh kid).
  const ep1 = generateSFrameEpochKey({ avoidKid: ep0.kid });
  await sender.setEncryptKey({ baseKey: ep1.baseKey, kid: ep1.kid, epoch: 1 });
  await receiver.setDecryptKey({ baseKey: ep1.baseKey, kid: ep1.kid, epoch: 1, retainPrevious: 1 });
  assert.equal(sender.getStats().rekeyCount, 1);
  assert.equal(receiver.getStats().rekeyCount, 1);
  assert.equal(receiver.getStats().retainedKeyCount, 2);

  // In-flight epoch 0 frame STILL decrypts on authorized receiver during grace window.
  const gotInflight = collect();
  await receiver.transformFrame(makeFrame(inflight0.items[0]), gotInflight.controller);
  assert.equal(dec.decode(gotInflight.items[0]), 'inflight-epoch-0');

  // Epoch 1 frame decrypts on authorized receiver, but FAILS on revoked listener (post-revocation secrecy!).
  const ep1Out = collect();
  await sender.transformFrame(makeFrame(enc.encode('post-revocation-secret')), ep1Out.controller);
  const authRecv = collect();
  await receiver.transformFrame(makeFrame(ep1Out.items[0]), authRecv.controller);
  assert.equal(dec.decode(authRecv.items[0]), 'post-revocation-secret');

  const revRecv = collect();
  await revoked.transformFrame(makeFrame(ep1Out.items[0]), revRecv.controller);
  assert.equal(revRecv.items.length, 0);
  assert.equal(revoked.getStats().decryptedFrames, 0);
  assert.equal(revoked.getStats().decryptFailures, 1);

  // After evicting keys before epoch 1, authorized receiver rejects epoch 0 frames too.
  assert.equal(receiver.evictKeysBeforeEpoch(1), 1);
  assert.equal(receiver.getStats().retainedKeyCount, 1);
  const staleEnc = createSFrameProcessor({ role: 'encrypt', streamId: 'stale' });
  await staleEnc.setEncryptKey({ baseKey: ep0.baseKey, kid: ep0.kid, epoch: 0, initialCtr: 99n });
  const staleFrame = collect();
  await staleEnc.transformFrame(makeFrame(enc.encode('late-epoch-0')), staleFrame.controller);
  const afterEvict = collect();
  await receiver.transformFrame(makeFrame(staleFrame.items[0]), afterEvict.controller);
  assert.equal(afterEvict.items.length, 0);

  // Replay window unit boundary check (> windowSize rejected).
  const win = new SFrameReplayWindow(4);
  win.accept(10n);
  assert.equal(win.check(10n), false);
  assert.equal(win.check(7n), true);
  assert.equal(win.check(6n), false);
});

test('Dedicated Worker onrtctransform handler: both key-before-transform and transform-before-key ordering', async () => {
  function makeMockWorker() {
    const replies = [];
    const scope = {
      postMessage(msg) {
        replies.push(msg);
      },
    };
    installSFrameWorkerHandlers(scope);
    async function send(msg) {
      const before = replies.length;
      await scope.onmessage({ data: msg });
      return replies[before];
    }
    return { scope, send };
  }

  const encW = makeMockWorker();
  const decW = makeMockWorker();
  const { baseKey, kid } = generateSFrameEpochKey();

  // Order A: set_key BEFORE onrtctransform (encryptor).
  const setEnc = await encW.send({
    type: 'set_key',
    reqId: 1,
    role: 'encrypt',
    streamId: '/dev/snd/alice#w1',
    baseKey: baseKey.slice(),
    kid: kid.toString(),
    epoch: 0,
  });
  assert.equal(setEnc.ok, true);
  assert.equal(setEnc.reqId, 1);

  const encIn = new TransformStream();
  const encOut = new TransformStream();
  encW.scope.onrtctransform({
    transformer: {
      options: { role: 'encrypt', streamId: '/dev/snd/alice#w1' },
      readable: encIn.readable,
      writable: encOut.writable,
    },
  });

  // Order B: onrtctransform BEFORE set_key (decryptor).
  const decIn = new TransformStream();
  const decOut = new TransformStream();
  decW.scope.onrtctransform({
    transformer: {
      options: { role: 'decrypt', streamId: '/dev/snd/alice#w1' },
      readable: decIn.readable,
      writable: decOut.writable,
    },
  });

  const encWriter = encIn.writable.getWriter();
  const encReader = encOut.readable.getReader();
  const decWriter = decIn.writable.getWriter();
  const decReader = decOut.readable.getReader();

  // Encrypt frame 0 and feed to decryptor BEFORE decrypt key arrives -> dropped cleanly.
  await encWriter.write(makeFrame(enc.encode('dropped-early')));
  const ct0 = (await encReader.read()).value;
  await decWriter.write({ data: ct0.data.slice(0) });

  // Wait one turn for decryptor transform promise to process frame 0.
  await new Promise(r => setTimeout(r, 10));
  const earlyStats = await decW.send({ type: 'get_stats', reqId: 2, role: 'decrypt', streamId: '/dev/snd/alice#w1' });
  assert.equal(earlyStats.stats.droppedBeforeKey, 1);
  assert.equal(earlyStats.stats.decryptedFrames, 0);

  // Now install decrypt key and stream frame 1 -> decrypts cleanly.
  const setDec = await decW.send({
    type: 'set_key',
    reqId: 3,
    role: 'decrypt',
    streamId: '/dev/snd/alice#w1',
    baseKey: baseKey.slice(),
    kid: kid.toString(),
    epoch: 0,
  });
  assert.equal(setDec.ok, true);

  await encWriter.write(makeFrame(enc.encode('hello-live-sframe-worker')));
  const ct1 = (await encReader.read()).value;
  await decWriter.write(ct1);
  const pt1 = (await decReader.read()).value;
  assert.equal(dec.decode(new Uint8Array(pt1.data)), 'hello-live-sframe-worker');

  const finalEnc = await encW.send({ type: 'get_stats', reqId: 4, role: 'encrypt', streamId: '/dev/snd/alice#w1' });
  const finalDec = await decW.send({ type: 'get_stats', reqId: 5, role: 'decrypt', streamId: '/dev/snd/alice#w1' });
  assert.equal(finalEnc.stats.encryptedFrames, 2);
  assert.equal(finalDec.stats.decryptedFrames, 1);
  assert.equal(finalDec.stats.decryptFailures, 0);

  // Invalid role onrtctransform fails closed (drops everything).
  const badIn = new TransformStream();
  const badOut = new TransformStream();
  decW.scope.onrtctransform({
    transformer: { options: { role: 'passthrough' }, readable: badIn.readable, writable: badOut.writable },
  });
  const bw = badIn.writable.getWriter();
  await bw.write(makeFrame(enc.encode('must-drop')));
  await bw.close();
  assert.equal((await badOut.readable.getReader().read()).done, true);

  await encWriter.close();
  await decWriter.close();
});

test('Authenticated ML-KEM-1024 + ML-DSA-87 SFrame key grant flow (real pqc-tunnel WASM)', async () => {
  resetPqcTunnelLoaderForTests();
  const pqc = await loadPqcTunnel();

  // Canonical field encoding matches `pqc_common::encode_fields` and eliminates delimiter ambiguity.
  assert.notDeepEqual(
    encodeCanonicalFields(['a:b', 'c']),
    encodeCanonicalFields(['a', 'b:c']),
  );
  // Strict canonical base64url rejects padding, standard chars, and non-zero trailing bits.
  assert.equal(encodeBase64Url(new Uint8Array([0xff, 0xee])), '_-4');
  assert.deepEqual(decodeBase64UrlStrict('_-4'), new Uint8Array([0xff, 0xee]));
  for (const bad of ['_-4=', '+/8', '_-5', 'a', 'ab cd']) {
    assert.throws(() => decodeBase64UrlStrict(bad), `expected b64url rejection for ${bad}`);
  }

  const publisher = pqc.ml_dsa_87_generate_keypair();
  const impostor = pqc.ml_dsa_87_generate_keypair();
  const enrolledListener = pqc.ml_kem_1024_generate_keypair();
  const guestEphemeral = pqc.ml_kem_1024_generate_keypair();
  const streamId = '/dev/snd/alice#deadbeef01234567';
  const { baseKey, kid } = generateSFrameEpochKey();

  // 1. Authenticated/enrolled listener grant + unwrap + real SFrame frame round-trip.
  const reqNonce = crypto.getRandomValues(new Uint8Array(32));
  const grant = await createSFrameKeyGrant({
    pqc,
    publisherSeed: publisher.seed,
    streamId,
    listenerId: 'bob-enrolled',
    epoch: 0,
    kid,
    listenerEk: enrolledListener.ek,
    reqNonce,
    baseKey,
  });
  assert.equal(grant.type, 'sframe_key_grant');
  assert.equal(grant.sframe_suite, '0x0005');
  assert.equal(grant.key_epoch, 0);
  assert.equal(grant.kid, kid.toString());

  const opened = await openSFrameKeyGrant({
    pqc,
    grant,
    pinnedPublisherPk: publisher.pk,
    expectedStreamId: streamId,
    expectedListenerId: 'bob-enrolled',
    expectedReqNonce: reqNonce,
    listenerDkSeed: enrolledListener.dk_seed,
    listenerEk: enrolledListener.ek,
  });
  assert.deepEqual(opened.baseKey, baseKey);
  assert.equal(opened.kid, kid);
  assert.equal(opened.epoch, 0);

  // Verify the unwrapped baseKey decrypts an RFC 9605 0x0005 frame encrypted by publisher.
  const pubMat = await deriveSFrameKeyMaterial(kid, baseKey, { strictBaseKeyLen: true });
  const lstMat = await deriveSFrameKeyMaterial(opened.kid, opened.baseKey, { strictBaseKeyLen: true });
  const wire = await encryptSFrameFrame(pubMat, 42n, enc.encode('cnsa-2.0-live-audio'));
  const plain = await decryptSFrameFrame(lstMat, wire);
  assert.equal(dec.decode(plain.plaintext), 'cnsa-2.0-live-audio');

  // 2. Anonymous 0666 guest ephemeral ML-KEM-1024 keypair flow (plus custom decapsulate hook).
  const guestNonce = crypto.getRandomValues(new Uint8Array(32));
  const guestGrant = await createSFrameKeyGrant({
    pqc,
    publisherSeed: publisher.seed,
    streamId,
    listenerId: 'guest-ephem-1',
    epoch: 0,
    kid,
    listenerEk: guestEphemeral.ek,
    reqNonce: guestNonce,
    baseKey,
  });
  const guestOpened = await openSFrameKeyGrant({
    pqc,
    grant: guestGrant,
    pinnedPublisherPk: publisher.pk,
    expectedStreamId: streamId,
    expectedListenerId: 'guest-ephem-1',
    expectedReqNonce: guestNonce,
    listenerEk: guestEphemeral.ek,
    decapsulate: async ct => pqc.ml_kem_1024_decaps(guestEphemeral.dk_seed.slice(), ct),
  });
  assert.deepEqual(guestOpened.baseKey, baseKey);

  // 3. Wrong publisher ML-DSA-87 pinned key MUST fail BEFORE ml_kem_1024_decaps is called!
  let decapsCalled = 0;
  const spyPqc = {
    ml_dsa_87_verify: (...args) => pqc.ml_dsa_87_verify(...args),
    ml_kem_1024_decaps: (...args) => {
      decapsCalled += 1;
      return pqc.ml_kem_1024_decaps(...args);
    },
  };
  await assert.rejects(
    () => openSFrameKeyGrant({
      pqc: spyPqc,
      grant,
      pinnedPublisherPk: impostor.pk,
      expectedStreamId: streamId,
      expectedListenerId: 'bob-enrolled',
      expectedReqNonce: reqNonce,
      listenerDkSeed: enrolledListener.dk_seed,
      listenerEk: enrolledListener.ek,
    }),
    /ML-DSA-87 signature verification failed/i,
  );
  assert.equal(decapsCalled, 0, 'decaps MUST NOT execute on invalid ML-DSA-87 signature');

  // 4. Impostor-signed grant fails against pinned publisher pk (again before decaps!).
  const forgedGrant = await createSFrameKeyGrant({
    pqc,
    publisherSeed: impostor.seed,
    streamId,
    listenerId: 'bob-enrolled',
    epoch: 0,
    kid,
    listenerEk: enrolledListener.ek,
    reqNonce,
    baseKey,
  });
  await assert.rejects(
    () => openSFrameKeyGrant({
      pqc: spyPqc,
      grant: forgedGrant,
      pinnedPublisherPk: publisher.pk,
      expectedStreamId: streamId,
      expectedListenerId: 'bob-enrolled',
      expectedReqNonce: reqNonce,
      listenerDkSeed: enrolledListener.dk_seed,
      listenerEk: enrolledListener.ek,
    }),
    /ML-DSA-87 signature verification failed/i,
  );
  assert.equal(decapsCalled, 0);

  // 5. Tampering any field in grant fails closed.
  const flipB64 = b64 => {
    const raw = decodeBase64UrlStrict(b64);
    raw[0] ^= 0x01;
    return encodeBase64Url(raw);
  };
  const mutations = [
    { ...grant, sframe_suite: '0x0004' },
    { ...grant, stream_id: '/dev/snd/other#1' },
    { ...grant, listener_id: 'eve' },
    { ...grant, key_epoch: 1 },
    { ...grant, kid: (kid + 1n).toString() },
    { ...grant, req_nonce_b64: flipB64(grant.req_nonce_b64) },
    { ...grant, kem_ct_b64: flipB64(grant.kem_ct_b64) },
    { ...grant, wrap_iv_b64: flipB64(grant.wrap_iv_b64) },
    { ...grant, wrapped_key_b64: flipB64(grant.wrapped_key_b64) },
    { ...grant, sig_b64: flipB64(grant.sig_b64) },
  ];
  for (const mutated of mutations) {
    await assert.rejects(() => openSFrameKeyGrant({
      pqc: spyPqc,
      grant: mutated,
      pinnedPublisherPk: publisher.pk,
      expectedStreamId: streamId,
      expectedListenerId: 'bob-enrolled',
      expectedReqNonce: reqNonce,
      listenerDkSeed: enrolledListener.dk_seed,
      listenerEk: enrolledListener.ek,
    }));
  }
  assert.equal(decapsCalled, 0, 'all transcript tampering must fail before decaps');

  // 6. Replay against a different expectedReqNonce fails closed.
  await assert.rejects(
    () => openSFrameKeyGrant({
      pqc,
      grant,
      pinnedPublisherPk: publisher.pk,
      expectedStreamId: streamId,
      expectedListenerId: 'bob-enrolled',
      expectedReqNonce: crypto.getRandomValues(new Uint8Array(32)),
      listenerDkSeed: enrolledListener.dk_seed,
      listenerEk: enrolledListener.ek,
    }),
    /req_nonce mismatch/i,
  );

  // 7. Wrong listener dk_seed (with matching ek in signature) fails AES-256-GCM unwrap.
  await assert.rejects(() => openSFrameKeyGrant({
    pqc,
    grant,
    pinnedPublisherPk: publisher.pk,
    expectedStreamId: streamId,
    expectedListenerId: 'bob-enrolled',
    expectedReqNonce: reqNonce,
    listenerDkSeed: guestEphemeral.dk_seed,
    listenerEk: enrolledListener.ek,
  }));
});

test('Fail-closed RTCRtpScriptTransform guard and audio/red disabling (transceiver + SDP)', () => {
  assert.throws(
    () => assertRtpScriptTransformSupported({}),
    /RTCRtpScriptTransform/i,
  );
  assert.doesNotThrow(
    () => assertRtpScriptTransformSupported({ RTCRtpScriptTransform: function Mock() {} }),
  );

  const sdp = [
    'v=0',
    'o=- 123 2 IN IP4 127.0.0.1',
    's=-',
    'm=audio 9 UDP/TLS/RTP/SAVPF 111 63 9 126',
    'a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level',
    'a=rtpmap:111 opus/48000/2',
    'a=fmtp:111 minptime=10;useinbandfec=1',
    'a=rtpmap:63 red/48000/2',
    'a=fmtp:63 111/111',
    'a=rtcp-fb:63 transport-cc',
    'a=rtpmap:9 G722/8000',
    'a=rtpmap:126 telephone-event/8000',
    'm=video 9 UDP/TLS/RTP/SAVPF 96 97',
    'a=rtpmap:96 VP8/90000',
    'a=rtpmap:97 red/90000',
    '',
  ].join('\r\n');

  const cleaned = stripAudioRedFromSdp(sdp);
  assert.ok(cleaned.includes('m=audio 9 UDP/TLS/RTP/SAVPF 111 9 126\r\n'));
  assert.ok(!cleaned.includes('a=rtpmap:63'));
  assert.ok(!cleaned.includes('a=fmtp:63'));
  assert.ok(!cleaned.includes('a=rtcp-fb:63'));
  assert.ok(cleaned.includes('a=rtpmap:111 opus/48000/2\r\n'));
  assert.ok(cleaned.includes(`a=extmap:1 ${RTP_HDREXT_SSRC_AUDIO_LEVEL}\r\n`));
  // Video section untouched.
  assert.ok(cleaned.includes('m=video 9 UDP/TLS/RTP/SAVPF 96 97\r\n'));
  assert.ok(cleaned.includes('a=rtpmap:97 red/90000\r\n'));

  assert.throws(
    () => stripAudioRedFromSdp('v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 63\r\na=rtpmap:63 RED/48000/2\r\n'),
    /only audio\/red/i,
  );

  // Transceiver codec preference filter strips audio/red case-insensitively.
  let applied = null;
  const mockTransceiver = { setCodecPreferences(list) { applied = list; } };
  const ok = disableAudioRedOnTransceiver(mockTransceiver, 'sender', {
    RTCRtpSender: {
      getCapabilities: () => ({
        codecs: [
          { mimeType: 'audio/opus', clockRate: 48000 },
          { mimeType: 'audio/RED', clockRate: 48000 },
          { mimeType: 'audio/G722', clockRate: 8000 },
        ],
      }),
    },
  });
  assert.equal(ok, true);
  assert.deepEqual(applied.map(c => c.mimeType), ['audio/opus', 'audio/G722']);

  assert.throws(
    () => disableAudioRedOnTransceiver(mockTransceiver, 'receiver', {
      RTCRtpReceiver: { getCapabilities: () => ({ codecs: [{ mimeType: 'audio/red' }] }) },
    }),
    /No non-RED audio codecs/i,
  );
});

test('createHostMediaBroker fails closed without RTCRtpScriptTransform and handles full key grant + rekey + revocation', async () => {
  resetPqcTunnelLoaderForTests();
  const pqc = await loadPqcTunnel();
  const { createHostMediaBroker } = await import('../web/gui/media-broker.js');

  const savedGlobals = {
    window: globalThis.window,
    document: globalThis.document,
    location: globalThis.location,
    WebSocket: globalThis.WebSocket,
    RTCPeerConnection: globalThis.RTCPeerConnection,
    RTCRtpScriptTransform: globalThis.RTCRtpScriptTransform,
    RTCRtpSender: globalThis.RTCRtpSender,
    RTCRtpReceiver: globalThis.RTCRtpReceiver,
    MediaStream: globalThis.MediaStream,
    navigator: globalThis.navigator,
  };

  function restoreGlobals() {
    for (const [k, v] of Object.entries(savedGlobals)) {
      if (v === undefined) delete globalThis[k];
      else Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
    }
  }

  // Minimal DOM + WS + WebRTC harness in Node.
  const sockets = [];
  class FakeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = FakeWebSocket.OPEN;
      this.sent = [];
      this.routeId = String(sockets.length + 1).padStart(32, '0');
      sockets.push(this);
      queueMicrotask(() => this.onopen?.());
    }
    send(data) {
      if (data === 'ping') return;
      const parsed = JSON.parse(data);
      this.sent.push(parsed);
      this.onClientSend?.(parsed);
    }
    deliver(obj) {
      this.onmessage?.({ data: JSON.stringify(obj) });
    }
    close() {
      if (this.readyState === FakeWebSocket.CLOSED) return;
      this.readyState = FakeWebSocket.CLOSED;
      this.onclose?.();
    }
  }

  class FakeWorker {
    constructor() {
      this.scope = {
        postMessage: msg => queueMicrotask(() => this.onmessage?.({ data: msg })),
      };
      this.handlers = installSFrameWorkerHandlers(this.scope);
    }
    postMessage(msg) {
      queueMicrotask(() => this.scope.onmessage?.({ data: msg }));
    }
    terminate() {
      this.terminated = true;
    }
  }

  class FakeRTCRtpScriptTransform {
    constructor(worker, options) {
      this.worker = worker;
      this.options = options;
      this.inStream = new TransformStream();
      this.outStream = new TransformStream();
      worker.scope.onrtctransform({
        transformer: {
          options,
          readable: this.inStream.readable,
          writable: this.outStream.writable,
        },
      });
    }
  }

  const fakeOfferSdp = [
    'v=0',
    'm=audio 9 UDP/TLS/RTP/SAVPF 111 63',
    'a=rtpmap:111 opus/48000/2',
    'a=rtpmap:63 red/48000/2',
    'a=fmtp:63 111/111',
    '',
  ].join('\r\n');

  class FakeRTCPeerConnection {
    constructor() {
      this.connectionState = 'connected';
      this._transceivers = [];
      this.localDescription = null;
      this.remoteDescription = null;
    }
    addTransceiver(track) {
      const tx = {
        mid: '0',
        sender: { track, transform: null },
        receiver: { track: null, transform: null },
        prefs: null,
        setCodecPreferences(list) { this.prefs = list; },
      };
      this._transceivers.push(tx);
      return tx;
    }
    getTransceivers() { return this._transceivers; }
    async createOffer() { return { type: 'offer', sdp: fakeOfferSdp }; }
    async createAnswer() { return { type: 'answer', sdp: fakeOfferSdp }; }
    async setLocalDescription(desc) { this.localDescription = desc; }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
      if (desc.type === 'offer') {
        const track = { kind: 'audio', stop() {} };
        const rx = { track, transform: null };
        this._transceivers.push({
          mid: '0',
          sender: { track: null },
          receiver: rx,
          setCodecPreferences(list) { this.prefs = list; },
        });
        this.ontrack?.({ track, receiver: rx });
      }
    }
    addEventListener() {}
    close() { this.connectionState = 'closed'; }
  }

  try {
    Object.defineProperty(globalThis, 'window', { value: { dispatchEvent() {} }, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'document', {
      value: {
        getElementById: () => null,
        createElement: () => ({ play: async () => {}, remove() {}, srcObject: null }),
        body: { append() {} },
      },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'location', {
      value: { protocol: 'https:', host: 'os.test', pathname: '/' },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'WebSocket', { value: FakeWebSocket, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'RTCPeerConnection', { value: FakeRTCPeerConnection, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'MediaStream', { value: class { constructor(tracks) { this.tracks = tracks; } }, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'RTCRtpSender', {
      value: { getCapabilities: () => ({ codecs: [{ mimeType: 'audio/opus' }, { mimeType: 'audio/red' }] }) },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'RTCRtpReceiver', {
      value: { getCapabilities: () => ({ codecs: [{ mimeType: 'audio/opus' }, { mimeType: 'audio/red' }] }) },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'navigator', {
      value: {
        mediaDevices: {
          getUserMedia: async () => ({
            getAudioTracks: () => [{ kind: 'audio', addEventListener() {}, stop() {} }],
            getTracks: () => [{ stop() {} }],
          }),
        },
      },
      configurable: true,
      writable: true,
    });

    // 1. Fail closed when RTCRtpScriptTransform is absent.
    delete globalThis.RTCRtpScriptTransform;
    const errors = [];
    const noTransformBroker = createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => errors.push(ev),
      sendSessionEvent: () => {},
      pqcTunnelLoader: async () => pqc,
    });
    await assert.rejects(() => noTransformBroker.listenStandalone('/dev/snd/alice'), /RTCRtpScriptTransform/i);
    await noTransformBroker.handleMediaControl({
      surface_id: 1,
      request_id: 10,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/alice' },
    });
    assert.equal(errors[0].event, 'error');
    assert.match(errors[0].detail, /RTCRtpScriptTransform/i);
    await noTransformBroker.handleMediaControl({
      surface_id: 1,
      request_id: 11,
      control: { action: 'listen_sdp', stream_id: '/dev/snd/alice', offer_sdp: fakeOfferSdp },
    });
    assert.equal(errors[1].event, 'error');
    assert.match(errors[1].detail, /RTCRtpScriptTransform/i);
    noTransformBroker.resetAll();

    // 2. With RTCRtpScriptTransform: wire publisher <-> simulated `/api/events` <-> listener.
    Object.defineProperty(globalThis, 'RTCRtpScriptTransform', {
      value: FakeRTCRtpScriptTransform,
      configurable: true,
      writable: true,
    });
    const pubEvents = [];
    const lstEvents = [];
    const pubWorkers = [];
    const lstWorkers = [];
    const pubBroker = createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => pubEvents.push(ev),
      sendSessionEvent: () => {},
      sframeWorkerFactory: () => { const w = new FakeWorker(); pubWorkers.push(w); return w; },
      pqcTunnelLoader: async () => pqc,
    });
    const lstBroker = createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => lstEvents.push(ev),
      sendSessionEvent: () => {},
      sframeWorkerFactory: () => { const w = new FakeWorker(); lstWorkers.push(w); return w; },
      pqcTunnelLoader: async () => pqc,
    });

    // Publisher captures mic offer -> SDP has audio/red stripped and carries pinned sframe metadata.
    await pubBroker.handleMediaControl({
      surface_id: 1,
      request_id: 1,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/alice' },
    });
    const micOffer = pubEvents.find(e => e.event === 'mic_offer');
    assert.ok(micOffer, 'expected mic_offer event');
    assert.ok(!micOffer.sdp.includes('red/48000'), 'audio/red must be stripped from mic_offer SDP');
    assert.equal(micOffer.sframe.sframe_suite, '0x0005');
    assert.equal(micOffer.sframe.key_epoch, 0);
    const pubWs = sockets[0];

    // Impostor prepares a forged grant to verify listener does NOT consume pendingReqNonce on bad sig!
    const impostor = pqc.ml_dsa_87_generate_keypair();
    let injectedForged = false;
    let lastListenerId = null;

    // Listener starts listen_sdp with pinned sframe metadata.
    await lstBroker.handleMediaControl({
      surface_id: 2,
      request_id: 2,
      control: {
        action: 'listen_sdp',
        stream_id: '/dev/snd/alice',
        offer_sdp: fakeOfferSdp,
        sframe: micOffer.sframe,
      },
    });
    const sdpAnswer = lstEvents.find(e => e.event === 'sdp_answer');
    assert.ok(sdpAnswer && !sdpAnswer.sdp.includes('red/48000'));
    const lstWs = sockets[1];

    // Route `/api/events` between lstWs and pubWs.
    const seenNonces = new Set();
    const relayReq = async req => {
      lastListenerId = req.listener_id;
      seenNonces.add(req.req_nonce_b64);
      if (!injectedForged) {
        injectedForged = true;
        const forged = await createSFrameKeyGrant({
          pqc,
          publisherSeed: impostor.seed,
          streamId: req.stream_id,
          listenerId: req.listener_id,
          epoch: 0,
          kid: 999n,
          listenerEk: decodeBase64UrlStrict(req.ml_kem_1024_pk_b64),
          reqNonce: decodeBase64UrlStrict(req.req_nonce_b64),
          baseKey: crypto.getRandomValues(new Uint8Array(32)),
        });
        lstWs.deliver(forged);
        await new Promise(r => setTimeout(r, 20));
      }
      pubWs.deliver({
        ...req,
        device: '/dev/snd/alice',
        route_id: lstWs.routeId,
        requester_uid: 1002,
        requester_user: 'bob',
        is_guest: false,
        key_binding: 'session_ephemeral',
      });
    };
    lstWs.onClientSend = msg => {
      if (msg.type === 'sframe_key_req') void relayReq(msg);
    };
    pubWs.onClientSend = msg => {
      if (msg.type === 'sframe_key_grant' && msg.route_id === lstWs.routeId) {
        lstWs.deliver(msg);
      } else if (msg.type === 'sframe_rekey') {
        lstWs.deliver({ ...msg, device: '/dev/snd/alice' });
      }
    };
    // Deliver the initial queued sframe_key_req already sent by lstWs.
    for (const msg of lstWs.sent) {
      if (msg.type === 'sframe_key_req') await relayReq(msg);
    }

    const waitCond = async fn => {
      for (let i = 0; i < 60; i++) {
        const v = await fn();
        if (v) return v;
        await new Promise(r => setTimeout(r, 25));
      }
      throw new Error('Timed out waiting for media-broker SFrame condition');
    };

    // Wait until listener installed epoch 0 key despite earlier forged impostor grant!
    await waitCond(async () => {
      const st = await lstBroker.getSFrameStats('/dev/snd/alice');
      return st?.hasKey && st.activeEpoch === 0 ? st : null;
    });

    // Simulate `/dev/snd` ACL change notification -> publisher auto-rotates to epoch 1 -> listener rekeys with fresh nonce!
    pubWs.deliver({ type: 'sframe_acl_changed', device: '/dev/snd/alice', stream_id: micOffer.sframe.stream_id });
    const rekeyedLst = await waitCond(async () => {
      const st = await lstBroker.getSFrameStats('/dev/snd/alice');
      return st?.activeEpoch === 1 ? st : null;
    });
    assert.equal(rekeyedLst.rekeyCount, 1);
    assert.ok(seenNonces.size >= 2, 'rekey must send a fresh req_nonce_b64');

    // Revoke `bob` -> publisher rotates to epoch 2 and ignores bob's subsequent sframe_key_req!
    const grantsBefore = pubWs.sent.filter(m => m.type === 'sframe_key_grant').length;
    const revInfo = await pubBroker.revokeLiveSoundListener('/dev/snd/alice', lastListenerId);
    assert.equal(revInfo.epoch, 2);
    await new Promise(r => setTimeout(r, 80));
    const grantsAfter = pubWs.sent.filter(m => m.type === 'sframe_key_grant').length;
    assert.equal(grantsAfter, grantsBefore, 'revoked listener must NOT receive epoch 2 grant');
    assert.equal((await lstBroker.getSFrameStats('/dev/snd/alice')).activeEpoch, 1);
    assert.equal((await pubBroker.getSFrameStats('/dev/snd/alice')).rekeyCount, 2);

    pubBroker.resetAll();
    lstBroker.resetAll();
    assert.equal(pubWorkers[0].terminated, true);
    assert.equal(lstWorkers[0].terminated, true);
  } finally {
    restoreGlobals();
  }
});
