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

  const encMat = await deriveSFrameKeyMaterial(kid, baseKey, { direction: 'encrypt', extractable: true });
  const decMat = await deriveSFrameKeyMaterial(kid, baseKey, { direction: 'decrypt', extractable: true });
  assert.equal(encMat.direction, 'encrypt');
  assert.equal(decMat.direction, 'decrypt');
  assert.deepEqual([...encMat.key.usages], ['encrypt']);
  assert.deepEqual([...decMat.key.usages], ['decrypt']);
  assert.equal(
    bytesToHex(encMat.rawKey),
    'd3e27b0d4a5ae9e55df01a70e6d4d28d969b246e2936f4b7a5d9b494da6b9633',
  );
  assert.equal(bytesToHex(encMat.salt), '84991c167b8cd23c93708ec7');
  assert.equal(bytesToHex(decMat.rawKey), bytesToHex(encMat.rawKey));
  assert.equal(bytesToHex(decMat.salt), bytesToHex(encMat.salt));
  assert.equal(bytesToHex(computeSFrameNonce(encMat.salt, ctr)), '84991c167b8cd23c9370cba0');

  const ct = await encryptSFrameFrame(encMat, ctr, pt, { metadata });
  assert.equal(
    bytesToHex(ct),
    '990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279',
  );

  const opened = await decryptSFrameFrame(decMat, ct, { metadata });
  assert.equal(opened.kid, kid);
  assert.equal(opened.ctr, ctr);
  assert.equal(opened.headerLength, 5);
  assert.deepEqual(opened.plaintext, pt);

  // Single-direction keys must not operate in the opposite direction (RFC 9605 §4.4.1 / L2).
  await assert.rejects(() => decryptSFrameFrame(encMat, ct, { metadata }));
  await assert.rejects(() => encryptSFrameFrame(decMat, ctr, pt, { metadata }));

  // Wrong metadata (AAD mismatch) must fail decryption.
  await assert.rejects(() => decryptSFrameFrame(decMat, ct, { metadata: enc.encode('wrong') }));
  await assert.rejects(() => decryptSFrameFrame(decMat, ct));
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
  const m1 = await deriveSFrameKeyMaterial(1n, keyA, { direction: 'encrypt', extractable: true, strictBaseKeyLen: true });
  const m2 = await deriveSFrameKeyMaterial(2n, keyA, { direction: 'encrypt', extractable: true, strictBaseKeyLen: true });
  const m3 = await deriveSFrameKeyMaterial(1n, keyB, { direction: 'encrypt', extractable: true, strictBaseKeyLen: true });
  const m4 = await deriveSFrameKeyMaterial(1n, keyA, {
    direction: 'encrypt',
    cipherSuite: 0x0004,
    allowNonDefaultSuite: true,
    extractable: true,
  });

  assert.notEqual(bytesToHex(m1.rawKey), bytesToHex(m2.rawKey));
  assert.notEqual(bytesToHex(m1.salt), bytesToHex(m2.salt));
  assert.notEqual(bytesToHex(m1.rawKey), bytesToHex(m3.rawKey));
  assert.notEqual(bytesToHex(m1.rawKey), bytesToHex(m4.rawKey));

  // Unsupported cipher suite rejected by default.
  await assert.rejects(() => deriveSFrameKeyMaterial(1n, keyA, { direction: 'encrypt', cipherSuite: 0x0004 }), /0x0005/);
  // Short baseKey rejected when strictBaseKeyLen is true.
  await assert.rejects(
    () => deriveSFrameKeyMaterial(1n, new Uint8Array(16), { direction: 'decrypt', strictBaseKeyLen: true }),
    /32 bytes/,
  );

  // zeroizeBaseKey wipes caller buffer.
  const wipeMe = keyA.slice();
  await deriveSFrameKeyMaterial(1n, wipeMe, { direction: 'encrypt', strictBaseKeyLen: true, zeroizeBaseKey: true });
  assert.deepEqual(wipeMe, new Uint8Array(32));

  // L2: RFC 9605 §4.4.1 requires explicit single direction ('encrypt' or 'decrypt'); reject omitted or dual-use with TypeError.
  for (const badOpts of [
    undefined,
    null,
    {},
    { extractable: true },
    { direction: 'both' },
    { direction: '' },
    { usages: [] },
    { usages: ['encrypt', 'decrypt'] },
    { usages: ['encrypt', 'encrypt'] },
    { usages: ['wrapKey'] },
    { direction: 'encrypt', usages: ['decrypt'] },
  ]) {
    await assert.rejects(
      () => deriveSFrameKeyMaterial(1n, keyA, badOpts),
      err => err instanceof TypeError,
      `expected TypeError for options=${JSON.stringify(badOpts)}`,
    );
  }
  const singleUsageOk = await deriveSFrameKeyMaterial(1n, keyA, { usages: ['decrypt'], strictBaseKeyLen: true });
  assert.equal(singleUsageOk.direction, 'decrypt');
  assert.deepEqual([...singleUsageOk.key.usages], ['decrypt']);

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
  const pubMat = await deriveSFrameKeyMaterial(kid, baseKey, { direction: 'encrypt', strictBaseKeyLen: true });
  const lstMat = await deriveSFrameKeyMaterial(opened.kid, opened.baseKey, { direction: 'decrypt', strictBaseKeyLen: true });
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
        subject_uid: 1002,
        subject_session: 'a'.repeat(48),
        subject_route: lstWs.routeId,
        requester_uid: 1002,
        requester_user: 'bob',
        is_guest: false,
        key_binding: 'session_ephemeral',
      });
    };
    let serverEpoch = 0;
    let serverRequiredEpoch = 0;
    const serverInstanceId = '11'.repeat(16);
    const serverRevokes = [];
    lstWs.onClientSend = msg => {
      if (msg.type === 'sframe_key_req') void relayReq(msg);
    };
    pubWs.onClientSend = msg => {
      if (msg.type === 'sframe_sync_req') {
        pubWs.deliver({
          type: 'sframe_sync',
          seq: msg.seq,
          streams: [{
            device: '/dev/snd/alice',
            stream_id: micOffer.sframe.stream_id,
            stream_instance_id: serverInstanceId,
            key_epoch: serverEpoch,
            required_key_epoch: serverRequiredEpoch,
            sframe_suite: '0x0005',
          }],
        });
      } else if (msg.type === 'ping') {
        pubWs.deliver({
          type: 'pong',
          seq: msg.seq,
          sframe_epochs: [{
            device: '/dev/snd/alice',
            stream_id: micOffer.sframe.stream_id,
            stream_instance_id: serverInstanceId,
            key_epoch: serverEpoch,
            required_key_epoch: serverRequiredEpoch,
          }],
        });
      } else if (msg.type === 'sframe_revoke') {
        serverRevokes.push(msg);
        serverRequiredEpoch = Math.max(serverRequiredEpoch, serverEpoch) + 1;
        pubWs.deliver({
          type: 'sframe_revoke_ack',
          req_id: msg.req_id,
          ok: true,
          device: '/dev/snd/alice',
          stream_id: micOffer.sframe.stream_id,
          stream_instance_id: serverInstanceId,
          key_epoch: serverEpoch,
          required_key_epoch: serverRequiredEpoch,
        });
      } else if (msg.type === 'sframe_key_grant' && msg.route_id === lstWs.routeId) {
        if (msg.key_epoch >= serverRequiredEpoch) {
          lstWs.deliver(msg);
        }
      } else if (msg.type === 'sframe_rekey') {
        if (msg.key_epoch > serverEpoch && msg.key_epoch >= serverRequiredEpoch) {
          serverEpoch = msg.key_epoch;
          pubWs.deliver({
            type: 'sframe_rekey_ack',
            ok: true,
            device: '/dev/snd/alice',
            stream_id: micOffer.sframe.stream_id,
            stream_instance_id: serverInstanceId,
            key_epoch: serverEpoch,
            required_key_epoch: serverRequiredEpoch,
          });
          lstWs.deliver({ ...msg, device: '/dev/snd/alice', stream_instance_id: serverInstanceId, required_key_epoch: serverRequiredEpoch });
        } else {
          pubWs.deliver({
            type: 'sframe_rekey_ack',
            ok: false,
            device: '/dev/snd/alice',
            stream_id: micOffer.sframe.stream_id,
            stream_instance_id: serverInstanceId,
            key_epoch: serverEpoch,
            required_key_epoch: serverRequiredEpoch,
            error: 'stale epoch',
          });
        }
      }
    };
    // Deliver `capture_mic_answer` pinning the server-minted `stream_instance_id` (Codex B2).
    await pubBroker.handleMediaControl({
      surface_id: 1,
      request_id: 2,
      control: {
        action: 'capture_mic_answer',
        stream_id: '/dev/snd/alice',
        answer_sdp: fakeOfferSdp,
        stream_instance_id: serverInstanceId,
      },
    });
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
    serverRequiredEpoch = 1;
    pubWs.deliver({
      type: 'sframe_acl_changed',
      device: '/dev/snd/alice',
      stream_id: micOffer.sframe.stream_id,
      stream_instance_id: serverInstanceId,
      key_epoch: 0,
      required_key_epoch: 1,
    });
    const rekeyedLst = await waitCond(async () => {
      const st = await lstBroker.getSFrameStats('/dev/snd/alice');
      return st?.activeEpoch === 1 ? st : null;
    });
    assert.equal(rekeyedLst.rekeyCount, 1);
    assert.ok(seenNonces.size >= 2, 'rekey must send a fresh req_nonce_b64');

    // Revoke `bob`: client-chosen `listener_id` alias string MUST fail closed (Codex H8);
    // canonical server `subjectKey` from `getLiveSoundListeners()` sends subject-bound sframe_revoke,
    // rotates to epoch 2, and ignores bob's subsequent sframe_key_req!
    const grantsBefore = pubWs.sent.filter(m => m.type === 'sframe_key_grant').length;
    await assert.rejects(
      () => pubBroker.revokeLiveSoundListener('/dev/snd/alice', lastListenerId),
      /non-authoritative/i,
    );
    assert.equal(serverRevokes.length, 0, 'rejected alias revocation must not emit sframe_revoke');
    const bobEntry = pubBroker.getLiveSoundListeners('/dev/snd/alice').find(x => x.subject_uid === 1002);
    assert.ok(bobEntry?.subjectKey, 'expected canonical subjectKey for bob');
    const revInfo = await pubBroker.revokeLiveSoundListener('/dev/snd/alice', bobEntry.subjectKey);
    assert.equal(revInfo.epoch, 2);
    assert.equal(revInfo.confirmed, true);
    assert.equal(serverRevokes.length, 1);
    assert.equal(serverRevokes[0].subject_uid, 1002);
    assert.equal(serverRevokes[0].subject_session, 'a'.repeat(48));
    assert.equal(serverRevokes[0].subject_route, lstWs.routeId);
    await new Promise(r => setTimeout(r, 80));
    const grantsAfter = pubWs.sent.filter(m => m.type === 'sframe_key_grant').length;
    assert.equal(grantsAfter, grantsBefore, 'revoked listener must NOT receive epoch 2 grant');
    assert.equal((await lstBroker.getSFrameStats('/dev/snd/alice')).activeEpoch, 1);
    assert.equal((await pubBroker.getSFrameStats('/dev/snd/alice')).rekeyCount, 2);

    // H8: Revoked bob tries a BRAND NEW listener_id on (a) same route, (b) same session, (c) same UID -> ALL rejected!
    const bobNewKem = pqc.ml_kem_1024_generate_keypair();
    const bobBaseReq = {
      type: 'sframe_key_req',
      device: '/dev/snd/alice',
      stream_id: micOffer.sframe.stream_id,
      ml_kem_1024_pk_b64: encodeBase64Url(bobNewKem.ek),
      req_nonce_b64: encodeBase64Url(crypto.getRandomValues(new Uint8Array(32))),
      is_guest: false,
      key_binding: 'session_ephemeral',
    };
    for (const bypassAttempt of [
      { ...bobBaseReq, listener_id: 'bob-alias-same-route', route_id: lstWs.routeId, subject_route: lstWs.routeId, subject_session: 'b'.repeat(48), subject_uid: 1099, requester_user: 'other' },
      { ...bobBaseReq, listener_id: 'bob-alias-same-sess', route_id: '9'.repeat(32), subject_route: '9'.repeat(32), subject_session: 'a'.repeat(48), subject_uid: 1099, requester_user: 'other' },
      { ...bobBaseReq, listener_id: 'bob-alias-same-uid', route_id: '8'.repeat(32), subject_route: '8'.repeat(32), subject_session: 'c'.repeat(48), subject_uid: 1002, requester_user: 'bob-renamed' },
    ]) {
      pubWs.deliver(bypassAttempt);
    }
    await new Promise(r => setTimeout(r, 40));
    assert.equal(
      pubWs.sent.filter(m => m.type === 'sframe_key_grant').length,
      grantsBefore,
      'revoked subject must NEVER obtain a grant by switching listener_id',
    );

    // H8: Cookieless fallback GUEST (65534) revocation binds to route without blocking unrelated guests.
    const guestRouteA = 'a1'.repeat(16);
    const guestRouteB = 'b2'.repeat(16);
    const guestKem = pqc.ml_kem_1024_generate_keypair();
    pubWs.deliver({
      type: 'sframe_key_req',
      device: '/dev/snd/alice',
      stream_id: micOffer.sframe.stream_id,
      listener_id: 'guest-a-1',
      route_id: guestRouteA,
      subject_uid: 65534,
      subject_session: null,
      subject_route: guestRouteA,
      requester_uid: 65534,
      requester_user: 'guest',
      is_guest: true,
      key_binding: 'guest_ephemeral',
      ml_kem_1024_pk_b64: encodeBase64Url(guestKem.ek),
      req_nonce_b64: encodeBase64Url(crypto.getRandomValues(new Uint8Array(32))),
    });
    await waitCond(async () => pubWs.sent.some(m => m.type === 'sframe_key_grant' && m.route_id === guestRouteA));
    await assert.rejects(
      () => pubBroker.revokeLiveSoundListener('/dev/snd/alice', 'guest-a-1'),
      /non-authoritative/i,
    );
    const guestEntry = pubBroker.getLiveSoundListeners('/dev/snd/alice').find(x => x.subject_route === guestRouteA);
    assert.ok(guestEntry?.subjectKey, 'expected canonical subjectKey for guest route A');
    const afterGuestRev = await pubBroker.revokeLiveSoundListener('/dev/snd/alice', guestEntry.subjectKey);
    assert.equal(afterGuestRev.epoch, 3);
    const grantsAfterGuestRev = pubWs.sent.filter(m => m.type === 'sframe_key_grant').length;
    // Same guest socket renames listener_id -> BLOCKED.
    pubWs.deliver({
      type: 'sframe_key_req',
      device: '/dev/snd/alice',
      stream_id: micOffer.sframe.stream_id,
      listener_id: 'guest-a-renamed',
      route_id: guestRouteA,
      subject_uid: 65534,
      subject_session: null,
      subject_route: guestRouteA,
      requester_uid: 65534,
      requester_user: 'guest',
      is_guest: true,
      key_binding: 'guest_ephemeral',
      ml_kem_1024_pk_b64: encodeBase64Url(guestKem.ek),
      req_nonce_b64: encodeBase64Url(crypto.getRandomValues(new Uint8Array(32))),
    });
    await new Promise(r => setTimeout(r, 30));
    assert.equal(pubWs.sent.filter(m => m.type === 'sframe_key_grant').length, grantsAfterGuestRev);
    // Unrelated cookieless guest on guestRouteB -> ALLOWED!
    pubWs.deliver({
      type: 'sframe_key_req',
      device: '/dev/snd/alice',
      stream_id: micOffer.sframe.stream_id,
      listener_id: 'guest-b-1',
      route_id: guestRouteB,
      subject_uid: 65534,
      subject_session: null,
      subject_route: guestRouteB,
      requester_uid: 65534,
      requester_user: 'guest',
      is_guest: true,
      key_binding: 'guest_ephemeral',
      ml_kem_1024_pk_b64: encodeBase64Url(guestKem.ek),
      req_nonce_b64: encodeBase64Url(crypto.getRandomValues(new Uint8Array(32))),
    });
    await waitCond(async () => pubWs.sent.some(m => m.type === 'sframe_key_grant' && m.route_id === guestRouteB && m.key_epoch === 3));

    pubBroker.resetAll();
    lstBroker.resetAll();
    assert.equal(pubWorkers[0].terminated, true);
    assert.equal(lstWorkers[0].terminated, true);
  } finally {
    restoreGlobals();
  }
});

test('H7: SFrame processor serializes overlapping key installs FIFO and never resets replay bitmap or downgrades epoch', async () => {
  // Build a WebCrypto proxy with controllable per-call delay on `deriveKey`.
  const pendingDerives = [];
  const delayedCrypto = {
    getRandomValues: buf => globalThis.crypto.getRandomValues(buf),
    subtle: {
      importKey: (...args) => globalThis.crypto.subtle.importKey(...args),
      deriveBits: (...args) => globalThis.crypto.subtle.deriveBits(...args),
      encrypt: (...args) => globalThis.crypto.subtle.encrypt(...args),
      decrypt: (...args) => globalThis.crypto.subtle.decrypt(...args),
      deriveKey: (...args) => new Promise((resolve, reject) => {
        pendingDerives.push(() => globalThis.crypto.subtle.deriveKey(...args).then(resolve, reject));
      }),
    },
  };

  const sender = createSFrameProcessor({ role: 'encrypt', streamId: '/dev/snd/h7#1' });
  const recv = createSFrameProcessor({ role: 'decrypt', streamId: '/dev/snd/h7#1', cryptoApi: delayedCrypto });
  const k0 = generateSFrameEpochKey();
  await sender.setEncryptKey({ baseKey: k0.baseKey, kid: k0.kid, epoch: 0 });

  // Fire TWO overlapping setDecryptKey calls with identical (epoch=0, kid=k0.kid).
  const p1 = recv.setDecryptKey({ baseKey: k0.baseKey.slice(), kid: k0.kid, epoch: 0, zeroizeInput: true });
  const p2 = recv.setDecryptKey({ baseKey: k0.baseKey.slice(), kid: k0.kid, epoch: 0, zeroizeInput: true });

  // Wait for first deriveKey to enter; FIFO queue ensures second has NOT started deriving yet!
  await new Promise(r => setTimeout(r, 15));
  assert.equal(pendingDerives.length, 1, 'FIFO queue must serialize deriveKey calls');
  pendingDerives.shift()();
  await p1;

  // Immediately decrypt frame 0 so replay bitmap records ctr=0n.
  const sealed = [];
  await sender.transformFrame(makeFrame(enc.encode('frame-zero')), { enqueue: f => sealed.push(new Uint8Array(f.data)) });
  const out0 = [];
  await recv.transformFrame(makeFrame(sealed[0]), { enqueue: f => out0.push(new Uint8Array(f.data)) });
  assert.equal(out0.length, 1);

  // Second overlapping install MUST reject as duplicate KID and preserve replay bitmap!
  await assert.rejects(() => p2, /duplicate/i);
  const replay = [];
  await recv.transformFrame(makeFrame(sealed[0]), { enqueue: f => replay.push(new Uint8Array(f.data)) });
  assert.equal(replay.length, 0, 'replay bitmap MUST NOT be reset by overlapping grant');
  assert.equal(recv.getStats().replayRejects, 1);

  // Overlapping epoch 2 followed by older epoch 1: epoch 2 installs first, epoch 1 rejects downgrade!
  const k1 = generateSFrameEpochKey({ avoidKid: k0.kid });
  const k2 = generateSFrameEpochKey({ avoidKid: k1.kid });
  const pe2 = recv.setDecryptKey({ baseKey: k2.baseKey.slice(), kid: k2.kid, epoch: 2 });
  const pe1 = recv.setDecryptKey({ baseKey: k1.baseKey.slice(), kid: k1.kid, epoch: 1 });
  await new Promise(r => setTimeout(r, 15));
  assert.equal(pendingDerives.length, 1);
  pendingDerives.shift()();
  await pe2;
  await assert.rejects(() => pe1, /downgrade/i);
  assert.equal(recv.getStats().activeEpoch, 2);

  // clearKeys() racing mid-deriveKey aborts commit on post-await generation check.
  const k3 = generateSFrameEpochKey({ avoidKid: k2.kid });
  const pe3 = recv.setDecryptKey({ baseKey: k3.baseKey.slice(), kid: k3.kid, epoch: 3 });
  await new Promise(r => setTimeout(r, 15));
  assert.equal(pendingDerives.length, 1);
  recv.clearKeys();
  pendingDerives.shift()();
  await assert.rejects(() => pe3, /clearKeys/i);
  assert.equal(recv.getStats().hasKey, false);

  // B2 processor-level: pausedForRekey drops outbound frames before and across async subtle.encrypt.
  let releaseEncrypt = null;
  const pauseCrypto = {
    getRandomValues: buf => globalThis.crypto.getRandomValues(buf),
    subtle: {
      importKey: (...a) => globalThis.crypto.subtle.importKey(...a),
      deriveKey: (...a) => globalThis.crypto.subtle.deriveKey(...a),
      deriveBits: (...a) => globalThis.crypto.subtle.deriveBits(...a),
      encrypt: (...a) => new Promise((resolve, reject) => {
        releaseEncrypt = () => globalThis.crypto.subtle.encrypt(...a).then(resolve, reject);
      }),
    },
  };
  const pausedSender = createSFrameProcessor({ role: 'encrypt', streamId: '/dev/snd/b2#1', cryptoApi: pauseCrypto });
  await pausedSender.setEncryptKey({ baseKey: k0.baseKey, kid: k0.kid, epoch: 0 });
  const emitted = [];
  const inflight = pausedSender.transformFrame(makeFrame(enc.encode('mid-await')), { enqueue: f => emitted.push(f) });
  await new Promise(r => setTimeout(r, 10));
  pausedSender.setPausedForRekey(true);
  releaseEncrypt();
  await inflight;
  await pausedSender.transformFrame(makeFrame(enc.encode('while-paused')), { enqueue: f => emitted.push(f) });
  assert.equal(emitted.length, 0);
  assert.equal(pausedSender.getStats().pausedForRekey, true);
  assert.equal(pausedSender.getStats().droppedPausedForRekey, 2);
  assert.equal(pausedSender.getStats().encryptedFrames, 0);
  pausedSender.setPausedForRekey(false);
  const resumed = pausedSender.transformFrame(makeFrame(enc.encode('after-resume')), { enqueue: f => emitted.push(f) });
  await new Promise(r => setTimeout(r, 10));
  releaseEncrypt();
  await resumed;
  assert.equal(emitted.length, 1);
  assert.equal(pausedSender.getStats().encryptedFrames, 1);
});

test('B2, B3, and H7 in createHostMediaBroker: pause-on-disconnect/reconcile, per-receiver WeakSet, unique retry nonces', async () => {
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
    fetch: globalThis.fetch,
    CustomEvent: globalThis.CustomEvent,
  };
  const restore = () => {
    for (const [k, v] of Object.entries(savedGlobals)) {
      if (v === undefined) delete globalThis[k];
      else Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
    }
  };

  const sockets = [];
  const pcs = [];
  const audioEls = [];
  let failNextSetKey = false;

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
      queueMicrotask(() => {
        if (this.readyState === FakeWebSocket.OPEN) this.onopen?.();
      });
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
      if (failNextSetKey && msg.type === 'set_key' && msg.role === 'encrypt') {
        failNextSetKey = false;
        queueMicrotask(() => this.onmessage?.({ data: { type: 'ack', ok: false, reqId: msg.reqId, error: 'injected set_key failure' } }));
        return;
      }
      queueMicrotask(() => this.scope.onmessage?.({ data: msg }));
    }
    terminate() { this.terminated = true; }
  }

  const createdTransforms = [];
  class FakeRTCRtpScriptTransform {
    constructor(worker, options) {
      this.worker = worker;
      this.options = options;
      this.inStream = new TransformStream();
      this.outStream = new TransformStream();
      createdTransforms.push(this);
      worker.scope.onrtctransform({
        transformer: {
          options,
          readable: this.inStream.readable,
          writable: this.outStream.writable,
        },
      });
    }
  }

  const fakeSdp = 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n';
  class FakeRTCPeerConnection {
    constructor() {
      this.connectionState = 'connected';
      this._transceivers = [];
      this.localDescription = null;
      this.remoteDescription = null;
      pcs.push(this);
    }
    addTransceiver(track) {
      const tx = {
        mid: '0',
        sender: { track, transform: null },
        receiver: { track: null, transform: null },
        setCodecPreferences() {},
      };
      this._transceivers.push(tx);
      return tx;
    }
    getTransceivers() { return this._transceivers; }
    async createOffer() { return { type: 'offer', sdp: fakeSdp }; }
    async createAnswer() { return { type: 'answer', sdp: fakeSdp }; }
    async setLocalDescription(desc) { this.localDescription = desc; }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
      if (desc.type === 'offer') {
        const track = { id: 't1', kind: 'audio', stopped: false, stop() { this.stopped = true; } };
        const rx = { id: 'rx1', track, transform: null };
        this._transceivers.push({ mid: '0', sender: { track: null }, receiver: rx, setCodecPreferences() {} });
        this.ontrack?.({ track, receiver: rx });
      }
    }
    addEventListener() {}
    close() { this.connectionState = 'closed'; }
  }

  const waitCond = async fn => {
    for (let i = 0; i < 80; i++) {
      const v = await fn();
      if (v) return v;
      await new Promise(r => setTimeout(r, 20));
    }
    throw new Error('Timed out waiting for condition');
  };

  try {
    const dispatched = [];
    Object.defineProperty(globalThis, 'CustomEvent', {
      value: class { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'window', {
      value: { dispatchEvent: ev => dispatched.push(ev) },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'document', {
      value: {
        getElementById: () => null,
        createElement: () => {
          const el = { play: async () => {}, remove() {}, srcObject: null };
          audioEls.push(el);
          return el;
        },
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
    Object.defineProperty(globalThis, 'RTCRtpScriptTransform', { value: FakeRTCRtpScriptTransform, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'MediaStream', { value: class { constructor(tracks) { this.tracks = tracks; } }, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'RTCRtpSender', { value: { getCapabilities: () => ({ codecs: [{ mimeType: 'audio/opus' }] }) }, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'RTCRtpReceiver', { value: { getCapabilities: () => ({ codecs: [{ mimeType: 'audio/opus' }] }) }, configurable: true, writable: true });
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

    // --- Part 1 (B2): Publisher pauses on disconnect, stays paused until sframe_sync + confirmed rekey, surfaces rekey errors ---
    const pubErrors = [];
    const pubMediaEvs = [];
    const pubBroker = createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => pubMediaEvs.push(ev),
      sendSessionEvent: () => {},
      onSFrameError: detail => pubErrors.push(detail),
      sframeWorkerFactory: () => new FakeWorker(),
      sframeRekeyAckTimeoutMs: 200,
      pqcTunnelLoader: async () => pqc,
    });
    pubBroker.setCloudSignedIn(true);
    const pubWs1 = sockets[0];
    const pubInstanceId = '22'.repeat(16);
    await pubBroker.handleMediaControl({
      surface_id: 1,
      request_id: 1,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/alice' },
    });
    const offerEv = pubMediaEvs.find(e => e.event === 'mic_offer');
    // Unpinned offer stays paused until `capture_mic_answer` pins `stream_instance_id`.
    assert.equal((await pubBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey, true);
    await pubBroker.handleMediaControl({
      surface_id: 1,
      request_id: 2,
      control: {
        action: 'capture_mic_answer',
        stream_id: '/dev/snd/alice',
        answer_sdp: fakeSdp,
        stream_instance_id: pubInstanceId,
      },
    });
    const pubTransform = createdTransforms[0];
    const pubWriter = pubTransform.inStream.writable.getWriter();
    const pubReader = pubTransform.outStream.readable.getReader();

    // Active before disconnect -> frame encrypts.
    await pubWriter.write(makeFrame(enc.encode('before-disconnect')));
    const firstOut = await pubReader.read();
    assert.equal(firstOut.done, false);
    assert.equal((await pubBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey, false);

    // Drop `/api/events` socket -> publisher immediately pauses fail-closed and drops outbound frames!
    pubWs1.close();
    await waitCond(async () => (await pubBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey === true);
    await pubWriter.write(makeFrame(enc.encode('must-drop-while-offline')));
    await new Promise(r => setTimeout(r, 25));
    const offlineStats = await pubBroker.getSFrameStats('/dev/snd/alice');
    assert.equal(offlineStats.droppedPausedForRekey, 1);
    assert.equal(offlineStats.encryptedFrames, 1);

    // Reconnect socket -> MUST stay paused until server delivers `sframe_sync`!
    pubBroker.reconnectIfCloudSignedIn();
    const pubWs2 = sockets[sockets.length - 1];
    assert.notEqual(pubWs2, pubWs1);
    await new Promise(r => setTimeout(r, 20));
    assert.equal((await pubBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey, true);

    // Server delivers `sframe_sync` echoing the reconnect `sframe_sync_req` seq with missed revocation (`required_key_epoch: 3`).
    // Hold `sframe_rekey_ack` briefly to prove sender STAYS paused until server confirms!
    let sawRekey3 = null;
    pubWs2.onClientSend = msg => {
      if (msg.type === 'sframe_rekey') sawRekey3 = msg;
    };
    const syncReqSeq = [...pubWs2.sent].reverse().find(m => m.type === 'sframe_sync_req')?.seq;
    assert.ok(Number.isSafeInteger(syncReqSeq) && syncReqSeq > 0, 'reconnect must emit sequenced sframe_sync_req');
    pubWs2.deliver({
      type: 'sframe_sync',
      seq: syncReqSeq,
      streams: [{
        device: '/dev/snd/alice',
        stream_id: offerEv.sframe.stream_id,
        stream_instance_id: pubInstanceId,
        key_epoch: 0,
        required_key_epoch: 3,
        sframe_suite: '0x0005',
      }],
    });
    await waitCond(() => sawRekey3 && sawRekey3.key_epoch === 3);
    assert.equal(sawRekey3.stream_instance_id, pubInstanceId, 'outbound sframe_rekey must carry pinned stream_instance_id');
    assert.equal((await pubBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey, true, 'must stay paused before server sframe_rekey_ack');
    await pubWriter.write(makeFrame(enc.encode('must-drop-before-ack')));
    await new Promise(r => setTimeout(r, 20));
    assert.equal((await pubBroker.getSFrameStats('/dev/snd/alice')).droppedPausedForRekey, 2);

    // Server confirms epoch 3 -> publisher unpauses and resumes encrypting!
    pubWs2.deliver({
      type: 'sframe_rekey_ack',
      ok: true,
      device: '/dev/snd/alice',
      stream_id: offerEv.sframe.stream_id,
      stream_instance_id: pubInstanceId,
      key_epoch: 3,
      required_key_epoch: 3,
    });
    await waitCond(async () => (await pubBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey === false);
    await pubWriter.write(makeFrame(enc.encode('after-confirmed-rekey')));
    const postOut = await pubReader.read();
    assert.equal(postOut.done, false);
    assert.equal((await pubBroker.getSFrameStats('/dev/snd/alice')).activeEpoch, 3);

    // Inject worker set_key failure on next ACL change -> error MUST be surfaced and sender MUST stay paused!
    failNextSetKey = true;
    const errCountBefore = pubErrors.length;
    pubWs2.deliver({
      type: 'sframe_acl_changed',
      device: '/dev/snd/alice',
      stream_id: offerEv.sframe.stream_id,
      stream_instance_id: pubInstanceId,
      key_epoch: 3,
      required_key_epoch: 4,
    });
    await waitCond(() => pubErrors.length > errCountBefore);
    assert.match(pubErrors[pubErrors.length - 1].error, /injected set_key failure/);
    assert.equal((await pubBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey, true);
    await pubWriter.write(makeFrame(enc.encode('must-drop-after-rekey-error')));
    await new Promise(r => setTimeout(r, 20));
    assert.ok((await pubBroker.getSFrameStats('/dev/snd/alice')).droppedPausedForRekey >= 3);
    pubBroker.setCloudSignedIn(false);
    pubBroker.resetAll();

    // --- Part 2 (B3): Per-RTCRtpReceiver WeakSet on BOTH surface listener AND standalone listener ---
    const b3Errors = [];
    const b3MediaEvs = [];
    const surfBroker = createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => b3MediaEvs.push(ev),
      sendSessionEvent: () => {},
      onSFrameError: detail => b3Errors.push(detail),
      sframeWorkerFactory: () => new FakeWorker(),
      pqcTunnelLoader: async () => pqc,
    });
    const pubKp = pqc.ml_dsa_87_generate_keypair();
    const pinnedMeta = {
      stream_id: '/dev/snd/b3#sess1',
      ml_dsa_87_pk_b64: encodeBase64Url(pubKp.pk),
      key_epoch: 0,
      required_key_epoch: 0,
      sframe_suite: '0x0005',
    };
    await surfBroker.handleMediaControl({
      surface_id: 7,
      request_id: 1,
      control: { action: 'listen_sdp', stream_id: '/dev/snd/b3', offer_sdp: fakeSdp, sframe: pinnedMeta },
    });
    const surfPc = pcs[pcs.length - 1];
    const surfAudio = audioEls[audioEls.length - 1];
    const rx1 = surfPc.getTransceivers()[0].receiver;
    assert.ok(rx1.transform instanceof FakeRTCRtpScriptTransform, 'first receiver must have transform');

    // Second `ontrack` with a NEW RTCRtpReceiver gets its OWN transform BEFORE playback!
    const track2 = { id: 't2', kind: 'audio', stopped: false, stop() { this.stopped = true; } };
    const rx2 = { id: 'rx2', track: track2, transform: null };
    surfPc.ontrack({ track: track2, receiver: rx2 });
    assert.ok(rx2.transform instanceof FakeRTCRtpScriptTransform, 'second receiver MUST receive its own SFrame transform');
    assert.notEqual(rx2.transform, rx1.transform, 'each RTCRtpReceiver must get a distinct transform instance');
    assert.equal(surfAudio.srcObject.tracks[0], track2);

    // Unauthenticated audio sent through rx2's transform is dropped fail-closed!
    const rx2Writer = rx2.transform.inStream.writable.getWriter();
    await rx2Writer.write(makeFrame(enc.encode('unauthenticated-sfu-injected-audio')));
    await new Promise(r => setTimeout(r, 20));
    const rx2Stats = await surfBroker.getSFrameStats('/dev/snd/b3');
    assert.equal(rx2Stats.decryptedFrames, 0);
    assert.equal(rx2Stats.droppedBeforeKey, 1);

    // Third `ontrack` with missing receiver refuses playback, stops the track, and surfaces error!
    const track3 = { id: 't3', kind: 'audio', stopped: false, stop() { this.stopped = true; } };
    surfPc.ontrack({ track: track3, receiver: null });
    assert.equal(track3.stopped, true, 'track without receiver must be stopped');
    assert.equal(surfAudio.srcObject, null, 'stream must fail closed without attaching unauthenticated track');
    assert.ok(b3Errors.some(e => e.reason === 'receiver_transform_failed'));
    surfBroker.resetAll();

    // Standalone listener (`listenStandalone`) also enforces per-receiver WeakSet + throws guard!
    Object.defineProperty(globalThis, 'fetch', {
      value: async (_url, init) => {
        const body = JSON.parse(init.body);
        const callObj = body.calls[0];
        if (callObj.open) {
          return { ok: true, status: 200, json: async () => ({ results: [{ ok: { fd: 5 } }] }) };
        }
        if (callObj.ioctl?.request === 0x5102) {
          return {
            ok: true,
            status: 200,
            json: async () => ({ results: [{ ok: { session: 's1', sdp: fakeSdp, version: 'v1', sframe: pinnedMeta } }] }),
          };
        }
        return { ok: true, status: 200, json: async () => ({ results: [{ ok: {} }] }) };
      },
      configurable: true,
      writable: true,
    });
    const standaloneErrors = [];
    const standaloneBroker = createHostMediaBroker({
      sendMediaEvent: () => {},
      sendSessionEvent: () => {},
      onSFrameError: detail => standaloneErrors.push(detail),
      sframeWorkerFactory: () => new FakeWorker(),
      pqcTunnelLoader: async () => pqc,
    });
    await standaloneBroker.listenStandalone('/dev/snd/b3');
    const stPc = pcs[pcs.length - 1];
    const stAudio = audioEls[audioEls.length - 1];
    const stRx1 = stPc.getTransceivers()[0].receiver;
    const stTrack2 = { id: 'st-t2', kind: 'audio', stopped: false, stop() { this.stopped = true; } };
    const stRx2 = { id: 'st-rx2', track: stTrack2, transform: null };
    stPc.ontrack({ track: stTrack2, receiver: stRx2 });
    assert.ok(stRx2.transform instanceof FakeRTCRtpScriptTransform);
    assert.notEqual(stRx2.transform, stRx1.transform);
    assert.equal(stAudio.srcObject.tracks[0], stTrack2);

    // Receiver whose `transform` setter throws MUST fail closed and never attach track!
    const stTrackBad = { id: 'st-t3', kind: 'audio', stopped: false, stop() { this.stopped = true; } };
    const stRxBad = {};
    Object.defineProperty(stRxBad, 'transform', {
      get: () => null,
      set: () => { throw new Error('InvalidModificationError'); },
    });
    stPc.ontrack({ track: stTrackBad, receiver: stRxBad });
    assert.equal(stTrackBad.stopped, true);
    assert.equal(stAudio.srcObject, null);
    assert.ok(standaloneErrors.some(e => e.reason === 'receiver_transform_failed'));
    standaloneBroker.resetAll();

    // --- Part 3 (H7): Unique `req_nonce` across timeout retries + superseded nonce/epoch rejection ---
    const h7Broker = createHostMediaBroker({
      sendMediaEvent: () => {},
      sendSessionEvent: () => {},
      sframeWorkerFactory: () => new FakeWorker(),
      pqcTunnelLoader: async () => pqc,
    });
    await h7Broker.handleMediaControl({
      surface_id: 9,
      request_id: 1,
      control: { action: 'listen_sdp', stream_id: '/dev/snd/b3', offer_sdp: fakeSdp, sframe: pinnedMeta },
    });
    const h7Ws = sockets[sockets.length - 1];
    // Wait for first timeout retry (~300ms) so two epoch-0 requests are sent.
    await waitCond(() => h7Ws.sent.filter(m => m.type === 'sframe_key_req').length >= 2);
    const reqs0 = h7Ws.sent.filter(m => m.type === 'sframe_key_req');
    assert.notEqual(reqs0[0].req_nonce_b64, reqs0[1].req_nonce_b64, 'retry MUST mint a fresh random req_nonce');

    // Now simulate `sframe_rekey` to epoch 1 -> supersedes epoch-0 pending nonces!
    h7Ws.deliver({ type: 'sframe_rekey', device: '/dev/snd/b3', stream_id: pinnedMeta.stream_id, key_epoch: 1 });
    await waitCond(() => h7Ws.sent.filter(m => m.type === 'sframe_key_req').length >= 3);
    const reqEp1 = h7Ws.sent.filter(m => m.type === 'sframe_key_req')[2];
    assert.notEqual(reqEp1.req_nonce_b64, reqs0[0].req_nonce_b64);
    assert.notEqual(reqEp1.req_nonce_b64, reqs0[1].req_nonce_b64);

    // Late valid epoch-0 grant matching superseded nonce `reqs0[0]` MUST be rejected and MUST NOT consume `reqEp1`!
    const ep0Key = generateSFrameEpochKey();
    const ep1Key = generateSFrameEpochKey({ avoidKid: ep0Key.kid });
    const staleGrant = await createSFrameKeyGrant({
      pqc,
      publisherSeed: pubKp.seed,
      streamId: pinnedMeta.stream_id,
      listenerId: reqs0[0].listener_id,
      epoch: 0,
      kid: ep0Key.kid,
      listenerEk: decodeBase64UrlStrict(reqs0[0].ml_kem_1024_pk_b64),
      reqNonce: decodeBase64UrlStrict(reqs0[0].req_nonce_b64),
      baseKey: ep0Key.baseKey,
    });
    h7Ws.deliver(staleGrant);
    await new Promise(r => setTimeout(r, 30));
    assert.equal((await h7Broker.getSFrameStats('/dev/snd/b3')).hasKey, false, 'superseded epoch-0 grant must be rejected');

    // Valid epoch-1 grant matching `reqEp1` installs cleanly, and replaying it fails single-use check.
    const goodGrant1 = await createSFrameKeyGrant({
      pqc,
      publisherSeed: pubKp.seed,
      streamId: pinnedMeta.stream_id,
      listenerId: reqEp1.listener_id,
      epoch: 1,
      kid: ep1Key.kid,
      listenerEk: decodeBase64UrlStrict(reqEp1.ml_kem_1024_pk_b64),
      reqNonce: decodeBase64UrlStrict(reqEp1.req_nonce_b64),
      baseKey: ep1Key.baseKey,
    });
    h7Ws.deliver(goodGrant1);
    h7Ws.deliver(goodGrant1); // overlapping duplicate delivery
    await waitCond(async () => (await h7Broker.getSFrameStats('/dev/snd/b3')).activeEpoch === 1);
    assert.equal((await h7Broker.getSFrameStats('/dev/snd/b3')).retainedKeyCount, 1);
    h7Broker.resetAll();
  } finally {
    restore();
  }
});

test('B2 (processor): encrypt heartbeat lease fails closed on expiry and mid-await until renewed', async () => {
  let fakeNow = 1000;
  let releaseEncrypt = null;
  const slowCrypto = {
    getRandomValues: buf => globalThis.crypto.getRandomValues(buf),
    subtle: {
      importKey: (...a) => globalThis.crypto.subtle.importKey(...a),
      deriveKey: (...a) => globalThis.crypto.subtle.deriveKey(...a),
      deriveBits: (...a) => globalThis.crypto.subtle.deriveBits(...a),
      encrypt: (...a) => new Promise((resolve, reject) => {
        releaseEncrypt = () => globalThis.crypto.subtle.encrypt(...a).then(resolve, reject);
      }),
    },
  };
  const proc = createSFrameProcessor({
    role: 'encrypt',
    streamId: '/dev/snd/lease#1',
    cryptoApi: slowCrypto,
    now: () => fakeNow,
  });
  const k0 = generateSFrameEpochKey();
  await proc.setEncryptKey({ baseKey: k0.baseKey, kid: k0.kid, epoch: 0 });
  proc.renewLease(500); // expires at 1500
  assert.equal(proc.getStats().leaseExpired, false);
  assert.equal(proc.getStats().pausedForRekey, false);

  // Frame started before expiry, lease expires mid-await -> MUST drop fail-closed!
  const out = [];
  const pMid = proc.transformFrame(makeFrame(enc.encode('mid-lease-expire')), { enqueue: f => out.push(f) });
  await new Promise(r => setTimeout(r, 10));
  fakeNow = 1500;
  assert.equal(proc.getStats().leaseExpired, true);
  assert.equal(proc.getStats().pausedForRekey, true);
  releaseEncrypt();
  await pMid;
  assert.equal(out.length, 0);
  assert.equal(proc.getStats().droppedLeaseExpired, 1);

  // Frame submitted while lease is expired -> dropped immediately without invoking subtle.encrypt.
  await proc.transformFrame(makeFrame(enc.encode('after-lease-expire')), { enqueue: f => out.push(f) });
  assert.equal(out.length, 0);
  assert.equal(proc.getStats().droppedLeaseExpired, 2);
  assert.equal(proc.getStats().droppedPausedForRekey, 2);

  // Renew lease -> outbound encryption resumes!
  proc.renewLease(500);
  assert.equal(proc.getStats().leaseExpired, false);
  const pOk = proc.transformFrame(makeFrame(enc.encode('after-renew')), { enqueue: f => out.push(f) });
  await new Promise(r => setTimeout(r, 10));
  releaseEncrypt();
  await pOk;
  assert.equal(out.length, 1);
  assert.equal(proc.getStats().encryptedFrames, 1);
});

test('B2 & H8 (rereview): stream_instance_id fencing, heartbeat pong epoch recovery, lease timeout, and subject-keyed listeners', async () => {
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
    CustomEvent: globalThis.CustomEvent,
  };
  const restore = () => {
    for (const [k, v] of Object.entries(savedGlobals)) {
      if (v === undefined) delete globalThis[k];
      else Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
    }
  };

  const sockets = [];
  const createdTransforms = [];
  class FakeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = FakeWebSocket.OPEN;
      this.sent = [];
      this.rawSent = [];
      this.routeId = String(sockets.length + 1).padStart(32, '0');
      sockets.push(this);
      queueMicrotask(() => {
        if (this.readyState === FakeWebSocket.OPEN) this.onopen?.();
      });
    }
    send(data) {
      this.rawSent.push(data);
      const parsed = JSON.parse(data);
      this.sent.push(parsed);
      this.onClientSend?.(parsed);
    }
    deliver(obj) {
      this.onmessage?.({ data: typeof obj === 'string' ? obj : JSON.stringify(obj) });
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
    terminate() { this.terminated = true; }
  }
  class FakeRTCRtpScriptTransform {
    constructor(worker, options) {
      this.worker = worker;
      this.options = options;
      this.inStream = new TransformStream();
      this.outStream = new TransformStream();
      createdTransforms.push(this);
      worker.scope.onrtctransform({
        transformer: {
          options,
          readable: this.inStream.readable,
          writable: this.outStream.writable,
        },
      });
    }
  }
  const fakeSdp = 'v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n';
  class FakeRTCPeerConnection {
    constructor() {
      this.connectionState = 'connected';
      this._transceivers = [];
      this.localDescription = null;
      this.remoteDescription = null;
    }
    addTransceiver(track) {
      const tx = { mid: '0', sender: { track, transform: null }, receiver: { track: null, transform: null }, setCodecPreferences() {} };
      this._transceivers.push(tx);
      return tx;
    }
    getTransceivers() { return this._transceivers; }
    async createOffer() { return { type: 'offer', sdp: fakeSdp }; }
    async setLocalDescription(desc) { this.localDescription = desc; }
    async setRemoteDescription(desc) { this.remoteDescription = desc; }
    addEventListener() {}
    close() { this.connectionState = 'closed'; }
  }
  const waitCond = async (fn, label = 'condition') => {
    for (let i = 0; i < 100; i++) {
      const v = await fn();
      if (v) return v;
      await new Promise(r => setTimeout(r, 20));
    }
    throw new Error(`Timed out waiting for ${label}`);
  };

  const createdBrokers = [];
  const trackBroker = b => { createdBrokers.push(b); return b; };
  try {
    Object.defineProperty(globalThis, 'CustomEvent', {
      value: class { constructor(type, init) { this.type = type; this.detail = init?.detail; } },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'window', { value: { dispatchEvent() {} }, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'document', {
      value: { getElementById: () => null, createElement: () => ({ play: async () => {}, remove() {}, srcObject: null }), body: { append() {} } },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'location', { value: { protocol: 'https:', host: 'os.test', pathname: '/' }, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'WebSocket', { value: FakeWebSocket, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'RTCPeerConnection', { value: FakeRTCPeerConnection, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'RTCRtpScriptTransform', { value: FakeRTCRtpScriptTransform, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'MediaStream', { value: class { constructor(tracks) { this.tracks = tracks; } }, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'RTCRtpSender', { value: { getCapabilities: () => ({ codecs: [{ mimeType: 'audio/opus' }] }) }, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'RTCRtpReceiver', { value: { getCapabilities: () => ({ codecs: [{ mimeType: 'audio/opus' }] }) }, configurable: true, writable: true });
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

    // --- B2.1: Replacement stream on the SAME /dev/snd/* device name can NEVER unpause old publisher ---
    const b2Errors = [];
    const b2Evs = [];
    const oldBroker = trackBroker(createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => b2Evs.push(ev),
      sendSessionEvent: () => {},
      onSFrameError: d => b2Errors.push(d),
      sframeWorkerFactory: () => new FakeWorker(),
      pqcTunnelLoader: async () => pqc,
    }));
    const oldInst = 'aa'.repeat(16);
    const replacementInst = 'bb'.repeat(16);
    oldBroker.setCloudSignedIn(true);
    const oldWs1 = sockets[sockets.length - 1];
    await oldBroker.handleMediaControl({
      surface_id: 1,
      request_id: 1,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/alice' },
    });
    const oldOffer = b2Evs.find(e => e.event === 'mic_offer');
    await oldBroker.handleMediaControl({
      surface_id: 1,
      request_id: 2,
      control: {
        action: 'capture_mic_answer',
        stream_id: '/dev/snd/alice',
        answer_sdp: fakeSdp,
        stream_instance_id: oldInst,
      },
    });
    const oldTx = createdTransforms[createdTransforms.length - 1];
    const oldWriter = oldTx.inStream.writable.getWriter();

    // Disconnect old publisher -> paused fail-closed.
    oldWs1.close();
    await waitCond(async () => (await oldBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey === true, 'old paused');

    // Reconnect and deliver `sframe_sync` showing a replacement stream on the SAME device name (and even same stream_id)
    // with a DIFFERENT `stream_instance_id`. Old publisher MUST stay permanently paused and zero its key!
    oldBroker.reconnectIfCloudSignedIn();
    const oldWs2 = sockets[sockets.length - 1];
    oldWs2.deliver({
      type: 'sframe_sync',
      streams: [{
        device: '/dev/snd/alice',
        stream_id: oldOffer.sframe.stream_id,
        stream_instance_id: replacementInst,
        key_epoch: 0,
        required_key_epoch: 0,
        sframe_suite: '0x0005',
      }],
    });
    await waitCond(() => b2Errors.some(e => e.reason === 'stream_instance_replaced'), 'replaced error');
    // Even if a subsequent spoofed/late sync or pong with oldInst arrives, superseded publisher NEVER unpauses!
    oldWs2.deliver({
      type: 'pong',
      sframe_epochs: [{
        device: '/dev/snd/alice',
        stream_id: oldOffer.sframe.stream_id,
        stream_instance_id: oldInst,
        key_epoch: 0,
        required_key_epoch: 0,
      }],
    });
    await oldWriter.write(makeFrame(enc.encode('must-stay-permanently-paused')));
    await new Promise(r => setTimeout(r, 25));
    const supStats = await oldBroker.getSFrameStats('/dev/snd/alice');
    assert.equal(supStats.pausedForRekey, true);
    assert.equal(supStats.hasKey, false, 'superseded publisher must clear encrypt key');
    assert.equal(supStats.encryptedFrames, 0);
    assert.ok(supStats.droppedPausedForRekey >= 1);
    await assert.rejects(() => oldBroker.rekeyLiveSound('/dev/snd/alice'), /superseded/i);
    oldBroker.setCloudSignedIn(false);
    oldBroker.resetAll();

    // Also verify replacement stream with a DIFFERENT stream_id on the SAME device name BEFORE initial pin fails closed!
    const prePinErrs = [];
    const prePinBroker = trackBroker(createHostMediaBroker({
      sendMediaEvent: () => {},
      sendSessionEvent: () => {},
      onSFrameError: d => prePinErrs.push(d),
      sframeWorkerFactory: () => new FakeWorker(),
      pqcTunnelLoader: async () => pqc,
    }));
    prePinBroker.setCloudSignedIn(true);
    const ppWs1 = sockets[sockets.length - 1];
    await prePinBroker.handleMediaControl({
      surface_id: 1,
      request_id: 1,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/alice' },
    });
    ppWs1.close();
    await waitCond(async () => (await prePinBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey === true, 'prepin paused');
    prePinBroker.reconnectIfCloudSignedIn();
    const ppWs2 = sockets[sockets.length - 1];
    ppWs2.deliver({
      type: 'sframe_sync',
      streams: [{
        device: '/dev/snd/alice',
        stream_id: '/dev/snd/alice#replacement999',
        stream_instance_id: replacementInst,
        key_epoch: 0,
        required_key_epoch: 0,
        sframe_suite: '0x0005',
      }],
    });
    await waitCond(() => prePinErrs.some(e => e.reason === 'stream_instance_replaced'), 'prepin replaced');
    assert.equal((await prePinBroker.getSFrameStats('/dev/snd/alice')).pausedForRekey, true);
    prePinBroker.setCloudSignedIn(false);
    prePinBroker.resetAll();

    // B2 R2: `capture_mic_answer` omitting `stream_instance_id` MUST fail closed and NEVER
    // allow first-sync `sframe_sync` matching only `stream_id` to adopt a replacement stream!
    const missingInstEvs = [];
    const missingInstBroker = trackBroker(createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => missingInstEvs.push(ev),
      sendSessionEvent: () => {},
      sframeWorkerFactory: () => new FakeWorker(),
      pqcTunnelLoader: async () => pqc,
    }));
    missingInstBroker.setCloudSignedIn(true);
    const miWs = sockets[sockets.length - 1];
    await missingInstBroker.handleMediaControl({
      surface_id: 1,
      request_id: 1,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/unpinned' },
    });
    const miOffer = missingInstEvs.find(e => e.event === 'mic_offer');
    await missingInstBroker.handleMediaControl({
      surface_id: 1,
      request_id: 2,
      control: { action: 'capture_mic_answer', stream_id: '/dev/snd/unpinned', answer_sdp: fakeSdp },
    });
    assert.ok(
      missingInstEvs.some(e => e.event === 'error' && /stream_instance_id/i.test(e.detail)),
      'capture_mic_answer without stream_instance_id must emit fail-closed error',
    );
    miWs.deliver({
      type: 'sframe_sync',
      streams: [{
        device: '/dev/snd/unpinned',
        stream_id: miOffer.sframe.stream_id,
        stream_instance_id: replacementInst,
        key_epoch: 0,
        required_key_epoch: 0,
        sframe_suite: '0x0005',
      }],
    });
    await new Promise(r => setTimeout(r, 20));
    assert.equal(
      (await missingInstBroker.getSFrameStats('/dev/snd/unpinned')).pausedForRekey,
      true,
      'unpinned capture_mic_offer must NEVER adopt a replacement stream by stream_id on first sync',
    );
    missingInstBroker.setCloudSignedIn(false);
    missingInstBroker.resetAll();

    // --- B2.2: Dropped ACL push on open WebSocket recovered via periodic heartbeat `pong` + lease timeout ---
    const hbErrs = [];
    const hbEvs = [];
    const hbInst = 'cc'.repeat(16);
    let hbServerEpoch = 0;
    let hbServerRequired = 0;
    let answerPings = true;
    const hbBroker = trackBroker(createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => hbEvs.push(ev),
      sendSessionEvent: () => {},
      onSFrameError: d => hbErrs.push(d),
      sframeWorkerFactory: () => new FakeWorker(),
      sframeHeartbeatIntervalMs: 40,
      sframeHeartbeatLeaseMs: 130,
      pqcTunnelLoader: async () => pqc,
    }));
    hbBroker.setCloudSignedIn(true);
    const hbWs = sockets[sockets.length - 1];
    let hbStreamId = null;
    hbWs.onClientSend = msg => {
      if (msg.type === 'ping' && answerPings && hbStreamId) {
        hbWs.deliver({
          type: 'pong',
          seq: msg.seq,
          sframe_epochs: [{
            stream_id: hbStreamId,
            stream_instance_id: hbInst,
            required_key_epoch: hbServerRequired,
          }],
        });
      } else if (msg.type === 'sframe_sync_req' && hbStreamId) {
        hbWs.deliver({
          type: 'sframe_sync',
          seq: msg.seq,
          streams: [{
            device: '/dev/snd/hb',
            stream_id: hbStreamId,
            stream_instance_id: hbInst,
            key_epoch: hbServerEpoch,
            required_key_epoch: hbServerRequired,
            sframe_suite: '0x0005',
          }],
        });
      } else if (msg.type === 'sframe_rekey' && msg.stream_instance_id === hbInst) {
        hbServerEpoch = msg.key_epoch;
        hbWs.deliver({
          type: 'sframe_rekey_ack',
          ok: true,
          device: '/dev/snd/hb',
          stream_id: hbStreamId,
          stream_instance_id: hbInst,
          key_epoch: hbServerEpoch,
          required_key_epoch: hbServerRequired,
        });
      }
    };
    await hbBroker.handleMediaControl({
      surface_id: 2,
      request_id: 1,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/hb' },
    });
    hbStreamId = hbEvs.find(e => e.event === 'mic_offer').sframe.stream_id;
    await hbBroker.handleMediaControl({
      surface_id: 2,
      request_id: 2,
      control: { action: 'capture_mic_answer', stream_id: '/dev/snd/hb', answer_sdp: fakeSdp, stream_instance_id: hbInst },
    });
    const hbTx = createdTransforms[createdTransforms.length - 1];
    const hbWriter = hbTx.inStream.writable.getWriter();
    const hbReader = hbTx.outStream.readable.getReader();

    // Stale pre-publish pong with seq = 0 and empty sframe_epochs MUST NOT supersede!
    hbWs.deliver({ type: 'pong', seq: 0, sframe_epochs: [] });
    await new Promise(r => setTimeout(r, 20));
    assert.equal((await hbBroker.getSFrameStats('/dev/snd/hb')).pausedForRekey, false);

    // Simulate a DROPPED `sframe_acl_changed` push on the OPEN WebSocket: bump server required epoch silently!
    hbServerRequired = 2;
    // Next periodic heartbeat `pong` detects required_key_epoch=2 and auto-rotates to epoch 2!
    await waitCond(async () => {
      const st = await hbBroker.getSFrameStats('/dev/snd/hb');
      return st?.activeEpoch === 2 && st.pausedForRekey === false ? st : null;
    }, 'heartbeat pong epoch rotation');
    assert.equal(hbServerEpoch, 2);

    // Stop answering pings, capture an in-flight pre-revocation ping seq, and prove:
    // (a) bare string / epoch-less pong do NOT renew lease,
    // (b) a delayed pre-revocation `pong` arriving after lease expiry (pingSentAtMs + lease <= now,
    //     or superseded by a newer ping's `minSyncSeq`) NEVER renews the lease or resumes audio!
    answerPings = false;
    const heldPingSeqs = [];
    const origHbOnSend = hbWs.onClientSend;
    hbWs.onClientSend = msg => {
      if (msg.type === 'ping' && !answerPings) {
        heldPingSeqs.push(msg.seq);
      }
      return origHbOnSend(msg);
    };
    hbWs.deliver('pong');
    hbWs.deliver({ type: 'pong' });
    await waitCond(() => hbErrs.some(e => e.reason === 'heartbeat_lease_expired'), 'heartbeat lease expiry');
    assert.ok(heldPingSeqs.length >= 1, 'expected at least one held pre-expiry ping seq');
    // Snapshot held ping seqs BEFORE sleeping past the 130ms lease so newer interval pings
    // emitted during the sleep are not mistaken for the stale pre-expiry pings.
    const firstHeldSeq = heldPingSeqs[0];
    const staleLatestSeq = heldPingSeqs.at(-1);
    await new Promise(r => setTimeout(r, 150));
    hbWs.deliver({
      type: 'pong',
      seq: firstHeldSeq,
      sframe_epochs: [{
        stream_id: hbStreamId,
        stream_instance_id: hbInst,
        required_key_epoch: hbServerRequired,
      }],
    });
    // Also deliver the last pre-sleep held ping seq sent >= heartbeatLeaseMs ago:
    if (staleLatestSeq !== firstHeldSeq) {
      hbWs.deliver({
        type: 'pong',
        seq: staleLatestSeq,
        sframe_epochs: [{
          stream_id: hbStreamId,
          stream_instance_id: hbInst,
          required_key_epoch: hbServerRequired,
        }],
      });
    }
    await new Promise(r => setTimeout(r, 20));
    const expiredStats = await hbBroker.getSFrameStats('/dev/snd/hb');
    assert.equal(expiredStats.pausedForRekey, true, 'delayed pre-revocation pong MUST NOT resume expired heartbeat lease');
    const encBeforeLeaseDrop = expiredStats.encryptedFrames;
    await hbWriter.write(makeFrame(enc.encode('dropped-during-expired-lease')));
    await new Promise(r => setTimeout(r, 25));
    const afterDropStats = await hbBroker.getSFrameStats('/dev/snd/hb');
    assert.equal(afterDropStats.encryptedFrames, encBeforeLeaseDrop);
    assert.ok(afterDropStats.droppedPausedForRekey >= 1);

    // Resume heartbeat pongs -> fresh ping/pong renews lease and resumes encrypting!
    answerPings = true;
    await waitCond(async () => (await hbBroker.getSFrameStats('/dev/snd/hb')).pausedForRekey === false, 'lease recovery');
    await hbWriter.write(makeFrame(enc.encode('resumed-after-pong')));
    const resumedFrame = await hbReader.read();
    assert.equal(resumedFrame.done, false);

    // Explicit single-ping delayed-pong check with NO intervening newer ping (`seq === minSyncSeq`):
    // lease expiry is anchored strictly to `pingSentAtMs`, NOT receipt time `Date.now()`.
    const delayErrs = [];
    const delayEvs = [];
    const delayInst = 'ef'.repeat(16);
    const delayBroker = trackBroker(createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => delayEvs.push(ev),
      sendSessionEvent: () => {},
      onSFrameError: d => delayErrs.push(d),
      sframeWorkerFactory: () => new FakeWorker(),
      sframeHeartbeatIntervalMs: 5000,
      sframeHeartbeatLeaseMs: 80,
      pqcTunnelLoader: async () => pqc,
    }));
    delayBroker.setCloudSignedIn(true);
    const delayWs = sockets[sockets.length - 1];
    let delayPingSeq = null;
    delayWs.onClientSend = msg => {
      if (msg.type === 'ping') delayPingSeq = msg.seq;
    };
    await delayBroker.handleMediaControl({
      surface_id: 3,
      request_id: 1,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/delay' },
    });
    const delayStreamId = delayEvs.find(e => e.event === 'mic_offer').sframe.stream_id;
    await delayBroker.handleMediaControl({
      surface_id: 3,
      request_id: 2,
      control: { action: 'capture_mic_answer', stream_id: '/dev/snd/delay', answer_sdp: fakeSdp, stream_instance_id: delayInst },
    });
    await waitCond(() => delayErrs.some(e => e.reason === 'heartbeat_lease_expired') && delayPingSeq !== null, 'delay lease expired');
    // Delay the response to that exact single ping past `heartbeatLeaseMs` (80ms).
    await new Promise(r => setTimeout(r, 100));
    delayWs.deliver({
      type: 'pong',
      seq: delayPingSeq,
      sframe_epochs: [{
        stream_id: delayStreamId,
        stream_instance_id: delayInst,
        required_key_epoch: 0,
      }],
    });
    await new Promise(r => setTimeout(r, 20));
    assert.equal(
      (await delayBroker.getSFrameStats('/dev/snd/delay')).pausedForRekey,
      true,
      'pong with seq === minSyncSeq delayed past heartbeatLeaseMs from pingSentAtMs MUST stay paused',
    );
    delayBroker.setCloudSignedIn(false);
    delayBroker.resetAll();

    // Mismatched stream_instance_id on sframe_rekey_ack keeps publisher permanently paused!
    hbWs.deliver({
      type: 'sframe_rekey_ack',
      ok: true,
      device: '/dev/snd/hb',
      stream_id: hbStreamId,
      stream_instance_id: 'dd'.repeat(16),
      key_epoch: 9,
      required_key_epoch: 9,
    });
    await waitCond(() => hbErrs.some(e => e.reason === 'stream_instance_replaced'), 'rekey_ack mismatch');
    assert.equal((await hbBroker.getSFrameStats('/dev/snd/hb')).pausedForRekey, true);
    hbBroker.setCloudSignedIn(false);
    hbBroker.resetAll();

    // --- H8: Authoritative subject-keyed active listeners, collision safety, non-eviction, fail-closed revoke ---
    const h8Errs = [];
    const h8Evs = [];
    const h8Inst = 'ee'.repeat(16);
    let h8Epoch = 0;
    let h8Required = 0;
    const h8Revokes = [];
    const h8Broker = trackBroker(createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => h8Evs.push(ev),
      sendSessionEvent: () => {},
      onSFrameError: d => h8Errs.push(d),
      sframeWorkerFactory: () => new FakeWorker(),
      sframeMaxTrackedListeners: 3,
      pqcTunnelLoader: async () => pqc,
    }));
    h8Broker.setCloudSignedIn(true);
    const h8Ws = sockets[sockets.length - 1];
    let h8StreamId = null;
    h8Ws.onClientSend = msg => {
      if (msg.type === 'sframe_sync_req' && h8StreamId) {
        h8Ws.deliver({
          type: 'sframe_sync',
          seq: msg.seq,
          streams: [{
            device: '/dev/snd/room',
            stream_id: h8StreamId,
            stream_instance_id: h8Inst,
            key_epoch: h8Epoch,
            required_key_epoch: h8Required,
            sframe_suite: '0x0005',
          }],
        });
      } else if (msg.type === 'sframe_revoke') {
        // Server enforces authoritative subject presence (no ID-only rules!).
        const hasAuth = (typeof msg.subject_uid === 'number' && msg.subject_uid !== 65534)
          || (typeof msg.subject_session === 'string' && msg.subject_session.length > 0)
          || (typeof msg.subject_route === 'string' && msg.subject_route.length > 0);
        assert.equal(hasAuth, true, 'client must NEVER send an ID-only sframe_revoke');
        h8Revokes.push(msg);
        h8Required = Math.max(h8Required, h8Epoch) + 1;
        h8Ws.deliver({
          type: 'sframe_revoke_ack',
          req_id: msg.req_id,
          ok: true,
          device: '/dev/snd/room',
          stream_id: h8StreamId,
          stream_instance_id: h8Inst,
          key_epoch: h8Epoch,
          required_key_epoch: h8Required,
        });
      } else if (msg.type === 'sframe_rekey') {
        assert.ok(msg.key_epoch >= h8Required, `rekey epoch ${msg.key_epoch} must be >= required ${h8Required}`);
        h8Epoch = msg.key_epoch;
        h8Ws.deliver({
          type: 'sframe_rekey_ack',
          ok: true,
          device: '/dev/snd/room',
          stream_id: h8StreamId,
          stream_instance_id: h8Inst,
          key_epoch: h8Epoch,
          required_key_epoch: h8Required,
        });
      }
    };
    await h8Broker.handleMediaControl({
      surface_id: 3,
      request_id: 1,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/room' },
    });
    h8StreamId = h8Evs.find(e => e.event === 'mic_offer').sframe.stream_id;
    await h8Broker.handleMediaControl({
      surface_id: 3,
      request_id: 2,
      control: { action: 'capture_mic_answer', stream_id: '/dev/snd/room', answer_sdp: fakeSdp, stream_instance_id: h8Inst },
    });
    const kem = pqc.ml_kem_1024_generate_keypair();
    const mkKeyReq = ({ listenerId, uid, session, route, user, isGuest = false, badPk = false }) => ({
      type: 'sframe_key_req',
      device: '/dev/snd/room',
      stream_id: h8StreamId,
      stream_instance_id: h8Inst,
      listener_id: listenerId,
      route_id: route,
      subject_uid: uid,
      subject_session: session,
      subject_route: route,
      requester_uid: uid,
      requester_user: user,
      is_guest: isGuest,
      key_binding: isGuest ? 'guest_ephemeral' : 'session_ephemeral',
      ml_kem_1024_pk_b64: badPk ? 'not-valid-base64!!!' : encodeBase64Url(kem.ek),
      req_nonce_b64: encodeBase64Url(crypto.getRandomValues(new Uint8Array(32))),
    });

    const routeAlice = 'a1'.repeat(16);
    const routeMallory = 'b2'.repeat(16);
    const routeCarol = 'c3'.repeat(16);
    const routeDave = 'd4'.repeat(16);
    const sessAlice = '1a'.repeat(24);
    const sessMallory = '2b'.repeat(24);
    const sessCarol = '3c'.repeat(24);
    const sessDave = '4d'.repeat(24);

    // 1. Alice (1002) and Mallory (1003) submit the EXACT SAME colliding listener_id ('shared-tab')!
    h8Ws.deliver(mkKeyReq({ listenerId: 'shared-tab', uid: 1002, session: sessAlice, route: routeAlice, user: 'alice' }));
    h8Ws.deliver(mkKeyReq({ listenerId: 'shared-tab', uid: 1003, session: sessMallory, route: routeMallory, user: 'mallory' }));
    await waitCond(() => h8Broker.getLiveSoundListeners('/dev/snd/room').length === 2, 'two colliding subjects');
    const tracked = h8Broker.getLiveSoundListeners('/dev/snd/room');
    assert.deepEqual(tracked.map(t => t.subject_uid).sort((a, b) => a - b), [1002, 1003]);

    // 2. Malformed/unauthenticated spam NEVER evicts active granted subjects!
    for (let i = 0; i < 20; i++) {
      h8Ws.deliver(mkKeyReq({
        listenerId: `spam-${i}`,
        uid: 2000 + i,
        session: null,
        route: String(i + 100).padStart(32, 'f'),
        user: `spam${i}`,
        badPk: true,
      }));
    }
    await new Promise(r => setTimeout(r, 20));
    assert.equal(h8Broker.getLiveSoundListeners('/dev/snd/room').length, 2);

    // 3. Capacity cap (3) allows Carol (1004), then FAILS CLOSED on Dave (1005) WITHOUT evicting Alice/Mallory/Carol!
    h8Ws.deliver(mkKeyReq({ listenerId: 'carol-1', uid: 1004, session: sessCarol, route: routeCarol, user: 'carol' }));
    await waitCond(() => h8Broker.getLiveSoundListeners('/dev/snd/room').length === 3, 'carol granted');
    // Carol rotates display tag to 'carol-2' -> updates existing subject entry (does NOT consume a 4th slot!).
    h8Ws.deliver(mkKeyReq({ listenerId: 'carol-2', uid: 1004, session: sessCarol, route: routeCarol, user: 'carol' }));
    await waitCond(() => {
      const c = h8Broker.getLiveSoundListeners('/dev/snd/room').find(x => x.subject_uid === 1004);
      return c?.listener_ids.includes('carol-2');
    }, 'carol second tag');
    const grantsBeforeDave = h8Ws.sent.filter(m => m.type === 'sframe_key_grant').length;
    h8Ws.deliver(mkKeyReq({ listenerId: 'dave-1', uid: 1005, session: sessDave, route: routeDave, user: 'dave' }));
    await waitCond(() => h8Errs.some(e => e.reason === 'listener_capacity_exceeded'), 'dave denied at cap');
    assert.equal(h8Ws.sent.filter(m => m.type === 'sframe_key_grant').length, grantsBeforeDave, '4th subject must not get grant');
    assert.deepEqual(
      h8Broker.getLiveSoundListeners('/dev/snd/room').map(t => t.subject_uid).sort((a, b) => a - b),
      [1002, 1003, 1004],
      'active granted subjects must NEVER be silently evicted',
    );

    // 4. Revoke Mallory by authoritative subject handle (even though handle includes colliding display listener_id 'shared-tab')!
    const malloryHandle = h8Broker.getLiveSoundListeners('/dev/snd/room').find(x => x.subject_uid === 1003);
    const revMallory = await h8Broker.revokeLiveSoundListener('/dev/snd/room', malloryHandle);
    assert.equal(revMallory.epoch, 1);
    assert.equal(h8Revokes.length, 1);
    assert.equal(h8Revokes[0].subject_uid, 1003);
    assert.equal(h8Revokes[0].stream_instance_id, h8Inst);

    // Alice STILL receives epoch 1 grant using 'shared-tab' (no collateral DoS from colliding display ID)!
    h8Ws.deliver(mkKeyReq({ listenerId: 'shared-tab', uid: 1002, session: sessAlice, route: routeAlice, user: 'alice' }));
    await waitCond(() => h8Ws.sent.some(m => m.type === 'sframe_key_grant' && m.route_id === routeAlice && m.key_epoch === 1), 'alice allowed');
    // Mallory with fresh listener_id is BLOCKED!
    const grantsBeforeMal = h8Ws.sent.filter(m => m.type === 'sframe_key_grant').length;
    h8Ws.deliver(mkKeyReq({ listenerId: 'mallory-fresh', uid: 1003, session: '99'.repeat(24), route: '99'.repeat(16), user: 'mallory' }));
    await new Promise(r => setTimeout(r, 25));
    assert.equal(h8Ws.sent.filter(m => m.type === 'sframe_key_grant').length, grantsBeforeMal);

    // 5. String revocation rejects client-chosen `listener_id` aliases, usernames, unknown strings,
    //    display-only objects, and bare fallback guest UID (0 sframe_revoke sent!) — Codex H8!
    const revCountBeforeBad = h8Revokes.length;
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', 'does-not-exist'), /non-authoritative/i);
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', 'shared-tab'), /non-authoritative/i);
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', 'carol-1'), /non-authoritative/i);
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', 'alice'), /non-authoritative/i);
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', JSON.stringify([65534, null, null])), /non-authoritative/i);
    // Malformed non-hex session/route in serialized subjectKey or object AND untracked subjectKey MUST fail closed!
    await assert.rejects(
      () => h8Broker.revokeLiveSoundListener('/dev/snd/room', JSON.stringify([null, 'not-48-hex', null])),
      /non-authoritative/i,
    );
    await assert.rejects(
      () => h8Broker.revokeLiveSoundListener('/dev/snd/room', JSON.stringify([null, null, 'not-32-hex'])),
      /non-authoritative/i,
    );
    await assert.rejects(
      () => h8Broker.revokeLiveSoundListener('/dev/snd/room', JSON.stringify([1099, 'fe'.repeat(24), 'dc'.repeat(16)])),
      /untracked/i,
    );
    await assert.rejects(
      () => h8Broker.revokeLiveSoundListener('/dev/snd/room', { subjectKey: JSON.stringify([1099, 'fe'.repeat(24), 'dc'.repeat(16)]) }),
      /untracked/i,
    );
    await assert.rejects(
      () => h8Broker.revokeLiveSoundListener('/dev/snd/room', { subject_session: 'bad-session' }),
      /48 lowercase hex/i,
    );
    await assert.rejects(
      () => h8Broker.revokeLiveSoundListener('/dev/snd/room', { subject_route: 'bad-route' }),
      /32 lowercase hex/i,
    );
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', { listener_id: 'shared-tab' }), /authoritative/i);
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', { user: 'alice' }), /authoritative/i);
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', { listener_id: 'does-not-exist' }), /authoritative/i);
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', { subject_uid: 65534 }), /authoritative/i);
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', 65534), /65534/);
    assert.equal(h8Revokes.length, revCountBeforeBad, 'failed revocations must send ZERO sframe_revoke messages');

    // 6. Now Dave joins (slot freed after Mallory revoked) and collides with Alice's 'shared-tab';
    //    ambiguous 'shared-tab' alias is REJECTED, while canonical `subjectKey` revokes ONLY the exact subject!
    h8Ws.deliver(mkKeyReq({ listenerId: 'shared-tab', uid: 1005, session: sessDave, route: routeDave, user: 'dave' }));
    await waitCond(() => h8Broker.getLiveSoundListeners('/dev/snd/room').some(x => x.subject_uid === 1005), 'dave joined');
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', 'shared-tab'), /non-authoritative/i);
    const aliceKey = h8Broker.getLiveSoundListeners('/dev/snd/room').find(x => x.subject_uid === 1002).subjectKey;
    const daveKey = h8Broker.getLiveSoundListeners('/dev/snd/room').find(x => x.subject_uid === 1005).subjectKey;
    const revAlice = await h8Broker.revokeLiveSoundListener('/dev/snd/room', aliceKey);
    assert.equal(revAlice.epoch, 2);
    assert.equal(h8Revokes.at(-1).subject_uid, 1002);
    assert.ok(h8Broker.getLiveSoundListeners('/dev/snd/room').some(x => x.subject_uid === 1005), 'revoking Alice subjectKey must not touch Dave');
    const revDave = await h8Broker.revokeLiveSoundListener('/dev/snd/room', { subject_uid: 1005, subject_session: sessDave, subject_route: routeDave });
    assert.equal(revDave.epoch, 3);
    assert.equal(h8Revokes.at(-1).subject_uid, 1005);
    assert.ok(daveKey.includes(sessDave));

    // 7. Carol (who rotated carol-1 -> carol-2) cannot be revoked by alias 'carol-1' or 'carol-2',
    //    only by her canonical server `subjectKey` / authoritative subject object!
    await assert.rejects(() => h8Broker.revokeLiveSoundListener('/dev/snd/room', 'carol-2'), /non-authoritative/i);
    const carolKey = h8Broker.getLiveSoundListeners('/dev/snd/room').find(x => x.subject_uid === 1004).subjectKey;
    const revCarol = await h8Broker.revokeLiveSoundListener('/dev/snd/room', carolKey);
    assert.equal(revCarol.epoch, 4);
    assert.equal(revCarol.revokeConfirmed, true);
    assert.equal(h8Revokes[h8Revokes.length - 1].subject_uid, 1004);
    assert.equal(h8Broker.getLiveSoundListeners('/dev/snd/room').length, 0);

    // 8. H8 final: Server rejecting `sframe_revoke_ack` (`ok: false`) MUST fail `revokeLiveSoundListener`
    //    even if the separate `sframe_rekey_ack` returns `ok: true`!
    const sessEve = '55'.repeat(24);
    const routeEve = '55'.repeat(16);
    h8Ws.deliver(mkKeyReq({ listenerId: 'eve-1', uid: 1006, session: sessEve, route: routeEve, user: 'eve' }));
    await waitCond(() => h8Broker.getLiveSoundListeners('/dev/snd/room').some(x => x.subject_uid === 1006), 'eve joined');
    const eveKey = h8Broker.getLiveSoundListeners('/dev/snd/room').find(x => x.subject_uid === 1006).subjectKey;
    const prevH8OnSend = h8Ws.onClientSend;
    h8Ws.onClientSend = msg => {
      if (msg.type === 'sframe_revoke') {
        h8Revokes.push(msg);
        h8Ws.deliver({
          type: 'sframe_revoke_ack',
          req_id: msg.req_id,
          ok: false,
          device: '/dev/snd/room',
          stream_id: h8StreamId,
          stream_instance_id: h8Inst,
          error: 'revocation storage full',
        });
        return;
      }
      return prevH8OnSend(msg);
    };
    await assert.rejects(
      () => h8Broker.revokeLiveSoundListener('/dev/snd/room', eveKey),
      /revocation storage full/i,
    );

    // 8b. H8 signoff: A late `sframe_revoke_ack` for a timed-out `req_id` MUST NOT satisfy the next waiter!
    const lateErrs = [];
    const lateEvs = [];
    const lateInst = 'f2'.repeat(16);
    let lateEpoch = 0;
    const lateBroker = trackBroker(createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => lateEvs.push(ev),
      sendSessionEvent: () => {},
      onSFrameError: d => lateErrs.push(d),
      sframeWorkerFactory: () => new FakeWorker(),
      sframeRekeyAckTimeoutMs: 70,
      pqcTunnelLoader: async () => pqc,
    }));
    lateBroker.setCloudSignedIn(true);
    const lateWs = sockets[sockets.length - 1];
    const sentRevReqIds = [];
    let holdFirstRevAck = true;
    lateWs.onClientSend = msg => {
      if (msg.type === 'sframe_revoke') {
        assert.ok(Number.isSafeInteger(msg.req_id) && msg.req_id > 0, 'sframe_revoke must carry positive req_id');
        sentRevReqIds.push(msg.req_id);
        if (holdFirstRevAck) return; // Let req #1 time out without an ACK.
        // Deliver LATE `ok: true` ACK for timed-out req #1, followed by `ok: false` for req #2!
        lateWs.deliver({ type: 'sframe_revoke_ack', req_id: sentRevReqIds[0], ok: true, stream_id: msg.stream_id, stream_instance_id: lateInst });
        lateWs.deliver({ type: 'sframe_revoke_ack', req_id: msg.req_id, ok: false, stream_id: msg.stream_id, stream_instance_id: lateInst, error: 'req2 rejected' });
      } else if (msg.type === 'sframe_rekey') {
        lateEpoch = msg.key_epoch;
        lateWs.deliver({ type: 'sframe_rekey_ack', ok: true, stream_id: msg.stream_id, stream_instance_id: lateInst, key_epoch: lateEpoch, required_key_epoch: lateEpoch });
      }
    };
    await lateBroker.handleMediaControl({ surface_id: 5, request_id: 1, control: { action: 'capture_mic_offer', stream_id: '/dev/snd/late' } });
    const lateStreamId = lateEvs.find(e => e.event === 'mic_offer').sframe.stream_id;
    await lateBroker.handleMediaControl({ surface_id: 5, request_id: 2, control: { action: 'capture_mic_answer', stream_id: '/dev/snd/late', answer_sdp: fakeSdp, stream_instance_id: lateInst } });
    const mkLateReq = (uid, hex2) => ({
      type: 'sframe_key_req', device: '/dev/snd/late', stream_id: lateStreamId,
      listener_id: `u-${uid}`, route_id: hex2.repeat(16), subject_uid: uid,
      subject_session: hex2.repeat(24), subject_route: hex2.repeat(16),
      requester_uid: uid, requester_user: `user${uid}`, is_guest: false, key_binding: 'session_ephemeral',
      ml_kem_1024_pk_b64: encodeBase64Url(pqc.ml_kem_1024_generate_keypair().ek),
      req_nonce_b64: encodeBase64Url(crypto.getRandomValues(new Uint8Array(32))),
    });
    lateWs.deliver(mkLateReq(2001, '61'));
    lateWs.deliver(mkLateReq(2002, '62'));
    await waitCond(() => lateBroker.getLiveSoundListeners('/dev/snd/late').length === 2, 'late listeners granted');
    const k1 = lateBroker.getLiveSoundListeners('/dev/snd/late').find(x => x.subject_uid === 2001).subjectKey;
    const k2 = lateBroker.getLiveSoundListeners('/dev/snd/late').find(x => x.subject_uid === 2002).subjectKey;
    await assert.rejects(() => lateBroker.revokeLiveSoundListener('/dev/snd/late', k1), /timed out.*sframe_revoke_ack/i);
    holdFirstRevAck = false;
    await assert.rejects(() => lateBroker.revokeLiveSoundListener('/dev/snd/late', k2), /req2 rejected/i);

    // 8c. H8 signoff: Revoke queued while socket is CONNECTING/disconnected, then `onopen` fires mid-`setKey()`:
    //     waiter is registered with `req_id` even while queued, so rejected flush FAILS even if rekey ACK is ok!
    const qEvs = [];
    const qInst = 'f3'.repeat(16);
    let qEpoch = 0;
    const qBroker = trackBroker(createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => qEvs.push(ev),
      sendSessionEvent: () => {},
      onSFrameError: () => {},
      sframeWorkerFactory: () => new FakeWorker(),
      sframeRekeyAckTimeoutMs: 250,
      pqcTunnelLoader: async () => pqc,
    }));
    qBroker.setCloudSignedIn(true);
    const qWs = sockets[sockets.length - 1];
    await qBroker.handleMediaControl({ surface_id: 6, request_id: 1, control: { action: 'capture_mic_offer', stream_id: '/dev/snd/qrev' } });
    const qStreamId = qEvs.find(e => e.event === 'mic_offer').sframe.stream_id;
    await qBroker.handleMediaControl({ surface_id: 6, request_id: 2, control: { action: 'capture_mic_answer', stream_id: '/dev/snd/qrev', answer_sdp: fakeSdp, stream_instance_id: qInst } });
    qWs.deliver({
      type: 'sframe_key_req', device: '/dev/snd/qrev', stream_id: qStreamId,
      listener_id: 'u-2003', route_id: '63'.repeat(16), subject_uid: 2003,
      subject_session: '63'.repeat(24), subject_route: '63'.repeat(16),
      requester_uid: 2003, requester_user: 'user2003', is_guest: false, key_binding: 'session_ephemeral',
      ml_kem_1024_pk_b64: encodeBase64Url(pqc.ml_kem_1024_generate_keypair().ek),
      req_nonce_b64: encodeBase64Url(crypto.getRandomValues(new Uint8Array(32))),
    });
    await waitCond(() => qBroker.getLiveSoundListeners('/dev/snd/qrev').some(x => x.subject_uid === 2003), 'u2003 granted');
    const k3 = qBroker.getLiveSoundListeners('/dev/snd/qrev').find(x => x.subject_uid === 2003).subjectKey;
    // Simulate socket transiently CONNECTING (0) when revoke starts, then `onopen` flushes during `setKey()`:
    qWs.readyState = 0;
    let flushedReqId = null;
    qWs.onClientSend = msg => {
      if (msg.type === 'sframe_revoke') {
        flushedReqId = msg.req_id;
        qWs.deliver({ type: 'sframe_revoke_ack', req_id: msg.req_id, ok: false, stream_id: qStreamId, stream_instance_id: qInst, error: 'queued revoke denied' });
      } else if (msg.type === 'sframe_rekey') {
        qEpoch = msg.key_epoch;
        qWs.deliver({ type: 'sframe_rekey_ack', ok: true, stream_id: qStreamId, stream_instance_id: qInst, key_epoch: qEpoch, required_key_epoch: qEpoch });
      }
    };
    const queuedRevPromise = qBroker.revokeLiveSoundListener('/dev/snd/qrev', k3);
    // Socket transitions to OPEN during the async `setKey()` step and flushes `pendingRevokes`:
    qWs.readyState = 1;
    qWs.onopen();
    await assert.rejects(() => queuedRevPromise, /queued revoke denied/i);
    assert.ok(Number.isSafeInteger(flushedReqId) && flushedReqId > 0, 'queued sframe_revoke must flush with req_id');
    qBroker.setCloudSignedIn(false);
    qBroker.resetAll();
    lateBroker.setCloudSignedIn(false);
    lateBroker.resetAll();

    // 9. B2 final: absolute `setLeaseDeadline` prevents Worker message-queue delay from extending
    //    encryption past `pingSentAtMs + leaseMs`, and delayed `sframe_rekey_ack` cannot renew a full
    //    lease from receipt time!
    let fakeClock = 10_000;
    const deadlineProc = createSFrameProcessor({ role: 'encrypt', streamId: '/dev/snd/dl#1', now: () => fakeClock });
    await deadlineProc.setEncryptKey({ baseKey: new Uint8Array(32).fill(7), kid: 1n, epoch: 0 });
    // Ping sent at t=9,900 with 150ms lease -> absolute deadline 10,050; queued 60ms until t=10,060.
    fakeClock = 10_060;
    deadlineProc.setLeaseDeadline(10_050);
    const dlOut = [];
    await deadlineProc.transformFrame(makeFrame(enc.encode('must-drop-queued-deadline')), { enqueue: f => dlOut.push(f) });
    assert.equal(dlOut.length, 0, 'absolute deadline already in the past must drop despite queue delay');
    // Newer deadline 10,200 allows encryption; older delayed deadline 10,100 must NOT regress it.
    deadlineProc.setLeaseDeadline(10_200);
    deadlineProc.setLeaseDeadline(10_100);
    fakeClock = 10_150;
    await deadlineProc.transformFrame(makeFrame(enc.encode('allowed-before-10200')), { enqueue: f => dlOut.push(f) });
    assert.equal(dlOut.length, 1);
    fakeClock = 10_200;
    await deadlineProc.transformFrame(makeFrame(enc.encode('dropped-at-10200')), { enqueue: f => dlOut.push(f) });
    assert.equal(dlOut.length, 1);

    // Delayed `sframe_rekey_ack` sent at t0, delivered > leaseMs later MUST NOT resume paused publisher!
    const rkErrs = [];
    const rkEvs = [];
    const rkInst = 'f1'.repeat(16);
    const rkBroker = trackBroker(createHostMediaBroker({
      sendMediaEvent: (_sid, ev) => rkEvs.push(ev),
      sendSessionEvent: () => {},
      onSFrameError: d => rkErrs.push(d),
      sframeWorkerFactory: () => new FakeWorker(),
      sframeHeartbeatIntervalMs: 5000,
      sframeHeartbeatLeaseMs: 70,
      sframeRekeyAckTimeoutMs: 500,
      pqcTunnelLoader: async () => pqc,
    }));
    rkBroker.setCloudSignedIn(true);
    const rkWs = sockets[sockets.length - 1];
    let heldRekeyEpoch = null;
    rkWs.onClientSend = msg => {
      if (msg.type === 'sframe_rekey') heldRekeyEpoch = msg.key_epoch;
    };
    await rkBroker.handleMediaControl({
      surface_id: 4,
      request_id: 1,
      control: { action: 'capture_mic_offer', stream_id: '/dev/snd/rkdelay' },
    });
    const rkStreamId = rkEvs.find(e => e.event === 'mic_offer').sframe.stream_id;
    await rkBroker.handleMediaControl({
      surface_id: 4,
      request_id: 2,
      control: { action: 'capture_mic_answer', stream_id: '/dev/snd/rkdelay', answer_sdp: fakeSdp, stream_instance_id: rkInst },
    });
    const rkPromise = rkBroker.rekeyLiveSound('/dev/snd/rkdelay', 'manual');
    await waitCond(() => heldRekeyEpoch === 1, 'rekey sent');
    // Delay sframe_rekey_ack strictly past the 70ms heartbeat lease!
    await new Promise(r => setTimeout(r, 110));
    rkWs.deliver({
      type: 'sframe_rekey_ack',
      ok: true,
      device: '/dev/snd/rkdelay',
      stream_id: rkStreamId,
      stream_instance_id: rkInst,
      key_epoch: 1,
      required_key_epoch: 1,
    });
    await rkPromise;
    await new Promise(r => setTimeout(r, 15));
    assert.equal(
      (await rkBroker.getSFrameStats('/dev/snd/rkdelay')).pausedForRekey,
      true,
      'delayed sframe_rekey_ack past rekeySentAtMs + leaseMs MUST NOT renew lease or unpause',
    );
    rkBroker.setCloudSignedIn(false);
    rkBroker.resetAll();

    h8Broker.setCloudSignedIn(false);
    h8Broker.resetAll();
  } finally {
    for (const b of createdBrokers) {
      try { b.setCloudSignedIn(false); } catch {}
      try { b.resetAll(); } catch {}
    }
    restore();
  }
});
