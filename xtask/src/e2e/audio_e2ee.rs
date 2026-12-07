//! Loopback Chromium WebRTC RFC 9605 SFrame (`0x0005 AES_256_GCM_SHA512_128`) E2E suite.
//!
//! Launches headless Chromium with `--use-fake-device-for-media-stream` and
//! `--use-fake-ui-for-media-stream`, establishes real loopback `RTCPeerConnection`s with
//! `RTCRtpScriptTransform` (`dist/sframe-transform.js`) and real CNSA 2.0 ML-KEM-1024 +
//! ML-DSA-87 key grants (`dist/pqc-tunnel.js` + `dist/pqc_tunnel_bg.wasm`), and verifies:
//! 1. `audio/red` disabled via both `transceiver.setCodecPreferences(...)` and SDP stripping.
//! 2. Wrong publisher ML-DSA-87 signature rejected strictly BEFORE ML-KEM-1024 decapsulation.
//! 3. Live encrypted audio loopback (`encryptedFrames > 0`, `decryptedFrames > 0`,
//!    `decryptFailures === 0`).
//! 4. Live epoch rekey (`epoch 0 -> epoch 1`, extended RFC 9605 KID, `rekeyCount === 1`,
//!    `decryptFailures === 0`, frames continue decrypting cleanly).
//! 5. Wrong-key receiver (same KID, mismatched 32B base_key -> AES-256-GCM tag failure) AND
//!    revoked receiver (stale epoch 0 key vs epoch 1 frames) drop all frames fail-closed
//!    (`decryptFailures > 0`, `decryptedFrames === 0`).
//! 6. When running against live Wrangler (`ctx.is_wrangler`), verifies `/api/events` denies
//!    unauthorized/missing-stream `sframe_key_req` cleanly with `sframe_key_denied`.

use super::common::{SuiteContext, no_exceptions};
use super::suites::Suite;
use crate::cdp::{Browser, BrowserConfig, CdpError, Result};
use serde_json::Value;

pub(super) fn suites() -> Vec<Suite> {
    vec![Suite {
        name: "audio-e2ee-sframe",
        run: audio_e2ee_sframe,
    }]
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(CdpError::Message(msg.into()))
    }
}

fn audio_e2ee_sframe(ctx: &SuiteContext<'_>) -> Result<()> {
    let url = ctx.base_url;
    let origin = ctx.http_client()?.origin();

    let mic_browser = Browser::launch(BrowserConfig {
        extra_args: vec![
            "--use-fake-device-for-media-stream".into(),
            "--use-fake-ui-for-media-stream".into(),
        ],
        ..BrowserConfig::default()
    })?;
    mic_browser.grant_permissions(Some(&origin), &["microphone"])?;
    let mic_ctx = mic_browser.new_context()?;
    mic_ctx.grant_permissions(Some(&origin), &["microphone"])?;
    let page = mic_ctx.new_page()?;

    page.navigate(&format!("{url}/"))?;

    let is_wrangler = if ctx.is_wrangler { "true" } else { "false" };
    let script = format!(
        r#"(async () => {{
  const isWrangler = {is_wrangler};
  if (typeof RTCRtpScriptTransform !== 'function') {{
    throw new Error('RTCRtpScriptTransform is unavailable in this Chromium build');
  }}

  const sframe = await import('/sframe-transform.js');
  const pqc = await import('/pqc-tunnel.js');
  await pqc.default('/pqc_tunnel_bg.wasm');

  function makeWorkerClient(url, role, streamId) {{
    const worker = new Worker(url, {{ type: 'module' }});
    let nextId = 1;
    const pending = new Map();
    const failAll = err => {{
      for (const p of pending.values()) {{
        clearTimeout(p.timer);
        p.reject(err);
      }}
      pending.clear();
    }};
    worker.onmessage = ev => {{
      const d = ev.data;
      if (!d || d.reqId == null) return;
      const entry = pending.get(d.reqId);
      if (!entry) return;
      pending.delete(d.reqId);
      clearTimeout(entry.timer);
      if (d.ok === false) entry.reject(new Error(d.error || 'worker error'));
      else entry.resolve(d);
    }};
    worker.onerror = ev => failAll(new Error(ev.message || 'sframe worker crashed'));
    const rpc = (msg, transfer = []) => new Promise((resolve, reject) => {{
      const reqId = nextId++;
      const timer = setTimeout(() => {{
        pending.delete(reqId);
        reject(new Error('sframe worker RPC timeout: ' + msg.type));
      }}, 10_000);
      pending.set(reqId, {{ resolve, reject, timer }});
      worker.postMessage({{ ...msg, reqId }}, transfer);
    }});
    return {{
      worker,
      async setKey(baseKey, kid, epoch, retainPrevious = 1) {{
        const copy = new Uint8Array(baseKey.byteLength);
        copy.set(baseKey);
        return (await rpc({{
          type: 'set_key',
          role,
          streamId,
          baseKey: copy,
          kid: BigInt(kid).toString(),
          epoch,
          retainPrevious,
        }}, [copy.buffer])).stats;
      }},
      async evictBefore(minEpoch) {{
        return (await rpc({{ type: 'evict_before_epoch', role, streamId, minEpoch }})).stats;
      }},
      async getStats() {{
        return (await rpc({{ type: 'get_stats', role, streamId }})).stats;
      }},
      terminate() {{
        failAll(new Error('terminated'));
        worker.terminate();
      }},
    }};
  }}

  async function waitUntil(label, timeoutMs, fn) {{
    const deadline = performance.now() + timeoutMs;
    let last = null;
    while (performance.now() < deadline) {{
      last = await fn();
      if (last) return last;
      await new Promise(r => setTimeout(r, 100));
    }}
    throw new Error('Timed out waiting for ' + label + ' (last=' + JSON.stringify(last) + ')');
  }}

  async function waitConnected(pc, label) {{
    await waitUntil(label + ' connected', 15_000, () => {{
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {{
        throw new Error(label + ' entered state ' + pc.connectionState);
      }}
      return pc.connectionState === 'connected' ? true : null;
    }});
  }}

  async function connectLoopback(track, streamId, encClient, decClient) {{
    const pcSend = new RTCPeerConnection({{ bundlePolicy: 'max-bundle' }});
    const pcRecv = new RTCPeerConnection({{ bundlePolicy: 'max-bundle' }});
    const audioEl = document.createElement('audio');
    audioEl.autoplay = true;
    audioEl.muted = true;
    audioEl.hidden = true;
    document.body.append(audioEl);

    pcSend.onicecandidate = ev => {{
      if (ev.candidate) pcRecv.addIceCandidate(ev.candidate).catch(() => {{}});
    }};
    pcRecv.onicecandidate = ev => {{
      if (ev.candidate) pcSend.addIceCandidate(ev.candidate).catch(() => {{}});
    }};

    const installedReceivers = new WeakSet();
    const ensureRecvTransform = receiver => {{
      if (!receiver) {{
        throw new Error('Missing RTCRtpReceiver for SFrame transform');
      }}
      if (!installedReceivers.has(receiver)) {{
        receiver.transform = new RTCRtpScriptTransform(decClient.worker, {{
          role: 'decrypt',
          streamId,
        }});
        if (!receiver.transform) {{
          throw new Error('RTCRtpReceiver did not retain SFrame transform');
        }}
        installedReceivers.add(receiver);
      }}
    }};
    pcRecv.ontrack = ev => {{
      if (!ev.track || ev.track.kind !== 'audio' || !ev.receiver) {{
        try {{ ev.track?.stop?.(); }} catch {{}}
        return;
      }}
      ensureRecvTransform(ev.receiver);
      audioEl.srcObject = new MediaStream([ev.track]);
      audioEl.play().catch(() => {{}});
    }};

    // Sender: disable audio/red and install RTCRtpScriptTransform BEFORE createOffer.
    const tx = pcSend.addTransceiver(track, {{ direction: 'sendonly' }});
    sframe.disableAudioRedOnTransceiver(tx, 'sender');
    tx.sender.transform = new RTCRtpScriptTransform(encClient.worker, {{
      role: 'encrypt',
      streamId,
    }});

    const rawOffer = await pcSend.createOffer();
    const offerSdp = sframe.stripAudioRedFromSdp(rawOffer.sdp);
    if (/^a=rtpmap:\d+\s+red(?:\/|\s|$)/im.test(offerSdp)) {{
      throw new Error('audio/red still present in stripped offer SDP');
    }}
    await pcSend.setLocalDescription({{ type: 'offer', sdp: offerSdp }});
    await pcRecv.setRemoteDescription({{ type: 'offer', sdp: offerSdp }});

    for (const rxTx of pcRecv.getTransceivers()) {{
      sframe.disableAudioRedOnTransceiver(rxTx, 'receiver');
      ensureRecvTransform(rxTx.receiver);
    }}
    const rawAnswer = await pcRecv.createAnswer();
    const answerSdp = sframe.stripAudioRedFromSdp(rawAnswer.sdp);
    if (/^a=rtpmap:\d+\s+red(?:\/|\s|$)/im.test(answerSdp)) {{
      throw new Error('audio/red still present in stripped answer SDP');
    }}
    await pcRecv.setLocalDescription({{ type: 'answer', sdp: answerSdp }});
    await pcSend.setRemoteDescription({{ type: 'answer', sdp: answerSdp }});

    await Promise.all([
      waitConnected(pcSend, streamId + ' sender'),
      waitConnected(pcRecv, streamId + ' receiver'),
    ]);
    return {{
      pcSend,
      pcRecv,
      offerSdp,
      answerSdp,
      close() {{
        try {{ pcSend.close(); }} catch {{}}
        try {{ pcRecv.close(); }} catch {{}}
        audioEl.srcObject = null;
        audioEl.remove();
      }},
    }};
  }}

  const stream = await navigator.mediaDevices.getUserMedia({{ audio: true }});
  const track = stream.getAudioTracks()[0];
  if (!track) throw new Error('Fake audio device produced no MediaStreamTrack');

  const cleanup = [];
  try {{
    // Generate real ML-DSA-87 publisher identity, impostor, and listener ML-KEM-1024 keys.
    const publisher = pqc.ml_dsa_87_generate_keypair();
    const impostor = pqc.ml_dsa_87_generate_keypair();
    const listener = pqc.ml_kem_1024_generate_keypair();
    const guestListener = pqc.ml_kem_1024_generate_keypair();
    const streamId = '/dev/snd/e2ee#loopback1';

    // Epoch 0 grant (inline RFC 9605 KID = 1n).
    const baseKey0 = crypto.getRandomValues(new Uint8Array(32));
    const kid0 = 1n;
    const nonce0 = crypto.getRandomValues(new Uint8Array(32));
    const grant0 = await sframe.createSFrameKeyGrant({{
      pqc,
      publisherSeed: publisher.seed,
      streamId,
      listenerId: 'auth-listener-1',
      epoch: 0,
      kid: kid0,
      listenerEk: listener.ek,
      reqNonce: nonce0,
      baseKey: baseKey0,
    }});

    // Negative check: wrong publisher pinned key rejected strictly BEFORE decapsulation.
    let decapsCalls = 0;
    let badSigRejected = false;
    try {{
      await sframe.openSFrameKeyGrant({{
        pqc: {{
          ml_dsa_87_verify: (...a) => pqc.ml_dsa_87_verify(...a),
          ml_kem_1024_decaps: (...a) => {{ decapsCalls++; return pqc.ml_kem_1024_decaps(...a); }},
        }},
        grant: grant0,
        pinnedPublisherPk: impostor.pk,
        expectedStreamId: streamId,
        expectedListenerId: 'auth-listener-1',
        expectedReqNonce: nonce0,
        listenerDkSeed: listener.dk_seed,
        listenerEk: listener.ek,
      }});
    }} catch {{
      badSigRejected = true;
    }}
    if (!badSigRejected || decapsCalls !== 0) {{
      throw new Error(`Expected bad signature rejection before decaps (rejected=${{badSigRejected}}, decapsCalls=${{decapsCalls}})`);
    }}

    // Verify and unwrap epoch 0 grant on authorized listener.
    const unwrapped0 = await sframe.openSFrameKeyGrant({{
      pqc,
      grant: grant0,
      pinnedPublisherPk: publisher.pk,
      expectedStreamId: streamId,
      expectedListenerId: 'auth-listener-1',
      expectedReqNonce: nonce0,
      listenerDkSeed: listener.dk_seed,
      listenerEk: listener.ek,
    }});

    // Also verify anonymous 0666 guest ephemeral ML-KEM-1024 grant round-trip.
    const guestNonce = crypto.getRandomValues(new Uint8Array(32));
    const guestGrant = await sframe.createSFrameKeyGrant({{
      pqc,
      publisherSeed: publisher.seed,
      streamId,
      listenerId: 'guest-ephem-1',
      epoch: 0,
      kid: kid0,
      listenerEk: guestListener.ek,
      reqNonce: guestNonce,
      baseKey: baseKey0,
    }});
    const guestOpened = await sframe.openSFrameKeyGrant({{
      pqc,
      grant: guestGrant,
      pinnedPublisherPk: publisher.pk,
      expectedStreamId: streamId,
      expectedListenerId: 'guest-ephem-1',
      expectedReqNonce: guestNonce,
      listenerDkSeed: guestListener.dk_seed,
      listenerEk: guestListener.ek,
    }});
    if (!sframe.constantTimeEqual(guestOpened.baseKey, baseKey0)) {{
      throw new Error('Guest ephemeral ML-KEM-1024 grant unwrapped mismatched baseKey');
    }}

    // 1. Live encrypted loopback RTCPeerConnection with RTCRtpScriptTransform Workers.
    const enc0 = makeWorkerClient('/sframe-transform.js', 'encrypt', streamId);
    const dec0 = makeWorkerClient('/sframe-transform.js', 'decrypt', streamId);
    cleanup.push(() => enc0.terminate(), () => dec0.terminate());
    await enc0.setKey(baseKey0, kid0, 0);
    await dec0.setKey(unwrapped0.baseKey, unwrapped0.kid, unwrapped0.epoch, 0);

    const conn1 = await connectLoopback(track, streamId, enc0, dec0);
    cleanup.push(() => conn1.close());

    const epoch0Stats = await waitUntil('epoch 0 encrypted & decrypted audio frames', 15_000, async () => {{
      const e = await enc0.getStats();
      const d = await dec0.getStats();
      if (e && d && e.encryptedFrames >= 10 && d.decryptedFrames >= 10) {{
        return {{ enc: e, dec: d }};
      }}
      return null;
    }});

    // 2. Live Epoch Rekey (epoch 0 -> epoch 1, multi-byte extended RFC 9605 KID = 0x0123n).
    const baseKey1 = crypto.getRandomValues(new Uint8Array(32));
    const kid1 = 0x0123n;
    const nonce1 = crypto.getRandomValues(new Uint8Array(32));
    const grant1 = await sframe.createSFrameKeyGrant({{
      pqc,
      publisherSeed: publisher.seed,
      streamId,
      listenerId: 'auth-listener-1',
      epoch: 1,
      kid: kid1,
      listenerEk: listener.ek,
      reqNonce: nonce1,
      baseKey: baseKey1,
    }});
    const unwrapped1 = await sframe.openSFrameKeyGrant({{
      pqc,
      grant: grant1,
      pinnedPublisherPk: publisher.pk,
      expectedStreamId: streamId,
      expectedListenerId: 'auth-listener-1',
      expectedReqNonce: nonce1,
      listenerDkSeed: listener.dk_seed,
      listenerEk: listener.ek,
    }});
    // Install epoch 1 on receiver first (retaining epoch 0 briefly for in-flight UDP frames),
    // then switch sender to epoch 1.
    await dec0.setKey(unwrapped1.baseKey, unwrapped1.kid, unwrapped1.epoch, 1);
    await enc0.setKey(baseKey1, kid1, 1);

    const beforeEnc = epoch0Stats.enc.encryptedFrames;
    const beforeDec = epoch0Stats.dec.decryptedFrames;
    const epoch1Stats = await waitUntil('epoch 1 post-rekey audio frames', 15_000, async () => {{
      const e = await enc0.getStats();
      const d = await dec0.getStats();
      if (e && d && e.encryptedFrames >= beforeEnc + 10 && d.decryptedFrames >= beforeDec + 10) {{
        return {{ enc: e, dec: d }};
      }}
      return null;
    }});
    await dec0.evictBefore(1);
    const postEvictDec = await dec0.getStats();
    conn1.close();

    // 3. Wrong-key receiver (SAME KID = 0x0123n, wrong 32B baseKey -> AES-256-GCM tag failure!).
    const wrongStreamId = '/dev/snd/e2ee#wrongkey';
    const wrongKey = crypto.getRandomValues(new Uint8Array(32));
    const encBad = makeWorkerClient('/sframe-transform.js', 'encrypt', wrongStreamId);
    const decBad = makeWorkerClient('/sframe-transform.js', 'decrypt', wrongStreamId);
    cleanup.push(() => encBad.terminate(), () => decBad.terminate());
    await encBad.setKey(baseKey1, kid1, 1);
    await decBad.setKey(wrongKey, kid1, 1, 0);
    const badTrack = track.clone();
    cleanup.push(() => badTrack.stop());
    const connBad = await connectLoopback(badTrack, wrongStreamId, encBad, decBad);
    cleanup.push(() => connBad.close());

    const wrongKeyStats = await waitUntil('wrong-key receiver decryptFailures > 0', 15_000, async () => {{
      const e = await encBad.getStats();
      const d = await decBad.getStats();
      if (e && d && e.encryptedFrames >= 10 && d.decryptFailures >= 5) {{
        return {{ enc: e, dec: d }};
      }}
      return null;
    }});
    connBad.close();

    // 4. Revoked receiver holding only stale epoch 0 key (kid0 = 1n) against epoch 1 sender (kid1 = 0x0123n).
    const revStreamId = '/dev/snd/e2ee#revoked';
    const encRev = makeWorkerClient('/sframe-transform.js', 'encrypt', revStreamId);
    const decRev = makeWorkerClient('/sframe-transform.js', 'decrypt', revStreamId);
    cleanup.push(() => encRev.terminate(), () => decRev.terminate());
    await encRev.setKey(baseKey1, kid1, 1);
    await decRev.setKey(baseKey0, kid0, 0, 0);
    const revTrack = track.clone();
    cleanup.push(() => revTrack.stop());
    const connRev = await connectLoopback(revTrack, revStreamId, encRev, decRev);
    cleanup.push(() => connRev.close());

    const revokedStats = await waitUntil('revoked receiver decryptFailures > 0', 15_000, async () => {{
      const e = await encRev.getStats();
      const d = await decRev.getStats();
      if (e && d && e.encryptedFrames >= 10 && d.decryptFailures >= 5) {{
        return {{ enc: e, dec: d }};
      }}
      return null;
    }});
    connRev.close();

    // 5. Optional live Wrangler `/api/events` negative relay test.
    let wranglerDenied = null;
    if (isWrangler) {{
      const proto = location.protocol === 'https:' ? 'wss' : 'ws';
      wranglerDenied = await new Promise((resolve, reject) => {{
        const ws = new WebSocket(`${{proto}}://${{location.host}}/api/events`);
        const timer = setTimeout(() => {{
          try {{ ws.close(); }} catch {{}}
          reject(new Error('Timed out waiting for Wrangler sframe_key_denied'));
        }}, 10_000);
        ws.onopen = () => {{
          ws.send(JSON.stringify({{
            type: 'sframe_key_req',
            stream_id: '/dev/snd/nonexistent-e2ee#1',
            listener_id: 'probe-1',
            ml_kem_1024_pk_b64: sframe.encodeBase64Url(guestListener.ek),
            req_nonce_b64: sframe.encodeBase64Url(crypto.getRandomValues(new Uint8Array(32))),
          }}));
        }};
        ws.onmessage = ev => {{
          const m = JSON.parse(ev.data);
          if (m.type === 'sframe_key_denied') {{
            clearTimeout(timer);
            try {{ ws.close(); }} catch {{}}
            resolve(m);
          }}
        }};
        ws.onerror = () => {{
          clearTimeout(timer);
          reject(new Error('Wrangler /api/events WebSocket error'));
        }};
      }});
    }}

    return {{
      badSigRejected,
      decapsCalls,
      epoch0: epoch0Stats,
      epoch1: epoch1Stats,
      postEvictRetained: postEvictDec.retainedKeyCount,
      wrongKey: wrongKeyStats,
      revoked: revokedStats,
      wranglerDenied,
    }};
  }} finally {{
    for (const fn of cleanup) {{
      try {{ fn(); }} catch {{}}
    }}
    stream.getTracks().forEach(t => {{ try {{ t.stop(); }} catch {{}} }});
  }}
}})()"#,
    );

    let res: Value = page.evaluate_async(&script)?;

    let e0_enc = res["epoch0"]["enc"]["encryptedFrames"].as_u64().unwrap_or(0);
    let e0_dec = res["epoch0"]["dec"]["decryptedFrames"].as_u64().unwrap_or(0);
    let e0_fail = res["epoch0"]["dec"]["decryptFailures"].as_u64().unwrap_or(u64::MAX);
    ensure(
        e0_enc >= 10 && e0_dec >= 10 && e0_fail == 0,
        format!("epoch 0 loopback SFrame check failed: {res}"),
    )?;

    let e1_enc = res["epoch1"]["enc"]["encryptedFrames"].as_u64().unwrap_or(0);
    let e1_dec = res["epoch1"]["dec"]["decryptedFrames"].as_u64().unwrap_or(0);
    let e1_fail = res["epoch1"]["dec"]["decryptFailures"].as_u64().unwrap_or(u64::MAX);
    let e1_enc_rk = res["epoch1"]["enc"]["rekeyCount"].as_u64().unwrap_or(0);
    let e1_dec_rk = res["epoch1"]["dec"]["rekeyCount"].as_u64().unwrap_or(0);
    ensure(
        e1_enc >= e0_enc + 10
            && e1_dec >= e0_dec + 10
            && e1_fail == 0
            && e1_enc_rk == 1
            && e1_dec_rk == 1
            && res["epoch1"]["enc"]["activeEpoch"] == 1
            && res["epoch1"]["dec"]["activeEpoch"] == 1
            && res["postEvictRetained"] == 1,
        format!("epoch 1 live rekey check failed: {res}"),
    )?;

    let bad_dec = res["wrongKey"]["dec"]["decryptedFrames"].as_u64().unwrap_or(u64::MAX);
    let bad_fail = res["wrongKey"]["dec"]["decryptFailures"].as_u64().unwrap_or(0);
    ensure(
        bad_dec == 0 && bad_fail >= 5,
        format!("wrong-key receiver must drop all frames: {res}"),
    )?;

    let rev_dec = res["revoked"]["dec"]["decryptedFrames"].as_u64().unwrap_or(u64::MAX);
    let rev_fail = res["revoked"]["dec"]["decryptFailures"].as_u64().unwrap_or(0);
    ensure(
        rev_dec == 0 && rev_fail >= 5,
        format!("revoked epoch 0 receiver must drop all epoch 1 frames: {res}"),
    )?;

    if ctx.is_wrangler {
        ensure(
            res["wranglerDenied"]["type"] == "sframe_key_denied",
            format!("expected sframe_key_denied from Wrangler /api/events: {res}"),
        )?;
    }

    no_exceptions(&page)
}
