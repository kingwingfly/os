// Blind host media, live-sound, speaker-popup, and `/api/events` transport broker (`#64` `L6c-2`).
//
// Replaces `web/dev.mjs`, `web/sound.mjs`, and `web/record.mjs`.
// Owns browser-only Window APIs (`RTCPeerConnection`, `RTCRtpScriptTransform`,
// `navigator.mediaDevices.getUserMedia`, `MediaRecorder`, `#listening` `<audio>` elements,
// `BroadcastChannel('os-present')`, `window.open('/?speaker=...')`, and
// `window.WebSocket('/api/events')`).
// Zero network requests on boot; `/api/events` connects strictly when Cloud-signed-in or when
// an active presentation/live-sound subscription requests it.
//
// Live Audio E2EE invariants (Wave D.2.4):
// - Mandatory RFC 9605 SFrame `0x0005` (`AES_256_GCM_SHA512_128`) via `RTCRtpScriptTransform`
//   installed on every audio sender and receiver BEFORE the first frame.
// - Fails closed when `RTCRtpScriptTransform` is unavailable (never sends/receives plaintext).
// - Disables `audio/red` (RFC 2198 redundancy) via `transceiver.setCodecPreferences(...)` AND
//   strips `audio/red` from SDP offers/answers as defense-in-depth.
// - Distributes per-epoch 32-byte SFrame `base_key`s over `/api/events` using ML-DSA-87-signed,
//   ML-KEM-1024-wrapped grants (`os.sframe-grant.v2`, pinned publisher key verified BEFORE
//   decapsulation); rotates `epoch + 1` on listener revocation, `/dev/snd` ACL change, or restart.
// - RTP header extension note: `urn:ietf:params:rtp-hdrext:ssrc-audio-level` (RFC 6464), when
//   negotiated in SDP, stays hop-by-hop DTLS-SRTP protected so Cloudflare Realtime can perform
//   optional audio-level/VAD routing while encoded Opus audio frames remain SFrame-encrypted.
import { O_APPEND, O_CREAT, O_EXCL, O_WRONLY, answered, call, closeOnLeaving, hold, pwrite, sys } from '../http.mjs';
import { loadPqcTunnel } from '../pqc-tunnel-client.js';
import {
  ML_DSA_87_PK_LEN,
  ML_KEM_1024_PK_LEN,
  SFRAME_CIPHER_SUITE_HEX,
  assertRtpScriptTransformSupported,
  createSFrameKeyGrant,
  decodeBase64UrlStrict,
  disableAudioRedOnTransceiver,
  encodeBase64Url,
  generateSFrameEpochKey,
  openSFrameKeyGrant,
  stripAudioRedFromSdp,
} from './sframe-transform.js';

const ICE = [{ urls: 'stun:stun.cloudflare.com:3478' }];
const SND_PUBLISH = 0x5101;
const SND_LISTEN = 0x5102;
const SND_ANSWER = 0x5103;
const O_RDONLY = 0;
const RECORDED_MIME = 'audio/webm;codecs=opus';
const RECORD_RETRIES = 3;
const LISTEN_RETRY_MS = [1000, 2000, 5000, 10000, 20000];
const SFRAME_KEY_RETRY_MS = [300, 700, 1500, 3000, 5000];
const SFRAME_REKEY_RETRY_MS = [500, 1000, 2000, 5000];
const SFRAME_REKEY_ACK_TIMEOUT_MS = 10_000;
const SFRAME_HEARTBEAT_INTERVAL_MS = 30_000;
const SFRAME_HEARTBEAT_LEASE_MS = 75_000;
const SFRAME_OLD_KEY_GRACE_MS = 2000;
const SFRAME_WORKER_RPC_TIMEOUT_MS = 10_000;
const MAX_TRACKED_LISTENERS = 512;
const MAX_PENDING_LISTENERS = 128;
const MAX_LISTENER_IDS_PER_SUBJECT = 64;
const MAX_PENDING_KEY_REQUESTS = 8;
const FALLBACK_GUEST_UID = 65534;
const STREAM_INSTANCE_ID_RE = /^[0-9a-f]{32}$/;
const SFRAME_WORKER_V = typeof __OS_SFRAME_WORKER_V__ === 'string' && __OS_SFRAME_WORKER_V__
  ? `?v=${__OS_SFRAME_WORKER_V__}` : '';

const textDecoder = new TextDecoder();
const $ = id => document.getElementById(id);
const fmtSize = bytes => bytes < 1e3 ? `${bytes} B` : bytes < 1e6 ? `${(bytes / 1e3).toFixed(1)} KB` : `${(bytes / 1e6).toFixed(1)} MB`;
export const fmtClock = seconds => `${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(Math.floor(seconds % 60)).padStart(2, '0')}`;

function releaseAssetPrefix() {
  const m = globalThis.location?.pathname?.match(/^(\/boot\/releases\/[a-f0-9]{96}\/assets)(?:\/|$)/);
  return m ? m[1] : '';
}

function defaultSFrameWorkerUrl() {
  const prefix = releaseAssetPrefix();
  return `${prefix}/sframe-transform.js${prefix ? '' : SFRAME_WORKER_V}`;
}

function randomHex(byteLen) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLen));
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function validStreamInstanceId(value) {
  return typeof value === 'string' && STREAM_INSTANCE_ID_RE.test(value);
}

function normalizeSubjectUid(raw) {
  return typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= 0 ? raw : null;
}

function normalizeNonEmptyString(raw) {
  return typeof raw === 'string' && raw.length > 0 ? raw : null;
}

function hasAuthoritativeSubject({ subjectUid = null, subjectSession = null, subjectRoute = null }) {
  const uid = normalizeSubjectUid(subjectUid);
  return (uid !== null && uid !== FALLBACK_GUEST_UID)
    || normalizeNonEmptyString(subjectSession) !== null
    || normalizeNonEmptyString(subjectRoute) !== null;
}

const SUBJECT_SESSION_HEX_RE = /^[0-9a-f]{48}$/;
const SUBJECT_ROUTE_HEX_RE = /^[0-9a-f]{32}$/;

function normalizeSubjectSession(value) {
  return typeof value === 'string' && SUBJECT_SESSION_HEX_RE.test(value) ? value : null;
}

function normalizeSubjectRoute(value) {
  return typeof value === 'string' && SUBJECT_ROUTE_HEX_RE.test(value) ? value : null;
}

function canonicalSubjectKey({ subjectUid = null, subjectSession = null, subjectRoute = null }) {
  return JSON.stringify([
    normalizeSubjectUid(subjectUid),
    normalizeNonEmptyString(subjectSession),
    normalizeNonEmptyString(subjectRoute),
  ]);
}

function parseCanonicalSubjectKey(value) {
  if (typeof value !== 'string' || !value.startsWith('[') || !value.endsWith(']')) return null;
  let parsed;
  try { parsed = JSON.parse(value); } catch { return null; }
  if (!Array.isArray(parsed) || parsed.length !== 3) return null;
  const subjectUid = normalizeSubjectUid(parsed[0]);
  const subjectSession = normalizeSubjectSession(parsed[1]);
  const subjectRoute = normalizeSubjectRoute(parsed[2]);
  if (parsed[0] !== null && subjectUid === null) return null;
  if (parsed[1] !== null && subjectSession === null) return null;
  if (parsed[2] !== null && subjectRoute === null) return null;
  const subject = { subjectUid, subjectSession, subjectRoute };
  if (canonicalSubjectKey(subject) !== value) return null;
  if (!hasAuthoritativeSubject(subject)) return null;
  return subject;
}

function recordListenerDisplayTag(tagSet, listenerId) {
  if (typeof listenerId !== 'string' || !listenerId) return;
  if (tagSet.has(listenerId)) {
    tagSet.delete(listenerId);
  } else {
    while (tagSet.size >= MAX_LISTENER_IDS_PER_SUBJECT) {
      const oldest = tagSet.values().next().value;
      if (oldest === undefined) break;
      tagSet.delete(oldest);
    }
  }
  tagSet.add(listenerId);
}

function decodeStdBase64Utf8(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return textDecoder.decode(bytes);
}

function parsePinnedSFrameMeta(meta, expectedDevice = null) {
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) {
    throw new Error('Live sound is missing required RFC 9605 SFrame 0x0005 metadata.');
  }
  if (meta.sframe_suite !== SFRAME_CIPHER_SUITE_HEX) {
    throw new Error(`Unsupported SFrame cipher suite ${String(meta.sframe_suite)}; refusing unencrypted/downgraded audio.`);
  }
  const streamId = typeof meta.stream_id === 'string' ? meta.stream_id : '';
  if (!streamId || streamId.length > 256) {
    throw new Error('Invalid SFrame stream_id metadata.');
  }
  if (
    expectedDevice
    && expectedDevice.startsWith('/dev/snd/')
    && streamId !== expectedDevice
    && !streamId.startsWith(`${expectedDevice}#`)
  ) {
    throw new Error('SFrame stream_id does not match target /dev/snd device.');
  }
  if (typeof meta.key_epoch !== 'number' || !Number.isSafeInteger(meta.key_epoch) || meta.key_epoch < 0) {
    throw new Error('Invalid SFrame key_epoch metadata.');
  }
  const requiredKeyEpoch = meta.required_key_epoch === undefined
    ? meta.key_epoch
    : meta.required_key_epoch;
  if (typeof requiredKeyEpoch !== 'number' || !Number.isSafeInteger(requiredKeyEpoch) || requiredKeyEpoch < 0) {
    throw new Error('Invalid SFrame required_key_epoch metadata.');
  }
  const pkB64 = typeof meta.ml_dsa_87_pk_b64 === 'string' ? meta.ml_dsa_87_pk_b64 : '';
  const pkBytes = decodeBase64UrlStrict(pkB64, 'ml_dsa_87_pk_b64');
  if (pkBytes.byteLength !== ML_DSA_87_PK_LEN) {
    throw new Error(`Invalid publisher ML-DSA-87 public key length (${pkBytes.byteLength}).`);
  }
  return {
    streamId,
    pkB64,
    pkBytes,
    keyEpoch: meta.key_epoch,
    requiredKeyEpoch,
    sframeSuite: SFRAME_CIPHER_SUITE_HEX,
  };
}

async function readDeviceSFrameMeta(device) {
  const res = await call('pread', { path: device, offset: 0, count: 16384 });
  if (typeof res?.data !== 'string') {
    throw new Error(`Could not read SFrame metadata from ${device}.`);
  }
  let parsed;
  try {
    parsed = JSON.parse(decodeStdBase64Utf8(res.data));
  } catch {
    throw new Error(`Malformed device state JSON for ${device}.`);
  }
  if (!parsed?.live) {
    throw new Error(`${device}: not live yet`);
  }
  return parsePinnedSFrameMeta(parsed.sframe, device);
}

/**
 * Dedicated Worker wrapper managing one RFC 9605 SFrame `RTCRtpScriptTransform`.
 * Transfers owned key buffers into the Worker so extra copies do not linger on the page thread.
 */
function createSFrameWorkerHandle({ role, streamId, workerUrl, workerFactory }) {
  assertRtpScriptTransformSupported();
  if (typeof Worker !== 'function' && typeof workerFactory !== 'function') {
    throw new Error('Dedicated Worker is unavailable for SFrame RTCRtpScriptTransform.');
  }
  const url = workerUrl ?? defaultSFrameWorkerUrl();
  const worker = typeof workerFactory === 'function'
    ? workerFactory(url, { role, streamId })
    : new Worker(url, { type: 'module' });
  let closed = false;
  let nextReqId = 1;
  const pending = new Map();

  const failPending = err => {
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    pending.clear();
  };

  worker.onmessage = event => {
    const msg = event?.data;
    if (!msg || typeof msg !== 'object' || msg.reqId == null) return;
    const entry = pending.get(msg.reqId);
    if (!entry) return;
    pending.delete(msg.reqId);
    clearTimeout(entry.timer);
    if (msg.ok === false) {
      entry.reject(new Error(msg.error || 'SFrame worker command failed.'));
    } else {
      entry.resolve(msg);
    }
  };
  worker.onerror = event => {
    failPending(new Error(event?.message || 'SFrame transform Worker crashed.'));
  };

  function request(payload, transfer = []) {
    if (closed) {
      return Promise.reject(new Error('SFrame transform Worker is terminated.'));
    }
    const reqId = nextReqId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(reqId);
        reject(new Error(`SFrame worker request ${payload.type} timed out.`));
      }, SFRAME_WORKER_RPC_TIMEOUT_MS);
      pending.set(reqId, { resolve, reject, timer });
      try {
        worker.postMessage({ ...payload, reqId }, transfer);
      } catch (err) {
        clearTimeout(timer);
        pending.delete(reqId);
        reject(err);
      }
    });
  }

  return {
    worker,
    role,
    streamId,
    installTransform(senderOrReceiver) {
      assertRtpScriptTransformSupported();
      if (!senderOrReceiver) {
        throw new Error('Missing RTCRtpSender/RTCRtpReceiver for SFrame transform.');
      }
      senderOrReceiver.transform = new RTCRtpScriptTransform(worker, { role, streamId });
    },
    async setKey({ baseKey, kid, epoch = 0, initialCtr = 0n, retainPrevious = 1 }) {
      const copy = new Uint8Array(baseKey.byteLength);
      copy.set(baseKey);
      const res = await request(
        {
          type: 'set_key',
          role,
          streamId,
          baseKey: copy,
          kid: BigInt(kid).toString(),
          epoch,
          initialCtr: BigInt(initialCtr).toString(),
          retainPrevious,
        },
        [copy.buffer],
      );
      return res.stats ?? null;
    },
    async setPausedForRekey(paused) {
      const res = await request({ type: 'set_paused', role, streamId, paused: Boolean(paused) });
      return res.stats ?? null;
    },
    async renewLease(deadlineMs) {
      const res = await request({ type: 'renew_lease', role, streamId, deadlineMs });
      return res.stats ?? null;
    },
    async evictBeforeEpoch(minEpoch) {
      const res = await request({ type: 'evict_before_epoch', role, streamId, minEpoch });
      return res.stats ?? null;
    },
    async clearKeys() {
      if (closed) return;
      await request({ type: 'clear_keys', role, streamId }).catch(() => {});
    },
    async getStats() {
      const res = await request({ type: 'get_stats', role, streamId });
      return res.stats ?? null;
    },
    terminate() {
      if (closed) return;
      closed = true;
      failPending(new Error('SFrame transform Worker terminated.'));
      try { worker.postMessage({ type: 'clear_keys', role, streamId, remove: true }); } catch {}
      try { worker.terminate(); } catch {}
    },
  };
}

function waitConnected(pc) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('The sound did not connect')), 10_000);
    const check = () => {
      if (pc.connectionState === 'connected') {
        clearTimeout(timer);
        resolve();
      } else if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
        clearTimeout(timer);
        reject(new Error('The sound did not connect'));
      }
    };
    pc.addEventListener('connectionstatechange', check);
    check();
  });
}

function keptServerFd(fd) {
  const release = hold(fd);
  const leaving = () => navigator.sendBeacon(
    '/api/sys',
    new Blob([JSON.stringify({ calls: [{ close: { fd } }] })], { type: 'application/json' }),
  );
  addEventListener('pagehide', leaving);
  return async () => {
    release();
    removeEventListener('pagehide', leaving);
    await sys([{ close: { fd } }]).catch(() => {});
  };
}

function recordingName(path) {
  const slash = path.lastIndexOf('/');
  const dir = slash > 0 ? path.slice(0, slash) : '';
  const file = path.slice(slash + 1);
  const stem = /\.slides\.md$/i.test(file)
    ? file.slice(0, -'.slides.md'.length)
    : file.includes('.') ? file.slice(0, file.lastIndexOf('.')) : file;
  const now = new Date();
  const pad = n => String(n).padStart(2, '0');
  const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}`;
  return `${dir}/${stem || file}-${stamp}.weba`;
}

async function runSetfacl(path, entries) {
  if (typeof path !== 'string' || !path || path.includes('\0')) return 'setfacl: invalid path';
  if (typeof entries !== 'string' || !entries || entries.includes('\0')) return 'setfacl: invalid ACL entries';
  let stderr = '';
  try {
    const result = await window.os.exec(
      [{ path: '/usr/bin/setfacl', argv: ['setfacl', `--modify=${entries}`, '--', path] }],
      {
        cwd: '/',
        stdin: '',
        onOutput: (fd, text) => {
          if (fd === 2) stderr += text;
        },
      },
    );
    if (result.status === 0) return null;
    const msg = stderr.trim().split('\n').filter(Boolean).join('; ');
    return msg || `setfacl: failed (exit ${result.status})`;
  } catch (error) {
    return error?.message || String(error) || 'setfacl: exec failed';
  }
}

// `publishLiveSound` lives inside `createHostMediaBroker` so it shares the authenticated
// `/api/events` SFrame ML-KEM-1024 / ML-DSA-87 key-distribution plane and rekey lifecycle.

async function recordToCloudFile(destination, microphone, { acl = null, progress = () => {}, begun: onBegun = () => {}, signal }) {
  if (!window.MediaRecorder?.isTypeSupported(RECORDED_MIME)) {
    throw new Error('This browser cannot record Opus in WebM');
  }
  const rust = window.osUploads;
  let begun;
  try {
    begun = await call('open', { path: destination, flags: O_WRONLY | O_CREAT | O_EXCL | O_APPEND, mode: 0o666 });
  } catch (error) {
    throw error.errno === 'EEXIST' ? new Error('File already exists; rename it before recording') : error;
  }
  const fd = begun.fd;
  const remoteFd = begun.remote_fd ?? fd;
  const remoteFdEpoch = begun.remote_fd_epoch ?? begun.fd_epoch;
  const chunkSize = begun.chunk_size;
  if (acl) {
    const why = await runSetfacl(destination, acl);
    if (why) {
      await sys([{ discard: { fd } }], { fdEpoch: begun.fd_epoch }).catch(() => {});
      throw new Error(why.replace(/^setfacl:/, 'stream -m:'));
    }
  }
  const claimSysroot = begun.sysroot_id && begun.claim_generation
    ? { sysrootId: begun.sysroot_id, claimGeneration: begun.claim_generation }
    : null;
  const leaving = () => closeOnLeaving([remoteFd], remoteFdEpoch, claimSysroot);
  addEventListener('pagehide', leaving);
  onBegun(begun);
  let failure = null;
  let full = false;
  let sent = 0;
  let index = 0;
  let pending = new Uint8Array(0);
  let queue = Promise.resolve();
  const sendChunk = bytes => {
    const at = index++;
    queue = queue.then(async () => {
      for (let attempt = 0; ; attempt++) {
        if (failure || full) return;
        try {
          await pwrite(
            remoteFd,
            at,
            bytes,
            rust.sha384(bytes),
            remoteFdEpoch,
            begun.sysroot_id && begun.claim_generation
              ? { sysrootId: begun.sysroot_id, claimGeneration: begun.claim_generation }
              : null,
          );
          sent += bytes.length;
          return;
        } catch (error) {
          if (error.status === 413) { full = true; return; }
          const refused = error.status >= 400 && error.status < 500 && (error.status !== 400 || attempt + 1 >= RECORD_RETRIES);
          if (refused || (signal.aborted && attempt + 1 >= RECORD_RETRIES)) {
            failure = error;
            return;
          }
          await new Promise(resolve => setTimeout(resolve, Math.min(10_000, 1000 * 2 ** attempt)));
        }
      }
    });
  };
  const recorder = new MediaRecorder(microphone, { mimeType: RECORDED_MIME, audioBitsPerSecond: 64_000 });
  let ended = false;
  const stopped = new Promise(resolve => { recorder.onstop = () => { ended = true; resolve(); }; });
  recorder.onerror = () => { ended = true; };
  let reading = Promise.resolve();
  recorder.ondataavailable = event => {
    reading = reading.then(async () => {
      const bytes = new Uint8Array(await event.data.arrayBuffer());
      const joined = new Uint8Array(pending.length + bytes.length);
      joined.set(pending);
      joined.set(bytes, pending.length);
      pending = joined;
      while (pending.length >= chunkSize) {
        sendChunk(pending.slice(0, chunkSize));
        pending = pending.slice(chunkSize);
      }
    });
  };
  const started = performance.now();
  const say = () => progress(`● ${fmtClock((performance.now() - started) / 1000)} · ${fmtSize(sent + pending.length)}`);
  const ticking = setInterval(say, 1000);
  say();
  const lease = hold(fd, () => {
    failure ??= Object.assign(new Error('closed elsewhere'), { errno: 'EBADF', status: 409 });
  });
  try {
    recorder.start(1000);
    await new Promise(resolve => {
      const check = setInterval(() => {
        if (failure || full || signal.aborted || ended || recorder.state === 'inactive') {
          clearInterval(check);
          resolve();
        }
      }, 250);
    });
    const itself = !signal.aborted && !failure && !full;
    if (recorder.state !== 'inactive') recorder.stop();
    await Promise.race([stopped, new Promise(resolve => setTimeout(resolve, 2000))]);
    await reading;
    if (pending.length) {
      sendChunk(pending);
      pending = new Uint8Array(0);
    }
    await queue;
    if (failure) {
      throw failure.status === 409 ? new Error('stopped elsewhere; what arrived is kept') : failure;
    }
    const done = await call('close', { fd }, { fdEpoch: begun.fd_epoch });
    return {
      ...done,
      seconds: (performance.now() - started) / 1000,
      ...(full
        ? { stopped: 'it reached the largest a file may be (1 GB)' }
        : itself ? { stopped: 'the microphone stopped' } : {}),
    };
  } finally {
    clearInterval(ticking);
    lease();
    removeEventListener('pagehide', leaving);
    if (recorder.state !== 'inactive') recorder.stop();
  }
}

export function createHostMediaBroker({
  sendMediaEvent,
  sendSessionEvent,
  onSessionEnded,
  onChanged,
  onSFrameError,
  sframeWorkerUrl,
  sframeWorkerFactory,
  sframeRekeyAckTimeoutMs = SFRAME_REKEY_ACK_TIMEOUT_MS,
  sframeHeartbeatIntervalMs = SFRAME_HEARTBEAT_INTERVAL_MS,
  sframeHeartbeatLeaseMs = SFRAME_HEARTBEAT_LEASE_MS,
  sframeMaxTrackedListeners = MAX_TRACKED_LISTENERS,
  listenerKeyProvider,
  publisherKeyProvider,
  pqcTunnelLoader = loadPqcTunnel,
}) {
  const heartbeatIntervalMs = typeof sframeHeartbeatIntervalMs === 'number'
    && Number.isFinite(sframeHeartbeatIntervalMs) && sframeHeartbeatIntervalMs >= 10
    ? sframeHeartbeatIntervalMs
    : SFRAME_HEARTBEAT_INTERVAL_MS;
  const heartbeatLeaseMs = typeof sframeHeartbeatLeaseMs === 'number'
    && Number.isFinite(sframeHeartbeatLeaseMs) && sframeHeartbeatLeaseMs >= 10
    ? sframeHeartbeatLeaseMs
    : SFRAME_HEARTBEAT_LEASE_MS;
  const maxTrackedListeners = typeof sframeMaxTrackedListeners === 'number'
    && Number.isInteger(sframeMaxTrackedListeners) && sframeMaxTrackedListeners >= 1
    ? sframeMaxTrackedListeners
    : MAX_TRACKED_LISTENERS;
  let cloudSignedIn = false;
  let speakerPopup = null; // { win, path }
  let muted = false;
  let activeRecording = null; // { controller, surfaceId, device, version }
  const listeningStreams = new Map(); // streamId -> listener state (+ SFrame decrypt Worker & ML-KEM-1024 key)
  const publishedStreams = new Map(); // sframeStreamId -> publisher state (+ SFrame encrypt Worker & ML-DSA-87 key)
  const captureStreams = new Map(); // streamId -> { pc, mic, surfaceId, pub }
  const subscribedSurfaces = new Set();
  const surfaceFollowed = new Map(); // surfaceId -> string[]
  const standaloneFollowed = new Set();

  // Cross-window slide/PDF sync (`BroadcastChannel('os-present')`).
  const localPresented = new Map(); // path -> [col, row]
  const presentChannel = 'BroadcastChannel' in window ? new BroadcastChannel('os-present') : null;
  if (presentChannel) {
    presentChannel.onmessage = event => {
      const d = event.data;
      if (!d || typeof d !== 'object') return;
      if (typeof d.ask_where === 'string') {
        const at = localPresented.get(d.ask_where);
        if (at) presentChannel.postMessage({ path: d.ask_where, at });
        return;
      }
      if (typeof d.path !== 'string' || !Array.isArray(d.at) || d.at.length < 2) return;
      localPresented.set(d.path, [Number(d.at[0]) || 0, Number(d.at[1]) || 0]);
      for (const sid of subscribedSurfaces) {
        sendMediaEvent(sid, {
          event: 'present_broadcast',
          path: d.path,
          column: Number(d.at[0]) || 0,
          row: Number(d.at[1]) || 0,
        });
      }
    };
  }

  // `/api/events` WebSocket pipe (strictly lazy; 0 connections offline).
  let ws = null;
  let wsRetry = 0;
  let wsControlSeq = 0;
  const controlSeqSentAt = new Map();
  let wsReconnectTimer = null;
  let inotifyTimer = null;
  const outbox = [];

  function issueControlSeq(type, targetPub = null) {
    const seq = ++wsControlSeq;
    const sentAt = Date.now();
    controlSeqSentAt.set(seq, { type, sentAt });
    while (controlSeqSentAt.size > 128) {
      const oldest = controlSeqSentAt.keys().next().value;
      if (oldest === undefined) break;
      controlSeqSentAt.delete(oldest);
    }
    if (targetPub) {
      targetPub.minSyncSeq = Math.max(targetPub.minSyncSeq, seq);
    } else {
      for (const pub of publishedStreams.values()) {
        if (pub.active && !pub.superseded) {
          pub.minSyncSeq = Math.max(pub.minSyncSeq, seq);
        }
      }
    }
    return seq;
  }

  function allFollowedDevices() {
    const set = new Set(standaloneFollowed);
    for (const list of surfaceFollowed.values()) {
      for (const dev of list) set.add(dev);
    }
    return [...set];
  }

  function wantsSocket() {
    return cloudSignedIn
      || allFollowedDevices().length > 0
      || publishedStreams.size > 0
      || listeningStreams.size > 0;
  }

  function findPublisher(idOrDevice) {
    if (!idOrDevice || typeof idOrDevice !== 'string') return null;
    const direct = publishedStreams.get(idOrDevice);
    if (direct) return direct;
    for (const pub of publishedStreams.values()) {
      if (pub.streamInstanceId === idOrDevice || pub.device === idOrDevice || pub.streamId === idOrDevice) {
        return pub;
      }
    }
    return null;
  }

  function findPublisherForEvent(msg) {
    const inst = validStreamInstanceId(msg?.stream_instance_id) ? msg.stream_instance_id : null;
    const sid = typeof msg?.stream_id === 'string' && msg.stream_id ? msg.stream_id : null;
    if (inst) {
      for (const pub of publishedStreams.values()) {
        if (pub.streamInstanceId === inst && (!sid || pub.streamId === sid)) {
          return pub;
        }
      }
    }
    if (sid) {
      const direct = publishedStreams.get(sid);
      if (direct) return direct;
    }
    const dev = typeof msg?.device === 'string' && msg.device ? msg.device : null;
    if (dev) {
      for (const pub of publishedStreams.values()) {
        if (pub.device === dev) return pub;
      }
    }
    return null;
  }

  function findListenerBySFrame(streamId, listenerId = null) {
    for (const st of listeningStreams.values()) {
      if (st.sframeStreamId !== streamId && st.device !== streamId) continue;
      if (listenerId !== null && st.listenerId !== listenerId) continue;
      return st;
    }
    return null;
  }

  async function resolvePublisherIdentity(pqc) {
    if (typeof publisherKeyProvider === 'function') {
      const provided = await publisherKeyProvider(pqc);
      if (!provided?.pk || provided.pk.byteLength !== ML_DSA_87_PK_LEN) {
        throw new Error('publisherKeyProvider must return a 2592-byte ML-DSA-87 public key.');
      }
      return {
        pk: provided.pk,
        seed: provided.seed ?? null,
        signTranscript: provided.signTranscript ?? null,
        owned: Boolean(provided.owned),
      };
    }
    const generated = pqc.ml_dsa_87_generate_keypair();
    return {
      pk: generated.pk,
      seed: generated.seed,
      signTranscript: null,
      owned: true,
    };
  }

  async function resolveListenerKem(pqc) {
    if (typeof listenerKeyProvider === 'function') {
      const provided = await listenerKeyProvider(pqc);
      if (!provided?.ek || provided.ek.byteLength !== ML_KEM_1024_PK_LEN) {
        throw new Error('listenerKeyProvider must return a 1568-byte ML-KEM-1024 public key.');
      }
      return {
        ek: provided.ek,
        dkSeed: provided.dkSeed ?? null,
        decapsulate: provided.decapsulate ?? null,
        owned: Boolean(provided.owned),
      };
    }
    // Per-session ephemeral ML-KEM-1024 keypair (also used by anonymous `0666` guest listeners).
    const generated = pqc.ml_kem_1024_generate_keypair();
    return {
      ek: generated.ek,
      dkSeed: generated.dk_seed,
      decapsulate: null,
      owned: true,
    };
  }

  function emitSFrameError({ streamId = null, device = null, surfaceId = null, reason = 'sframe_error', error }) {
    const detail = {
      streamId,
      device,
      reason,
      error: String(error?.message ?? error),
    };
    if (surfaceId != null) {
      try {
        sendMediaEvent(surfaceId, {
          event: 'error',
          stream_id: device ?? streamId ?? null,
          detail: detail.error,
        });
      } catch {}
    }
    if (typeof CustomEvent === 'function') {
      try {
        window?.dispatchEvent?.(new CustomEvent('os:sframe-error', { detail }));
      } catch {}
    }
    try {
      onSFrameError?.(detail);
    } catch {}
  }

  function createReceiverTransformGuard(st, onFailure) {
    const installedReceivers = new WeakSet();
    const ensureReceiverTransform = receiver => {
      if (!receiver || (typeof receiver !== 'object' && typeof receiver !== 'function')) {
        throw new Error('Missing RTCRtpReceiver for SFrame transform installation.');
      }
      if (!st.sframe) {
        throw new Error('SFrame decrypt Worker is unavailable for RTCRtpReceiver.');
      }
      if (!installedReceivers.has(receiver)) {
        st.sframe.installTransform(receiver);
        if (!receiver.transform) {
          throw new Error('RTCRtpReceiver did not retain installed SFrame RTCRtpScriptTransform.');
        }
        installedReceivers.add(receiver);
      }
      return true;
    };
    const handleTrack = ev => {
      const track = ev?.track ?? null;
      const receiver = ev?.receiver ?? null;
      if (!track || track.kind !== 'audio') {
        try { track?.stop?.(); } catch {}
        return false;
      }
      try {
        if (
          !receiver
          || !ensureReceiverTransform(receiver)
          || !installedReceivers.has(receiver)
          || !receiver.transform
        ) {
          throw new Error('Refusing audio track playback without confirmed per-receiver SFrame transform.');
        }
      } catch (err) {
        try { track.stop?.(); } catch {}
        onFailure(err);
        return false;
      }
      if (listeningStreams.get(st.mapKey) !== st || !st.audio) {
        try { track.stop?.(); } catch {}
        return false;
      }
      st.audio.srcObject = new MediaStream([track]);
      return true;
    };
    return { installedReceivers, ensureReceiverTransform, handleTrack };
  }

  function shouldPausePublisher(pub) {
    const wsOpen = ws?.readyState === WebSocket.OPEN;
    return !pub.active
      || !wsOpen
      || pub.superseded
      || pub.awaitingSync
      || pub.leaseExpired
      || pub.epoch < pub.requiredKeyEpoch
      || pub.confirmedEpoch < pub.requiredKeyEpoch
      || pub.rekeyError !== null;
  }

  function clearPublisherLeaseTimer(pub) {
    if (pub.leaseTimer != null) {
      clearTimeout(pub.leaseTimer);
      pub.leaseTimer = null;
    }
  }

  function renewPublisherLease(pub, anchorSentAtMs = null) {
    if (!pub?.active || pub.superseded) return false;
    const now = Date.now();
    if (anchorSentAtMs !== null && (typeof anchorSentAtMs !== 'number' || !Number.isFinite(anchorSentAtMs))) {
      return false;
    }
    const anchor = anchorSentAtMs ?? now;
    const candidateDeadlineMs = anchor + heartbeatLeaseMs;
    if (candidateDeadlineMs <= now) {
      // Delayed pong/sync/rekey_ack whose request was sent >= heartbeatLeaseMs ago
      // MUST NOT renew the lease or resume expired-key transmission (Codex B2).
      // Never regress an already-active newer lease deadline.
      if (pub.leaseDeadlineMs <= now) {
        clearPublisherLeaseTimer(pub);
        pub.leaseDeadlineMs = 0;
        pub.leaseExpired = true;
        void pub.sframe?.renewLease?.(0).catch(() => {});
        void syncPublisherPause(pub, { force: true });
      }
      return false;
    }
    const effectiveDeadlineMs = Math.max(pub.leaseDeadlineMs || 0, candidateDeadlineMs);
    const remainingMs = Math.max(0, effectiveDeadlineMs - now);
    clearPublisherLeaseTimer(pub);
    pub.leaseDeadlineMs = effectiveDeadlineMs;
    pub.leaseExpired = false;
    pub.lastConfirmedAt = Math.max(pub.lastConfirmedAt || 0, anchor);
    // Send absolute epoch `deadlineMs` (`pingSentAtMs + heartbeatLeaseMs`) FIFO into the
    // SFrame Worker so message-queue delay NEVER extends encryption past the deadline (Codex B2).
    if (pub.sframe?.renewLease) {
      void pub.sframe.renewLease(effectiveDeadlineMs).catch(err => {
        if (!pub.active) return;
        pub.leaseDeadlineMs = 0;
        pub.leaseExpired = true;
        void syncPublisherPause(pub, { force: true });
        emitSFrameError({
          streamId: pub.streamId,
          device: pub.device,
          surfaceId: pub.surfaceId,
          reason: 'lease_sync_failed',
          error: err,
        });
      });
    }
    const scheduleExpiry = delay => {
      pub.leaseTimer = setTimeout(() => {
        pub.leaseTimer = null;
        if (!pub.active || pub.superseded) return;
        const left = pub.leaseDeadlineMs - Date.now();
        if (left > 0) {
          scheduleExpiry(left);
          return;
        }
        pub.leaseDeadlineMs = 0;
        pub.leaseExpired = true;
        void syncPublisherPause(pub, { force: true });
        emitSFrameError({
          streamId: pub.streamId,
          device: pub.device,
          surfaceId: pub.surfaceId,
          reason: 'heartbeat_lease_expired',
          error: new Error(
            `SFrame publisher heartbeat lease (${heartbeatLeaseMs}ms) expired without server sync/pong confirmation for ${pub.streamId}; pausing outbound audio.`,
          ),
        });
        if (ws?.readyState === WebSocket.OPEN) {
          try {
            ws.send(JSON.stringify({ type: 'ping', seq: issueControlSeq('ping') }));
          } catch {}
        }
      }, delay);
    };
    scheduleExpiry(remainingMs);
    return true;
  }

  function markPublisherSuperseded(pub, reason, message) {
    if (!pub?.active) return;
    const alreadySuperseded = pub.superseded;
    pub.superseded = true;
    pub.awaitingSync = true;
    pub.leaseDeadlineMs = 0;
    pub.leaseExpired = true;
    pub.rekeyError = message;
    clearPublisherLeaseTimer(pub);
    if (pub.rekeyRetryTimer != null) {
      clearTimeout(pub.rekeyRetryTimer);
      pub.rekeyRetryTimer = null;
    }
    pub.pendingRevokes.length = 0;
    try { pub.baseKey?.fill(0); } catch {}
    const err = new Error(message);
    failPendingRekeyAcks(pub, err);
    failPendingRevokeAcks(pub, err);
    void syncPublisherPause(pub, { force: true });
    void pub.sframe?.clearKeys?.();
    if (!alreadySuperseded) {
      emitSFrameError({
        streamId: pub.streamId,
        device: pub.device,
        surfaceId: pub.surfaceId,
        reason,
        error: err,
      });
    }
  }

  function reconcilePublisherFromServerEntries(entries, source, msgSeq = null) {
    if (!Array.isArray(entries)) return;
    const isPong = source === 'pong';
    const hasSeq = typeof msgSeq === 'number' && Number.isSafeInteger(msgSeq) && msgSeq > 0;
    const sentMeta = hasSeq ? controlSeqSentAt.get(msgSeq) ?? null : null;
    if (isPong && (!hasSeq || !sentMeta || sentMeta.type !== 'ping')) {
      // Fail closed: reject unsolicited, seq-less, or unknown-seq `pong` frames.
      return;
    }
    const validSyncMeta = !isPong && sentMeta && sentMeta.type === 'sframe_sync_req' ? sentMeta : null;
    for (const pub of publishedStreams.values()) {
      if (!pub.active) continue;
      if (pub.superseded) {
        void syncPublisherPause(pub);
        continue;
      }
      if (isPong) {
        if (msgSeq < pub.minSyncSeq || msgSeq <= pub.lastProcessedPongSeq) {
          // Reject stale, out-of-order, or duplicate `pong` (Codex B2).
          continue;
        }
        pub.lastProcessedPongSeq = msgSeq;
      } else if (hasSeq) {
        if ((pub.minSyncSeq > 0 && msgSeq < pub.minSyncSeq) || msgSeq <= pub.lastProcessedSyncSeq) {
          continue;
        }
        pub.lastProcessedSyncSeq = msgSeq;
      }
      if (pub.streamInstanceId !== null) {
        const exact = entries.find(
          s => s
            && s.stream_id === pub.streamId
            && validStreamInstanceId(s.stream_instance_id)
            && s.stream_instance_id === pub.streamInstanceId,
        );
        if (!exact) {
          const conflicting = entries.find(s => s && (s.stream_id === pub.streamId || s.device === pub.device));
          const reason = conflicting
            ? (validStreamInstanceId(conflicting.stream_instance_id)
              ? 'stream_instance_replaced'
              : 'stream_instance_invalid')
            : 'sync_stream_missing';
          const detail = reason === 'stream_instance_replaced'
            ? `Server ${source} reported replacement stream_instance_id for ${pub.device}; keeping older publisher ${pub.streamId} (${pub.streamInstanceId}) permanently paused.`
            : reason === 'stream_instance_invalid'
              ? `Server ${source} omitted or sent invalid stream_instance_id for ${pub.streamId}; keeping publisher permanently paused.`
              : `Server ${source} omitted published stream ${pub.streamId} (${pub.streamInstanceId}); keeping audio permanently paused.`;
          markPublisherSuperseded(pub, reason, detail);
          continue;
        }
        if (
          typeof exact.required_key_epoch !== 'number'
          || !Number.isSafeInteger(exact.required_key_epoch)
          || exact.required_key_epoch < 0
        ) {
          pub.awaitingSync = true;
          pub.leaseExpired = true;
          void syncPublisherPause(pub, { force: true });
          emitSFrameError({
            streamId: pub.streamId,
            device: pub.device,
            surfaceId: pub.surfaceId,
            reason: 'sync_invalid_epoch',
            error: new Error(`Server ${source} returned invalid required_key_epoch for ${pub.streamId}.`),
          });
          continue;
        }
        pub.publishedOnServer = true;
        pub.requiredKeyEpoch = Math.max(pub.requiredKeyEpoch, exact.required_key_epoch);
        if (typeof exact.key_epoch === 'number' && Number.isSafeInteger(exact.key_epoch) && exact.key_epoch >= 0) {
          pub.confirmedEpoch = Math.max(pub.confirmedEpoch, exact.key_epoch);
        }
        const anchorSentAt = isPong ? sentMeta.sentAt : validSyncMeta?.sentAt ?? null;
        const renewed = anchorSentAt !== null ? renewPublisherLease(pub, anchorSentAt) : false;
        if (renewed) {
          pub.awaitingSync = false;
        }
        const needsRekey = pub.epoch < pub.requiredKeyEpoch
          || pub.confirmedEpoch < pub.requiredKeyEpoch
          || pub.rekeyError !== null;
        void syncPublisherPause(pub, needsRekey || !renewed ? { force: true } : undefined);
        if (needsRekey) {
          void reconcilePublisherEpoch(pub, isPong ? 'heartbeat_reconcile' : 'sync_reconcile');
        }
        continue;
      }

      // Codex B2: NEVER adopt an unpinned stream by `stream_id` alone on first sync!
      // Both `SND_PUBLISH` and GUI `capture_mic_answer` MUST pin `stream_instance_id` directly.
      const otherStreamOnDevice = entries.find(
        s => s && s.device === pub.device && s.stream_id !== pub.streamId,
      );
      if (otherStreamOnDevice) {
        markPublisherSuperseded(
          pub,
          'stream_instance_replaced',
          `Server ${source} shows another stream occupying ${pub.device}; refusing to unpause ${pub.streamId}.`,
        );
      } else if (pub.publishedOnServer) {
        markPublisherSuperseded(
          pub,
          'stream_instance_unpinned',
          `Published stream ${pub.streamId} lacks a pinned stream_instance_id; refusing first-sync adoption.`,
        );
      } else {
        pub.awaitingSync = true;
        pub.leaseExpired = true;
        void syncPublisherPause(pub, { force: true });
      }
    }
  }

  function syncPublisherPause(pub, { force = false } = {}) {
    const wantPaused = shouldPausePublisher(pub);
    if (!force && wantPaused === pub.pausedForRekey) {
      return pub.pauseSync;
    }
    pub.pausedForRekey = wantPaused;
    if (!pub.sframe) return Promise.resolve(null);
    const run = pub.sframe.setPausedForRekey(wantPaused).catch(err => {
      if (!pub.active) return null;
      pub.pausedForRekey = true;
      pub.rekeyError = String(err?.message ?? err);
      emitSFrameError({
        streamId: pub.streamId,
        device: pub.device,
        surfaceId: pub.surfaceId,
        reason: 'pause_sync_failed',
        error: err,
      });
      return null;
    });
    pub.pauseSync = run;
    return run;
  }

  function failPendingRevokeAcks(pub, err) {
    for (const waiter of pub.pendingRevokeAcks.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(err);
    }
    pub.pendingRevokeAcks.clear();
  }

  function waitForRevokeAck(pub, reqId) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pub.pendingRevokeAcks.delete(reqId);
        reject(new Error(`Timed out waiting for server sframe_revoke_ack (req_id=${reqId}) on ${pub.streamId}.`));
      }, sframeRekeyAckTimeoutMs);
      pub.pendingRevokeAcks.set(reqId, { reqId, resolve, reject, timer });
    });
  }

  function resolveRevokeAck(pub, msg) {
    // Strictly correlate by unique monotonic `req_id` so a late ACK from a timed-out
    // revoke can NEVER satisfy a subsequent waiter (Codex H8).
    const reqId = typeof msg.req_id === 'number' && Number.isSafeInteger(msg.req_id) && msg.req_id > 0
      ? msg.req_id
      : null;
    if (reqId === null) return;
    const waiter = pub.pendingRevokeAcks.get(reqId);
    if (!waiter) return;
    pub.pendingRevokeAcks.delete(reqId);
    clearTimeout(waiter.timer);
    if (msg.ok === true) {
      waiter.resolve({ ok: true, reqId, requiredKeyEpoch: pub.requiredKeyEpoch });
    } else {
      waiter.reject(new Error(String(msg.error || 'Server rejected sframe_revoke.')));
    }
  }

  function failPendingRekeyAcks(pub, err) {
    for (const waiter of pub.pendingRekeyAcks.values()) {
      clearTimeout(waiter.timer);
      waiter.reject(err);
    }
    pub.pendingRekeyAcks.clear();
  }

  function waitForRekeyAck(pub, targetEpoch, sentAtMs = Date.now()) {
    pub.rekeySentAtByEpoch.set(targetEpoch, sentAtMs);
    while (pub.rekeySentAtByEpoch.size > 64) {
      const oldest = pub.rekeySentAtByEpoch.keys().next().value;
      if (oldest === undefined) break;
      pub.rekeySentAtByEpoch.delete(oldest);
    }
    return new Promise((resolve, reject) => {
      const id = ++pub.nextRekeyWaitId;
      const timer = setTimeout(() => {
        pub.pendingRekeyAcks.delete(id);
        reject(new Error(`Timed out waiting for server confirmation of SFrame rekey to epoch ${targetEpoch}.`));
      }, sframeRekeyAckTimeoutMs);
      pub.pendingRekeyAcks.set(id, { targetEpoch, sentAtMs, resolve, reject, timer });
    });
  }

  function resolveRekeyAck(pub, msg) {
    if (pub.superseded) {
      void syncPublisherPause(pub, { force: true });
      return;
    }
    const msgInst = validStreamInstanceId(msg.stream_instance_id) ? msg.stream_instance_id : null;
    if (!msgInst || pub.streamInstanceId === null) {
      const err = new Error(
        `Server sframe_rekey_ack missing valid stream_instance_id for ${pub.streamId}; refusing to unpause.`,
      );
      pub.rekeyError = err.message;
      failPendingRekeyAcks(pub, err);
      void syncPublisherPause(pub, { force: true });
      emitSFrameError({
        streamId: pub.streamId,
        device: pub.device,
        surfaceId: pub.surfaceId,
        reason: 'rekey_ack_invalid_instance_id',
        error: err,
      });
      return;
    }
    if (msgInst !== pub.streamInstanceId || (typeof msg.stream_id === 'string' && msg.stream_id !== pub.streamId)) {
      markPublisherSuperseded(
        pub,
        'stream_instance_replaced',
        `Server sframe_rekey_ack carried mismatched stream_instance_id (${msgInst} !== ${pub.streamInstanceId}) for ${pub.device}; keeping older publisher permanently paused.`,
      );
      return;
    }
    const ok = msg.ok === true;
    const keyEpoch = typeof msg.key_epoch === 'number' && Number.isSafeInteger(msg.key_epoch) && msg.key_epoch >= 0
      ? msg.key_epoch
      : null;
    const reqEpoch = typeof msg.required_key_epoch === 'number' && Number.isSafeInteger(msg.required_key_epoch) && msg.required_key_epoch >= 0
      ? msg.required_key_epoch
      : null;
    if (reqEpoch !== null) {
      pub.requiredKeyEpoch = Math.max(pub.requiredKeyEpoch, reqEpoch);
    }
    if (ok && keyEpoch !== null) {
      pub.confirmedEpoch = Math.max(pub.confirmedEpoch, keyEpoch);
      // Codex B2: Anchor lease renewal strictly to `rekeySentAtMs` recorded when `sframe_rekey`
      // was transmitted (NEVER receipt time `Date.now()`, and never regressing a newer lease!).
      let rekeySentAtMs = pub.rekeySentAtByEpoch.get(keyEpoch) ?? null;
      pub.rekeySentAtByEpoch.delete(keyEpoch);
      for (const [id, waiter] of [...pub.pendingRekeyAcks.entries()]) {
        if (keyEpoch >= waiter.targetEpoch) {
          if (rekeySentAtMs === null && waiter.targetEpoch === keyEpoch) {
            rekeySentAtMs = waiter.sentAtMs;
          }
          clearTimeout(waiter.timer);
          pub.pendingRekeyAcks.delete(id);
          waiter.resolve({ keyEpoch, requiredKeyEpoch: pub.requiredKeyEpoch });
        }
      }
      if (rekeySentAtMs !== null) {
        renewPublisherLease(pub, rekeySentAtMs);
      }
      if (pub.epoch >= pub.requiredKeyEpoch && pub.confirmedEpoch >= pub.requiredKeyEpoch) {
        pub.rekeyError = null;
        if (pub.rekeyRetryTimer != null) {
          clearTimeout(pub.rekeyRetryTimer);
          pub.rekeyRetryTimer = null;
        }
      }
      void syncPublisherPause(pub);
      return;
    }
    const err = new Error(String(msg.error || `Server rejected SFrame rekey (required_key_epoch=${pub.requiredKeyEpoch}).`));
    if (reqEpoch !== null) err.requiredKeyEpoch = reqEpoch;
    pub.rekeyError = err.message;
    failPendingRekeyAcks(pub, err);
    void syncPublisherPause(pub, { force: true });
    if (pub.epoch < pub.requiredKeyEpoch || pub.confirmedEpoch < pub.requiredKeyEpoch) {
      void reconcilePublisherEpoch(pub, 'rekey_rejected');
    }
  }

  function pauseAllPublishersForDisconnect(reason = 'ws_disconnected') {
    for (const pub of publishedStreams.values()) {
      pub.awaitingSync = true;
      pub.leaseDeadlineMs = 0;
      pub.leaseExpired = true;
      clearPublisherLeaseTimer(pub);
      if (pub.rekeyRetryTimer != null) {
        clearTimeout(pub.rekeyRetryTimer);
        pub.rekeyRetryTimer = null;
      }
      const discErr = new Error(`SFrame control socket disconnected (${reason}) before server confirmation.`);
      failPendingRekeyAcks(pub, discErr);
      failPendingRevokeAcks(pub, discErr);
      void syncPublisherPause(pub);
    }
  }

  function flushPendingRevokes(socket) {
    if (!socket || socket.readyState !== WebSocket.OPEN) return;
    for (const pub of publishedStreams.values()) {
      if (!pub.active || pub.superseded || pub.pendingRevokes.length === 0) continue;
      for (const payload of pub.pendingRevokes.splice(0)) {
        socket.send(JSON.stringify(payload));
      }
    }
  }

  async function reconcilePublisherEpoch(pub, reason = 'acl_changed', attempt = 0) {
    if (!pub?.active || pub.superseded) return;
    if (pub.reconciling) {
      pub.reconcileAgain = true;
      pub.reconcileReason = reason;
      return;
    }
    pub.reconciling = true;
    let curReason = reason;
    let curAttempt = attempt;
    try {
      while (pub.active && !pub.superseded) {
        if (ws?.readyState !== WebSocket.OPEN || pub.awaitingSync) {
          void syncPublisherPause(pub);
          return;
        }
        if (
          pub.epoch >= pub.requiredKeyEpoch
          && pub.confirmedEpoch >= pub.requiredKeyEpoch
          && pub.rekeyError === null
        ) {
          void syncPublisherPause(pub);
          return;
        }
        pub.reconcileAgain = false;
        const targetBefore = pub.requiredKeyEpoch;
        try {
          await pub.rekey(curReason, { minEpoch: pub.requiredKeyEpoch });
          curAttempt = 0;
        } catch (err) {
          if (!pub.active || pub.superseded) return;
          void syncPublisherPause(pub, { force: true });
          const serverRaised = typeof err?.requiredKeyEpoch === 'number'
            && err.requiredKeyEpoch > targetBefore;
          if (ws?.readyState === WebSocket.OPEN && !pub.awaitingSync) {
            if (serverRaised && curAttempt < 4) {
              curAttempt += 1;
              continue;
            }
            if (curAttempt < SFRAME_REKEY_RETRY_MS.length && pub.rekeyRetryTimer == null) {
              const delay = SFRAME_REKEY_RETRY_MS[curAttempt];
              const nextAttempt = curAttempt + 1;
              pub.rekeyRetryTimer = setTimeout(() => {
                pub.rekeyRetryTimer = null;
                void reconcilePublisherEpoch(pub, curReason, nextAttempt);
              }, delay);
            }
          }
          return;
        }
        if (pub.reconcileAgain) {
          curReason = pub.reconcileReason || curReason;
          continue;
        }
        if (
          pub.epoch >= pub.requiredKeyEpoch
          && pub.confirmedEpoch >= pub.requiredKeyEpoch
          && pub.rekeyError === null
        ) {
          return;
        }
      }
    } finally {
      pub.reconciling = false;
    }
  }

  function isReqRevoked(pub, { reqUser, subjectUid, subjectSession, subjectRoute }) {
    if (reqUser && reqUser !== 'guest' && pub.revokedUsers.has(reqUser)) return true;
    if (subjectUid !== null && subjectUid !== FALLBACK_GUEST_UID && pub.revokedUids.has(subjectUid)) {
      return true;
    }
    if (subjectSession && pub.revokedSessions.has(subjectSession)) return true;
    if (subjectRoute && pub.revokedRoutes.has(subjectRoute)) return true;
    return false;
  }

  async function createPublisherState({
    device,
    streamId,
    surfaceId = null,
    allowGuests = true,
    requireEnrolledKey = false,
  }) {
    assertRtpScriptTransformSupported();
    const pqc = await pqcTunnelLoader();
    const identity = await resolvePublisherIdentity(pqc);
    const { baseKey, kid } = generateSFrameEpochKey();
    let sframe = null;
    try {
      sframe = createSFrameWorkerHandle({
        role: 'encrypt',
        streamId,
        workerUrl: sframeWorkerUrl,
        workerFactory: sframeWorkerFactory,
      });
      await sframe.setKey({ baseKey, kid, epoch: 0, initialCtr: 0n });
    } catch (err) {
      baseKey.fill(0);
      if (identity.owned && identity.seed) identity.seed.fill(0);
      sframe?.terminate();
      throw err;
    }
    const pkB64 = encodeBase64Url(identity.pk);
    const pub = {
      active: true,
      superseded: false,
      device,
      streamId,
      streamInstanceId: null,
      surfaceId,
      publishedOnServer: false,
      pqc,
      sframe,
      dsaPk: identity.pk,
      dsaPkB64: pkB64,
      dsaSeed: identity.seed,
      signTranscript: identity.signTranscript,
      dsaSeedOwned: identity.owned,
      baseKey,
      kid,
      epoch: 0,
      confirmedEpoch: 0,
      requiredKeyEpoch: 0,
      awaitingSync: false,
      leaseExpired: false,
      leaseDeadlineMs: 0,
      lastConfirmedAt: 0,
      leaseTimer: null,
      minSyncSeq: 0,
      lastProcessedPongSeq: 0,
      lastProcessedSyncSeq: 0,
      pausedForRekey: false,
      pauseSync: Promise.resolve(null),
      rekeyError: null,
      reconciling: false,
      reconcileAgain: false,
      reconcileReason: null,
      rekeyRetryTimer: null,
      nextRekeyWaitId: 0,
      nextRevokeReqId: 0,
      pendingRekeyAcks: new Map(),
      rekeySentAtByEpoch: new Map(),
      pendingRevokeAcks: new Map(),
      pendingRevokes: [],
      allowGuests,
      requireEnrolledKey,
      // Keyed STRICTLY by canonical server-stamped subjectKey ([subject_uid, subject_session, subject_route]);
      // granted subjects are tracked separately from in-flight pending subjects and are NEVER silently evicted.
      grantedListeners: new Map(),
      pendingListeners: new Map(),
      revokedUsers: new Set(),
      revokedUids: new Set(),
      revokedSessions: new Set(),
      revokedRoutes: new Set(),
      rekeying: Promise.resolve(),
      listListeners() {
        return [...pub.grantedListeners.values()].map(info => ({
          subjectKey: info.subjectKey,
          subject_uid: info.subjectUid,
          subject_session: info.subjectSession,
          subject_route: info.subjectRoute,
          user: info.user,
          is_guest: info.isGuest,
          key_binding: info.keyBinding,
          listener_id: info.listenerId,
          listener_ids: [...info.listenerIds],
          granted_epoch: info.grantedEpoch,
        }));
      },
      meta() {
        return {
          stream_id: pub.streamId,
          ml_dsa_87_pk_b64: pub.dsaPkB64,
          key_epoch: pub.epoch,
          required_key_epoch: pub.requiredKeyEpoch,
          sframe_suite: SFRAME_CIPHER_SUITE_HEX,
        };
      },
      rekey(reason = 'manual', { minEpoch = null, revokePayloads = null } = {}) {
        const run = pub.rekeying.catch(() => {}).then(async () => {
          if (!pub.active) return null;
          if (pub.superseded) {
            throw new Error(`Published SFrame stream ${pub.streamId} was superseded and remains permanently paused.`);
          }
          const revokeCount = Array.isArray(revokePayloads) ? revokePayloads.length : 0;
          // Snapshot epoch floor BEFORE sending revokes so synchronous acks in tests never double-count.
          const baseEpochBeforeRevokes = Math.max(pub.epoch, pub.requiredKeyEpoch);
          const revokeAckSettled = [];
          if (revokeCount > 0) {
            for (const payload of revokePayloads) {
              // Always attach a unique monotonic `req_id` and register its ACK waiter even when
              // queued while disconnected, so a reconnect during `setKey()` can NEVER resolve
              // `revokeConfirmed: true` from `sframe_rekey_ack` alone without matching `req_id` ACKs.
              const reqId = ++pub.nextRevokeReqId;
              const wirePayload = { ...payload, req_id: reqId };
              const p = waitForRevokeAck(pub, reqId).then(
                value => ({ ok: true, value }),
                error => ({ ok: false, error }),
              );
              revokeAckSettled.push(p);
              if (ws?.readyState === WebSocket.OPEN) {
                ws.send(JSON.stringify(wirePayload));
              } else {
                pub.pendingRevokes.push(wirePayload);
              }
            }
          }
          const expectedMinFromRevokes = revokeCount > 0
            ? baseEpochBeforeRevokes + revokeCount
            : 0;
          const nextEpoch = Math.max(
            pub.epoch + 1,
            pub.requiredKeyEpoch,
            expectedMinFromRevokes,
            typeof minEpoch === 'number' && Number.isSafeInteger(minEpoch) ? minEpoch : 0,
          );
          pub.requiredKeyEpoch = Math.max(pub.requiredKeyEpoch, nextEpoch);
          // Fail closed while rotating until the new key is installed AND confirmed by server.
          await syncPublisherPause(pub, { force: true });
          const next = generateSFrameEpochKey({ avoidKid: pub.kid });
          try {
            await pub.sframe.setKey({
              baseKey: next.baseKey,
              kid: next.kid,
              epoch: nextEpoch,
              initialCtr: 0n,
            });
          } catch (err) {
            next.baseKey.fill(0);
            pub.rekeyError = String(err?.message ?? err);
            await syncPublisherPause(pub, { force: true });
            emitSFrameError({
              streamId: pub.streamId,
              device: pub.device,
              surfaceId: pub.surfaceId,
              reason: `rekey_set_key:${String(reason || 'rekey')}`,
              error: err,
            });
            throw err;
          }
          const oldKey = pub.baseKey;
          pub.baseKey = next.baseKey;
          pub.kid = next.kid;
          pub.epoch = nextEpoch;
          oldKey.fill(0);
          if (ws?.readyState !== WebSocket.OPEN) {
            const err = new Error('Cannot confirm SFrame rekey while /api/events socket is disconnected.');
            pub.rekeyError = err.message;
            pub.awaitingSync = true;
            await syncPublisherPause(pub, { force: true });
            emitSFrameError({
              streamId: pub.streamId,
              device: pub.device,
              surfaceId: pub.surfaceId,
              reason: `rekey_disconnected:${String(reason || 'rekey')}`,
              error: err,
            });
            throw err;
          }
          const rekeySentAtMs = Date.now();
          const ackPromise = waitForRekeyAck(pub, nextEpoch, rekeySentAtMs);
          try {
            const rekeyPayload = {
              type: 'sframe_rekey',
              stream_id: pub.streamId,
              key_epoch: nextEpoch,
              reason: String(reason || 'rekey').slice(0, 64),
            };
            if (pub.streamInstanceId) {
              rekeyPayload.stream_instance_id = pub.streamInstanceId;
            }
            ws.send(JSON.stringify(rekeyPayload));
          } catch (err) {
            failPendingRekeyAcks(pub, err);
            pub.rekeyError = String(err?.message ?? err);
            await syncPublisherPause(pub, { force: true });
            emitSFrameError({
              streamId: pub.streamId,
              device: pub.device,
              surfaceId: pub.surfaceId,
              reason: `rekey_send_failed:${String(reason || 'rekey')}`,
              error: err,
            });
            throw err;
          }
          try {
            const ack = await ackPromise;
            const revokeResults = revokeAckSettled.length > 0
              ? await Promise.all(revokeAckSettled)
              : [];
            pub.confirmedEpoch = Math.max(pub.confirmedEpoch, ack.keyEpoch);
            pub.requiredKeyEpoch = Math.max(pub.requiredKeyEpoch, ack.requiredKeyEpoch);
            if (pub.epoch >= pub.requiredKeyEpoch && pub.confirmedEpoch >= pub.requiredKeyEpoch) {
              pub.rekeyError = null;
              if (pub.rekeyRetryTimer != null) {
                clearTimeout(pub.rekeyRetryTimer);
                pub.rekeyRetryTimer = null;
              }
            }
            const failedRevoke = revokeResults.find(r => !r.ok);
            if (failedRevoke || revokeResults.length !== revokeCount) {
              // Codex H8: NEVER return `confirmed: true` / `revokeConfirmed: true` unless every
              // `sframe_revoke` payload received its own matching `req_id` `ok: true` ACK!
              await syncPublisherPause(pub);
              throw failedRevoke?.error
                ?? new Error('Missing server sframe_revoke_ack confirmation for one or more revocation rules.');
            }
            await syncPublisherPause(pub);
            return {
              epoch: nextEpoch,
              kid: next.kid.toString(),
              confirmed: true,
              ...(revokeCount > 0 ? { revokeConfirmed: true } : {}),
              requiredKeyEpoch: pub.requiredKeyEpoch,
            };
          } catch (err) {
            pub.rekeyError = String(err?.message ?? err);
            if (typeof err?.requiredKeyEpoch === 'number' && Number.isSafeInteger(err.requiredKeyEpoch)) {
              pub.requiredKeyEpoch = Math.max(pub.requiredKeyEpoch, err.requiredKeyEpoch);
            }
            await syncPublisherPause(pub, { force: true });
            emitSFrameError({
              streamId: pub.streamId,
              device: pub.device,
              surfaceId: pub.surfaceId,
              reason: `rekey_confirm_failed:${String(reason || 'rekey')}`,
              error: err,
            });
            throw err;
          }
        });
        pub.rekeying = run;
        return run;
      },
      async revokeListener(target, reason = 'listener_revoked') {
        if (!pub.active || pub.superseded) {
          throw new Error(`Cannot revoke listener on inactive or superseded stream ${pub.streamId}.`);
        }
        const cleanReason = String(reason || 'listener_revoked').slice(0, 64);
        const trackedEntries = () => [...pub.grantedListeners.values(), ...pub.pendingListeners.values()];
        const stagedPayloads = [];
        const seenPayloadKeys = new Set();
        const stagedUids = new Set();
        const stagedSessions = new Set();
        const stagedRoutes = new Set();
        const stagedUsers = new Set();

        const stageAuthoritative = ({
          subjectUid = null,
          subjectSession = null,
          subjectRoute = null,
          listenerId = null,
          user = null,
        }) => {
          const normUidRaw = normalizeSubjectUid(subjectUid);
          const normUid = normUidRaw !== null && normUidRaw !== FALLBACK_GUEST_UID ? normUidRaw : null;
          if (subjectSession !== null && subjectSession !== undefined && !SUBJECT_SESSION_HEX_RE.test(subjectSession)) {
            throw new Error('Invalid subject_session format (expected 48 lowercase hex chars).');
          }
          if (subjectRoute !== null && subjectRoute !== undefined && !SUBJECT_ROUTE_HEX_RE.test(subjectRoute)) {
            throw new Error('Invalid subject_route format (expected 32 lowercase hex chars).');
          }
          const normSess = normalizeSubjectSession(subjectSession);
          const normRoute = normalizeSubjectRoute(subjectRoute);
          // Fail closed: NEVER emit an ID-only revocation rule lacking an authoritative server subject.
          if (normUid === null && normSess === null && normRoute === null) {
            return false;
          }
          const dedupKey = JSON.stringify([normUid, normSess, normRoute]);
          if (normUid !== null) {
            stagedUids.add(normUid);
            if (typeof user === 'string' && user && user !== 'guest') {
              stagedUsers.add(user);
            }
          }
          if (normSess !== null) stagedSessions.add(normSess);
          if (normRoute !== null) stagedRoutes.add(normRoute);
          if (seenPayloadKeys.has(dedupKey)) return true;
          seenPayloadKeys.add(dedupKey);
          const payload = {
            type: 'sframe_revoke',
            stream_id: pub.streamId,
            reason: cleanReason,
          };
          if (pub.streamInstanceId) payload.stream_instance_id = pub.streamInstanceId;
          if (normUid !== null) payload.subject_uid = normUid;
          if (normSess !== null) payload.subject_session = normSess;
          if (normRoute !== null) payload.subject_route = normRoute;
          // Optional non-authoritative display tag only; server never matches or persists by listener_id.
          const displayLid = normalizeNonEmptyString(listenerId);
          if (displayLid !== null) payload.listener_id = displayLid;
          stagedPayloads.push(payload);
          return true;
        };

        const matched = [];
        if (typeof target === 'string' && target) {
          // Codex H8: String revocation accepts ONLY a canonical server `subjectKey`
          // (`JSON.stringify([subject_uid, subject_session, subject_route])` as returned by
          // `getLiveSoundListeners()`). Client-chosen `listener_id` aliases and usernames
          // are strictly rejected so alias eviction/collision can never revoke the wrong subject.
          const parsedKey = parseCanonicalSubjectKey(target);
          if (!parsedKey) {
            throw new Error(
              `Refusing non-authoritative listener alias "${target}"; pass an authoritative subject object ({ subject_uid, subject_session, subject_route }) or canonical subjectKey.`,
            );
          }
          for (const info of trackedEntries()) {
            if (info.subjectKey === target) matched.push(info);
          }
          for (const info of matched) {
            stageAuthoritative({
              subjectUid: info.subjectUid,
              subjectSession: info.subjectSession,
              subjectRoute: info.subjectRoute,
              listenerId: info.listenerId,
              user: info.user,
            });
          }
          if (stagedPayloads.length === 0) {
            throw new Error(
              `No active tracked authoritative listener matched subjectKey "${target}"; refusing untracked revocation.`,
            );
          }
        } else if (typeof target === 'number' && Number.isSafeInteger(target) && target >= 0) {
          if (target === FALLBACK_GUEST_UID) {
            throw new Error(
              'Cannot revoke shared fallback guest UID (65534) without subject_session or subject_route.',
            );
          }
          for (const info of trackedEntries()) {
            if (info.subjectUid === target) matched.push(info);
          }
          for (const info of matched) {
            stageAuthoritative({
              subjectUid: info.subjectUid,
              subjectSession: info.subjectSession,
              subjectRoute: info.subjectRoute,
              listenerId: info.listenerId,
              user: info.user,
            });
          }
          if (stagedPayloads.length === 0) {
            stageAuthoritative({ subjectUid: target });
          }
        } else if (target && typeof target === 'object' && !Array.isArray(target)) {
          const tLid = normalizeNonEmptyString(target.listenerId ?? target.listener_id);
          const tUser = normalizeNonEmptyString(target.user);
          const rawKeyFromObj = target.subjectKey ?? target.subject_key;
          const keyFromObj = typeof rawKeyFromObj === 'string'
            ? parseCanonicalSubjectKey(rawKeyFromObj)
            : null;
          if (rawKeyFromObj !== undefined && rawKeyFromObj !== null) {
            if (!keyFromObj) {
              throw new Error('Invalid canonical subjectKey in revocation target.');
            }
            const keyMatched = trackedEntries().some(info => info.subjectKey === rawKeyFromObj);
            if (!keyMatched) {
              throw new Error(
                `No active tracked authoritative listener matched subjectKey "${rawKeyFromObj}"; refusing untracked revocation.`,
              );
            }
          }
          const rawUid = target.subjectUid ?? target.subject_uid;
          const rawSess = target.subjectSession ?? target.subject_session;
          const rawRoute = target.subjectRoute ?? target.subject_route;
          if (rawUid !== undefined && rawUid !== null && normalizeSubjectUid(rawUid) === null) {
            throw new Error('Invalid subject_uid in revocation target.');
          }
          if (rawSess !== undefined && rawSess !== null && normalizeSubjectSession(rawSess) === null) {
            throw new Error('Invalid subject_session format (expected 48 lowercase hex chars).');
          }
          if (rawRoute !== undefined && rawRoute !== null && normalizeSubjectRoute(rawRoute) === null) {
            throw new Error('Invalid subject_route format (expected 32 lowercase hex chars).');
          }
          const tUid = normalizeSubjectUid(rawUid) ?? keyFromObj?.subjectUid ?? null;
          const tSess = normalizeSubjectSession(rawSess) ?? keyFromObj?.subjectSession ?? null;
          const tRoute = normalizeSubjectRoute(rawRoute) ?? keyFromObj?.subjectRoute ?? null;
          const hasExplicitAuth = hasAuthoritativeSubject({
            subjectUid: tUid,
            subjectSession: tSess,
            subjectRoute: tRoute,
          });
          if (hasExplicitAuth) {
            // Match strictly on authoritative server-stamped fields; never on client-chosen `listener_id`.
            for (const info of trackedEntries()) {
              if (
                (tUid !== null && tUid !== FALLBACK_GUEST_UID && info.subjectUid === tUid)
                || (tSess !== null && info.subjectSession === tSess)
                || (tRoute !== null && info.subjectRoute === tRoute)
              ) {
                matched.push(info);
              }
            }
            for (const info of matched) {
              stageAuthoritative({
                subjectUid: info.subjectUid,
                subjectSession: info.subjectSession,
                subjectRoute: info.subjectRoute,
                listenerId: info.listenerId,
                user: info.user,
              });
            }
            const needsExtraExplicit = matched.length === 0
              || (tUid !== null && tUid !== FALLBACK_GUEST_UID && !stagedUids.has(tUid))
              || (tSess !== null && !stagedSessions.has(tSess))
              || (tRoute !== null && !stagedRoutes.has(tRoute));
            if (needsExtraExplicit) {
              stageAuthoritative({
                subjectUid: tUid,
                subjectSession: tSess,
                subjectRoute: tRoute,
                listenerId: tLid,
                user: tUser,
              });
            }
          }
          if (stagedPayloads.length === 0) {
            throw new Error(
              'Cannot revoke listener without an authoritative subject identifier (subject_uid, subject_session, subject_route, or subjectKey).',
            );
          }
        } else {
          throw new Error(
            'Invalid revocation target; expected authoritative subject { subject_uid, subject_session, subject_route }.',
          );
        }

        for (const uid of stagedUids) pub.revokedUids.add(uid);
        for (const sess of stagedSessions) pub.revokedSessions.add(sess);
        for (const route of stagedRoutes) pub.revokedRoutes.add(route);
        for (const user of stagedUsers) pub.revokedUsers.add(user);

        // Purge all granted & pending entries belonging to any newly revoked authoritative subject.
        for (const map of [pub.grantedListeners, pub.pendingListeners]) {
          for (const [subjectKey, info] of [...map.entries()]) {
            if (isReqRevoked(pub, {
              reqUser: info.user,
              subjectUid: info.subjectUid,
              subjectSession: info.subjectSession,
              subjectRoute: info.subjectRoute,
            })) {
              map.delete(subjectKey);
            }
          }
        }
        return pub.rekey(cleanReason, { revokePayloads: stagedPayloads });
      },
      destroy() {
        if (!pub.active) return;
        pub.active = false;
        publishedStreams.delete(pub.streamId);
        clearPublisherLeaseTimer(pub);
        if (pub.rekeyRetryTimer != null) {
          clearTimeout(pub.rekeyRetryTimer);
          pub.rekeyRetryTimer = null;
        }
        const endErr = new Error('Published SFrame stream ended.');
        failPendingRekeyAcks(pub, endErr);
        failPendingRevokeAcks(pub, endErr);
        pub.rekeySentAtByEpoch.clear();
        pub.pendingRevokes.length = 0;
        try { pub.baseKey?.fill(0); } catch {}
        if (pub.dsaSeedOwned && pub.dsaSeed) {
          try { pub.dsaSeed.fill(0); } catch {}
        }
        pub.dsaSeed = null;
        pub.grantedListeners.clear();
        pub.pendingListeners.clear();
        pub.sframe?.terminate();
        if (!wantsSocket()) stopSocket();
      },
    };
    return pub;
  }

  async function handleIncomingKeyReq(msg) {
    const pub = findPublisherForEvent(msg);
    if (!pub || !pub.active || pub.superseded) return;
    if (
      pub.streamInstanceId !== null
      && msg.stream_instance_id !== undefined
      && msg.stream_instance_id !== null
      && msg.stream_instance_id !== pub.streamInstanceId
    ) {
      return;
    }
    // Fail closed: never distribute a key grant while unreconciled, lease-expired, disconnected, or paused for rekey.
    if (shouldPausePublisher(pub)) return;
    const listenerId = typeof msg.listener_id === 'string' ? msg.listener_id : '';
    const subjectRoute = typeof msg.subject_route === 'string' && msg.subject_route
      ? msg.subject_route
      : (typeof msg.route_id === 'string' ? msg.route_id : '');
    if (!listenerId || !subjectRoute) return;
    const reqUser = typeof msg.requester_user === 'string' && msg.requester_user ? msg.requester_user : null;
    const subjectUid = normalizeSubjectUid(msg.subject_uid ?? msg.requester_uid);
    const subjectSession = normalizeNonEmptyString(msg.subject_session);
    const subjectInfo = { reqUser, subjectUid, subjectSession, subjectRoute };
    if (!hasAuthoritativeSubject(subjectInfo)) {
      return;
    }
    if (isReqRevoked(pub, subjectInfo)) {
      return;
    }
    if (msg.is_guest === true && !pub.allowGuests) {
      return;
    }
    if (msg.is_guest !== true && pub.requireEnrolledKey && msg.key_binding !== 'enrolled') {
      return;
    }
    let listenerEk;
    let reqNonce;
    try {
      listenerEk = decodeBase64UrlStrict(msg.ml_kem_1024_pk_b64, 'ml_kem_1024_pk_b64');
      reqNonce = decodeBase64UrlStrict(msg.req_nonce_b64, 'req_nonce_b64');
    } catch {
      return;
    }
    const subjectKey = canonicalSubjectKey(subjectInfo);
    // NEVER silently evict an active granted subject when listener capacity is reached: fail closed!
    if (!pub.grantedListeners.has(subjectKey) && pub.grantedListeners.size >= maxTrackedListeners) {
      emitSFrameError({
        streamId: pub.streamId,
        device: pub.device,
        surfaceId: pub.surfaceId,
        reason: 'listener_capacity_exceeded',
        error: new Error(
          `Maximum tracked SFrame listener subjects (${maxTrackedListeners}) reached for ${pub.streamId}; refusing new grant without evicting active listeners.`,
        ),
      });
      return;
    }
    // Track in-flight pending subjects separately from granted subjects so pending churn never evicts granted entries.
    let pendingEntry = pub.pendingListeners.get(subjectKey);
    if (!pendingEntry) {
      while (pub.pendingListeners.size >= MAX_PENDING_LISTENERS) {
        const oldestPending = pub.pendingListeners.keys().next().value;
        if (oldestPending === undefined) break;
        pub.pendingListeners.delete(oldestPending);
      }
      pendingEntry = {
        subjectKey,
        listenerId,
        listenerIds: new Set(),
        routeId: subjectRoute,
        subjectUid,
        subjectSession,
        subjectRoute,
        uid: subjectUid,
        user: reqUser,
        isGuest: Boolean(msg.is_guest),
        keyBinding: msg.key_binding ?? 'unknown',
        inflight: 0,
      };
      pub.pendingListeners.set(subjectKey, pendingEntry);
    }
    pendingEntry.listenerId = listenerId;
    recordListenerDisplayTag(pendingEntry.listenerIds, listenerId);
    pendingEntry.inflight += 1;

    // Snapshot current epoch key atomically before awaiting crypto work; zero slice in finally.
    const baseKeySnap = pub.baseKey.slice();
    const epochSnap = pub.epoch;
    const kidSnap = pub.kid;
    try {
      const grant = await createSFrameKeyGrant({
        pqc: pub.pqc,
        publisherSeed: pub.dsaSeed,
        signTranscript: pub.signTranscript,
        streamId: pub.streamId,
        listenerId,
        epoch: epochSnap,
        kid: kidSnap,
        listenerEk,
        reqNonce,
        baseKey: baseKeySnap,
      });
      if (!pub.active || pub.superseded || shouldPausePublisher(pub)) return;
      if (pub.epoch !== epochSnap || epochSnap < pub.requiredKeyEpoch) return;
      if (isReqRevoked(pub, subjectInfo)) {
        return;
      }
      let existing = pub.grantedListeners.get(subjectKey);
      if (!existing) {
        if (pub.grantedListeners.size >= maxTrackedListeners) {
          emitSFrameError({
            streamId: pub.streamId,
            device: pub.device,
            surfaceId: pub.surfaceId,
            reason: 'listener_capacity_exceeded',
            error: new Error(
              `Maximum tracked SFrame listener subjects (${maxTrackedListeners}) reached for ${pub.streamId}; refusing new grant without evicting active listeners.`,
            ),
          });
          return;
        }
        existing = {
          subjectKey,
          listenerId,
          listenerIds: new Set(),
          routeId: subjectRoute,
          subjectUid,
          subjectSession,
          subjectRoute,
          uid: subjectUid,
          user: reqUser,
          isGuest: Boolean(msg.is_guest),
          keyBinding: msg.key_binding ?? 'unknown',
          grantedEpoch: epochSnap,
        };
        pub.grantedListeners.set(subjectKey, existing);
      } else {
        existing.listenerId = listenerId;
        existing.user = reqUser ?? existing.user;
        existing.keyBinding = msg.key_binding ?? existing.keyBinding;
        existing.grantedEpoch = Math.max(existing.grantedEpoch, epochSnap);
      }
      recordListenerDisplayTag(existing.listenerIds, listenerId);
      const outGrant = { ...grant, route_id: subjectRoute };
      if (pub.streamInstanceId) outGrant.stream_instance_id = pub.streamInstanceId;
      sendWs(outGrant);
    } catch {
      // Fail closed on malformed/invalid listener encapsulation key.
    } finally {
      baseKeySnap.fill(0);
      const curPending = pub.pendingListeners.get(subjectKey);
      if (curPending) {
        curPending.inflight -= 1;
        if (curPending.inflight <= 0) {
          pub.pendingListeners.delete(subjectKey);
        }
      }
    }
  }

  function scheduleListenerKeyReq(st, attempt = 0, { minEpoch = null, supersedeOlder = false } = {}) {
    if (!st || listeningStreams.get(st.mapKey) !== st) return;
    if (!st.sframeStreamId || !st.kemEk || !st.pinnedPublisherPk) return;
    if (st.keyRetryTimer != null) {
      clearTimeout(st.keyRetryTimer);
      st.keyRetryTimer = null;
    }
    if (typeof minEpoch === 'number' && Number.isSafeInteger(minEpoch) && minEpoch > st.minAcceptedEpoch) {
      st.minAcceptedEpoch = minEpoch;
      for (const [k, entry] of [...st.pendingRequests.entries()]) {
        if (entry.minEpoch < st.minAcceptedEpoch) {
          st.pendingRequests.delete(k);
        }
      }
    }
    if (supersedeOlder) {
      st.pendingRequests.clear();
    }
    // Always mint a fresh random `req_nonce` per request/retry (never reuse across retries!).
    const nonce = crypto.getRandomValues(new Uint8Array(32));
    const nonceB64 = encodeBase64Url(nonce);
    while (st.pendingRequests.size >= MAX_PENDING_KEY_REQUESTS) {
      const oldestKey = st.pendingRequests.keys().next().value;
      if (oldestKey === undefined) break;
      st.pendingRequests.delete(oldestKey);
    }
    const requestSeq = ++st.nextRequestSeq;
    st.pendingRequests.set(nonceB64, {
      nonce,
      minEpoch: st.minAcceptedEpoch,
      requestSeq,
    });
    const reqMsg = {
      type: 'sframe_key_req',
      stream_id: st.sframeStreamId,
      listener_id: st.listenerId,
      ml_kem_1024_pk_b64: encodeBase64Url(st.kemEk),
      req_nonce_b64: nonceB64,
    };
    ensureSocket(true);
    sendWs(reqMsg);
    if (attempt < SFRAME_KEY_RETRY_MS.length) {
      st.keyRetryTimer = setTimeout(() => {
        if (listeningStreams.get(st.mapKey) === st && st.pendingRequests.size > 0) {
          scheduleListenerKeyReq(st, attempt + 1);
        }
      }, SFRAME_KEY_RETRY_MS[attempt]);
    }
  }

  function handleIncomingKeyGrant(msg) {
    const st = findListenerBySFrame(msg.stream_id, msg.listener_id);
    if (!st || listeningStreams.get(st.mapKey) !== st) return Promise.resolve();
    const nonceB64 = typeof msg.req_nonce_b64 === 'string' ? msg.req_nonce_b64 : '';
    if (!nonceB64 || !st.pendingRequests.has(nonceB64)) return Promise.resolve();
    if (!st.pinnedPublisherPk || !st.pqc || !st.sframe) return Promise.resolve();
    if (typeof msg.key_epoch !== 'number' || !Number.isSafeInteger(msg.key_epoch) || msg.key_epoch < 0) {
      return Promise.resolve();
    }
    // Serialize grant verification and installation FIFO per stream.
    const run = st.grantQueue.then(async () => {
      if (listeningStreams.get(st.mapKey) !== st) return;
      const pending = st.pendingRequests.get(nonceB64);
      if (!pending || !st.pinnedPublisherPk || !st.pqc || !st.sframe) return;
      if (
        msg.key_epoch < pending.minEpoch
        || msg.key_epoch < st.minAcceptedEpoch
        || (st.currentEpoch !== null && msg.key_epoch < st.currentEpoch)
      ) {
        // Reject superseded epoch / downgrade grant.
        return;
      }
      let unwrapped = null;
      try {
        // Verifies publisher ML-DSA-87 signature against pinned pk BEFORE ML-KEM-1024 decaps!
        unwrapped = await openSFrameKeyGrant({
          pqc: st.pqc,
          grant: msg,
          pinnedPublisherPk: st.pinnedPublisherPk,
          expectedStreamId: st.sframeStreamId,
          expectedListenerId: st.listenerId,
          expectedReqNonce: pending.nonce,
          listenerDkSeed: st.kemDkSeed,
          decapsulate: st.kemDecapsulate,
          listenerEk: st.kemEk,
        });
        if (listeningStreams.get(st.mapKey) !== st) return;
        // Re-verify this exact nonce is still active and not superseded after async unwrap!
        if (st.pendingRequests.get(nonceB64) !== pending) return;
        if (
          unwrapped.epoch < pending.minEpoch
          || unwrapped.epoch < st.minAcceptedEpoch
          || (st.currentEpoch !== null && unwrapped.epoch < st.currentEpoch)
        ) {
          return;
        }
        // Delete strictly the exact matched nonce (and prune only superseded older nonces/epochs).
        st.pendingRequests.delete(nonceB64);
        st.minAcceptedEpoch = Math.max(st.minAcceptedEpoch, unwrapped.epoch);
        for (const [k, entry] of [...st.pendingRequests.entries()]) {
          if (
            entry.minEpoch < unwrapped.epoch
            || (entry.minEpoch === unwrapped.epoch && entry.requestSeq < pending.requestSeq)
          ) {
            st.pendingRequests.delete(k);
          }
        }
        const hasNewerEpochReq = [...st.pendingRequests.values()].some(e => e.minEpoch > unwrapped.epoch);
        if (!hasNewerEpochReq && st.keyRetryTimer != null) {
          clearTimeout(st.keyRetryTimer);
          st.keyRetryTimer = null;
        }
        const isRekey = st.currentEpoch !== null && unwrapped.epoch > st.currentEpoch;
        await st.sframe.setKey({
          baseKey: unwrapped.baseKey,
          kid: unwrapped.kid,
          epoch: unwrapped.epoch,
          retainPrevious: isRekey ? 1 : 0,
        });
        if (listeningStreams.get(st.mapKey) !== st) return;
        st.currentEpoch = st.currentEpoch === null
          ? unwrapped.epoch
          : Math.max(st.currentEpoch, unwrapped.epoch);
        if (isRekey) {
          if (st.evictTimer != null) clearTimeout(st.evictTimer);
          const keepEpoch = unwrapped.epoch;
          st.evictTimer = setTimeout(() => {
            if (listeningStreams.get(st.mapKey) === st) {
              void st.sframe?.evictBeforeEpoch(keepEpoch).catch(() => {});
            }
          }, SFRAME_OLD_KEY_GRACE_MS);
        }
      } catch {
        // Drop forged/invalid/duplicate grant cleanly without deleting unrelated pending nonces.
      } finally {
        unwrapped?.baseKey?.fill(0);
      }
    });
    st.grantQueue = run.catch(() => {});
    return run;
  }

  async function publishLiveSound(name, microphone, { acl = null, allowGuests = true, requireEnrolledKey = false } = {}) {
    assertRtpScriptTransformSupported();
    const pc = new RTCPeerConnection({ iceServers: ICE, bundlePolicy: 'max-bundle' });
    let endFd = null;
    let device = null;
    let version = null;
    let pub = null;
    const end = async () => {
      try { pc.close(); } catch {}
      if (pub) {
        const p = pub;
        pub = null;
        p.destroy();
      }
      if (endFd) {
        const fn = endFd;
        endFd = null;
        await fn();
      }
    };
    try {
      const defaultName = (await window.os?.cloudStatus?.().catch(() => null))?.cloud_user ?? (await call('getcreds')).user;
      device = `/dev/snd/${name ?? defaultName}`;
      const streamId = `${device}#${randomHex(8)}`;
      pub = await createPublisherState({ device, streamId, allowGuests, requireEnrolledKey });
      const transceiver = pc.addTransceiver(microphone.getAudioTracks()[0], { direction: 'sendonly' });
      disableAudioRedOnTransceiver(transceiver, 'sender');
      // Install RFC 9605 SFrame encrypt transform synchronously BEFORE createOffer / first frame.
      pub.sframe.installTransform(transceiver.sender);
      const rawOffer = await pc.createOffer();
      const cleanOfferSdp = stripAudioRedFromSdp(rawOffer.sdp);
      await pc.setLocalDescription({ type: 'offer', sdp: cleanOfferSdp });
      const offer = {
        sdp: pc.localDescription.sdp,
        mid: transceiver.mid,
        sframe: pub.meta(),
      };
      answered((await sys([{ mknod: { path: device, mode: 0o666, rdev: 'snd' } }]))[0]);
      if (acl) {
        const why = await runSetfacl(device, acl);
        if (why) {
          await sys([{ unlink: { path: device } }]).catch(() => {});
          throw new Error(why.replace(/^setfacl:/, 'stream -m:'));
        }
      }
      const { fd } = await call('open', { path: device, flags: O_WRONLY });
      endFd = keptServerFd(fd);
      const ans = await call('ioctl', { fd, request: SND_PUBLISH, arg: offer });
      device = ans.device ?? device;
      const serverInstanceId = validStreamInstanceId(ans.stream_instance_id)
        ? ans.stream_instance_id
        : null;
      if (!serverInstanceId) {
        throw new Error('SND_PUBLISH response missing valid 32-hex stream_instance_id.');
      }
      pub.device = device;
      pub.streamInstanceId = serverInstanceId;
      pub.publishedOnServer = true;
      if (typeof ans.sframe?.key_epoch === 'number' && Number.isSafeInteger(ans.sframe.key_epoch)) {
        pub.confirmedEpoch = ans.sframe.key_epoch;
      }
      if (typeof ans.sframe?.required_key_epoch === 'number' && Number.isSafeInteger(ans.sframe.required_key_epoch)) {
        pub.requiredKeyEpoch = Math.max(pub.requiredKeyEpoch, ans.sframe.required_key_epoch);
      }
      version = ans.version ?? null;
      publishedStreams.set(pub.streamId, pub);
      ensureSocket(true);
      if (ws?.readyState !== WebSocket.OPEN) {
        pub.awaitingSync = true;
        pub.leaseExpired = true;
        await syncPublisherPause(pub, { force: true });
      } else {
        pub.awaitingSync = false;
        renewPublisherLease(pub);
        await syncPublisherPause(pub);
        const seq = issueControlSeq('sframe_sync_req', pub);
        sendWs({ type: 'sframe_sync_req', seq });
        if (pub.epoch < pub.requiredKeyEpoch || pub.confirmedEpoch < pub.requiredKeyEpoch) {
          void reconcilePublisherEpoch(pub, 'initial_sync');
        }
      }
      const cleanAnswerSdp = stripAudioRedFromSdp(ans.sdp);
      await pc.setRemoteDescription({ type: 'answer', sdp: cleanAnswerSdp });
      await waitConnected(pc);
      return {
        device,
        streamId: pub.streamId,
        streamInstanceId: pub.streamInstanceId,
        version,
        sframe: pub.meta(),
        rekey: reason => pub.rekey(reason),
        revokeListener: (who, reason) => pub.revokeListener(who, reason),
        getListeners: () => pub.listListeners(),
        getStats: () => pub.sframe.getStats(),
        end,
      };
    } catch (error) {
      await end();
      throw error;
    }
  }

  function sendWs(payloadObj) {
    if (ws?.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(payloadObj));
    } else {
      if (payloadObj.present?.path) {
        for (let i = outbox.length - 1; i >= 0; i--) {
          if (outbox[i].present?.path === payloadObj.present.path || outbox[i].where === payloadObj.present.path) {
            outbox.splice(i, 1);
          }
        }
      }
      outbox.push(payloadObj);
    }
  }

  function syncFollows() {
    const devices = allFollowedDevices();
    if (devices.length > 0) {
      ensureSocket();
      sendWs({ follow: devices });
    } else if (ws?.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ follow: [] }));
    }
  }

  function stopSocket() {
    clearTimeout(wsReconnectTimer);
    wsReconnectTimer = null;
    const old = ws;
    ws = null;
    wsRetry = 0;
    pauseAllPublishersForDisconnect('socket_stopped');
    try { old?.close(); } catch {}
  }

  function ensureSocket(force = false) {
    if (!force && !wantsSocket()) return;
    if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) return;
    openSocket(force);
  }

  function openSocket(force = false) {
    if (!force && !wantsSocket()) return;
    clearTimeout(wsReconnectTimer);
    wsReconnectTimer = null;
    controlSeqSentAt.clear();
    if (ws && publishedStreams.size > 0) {
      pauseAllPublishersForDisconnect('socket_reopening');
    }
    try { ws?.close(); } catch {}
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const socket = ws = new WebSocket(`${proto}://${location.host}/api/events`);
    if (socket.readyState !== WebSocket.OPEN && publishedStreams.size > 0) {
      pauseAllPublishersForDisconnect('socket_connecting');
    }
    let ping = null;
    socket.onopen = () => {
      if (ws !== socket) return;
      const reconnected = wsRetry > 0;
      if (reconnected) onChanged?.();
      wsRetry = 0;
      clearInterval(ping);
      ping = setInterval(() => {
        if (socket.readyState === WebSocket.OPEN) {
          socket.send(JSON.stringify({ type: 'ping', seq: issueControlSeq('ping') }));
        }
      }, heartbeatIntervalMs);
      const devices = allFollowedDevices();
      if (devices.length > 0) {
        socket.send(JSON.stringify({ follow: devices }));
      }
      flushPendingRevokes(socket);
      for (const msg of outbox.splice(0)) {
        socket.send(JSON.stringify(msg));
      }
      if (publishedStreams.size > 0) {
        if (reconnected) {
          for (const pub of publishedStreams.values()) {
            pub.awaitingSync = true;
            pub.leaseExpired = true;
            clearPublisherLeaseTimer(pub);
            void syncPublisherPause(pub);
          }
        }
        // Request authoritative `sframe_sync` carrying every published stream's
        // `stream_instance_id` and `required_key_epoch`.
        socket.send(JSON.stringify({ type: 'sframe_sync_req', seq: issueControlSeq('sframe_sync_req') }));
      }
      if (reconnected) {
        for (const st of listeningStreams.values()) {
          if (st.pendingRequests.size > 0 || st.currentEpoch === null) {
            scheduleListenerKeyReq(st, 0);
          }
        }
        const raw = JSON.stringify({ reconnected: true });
        for (const sid of subscribedSurfaces) {
          sendSessionEvent(sid, raw);
        }
      }
    };
    socket.onmessage = event => {
      if (ws !== socket) return;
      let msg;
      try { msg = JSON.parse(event.data); } catch { return; }
      if (msg.session === 'ended') {
        onSessionEnded?.();
        return;
      }
      if (msg.signal) {
        window.dispatchEvent(new CustomEvent('os:signal', { detail: msg.signal }));
        return;
      }
      if (Array.isArray(msg.inotify)) {
        window.dispatchEvent(new CustomEvent('os:inotify', { detail: msg.inotify }));
        clearTimeout(inotifyTimer);
        inotifyTimer = setTimeout(() => window.dispatchEvent(new CustomEvent('os-remote')), 250);
        return;
      }
      // RFC 9605 SFrame authenticated key distribution & post-revocation rekey events.
      if (msg.type === 'sframe_key_req') {
        void handleIncomingKeyReq(msg);
        return;
      }
      if (msg.type === 'sframe_key_grant') {
        void handleIncomingKeyGrant(msg);
        return;
      }
      if (msg.type === 'pong') {
        // Reconcile authoritative `sframe_epochs` attached to every periodic heartbeat `pong`.
        // Bare/missing `sframe_epochs` intentionally do NOT renew publisher leases (fail closed).
        if (Array.isArray(msg.sframe_epochs)) {
          reconcilePublisherFromServerEntries(msg.sframe_epochs, 'pong', msg.seq);
        }
        return;
      }
      if (msg.type === 'sframe_sync') {
        const streams = Array.isArray(msg.streams) ? msg.streams : [];
        reconcilePublisherFromServerEntries(streams, 'sframe_sync', msg.seq);
        return;
      }
      if (msg.type === 'sframe_rekey_ack') {
        const pub = findPublisherForEvent(msg);
        if (pub?.active) {
          resolveRekeyAck(pub, msg);
        }
        return;
      }
      if (msg.type === 'sframe_revoke_ack') {
        const pub = findPublisherForEvent(msg);
        if (pub?.active) {
          const msgInst = validStreamInstanceId(msg.stream_instance_id) ? msg.stream_instance_id : null;
          if (pub.streamInstanceId !== null && msgInst !== null && msgInst !== pub.streamInstanceId) {
            markPublisherSuperseded(
              pub,
              'stream_instance_replaced',
              `Server sframe_revoke_ack carried mismatched stream_instance_id (${msgInst} !== ${pub.streamInstanceId}) for ${pub.device}; keeping older publisher permanently paused.`,
            );
            return;
          }
          if (typeof msg.required_key_epoch === 'number' && Number.isSafeInteger(msg.required_key_epoch) && msg.required_key_epoch >= 0) {
            pub.requiredKeyEpoch = Math.max(pub.requiredKeyEpoch, msg.required_key_epoch);
          }
          if (msg.ok !== true) {
            emitSFrameError({
              streamId: pub.streamId,
              device: pub.device,
              surfaceId: pub.surfaceId,
              reason: 'revoke_rejected',
              error: new Error(String(msg.error || 'Server rejected sframe_revoke.')),
            });
          }
          resolveRevokeAck(pub, msg);
          void syncPublisherPause(pub);
        }
        return;
      }
      if (msg.type === 'sframe_acl_changed') {
        const pub = findPublisherForEvent(msg);
        if (pub?.active) {
          if (pub.superseded) {
            void syncPublisherPause(pub, { force: true });
            return;
          }
          const msgInst = validStreamInstanceId(msg.stream_instance_id) ? msg.stream_instance_id : null;
          if (pub.streamInstanceId !== null && msgInst !== null && msgInst !== pub.streamInstanceId) {
            markPublisherSuperseded(
              pub,
              'stream_instance_replaced',
              `Server sframe_acl_changed carried mismatched stream_instance_id (${msgInst} !== ${pub.streamInstanceId}) for ${pub.device}; keeping older publisher permanently paused.`,
            );
            return;
          }
          const reqEpoch = typeof msg.required_key_epoch === 'number'
            && Number.isSafeInteger(msg.required_key_epoch)
            && msg.required_key_epoch >= 0
            ? msg.required_key_epoch
            : Math.max(pub.epoch, pub.requiredKeyEpoch) + 1;
          pub.requiredKeyEpoch = Math.max(pub.requiredKeyEpoch, reqEpoch);
          void syncPublisherPause(pub, { force: true });
          if (pub.streamInstanceId === null) {
            // Codex B2: Never adopt an unpinned `stream_instance_id` from an ACL event.
            pub.awaitingSync = true;
            pub.leaseExpired = true;
            void syncPublisherPause(pub, { force: true });
          } else {
            void reconcilePublisherEpoch(pub, 'acl_changed');
          }
        }
        return;
      }
      if (msg.type === 'sframe_rekey') {
        const st = findListenerBySFrame(msg.stream_id) ?? findListenerBySFrame(msg.device);
        if (
          st
          && typeof msg.key_epoch === 'number'
          && Number.isSafeInteger(msg.key_epoch)
          && (st.currentEpoch === null || msg.key_epoch > st.currentEpoch)
        ) {
          scheduleListenerKeyReq(st, 0, { minEpoch: msg.key_epoch, supersedeOlder: true });
        }
        return;
      }
      if (msg.type === 'sframe_revoked' || msg.type === 'sframe_key_denied') {
        const targets = [];
        for (const st of listeningStreams.values()) {
          const matchStream = (msg.stream_id && (st.sframeStreamId === msg.stream_id || st.device === msg.stream_id))
            || (msg.device && st.device === msg.device);
          if (!matchStream) continue;
          if (msg.type === 'sframe_key_denied' && msg.listener_id && st.listenerId !== msg.listener_id) {
            continue;
          }
          targets.push(st);
        }
        for (const st of targets) {
          const surfaceId = st.surfaceId;
          const mapKey = st.mapKey;
          void st.sframe?.clearKeys();
          stopStream(mapKey);
          if (surfaceId != null) {
            sendMediaEvent(surfaceId, {
              event: 'stream_state',
              stream_id: mapKey,
              state: 'failed',
            });
          }
        }
        return;
      }
      // Handle standalone `/dev/snd/*` end/replacement notifications.
      if (msg.device) {
        const { name, version, ended, replaced } = msg.device;
        if (ended && activeRecording?.device === name && (!version || activeRecording.version === version)) {
          activeRecording.controller.abort();
        }
        const st = listeningStreams.get(name);
        if (st?.standalone) {
          if (replaced) {
            void listenStandalone(name, 0).catch(() => stopStream(name));
          } else {
            stopStream(name);
          }
        }
      }
      if (msg.followed) {
        const { name, version, sframe: followedSFrame } = msg.followed;
        const st = listeningStreams.get(name);
        if (st) {
          const sameStream = Boolean(
            followedSFrame
            && st.sframeStreamId
            && followedSFrame.stream_id === st.sframeStreamId
            && followedSFrame.ml_dsa_87_pk_b64 === st.pinnedPublisherPkB64,
          );
          if (sameStream) {
            if (
              typeof followedSFrame.key_epoch === 'number'
              && Number.isSafeInteger(followedSFrame.key_epoch)
              && (st.currentEpoch === null || followedSFrame.key_epoch > st.currentEpoch)
            ) {
              scheduleListenerKeyReq(st, 0, { minEpoch: followedSFrame.key_epoch, supersedeOlder: true });
            }
          } else if (st.standalone && st.version && version && st.version !== version) {
            void listenStandalone(name, 0).catch(() => stopStream(name));
          }
        }
      }
      // Forward all presentation/sound/asking/granted/denied/device/followed messages to Preview.
      if (subscribedSurfaces.size > 0) {
        for (const sid of subscribedSurfaces) {
          sendSessionEvent(sid, event.data);
        }
      }
    };
    socket.onclose = () => {
      clearInterval(ping);
      if (ws === socket) {
        pauseAllPublishersForDisconnect('ws_closed');
        if (wantsSocket()) {
          wsReconnectTimer = setTimeout(() => openSocket(false), Math.min(30_000, 1000 * 2 ** wsRetry++));
        }
      }
    };
  }

  // `#listening` player UI on the main page (persists across Preview open/close).
  function updatePlayerUi() {
    const player = $('listening');
    if (!player) return;
    const main = [];
    const voices = [];
    for (const st of listeningStreams.values()) {
      if (st.isVoice) voices.push(st.label);
      else main.push(st.label);
    }
    const names = [...main, ...voices];
    player.hidden = names.length === 0;
    if (!names.length) {
      delete player.dataset.state;
    } else if (!player.dataset.state) {
      player.dataset.state = 'connecting';
    }
    const nameEl = $('listening-name');
    if (nameEl) nameEl.textContent = names.join(' · ');
  }

  function allAudioEls() {
    return [...listeningStreams.values()].map(st => st.audio).filter(Boolean);
  }

  function installPlayerButtons() {
    const playBtn = $('listening-play');
    const muteBtn = $('listening-mute');
    const stopBtn = $('listening-stop');
    if (playBtn) {
      playBtn.onclick = () => {
        Promise.all(allAudioEls().map(a => a.play())).then(() => {
          const player = $('listening');
          if (player) player.dataset.state = 'live';
        }, () => {});
      };
    }
    if (muteBtn) {
      muteBtn.onclick = () => {
        muted = !muted;
        for (const a of allAudioEls()) a.muted = muted;
        muteBtn.textContent = muted ? 'Unmute' : 'Mute';
      };
    }
    if (stopBtn) {
      stopBtn.onclick = () => {
        const entries = [...listeningStreams.entries()];
        for (const [streamId, st] of entries) {
          stopStream(streamId);
          if (st.surfaceId != null) {
            sendMediaEvent(st.surfaceId, {
              event: 'stream_state',
              stream_id: streamId,
              state: 'stopped_by_user',
            });
          }
        }
      };
    }
  }
  installPlayerButtons();

  function stopStream(streamId) {
    const st = listeningStreams.get(streamId);
    if (!st) return;
    listeningStreams.delete(streamId);
    if (st.retryTimer != null) clearTimeout(st.retryTimer);
    if (st.keyRetryTimer != null) clearTimeout(st.keyRetryTimer);
    if (st.evictTimer != null) clearTimeout(st.evictTimer);
    st.pendingRequests?.clear();
    if (st.kemSeedOwned && st.kemDkSeed) {
      try { st.kemDkSeed.fill(0); } catch {}
    }
    st.kemDkSeed = null;
    st.sframe?.terminate();
    try { st.pc?.close(); } catch {}
    if (st.audio) {
      st.audio.srcObject = null;
      st.audio.remove();
    }
    if (st.standalone) {
      standaloneFollowed.delete(streamId);
      syncFollows();
    }
    if (!wantsSocket()) stopSocket();
    updatePlayerUi();
  }

  function stopCapture(streamId) {
    const cap = captureStreams.get(streamId);
    if (!cap) return;
    captureStreams.delete(streamId);
    try { cap.pc?.close(); } catch {}
    cap.pub?.destroy();
    cap.mic?.getTracks().forEach(t => { try { t.stop(); } catch {} });
  }

  // Standalone `open /dev/snd/NAME` listener (no Preview window needed; validates ACL via server).
  async function listenStandalone(device, attempt = 0) {
    assertRtpScriptTransformSupported();
    stopStream(device);
    const audio = Object.assign(document.createElement('audio'), {
      id: 'listening-audio',
      autoplay: true,
      hidden: true,
      muted,
    });
    document.body.append(audio);
    const player = $('listening');
    const st = {
      mapKey: device,
      device,
      pc: null,
      audio,
      label: device,
      isVoice: false,
      surfaceId: null,
      standalone: true,
      version: null,
      retryTimer: null,
      keyRetryTimer: null,
      evictTimer: null,
      listenerId: `lst-${randomHex(8)}`,
      sframeStreamId: null,
      pinnedPublisherPk: null,
      pinnedPublisherPkB64: null,
      pqc: null,
      sframe: null,
      kemEk: null,
      kemDkSeed: null,
      kemDecapsulate: null,
      kemSeedOwned: false,
      pendingRequests: new Map(),
      nextRequestSeq: 0,
      minAcceptedEpoch: 0,
      grantQueue: Promise.resolve(),
      currentEpoch: null,
    };
    listeningStreams.set(device, st);
    if (player) player.dataset.state = 'connecting';
    updatePlayerUi();

    const pc = new RTCPeerConnection({ iceServers: ICE, bundlePolicy: 'max-bundle' });
    st.pc = pc;
    let fd = null;
    try {
      const opened = await call('open', { path: device, flags: O_RDONLY });
      fd = opened.fd;
      const offered = await call('ioctl', { fd, request: SND_LISTEN, arg: null });
      st.version = offered.version ?? null;
      const pinned = parsePinnedSFrameMeta(offered.sframe, device);
      st.sframeStreamId = pinned.streamId;
      st.pinnedPublisherPk = pinned.pkBytes;
      st.pinnedPublisherPkB64 = pinned.pkB64;
      st.minAcceptedEpoch = Math.max(pinned.keyEpoch, pinned.requiredKeyEpoch);

      const pqc = await pqcTunnelLoader();
      const kem = await resolveListenerKem(pqc);
      if (listeningStreams.get(device) !== st) {
        if (kem.owned && kem.dkSeed) kem.dkSeed.fill(0);
        pc.close();
        audio.remove();
        return;
      }
      st.pqc = pqc;
      st.kemEk = kem.ek;
      st.kemDkSeed = kem.dkSeed;
      st.kemDecapsulate = kem.decapsulate;
      st.kemSeedOwned = kem.owned;
      st.sframe = createSFrameWorkerHandle({
        role: 'decrypt',
        streamId: pinned.streamId,
        workerUrl: sframeWorkerUrl,
        workerFactory: sframeWorkerFactory,
      });

      const { ensureReceiverTransform, handleTrack } = createReceiverTransformGuard(st, err => {
        emitSFrameError({
          streamId: st.sframeStreamId,
          device,
          surfaceId: null,
          reason: 'receiver_transform_failed',
          error: err,
        });
        stopStream(device);
      });
      pc.ontrack = ev => {
        handleTrack(ev);
      };

      const cleanOfferSdp = stripAudioRedFromSdp(String(offered.sdp));
      await pc.setRemoteDescription({ type: 'offer', sdp: cleanOfferSdp });
      for (const transceiver of pc.getTransceivers()) {
        if (transceiver.receiver?.track?.kind === 'audio' || transceiver.sender?.track?.kind === 'audio' || !transceiver.receiver?.track) {
          disableAudioRedOnTransceiver(transceiver, 'receiver');
          ensureReceiverTransform(transceiver.receiver);
        }
      }
      const rawAnswer = await pc.createAnswer();
      const cleanAnswerSdp = stripAudioRedFromSdp(rawAnswer.sdp);
      await pc.setLocalDescription({ type: 'answer', sdp: cleanAnswerSdp });
      await call('ioctl', { fd, request: SND_ANSWER, arg: { session: offered.session, sdp: pc.localDescription.sdp } });
      await sys([{ close: { fd } }]).catch(() => {});
      fd = null;

      // Subscribe & start authenticated ML-KEM-1024/ML-DSA-87 SFrame key grant immediately.
      standaloneFollowed.add(device);
      syncFollows();
      scheduleListenerKeyReq(st, 0, { minEpoch: st.minAcceptedEpoch });

      await waitConnected(pc);
      if (listeningStreams.get(device) !== st) {
        pc.close();
        audio.remove();
        return;
      }
      if (player) player.dataset.state = 'live';
      pc.addEventListener('connectionstatechange', () => {
        if (pc.connectionState === 'failed' && listeningStreams.get(device) === st) {
          if (attempt < LISTEN_RETRY_MS.length) {
            if (player) player.dataset.state = 'connecting';
            st.retryTimer = setTimeout(() => {
              if (listeningStreams.get(device) === st) {
                void listenStandalone(device, attempt + 1).catch(() => stopStream(device));
              }
            }, LISTEN_RETRY_MS[attempt]);
          } else {
            stopStream(device);
          }
        }
      });
      try { await audio.play(); } catch {
        if (listeningStreams.get(device) === st && player) player.dataset.state = 'paused';
      }
    } catch (error) {
      if (fd != null) await sys([{ close: { fd } }]).catch(() => {});
      try { pc.close(); } catch {}
      if (listeningStreams.get(device) === st) {
        if (attempt > 0 && attempt < LISTEN_RETRY_MS.length && !(error.status >= 400 && error.status < 500)) {
          if (st.keyRetryTimer != null) {
            clearTimeout(st.keyRetryTimer);
            st.keyRetryTimer = null;
          }
          if (st.evictTimer != null) {
            clearTimeout(st.evictTimer);
            st.evictTimer = null;
          }
          st.pendingRequests?.clear();
          if (st.kemSeedOwned && st.kemDkSeed) {
            try { st.kemDkSeed.fill(0); } catch {}
          }
          st.kemDkSeed = null;
          st.sframe?.terminate();
          st.sframe = null;
          audio.remove();
          st.audio = null;
          st.retryTimer = setTimeout(() => {
            if (listeningStreams.get(device) === st) {
              void listenStandalone(device, attempt + 1).catch(() => stopStream(device));
            }
          }, LISTEN_RETRY_MS[attempt]);
          return;
        }
        stopStream(device);
      } else {
        audio.remove();
      }
      throw error;
    }
  }

  // Record + live sound (used by both `stream` CLI desktop-action and Preview bar `GoLive`).
  async function recordSound(path, name, acl, onProgress, surfaceId = null) {
    if (activeRecording) {
      throw new Error('This page is recording already; stop it with Ctrl+C in its tab');
    }
    const controller = new AbortController();
    const sinceMs = Date.now();
    const rec = activeRecording = {
      controller,
      surfaceId,
      device: null,
      version: null,
      recording: path,
      sinceMs,
      progress: '',
    };
    const emitLive = (active, note = null) => {
      if (surfaceId == null) return;
      sendMediaEvent(surfaceId, {
        event: 'live_sound_state',
        device: rec.device,
        version: rec.version,
        recording: rec.recording,
        since_ms: rec.sinceMs,
        progress: rec.progress,
        note,
        active,
      });
    };
    emitLive(true);
    const report = text => {
      rec.progress = text;
      emitLive(true);
      onProgress?.(text);
    };
    let microphone = null;
    let live = null;
    let liveNote = '';
    let speaking = Promise.resolve();
    try {
      try {
        microphone = await navigator.mediaDevices.getUserMedia({
          audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
        });
      } catch (error) {
        throw new Error('No microphone: ' + error.message);
      }
      if (!path) {
        live = await publishLiveSound(name, microphone, { acl });
        rec.device = live.device;
        rec.version = live.version;
        emitLive(true);
        const started = performance.now();
        const track = microphone.getAudioTracks()[0];
        const seconds = () => (performance.now() - started) / 1000;
        const say = () => report(`● live as ${live.device} · ${fmtClock(seconds())}`);
        const ticking = setInterval(say, 1000);
        say();
        try {
          await new Promise(resolve => {
            controller.signal.addEventListener('abort', resolve, { once: true });
            track.addEventListener('ended', resolve, { once: true });
          });
        } finally {
          clearInterval(ticking);
        }
        return {
          seconds: seconds(),
          device: live.device,
          note: track.readyState === 'ended' && !controller.signal.aborted ? ' · the microphone stopped' : '',
        };
      }
      const saved = await recordToCloudFile(path, microphone, {
        acl,
        signal: controller.signal,
        progress: text => report(text + liveNote),
        begun: () => {
          speaking = publishLiveSound(name, microphone, { acl }).then(
            sent => {
              live = sent;
              rec.device = sent.device;
              rec.version = sent.version;
              liveNote = ` · live as ${sent.device}`;
              emitLive(true);
            },
            error => {
              liveNote = ` · not live: ${error.message}`;
            },
          );
        },
      });
      await speaking;
      return {
        ...saved,
        device: live?.device ?? null,
        note: liveNote + (saved.stopped ? ` · ${saved.stopped}` : ''),
      };
    } finally {
      if (activeRecording === rec) activeRecording = null;
      microphone?.getTracks().forEach(t => { try { t.stop(); } catch {} });
      await speaking;
      await live?.end();
      onChanged?.();
    }
  }

  function stopRecording() {
    if (!activeRecording) return false;
    activeRecording.controller.abort();
    return true;
  }

  async function handleMediaControl(cmd) {
    const { surface_id: surfaceId, request_id: requestId, control: op } = cmd;
    const action = op?.action;
    if (!op || typeof action !== 'string') return;
    try {
      if (action === 'open_speaker') {
        const deckPath = String(op.path ?? '');
        const url = `/?speaker=${encodeURIComponent(deckPath)}`;
        if (speakerPopup && !speakerPopup.win.closed) {
          if (speakerPopup.path !== deckPath) {
            try {
              speakerPopup.win.location.href = url;
              speakerPopup.path = deckPath;
            } catch {
              sendMediaEvent(surfaceId, { event: 'speaker_opened', request_id: requestId, ok: false });
              return;
            }
          }
          try { speakerPopup.win.focus(); } catch {}
          sendMediaEvent(surfaceId, { event: 'speaker_opened', request_id: requestId, ok: true });
          return;
        }
        const opened = window.open(url, '_blank', 'popup,width=1280,height=800');
        speakerPopup = opened ? { win: opened, path: deckPath } : null;
        sendMediaEvent(surfaceId, { event: 'speaker_opened', request_id: requestId, ok: Boolean(opened) });
        return;
      }
      if (action === 'broadcast_present') {
        const at = [Number(op.column) || 0, Number(op.row) || 0];
        if (typeof op.path === 'string') {
          localPresented.set(op.path, at);
          if (op.path.startsWith('/mnt/cloud/')) {
            localPresented.set(op.path.slice('/mnt/cloud'.length), at);
          }
        }
        presentChannel?.postMessage({ path: op.path, at });
        return;
      }
      if (action === 'listen_sdp') {
        assertRtpScriptTransformSupported();
        const streamId = String(op.stream_id);
        const label = String(op.label || streamId);
        const isVoice = Boolean(op.is_voice);
        stopStream(streamId);
        const pinned = op.sframe
          ? parsePinnedSFrameMeta(op.sframe, streamId.startsWith('/dev/snd/') ? streamId : null)
          : streamId.startsWith('/dev/snd/')
            ? await readDeviceSFrameMeta(streamId)
            : (() => {
                throw new Error('listen_sdp requires pinned RFC 9605 SFrame 0x0005 metadata.');
              })();
        const pqc = await pqcTunnelLoader();
        const kem = await resolveListenerKem(pqc);
        let sframe = null;
        try {
          sframe = createSFrameWorkerHandle({
            role: 'decrypt',
            streamId: pinned.streamId,
            workerUrl: sframeWorkerUrl,
            workerFactory: sframeWorkerFactory,
          });
        } catch (err) {
          if (kem.owned && kem.dkSeed) kem.dkSeed.fill(0);
          throw err;
        }
        const audio = Object.assign(document.createElement('audio'), {
          ...(isVoice ? { className: 'voice-audio' } : { id: 'listening-audio' }),
          autoplay: true,
          hidden: true,
          muted,
        });
        document.body.append(audio);
        const pc = new RTCPeerConnection({ iceServers: ICE, bundlePolicy: 'max-bundle' });
        const st = {
          mapKey: streamId,
          device: streamId,
          pc,
          audio,
          label,
          isVoice,
          surfaceId,
          standalone: false,
          version: null,
          retryTimer: null,
          keyRetryTimer: null,
          evictTimer: null,
          listenerId: `lst-${randomHex(8)}`,
          sframeStreamId: pinned.streamId,
          pinnedPublisherPk: pinned.pkBytes,
          pinnedPublisherPkB64: pinned.pkB64,
          pqc,
          sframe,
          kemEk: kem.ek,
          kemDkSeed: kem.dkSeed,
          kemDecapsulate: kem.decapsulate,
          kemSeedOwned: kem.owned,
          pendingRequests: new Map(),
          nextRequestSeq: 0,
          minAcceptedEpoch: Math.max(pinned.keyEpoch, pinned.requiredKeyEpoch),
          grantQueue: Promise.resolve(),
          currentEpoch: null,
        };
        listeningStreams.set(streamId, st);
        const player = $('listening');
        if (player && (!player.dataset.state || !isVoice)) player.dataset.state = 'connecting';
        updatePlayerUi();
        try {
          const { ensureReceiverTransform, handleTrack } = createReceiverTransformGuard(st, err => {
            emitSFrameError({
              streamId: st.sframeStreamId,
              device: streamId,
              surfaceId,
              reason: 'receiver_transform_failed',
              error: err,
            });
            stopStream(streamId);
            sendMediaEvent(surfaceId, {
              event: 'stream_state',
              stream_id: streamId,
              state: 'failed',
            });
          });
          pc.ontrack = ev => {
            handleTrack(ev);
          };
          const cleanOfferSdp = stripAudioRedFromSdp(String(op.offer_sdp));
          await pc.setRemoteDescription({ type: 'offer', sdp: cleanOfferSdp });
          for (const transceiver of pc.getTransceivers()) {
            if (transceiver.receiver?.track?.kind === 'audio' || !transceiver.receiver?.track) {
              disableAudioRedOnTransceiver(transceiver, 'receiver');
              ensureReceiverTransform(transceiver.receiver);
            }
          }
          const rawAnswer = await pc.createAnswer();
          const cleanAnswerSdp = stripAudioRedFromSdp(rawAnswer.sdp);
          await pc.setLocalDescription({ type: 'answer', sdp: cleanAnswerSdp });
          scheduleListenerKeyReq(st, 0, { minEpoch: st.minAcceptedEpoch });
          sendMediaEvent(surfaceId, {
            event: 'sdp_answer',
            request_id: requestId,
            stream_id: streamId,
            sdp: pc.localDescription.sdp,
          });
        } catch (err) {
          stopStream(streamId);
          throw err;
        }
        void waitConnected(pc).then(async () => {
          if (listeningStreams.get(streamId) !== st) return;
          if (player) player.dataset.state = 'live';
          try { await audio.play(); } catch {
            if (listeningStreams.get(streamId) === st && player) player.dataset.state = 'paused';
          }
          pc.addEventListener('connectionstatechange', () => {
            if (pc.connectionState === 'failed' && listeningStreams.get(streamId) === st) {
              sendMediaEvent(surfaceId, { event: 'stream_state', stream_id: streamId, state: 'failed' });
            }
          });
        }, () => {
          if (listeningStreams.get(streamId) === st) {
            sendMediaEvent(surfaceId, { event: 'stream_state', stream_id: streamId, state: 'failed' });
          }
        });
        return;
      }
      if (action === 'stop_listen') {
        if (op.stream_id) {
          stopStream(op.stream_id);
        } else {
          for (const [sid, st] of [...listeningStreams.entries()]) {
            if (st.surfaceId === surfaceId) stopStream(sid);
          }
        }
        return;
      }
      if (action === 'capture_mic_offer') {
        assertRtpScriptTransformSupported();
        const streamId = String(op.stream_id);
        stopCapture(streamId);
        const mic = await navigator.mediaDevices.getUserMedia({
          audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
        });
        const pc = new RTCPeerConnection({ iceServers: ICE, bundlePolicy: 'max-bundle' });
        let pub = null;
        try {
          const sframeStreamId = streamId.startsWith('/dev/snd/') ? `${streamId}#${randomHex(8)}` : streamId;
          pub = await createPublisherState({ device: streamId, streamId: sframeStreamId, surfaceId });
          const transceiver = pc.addTransceiver(mic.getAudioTracks()[0], { direction: 'sendonly' });
          disableAudioRedOnTransceiver(transceiver, 'sender');
          pub.sframe.installTransform(transceiver.sender);
          const rawOffer = await pc.createOffer();
          const cleanOfferSdp = stripAudioRedFromSdp(rawOffer.sdp);
          await pc.setLocalDescription({ type: 'offer', sdp: cleanOfferSdp });
          publishedStreams.set(pub.streamId, pub);
          ensureSocket(true);
          // Keep outbound audio paused fail-closed until `capture_mic_answer` pins
          // the server-minted 32-hex `stream_instance_id` (Codex B2).
          pub.awaitingSync = true;
          pub.leaseExpired = true;
          await syncPublisherPause(pub, { force: true });
          captureStreams.set(streamId, { pc, mic, surfaceId, pub });
          mic.getAudioTracks()[0].addEventListener('ended', () => {
            if (captureStreams.has(streamId)) {
              stopCapture(streamId);
              sendMediaEvent(surfaceId, { event: 'stream_state', stream_id: streamId, state: 'mic_ended' });
            }
          }, { once: true });
          sendMediaEvent(surfaceId, {
            event: 'mic_offer',
            request_id: requestId,
            stream_id: streamId,
            sdp: pc.localDescription.sdp,
            mid: transceiver.mid ?? '0',
            sframe: pub.meta(),
          });
        } catch (err) {
          try { pc.close(); } catch {}
          pub?.destroy();
          mic.getTracks().forEach(t => { try { t.stop(); } catch {} });
          throw err;
        }
        return;
      }
      if (action === 'capture_mic_answer') {
        const streamId = String(op.stream_id);
        const cap = captureStreams.get(streamId);
        if (!cap) return;
        if (cap.pub) {
          if (!validStreamInstanceId(op.stream_instance_id)) {
            cap.pub.awaitingSync = true;
            cap.pub.leaseExpired = true;
            await syncPublisherPause(cap.pub, { force: true });
            throw new Error('capture_mic_answer missing valid 32-hex stream_instance_id.');
          }
          if (cap.pub.streamInstanceId !== null && cap.pub.streamInstanceId !== op.stream_instance_id) {
            markPublisherSuperseded(
              cap.pub,
              'stream_instance_replaced',
              `capture_mic_answer stream_instance_id mismatch for ${cap.pub.streamId}.`,
            );
            throw new Error('stream_instance_id mismatch in capture_mic_answer.');
          }
          cap.pub.streamInstanceId = op.stream_instance_id;
          cap.pub.publishedOnServer = true;
          if (ws?.readyState === WebSocket.OPEN) {
            const seq = issueControlSeq('sframe_sync_req', cap.pub);
            cap.pub.awaitingSync = false;
            renewPublisherLease(cap.pub);
            await syncPublisherPause(cap.pub);
            sendWs({ type: 'sframe_sync_req', seq });
          } else {
            cap.pub.awaitingSync = true;
            cap.pub.leaseExpired = true;
            await syncPublisherPause(cap.pub, { force: true });
          }
        }
        const cleanAnswerSdp = stripAudioRedFromSdp(String(op.answer_sdp));
        await cap.pc.setRemoteDescription({ type: 'answer', sdp: cleanAnswerSdp });
        await waitConnected(cap.pc);
        sendMediaEvent(surfaceId, { event: 'mic_connected', request_id: requestId, stream_id: streamId });
        return;
      }
      if (action === 'stop_capture') {
        stopCapture(String(op.stream_id));
        return;
      }
      if (action === 'go_live') {
        if (activeRecording) {
          stopRecording();
          return;
        }
        const deckPath = String(op.path ?? '');
        if (!deckPath.startsWith('/') || deckPath.includes('\0') || deckPath.split('/').includes('..')) {
          sendMediaEvent(surfaceId, {
            event: 'live_sound_state',
            device: null,
            version: null,
            recording: null,
            since_ms: 0,
            progress: '',
            note: 'Invalid path',
            active: false,
          });
          return;
        }
        const keep = Boolean(op.keep);
        const dest = keep ? recordingName(deckPath) : null;
        void recordSound(dest, null, null, null, surfaceId).then(
          saved => {
            sendMediaEvent(surfaceId, {
              event: 'live_sound_state',
              device: null,
              version: null,
              recording: null,
              since_ms: 0,
              progress: '',
              note: dest ? `Saved ${dest}` : (saved?.note || null),
              active: false,
            });
          },
          error => {
            sendMediaEvent(surfaceId, {
              event: 'live_sound_state',
              device: null,
              version: null,
              recording: null,
              since_ms: 0,
              progress: '',
              note: error?.message || String(error),
              active: false,
            });
          },
        );
        return;
      }
    } catch (error) {
      sendMediaEvent(surfaceId, {
        event: 'error',
        request_id: requestId,
        stream_id: op?.stream_id ?? null,
        detail: String(error?.message ?? error),
      });
    }
  }

  function handleSessionEventsCmd(cmd) {
    const { surface_id: surfaceId, control: op } = cmd;
    const action = op?.action;
    if (!op || typeof action !== 'string') return;
    if (action === 'subscribe') {
      subscribedSurfaces.add(surfaceId);
      return;
    }
    if (action === 'unsubscribe') {
      subscribedSurfaces.delete(surfaceId);
      surfaceFollowed.delete(surfaceId);
      syncFollows();
      return;
    }
    if (action === 'send' && typeof op.payload_json === 'string') {
      let parsed;
      try { parsed = JSON.parse(op.payload_json); } catch { return; }
      if (Array.isArray(parsed.follow)) {
        const list = parsed.follow.filter(x => typeof x === 'string' && x.length > 0);
        if (list.length) surfaceFollowed.set(surfaceId, list);
        else surfaceFollowed.delete(surfaceId);
        syncFollows();
        return;
      }
      if (typeof parsed.where === 'string' && parsed.where) {
        presentChannel?.postMessage({ ask_where: parsed.where });
      }
      // Only open/send `present` / `where` if we have a socket or are signed in to Cloud.
      if (cloudSignedIn || ws?.readyState === WebSocket.OPEN) {
        if (cloudSignedIn) ensureSocket();
        sendWs(parsed);
      }
    }
  }

  function cleanupSurface(surfaceId) {
    subscribedSurfaces.delete(surfaceId);
    surfaceFollowed.delete(surfaceId);
    for (const [sid, st] of [...listeningStreams.entries()]) {
      if (st.surfaceId === surfaceId) stopStream(sid);
    }
    for (const [sid, cap] of [...captureStreams.entries()]) {
      if (cap.surfaceId === surfaceId) stopCapture(sid);
    }
    if (activeRecording?.surfaceId === surfaceId) {
      stopRecording();
    }
    syncFollows();
  }

  function resetAll() {
    for (const sid of [...subscribedSurfaces]) cleanupSurface(sid);
    for (const sid of [...listeningStreams.keys()]) stopStream(sid);
    for (const sid of [...captureStreams.keys()]) stopCapture(sid);
    for (const pub of [...publishedStreams.values()]) pub.destroy();
    stopRecording();
  }

  function setCloudSignedIn(signedIn) {
    cloudSignedIn = Boolean(signedIn);
    if (cloudSignedIn) {
      openSocket(true);
    } else if (!wantsSocket()) {
      stopSocket();
    }
  }

  function reconnectIfCloudSignedIn() {
    if (cloudSignedIn) openSocket(true);
  }

  async function rekeyLiveSound(deviceOrStreamId, reason = 'manual') {
    const pub = findPublisher(deviceOrStreamId);
    if (!pub) throw new Error(`No active published sound matching ${String(deviceOrStreamId)}.`);
    return pub.rekey(reason);
  }

  async function revokeLiveSoundListener(deviceOrStreamId, listenerIdOrSubject, reason = 'listener_revoked') {
    const pub = findPublisher(deviceOrStreamId);
    if (!pub) throw new Error(`No active published sound matching ${String(deviceOrStreamId)}.`);
    return pub.revokeListener(listenerIdOrSubject, reason);
  }

  function getLiveSoundListeners(deviceOrStreamId) {
    const pub = findPublisher(deviceOrStreamId);
    if (!pub) return [];
    return pub.listListeners();
  }

  async function getSFrameStats(deviceOrStreamId = null) {
    if (deviceOrStreamId) {
      const pub = findPublisher(deviceOrStreamId);
      if (pub) return pub.sframe.getStats();
      const st = listeningStreams.get(deviceOrStreamId) ?? findListenerBySFrame(deviceOrStreamId);
      if (st?.sframe) return st.sframe.getStats();
      return null;
    }
    const out = { publishers: {}, listeners: {} };
    for (const [id, pub] of publishedStreams.entries()) {
      out.publishers[id] = await pub.sframe.getStats().catch(() => null);
    }
    for (const [id, st] of listeningStreams.entries()) {
      out.listeners[id] = st.sframe ? await st.sframe.getStats().catch(() => null) : null;
    }
    return out;
  }

  return {
    handleMediaControl,
    handleSessionEventsCmd,
    cleanupSurface,
    resetAll,
    setCloudSignedIn,
    reconnectIfCloudSignedIn,
    listenStandalone,
    recordSound,
    stopRecording,
    rekeyLiveSound,
    revokeLiveSoundListener,
    getLiveSoundListeners,
    getSFrameStats,
  };
}
