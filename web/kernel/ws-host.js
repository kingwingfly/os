// Browser host bridge for `/run/ws.sock` (`#122`).
//
// Lazily started on first WASI `connect("/run/ws.sock")` (ZERO network calls or polling at boot).
// Bridges `WsSocketReq::Http` -> same-origin `fetch("/api/ws/...")` and `WsSocketReq::Connect`
// -> same-origin `new WebSocket("/api/ws/...")` with bidirectional framed messaging
// (`[u8 tag][u32_be len][payload]`: 0x01=text, 0x02=binary, 0x03=close).

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: false });

const FRAME_MAX_BYTES = 256 * 1024;
const TAG_TEXT = 0x01;
const TAG_BINARY = 0x02;
const TAG_CLOSE = 0x03;

function bytesToB64(bytes) {
  let bin = '';
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin);
}

function b64ToBytes(b64) {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function encodeJsonFrame(obj) {
  const body = encoder.encode(JSON.stringify(obj));
  const frame = new Uint8Array(4 + body.length);
  new DataView(frame.buffer).setUint32(0, body.length, false);
  frame.set(body, 4);
  return frame;
}

function encodeWsFrame(tag, payload = new Uint8Array(0)) {
  const frame = new Uint8Array(5 + payload.length);
  frame[0] = tag;
  new DataView(frame.buffer).setUint32(1, payload.length, false);
  if (payload.length) frame.set(payload, 5);
  return frame;
}

function encodeClosePayload(code = 1000, reason = '') {
  const r = encoder.encode(String(reason || ''));
  const out = new Uint8Array(2 + r.length);
  new DataView(out.buffer).setUint16(0, Number(code) || 1000, false);
  if (r.length) out.set(r, 2);
  return out;
}

function validWsPath(path) {
  if (typeof path !== 'string') return false;
  if (path !== '/api/ws' && !path.startsWith('/api/ws/')) return false;
  if (path.length > 512 || path.includes('..')) return false;
  for (let i = 0; i < path.length; i++) {
    const c = path.charCodeAt(i);
    if (c <= 0x20 || c === 0x7f) return false;
  }
  return true;
}

function wsUrlFromOrigin(origin, pathAndQuery) {
  const base = origin.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
  return `${base}${pathAndQuery}`;
}

async function sendAllUnix(socketOp, sockId, bytes, isAborted) {
  let offset = 0;
  while (offset < bytes.length) {
    if (isAborted()) throw Object.assign(new Error('canceled'), { errno: 'ECANCELED' });
    const slice = bytes.subarray(offset, Math.min(bytes.length, offset + 16384));
    try {
      const res = await socketOp({ op: 'sendmsg', sockId, fds: [], data: bytesToB64(slice) });
      if (!res?.sent) throw Object.assign(new Error('peer closed'), { errno: 'EPIPE' });
      offset += res.sent;
    } catch (e) {
      if (e?.errno === 'EAGAIN') {
        await new Promise(r => setTimeout(r, 4));
        continue;
      }
      throw e;
    }
  }
}

let activeHost = null;
let activeHostPromise = null;

export function ensureWsHost({ kernel, socketOp }) {
  if (activeHost) return Promise.resolve(activeHost);
  if (activeHostPromise) return activeHostPromise;
  const p = startWsHost({ kernel, socketOp }).finally(() => {
    if (activeHostPromise === p) activeHostPromise = null;
  });
  activeHostPromise = p;
  return p;
}

async function startWsHost({ kernel, socketOp }) {
  const listenerId = await kernel.bind_ws_host_socket();
  let closed = false;
  const openSockets = new Set();

  const handleClient = async hostSockId => {
    let ws = null;
    let aborted = false;
    const isAborted = () => closed || aborted;

    const closeWs = (code = 1000, reason = '') => {
      if (ws) {
        const s = ws;
        ws = null;
        openSockets.delete(s);
        try { s.close(code, reason); } catch { /* ignore */ }
      }
    };

    try {
      try {
        kernel.authorize_ws_peer(hostSockId);
      } catch (e) {
        await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
          kind: 'error',
          errno: 'EACCES',
          message: String(e?.detail ?? e?.message ?? e ?? 'WebSocket access denied'),
        }), isAborted).catch(() => {});
        return;
      }

      // 1. Read one length-prefixed JSON `WsSocketReq`.
      const rxChunks = [];
      let rxBytes = 0;
      let expectedTotal = null;
      const deadline = Date.now() + 10_000;
      while (!isAborted() && Date.now() < deadline) {
        const msg = await socketOp({
          op: 'recvmsg',
          sockId: hostSockId,
          sabStream: true,
          bufLen: 8192,
          maxFds: 0,
        });
        if (msg?.wouldBlock) {
          await new Promise(r => setTimeout(r, 4));
          continue;
        }
        const chunk = typeof msg?.data === 'string'
          ? b64ToBytes(msg.data)
          : msg?.data instanceof Uint8Array ? msg.data : new Uint8Array(msg?.data ?? []);
        if (!chunk.length) return;
        rxChunks.push(chunk);
        rxBytes += chunk.length;
        if (rxBytes > FRAME_MAX_BYTES + 4) {
          await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
            kind: 'error', errno: 'E2BIG', message: 'ws request exceeds limit',
          }), isAborted).catch(() => {});
          return;
        }
        if (expectedTotal === null && rxBytes >= 4) {
          const hdr = new Uint8Array(4);
          let off = 0;
          for (const c of rxChunks) {
            const take = Math.min(4 - off, c.length);
            hdr.set(c.subarray(0, take), off);
            off += take;
            if (off >= 4) break;
          }
          const len = new DataView(hdr.buffer).getUint32(0, false);
          if (len === 0 || len > FRAME_MAX_BYTES) {
            await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
              kind: 'error', errno: 'EINVAL', message: 'invalid ws request length',
            }), isAborted).catch(() => {});
            return;
          }
          expectedTotal = 4 + len;
        }
        if (expectedTotal !== null && rxBytes >= expectedTotal) break;
      }

      if (expectedTotal === null || rxBytes < expectedTotal) return;
      const merged = new Uint8Array(rxBytes);
      let pos = 0;
      for (const c of rxChunks) { merged.set(c, pos); pos += c.length; }
      const reqJson = decoder.decode(merged.subarray(4, expectedTotal));
      let rxBuf = merged.subarray(expectedTotal);

      let req;
      try {
        req = JSON.parse(reqJson);
      } catch {
        await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
          kind: 'error', errno: 'EINVAL', message: 'invalid JSON request',
        }), isAborted).catch(() => {});
        return;
      }

      if (!validWsPath(req?.path)) {
        await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
          kind: 'error', errno: 'EINVAL', message: 'path must stay under /api/ws/',
        }), isAborted).catch(() => {});
        return;
      }

      const origin = typeof self !== 'undefined' && self.location ? self.location.origin : '';

      // 2a. One-shot HTTP REST call against `/api/ws/...`.
      if (req.op === 'http') {
        const method = String(req.method || 'GET').toUpperCase();
        if (!['GET', 'POST', 'PATCH', 'PUT', 'DELETE'].includes(method)) {
          await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
            kind: 'error', errno: 'EINVAL', message: `unsupported HTTP method ${method}`,
          }), isAborted).catch(() => {});
          return;
        }
        try {
          const hasBody = req.body !== undefined && req.body !== null && method !== 'GET' && method !== 'DELETE';
          const res = await fetch(`${origin}${req.path}`, {
            method,
            credentials: 'same-origin',
            headers: hasBody ? { 'Content-Type': 'application/json' } : undefined,
            body: hasBody ? JSON.stringify(req.body) : undefined,
          });
          const text = await res.text();
          let body;
          try {
            body = text ? JSON.parse(text) : {};
          } catch {
            body = { raw: text };
          }
          await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
            kind: 'http_reply',
            status: res.status,
            body,
          }), isAborted).catch(() => {});
        } catch (e) {
          await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
            kind: 'error',
            errno: 'ENOTCONN',
            message: String(e?.message ?? e ?? 'network error'),
          }), isAborted).catch(() => {});
        }
        return;
      }

      // 2b. Full-duplex framed WebSocket stream against `/api/ws/...`.
      if (req.op !== 'connect') {
        await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
          kind: 'error', errno: 'EINVAL', message: `unknown ws op '${req?.op ?? ''}'`,
        }), isAborted).catch(() => {});
        return;
      }

      const wsUrl = wsUrlFromOrigin(origin, req.path);
      ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      openSockets.add(ws);

      const wsQueue = [];
      let wsOpen = false;
      let wsClosed = false;
      let wsCloseCode = 1000;
      let wsCloseReason = '';
      let wakeWs = null;
      const notifyWs = () => { if (wakeWs) { const fn = wakeWs; wakeWs = null; fn(); } };

      ws.addEventListener('open', () => {
        wsOpen = true;
        notifyWs();
      });
      ws.addEventListener('message', ev => {
        wsQueue.push(ev.data);
        notifyWs();
      });
      ws.addEventListener('close', ev => {
        wsCloseCode = ev?.code || 1000;
        wsCloseReason = ev?.reason || '';
        wsClosed = true;
        notifyWs();
      });
      ws.addEventListener('error', () => {
        wsCloseCode = 1006;
        wsCloseReason = 'websocket error';
        wsClosed = true;
        notifyWs();
      });

      const connectDeadline = Date.now() + 12_000;
      while (!wsOpen && !wsClosed && !isAborted() && Date.now() < connectDeadline) {
        await new Promise(r => {
          const t = setTimeout(() => { wakeWs = null; r(); }, 10);
          wakeWs = () => { clearTimeout(t); r(); };
        });
      }

      if (!wsOpen) {
        await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({
          kind: 'error',
          errno: wsClosed ? 'ECONNREFUSED' : 'ETIMEDOUT',
          message: wsCloseReason || 'WebSocket connection failed',
        }), isAborted).catch(() => {});
        return;
      }

      await sendAllUnix(socketOp, hostSockId, encodeJsonFrame({ kind: 'connected' }), isAborted);

      let unixClosed = false;
      const wsToUnix = (async () => {
        while (!isAborted() && !unixClosed) {
          while (wsQueue.length > 0) {
            const item = wsQueue.shift();
            if (typeof item === 'string') {
              const payload = encoder.encode(item);
              if (payload.length <= FRAME_MAX_BYTES) {
                await sendAllUnix(socketOp, hostSockId, encodeWsFrame(TAG_TEXT, payload), isAborted);
              }
            } else {
              const raw = item instanceof ArrayBuffer ? new Uint8Array(item) : new Uint8Array(item);
              if (raw.length <= FRAME_MAX_BYTES) {
                await sendAllUnix(socketOp, hostSockId, encodeWsFrame(TAG_BINARY, raw), isAborted);
              }
            }
          }
          if (wsClosed) {
            await sendAllUnix(
              socketOp,
              hostSockId,
              encodeWsFrame(TAG_CLOSE, encodeClosePayload(wsCloseCode, wsCloseReason)),
              () => closed,
            ).catch(() => {});
            aborted = true;
            return;
          }
          await new Promise(r => {
            const t = setTimeout(() => { wakeWs = null; r(); }, 20);
            wakeWs = () => { clearTimeout(t); r(); };
          });
        }
      })();

      const unixToWs = (async () => {
        while (!isAborted() && !wsClosed) {
          while (rxBuf.length >= 5) {
            const tag = rxBuf[0];
            const len = new DataView(rxBuf.buffer, rxBuf.byteOffset + 1, 4).getUint32(0, false);
            if (len > FRAME_MAX_BYTES) {
              aborted = true;
              return;
            }
            if (rxBuf.length < 5 + len) break;
            const payload = rxBuf.subarray(5, 5 + len);
            rxBuf = rxBuf.subarray(5 + len);
            if (tag === TAG_TEXT) {
              if (ws && ws.readyState === WebSocket.OPEN) {
                ws.send(decoder.decode(payload));
              }
            } else if (tag === TAG_BINARY) {
              if (ws && ws.readyState === WebSocket.OPEN) {
                ws.send(payload.slice());
              }
            } else if (tag === TAG_CLOSE) {
              const code = payload.length >= 2
                ? new DataView(payload.buffer, payload.byteOffset, 2).getUint16(0, false)
                : 1000;
              const reason = payload.length > 2 ? decoder.decode(payload.subarray(2)) : '';
              closeWs(code, reason);
              aborted = true;
              return;
            }
          }
          const msg = await socketOp({
            op: 'recvmsg',
            sockId: hostSockId,
            sabStream: true,
            bufLen: 16384,
            maxFds: 0,
          });
          if (msg?.wouldBlock) {
            await new Promise(r => setTimeout(r, 4));
            continue;
          }
          const part = typeof msg?.data === 'string' ? b64ToBytes(msg.data) : new Uint8Array(0);
          if (!part.length) {
            unixClosed = true;
            closeWs(1000, 'client closed');
            return;
          }
          const combined = new Uint8Array(rxBuf.length + part.length);
          combined.set(rxBuf);
          combined.set(part, rxBuf.length);
          rxBuf = combined;
        }
      })();

      await Promise.allSettled([wsToUnix, unixToWs]);
    } catch {
      /* peer closed or timed out */
    } finally {
      aborted = true;
      closeWs();
      await socketOp({ op: 'close', sockId: hostSockId }).catch(() => {});
    }
  };

  const pollLoop = (async () => {
    while (!closed) {
      try {
        const res = await socketOp({ op: 'accept', sockId: listenerId });
        if (closed) break;
        if (res?.wouldBlock) {
          await new Promise(r => setTimeout(r, 15));
          continue;
        }
        if (res?.sockId != null) {
          void handleClient(res.sockId);
        }
      } catch {
        if (closed) break;
        await new Promise(r => setTimeout(r, 50));
      }
    }
  })();

  activeHost = {
    listenerId,
    async stop() {
      closed = true;
      for (const s of [...openSockets]) {
        try { s.close(1001, 'host reset'); } catch { /* ignore */ }
      }
      openSockets.clear();
      await socketOp({ op: 'close', sockId: listenerId }).catch(() => {});
      await pollLoop.catch(() => {});
      if (activeHost?.listenerId === listenerId) activeHost = null;
    },
  };
  return activeHost;
}

export async function resetWsHost() {
  if (activeHostPromise) {
    try { await activeHostPromise; } catch { /* ignore */ }
  }
  if (!activeHost) return;
  const host = activeHost;
  activeHost = null;
  await host.stop();
}
