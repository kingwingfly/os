// The relay authenticates OS accounts and relays opaque Pure-PQC `pqc-tunnel`
// ciphertext frames plus WebRTC signaling. It NEVER receives, stores, hashes,
// or verifies export passwords (those are authenticated end-to-end INSIDE the
// established, server-authenticated `pqc-tunnel` via mutual HMAC-SHA-384
// PSK_PROOF/PSK_ACK over an Argon2id PSK derived from public `export_salt`;
// `ServerHello` carries zero password-derived bits).
// Publishing never targets a device and never creates a receiver's mount.
const json = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
const bad = (errno, message = errno) => Object.assign(new Error(message), { errno });
const hex = bytes => [...new Uint8Array(bytes)].map(n => n.toString(16).padStart(2, '0')).join('');
const base64url = bytes => {
  let bin = '';
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < view.length; i++) bin += String.fromCharCode(view[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const secret = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const randomSessionNonce = () => base64url(crypto.getRandomValues(new Uint8Array(32)));
// Canonical unpadded base64url encoding of exactly 32 random bytes (trailing 2 padding bits zero).
const isCanonical32ByteB64Url = value => typeof value === 'string' && /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value);
const isKeyIdHex = value => typeof value === 'string' && /^[0-9a-f]{96}$/.test(value);
const endpointId = (role, who) => `${role}:${who.id}:${typeof who.principal_id === 'string' ? who.principal_id : ''}`;
const digest = async text => hex(await crypto.subtle.digest('SHA-384', new TextEncoder().encode(text)));
const id = value => typeof value === 'string' && /^[a-f0-9-]{36}$/.test(value);
const sameOwner = (a, b) => a.id === b.id && a.principal_id === b.principal_id;
export const MAX_RELAY_FRAME_BYTES = 384 * 1024;
export const MAX_SIGNAL_BYTES = 32768;
const equalHex = (a, b, len) => typeof a === 'string' && typeof b === 'string' && a.length === len && b.length === len
  && /^[0-9a-f]+$/.test(a) && /^[0-9a-f]+$/.test(b)
  && crypto.subtle.timingSafeEqual(new TextEncoder().encode(a), new TextEncoder().encode(b));
const equalSha384Hex = (a, b) => equalHex(a, b, 96);
const credDeadlineMs = who => Number.isSafeInteger(who?.expires_at) ? who.expires_at * 1000 : Infinity;
const credHandle = who => (typeof who?.ns === 'string' && typeof who?.cred_hash === 'string' && typeof who?.instance_id === 'string')
  ? { ns: who.ns, cred_hash: who.cred_hash, instance_id: who.instance_id } : null;
const REVALIDATE_INTERVAL_MS = 2000;
const SAFE_CLOSE_ERRNOS = new Set(['EACCES', 'EAGAIN', 'EPERM', 'ESTALE']);
async function body(request) {
  if (request.method !== 'POST') throw bad('EINVAL');
  const reader = request.body?.getReader(); let text = '', size = 0; const decoder = new TextDecoder();
  if (reader) for (;;) { const { value, done } = await reader.read(); if (done) break; size += value.length; if (size > 16384) { await reader.cancel(); throw bad('E2BIG'); } text += decoder.decode(value, { stream: true }); }
  const value = JSON.parse(text + decoder.decode()); if (!value || Array.isArray(value) || typeof value !== 'object') throw bad('EINVAL'); return value;
}
export async function mountRoute(request, env) {
  const url = new URL(request.url);
  if (request.headers.get('Origin') !== url.origin) return json({ errno: 'EACCES' }, 403);
  const [action, exportId, session, ...extra] = url.pathname.slice('/api/mounts/'.length).split('/');
  const account = ['publish', 'list'].includes(action) && !exportId;
  const socket = action === 'listen' || action === 'channel';
  if (extra.length || !account && !(id(exportId) && (['channel', 'admit'].includes(action) ? id(session)
    : ['listen', 'connect', 'revoke'].includes(action) && !session))) return json({ errno: 'ENOSYS' }, 404);
  const headers = new Headers(request.headers);
  headers.delete('X-OS-Mount-Identity');
  headers.delete('Cookie');
  let name = 'export:' + exportId;
  if (!socket) {
    const token = headers.get('X-Process-Token'), instance = headers.get('X-OS-Instance');
    if (!token || !instance || request.method !== 'POST') return json({ errno: 'EACCES' }, 403);
    const authority = env.AUTHORITY.get(env.AUTHORITY.idFromName('filesystem'));
    const auth = await authority.fetch(new Request('https://authority/internal/relay-identity', {
      method: 'POST', headers: { 'X-Process-Token': token, 'X-OS-Instance': instance, Cookie: request.headers.get('Cookie') ?? '' },
    }));
    const identity = auth.ok && await auth.json();
    if (!Number.isSafeInteger(identity?.uid) || !identity.ns?.startsWith('session.') || !/^[0-9a-f]{64}$/.test(identity.principal_id) || typeof identity.read_only !== 'boolean' || identity.read_only && !['list', 'connect'].includes(action)) return json({ errno: 'EACCES' }, 403);
    if (identity.expires_at !== undefined && (!Number.isSafeInteger(identity.expires_at) || identity.expires_at * 1000 <= Date.now())) return json({ errno: 'EACCES' }, 403);
    if (identity.cred_hash !== undefined && !/^[A-Za-z0-9_-]{64}$/.test(identity.cred_hash)) return json({ errno: 'EACCES' }, 403);
    const forwarded = { id: identity.uid, principal_id: identity.principal_id, read_only: identity.read_only };
    if (identity.cred_hash && identity.instance_id) {
      forwarded.ns = identity.ns;
      forwarded.cred_hash = identity.cred_hash;
      forwarded.instance_id = identity.instance_id;
    }
    if (Number.isSafeInteger(identity.expires_at)) forwarded.expires_at = identity.expires_at;
    headers.set('X-OS-Mount-Identity', JSON.stringify(forwarded));
    if (account) name = `account:${identity.uid}:${identity.principal_id}`;
  }
  headers.delete('X-Process-Token');
  headers.delete('X-OS-Instance');
  return env.MOUNTS.get(env.MOUNTS.idFromName(name)).fetch(new Request(request, { headers }));
}
export class MountRelay {
  constructor(state, env) { this.state = state; this.env = env; this.sessions = new Map(); this.tickets = new Map(); this.serial = Promise.resolve(); this.lastCheck = 0; }
  relay(id) { return this.env.MOUNTS.get(this.env.MOUNTS.idFromName('export:' + id)); }
  async checkRevocations(items) {
    const handles = items.map(credHandle).filter(Boolean);
    if (!handles.length || !this.env?.AUTHORITY) return new Set();
    const authority = this.env.AUTHORITY.get(this.env.AUTHORITY.idFromName('filesystem'));
    const resp = await authority.fetch(new Request('https://authority/internal/relay-check', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ items: handles }),
    }));
    if (!resp.ok) return new Set(handles.map(h => h.cred_hash));
    const data = await resp.json();
    return new Set(Array.isArray(data?.revoked) ? data.revoked : []);
  }
  async revalidateSession(grant, sessionId, force = false) {
    const state = this.sessions.get(sessionId);
    if (!state) return false;
    const now = Date.now();
    if (now >= state.expires || now >= grant.expires || now >= credDeadlineMs(grant.owner) || now >= credDeadlineMs(state.peer)) {
      this.closeSession(sessionId, 'ESTALE');
      return false;
    }
    if (state.revalidating) return await state.revalidating;
    if (!force && now - (state.lastCheck ?? 0) < REVALIDATE_INTERVAL_MS) return true;
    const check = (async () => {
      try {
        const revoked = await this.checkRevocations([grant.owner, state.peer]);
        if (this.sessions.get(sessionId) !== state) return false;
        const after = Date.now();
        if (after >= state.expires || after >= grant.expires || after >= credDeadlineMs(grant.owner) || after >= credDeadlineMs(state.peer)) {
          this.closeSession(sessionId, 'ESTALE');
          return false;
        }
        if (grant.owner?.cred_hash && revoked.has(grant.owner.cred_hash)) {
          await this.finish('EACCES');
          return false;
        }
        if (state.peer?.cred_hash && revoked.has(state.peer.cred_hash)) {
          this.closeSession(sessionId, 'EACCES');
          return false;
        }
        state.lastCheck = after;
        return true;
      } catch {
        this.closeSession(sessionId, 'EIO');
        return false;
      } finally {
        if (state.revalidating === check) state.revalidating = null;
      }
    })();
    state.revalidating = check;
    return await check;
  }
  async scheduleNextAlarm(grant) {
    let next = Math.min(grant.expires, credDeadlineMs(grant.owner));
    for (const s of this.sessions.values()) next = Math.min(next, s.expires);
    if (Number.isFinite(next)) await this.state.storage.setAlarm(Math.max(next, Date.now() + 100));
  }
  async fetch(request) {
    const work = this.serial.then(() => this.route(request)); this.serial = work.catch(() => {});
    try { return await work; } catch (error) { return json({ errno: error.errno ?? 'EIO', error: error.message ?? 'mount request failed' }, error.errno === 'ENOENT' ? 404 : 403); }
  }
  async route(request) {
    const url = new URL(request.url);
    if (url.pathname === '/internal/status') {
      const grant = await this.state.storage.get('export'); return json({ active: grant?.version === 3 && !grant.closed && grant.expires > Date.now() && credDeadlineMs(grant.owner) > Date.now() });
    }
    if (url.pathname === '/internal/configure') {
      const asked = await request.json();
      if (Object.hasOwn(asked, 'password') || Object.hasOwn(asked, 'verifier')) throw bad('EINVAL', 'relay must never store export passwords');
      if (asked.exporter_key_id !== undefined && !isKeyIdHex(asked.exporter_key_id)) throw bad('EINVAL', 'exporter_key_id must be 96 lowercase hex chars');
      const stored = await this.state.storage.get('export');
      if (stored && (stored.id !== asked.id || stored.op !== asked.op || !sameOwner(stored.owner, asked.owner))) throw bad('EEXIST');
      const grant = stored ?? asked;
      grant.expires = Math.min(grant.expires, credDeadlineMs(grant.owner));
      if (grant.closed || grant.expires <= Date.now()) throw bad('ESTALE');
      if (!stored) await this.state.storage.put('export', grant);
      await this.scheduleNextAlarm(grant);
      const ticket = await this.ticket('listen', grant.owner.id, undefined, grant.expires); return json({ ticket });
    }
    const identity = JSON.parse(request.headers.get('X-OS-Mount-Identity') ?? 'null');
    const [action, exportId, sessionId] = url.pathname.slice('/api/mounts/'.length).split('/');
    if (!['listen', 'channel'].includes(action) && !Number.isSafeInteger(identity?.id)) throw bad('EACCES');
    if (action === 'publish' || action === 'list') {
      const args = await body(request), exports = await this.state.storage.get('exports-v3') ?? {};
      // Persist the intent before contacting the export DO. A later list or publish
      // completes an interrupted configure with exactly the same operation and owner.
      const configure = async (key, entry) => {
        if (!sameOwner(identity, entry.grant.owner)) throw bad('EACCES');
        const response = await this.relay(key).fetch(new Request('https://mount/internal/configure', {
          method: 'POST', body: JSON.stringify({ ...entry.grant, op: entry.op }),
        }));
        if (!response.ok) throw bad((await response.json()).errno ?? 'EIO');
        const { ticket } = await response.json();
        exports[key] = { grant: entry.grant, op: entry.op };
        await this.state.storage.put('exports-v3', exports);
        return ticket;
      };
      for (const [key, entry] of Object.entries(exports)) {
        if (!sameOwner(identity, entry.grant.owner)) continue;
        if (entry.pending && entry.grant.expires > Date.now()) {
          try { await configure(key, entry); } catch { continue; }
        }
        try {
          const status = await this.relay(key).fetch('https://mount/internal/status');
          if (status.status === 200 && (await status.json()).active === false) delete exports[key];
        } catch { /* Keep the entry for the next authoritative status check. */ }
      }
      await this.state.storage.put('exports-v3', exports);
      if (action === 'list') {
        return json({ uid: identity.id, exports: Object.values(exports).filter(e => !e.pending && sameOwner(identity, e.grant.owner)).map(e => e.grant) });
      }
      if (Object.hasOwn(args, 'password')) throw bad('EINVAL', 'export passwords must never be sent to the relay');
      if (typeof args.name !== 'string' || !args.name || args.name.length > 80 || !Number.isInteger(args.seconds) || args.seconds < 1 || args.seconds > 3600 || typeof args.write !== 'boolean' || typeof args.execute !== 'boolean') throw bad('EINVAL');
      if (args.password_protected !== undefined && typeof args.password_protected !== 'boolean') throw bad('EINVAL');
      const passwordProtected = args.password_protected === true;
      let exportSalt = null;
      if (passwordProtected) {
        if (!isCanonical32ByteB64Url(args.export_salt)) throw bad('EINVAL', 'password-protected export requires a 32-byte base64url export_salt');
        exportSalt = args.export_salt;
      } else if (args.export_salt !== undefined && args.export_salt !== null) {
        throw bad('EINVAL');
      }
      let exporterKeyId = null;
      if (args.exporter_key_id !== undefined && args.exporter_key_id !== null) {
        if (!isKeyIdHex(args.exporter_key_id)) throw bad('EINVAL', 'exporter_key_id must be 96 lowercase hex chars');
        exporterKeyId = args.exporter_key_id;
      }
      if (args.id !== undefined && !id(args.id)) throw bad('EINVAL');
      const key = args.id ?? args.op_id ?? crypto.randomUUID();
      if (!id(key)) throw bad('EINVAL');
      if (exports[key]) {
        const entry = exports[key];
        const ticket = await configure(key, entry);
        return json({ ...entry.grant, ticket, uid: identity.id });
      }
      if (Object.keys(exports).length >= 32) throw bad('ENOSPC');
      const transports = args.transports ?? ['p2p', 'relay'];
      if (!Array.isArray(transports) || transports.some(t => !['ipc', 'p2p', 'relay'].includes(t))) throw bad('EINVAL');
      const expires = Math.min(Date.now() + args.seconds * 1000, credDeadlineMs(identity));
      if (expires <= Date.now()) throw bad('ESTALE');
      const grant = {
        version: 3, transports, id: key, owner: identity, name: args.name,
        write: args.write, execute: args.execute, expires,
        password_protected: passwordProtected,
        ...(exportSalt ? { export_salt: exportSalt } : {}),
        ...(exporterKeyId ? { exporter_key_id: exporterKeyId } : {}),
      };
      const entry = { grant, pending: true, op: crypto.randomUUID() };
      exports[key] = entry;
      await this.state.storage.put('exports-v3', exports);
      const ticket = await configure(key, entry);
      return json({ ...grant, ticket, uid: identity.id });
    }
    const grant = await this.state.storage.get('export');
    if (grant?.version !== 3 || grant.id !== exportId) throw bad('ESTALE');
    if (action === 'revoke') {
      const { reason = 'EACCES' } = await body(request);
      if (!sameOwner(identity, grant.owner)) throw bad('EACCES');
      if (!['EACCES', 'ESTALE', 'ENOTCONN'].includes(reason)) throw bad('EINVAL');
      await this.finish(reason); return json({ uid: identity.id, revoked: true });
    }
    if (grant.closed || grant.expires <= Date.now() || credDeadlineMs(grant.owner) <= Date.now()) throw bad('ESTALE');
    if (action === 'connect') {
      const args = await body(request);
      if (Object.hasOwn(args, 'password')) throw bad('EINVAL', 'export passwords must never be sent to the relay');
      if (!this.listener) throw bad('ENODEV', 'the publishing host is offline');
      if (this.sessions.size >= 16) throw bad('EBUSY');
      if (typeof args.write !== 'boolean' || typeof args.execute !== 'boolean') throw bad('EINVAL');
      const ownerRevoked = await this.checkRevocations([grant.owner]);
      if (grant.owner?.cred_hash && ownerRevoked.has(grant.owner.cred_hash)) {
        await this.finish('EACCES');
        throw bad('EACCES');
      }
      if (identity.read_only && args.write) throw bad('EACCES');
      if (grant.password === true || grant.verifier != null) throw bad('ESTALE');
      const passwordProtected = grant.password_protected === true;
      const exportSalt = passwordProtected ? grant.export_salt : null;
      if (passwordProtected && !isCanonical32ByteB64Url(exportSalt)) throw bad('ESTALE');
      const transport = args.transport ?? 'relay';
      if (!['p2p', 'relay'].includes(transport) || !(grant.transports ?? ['p2p', 'relay']).includes(transport)) throw bad('EPROTONOSUPPORT');
      const sessionExpires = Math.min(grant.expires, credDeadlineMs(grant.owner), credDeadlineMs(identity));
      if (sessionExpires <= Date.now()) throw bad('ESTALE');
      const session = crypto.randomUUID(), admission = secret();
      const relaySessionNonce = randomSessionNonce();
      const exporterId = endpointId('exporter', grant.owner);
      const mounterId = endpointId('mounter', identity);
      const peer_identity = { uid: identity.id, gid: identity.id, groups: [] };
      // For BOTH ACL-only and password-protected exports, the exporter MUST NOT redeem
      // `/admit` or execute any filesystem RPC until `ClientFinished` verifies in constant
      // time, peer identity is authenticated (out-of-band ML-DSA-87 pin or explicit SAS
      // confirmation), and (when password-protected) in-tunnel PSK_PROOF verifies.
      // `exporter_key_id` is intentionally NOT returned on `/connect` as a trust anchor;
      // mounters obtain the exporter's pin out-of-band in the share address/descriptor.
      const value = {
        sockets: new Map(),
        peer: identity,
        expires: sessionExpires,
        lastCheck: Date.now(),
        relay_session_nonce: relaySessionNonce,
        exporter_id: exporterId,
        mounter_id: mounterId,
        password_protected: passwordProtected,
        export_salt: exportSalt,
        admission: await digest(admission),
        claim: {
          export_id: grant.id,
          session,
          transport,
          publisher_account: grant.owner.id,
          peer_identity,
          password_auth: passwordProtected,
          expires_at: sessionExpires,
          rule: { writable: args.write, execute: args.execute },
        },
      };
      this.sessions.set(session, value); value.timer = setTimeout(() => this.closeSession(session, 'ETIMEDOUT'), 15000);
      await this.scheduleNextAlarm(grant);
      const ownerTicket = await this.ticket('owner', grant.owner.id, session, sessionExpires), targetTicket = await this.ticket('target', identity.id, session, sessionExpires);
      const pqcMeta = {
        relay_session_nonce: relaySessionNonce,
        exporter_id: exporterId,
        mounter_id: mounterId,
        password_protected: passwordProtected,
        ...(exportSalt ? { export_salt: exportSalt } : {}),
      };
      this.listener.send(JSON.stringify({
        type: 'client', session, transport, expires: sessionExpires,
        ticket: ownerTicket, admission, peer_identity, identity,
        write: args.write, execute: args.execute, ...pqcMeta,
      }));
      return json({
        id: grant.id, name: grant.name, expires: sessionExpires, transport, session,
        ticket: targetTicket, write: args.write, execute: args.execute, uid: identity.id,
        ...pqcMeta,
      });
    }
    if (action === 'admit') {
      const args = await body(request), state = this.sessions.get(sessionId);
      if (!sameOwner(identity, grant.owner) || !state?.admission || typeof args.ticket !== 'string'
        || !equalSha384Hex(await digest(args.ticket), state.admission)) throw bad('EACCES');
      if (!(await this.revalidateSession(grant, sessionId, true))) throw bad('EACCES');
      delete state.admission;
      return json(state.claim);
    }
    if (!['listen', 'channel'].includes(action) || request.method !== 'GET' || request.headers.get('Upgrade')?.toLowerCase() !== 'websocket') throw bad('EINVAL');
    const hash = await digest(url.searchParams.get('ticket') ?? ''), ticket = this.tickets.get(hash); this.tickets.delete(hash);
    if (!ticket || ticket.expires <= Date.now() || (action === 'listen' ? ticket.role !== 'listen' : (!['owner', 'target'].includes(ticket.role) || ticket.session !== sessionId))) throw bad('EACCES');
    if (action === 'listen') {
      const revoked = await this.checkRevocations([grant.owner]);
      if (grant.owner?.cred_hash && revoked.has(grant.owner.cred_hash)) {
        await this.finish('EACCES');
        throw bad('EACCES');
      }
      return this.listen(grant);
    }
    if (!ticket.closed && !(await this.revalidateSession(grant, sessionId, true))) throw bad('EACCES');
    return this.socket(grant, sessionId, ticket.role, ticket.closed);
  }
  async ticket(role, uid, session, maxExpires = Infinity) {
    for (const [key, ticket] of this.tickets) if (ticket.expires <= Date.now()) this.tickets.delete(key);
    if (this.tickets.size >= 64) throw bad('EAGAIN');
    const expires = Math.min(Date.now() + 30000, maxExpires);
    if (expires <= Date.now()) throw bad('ESTALE');
    const value = secret(); this.tickets.set(await digest(value), { role, uid, session, expires }); return value;
  }
  listen(grant) {
    if (this.listener) throw bad('EBUSY');
    const [client, server] = Object.values(new WebSocketPair()); server.accept(); this.listener = server;
    server.addEventListener('message', event => {
      try {
        if (Date.now() >= Math.min(grant.expires, credDeadlineMs(grant.owner))) { void this.finish('ESTALE'); return; }
        if (typeof event.data !== 'string' || event.data.length > 1024) throw bad('E2BIG');
        const message = JSON.parse(event.data);
        if (message.type !== 'reject' || !id(message.session)) throw bad('EINVAL');
        const reason = SAFE_CLOSE_ERRNOS.has(message.errno) ? message.errno : 'ENODEV';
        this.closeSession(message.session, reason);
      } catch { void this.finish('EIO'); }
    });
    server.addEventListener('close', () => { void this.finish('ENODEV'); }); server.addEventListener('error', () => { void this.finish('ENODEV'); });
    server.send(JSON.stringify({ type: 'ready', expires: grant.expires })); return new Response(null, { status: 101, webSocket: client });
  }
  socket(grant, session, role, closed) {
    // The owner may refuse access before the receiver opens its socket. Its
    // authenticated, one-use ticket retains the reason until consumed/expired.
    if (closed) {
      const [client, server] = Object.values(new WebSocketPair()); server.accept();
      server.send(JSON.stringify({ type: 'closed', errno: closed })); server.close(1000, closed);
      return new Response(null, { status: 101, webSocket: client });
    }
    const state = this.sessions.get(session); if (!state || !['owner', 'target'].includes(role)) throw bad('ESTALE');
    if (state.sockets.has(role)) throw bad('EBUSY');
    const [client, server] = Object.values(new WebSocketPair());
    server.binaryType = 'arraybuffer';
    server.accept(); state.sockets.set(role, server);
    let signals = 0, window = Date.now();
    let queue = Promise.resolve();
    server.addEventListener('message', event => {
      const data = event.data;
      queue = queue.then(async () => {
        try {
          if (this.sessions.get(session) !== state) return;
          if (Date.now() >= Math.min(grant.expires, state.expires)) { this.closeSession(session, 'ESTALE'); return; }
          if (!(await this.revalidateSession(grant, session, false))) return;
          if (this.sessions.get(session) !== state) return;
          const other = state.sockets.get(role === 'owner' ? 'target' : 'owner');
          if (data instanceof ArrayBuffer || ArrayBuffer.isView(data)) {
            if (!other || data.byteLength === 0) throw bad('EIO');
            if (data.byteLength > MAX_RELAY_FRAME_BYTES) throw bad('E2BIG');
            const out = data instanceof ArrayBuffer ? data : data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
            other.send(out); return;
          }
          if (typeof data !== 'string' || data.length > MAX_SIGNAL_BYTES) throw bad('E2BIG');
          const message = JSON.parse(data);
          if (!other) throw bad('ENODEV');
          // Plaintext JSON `request`/`reply` relay frames are forbidden; only WebRTC
          // signaling traverses text frames while all `pqc-tunnel` handshakes (~9 KiB)
          // and encrypted data frames traverse strictly bounded binary frames.
          if (message.type !== 'signal') throw bad('EACCES', 'plaintext mount frames are forbidden');
          if (Date.now() - window > 60000) { signals = 0; window = Date.now(); }
          if (++signals > 128) throw bad('E2BIG');
          other.send(data);
        } catch (err) {
          const errno = err?.errno === 'E2BIG' ? 'E2BIG' : (err?.errno === 'EACCES' ? 'EACCES' : 'EIO');
          this.closeSession(session, errno);
        }
      });
    });
    server.addEventListener('close', event => {
      const reason = role === 'owner' && SAFE_CLOSE_ERRNOS.has(event?.reason)
        ? event.reason
        : 'ENODEV';
      queue = queue.then(() => this.closeSession(session, reason));
    });
    server.addEventListener('error', () => { queue = queue.then(() => this.closeSession(session, 'ENODEV')); });
    if (state.sockets.size === 2) {
      clearTimeout(state.timer);
      for (const [peerRole, socket] of state.sockets) {
        socket.send(JSON.stringify({
          type: 'ready',
          role: peerRole,
          expires: state.expires,
          relay_session_nonce: state.relay_session_nonce,
          exporter_id: state.exporter_id,
          mounter_id: state.mounter_id,
          password_protected: state.password_protected,
          ...(state.export_salt ? { export_salt: state.export_salt } : {}),
        }));
      }
      for (const socket of state.sockets.values()) socket.send(JSON.stringify({ type: 'peer' }));
    }
    return new Response(null, { status: 101, webSocket: client });
  }
  closeSession(session, errno) {
    const state = this.sessions.get(session); if (!state) return; this.sessions.delete(session); clearTimeout(state.timer);
    for (const ticket of this.tickets.values()) if (ticket.session === session) ticket.closed = errno;
    for (const socket of state.sockets.values()) { try { socket.send(JSON.stringify({ type: 'closed', errno })); socket.close(1000, errno); } catch {} }
    try { this.listener?.send(JSON.stringify({ type: 'disconnected', session })); } catch {}
  }
  async finish(errno) {
    const listener = this.listener; this.listener = null;
    for (const session of this.sessions.keys()) this.closeSession(session, errno); this.tickets.clear();
    try { listener?.send(JSON.stringify({ type: 'closed', errno })); listener?.close(1000, errno); } catch {}
    const grant = await this.state.storage.get('export'); if (grant && !grant.closed) await this.state.storage.put('export', { ...grant, closed: true });
  }
  async alarm() {
    const grant = await this.state.storage.get('export');
    if (!grant || grant.closed || Date.now() >= Math.min(grant.expires, credDeadlineMs(grant.owner))) {
      await this.finish('ESTALE');
      return;
    }
    for (const sessionId of [...this.sessions.keys()]) {
      await this.revalidateSession(grant, sessionId, true);
    }
    const latest = await this.state.storage.get('export');
    if (latest && !latest.closed) await this.scheduleNextAlarm(latest);
  }
}
