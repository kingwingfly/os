import { enqueueSeat } from '../../gui/seat-queue.js';
import {
  runPreviewJob,
  cancelPreviewJobsForSurface,
  resetAllPreviewWorkers,
  setPreviewActivityListener,
} from '../preview-workers.js';

export function initGuiSession(kernelCtx) {
const guiPorts = new Map(), guiPicks = new Map(), guiJobs = new Map();
const guiRangeAssets = new Map();
// `${surface_id}:${asset_id}` -> { surface_id, pin_id, size, mime, inFlight }
const guiMapWaiters = new Map();
// owner_pid -> Set<fn>
const authorizedVoiceStreams = new Map();
// surface_id -> Set<stream_id>
const previewSurfacePids = new Map();
// surface_id -> owner_pid
kernelCtx.guiExecutor = undefined;
kernelCtx.guiActivation = undefined;
const guiSession = () => {
  const state = kernelCtx.login?.current(), session = state?.session;
  return state?.connected && session?.id && Number.isSafeInteger(session.generation)
    ? JSON.stringify([session.id, session.uid, session.generation, kernelCtx.login.epoch]) : null;
};
const bindingFor = id => JSON.parse(kernelCtx.kernel.gui_surface_binding(BigInt(id)));
const guiCanvases = new Map();
kernelCtx.seatEpoch = 0;
let inputQueue = Promise.resolve();
kernelCtx.desktopStarting = null;
kernelCtx.desktopActive = false;
kernelCtx.desktopAttached = false;
kernelCtx.desktopActionsStarting = null;
kernelCtx.pendingPowerAction = null;
kernelCtx.pendingRebootBootMenu = false;
kernelCtx.queuedBootOverride = null;
let killReconcileQueued = false;
const POWER_ACTION_TIMEOUT_MS = 20_000;
function rejectPendingPowerAction(err) {
  if (!kernelCtx.pendingPowerAction) return;
  const p = kernelCtx.pendingPowerAction;
  kernelCtx.pendingPowerAction = null;
  kernelCtx.pendingRebootBootMenu = false;
  p.releaseLifecycle?.();
  p.reject(err);
}
function stopLingeringGuiJobs(signal = 15) {
  try { closeDesktopActionsServer(); } catch {}
  try { resetAllPreviewWorkers(); } catch {}
  try { clearAllGuiLoading(); } catch {}
  for (const entry of [...guiJobs.values()]) {
    try { entry.job.signal(signal); } catch {}
  }
}
// PID 1 and per-user `init` deliver reverse-shutdown signals via `os_posix::batch([Call::Kill])`
// (`proc_sys`), which otherwise waits up to 5s for the background `reconcile()` timer in
// `executor.js`. Coalesce an immediate follow-up `reconcile()` pair so signals land right away.
function scheduleKillReconcile() {
  if (killReconcileQueued) return;
  killReconcileQueued = true;
  setTimeout(() => {
    killReconcileQueued = false;
    void (kernelCtx.guiExecutor ? Promise.resolve(kernelCtx.guiExecutor) : import(kernelCtx.asset('/executor-host.js')))
      .then(async exec => {
        if (typeof exec?.reconcile !== 'function') return;
        await exec.reconcile();
        await exec.reconcile();
      })
      .catch(() => {});
  }, 0);
}
kernelCtx.desktopActionsSrv = null;
let desktopActionSeq = 0;
let desktopActionsGen = 0;
let desktopActionsChain = Promise.resolve();
const desktopActionClients = new Map();
const textEncoder = new TextEncoder(), textDecoder = new TextDecoder();
function bytesToBase64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function base64ToBytes(str) {
  if (!str) return new Uint8Array(0);
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function sendSocketBytes(pid, sockId, bytes) {
  let sent = 0;
  while (sent < bytes.length) {
    try {
      const chunk = bytes.subarray(sent, Math.min(bytes.length, sent + 4096));
      const r = await kernelCtx.guiExecutor.mountSocketOp({ pid, args: { op: 'sendmsg', sockId, fds: [], data: bytesToBase64(chunk) } });
      if (!r?.sent) throw { errno: 'EPIPE' };
      sent += r.sent;
    } catch (err) {
      if (err?.errno === 'EAGAIN') { await new Promise(r => setTimeout(r, 5)); continue; }
      throw err;
    }
  }
}
function enqueueDesktopActionsOp(fn) {
  const next = desktopActionsChain.then(fn, fn);
  desktopActionsChain = next.catch(() => {});
  return next;
}
function closeDesktopActionsServer({ preserveStarting = false } = {}) {
  desktopActionsGen++;
  if (!preserveStarting) kernelCtx.desktopActionsStarting = null;
  const srv = kernelCtx.desktopActionsSrv;
  kernelCtx.desktopActionsSrv = null;
  for (const [id, entry] of desktopActionClients) {
    entry.closed = true;
    desktopActionClients.delete(id);
    if (kernelCtx.guiExecutor?.mountSocketOp) {
      void kernelCtx.guiExecutor.mountSocketOp({ pid: entry.pid, args: { op: 'close', sockId: entry.sockId } }).catch(() => {});
    }
  }
  if (!srv || srv.closed) return;
  srv.closed = true;
  void enqueueDesktopActionsOp(async () => {
    if (srv.sockId != null && kernelCtx.guiExecutor?.mountSocketOp) {
      await kernelCtx.guiExecutor.mountSocketOp({ pid: srv.pid, args: { op: 'close', sockId: srv.sockId } }).catch(() => {});
    }
    if (srv.path && kernelCtx.kernel) {
      await kernelCtx.kernel.proc_unlinkat(srv.pid, 0x7ffffffd, srv.path, false).catch(() => {});
    }
  });
}
const MAX_DESKTOP_ACTION_BYTES = 64 * 1024;
const MAX_DESKTOP_ACTION_CONNS = 32;
const MAX_TERMINAL_CTRL_REPLY_BYTES = 8192;
async function ensureDesktopActionsServer(pid, uid, session, gen, epoch, gid = null) {
  const srv = await enqueueDesktopActionsOp(async () => {
    const stillValid = () =>
      kernelCtx.desktopActive && kernelCtx.seatEpoch === epoch && desktopActionsGen === gen && Boolean(session) && session === guiSession();
    if (!stillValid()) return null;
    if (kernelCtx.desktopActionsSrv && !kernelCtx.desktopActionsSrv.closed && kernelCtx.desktopActionsSrv.session === session) return null;
    if (kernelCtx.desktopActionsSrv && !kernelCtx.desktopActionsSrv.closed) {
      const old = kernelCtx.desktopActionsSrv;
      kernelCtx.desktopActionsSrv = null;
      old.closed = true;
      for (const [id, entry] of desktopActionClients) {
        entry.closed = true;
        desktopActionClients.delete(id);
        if (kernelCtx.guiExecutor?.mountSocketOp) {
          void kernelCtx.guiExecutor.mountSocketOp({ pid: entry.pid, args: { op: 'close', sockId: entry.sockId } }).catch(() => {});
        }
      }
      if (old.sockId != null && kernelCtx.guiExecutor?.mountSocketOp) {
        await kernelCtx.guiExecutor.mountSocketOp({ pid: old.pid, args: { op: 'close', sockId: old.sockId } }).catch(() => {});
      }
      if (old.path && kernelCtx.kernel) {
        await kernelCtx.kernel.proc_unlinkat(old.pid, 0x7ffffffd, old.path, false).catch(() => {});
      }
      if (!stillValid()) return null;
    }
    const dir = `/run/user/${uid}`;
    const path = `${dir}/desktop-actions.sock`;
    try { await kernelCtx.kernel.proc_mkdirat(pid, 0x7ffffffd, '/run/user', 0o755); } catch {}
    try { await kernelCtx.kernel.proc_mkdirat(pid, 0x7ffffffd, dir, 0o700); } catch {}
    const chmodDirRes = JSON.parse(await kernelCtx.kernel.proc_sys(pid, JSON.stringify({ calls: [{ chmod: { path: dir, mode: 0o700 } }] })));
    if (chmodDirRes?.results?.[0]?.err) throw { errno: chmodDirRes.results[0].err.errno || 'EACCES' };
    const dirStat = await kernelCtx.kernel.proc_statat(pid, 0x7ffffffd, dir, false);
    if (!dirStat || (dirStat.mode & 0o170000) !== 0o040000 || dirStat.uid !== uid || (dirStat.mode & 0o7777) !== 0o700) {
      throw { errno: 'EACCES', detail: `invalid runtime dir ${dir}` };
    }
    if (!stillValid()) throw { errno: 'ESTALE', detail: 'session or seat changed before bind' };
    try { await kernelCtx.kernel.proc_unlinkat(pid, 0x7ffffffd, path, false); } catch {}
    const sockOp = args => kernelCtx.guiExecutor.mountSocketOp({ pid, args });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const nextSrv = { pid, uid, gid, sockId, path, session, closed: false, activeConns: 0 };
    let bound = false;
    try {
      await sockOp({ op: 'bind', sockId, path });
      bound = true;
      const chmodSockRes = JSON.parse(await kernelCtx.kernel.proc_sys(pid, JSON.stringify({ calls: [{ chmod: { path, mode: 0o600 } }] })));
      if (chmodSockRes?.results?.[0]?.err) throw { errno: chmodSockRes.results[0].err.errno || 'EACCES' };
      const sockStat = await kernelCtx.kernel.proc_statat(pid, 0x7ffffffd, path, false);
      if (!sockStat || (sockStat.mode & 0o170000) !== 0o140000 || sockStat.uid !== uid || (sockStat.mode & 0o7777) !== 0o600) {
        throw { errno: 'EACCES', detail: `invalid socket mode on ${path}` };
      }
      await sockOp({ op: 'listen', sockId, backlog: 16 });
      await sockOp({ op: 'set_nonblock', sockId, nonblock: true });
      if (!stillValid()) {
        throw { errno: 'ESTALE', detail: 'session or seat changed during desktop-actions setup' };
      }
    } catch (err) {
      await sockOp({ op: 'close', sockId }).catch(() => {});
      if (bound) await kernelCtx.kernel.proc_unlinkat(pid, 0x7ffffffd, path, false).catch(() => {});
      throw err;
    }
    kernelCtx.desktopActionsSrv = nextSrv;
    return nextSrv;
  });
  if (!srv || srv.closed) return;
  const sockOp = args => kernelCtx.guiExecutor.mountSocketOp({ pid, args });
  const sockId = srv.sockId;

  const handleClient = async (clientSockId, acceptedCred) => {
    let entry = null;
    if (srv.activeConns >= MAX_DESKTOP_ACTION_CONNS) {
      await sockOp({ op: 'close', sockId: clientSockId }).catch(() => {});
      return;
    }
    srv.activeConns++;
    try {
      if (srv.closed || srv.session !== guiSession()) {
        return;
      }
      const cred = acceptedCred ?? await sockOp({ op: 'peercred', sockId: clientSockId });
      if (cred?.uid !== uid) {
        return;
      }
      let buf = '';
      let bufBytes = 0;
      let actionId = null;
      while (!srv.closed && srv.session === guiSession() && (!entry || !entry.closed)) {
        const r = await sockOp({ op: 'recvmsg', sockId: clientSockId, sabStream: true, bufLen: 4096, maxFds: 0 });
        if (srv.closed || srv.session !== guiSession() || entry?.closed) break;
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) {
          if (actionId != null && desktopActionClients.has(actionId) && srv.session === guiSession()) {
            const current = desktopActionClients.get(actionId);
            if (current?.onCancel) current.onCancel();
            else kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'desktop-action-cancel', value: { id: actionId } });
          }
          break;
        }
        bufBytes += chunk.length;
        if (bufBytes > MAX_DESKTOP_ACTION_BYTES) {
          break;
        }
        buf += textDecoder.decode(chunk, { stream: true });
        let nl;
        while ((nl = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          bufBytes = textEncoder.encode(buf).length;
          if (!line) continue;
          if (srv.closed || srv.session !== guiSession()) break;
          let msg;
          try { msg = JSON.parse(line); } catch { continue; }
          if (actionId == null) {
            actionId = ++desktopActionSeq;
            entry = { id: actionId, pid, sockId: clientSockId, session, closed: false, onCancel: null };
            desktopActionClients.set(actionId, entry);
            if (msg?.op === 'vim') {
              void handleWorkerDesktopVim(entry, msg);
            } else if (msg?.op === 'present') {
              void handleWorkerDesktopPresent(entry, msg);
            } else if (
              (msg?.op === 'open' && !(typeof msg.path === 'string' && msg.path.startsWith('/dev/snd/')))
              || msg?.op === 'man'
            ) {
              void handleWorkerDesktopPreview(entry, msg);
            } else {
              kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'desktop-action', value: { id: actionId, req: msg } });
            }
          } else if (msg?.op === 'cancel') {
            if (entry?.onCancel) entry.onCancel();
            else kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'desktop-action-cancel', value: { id: actionId } });
          }
        }
      }
    } catch { /* peer closed */ }
    finally {
      srv.activeConns = Math.max(0, srv.activeConns - 1);
      if (entry && !entry.closed) {
        entry.closed = true;
        desktopActionClients.delete(entry.id);
      }
      await sockOp({ op: 'close', sockId: clientSockId }).catch(() => {});
    }
  };

  void (async () => {
    while (!srv.closed) {
      try {
        const res = await sockOp({ op: 'accept', sockId });
        if (srv.closed) break;
        if (res?.wouldBlock) { await new Promise(r => setTimeout(r, 25)); continue; }
        if (res?.sockId != null) void handleClient(res.sockId, res.peerCred);
      } catch {
        if (srv.closed) break;
        await new Promise(r => setTimeout(r, 50));
      }
    }
  })();
}
kernelCtx.activeDesktopShell = null;
function assertServiceControlOk(resp, context) {
  if (!resp || typeof resp !== 'object') {
    throw { errno: 'EIO', detail: `${context}: empty service manager response` };
  }
  if (resp.status === 'error') {
    throw {
      errno: typeof resp.errno === 'string' && resp.errno ? resp.errno : 'EIO',
      detail: resp.message || `${context}: service manager returned error`,
    };
  }
  if (resp.status !== 'ok' && resp.status !== 'unit') {
    throw { errno: 'EIO', detail: `${context}: unexpected service manager status '${resp.status}'` };
  }
  return resp;
}
async function sendUserManagerControlRpc(helperPid, uid, reqObj, mountSocketOp, timeoutMs = 5000, expectedGid = null) {
  const sockPath = `/run/user/${uid}/manager.sock`;
  const frameBytes = textEncoder.encode(`${JSON.stringify(reqObj)}\n`);
  const call = args => mountSocketOp({ pid: helperPid, args });
  const created = await call({ op: 'create', sockType: 1 });
  const sockId = created?.sockId;
  if (sockId == null) throw { errno: 'EIO', detail: 'failed to create user manager socket' };
  const deadline = Date.now() + timeoutMs;
  try {
    let conn = null;
    for (;;) {
      try {
        conn = await call({ op: 'connect', sockId, path: sockPath });
        break;
      } catch (err) {
        if (Date.now() >= deadline) throw err;
        if (err?.errno === 'ENOENT' || err?.errno === 'ECONNREFUSED' || err?.errno === 'EAGAIN') {
          await new Promise(r => setTimeout(r, 15));
          continue;
        }
        throw err;
      }
    }
    const peerCred = conn?.peerCred ?? await call({ op: 'peercred', sockId });
    if (
      !peerCred
      || peerCred.uid !== uid
      || (typeof expectedGid === 'number' && peerCred.gid !== expectedGid)
      || !Number.isInteger(peerCred.pid)
      || peerCred.pid <= 0
    ) {
      throw { errno: 'EACCES', detail: 'user manager control socket peer credentials mismatch' };
    }
    let sent = 0;
    while (sent < frameBytes.length) {
      const chunk = frameBytes.subarray(sent, Math.min(frameBytes.length, sent + 4096));
      try {
        const r = await call({ op: 'sendmsg', sockId, fds: [], data: bytesToBase64(chunk) });
        if (!r?.sent) throw { errno: 'EPIPE' };
        sent += r.sent;
      } catch (err) {
        if (err?.errno === 'EAGAIN' && Date.now() < deadline) {
          await new Promise(r => setTimeout(r, 10));
          continue;
        }
        throw err;
      }
    }
    let response = '';
    for (;;) {
      if (Date.now() >= deadline) throw { errno: 'ETIMEDOUT' };
      const r = await call({ op: 'recvmsg', sockId, sabStream: true, bufLen: 4096, maxFds: 0 });
      if (r?.wouldBlock) {
        await new Promise(r2 => setTimeout(r2, 10));
        continue;
      }
      const chunk = base64ToBytes(r?.data || '');
      if (!chunk.length) throw { errno: 'ECONNRESET' };
      response += textDecoder.decode(chunk, { stream: true });
      if (response.endsWith('\n')) {
        return JSON.parse(response.trim());
      }
      if (response.length > MAX_DESKTOP_ACTION_BYTES) throw { errno: 'E2BIG' };
    }
  } finally {
    await call({ op: 'close', sockId }).catch(() => {});
  }
}
async function queryDesktopShellUnitStatus(owner, unit, mountSocketOp, useHelperOnly = false) {
  const isSystem = owner.uid === 0;
  const expectedGid = typeof owner.gid === 'number' ? owner.gid : null;
  if (isSystem) {
    return await kernelCtx.kernel.gui_service_control_rpc(
      true,
      owner.sid || '',
      JSON.stringify({ op: 'status', unit }),
      mountSocketOp,
    );
  }
  let sidErr = null;
  if (!useHelperOnly && owner.sid) {
    try {
      return await kernelCtx.kernel.gui_service_control_rpc(
        false,
        owner.sid,
        JSON.stringify({ op: 'status', unit }),
        mountSocketOp,
      );
    } catch (err) {
      sidErr = err;
      if (owner.helperPid == null) throw err;
    }
  }
  if (owner.helperPid != null) {
    if (typeof kernelCtx.kernel?.getcreds_proc === 'function') {
      const helperCreds = JSON.parse(await kernelCtx.kernel.getcreds_proc(owner.helperPid, 'gui-session-helper'));
      if (
        !helperCreds
        || helperCreds.uid !== owner.uid
        || (expectedGid !== null && helperCreds.gid !== expectedGid)
      ) {
        throw { errno: 'EACCES', detail: 'desktop-shell fallback helper credentials mismatch' };
      }
    }
    return await sendUserManagerControlRpc(
      owner.helperPid,
      owner.uid,
      { op: 'status', unit },
      mountSocketOp,
      5000,
      expectedGid,
    );
  }
  throw sidErr ?? { errno: 'ESRCH', detail: `no session or helper available to inspect ${unit}` };
}
async function waitDesktopShellStopped(owner, unit, mountSocketOp, useHelperOnly = false, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    let resp;
    try {
      resp = await queryDesktopShellUnitStatus(owner, unit, mountSocketOp, useHelperOnly);
    } catch (err) {
      if (isTransientServiceControlError(err) && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 25));
        continue;
      }
      throw err;
    }
    if (resp?.status === 'unit') {
      const state = resp.unit?.state;
      if (state === 'inactive' || state === 'failed') return resp.unit;
    } else if (resp?.status === 'error') {
      throw {
        errno: resp.errno || 'EIO',
        detail: resp.message || `status ${unit} failed while waiting for stop`,
      };
    }
    if (Date.now() >= deadline) {
      throw { errno: 'ETIMEDOUT', detail: `timed out waiting for ${unit} to stop` };
    }
    await new Promise(r => setTimeout(r, 12));
  }
}
async function stopDesktopShellForOwner(owner, mountSocketOp, timeoutMs = 5000) {
  if (!owner || typeof owner.uid !== 'number') {
    throw { errno: 'EINVAL', detail: 'missing desktop-shell owner' };
  }
  const expectedGid = typeof owner.gid === 'number' ? owner.gid : null;
  if (owner.uid === 0) {
    const resp = await kernelCtx.kernel.gui_service_control_rpc(
      true,
      owner.sid || '',
      JSON.stringify({ op: 'stop', unit: 'desktop-shell-root.service' }),
      mountSocketOp,
    );
    assertServiceControlOk(resp, 'stop desktop-shell-root.service');
    scheduleKillReconcile();
    return await waitDesktopShellStopped(owner, 'desktop-shell-root.service', mountSocketOp, false, timeoutMs);
  }
  let sidErr = null;
  let usedHelperFallback = false;
  if (owner.sid) {
    try {
      const resp = await kernelCtx.kernel.gui_service_control_rpc(
        false,
        owner.sid,
        JSON.stringify({ op: 'stop', unit: 'desktop-shell.service' }),
        mountSocketOp,
      );
      assertServiceControlOk(resp, 'stop desktop-shell.service');
    } catch (err) {
      sidErr = err;
      if (owner.helperPid == null) throw err;
      usedHelperFallback = true;
    }
  } else {
    usedHelperFallback = true;
  }
  if (usedHelperFallback) {
    if (owner.helperPid == null) {
      throw sidErr ?? { errno: 'ESRCH', detail: 'no session or helper available to stop desktop-shell.service' };
    }
    if (typeof kernelCtx.kernel?.getcreds_proc === 'function') {
      const helperCreds = JSON.parse(await kernelCtx.kernel.getcreds_proc(owner.helperPid, 'gui-session-helper'));
      if (
        !helperCreds
        || helperCreds.uid !== owner.uid
        || (expectedGid !== null && helperCreds.gid !== expectedGid)
      ) {
        throw { errno: 'EACCES', detail: 'desktop-shell fallback helper credentials mismatch' };
      }
    }
    const resp = await sendUserManagerControlRpc(
      owner.helperPid,
      owner.uid,
      { op: 'stop', unit: 'desktop-shell.service' },
      mountSocketOp,
      5000,
      expectedGid,
    );
    assertServiceControlOk(resp, 'stop desktop-shell.service (helper fallback)');
  }
  scheduleKillReconcile();
  return await waitDesktopShellStopped(owner, 'desktop-shell.service', mountSocketOp, usedHelperFallback, timeoutMs);
}
const TRANSIENT_SERVICE_CONTROL_ERRNOS = new Set([
  'ECONNRESET', 'ENOENT', 'ECONNREFUSED', 'EAGAIN', 'EPIPE',
]);
function isTransientServiceControlError(err) {
  const errno = err?.errno;
  if (typeof errno === 'string' && TRANSIENT_SERVICE_CONTROL_ERRNOS.has(errno)) return true;
  const msg = String(err?.detail ?? err?.message ?? '');
  return /Connection reset by peer|No such file or directory|Connection refused|Resource temporarily unavailable|Broken pipe/i.test(msg);
}
async function waitUnitActive(isSystem, sid, unit, timeoutMs = 12000, mountSocketOp = kernelCtx.guiExecutor.mountSocketOp) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    let resp;
    try {
      resp = await kernelCtx.kernel.gui_service_control_rpc(
        isSystem, sid, JSON.stringify({ op: 'status', unit }), mountSocketOp,
      );
    } catch (err) {
      if (isTransientServiceControlError(err) && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 25));
        continue;
      }
      throw err;
    }
    if (resp?.status === 'unit' && resp.unit?.state === 'active') return resp.unit;
    if (resp?.status === 'unit' && resp.unit?.state === 'failed') {
      throw { errno: 'EIO', detail: resp.unit.last_error || `${unit} failed` };
    }
    if (Date.now() >= deadline) throw { errno: 'ETIMEDOUT', detail: `timed out waiting for ${unit}` };
    await new Promise(r => setTimeout(r, 12));
  }
}
async function startAndWaitDesktopShell({
  uid,
  gid = null,
  sid,
  helperPid = null,
  op = 'start',
  startUnit,
  context,
  mountSocketOp,
  waitTimeoutMs = 12000,
}) {
  const isSystem = uid === 0;
  const waitUnit = isSystem ? 'desktop-shell-root.service' : 'desktop-shell.service';
  const startResp = await kernelCtx.kernel.gui_service_control_rpc(
    isSystem,
    sid,
    JSON.stringify({ op, unit: startUnit }),
    mountSocketOp,
  );
  assertServiceControlOk(startResp, context);
  const resolvedHelperPid = isSystem ? null : (() => {
    try { return kernelCtx.kernel.gui_session_helper(sid); } catch { return helperPid ?? null; }
  })();
  const owner = {
    uid,
    gid: isSystem ? 0 : gid,
    sid,
    helperPid: resolvedHelperPid,
  };
  let unit;
  try {
    // Phase 4 R6 (E2E #4 `mounts-manager-ui`): When re-switching back to a user whose
    // `graphical.target` remained active after an earlier `stop desktop-shell.service`,
    // explicitly start `desktop-shell.service` if it is not already `active` or `starting`.
    if (!isSystem && startUnit === 'graphical.target' && op === 'start') {
      const statusDeadline = Date.now() + Math.min(waitTimeoutMs, 3000);
      let shellStatus = null;
      for (;;) {
        try {
          shellStatus = await kernelCtx.kernel.gui_service_control_rpc(
            false,
            sid,
            JSON.stringify({ op: 'status', unit: waitUnit }),
            mountSocketOp,
          );
          break;
        } catch (err) {
          if (isTransientServiceControlError(err) && Date.now() < statusDeadline) {
            await new Promise(r => setTimeout(r, 25));
            continue;
          }
          throw err;
        }
      }
      const shellUnitInfo = shellStatus?.status === 'unit' ? shellStatus.unit : null;
      const shellState = shellUnitInfo?.state ?? null;
      const explicitlyDisabled = shellUnitInfo?.enabled === false;
      if (explicitlyDisabled && shellState !== 'active' && shellState !== 'starting') {
        throw { errno: 'EACCES', detail: `${waitUnit} is disabled` };
      }
      if (!explicitlyDisabled && shellState !== 'active' && shellState !== 'starting') {
        const explicitResp = await kernelCtx.kernel.gui_service_control_rpc(
          false,
          sid,
          JSON.stringify({ op: 'start', unit: waitUnit }),
          mountSocketOp,
        );
        assertServiceControlOk(explicitResp, `start ${waitUnit}`);
      }
    }
    unit = await waitUnitActive(isSystem, sid, waitUnit, waitTimeoutMs, mountSocketOp);
  } catch (waitErr) {
    // Phase 4 R5 (R4-H10) + R6 (R5-H8): Once `start`/`restart` succeeded via `assertServiceControlOk`,
    // validate compensating teardown (waiting for `inactive`/`failed`) via `stopDesktopShellForOwner`.
    // Clear `activeDesktopShell` ONLY when stop + inactive confirmation succeeds; if stop/wait fails
    // (the shell may still be running!), preserve `activeDesktopShell = owner` so subsequent switches
    // never skip teardown.
    try {
      await stopDesktopShellForOwner(owner, mountSocketOp);
      kernelCtx.activeDesktopShell = null;
    } catch (stopErr) {
      kernelCtx.activeDesktopShell = owner;
      console.warn(`failed to stop ${waitUnit} after wait failure; keeping owner tracked:`, stopErr);
    }
    throw waitErr;
  }
  kernelCtx.activeDesktopShell = owner;
  return { owner, unit };
}
async function ensureSessionDesktopActions(expectedSession = null, options = {}) {
  if (!kernelCtx.desktopActive) return;
  const initialSession = expectedSession ?? guiSession();
  const epoch = kernelCtx.seatEpoch;
  const gen = desktopActionsGen;
  if (kernelCtx.desktopActionsSrv && !kernelCtx.desktopActionsSrv.closed && initialSession && kernelCtx.desktopActionsSrv.session === initialSession) {
    return;
  }
  if (
    kernelCtx.desktopActionsStarting
    && kernelCtx.desktopActionsStarting.gen === gen
    && kernelCtx.desktopActionsStarting.epoch === epoch
    && initialSession
    && kernelCtx.desktopActionsStarting.session === initialSession
  ) {
    return kernelCtx.desktopActionsStarting.promise;
  }
  const starting = { session: initialSession, gen, epoch, promise: null };
  starting.promise = (async () => {
    kernelCtx.guiExecutor ??= await import(kernelCtx.asset('/executor-host.js'));
    const workspace = await kernelCtx.guiExecutor.currentWorkspace({
      skipLoginRefreshWait: Boolean(options?.skipLoginRefreshWait),
    });
    if (!kernelCtx.desktopActive || kernelCtx.seatEpoch !== epoch || desktopActionsGen !== gen) return;
    const session = guiSession();
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid;
    const gid = workspace?.identity?.gid ?? kernelCtx.login?.current()?.session?.gid ?? null;
    if (!session || !sid || typeof uid !== 'number') return;
    if (expectedSession && session !== expectedSession) return;
    starting.session = session;
    const pid = kernelCtx.kernel.gui_session_helper(sid);
    await ensureDesktopActionsServer(pid, uid, session, gen, epoch, gid);
  })();
  kernelCtx.desktopActionsStarting = starting;
  starting.promise.finally(() => {
    if (kernelCtx.desktopActionsStarting === starting) kernelCtx.desktopActionsStarting = null;
  });
  return starting.promise;
}
async function startOrRestartDesktop(restart) {
  if (!globalThis.crossOriginIsolated) return { supported: false };
  if (kernelCtx.desktopStarting && !restart) return kernelCtx.desktopStarting;
  const task = (async () => {
    kernelCtx.guiExecutor ??= await import(kernelCtx.asset('/executor-host.js'));
    // Pre-fetch & compile core desktop binaries concurrently while PID 1 finishes multi-user boot
    // so compositor, desktop-shell, files, terminal, and osh start with zero serial waterfall.
    if (!restart && typeof kernelCtx.guiExecutor.prewarmAssets === 'function') {
      kernelCtx.guiExecutor.prewarmAssets([
        '/usr/bin/compositor.wasm',
        '/usr/bin/desktop-shell.wasm',
        '/usr/bin/files.wasm',
        '/usr/bin/terminal.wasm',
        '/usr/bin/osh.wasm',
      ]);
    }
    const deadline = Date.now() + 15000;
    while ((!kernelCtx.login?.current()?.session?.id || kernelCtx.localInitState === 'starting') && Date.now() < deadline) {
      await new Promise(r => setTimeout(r, 10));
    }
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    await kernelCtx.guiExecutor.syncMountSession?.(workspace).catch(() => {});
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    const activeUid = workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid ?? 0;
    const activeGid = workspace?.identity?.gid ?? kernelCtx.login?.current()?.session?.gid ?? null;
    const isRootSeat = activeUid === 0;
    const shellIsSystem = isRootSeat;
    const shellStartUnit = isRootSeat ? 'desktop-shell-root.service' : 'graphical.target';
    const shellUnit = isRootSeat ? 'desktop-shell-root.service' : 'desktop-shell.service';
    if (!sid) throw { errno: 'EACCES', detail: 'login session unavailable' };
    if (!isRootSeat) {
      await kernelCtx.kernel.ensure_user_session_rpc(sid, kernelCtx.guiExecutor.mountSocketOp).catch(() => {});
    }
    let compositor;
    let shell;
    kernelCtx.desktopAttached = true;
    if (restart) {
      kernelCtx.desktopActive = false;
      closeDesktopActionsServer();
      // Phase 4 R6 (R5-H8): Never clear `activeDesktopShell` before tearing down the existing
      // shell (waiting for `inactive`/`failed`). If teardown fails or times out, retain
      // `activeDesktopShell` so subsequent switches/restarts still stop the live shell.
      if (kernelCtx.activeDesktopShell) {
        await stopDesktopShellForOwner(kernelCtx.activeDesktopShell, kernelCtx.guiExecutor.mountSocketOp);
        kernelCtx.activeDesktopShell = null;
      }
      // Cleanly terminate GUI client processes bound to the previous compositor seat so
      // replacement `files` / `terminal` windows bind cleanly to the restarted compositor (#128).
      const priorGui = [...guiJobs.values()];
      const stopping = [];
      for (const entry of priorGui) {
        try { entry.job.signal(15); } catch {}
        if (entry.done) stopping.push(entry.done);
      }
      if (stopping.length) {
        await Promise.race([
          Promise.allSettled(stopping),
          new Promise(r => setTimeout(r, 800)),
        ]);
        for (const entry of priorGui) {
          if ([...guiJobs.values()].includes(entry)) {
            try { entry.job.signal(9); } catch {}
          }
        }
      }
      const compResp = await kernelCtx.kernel.gui_service_control_rpc(
        true, sid, JSON.stringify({ op: 'restart', unit: 'compositor.service' }), kernelCtx.guiExecutor.mountSocketOp,
      );
      assertServiceControlOk(compResp, 'restart compositor.service');
      compositor = await waitUnitActive(true, sid, 'compositor.service');
      ({ unit: shell } = await startAndWaitDesktopShell({
        uid: activeUid,
        gid: activeGid,
        sid,
        op: 'restart',
        startUnit: shellUnit,
        context: `restart ${shellUnit}`,
        mountSocketOp: kernelCtx.guiExecutor.mountSocketOp,
      }));
    } else {
      // Start system `graphical.target` (compositor) and desktop-shell concurrently
      // (per-user `graphical.target` for non-zero UIDs; `desktop-shell-root.service` for uid 0).
      let shellRes;
      [compositor, shellRes] = await Promise.all([
        kernelCtx.kernel.gui_service_control_rpc(
          true, sid, JSON.stringify({ op: 'start', unit: 'graphical.target' }), kernelCtx.guiExecutor.mountSocketOp,
        ).then(resp => {
          assertServiceControlOk(resp, 'start graphical.target');
          return waitUnitActive(true, sid, 'compositor.service');
        }),
        startAndWaitDesktopShell({
          uid: activeUid,
          gid: activeGid,
          sid,
          startUnit: shellStartUnit,
          context: `start ${shellStartUnit}`,
          mountSocketOp: kernelCtx.guiExecutor.mountSocketOp,
        }),
      ]);
      shell = shellRes.unit;
    }
    kernelCtx.desktopActive = true;
    await ensureSessionDesktopActions().catch(err => {
      console.warn('desktop-actions.sock setup failed:', err);
    });
    return { supported: true, compositor, shell, seatEpoch: kernelCtx.seatEpoch };
  })();
  if (!restart) {
    kernelCtx.desktopStarting = task;
    const clear = () => { if (kernelCtx.desktopStarting === task) kernelCtx.desktopStarting = null; };
    task.then(clear, clear);
  }
  return task;
}
function guiInput(eventOrBuilder) {
  const epoch = kernelCtx.seatEpoch, session = guiSession();
  const opHint = typeof eventOrBuilder === 'function' ? '' : eventOrBuilder.op;
  const sent = inputQueue.then(() => enqueueSeat(() => {
    if (epoch !== kernelCtx.seatEpoch) throw { errno: 'ESTALE' };
    const event = typeof eventOrBuilder === 'function' ? eventOrBuilder() : eventOrBuilder;
    kernelCtx.kernel.gui_host_event(JSON.stringify(event));
    if (event.op === 'pointer_down' || event.op === 'key' || event.op === 'paste') kernelCtx.guiActivation = { surface: event.surface_id, session };
    if (event.op === 'host_focus' || (event.op === 'seat_active' && !event.active)) kernelCtx.guiActivation = null;
  }, () => kernelCtx.guiExecutor?.wakeGuiSeat(), opHint === 'document_message' ? 0 : 32));
  inputQueue = sent.catch(() => {});
  return sent;
}
function revokePort(id) { guiPorts.get(id)?.close(); guiPorts.delete(id); }
function releaseRangeAssetsFor(surfaceId, assetId = null) {
  for (const [key, entry] of [...guiRangeAssets.entries()]) {
    if ((surfaceId === 0 || entry.surface_id === surfaceId) && (assetId == null || entry.asset_id === assetId)) {
      guiRangeAssets.delete(key);
      if (kernelCtx.kernel) {
        void Promise.resolve().then(() => kernelCtx.kernel.gui_release_pinned(BigInt(entry.pin_id))).catch(() => {});
      }
    }
  }
}
async function streamBlobAssetToSurface(cmd) {
  const { surface_id, asset_id, mime, pin_id } = cmd;
  try {
    let offset = 0n;
    const CHUNK = 256 * 1024;
    for (;;) {
      const port = guiPorts.get(surface_id);
      if (!port) return;
      const part = await kernelCtx.kernel.gui_read_pinned(BigInt(pin_id), offset, CHUNK);
      const bytes = part instanceof Uint8Array ? part : new Uint8Array(part ?? []);
      if (!bytes.byteLength) break;
      const livePort = guiPorts.get(surface_id);
      if (!livePort) return;
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      livePort.postMessage({ type: 'asset-chunk', asset_id, mime, bytes: copy }, [copy.buffer]);
      offset += BigInt(bytes.byteLength);
    }
    const endPort = guiPorts.get(surface_id);
    if (endPort) endPort.postMessage({ type: 'asset-eof', asset_id, mime });
  } catch (err) {
    const errPort = guiPorts.get(surface_id);
    if (errPort) errPort.postMessage({ type: 'asset-eof', asset_id, mime, error: String(err?.detail ?? err?.message ?? err) });
  } finally {
    if (kernelCtx.kernel) {
      try { await kernelCtx.kernel.gui_release_pinned(BigInt(pin_id)); } catch {}
    }
  }
}
async function exportPinnedFileToHost(cmd) {
  try {
    const chunks = [];
    let total = 0;
    let offset = 0n;
    const CHUNK = 512 * 1024;
    for (;;) {
      const part = await kernelCtx.kernel.gui_read_pinned(BigInt(cmd.pin_id), offset, CHUNK);
      const bytes = part instanceof Uint8Array ? part : new Uint8Array(part ?? []);
      if (!bytes.byteLength) break;
      total += bytes.byteLength;
      if (total > 128 * 1024 * 1024) return;
      chunks.push(bytes);
      offset += BigInt(bytes.byteLength);
    }
    const data = new Uint8Array(total);
    let pos = 0;
    for (const c of chunks) { data.set(c, pos); pos += c.byteLength; }
    kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'gui-display', value: { ...cmd, data } });
  } catch (err) {
    reportGui(err);
  } finally {
    if (kernelCtx.kernel) {
      try { await kernelCtx.kernel.gui_release_pinned(BigInt(cmd.pin_id)); } catch {}
    }
  }
}
const GUI_APP_LOADING_LABELS = {
  terminal: 'Opening Terminal…',
  files: 'Opening Files…',
  mounts: 'Opening Mounts…',
  settings: 'Opening Settings…',
  sysmon: 'Opening System Monitor…',
  editor: 'Opening Editor…',
  preview: 'Opening Preview…',
  'present-app': 'Opening Present…',
};
const guiLoadingActivities = new Map();
// id -> { id, appId, label, pid }
kernelCtx.guiLoadingSeq = 0;
function broadcastGuiLoading() {
  const items = [...guiLoadingActivities.values()].map(({ id, appId, label }) => ({ id, appId, label }));
  kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'gui-loading', value: { items } });
}
function setGuiLoadingActivity(id, appId, label, pid = null) {
  guiLoadingActivities.set(id, { id, appId, label, pid });
  broadcastGuiLoading();
}
function clearGuiLoadingActivity(id) {
  if (!guiLoadingActivities.delete(id)) return;
  broadcastGuiLoading();
}
function clearGuiLoadingForPid(pid) {
  let changed = false;
  for (const [id, item] of guiLoadingActivities) {
    if (item.pid === pid) {
      guiLoadingActivities.delete(id);
      changed = true;
    }
  }
  if (changed) broadcastGuiLoading();
}
function clearAllGuiLoading() {
  if (!guiLoadingActivities.size) return;
  guiLoadingActivities.clear();
  broadcastGuiLoading();
}
setPreviewActivityListener(({ id, appId, active, label }) => {
  if (active && label) setGuiLoadingActivity(id, appId || 'preview', label, null);
  else clearGuiLoadingActivity(id);
});
const SILENT_WASM_BINARIES = new Set([
  'init', 'early-init', 'mountd', 'exportd', 'netd', 'kubelet', 'devattach',
  'compositor', 'desktop-shell', 'greeter',
  'terminal', 'files', 'mounts', 'settings', 'sysmon', 'editor', 'preview', 'present-app',
  'gui-sample-doc', 'gui-sample-pixel',
]);
const cliLoadingActivities = new Map();
// id -> label
function broadcastCliLoading() {
  const labels = [...cliLoadingActivities.values()];
  const label = labels.length ? labels[labels.length - 1] : '';
  kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'cli-loading', value: { active: labels.length > 0, label } });
}
self.onWasmBinaryLoading = ({ id, active, asset: assetPath, command }) => {
  if (!id) return;
  if (!active) {
    if (cliLoadingActivities.delete(id)) broadcastCliLoading();
    return;
  }
  const rawBin = String(assetPath || '').split('/').pop().replace(/\.wasm(\.rv1)?$/i, '');
  if (!rawBin || SILENT_WASM_BINARIES.has(rawBin)) return;
  const cmdName = String(command || '').split('/').pop().trim();
  const label = (cmdName && cmdName !== rawBin)
    ? `Loading ${cmdName} (${rawBin})…`
    : `Loading ${rawBin}…`;
  cliLoadingActivities.set(id, label);
  broadcastCliLoading();
};
const guiModalSurfaces = new Set();
let guiModalClearWaiters = [];
function notifyModalCleared() {
  if (guiModalSurfaces.size > 0 || !guiModalClearWaiters.length) return;
  const waiters = guiModalClearWaiters;
  guiModalClearWaiters = [];
  for (const fn of waiters) fn();
}
function waitForModalClear(timeoutMs = 2500) {
  if (guiModalSurfaces.size === 0) return Promise.resolve();
  return new Promise(resolve => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      guiModalClearWaiters = guiModalClearWaiters.filter(fn => fn !== finish);
      resolve();
    };
    const timer = setTimeout(finish, timeoutMs);
    guiModalClearWaiters.push(finish);
  });
}
kernelCtx.pendingDeferredSessionRebind = null;
function reportGui(e) { if (!['ESTALE','ENODEV'].includes(e.errno)) console.error('GUI seat', e); }
self.onGuiDisplayCmd = raw => {
  const cmd = JSON.parse(raw);
  if (cmd.op === 'seat_reset') {
    kernelCtx.seatEpoch++;
    inputQueue = Promise.resolve();
    kernelCtx.desktopActive = false;
    guiModalSurfaces.clear();
    notifyModalCleared();
    closeDesktopActionsServer();
    resetAllPreviewWorkers();
    clearAllGuiLoading();
    releaseRangeAssetsFor(0);
    authorizedVoiceStreams.clear();
    if (kernelCtx.kernel) {
      try { kernelCtx.kernel.gui_release_surface_pins(0n); } catch {}
    }
    previewSurfacePids.clear();
  }
  if (cmd.op === 'seat_reset' || cmd.op === 'unmap') {
    if (cmd.op === 'unmap') {
      if (guiModalSurfaces.delete(cmd.surface_id)) notifyModalCleared();
      cancelPreviewJobsForSurface(cmd.surface_id);
      releaseRangeAssetsFor(cmd.surface_id);
      authorizedVoiceStreams.delete(cmd.surface_id);
      previewSurfacePids.delete(cmd.surface_id);
      if (kernelCtx.kernel) { try { kernelCtx.kernel.gui_release_surface_pins(BigInt(cmd.surface_id)); } catch {} }
    }
    for (const id of guiPorts.keys()) if (cmd.op === 'seat_reset' || id === cmd.surface_id) revokePort(id);
    for (const pick of guiPicks.values()) if (cmd.op === 'seat_reset' || pick.surface === cmd.surface_id) kernelCtx.retirePick(pick, false);
    for (const portal of kernelCtx.guiPortals.values()) if (cmd.op === 'seat_reset' || portal.surface === cmd.surface_id) kernelCtx.retirePortal(portal, false);
    if (cmd.op === 'seat_reset' || kernelCtx.guiActivation?.surface === cmd.surface_id) kernelCtx.guiActivation = null;
    kernelCtx.clearGuiCloudApiGrants(cmd.op === 'seat_reset' ? null : cmd.surface_id);
  }
  if (cmd.op === 'map') {
    if (cmd.role === 'greeter' || cmd.role === 'lock') {
      guiModalSurfaces.add(cmd.surface_id);
    }
    if (cmd.owner_pid != null) {
      clearGuiLoadingForPid(cmd.owner_pid);
      const waiters = guiMapWaiters.get(cmd.owner_pid);
      if (waiters) {
        guiMapWaiters.delete(cmd.owner_pid);
        for (const fn of waiters) fn(cmd.surface_id);
      }
    }
  }
  if (['unmap','seat_reset','recreate_pixel_canvas'].includes(cmd.op)) {
    const retainSize = cmd.op === 'recreate_pixel_canvas';
    for (const [id, binding] of guiCanvases) if (cmd.op === 'seat_reset' || id === cmd.surface_id) {
      kernelCtx.guiExecutor?.disposeGuiCanvas(binding.pid, id, binding.generation, retainSize); guiCanvases.delete(id);
    }
  }
  if (cmd.op === 'document_reply') { guiPorts.get(cmd.surface_id)?.postMessage({ text: cmd.text }); return; }
  if (cmd.op === 'stream_asset') {
    if (cmd.mode === 'blob') {
      void streamBlobAssetToSurface(cmd);
    } else if (cmd.mode === 'range_pull') {
      const key = `${cmd.surface_id}:${cmd.asset_id}`;
      releaseRangeAssetsFor(cmd.surface_id, cmd.asset_id);
      guiRangeAssets.set(key, {
        surface_id: cmd.surface_id,
        asset_id: cmd.asset_id,
        pin_id: cmd.pin_id,
        size: cmd.size,
        mime: cmd.mime,
        inFlight: 0,
      });
      guiPorts.get(cmd.surface_id)?.postMessage({
        type: 'asset-ready',
        asset_id: cmd.asset_id,
        mime: cmd.mime,
        size: cmd.size,
      });
    }
    return;
  }
  if (cmd.op === 'release_asset') {
    releaseRangeAssetsFor(cmd.surface_id, cmd.asset_id ?? null);
    return;
  }
  if (cmd.op === 'preview_job') {
    void runPreviewJob({
      kernel: kernelCtx.kernel,
      surfaceId: cmd.surface_id,
      pinId: cmd.pin_id ?? null,
      kind: cmd.kind,
      portForSurface: id => guiPorts.get(id),
    }).then(output => guiInput({
      op: 'preview_job_result',
      surface_id: cmd.surface_id,
      job_id: cmd.job_id,
      output,
    })).catch(reportGui);
    return;
  }
  if (cmd.op === 'picker_delivered' || cmd.op === 'cancel_picker') {
    const pick = guiPicks.get(cmd.request_id);
    if (pick && !(cmd.op === 'cancel_picker' && pick.cloudDest && pick.streaming)) {
      kernelCtx.retirePick(pick, false);
    }
    if (cmd.op === 'picker_delivered') return;
  }
  if (cmd.op === 'pick_file') {
    const session = kernelCtx.guiActivation?.surface === cmd.surface_id ? kernelCtx.guiActivation.session : null;
    kernelCtx.guiActivation = null;
    const pick = {
      session,
      request: cmd.request_id,
      surface: cmd.surface_id,
      path: '/run/gui/pick-' + cmd.request_id,
      createdPaths: new Set(),
      cloudDest: cmd.cloud_dest ?? null,
    };
    try { const binding = bindingFor(pick.surface); pick.pid = binding.pid; pick.endpoint = binding.endpoint; }
    catch { /* The next check cancels a retired endpoint. */ }
    guiPicks.set(pick.request, pick);
    if (!kernelCtx.currentPick(pick)) { kernelCtx.retirePick(pick, true); return; }
  }
  if (cmd.op === 'portal') {
    const kind = cmd.request?.portal;
    const action = cmd.request?.action;
    // Match PortalRequest::is_mutating in crates/gui-proto/src/portal.rs:410-429.
    const isCloudApiGet = kind === 'account'
      && action?.action === 'cloud_api'
      && action?.method === 'GET';
    const mutating = !(
      (kind === 'mounts' && action?.action === 'capabilities') ||
      (kind === 'account' && (
        action?.action === 'status' ||
        action?.action === 'finalize_sa_key' ||
        action?.action === 'verify_catalog' ||
        isCloudApiGet
      )) ||
      (kind === 'desktop' && action?.action === 'get_preferences')
    );
    const liveSess = guiSession();
    let usedFollowUpGrant = false;
    let session;
    if (!mutating) {
      session = liveSess;
    } else if (kernelCtx.guiActivation?.surface === cmd.surface_id) {
      session = kernelCtx.guiActivation.session;
    } else if (
      kind === 'account'
      && action?.action === 'cloud_api'
      && typeof action?.method === 'string'
      && typeof action?.path === 'string'
      && kernelCtx.consumeGuiCloudApiGrant(cmd.surface_id, liveSess, action.method, action.path)
    ) {
      session = liveSess;
      usedFollowUpGrant = true;
    } else {
      session = null;
    }
    if (mutating && !usedFollowUpGrant) kernelCtx.guiActivation = null;
    const portalCloudSnap = kernelCtx.stage0CloudStatus();
    const portalExpectedUid = portalCloudSnap?.signed_in === true
      && Number.isInteger(portalCloudSnap.cloud_uid)
      && portalCloudSnap.cloud_uid >= 0
      ? portalCloudSnap.cloud_uid
      : null;
    const portal = {
      session,
      request: cmd.request_id,
      surface: cmd.surface_id,
      kind,
      mutating,
      action,
      cloudAccess: false,
      cloudSessionGen: kernelCtx.portalCloudMint.getSessionGen(),
      expectedUid: portalExpectedUid,
      vaultGrantToken: null,
      isMounts: false,
      isSettings: false,
    };
    try {
      const binding = bindingFor(portal.surface);
      portal.pid = binding.pid;
      portal.endpoint = binding.endpoint;
      portal.uid = binding.uid;
      portal.cloudAccess = Boolean(binding.cloudAccess);
      portal.isMounts = Boolean(binding.isMounts);
      portal.isSettings = Boolean(binding.isSettings);
    } catch { /* The next check cancels a retired endpoint. */ }
    kernelCtx.guiPortals.set(portal.request, portal);
    const forbidden = !kernelCtx.portalAuthorized(kind, portal)
      || (kind === 'mounts' && Boolean(action?.cloud) && !portal.cloudAccess)
      || (kind === 'account' && kernelCtx.accountActionRequiresCloudAccess(action) && !portal.cloudAccess);
    if (forbidden || !kernelCtx.currentPortal(portal)) {
      const customResp = forbidden && kind === 'account' && (action?.action === 'cloud_api' || action?.action === 'verify_catalog')
        ? {
            portal: 'account',
            outcome: {
              status: 'cloud_api_result',
              request_id: Number.isInteger(action.request_id) ? action.request_id >>> 0 : 0,
              http_status: 403,
              body_json: JSON.stringify({ error: 'Permission denied.' }),
            },
          }
        : (forbidden ? kernelCtx.forbiddenPortalResponse(kind) : null);
      kernelCtx.retirePortal(portal, true, false, customResp);
      return;
    }
    // B1: Bind a single-use Worker-internal vault authorization grant strictly to canonical
    // `portal.action` fields (incl. Worker-generated `publisherKeyId` & `slug`).
    if (kind === 'account' && portal.cloudAccess) {
      try {
        portal.vaultGrantToken = kernelCtx.vaultHost.issuePortalVaultGrant(action, {
          pid: portal.pid,
          expectedUid: portal.expectedUid,
          cloudSessionGen: portal.cloudSessionGen,
        });
      } catch (err) {
        kernelCtx.retirePortal(portal, true, false, {
          portal: 'account',
          outcome: {
            status: 'error',
            errno: typeof err?.errno === 'string' ? err.errno : 'EINVAL',
            detail: String(err?.message ?? err),
          },
        });
        return;
      }
    }
    // H8: Advertise live portal cloudAccess so the host bridge runs local-only for `!cloudAccess`.
    cmd.cloud_access = Boolean(portal.cloudAccess);
    // Issue scoped single-use follow-up grants for activated two-step Settings mutations.
    if (mutating && !usedFollowUpGrant && kind === 'account' && action?.action === 'cloud_api' && action.method === 'POST' && typeof action.path === 'string' && typeof action.body_json === 'string') {
      try {
        const parsedBody = JSON.parse(action.body_json);
        const srMatch = action.path.match(/^\/api\/cloud\/orgs\/([^/]+)\/namespaces\/([^/]+)\/sysroots$/);
        if (srMatch && typeof parsedBody?.slug === 'string' && kernelCtx.SAFE_GRANT_SEG_RE.test(parsedBody.slug)) {
          kernelCtx.addGuiCloudApiGrant(portal.surface, portal.session, 'PATCH', `${action.path}/${parsedBody.slug}`, 60_000);
        }
        const tagMatch = action.path.match(/^\/api\/cloud\/orgs\/([^/]+)\/tags\/keys$/);
        if (tagMatch && typeof parsedBody?.short_name === 'string' && kernelCtx.SAFE_GRANT_SEG_RE.test(parsedBody.short_name)) {
          kernelCtx.addGuiCloudApiGrant(portal.surface, portal.session, 'POST', `${action.path}/${parsedBody.short_name}/values`, 15_000);
        }
      } catch { /* ignore malformed body JSON */ }
    }
  }
  if (cmd.op === 'export_file') {
    const valid = kernelCtx.guiActivation?.surface === cmd.surface_id && kernelCtx.guiActivation.session === guiSession();
    kernelCtx.guiActivation = null;
    try {
      const binding = bindingFor(cmd.surface_id);
      if (!valid || binding.pid !== cmd.owner_pid || binding.session !== kernelCtx.login?.current()?.session?.id) {
        if (cmd.pin_id != null && kernelCtx.kernel) {
          try { kernelCtx.kernel.gui_release_pinned(BigInt(cmd.pin_id)); } catch {}
        }
        return;
      }
    } catch {
      if (cmd.pin_id != null && kernelCtx.kernel) {
        try { kernelCtx.kernel.gui_release_pinned(BigInt(cmd.pin_id)); } catch {}
      }
      return;
    }
    if (cmd.pin_id != null) {
      void exportPinnedFileToHost(cmd);
      return;
    }
  }
  if (cmd.op === 'media_control') {
    const op = cmd.control;
    const action = op?.action;
    const isPreviewAction = action === 'open_speaker' || action === 'broadcast_present';
    const isPresentAction = [
      'go_live',
      'listen_sdp',
      'stop_listen',
      'capture_mic_offer',
      'capture_mic_answer',
      'stop_capture',
    ].includes(action);
    const needsGesture = action === 'open_speaker' || action === 'go_live';
    const gestureOk = !needsGesture || (kernelCtx.guiActivation?.surface === cmd.surface_id && kernelCtx.guiActivation.session === guiSession());
    if (needsGesture) kernelCtx.guiActivation = null;
    let binding;
    try { binding = bindingFor(cmd.surface_id); } catch { return; }
    const live = kernelCtx.login?.current()?.session;
    const appAuthorized = (isPreviewAction && binding.isPreview === true)
      || (isPresentAction && binding.isPresent === true);
    if (
      !live ||
      !appAuthorized ||
      binding.pid !== cmd.owner_pid ||
      binding.session !== live.id ||
      binding.loginGeneration !== live.generation ||
      binding.uid !== live.uid ||
      !gestureOk
    ) {
      return;
    }
    if (action === 'go_live' && !binding.cloudAccess) {
      return;
    }
    if (action === 'capture_mic_offer') {
      const streamId = String(op?.stream_id ?? '');
      const allowedSet = authorizedVoiceStreams.get(cmd.surface_id);
      if (allowedSet?.has(streamId)) {
        allowedSet.delete(streamId);
      } else {
        const micGesture = kernelCtx.guiActivation?.surface === cmd.surface_id && kernelCtx.guiActivation.session === guiSession();
        if (!micGesture) return;
        kernelCtx.guiActivation = null;
      }
    }
    if (action === 'stop_capture' && typeof op?.stream_id === 'string') {
      authorizedVoiceStreams.get(cmd.surface_id)?.delete(op.stream_id);
    }
    previewSurfacePids.set(cmd.surface_id, binding.pid);
  }
  if (cmd.op === 'session_events') {
    const op = cmd.control;
    const action = op?.action;
    let binding;
    try { binding = bindingFor(cmd.surface_id); } catch { return; }
    const live = kernelCtx.login?.current()?.session;
    if (
      !live ||
      binding.isPreview !== true ||
      binding.pid !== cmd.owner_pid ||
      binding.session !== live.id ||
      binding.loginGeneration !== live.generation ||
      binding.uid !== live.uid
    ) {
      return;
    }
    if ((action === 'subscribe' || action === 'send') && !binding.cloudAccess) {
      return;
    }
    previewSurfacePids.set(cmd.surface_id, binding.pid);
  }
  kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'gui-display', value: cmd });
};
function sanitizePreviewDeviceName(raw, prefix) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.startsWith(prefix + '/') ? raw.slice(prefix.length + 1) : raw;
  if (!trimmed || trimmed === '.' || trimmed === '..' || /[/\\\0]/.test(trimmed)) return null;
  return trimmed;
}
async function tryPreviewControlRpc(reqObj) {
  kernelCtx.guiExecutor ??= await import(kernelCtx.asset('/executor-host.js'));
  const workspace = await kernelCtx.guiExecutor.currentWorkspace();
  const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
  const uid = workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid;
  if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
  const pid = kernelCtx.kernel.gui_session_helper(sid);
  const sockOp = a => kernelCtx.guiExecutor.mountSocketOp({ pid, args: a });
  const created = await sockOp({ op: 'create', sockType: 1 });
  const sockId = created.sockId;
  try {
    const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/preview.sock` });
    const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
    if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'preview control socket peer UID mismatch' };
    const reqLine = textEncoder.encode(JSON.stringify(reqObj) + '\n');
    await sendSocketBytes(pid, sockId, reqLine);
    const deadline = Date.now() + 10_000;
    let buf = '';
    let bufBytes = 0;
    while (Date.now() < deadline && !buf.includes('\n')) {
      const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
      if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
      const chunk = typeof r?.data === 'string'
        ? base64ToBytes(r.data)
        : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
      if (!chunk.length) break;
      bufBytes += chunk.length;
      if (bufBytes > 65_536) throw { errno: 'E2BIG', detail: 'preview control reply too large' };
      buf += textDecoder.decode(chunk, { stream: true });
    }
    const nl = buf.indexOf('\n');
    if (nl < 0) throw { errno: 'EIO', detail: 'preview control socket closed without reply' };
    return JSON.parse(buf.slice(0, nl));
  } finally {
    await sockOp({ op: 'close', sockId }).catch(() => {});
  }
}
async function launchPreviewAndAwaitStart(argv, { waitForExit = false, waitForStdoutLine = false } = {}) {
  const pid = await kernelCtx.guiRequest('gui_start', { program: 'preview', argv });
  const job = guiJobs.get(pid);
  if (!job) return { status: 0, stdout: '', stderr: '' };
  if (waitForExit) {
    const res = await job.result;
    return { status: res?.status ?? 0, stdout: res?.stdout ?? '', stderr: res?.stderr ?? '' };
  }
  const mapped = new Promise(resolve => {
    let set = guiMapWaiters.get(pid);
    if (!set) { set = new Set(); guiMapWaiters.set(pid, set); }
    set.add(surfaceId => resolve({ mapped: true, surfaceId }));
  });
  const exited = job.result.then(res => ({ exited: true, res }));
  const first = await Promise.race([mapped, exited]);
  if (first.exited) {
    const waiters = guiMapWaiters.get(pid);
    if (waiters) guiMapWaiters.delete(pid);
    return { status: first.res?.status ?? 1, stdout: first.res?.stdout ?? '', stderr: first.res?.stderr ?? '' };
  }
  if (waitForStdoutLine && !job.getStdout().includes('\n')) {
    await Promise.race([
      new Promise(resolve => { job.onStdoutLine = resolve; }),
      new Promise(resolve => setTimeout(resolve, 1000)),
    ]);
  }
  return { status: 0, stdout: job.getStdout(), stderr: '', pid, surfaceId: first.surfaceId };
}
async function tryPresentControlRpc(reqObj) {
  kernelCtx.guiExecutor ??= await import(kernelCtx.asset('/executor-host.js'));
  const workspace = await kernelCtx.guiExecutor.currentWorkspace();
  const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
  const uid = workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid;
  if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
  const pid = kernelCtx.kernel.gui_session_helper(sid);
  const sockOp = a => kernelCtx.guiExecutor.mountSocketOp({ pid, args: a });
  const created = await sockOp({ op: 'create', sockType: 1 });
  const sockId = created.sockId;
  try {
    const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/present.sock` });
    const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
    if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'present control socket peer UID mismatch' };
    const reqLine = textEncoder.encode(JSON.stringify(reqObj) + '\n');
    await sendSocketBytes(pid, sockId, reqLine);
    const deadline = Date.now() + 10_000;
    let buf = '';
    let bufBytes = 0;
    while (Date.now() < deadline && !buf.includes('\n')) {
      const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
      if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
      const chunk = typeof r?.data === 'string'
        ? base64ToBytes(r.data)
        : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
      if (!chunk.length) break;
      bufBytes += chunk.length;
      if (bufBytes > 65_536) throw { errno: 'E2BIG', detail: 'present control reply too large' };
      buf += textDecoder.decode(chunk, { stream: true });
    }
    const nl = buf.indexOf('\n');
    if (nl < 0) throw { errno: 'EIO', detail: 'present control socket closed without reply' };
    return JSON.parse(buf.slice(0, nl));
  } finally {
    await sockOp({ op: 'close', sockId }).catch(() => {});
  }
}
async function launchPresentAndAwaitStart(argv, { waitForStdoutLine = false } = {}) {
  const pid = await kernelCtx.guiRequest('gui_start', { program: 'present-app', argv });
  const job = guiJobs.get(pid);
  if (!job) return { status: 0, stdout: '', stderr: '' };
  const mapped = new Promise(resolve => {
    let set = guiMapWaiters.get(pid);
    if (!set) { set = new Set(); guiMapWaiters.set(pid, set); }
    set.add(surfaceId => resolve({ mapped: true, surfaceId }));
  });
  const exited = job.result.then(res => ({ exited: true, res }));
  const first = await Promise.race([mapped, exited]);
  if (first.exited) {
    const waiters = guiMapWaiters.get(pid);
    if (waiters) guiMapWaiters.delete(pid);
    return { status: first.res?.status ?? 1, stdout: first.res?.stdout ?? '', stderr: first.res?.stderr ?? '' };
  }
  if (waitForStdoutLine && !job.getStdout().includes('\n')) {
    const second = await Promise.race([
      new Promise(resolve => { job.onStdoutLine = () => resolve({ stdout: true }); }),
      exited,
      new Promise(resolve => setTimeout(() => resolve({ timeout: true }), 8000)),
    ]);
    if (second?.exited) {
      return { status: second.res?.status ?? 1, stdout: second.res?.stdout ?? '', stderr: second.res?.stderr ?? '' };
    }
  }
  return { status: 0, stdout: job.getStdout(), stderr: '', pid, surfaceId: first.surfaceId };
}
async function handleWorkerDesktopPresent(entry, req) {
  const sendReply = async reply => {
    await kernelCtx.guiRequest('gui_desktop_action_reply', { id: entry.id, reply }).catch(() => {});
  };
  try {
    const mode = typeof req.mode === 'string' ? req.mode : (req.room && !req.path ? 'join' : req.path ? 'host' : 'lobby');
    let ctrlReq;
    let argv;
    let waitForStdoutLine = false;
    if (mode === 'join') {
      const room = String(req.room ?? '').trim();
      if (!room) {
        await sendReply({ done: true, status: 2, stderr: 'present: room name required\n' });
        return;
      }
      ctrlReq = { op: 'join', room };
      argv = ['--join', room];
      waitForStdoutLine = true;
    } else if (mode === 'host') {
      const path = req.path;
      if (typeof path !== 'string' || !path.startsWith('/') || path.includes('\0')) {
        await sendReply({ done: true, status: 2, stderr: 'present: invalid path\n' });
        return;
      }
      const room = typeof req.room === 'string' && req.room.trim() ? req.room.trim() : null;
      const access = typeof req.access === 'string' && req.access.trim() ? req.access.trim() : null;
      ctrlReq = { op: 'host', path, ...(room ? { room } : {}), ...(access ? { access } : {}) };
      argv = ['--host', path];
      if (room) argv.push('--room', room);
      if (access) argv.push('--access', access);
      waitForStdoutLine = true;
    } else {
      ctrlReq = { op: 'lobby' };
      argv = [];
    }

    try {
      const rep = await tryPresentControlRpc(ctrlReq);
      if (rep?.ok) {
        await sendReply({ done: true, status: 0, ...(rep.stdout ? { stdout: rep.stdout + (rep.stdout.endsWith('\n') ? '' : '\n') } : {}) });
      } else {
        await sendReply({ done: true, status: 1, stderr: `${rep?.error || 'present failed'}\n` });
      }
      return;
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
    }
    const res = await launchPresentAndAwaitStart(argv, { waitForStdoutLine });
    await sendReply({
      done: true,
      status: res.status,
      ...(res.stdout ? { stdout: res.stdout } : {}),
      ...(res.stderr ? { stderr: res.stderr } : {}),
    });
  } catch (err) {
    await sendReply({ done: true, status: 1, stderr: `${err?.detail || err?.message || err?.errno || err}\n` });
  }
}
async function handleWorkerDesktopPreview(entry, req) {
  const sendReply = async reply => {
    await kernelCtx.guiRequest('gui_desktop_action_reply', { id: entry.id, reply }).catch(() => {});
  };
  try {
    if (req.op === 'open') {
      const path = req.path;
      if (typeof path !== 'string' || !path.startsWith('/') || path.includes('\0')) {
        await sendReply({ done: true, status: 2, stderr: 'open: invalid path\n' });
        return;
      }
      try {
        const rep = await tryPreviewControlRpc({ op: 'open', path });
        if (rep?.ok) {
          await sendReply({ done: true, status: 0, ...(rep.stdout ? { stdout: rep.stdout } : {}) });
        } else {
          await sendReply({ done: true, status: 1, stderr: `${rep?.error || 'open failed'}\n` });
        }
        return;
      } catch (err) {
        if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      }
      const res = await launchPreviewAndAwaitStart(['--', path]);
      await sendReply({
        done: true,
        status: res.status,
        ...(res.stdout ? { stdout: res.stdout } : {}),
        ...(res.stderr ? { stderr: res.stderr } : {}),
      });
      return;
    }
    if (req.op === 'man') {
      if (req.command != null && (typeof req.command !== 'string' || req.command.includes('\0'))) {
        await sendReply({ done: true, status: 2, stderr: 'man: invalid command\n' });
        return;
      }
      const command = req.command || null;
      try {
        const rep = await tryPreviewControlRpc({ op: 'manual', command });
        if (rep?.ok) {
          await sendReply({ done: true, status: 0 });
        } else {
          await sendReply({ done: true, status: 1, stderr: `${rep?.error || 'man failed'}\n` });
        }
        return;
      } catch (err) {
        if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      }
      const argv = command ? ['--manual', command] : ['--manual'];
      const res = await launchPreviewAndAwaitStart(argv);
      await sendReply({
        done: true,
        status: res.status,
        ...(res.stderr ? { stderr: res.stderr } : {}),
      });
      return;
    }
  } catch (err) {
    await sendReply({ done: true, status: 1, stderr: `${err?.detail || err?.message || err?.errno || err}\n` });
  }
}
async function handleWorkerDesktopVim(entry, req) {
  const sendReply = async reply => {
    await kernelCtx.guiRequest('gui_desktop_action_reply', { id: entry.id, reply }).catch(() => {});
  };
  const path = req?.path;
  if (typeof path !== 'string' || !path.startsWith('/') || path.includes('\0')) {
    await sendReply({ done: true, status: 2, stderr: 'vim: invalid path\n' });
    return;
  }
  let editorPid = null;
  let canceled = false;
  entry.onCancel = () => {
    canceled = true;
    if (editorPid != null) {
      const job = guiJobs.get(editorPid);
      if (job && job.session === entry.session) job.job.signal(15);
    }
  };
  try {
    editorPid = await kernelCtx.guiRequest('gui_start', { program: 'editor', argv: ['--wait', '--', path] });
    const job = guiJobs.get(editorPid);
    if (canceled && job && job.session === entry.session) {
      job.job.signal(15);
    }
    if (job?.done) await job.done;
    await sendReply({ done: true, status: canceled ? 130 : 0 });
  } catch (err) {
    await sendReply({ done: true, status: 1, stderr: `vim: ${err?.detail || err?.message || err?.errno || err}\n` });
  }
}

Object.assign(kernelCtx, {
  guiPorts,
  guiPicks,
  guiJobs,
  guiRangeAssets,
  authorizedVoiceStreams,
  guiSession,
  bindingFor,
  guiCanvases,
  POWER_ACTION_TIMEOUT_MS,
  rejectPendingPowerAction,
  stopLingeringGuiJobs,
  scheduleKillReconcile,
  desktopActionClients,
  textEncoder,
  textDecoder,
  base64ToBytes,
  sendSocketBytes,
  closeDesktopActionsServer,
  MAX_TERMINAL_CTRL_REPLY_BYTES,
  stopDesktopShellForOwner,
  startAndWaitDesktopShell,
  ensureSessionDesktopActions,
  startOrRestartDesktop,
  guiInput,
  revokePort,
  GUI_APP_LOADING_LABELS,
  guiLoadingActivities,
  setGuiLoadingActivity,
  clearGuiLoadingActivity,
  waitForModalClear,
  reportGui,
  tryPreviewControlRpc,
  launchPreviewAndAwaitStart,
  tryPresentControlRpc,
  launchPresentAndAwaitStart,
});
}
