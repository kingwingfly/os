import { createPortalCloudMintCoalescer } from '../vault-host.js';

export function initPortalMint(kernelCtx) {
  const bindingFor = id => kernelCtx.bindingFor(id);
function currentPick(pick) {
  if (!pick || kernelCtx.guiPicks.get(pick.request) !== pick || !pick.session || pick.session !== kernelCtx.guiSession()) return false;
  try {
    const b = bindingFor(pick.surface), live = kernelCtx.login.current().session;
    const job = kernelCtx.guiJobs.get(b.pid);
    return b.pid === pick.pid && b.endpoint === pick.endpoint && b.session === live.id &&
      b.loginGeneration === live.generation && (!job || job.session === pick.session);
  } catch { return false; }
}
self.onGuiPickCurrent = request => currentPick(kernelCtx.guiPicks.get(request));
const guiPortals = new Map();
// Single-use host-side follow-up grants for multi-step Settings AccountPortal::CloudApi flows
// whose first step already consumed `guiActivation` (SA key commit, bootable sysroot PATCH,
// paired tag-key + tag-value creation). Strictly bound to `(surface, session, method, path)`.
const guiCloudApiGrants = [];
const SAFE_GRANT_SEG_RE = /^[A-Za-z0-9._-]{1,64}$/;
function pruneGuiCloudApiGrants(now = Date.now()) {
  for (let i = guiCloudApiGrants.length - 1; i >= 0; i--) {
    if (guiCloudApiGrants[i].expiresAt <= now) guiCloudApiGrants.splice(i, 1);
  }
}
function addGuiCloudApiGrant(surface, session, method, path, ttlMs) {
  if (!session || typeof method !== 'string' || typeof path !== 'string') return;
  const now = Date.now();
  pruneGuiCloudApiGrants(now);
  while (guiCloudApiGrants.length >= 8) guiCloudApiGrants.shift();
  guiCloudApiGrants.push({ surface, session, method, path, expiresAt: now + ttlMs });
}
function consumeGuiCloudApiGrant(surface, session, method, path) {
  if (!session) return false;
  const now = Date.now();
  pruneGuiCloudApiGrants(now);
  const idx = guiCloudApiGrants.findIndex(
    g => g.surface === surface && g.session === session && g.method === method && g.path === path,
  );
  if (idx < 0) return false;
  guiCloudApiGrants.splice(idx, 1);
  return true;
}
function clearGuiCloudApiGrants(surface = null) {
  if (surface === null) {
    guiCloudApiGrants.length = 0;
    return;
  }
  for (let i = guiCloudApiGrants.length - 1; i >= 0; i--) {
    if (guiCloudApiGrants[i].surface === surface) guiCloudApiGrants.splice(i, 1);
  }
}
const ACCOUNT_LOCAL_ONLY_ACTIONS = new Set(['status', 'switch_local_user', 'open_mounts', 'cloud_sign_out']);
// H17: Coalesce concurrent `cloud_mint_portal_auth` calls per `(sessionGen, pid, expectedUid)` so
// parallel `portal_cloud_api` bursts (e.g. `loadIamOrgData`) do not self-revoke each other's
// freshly minted credentials mid-flight, while clearing and fencing caches across sign-out,
// account changes, and token revocation.
const portalCloudMint = createPortalCloudMintCoalescer({
  mintFn: async ({ pid, expectedUid, forceRefresh, kind = 'cloud_control' }) => {
    const raw = await kernelCtx.kernel.cloud_mint_portal_auth(
      kind,
      pid >>> 0,
      expectedUid !== null ? expectedUid >>> 0 : undefined,
      undefined,
      forceRefresh,
    );
    return JSON.parse(raw);
  },
});
function resetPortalCloudSessionState({ retireAccountPortals = false } = {}) {
  kernelCtx.resetPinnedVarlinkHost();
  portalCloudMint.invalidate();
  kernelCtx.vaultHost.clearPortalVaultGrants();
  kernelCtx.clearStage0CloudEsps();
  for (const portal of [...guiPortals.values()]) {
    portal.selfSignOutGen = null;
    if (retireAccountPortals && portal.kind === 'account' && accountActionRequiresCloudAccess(portal.action)) {
      retirePortal(portal, true, true);
    }
  }
}
async function coalescePortalCloudMint(
  pid,
  expectedUid,
  forceRefresh,
  failedToken,
  expectedGen = portalCloudMint.getSessionGen(),
  kind = 'cloud_control',
) {
  return await portalCloudMint.coalesce(pid, expectedUid, forceRefresh, failedToken, expectedGen, kind);
}
function accountActionRequiresCloudAccess(action) {
  const name = action?.action;
  if (ACCOUNT_LOCAL_ONLY_ACTIONS.has(name)) return false;
  // Allow aborting/purging a pending local SA key dialog if cloud access was dropped mid-flight.
  if (name === 'finalize_sa_key' && action?.committed === false) return false;
  return true;
}
function portalAuthorized(kind, binding) {
  if (kind === 'mounts') return binding.isMounts === true;
  if (kind === 'account' || kind === 'desktop') return binding.isSettings === true;
  return false;
}
function portalMatchesLive(portal) {
  if (!portal || !portal.session || portal.session !== kernelCtx.guiSession()) return false;
  try {
    const b = bindingFor(portal.surface), live = kernelCtx.login.current().session;
    const job = kernelCtx.guiJobs.get(b.pid);
    const cloudOk = portal.kind !== 'account'
      || !accountActionRequiresCloudAccess(portal.action)
      || Boolean(b.cloudAccess);
    return b.pid === portal.pid && b.endpoint === portal.endpoint && b.uid === live.uid &&
      portalAuthorized(portal.kind, b) && cloudOk && b.session === live.id && b.loginGeneration === live.generation &&
      (!job || job.session === portal.session);
  } catch { return false; }
}
function livePortalCloudAccess(portal, { requireSameSessionGen = true, expectedSessionGen = null } = {}) {
  if (!portal || !currentPortal(portal)) return false;
  const curGen = portalCloudMint.getSessionGen();
  if (Number.isInteger(expectedSessionGen)) {
    // R7 H3 (#1087/#1088): `selfSignOutGen` is stamped only on a live `cloud_sign_out` portal
    // whose `binding.cloudAccess` was verified `true` right before `kernel.cloud_sign_out()`.
    // That call clears `p.cred.cloud_access = false` on Settings's own PID via
    // `drop_revoked_remote_token()` whenever Settings held a cached remote credential; allow the
    // matching `expectedSessionGen` while `currentPortal(portal)` and `curGen` still match.
    return portal.kind === 'account'
      && portal.action?.action === 'cloud_sign_out'
      && portal.selfSignOutGen === expectedSessionGen
      && curGen === expectedSessionGen;
  }
  try {
    if (!Boolean(bindingFor(portal.surface).cloudAccess)) return false;
  } catch {
    return false;
  }
  if (requireSameSessionGen && portal.cloudSessionGen !== curGen) {
    return false;
  }
  return true;
}
function redactAccountPortalResponse(portal, response) {
  if (
    portal.kind !== 'account'
    || response?.outcome?.status !== 'state'
    || !response.outcome.cloud
    || typeof response.outcome.cloud !== 'object'
  ) {
    return response;
  }
  // R6 M5: Only `cloud_sign_in` and `cloud_register` legitimately advance `cloudSessionGen`
  // themselves; `vault_action` and all other account actions must match the generation that
  // produced the response so a same-seat account switch cannot leak prior cloud context.
  const isSignInOrRegister = portal.action?.action === 'cloud_sign_in'
    || portal.action?.action === 'cloud_register';
  const requireSameGen = !isSignInOrRegister;
  const liveBinding = livePortalCloudAccess(portal, { requireSameSessionGen: false });
  const liveCloud = livePortalCloudAccess(portal, { requireSameSessionGen: requireSameGen });
  if (!portal.cloudAccess || !liveCloud) {
    const {
      context: _ctx,
      user_id: _uid,
      key_version: _kv,
      keyless: _kl,
      recovery_key_verified_at: _rk,
      vault_status_error: _vse,
      vault_status_code: _vsc,
      ...localCloud
    } = response.outcome.cloud;
    if (!portal.cloudAccess || !liveBinding) {
      localCloud.registration_mode = 'closed';
      localCloud.registration_enabled = false;
    }
    return {
      ...response,
      outcome: { ...response.outcome, cloud: localCloud },
    };
  }
  return response;
}
function currentPortal(portal) {
  return Boolean(portal && guiPortals.get(portal.request) === portal && portalMatchesLive(portal));
}
function canceledPortalResponse(kind, sessionChanged = false, action = null) {
  if (kind === 'mounts') {
    const isCapabilities = action?.action === 'capabilities';
    return {
      portal: 'mounts',
      outcome: sessionChanged && !isCapabilities
        ? { status: 'error', errno: 'ECANCELED', detail: 'Session changed. Choose the folder again.' }
        : { status: 'canceled', errno: 'ECANCELED' },
    };
  }
  if (kind === 'account') {
    return {
      portal: 'account',
      outcome: sessionChanged
        ? { status: 'error', errno: 'ECANCELED', detail: 'Session changed. Try again.' }
        : { status: 'canceled', errno: 'ECANCELED' },
    };
  }
  return {
    portal: 'desktop',
    outcome: { status: 'canceled', errno: 'ECANCELED' },
  };
}
function forbiddenPortalResponse(kind) {
  const safeKind = ['mounts', 'account', 'desktop'].includes(kind) ? kind : 'mounts';
  return {
    portal: safeKind,
    outcome: { status: 'error', errno: 'EACCES', detail: 'Permission denied.' },
  };
}
function retirePortal(portal, notify, sessionChanged = false, customResponse = null) {
  if (guiPortals.get(portal.request) !== portal) return;
  guiPortals.delete(portal.request);
  if (portal.vaultGrantToken) {
    kernelCtx.vaultHost.revokePortalVaultGrant(portal.vaultGrantToken);
    portal.vaultGrantToken = null;
  }
  if (notify) {
    let response = customResponse;
    if (!response && portal.kind === 'account' && (portal.action?.action === 'cloud_api' || portal.action?.action === 'verify_catalog')) {
      const reqId = Number.isInteger(portal.action.request_id) ? portal.action.request_id >>> 0 : 0;
      response = {
        portal: 'account',
        outcome: {
          status: 'cloud_api_result',
          request_id: reqId,
          http_status: sessionChanged ? 409 : 499,
          body_json: JSON.stringify({ error: sessionChanged ? 'cloud_session_changed' : 'Request cancelled (ECANCELED).' }),
        },
      };
    }
    void kernelCtx.guiInput({
      op: 'portal_result',
      request_id: portal.request,
      surface_id: portal.surface,
      response: response ?? canceledPortalResponse(portal.kind, sessionChanged, portal.action),
    }).catch(kernelCtx.reportGui);
  }
}
let nextDropRequestId = 0x400000000000;
const pickerInput = (pick, chosen, meta = {}) => kernelCtx.guiInput({
  op: 'picker_result',
  request_id: pick.request,
  surface_id: pick.surface,
  chosen,
  ...(meta.name != null ? { name: meta.name } : {}),
  ...(meta.size != null ? { size: meta.size } : {}),
  ...(meta.index != null ? { index: meta.index } : {}),
  ...(meta.total != null ? { total: meta.total } : {}),
});
function retirePick(pick, notify) {
  if (kernelCtx.guiPicks.get(pick.request) !== pick) return;
  kernelCtx.guiPicks.delete(pick.request);
  if (pick.createdPaths?.size) void unlinkPick(pick).catch(kernelCtx.reportGui);
  if (notify) {
    kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'gui-display', value: { op: 'cancel_picker', request_id: pick.request } });
    void pickerInput(pick, false).catch(kernelCtx.reportGui);
  }
}
async function unlinkPick(pick) {
  const paths = pick.createdPaths ? [...pick.createdPaths] : [pick.path];
  pick.createdPaths?.clear();
  for (const p of paths) {
    try { await kernelCtx.kernel.proc_unlinkat(1, -100, p, false); }
    catch (e) { if (e.errno !== 'ENOENT') throw e; }
  }
}
async function streamFilesToPick(pick, files) {
  const check = () => { if (!currentPick(pick)) throw { errno: 'ECANCELED' }; };
  pick.copying = true;
  const total = files.length;
  try {
    check();
    for (let index = 0; index < total; index++) {
      const file = files[index];
      if (!(file instanceof File)) throw { errno: 'EINVAL' };
      const stagePath = total > 1 ? `/run/gui/pick-${pick.request}-${index}` : pick.path;
      const fd = await kernelCtx.kernel.proc_openat(1, -100, stagePath, 1 | 64 | 128, 0o400, true);
      pick.createdPaths.add(stagePath);
      try {
        for (let offset = 0; offset < file.size; offset += 65536) {
          check();
          const chunk = new Uint8Array(await file.slice(offset, offset + 65536).arrayBuffer());
          check();
          if (await kernelCtx.kernel.kfd_write(1, fd.kfd, chunk) !== chunk.length) throw { errno: 'EIO' };
        }
      } finally { await kernelCtx.kernel.kfd_close(1, fd.kfd); }
      check();
      await pickerInput(pick, true, {
        name: file.name,
        size: file.size,
        index,
        total,
      });
    }
    // The SCM_RIGHTS commit retires the record via PickerDelivered. Reset/unmap can still cancel.
  } catch (error) {
    if (pick.createdPaths.size) await unlinkPick(pick);
    retirePick(pick, true);
    throw error;
  }
}
async function guiRequest(type, args) {
  kernelCtx.guiExecutor ??= await import(kernelCtx.asset('/executor-host.js'));
  if (type === 'gui_start_desktop') return kernelCtx.startOrRestartDesktop(false);
  if (type === 'gui_restart_desktop') return kernelCtx.startOrRestartDesktop(true);
  if (type === 'gui_desktop_action_reply') {
    const entry = kernelCtx.desktopActionClients.get(args.id);
    if (!entry || entry.closed) return null;
    if (entry.session !== kernelCtx.guiSession()) {
      entry.closed = true;
      kernelCtx.desktopActionClients.delete(args.id);
      await kernelCtx.guiExecutor.mountSocketOp({ pid: entry.pid, args: { op: 'close', sockId: entry.sockId } }).catch(() => {});
      return null;
    }
    const payload = kernelCtx.textEncoder.encode(JSON.stringify(args.reply ?? { done: true, status: 0 }) + '\n');
    try {
      await kernelCtx.sendSocketBytes(entry.pid, entry.sockId, payload);
    } finally {
      if (args.reply?.done) {
        entry.closed = true;
        kernelCtx.desktopActionClients.delete(args.id);
        await kernelCtx.guiExecutor.mountSocketOp({ pid: entry.pid, args: { op: 'close', sockId: entry.sockId } }).catch(() => {});
      }
    }
    return null;
  }
  if (type === 'gui_terminal_open_tab') {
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
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/terminal.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'terminal control socket peer UID mismatch' };
      const reqLine = kernelCtx.textEncoder.encode(JSON.stringify({
        op: 'open_tab',
        argv: Array.isArray(args.argv) && args.argv.length ? args.argv : null,
        cwd: typeof args.cwd === 'string' && args.cwd ? args.cwd : null,
      }) + '\n');
      await kernelCtx.sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? kernelCtx.base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > kernelCtx.MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'terminal control reply too large' };
        buf += kernelCtx.textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'terminal control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed terminal control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'terminal open_tab failed' };
      }
      return { ok: true, reused: true, tab: reply.tab };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      const launchArgv = [];
      if (typeof args.cwd === 'string' && args.cwd) launchArgv.push('--cwd', args.cwd);
      if (Array.isArray(args.argv) && args.argv.length) launchArgv.push('--', ...args.argv);
      const spawned = await guiRequest('gui_start', {
        program: 'terminal',
        argv: launchArgv,
        cwd: args.cwd ?? undefined,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_files_open_dir' || type === 'gui_files_refresh' || type === 'gui_files_trigger_upload') {
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid;
    if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
    const pid = kernelCtx.kernel.gui_session_helper(sid);
    const sockOp = a => kernelCtx.guiExecutor.mountSocketOp({ pid, args: a });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const reqObj = type === 'gui_files_open_dir'
      ? { op: 'open_dir', path: String(args.path ?? '/') }
      : type === 'gui_files_trigger_upload'
      ? { op: 'trigger_upload' }
      : { op: 'refresh' };
    try {
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/files.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'files control socket peer UID mismatch' };
      const reqLine = kernelCtx.textEncoder.encode(JSON.stringify(reqObj) + '\n');
      await kernelCtx.sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? kernelCtx.base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > kernelCtx.MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'files control reply too large' };
        buf += kernelCtx.textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'files control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed files control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'files control request failed' };
      }
      return { ok: true, reused: true };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      if (type === 'gui_files_refresh') return { ok: true, reused: false };
      const launchArgv = type === 'gui_files_open_dir'
        ? ['--dir', String(args.path ?? '/')]
        : ['--upload'];
      const spawned = await guiRequest('gui_start', {
        program: 'files',
        argv: launchArgv,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_mounts_focus' || type === 'gui_mounts_refresh') {
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    await kernelCtx.guiExecutor.syncMountSession?.(workspace).catch(() => {});
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid;
    if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
    const pid = kernelCtx.kernel.gui_session_helper(sid);
    const sockOp = a => kernelCtx.guiExecutor.mountSocketOp({ pid, args: a });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const tab = typeof args.tab === 'string' && args.tab ? args.tab : null;
    const reqObj = type === 'gui_mounts_focus'
      ? { op: 'focus', ...(tab ? { tab } : {}) }
      : { op: 'refresh', ...(args.reset ? { reset: true } : {}) };
    try {
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/mounts.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'mounts control socket peer UID mismatch' };
      const reqLine = kernelCtx.textEncoder.encode(JSON.stringify(reqObj) + '\n');
      await kernelCtx.sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? kernelCtx.base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > kernelCtx.MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'mounts control reply too large' };
        buf += kernelCtx.textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'mounts control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed mounts control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'mounts control request failed' };
      }
      return { ok: true, reused: true, tab: reply.tab ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      if (type === 'gui_mounts_refresh') return { ok: true, reused: false };
      const launchArgv = tab ? ['--tab', tab] : [];
      const spawned = await guiRequest('gui_start', {
        program: 'mounts',
        argv: launchArgv,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_settings_focus' || type === 'gui_settings_refresh' || type === 'gui_settings_sync_prefs') {
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid;
    if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
    const pid = kernelCtx.kernel.gui_session_helper(sid);
    const sockOp = a => kernelCtx.guiExecutor.mountSocketOp({ pid, args: a });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const section = typeof args.section === 'string' && args.section ? args.section : null;
    const reqObj = type === 'gui_settings_focus'
      ? { op: 'focus', ...(section ? { section } : {}) }
      : type === 'gui_settings_sync_prefs'
      ? {
          op: 'sync_preferences',
          theme: args.theme === 'dark' ? 'dark' : 'light',
          dock_autohide: Boolean(args.dock_autohide),
          fullscreen: Boolean(args.fullscreen),
        }
      : { op: 'refresh' };
    try {
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/settings.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'settings control socket peer UID mismatch' };
      const reqLine = kernelCtx.textEncoder.encode(JSON.stringify(reqObj) + '\n');
      await kernelCtx.sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? kernelCtx.base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > kernelCtx.MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'settings control reply too large' };
        buf += kernelCtx.textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'settings control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed settings control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'settings control request failed' };
      }
      return { ok: true, reused: true, section: reply.section ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      if (type !== 'gui_settings_focus') return { ok: true, reused: false };
      const launchArgv = section ? ['--section', section] : [];
      const spawned = await guiRequest('gui_start', {
        program: 'settings',
        argv: launchArgv,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_sysmon_focus' || type === 'gui_sysmon_refresh') {
    await kernelCtx.awaitLoginRefresh();
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    const uid = workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid;
    if (!sid || typeof uid !== 'number') throw { errno: 'EACCES' };
    const pid = kernelCtx.kernel.gui_session_helper(sid);
    const sockOp = a => kernelCtx.guiExecutor.mountSocketOp({ pid, args: a });
    const created = await sockOp({ op: 'create', sockType: 1 });
    const sockId = created.sockId;
    const tab = typeof args?.tab === 'string' && args.tab ? args.tab : null;
    const reqObj = type === 'gui_sysmon_focus'
      ? { op: 'focus', ...(tab ? { tab } : {}) }
      : { op: 'refresh' };
    try {
      const conn = await sockOp({ op: 'connect', sockId, path: `/run/user/${uid}/sysmon.sock` });
      const peerCred = conn?.peerCred ?? await sockOp({ op: 'peercred', sockId });
      if (peerCred?.uid !== uid) throw { errno: 'EACCES', detail: 'sysmon control socket peer UID mismatch' };
      const reqLine = kernelCtx.textEncoder.encode(JSON.stringify(reqObj) + '\n');
      await kernelCtx.sendSocketBytes(pid, sockId, reqLine);
      const deadline = Date.now() + 2000;
      let buf = '';
      let bufBytes = 0;
      while (Date.now() < deadline && !buf.includes('\n')) {
        const r = await sockOp({ op: 'recvmsg', sockId, sabStream: true, bufLen: 1024, maxFds: 0 });
        if (r?.wouldBlock) { await new Promise(res => setTimeout(res, 15)); continue; }
        const chunk = typeof r?.data === 'string'
          ? kernelCtx.base64ToBytes(r.data)
          : r?.data instanceof Uint8Array ? r.data : new Uint8Array(r?.data ?? []);
        if (!chunk.length) break;
        bufBytes += chunk.length;
        if (bufBytes > kernelCtx.MAX_TERMINAL_CTRL_REPLY_BYTES) throw { errno: 'E2BIG', detail: 'sysmon control reply too large' };
        buf += kernelCtx.textDecoder.decode(chunk, { stream: true });
      }
      const nl = buf.indexOf('\n');
      if (nl < 0) throw { errno: 'EIO', detail: 'sysmon control socket closed without reply' };
      let reply;
      try { reply = JSON.parse(buf.slice(0, nl)); } catch {
        throw { errno: 'EIO', detail: 'malformed sysmon control reply' };
      }
      if (!reply?.ok) {
        throw { errno: 'EIO', detail: typeof reply?.error === 'string' ? reply.error : 'sysmon control request failed' };
      }
      return { ok: true, reused: true, tab: reply.tab ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
      if (type !== 'gui_sysmon_focus') return { ok: true, reused: false };
      const launchArgv = tab ? ['--tab', tab] : [];
      const spawned = await guiRequest('gui_start', {
        program: 'sysmon',
        argv: launchArgv,
      });
      return { ok: true, reused: false, pid: spawned };
    } finally {
      await sockOp({ op: 'close', sockId }).catch(() => {});
    }
  }
  if (type === 'gui_user_settings_read') {
    await kernelCtx.awaitLoginRefresh();
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    if (!sid) return null;
    const raw = await kernelCtx.kernel.gui_read_user_settings(sid);
    try { return raw ? JSON.parse(raw) : null; } catch { return null; }
  }
  if (type === 'gui_user_settings_write') {
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    if (!sid) throw { errno: 'EACCES' };
    const theme = args.theme === 'dark' ? 'dark' : 'light';
    const dockAutohide = Boolean(args.dock_autohide);
    await kernelCtx.kernel.gui_write_user_settings(sid, theme, dockAutohide);
    return { ok: true, theme, dock_autohide: dockAutohide };
  }
  if (type === 'gui_portal_cloud_access') {
    const reqId = Number(args?.request_id);
    const portal = Number.isInteger(reqId) ? guiPortals.get(reqId) : null;
    if (!portal || portal.surface !== args?.surface_id || !currentPortal(portal)) {
      return { alive: false, cloud_access: false, cloud_session_gen: portalCloudMint.getSessionGen() };
    }
    const expectedSessionGen = Number.isInteger(args?.expected_session_gen)
      ? args.expected_session_gen
      : null;
    const cloudAccess = livePortalCloudAccess(portal, {
      requireSameSessionGen: true,
      expectedSessionGen,
    });
    return { alive: true, cloud_access: cloudAccess, cloud_session_gen: portalCloudMint.getSessionGen() };
  }
  if (type === 'gui_portal_result') {
    const { request_id, surface_id, response } = args;
    if (
      response?.portal === 'mounts' &&
      (response?.outcome?.status === 'granted' || response?.outcome?.status === 'renewed')
    ) {
      throw { errno: 'EACCES', detail: 'grant outcomes must commit atomically through gui_portal_commit' };
    }
    const portal = guiPortals.get(request_id);
    if (!portal || portal.delivering || portal.surface !== surface_id || response?.portal !== portal.kind || !currentPortal(portal)) {
      if (portal && !portal.delivering) {
        retirePortal(portal, true, Boolean(portal.session && portal.session !== kernelCtx.guiSession()));
      }
      throw { errno: 'ECANCELED' };
    }
    portal.delivering = true;
    if (portal.vaultGrantToken) {
      kernelCtx.vaultHost.revokePortalVaultGrant(portal.vaultGrantToken);
      portal.vaultGrantToken = null;
    }
    // R5 H8→M / R6 M6 & L3: Retain `portal` until `enqueueSeat` actually admits the event so any
    // backoff retry re-evaluates live `binding.cloudAccess` + cloud-session generation and strips
    // remote fields immediately before `kernel.gui_host_event`. If the portal became stale during
    // backoff while its compositor surface is still alive, deliver a sanitized cancellation so the
    // compositor's outstanding request slot never stays stranded (`EBUSY`).
    let deliveredCanceled = false;
    try {
      await kernelCtx.guiInput(() => {
        if (!currentPortal(portal)) {
          let surfaceAlive = false;
          try {
            const b = bindingFor(portal.surface);
            surfaceAlive = Boolean(b && b.pid === portal.pid && b.endpoint === portal.endpoint);
          } catch {
            surfaceAlive = false;
          }
          if (!surfaceAlive) throw { errno: 'ECANCELED' };
          deliveredCanceled = true;
          const sessionChanged = Boolean(portal.session && portal.session !== kernelCtx.guiSession());
          return {
            op: 'portal_result',
            request_id,
            surface_id,
            response: canceledPortalResponse(portal.kind, sessionChanged, portal.action),
          };
        }
        return {
          op: 'portal_result',
          request_id,
          surface_id,
          response: redactAccountPortalResponse(portal, response),
        };
      });
      if (deliveredCanceled) {
        throw { errno: 'ECANCELED' };
      }
      if (
        portal.kind === 'account'
        && portal.action?.action === 'create_sa_key'
        && response?.outcome?.status === 'sa_key_generated'
        && typeof portal.action.org_slug === 'string' && SAFE_GRANT_SEG_RE.test(portal.action.org_slug)
        && typeof portal.action.sa_id === 'string' && SAFE_GRANT_SEG_RE.test(portal.action.sa_id)
      ) {
        addGuiCloudApiGrant(
          portal.surface,
          portal.session,
          'POST',
          `/api/cloud/orgs/${portal.action.org_slug}/service-accounts/${portal.action.sa_id}/keys`,
          15_000,
        );
      }
    } finally {
      if (guiPortals.get(request_id) === portal) guiPortals.delete(request_id);
    }
    return null;
  }
  if (type === 'gui_portal_commit') {
    const { request_id, surface_id, handle } = args;
    const portal = guiPortals.get(request_id);
    if (!portal || portal.kind !== 'mounts' || !portal.mutating || portal.surface !== surface_id || !currentPortal(portal)) {
      if (portal) retirePortal(portal, true, Boolean(portal.session && portal.session !== kernelCtx.guiSession()));
      throw { errno: 'ECANCELED' };
    }
    guiPortals.delete(request_id);
    const action = portal.action;
    const VALID_CONSENT_ERRNOS = new Set([
      'EACCES', 'EPERM', 'ENOENT', 'EEXIST', 'EINVAL', 'EBUSY', 'ECANCELED', 'EIO',
      'ENODEV', 'ENOSYS', 'EOPNOTSUPP', 'ENOTCONN', 'ESTALE', 'E2BIG', 'EAGAIN', 'ETIMEDOUT',
    ]);
    const failOutcome = err => {
      const code = err?.errno === 'ENOTSUP'
        ? 'EOPNOTSUPP'
        : (typeof err?.errno === 'string' && VALID_CONSENT_ERRNOS.has(err.errno) ? err.errno : 'EIO');
      return { status: 'error', errno: code, detail: String(err?.detail ?? err?.message ?? err?.errno ?? err) };
    };
    let outcome;
    try {
      if (action?.cloud && !portal.cloudAccess) {
        outcome = { status: 'error', errno: 'EACCES', detail: 'Cloud access not permitted for this process.' };
      } else {
        const local = await kernelCtx.guiExecutor.request('source_session', {}, () => {}, () => {});
        if (!portalMatchesLive(portal) || local.uid !== portal.uid) {
          outcome = { status: 'error', errno: 'ECANCELED', detail: 'Session changed. Choose the folder again.' };
        } else if (action.action === 'pick_host_folder') {
          const res = await kernelCtx.guiExecutor.request('source_register_host', {
            loginEpoch: local.loginEpoch,
            handle,
            writable: Boolean(action.writable),
            execute: Boolean(action.execute),
            cloud: Boolean(action.cloud),
            save: Boolean(action.save),
          }, () => {}, () => {});
          outcome = {
            status: 'granted',
            source_id: res.source_id,
            label: handle?.name || 'Host folder',
            writable: Boolean(action.writable),
          };
        } else if (action.action === 'renew_host_folder') {
          await kernelCtx.guiExecutor.request('source_renew', {
            source_id: action.source_id,
            loginEpoch: local.loginEpoch,
          }, () => {}, () => {});
          outcome = { status: 'renewed', source_id: action.source_id };
        } else if (action.action === 'register_opfs') {
          const res = await kernelCtx.guiExecutor.request('source_register_opfs', {
            loginEpoch: local.loginEpoch,
            writable: Boolean(action.writable),
            execute: Boolean(action.execute),
            cloud: Boolean(action.cloud),
          }, () => {}, () => {});
          outcome = {
            status: 'granted',
            source_id: res.source_id,
            label: 'Browser storage',
            writable: Boolean(action.writable),
          };
        } else if (action.action === 'register_helper') {
          const res = await kernelCtx.guiExecutor.request('source_register_helper', {
            loginEpoch: local.loginEpoch,
            url: action.url,
            token: action.token,
            writable: Boolean(action.writable),
            execute: Boolean(action.execute),
            cloud: Boolean(action.cloud),
          }, () => {}, () => {});
          outcome = {
            status: 'granted',
            source_id: res.source_id,
            label: 'Local helper',
            writable: Boolean(action.writable),
          };
        } else if (action.action === 'register_share') {
          const shareRest = typeof action.address === 'string' && action.address.startsWith('osfs:')
            ? action.address.slice(5)
            : '';
          const dotIdx = shareRest.indexOf('.');
          const shareId = dotIdx >= 0 ? shareRest.slice(0, dotIdx) : shareRest;
          if (shareId && !kernelCtx.kernel.local_export_available(shareId) && local.relayUid == null) {
            outcome = {
              status: 'error',
              errno: 'ENOTCONN',
              detail: 'Not found in this tab. Sign in to Cloud with Shared-mount relay enabled to connect across tabs.',
            };
          } else {
            const res = await kernelCtx.guiExecutor.request('source_register_share', {
              loginEpoch: local.loginEpoch,
              address: action.address,
              password: action.password,
              writable: Boolean(action.writable),
              execute: Boolean(action.execute),
            }, () => {}, () => {});
            outcome = {
              status: 'granted',
              source_id: res.source_id,
              label: 'Shared directory',
              writable: Boolean(action.writable),
            };
          }
        } else {
          outcome = { status: 'error', errno: 'EOPNOTSUPP', detail: 'Unsupported mount consent action.' };
        }
      }
    } catch (err) {
      outcome = failOutcome(err);
    }
    await kernelCtx.guiInput({
      op: 'portal_result',
      request_id,
      surface_id,
      response: { portal: 'mounts', outcome },
    });
    return null;
  }
  if (type === 'gui_mount_transport_ready') {
    kernelCtx.mountTransportReady = true;
    return null;
  }
  if (type === 'gui_mount_transport_port') {
    const entry = kernelCtx.pendingMountTransports.get(args.id);
    if (!entry) {
      args.port?.postMessage?.({ type: 'close' });
      args.port?.close?.();
      return null;
    }
    if (args.error || !(args.port instanceof MessagePort)) {
      entry.reject({ errno: args.error || 'ENOTCONN' });
      return null;
    }
    entry.resolve(args.port);
    return null;
  }
  if (type === 'overlay_webrtc_port') {
    const entry = kernelCtx.pendingOverlayRtc.get(args.id);
    if (!entry) {
      args.port?.postMessage?.({ type: 'close' });
      args.port?.close?.();
      return null;
    }
    if (args.error || !(args.port instanceof MessagePort)) {
      entry.reject({ errno: args.error || 'ENOTCONN' });
      return null;
    }
    entry.resolve(args.port);
    return null;
  }
  if (type === 'overlay_debug_state') {
    return kernelCtx.overlayMod ? kernelCtx.overlayMod.getOverlayDebugState() : { loaded: false, activeCount: 0, endpoints: [] };
  }
  if (type === 'gui_greeter_status') {
    return kernelCtx.kernel.gui_local_lock_status();
  }
  if (type === 'gui_greeter_switch_user') {
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    if (!sid) throw { errno: 'EACCES' };
    const prevUid = workspace?.identity?.uid ?? kernelCtx.login?.current()?.session?.uid ?? 0;
    const prevGid = workspace?.identity?.gid
      ?? (kernelCtx.desktopActionsSrv?.uid === prevUid ? kernelCtx.desktopActionsSrv.gid : null)
      ?? (kernelCtx.activeDesktopShell?.uid === prevUid ? kernelCtx.activeDesktopShell.gid : null)
      ?? kernelCtx.login?.current()?.session?.gid
      ?? null;
    const prevUser = workspace?.identity?.user ?? kernelCtx.login?.current()?.session?.user ?? null;
    const prevHelperPid = kernelCtx.desktopActionsSrv?.uid === prevUid
      ? kernelCtx.desktopActionsSrv.pid
      : (kernelCtx.activeDesktopShell?.uid === prevUid ? kernelCtx.activeDesktopShell.helperPid : null);
    const username = typeof args?.username === 'string' ? args.username.trim() : '';
    const password = typeof args?.password === 'string' ? args.password : '';
    if (!username) throw { errno: 'EINVAL', message: 'Select a local account.' };
    // Codex Additional High 3: Explicitly wipe Worker vault custody BEFORE switching local UID
    // or refreshing the login session so a previous user's vault can never survive user switch!
    await kernelCtx.vaultHost.handleRpc('vault_lock', { reason: 'lock', wipeIdb: true, broadcast: true });
    // Phase 4 R2 H11 + R3 R2-H15 + R4 R3-H11: Stop any active outgoing desktop shell BEFORE
    // `gui_local_switch_user` rotates `state.account` so `sid` is still live and authorized
    // across `root <-> homed` AND `homed1 -> homed2` transitions. Never swallow teardown errors
    // when an outgoing shell is active; restore it on auth error.
    let stoppedShellOwner = null;
    if (kernelCtx.activeDesktopShell && (!prevUser || username !== prevUser || kernelCtx.activeDesktopShell.uid !== prevUid)) {
      const stopTarget = kernelCtx.activeDesktopShell.uid === prevUid
        ? {
            uid: prevUid,
            gid: prevGid ?? kernelCtx.activeDesktopShell.gid ?? null,
            sid: sid || kernelCtx.activeDesktopShell.sid || null,
            helperPid: prevHelperPid ?? kernelCtx.activeDesktopShell.helperPid ?? null,
          }
        : kernelCtx.activeDesktopShell;
      await kernelCtx.stopDesktopShellForOwner(stopTarget, kernelCtx.guiExecutor.mountSocketOp);
      stoppedShellOwner = stopTarget;
      kernelCtx.activeDesktopShell = null;
    }
    let switched;
    try {
      switched = await kernelCtx.kernel.gui_local_switch_user(username, password);
    } catch (err) {
      if (stoppedShellOwner && kernelCtx.desktopActive) {
        const restoreIsSystem = stoppedShellOwner.uid === 0;
        const restoreUnit = restoreIsSystem ? 'desktop-shell-root.service' : 'desktop-shell.service';
        try {
          await kernelCtx.startAndWaitDesktopShell({
            uid: stoppedShellOwner.uid,
            gid: stoppedShellOwner.gid,
            sid: stoppedShellOwner.sid || sid,
            helperPid: stoppedShellOwner.helperPid,
            startUnit: restoreUnit,
            context: `restore ${restoreUnit} after switch error`,
            mountSocketOp: kernelCtx.guiExecutor.mountSocketOp,
          });
        } catch (restoreErr) {
          console.warn(`failed to restore ${restoreUnit} after switch error:`, restoreErr);
        }
      }
      throw err;
    }
    // Tear down the prior UID's apps while `greeter.service` still masks the screen,
    // then stop `greeter.service` and wait for its modal surface to unmap BEFORE
    // relaunching the new UID's Files/Terminal so the compositor never rejects their
    // initial `{"t":"ready"}` DocumentMessage with EACCES.
    await self.kernelRequest('login_refresh', {
      fromServer: false,
      relaunchTerminal: true,
      deferSessionRebind: true,
      skipDesktopShellSync: true,
    });
    // Phase 4 R3 (#1358 #3): Ensure the new login session's VFS namespace and `active_session_id`
    // are initialized (`session_begin`) BEFORE calling `gui_service_control_rpc(false, nextSid, ...)`,
    // which invokes `gui_session_helper(nextSid)`.
    const nextWorkspace = await kernelCtx.guiExecutor.currentWorkspace().catch(err => {
      console.warn('currentWorkspace failed during user switch:', err);
      return null;
    });
    const nextSid = nextWorkspace?.id || kernelCtx.login?.current()?.session?.id || sid;
    const nextUid = nextWorkspace?.identity?.uid
      ?? kernelCtx.login?.current()?.session?.uid
      ?? (Number.isInteger(switched?.uid) ? switched.uid : prevUid);
    const nextGid = nextWorkspace?.identity?.gid
      ?? (Number.isInteger(switched?.gid) ? switched.gid : null);
    if (kernelCtx.activeDesktopShell && kernelCtx.activeDesktopShell.uid !== nextUid) {
      await kernelCtx.stopDesktopShellForOwner(kernelCtx.activeDesktopShell, kernelCtx.guiExecutor.mountSocketOp);
      kernelCtx.activeDesktopShell = null;
    }
    if (kernelCtx.desktopActive) {
      if (!kernelCtx.activeDesktopShell && (prevUid !== nextUid || stoppedShellOwner)) {
        if (nextUid !== 0) {
          await kernelCtx.kernel.ensure_user_session_rpc(nextSid, kernelCtx.guiExecutor.mountSocketOp);
          const startUnit = prevUid === nextUid ? 'desktop-shell.service' : 'graphical.target';
          await kernelCtx.startAndWaitDesktopShell({
            uid: nextUid,
            gid: nextGid,
            sid: nextSid,
            startUnit,
            context: `start user ${startUnit}`,
            mountSocketOp: kernelCtx.guiExecutor.mountSocketOp,
          });
        } else {
          await kernelCtx.startAndWaitDesktopShell({
            uid: 0,
            gid: 0,
            sid: nextSid,
            startUnit: 'desktop-shell-root.service',
            context: 'start desktop-shell-root.service',
            mountSocketOp: kernelCtx.guiExecutor.mountSocketOp,
          });
        }
      }
    }
    await kernelCtx.kernel.gui_service_control_rpc(
      true,
      nextSid,
      JSON.stringify({ op: 'stop', unit: 'greeter.service' }),
      kernelCtx.guiExecutor.mountSocketOp,
    );
    await kernelCtx.waitForModalClear(2500);
    const rebind = kernelCtx.pendingDeferredSessionRebind;
    kernelCtx.pendingDeferredSessionRebind = null;
    if (typeof rebind === 'function') {
      await rebind().catch(() => {});
    }
    return switched;
  }
  if (type === 'gui_greeter_start' || type === 'gui_greeter_stop') {
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    const sid = workspace?.id || kernelCtx.login?.current()?.session?.id;
    if (!sid) throw { errno: 'EACCES' };
    if (type === 'gui_greeter_stop') {
      const password = typeof args?.password === 'string' ? args.password : '';
      await kernelCtx.kernel.gui_local_unlock_verify(password);
    }
    return kernelCtx.kernel.gui_service_control_rpc(
      true,
      sid,
      JSON.stringify({ op: type === 'gui_greeter_start' ? 'start' : 'stop', unit: 'greeter.service' }),
      kernelCtx.guiExecutor.mountSocketOp,
    );
  }
  if (type === 'gui_start') {
    // Only this immutable system image can receive the host's explicit seat grant.
    const name = args.program;
    if (!['compositor', 'gui-sample-doc', 'gui-sample-pixel', 'terminal', 'files', 'mounts', 'settings', 'sysmon', 'editor', 'preview', 'present-app'].includes(name)) throw { errno: 'EINVAL' };
    const compositor = name === 'compositor';
    const workspace = await kernelCtx.guiExecutor.currentWorkspace();
    await kernelCtx.guiExecutor.syncMountSession?.(workspace).catch(() => {});
    // The host can designate a verified modal client for this login's compositor.
    // Its command line is fixed and the compositor also checks SO_PEERCRED.uid.
    const modal = args.securityRole;
    if (modal != null && (name !== 'gui-sample-doc' || !['lock','greeter'].includes(modal))) throw { errno: 'EINVAL' };
    const shell = args.shellPid == null ? null : kernelCtx.guiJobs.get(args.shellPid);
    if (args.shellPid != null && (!compositor || !shell?.modal || shell.session !== kernelCtx.guiSession())) throw { errno: 'EPERM' };
    const argv = [name, ...(compositor ? (shell ? ['--shell-pid', String(args.shellPid)] : []) : modal ? ['--role', modal] : args.argv ?? [])];
    const session = kernelCtx.guiSession();
    if (!session || workspace.id !== kernelCtx.login.current().session.id) throw { errno: 'EACCES' };
    const defaultCwd = args.cwd || kernelCtx.login.current()?.session?.home || '/';
    const isCliOnly = Array.isArray(args.argv) && args.argv.includes('--stop-present');
    const loadingId = (!isCliOnly && Object.hasOwn(kernelCtx.GUI_APP_LOADING_LABELS, name))
      ? `launch:${++kernelCtx.guiLoadingSeq}`
      : null;
    if (loadingId) {
      kernelCtx.setGuiLoadingActivity(loadingId, name, kernelCtx.GUI_APP_LOADING_LABELS[name], null);
    }
    return new Promise((resolve, reject) => {
      let pid, stderr = '', stdout = '', resolveDone, resolveResult;
      const done = new Promise(r => { resolveDone = r; });
      const result = new Promise(r => { resolveResult = r; });
      let jobEntry = null;
      kernelCtx.guiExecutor.exec([{ path: '/usr/bin/' + name, argv }], {
        workspace, cwd: defaultCwd, stdin: '', sudo: compositor || !!modal, guiSystemImage: (compositor || modal) ? name : undefined,
        ...(compositor ? { serviceGrant: { mountNamespace: 'system', devices: ['display','input'] } } : {}),
        ...(shell ? { beforeStart(_pid, image) {
          // Image admission can yield. Only the job originally nominated may receive the seat role.
          if (kernelCtx.guiJobs.get(args.shellPid) !== shell || shell.session !== kernelCtx.guiSession()) image.resolvedArgv = [name];
        } } : {}),
        onJob(job) {
          if (pid || !job.pids.length) return;
          pid = job.pids[0];
          if (loadingId) {
            const act = kernelCtx.guiLoadingActivities.get(loadingId);
            if (act) act.pid = pid;
          }
          jobEntry = {
            job, modal, session, compositor, program: name, done, result,
            getStdout: () => stdout,
            onStdoutLine: null,
          };
          kernelCtx.guiJobs.set(pid, jobEntry);
          resolve(pid);
        },
        onStdoutChunk(text) {
          stdout = (stdout + text).slice(-8192);
          if (stdout.includes('\n') && jobEntry?.onStdoutLine) {
            const fn = jobEntry.onStdoutLine;
            jobEntry.onStdoutLine = null;
            fn(stdout);
          }
        },
        onOutput(fd, text) {
          if (fd === 2) stderr = (stderr + text).slice(-2048);
          else if (fd === 1) {
            stdout = (stdout + text).slice(-8192);
            if (stdout.includes('\n') && jobEntry?.onStdoutLine) {
              const fn = jobEntry.onStdoutLine;
              jobEntry.onStdoutLine = null;
              fn(stdout);
            }
          }
        },
      }).then(res => {
        if (loadingId) kernelCtx.clearGuiLoadingActivity(loadingId);
        kernelCtx.guiJobs.delete(pid);
        const value = { program: name, pid, status: res.status, stderr, stdout: res.stdout || stdout };
        resolveResult(value);
        resolveDone();
        kernelCtx.broadcast({ v: kernelCtx.VERSION, type: 'event', event: 'gui-exit', value });
        if (!pid) reject({ errno: 'ENOEXEC', detail: stderr || 'GUI process failed to launch' });
      }, error => {
        if (loadingId) kernelCtx.clearGuiLoadingActivity(loadingId);
        kernelCtx.guiJobs.delete(pid);
        resolveResult({ status: 1, stderr: String(error?.detail ?? error?.message ?? error), stdout });
        resolveDone();
        reject(error);
      });
    });
  }
  if (type === 'gui_stop' || type === 'gui_worker_metrics') {
    const entry = kernelCtx.guiJobs.get(args.pid);
    if (!entry || entry.session !== kernelCtx.guiSession()) throw { errno: 'ESRCH' };
    if (type === 'gui_stop') { entry.job.signal(9); return; }
    if (!entry.compositor) throw { errno: 'EINVAL' };
    return kernelCtx.guiExecutor.guiWorkerMetrics(args.pid, args.start === true);
  }
  if (type === 'gui_close_app') {
    const prog = String(args.program ?? '');
    if (!['preview', 'editor', 'present-app'].includes(prog)) throw { errno: 'EINVAL' };
    const curSession = kernelCtx.guiSession();
    const stopping = [];
    for (const entry of kernelCtx.guiJobs.values()) {
      if (entry.program === prog && entry.session === curSession) {
        try { entry.job.signal(15); } catch {}
        if (entry.done) stopping.push(entry.done);
      }
    }
    if (stopping.length) {
      await Promise.race([Promise.allSettled(stopping), new Promise(r => setTimeout(r, 1500))]);
    }
    return { ok: true };
  }
  if (type === 'gui_present_open') {
    const reqObj = args.req && typeof args.req === 'object' ? args.req : { op: 'lobby' };
    try {
      const rep = await kernelCtx.tryPresentControlRpc(reqObj);
      if (!rep?.ok) throw { errno: 'EIO', detail: rep?.error || 'present request failed' };
      return { ok: true, reused: true, room: rep.room ?? null, stdout: rep.stdout ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
    }
    let argv = [];
    let waitForStdoutLine = false;
    if (reqObj.op === 'host' && typeof reqObj.path === 'string') {
      argv = ['--host', reqObj.path];
      if (reqObj.room) argv.push('--room', String(reqObj.room));
      if (reqObj.access) argv.push('--access', String(reqObj.access));
      waitForStdoutLine = true;
    } else if (reqObj.op === 'join' && typeof reqObj.room === 'string') {
      argv = ['--join', reqObj.room];
      waitForStdoutLine = true;
    }
    const res = await kernelCtx.launchPresentAndAwaitStart(argv, { waitForStdoutLine });
    if (res.status !== 0) {
      throw { errno: 'EACCES', detail: (res.stderr || 'present failed').trim() };
    }
    return { ok: true, reused: false, pid: res.pid ?? null, stdout: res.stdout || null };
  }
  if (type === 'gui_preview_open') {
    const reqObj = args.req;
    if (!reqObj || typeof reqObj !== 'object' || typeof reqObj.op !== 'string') throw { errno: 'EINVAL' };
    if (args.speaker && reqObj.op === 'open' && typeof reqObj.path === 'string') {
      const pid = await guiRequest('gui_start', { program: 'preview', argv: ['--speaker', '--', reqObj.path] });
      return { ok: true, reused: false, pid };
    }
    try {
      const rep = await kernelCtx.tryPreviewControlRpc(reqObj);
      if (!rep?.ok) throw { errno: 'EIO', detail: rep?.error || 'preview request failed' };
      return { ok: true, reused: true, stdout: rep.stdout ?? null };
    } catch (err) {
      if (!['ENOENT', 'ECONNREFUSED'].includes(err?.errno)) throw err;
    }
    let argv;
    if (reqObj.op === 'manual') {
      argv = reqObj.command ? ['--manual', String(reqObj.command)] : ['--manual'];
    } else if (reqObj.op === 'open') {
      argv = ['--', String(reqObj.path ?? '')];
    } else {
      throw { errno: 'EINVAL' };
    }
    const res = await kernelCtx.launchPreviewAndAwaitStart(argv);
    if (res.status !== 0) {
      throw { errno: 'EACCES', detail: (res.stderr || 'preview failed').trim() };
    }
    return { ok: true, reused: false, pid: res.pid ?? null, stdout: res.stdout || null };
  }
  if (type === 'gui_fullscreen_result') {
    return kernelCtx.guiInput({
      op: 'fullscreen_changed',
      surface_id: args.surface_id ?? null,
      active: Boolean(args.active),
      ...(args.error ? { error: String(args.error) } : {}),
    });
  }
  if (type === 'gui_media_event') {
    return kernelCtx.guiInput({
      op: 'media_event',
      surface_id: args.surface_id ?? null,
      payload: args.payload,
    });
  }
  if (type === 'gui_session_event') {
    const evJson = String(args.event_json ?? '');
    const sid = args.surface_id ?? null;
    if (sid != null && evJson) {
      try {
        const parsed = JSON.parse(evJson);
        const askId = parsed?.granted?.id;
        if (typeof askId === 'string' && askId) {
          let set = kernelCtx.authorizedVoiceStreams.get(sid);
          if (!set) { set = new Set(); kernelCtx.authorizedVoiceStreams.set(sid, set); }
          set.add(`voice-${askId}`);
        }
      } catch {}
    }
    return kernelCtx.guiInput({
      op: 'session_event',
      surface_id: sid,
      event_json: evJson,
    });
  }
  if (type === 'gui_viewport') return kernelCtx.guiInput({ op: 'viewport', bounds: args.bounds, mode: args.mode });
  if (type === 'gui_host_event') {
    if (['picker_result', 'external_drop', 'upload_progress', 'portal_result', 'preview_job_result', 'fullscreen_changed', 'media_event', 'session_event'].includes(args.event?.op)) throw { errno: 'EACCES' };
    return kernelCtx.guiInput(args.event);
  }
  if (type === 'gui_pixel_canvas') {
    const binding = bindingFor(args.surface_id);
    kernelCtx.guiExecutor.transferGuiCanvas(args.surface_id, args.generation, args.canvas, args.backend, args.decoration);
    kernelCtx.guiCanvases.set(args.surface_id, binding);
    return;
  }
  if (type === 'gui_revoke_port') return kernelCtx.revokePort(args.surface_id);
  if (type === 'gui_surface_port') {
    const id = args.surface_id, port = args.port;
    const binding = JSON.parse(kernelCtx.kernel.gui_surface_binding(BigInt(id)));
    if (binding.pixel || !(port instanceof MessagePort) || kernelCtx.guiPorts.has(id)) throw { errno: 'EACCES' };
    kernelCtx.guiPorts.set(id, port);
    port.onmessage = ({ data }) => {
      if (kernelCtx.guiPorts.get(id) !== port) return;
      try {
        const current = JSON.parse(kernelCtx.kernel.gui_surface_binding(BigInt(id)));
        if (current.endpoint !== binding.endpoint || current.pid !== binding.pid) return;
        if (data?.type === 'asset-read') {
          const assetId = data.asset_id;
          const reqId = data.req_id;
          const offset = Number(data.offset ?? 0);
          const length = Number(data.length ?? 0);
          const key = `${id}:${assetId}`;
          const entry = kernelCtx.guiRangeAssets.get(key);
          if (!entry || !Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length <= 0 || length > 1048576 || entry.inFlight >= 4) {
            port.postMessage({ type: 'asset-range', req_id: reqId, error: 'EINVAL' });
            return;
          }
          entry.inFlight++;
          void kernelCtx.kernel.gui_read_pinned(BigInt(entry.pin_id), BigInt(offset), length).then(
            part => {
              entry.inFlight = Math.max(0, entry.inFlight - 1);
              if (kernelCtx.guiPorts.get(id) !== port) return;
              const bytes = part instanceof Uint8Array ? part : new Uint8Array(part ?? []);
              const copy = new Uint8Array(bytes.byteLength);
              copy.set(bytes);
              port.postMessage({ type: 'asset-range', req_id: reqId, bytes: copy }, [copy.buffer]);
            },
            err => {
              entry.inFlight = Math.max(0, entry.inFlight - 1);
              if (kernelCtx.guiPorts.get(id) !== port) return;
              port.postMessage({ type: 'asset-range', req_id: reqId, error: err?.errno || 'EIO' });
            },
          );
          return;
        }
        if (data?.type !== 'message' || typeof data.text !== 'string') return;
        if (new TextEncoder().encode(data.text).length > 4096) { port.postMessage({ text: 'E2BIG' }); return; }
        void kernelCtx.guiInput({ op: 'document_message', surface_id: id, text: data.text })
          .catch(e => port.postMessage({ text: e.errno || 'EIO' }));
      } catch { /* closed socket or stale seat */ }
    };
    return;
  }
  if (type === 'gui_verify_cloud_upload') {
    const surfaceId = args.surface_id;
    const ownerPid = Number(args.owner_pid ?? 0);
    const dest = String(args.dest ?? '');
    if (surfaceId == null || !Number.isInteger(ownerPid) || ownerPid <= 0 || !dest) return false;
    return Boolean(await kernelCtx.kernel.gui_verify_cloud_upload(BigInt(surfaceId), ownerPid, dest));
  }
  if (type === 'gui_upload_progress') {
    const { request_id, surface_id, text, done, error } = args;
    const pick = kernelCtx.guiPicks.get(request_id);
    if (!pick || pick.surface !== surface_id || !currentPick(pick)) throw { errno: 'ECANCELED' };
    if (!done) pick.streaming = true;
    await kernelCtx.guiInput({
      op: 'upload_progress',
      request_id,
      surface_id,
      text: String(text ?? ''),
      done: Boolean(done),
      ...(error != null ? { error: String(error) } : {}),
    });
    if (done) retirePick(pick, false);
    return;
  }
  if (type === 'gui_external_drop') {
    const { surface_id, files } = args;
    if (!Array.isArray(files) || !files.length) return;
    if (kernelCtx.guiPicks.size > 0) throw { errno: 'EBUSY', detail: 'An upload is already in progress' };
    const session = kernelCtx.guiSession();
    if (!session) throw { errno: 'EACCES' };
    const binding = bindingFor(surface_id);
    const request_id = nextDropRequestId++;
    const pick = {
      session,
      request: request_id,
      surface: surface_id,
      path: '/run/gui/pick-' + request_id,
      pid: binding.pid,
      endpoint: binding.endpoint,
      createdPaths: new Set(),
      cloudDest: null,
    };
    kernelCtx.guiPicks.set(request_id, pick);
    if (!currentPick(pick)) {
      kernelCtx.guiPicks.delete(request_id);
      throw { errno: 'ECANCELED' };
    }
    try {
      await kernelCtx.guiInput({ op: 'external_drop', surface_id, request_id });
    } catch (err) {
      kernelCtx.guiPicks.delete(request_id);
      throw err;
    }
    await streamFilesToPick(pick, files);
    return;
  }
  if (type === 'gui_picker_result') {
    const { request_id, surface_id, file, files } = args, pick = kernelCtx.guiPicks.get(request_id);
    if (!pick || pick.surface !== surface_id || pick.copying) throw { errno: 'ECANCELED' };
    const list = Array.isArray(files) ? files : (file != null ? [file] : []);
    if (!list.length) {
      retirePick(pick, true);
      return;
    }
    await streamFilesToPick(pick, list);
    return;
  }
  throw { errno: 'EOPNOTSUPP' };
}

Object.assign(kernelCtx, {
  currentPick,
  guiPortals,
  SAFE_GRANT_SEG_RE,
  addGuiCloudApiGrant,
  consumeGuiCloudApiGrant,
  clearGuiCloudApiGrants,
  portalCloudMint,
  resetPortalCloudSessionState,
  coalescePortalCloudMint,
  accountActionRequiresCloudAccess,
  portalAuthorized,
  livePortalCloudAccess,
  currentPortal,
  forbiddenPortalResponse,
  retirePortal,
  retirePick,
  guiRequest,
});
}
