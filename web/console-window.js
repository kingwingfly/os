import { asset, verifyRelease, resolveOfflineInstalledRelease } from './release.js';
import './gui/tooltip.js';
import { attachConsole, dimensions } from './kernel/page.js';
import { createBootProfileStore, provisionedCowfsTransition } from './kernel/boot-profile.js';
import { createCowfsStore } from './kernel/cowfs-store.js';
import { createImagePager } from './kernel/image-pager.js';
import { createOfflineInstaller, registerOfflineServiceWorker } from './kernel/offline-installer.js';
import {
  claimPid1Owner,
  execPid1Boot,
  isStage2AfterSwitchRoot,
  releasePid1Owner,
  waitForPid1BootHealthy,
} from './kernel/stage1-boot.js';

const IS_WORKER = typeof WorkerGlobalScope !== 'undefined' && self instanceof WorkerGlobalScope;

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

async function sha384Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-384', bytes);
  return bytesToHex(new Uint8Array(digest));
}

function entryQualifiedId(entry) {
  if (!entry || typeof entry !== 'object') return '';
  if (typeof entry.qualified_id === 'string' && entry.qualified_id) {
    return entry.qualified_id;
  }
  const id = typeof entry.id === 'string'
    ? entry.id
    : typeof entry.entry_id === 'string'
      ? entry.entry_id
      : '';
  if (entry.source?.kind === 'cloud' && entry.source.tenant && entry.source.volume_id) {
    return `cloud:${entry.source.tenant}/${entry.source.volume_id}/${id}`;
  }
  return id ? `local:${id}` : '';
}

function isCloudEspEntry(entry) {
  if (!entry || typeof entry !== 'object') return false;
  return (
    entry.source?.kind === 'cloud'
    || (typeof entry.qualified_id === 'string' && entry.qualified_id.startsWith('cloud:'))
  );
}

function parseCloudSourceFromEntry(entry) {
  if (entry?.source?.kind === 'cloud' && entry.source.tenant && entry.source.volume_id) {
    return { tenant: entry.source.tenant, volumeId: entry.source.volume_id };
  }
  const qid = entryQualifiedId(entry);
  if (qid.startsWith('cloud:')) {
    const parts = qid.slice('cloud:'.length).split('/');
    if (parts.length === 3 && parts[0] && parts[1]) {
      return { tenant: parts[0], volumeId: parts[1] };
    }
  }
  return { tenant: '', volumeId: '' };
}

function normalizeTargetQualifiedId(id) {
  if (typeof id !== 'string' || !id) return null;
  if (id.startsWith('local:') || id.startsWith('cloud:')) return id;
  return `local:${id}`;
}

function stripLocalPrefix(id) {
  if (typeof id !== 'string') return '';
  return id.startsWith('local:') ? id.slice('local:'.length) : id;
}

function isEnoexecFailure(failureOrText) {
  if (typeof failureOrText === 'string') {
    return /\bENOEXEC\b/i.test(failureOrText) || /\bELF\b/.test(failureOrText);
  }
  if (!failureOrText || typeof failureOrText !== 'object') return false;
  if (failureOrText.errno === 'ENOEXEC') return true;
  if (failureOrText.kind === 'not_bootable') {
    const combined = `${failureOrText.message ?? ''} ${failureOrText.detail ?? ''}`;
    return /\bENOEXEC\b/i.test(combined) || /\bELF\b/.test(combined);
  }
  return false;
}

function zeroizeBufferSafe(buf) {
  if (!buf) return;
  try {
    if (buf.buffer && buf.buffer.byteLength > 0) buf.fill(0);
  } catch { /* detached or already zeroized */ }
}

// =============================================================================
// Dedicated Worker entrypoint: hosts real OPFS FileSystemSyncAccessHandle +
// strict IndexedDB + Web Locks (`os-vol:<uuid>`) + compiled `OfflineBootRuntime`
// with ZERO outbound network requests.
// =============================================================================
if (IS_WORKER) {
  let runtime = null;
  let kernel = null;
  let closingRuntime = false;
  let inFlightClosePromise = null;
  let rebootInFlight = false;
  const ONESHOT_DIRTY = Symbol('oneshot-dirty');
  let pendingLocalOneshotEntry = null;
  let oneshotWriteSeq = 0;

  // Phase 3 R9 (`R9-W2`): Serialize standalone `boot` / `reboot_with_profile` /
  // `reboot_with_boot_entry` RPCs synchronously before any `await` so concurrent reboots cannot
  // interleave `/boot/loader/oneshot` writes or double-boot after one consumes the oneshot file.
  async function withExclusiveReboot(fn) {
    if (rebootInFlight) {
      throw Object.assign(
        new Error('Standalone boot or reboot is already in progress.'),
        { errno: 'EBUSY' },
      );
    }
    rebootInFlight = true;
    try {
      return await fn();
    } finally {
      rebootInFlight = false;
    }
  }
  const CLAIM_PENDING_BOOT = Symbol('pending-volume-claim');
  let pendingVolumeClaimUuid = null;
  let wasmBindgenCached = null;
  let executorMod = null;
  let store = null;
  let pager = null;
  let workerInstaller = null;
  let lastBootArgs = null;
  let pid1Job = null;
  let pid1Promise = null;
  let pid1Owner = null;
  let pid1Ended = false;
  let pid1Error = '';
  let pid1SwitchedToStage2 = false;
  let standaloneSessionId = '';
  const kernelId = self.crypto?.randomUUID?.() ?? `standalone-${Date.now()}-${Math.random()}`;
  const pendingCrypttabPrompts = new Map();
  let nextCrypttabId = 1;
  const CRYPTTAB_PROMPT_TIMEOUT_MS = 5 * 60 * 1000;

  function cancelPendingCrypttabPrompts(reason = 'cancelled') {
    for (const [requestId, waiter] of pendingCrypttabPrompts.entries()) {
      clearTimeout(waiter.timer);
      try {
        self.postMessage({
          type: 'event',
          event: 'stage1-crypttab-prompt-closed',
          value: { requestId, reason },
        });
      } catch { /* ignore post failure */ }
      waiter.resolve(null);
    }
    pendingCrypttabPrompts.clear();
  }

  self.stage1_prompt_crypttab = async reqJson => {
    let req = {};
    try {
      req = typeof reqJson === 'string' ? JSON.parse(reqJson) : (reqJson ?? {});
    } catch {
      return null;
    }
    const requestId = `standalone-crypttab-${nextCrypttabId++}`;
    const payload = {
      requestId,
      qualifiedEntryId: String(req.qualifiedEntryId ?? req.qualified_entry_id ?? ''),
      mapperName: String(req.mapperName ?? req.mapper_name ?? ''),
      device: String(req.device ?? ''),
      attempt: Number.isInteger(req.attempt) && req.attempt > 0 ? req.attempt : 1,
      maxTries: Number.isInteger(req.maxTries ?? req.max_tries) && (req.maxTries ?? req.max_tries) > 0
        ? (req.maxTries ?? req.max_tries)
        : 1,
      readonly: Boolean(req.readonly),
      error: typeof req.error === 'string' && req.error ? req.error : null,
    };
    return new Promise(resolve => {
      const timer = setTimeout(() => {
        if (!pendingCrypttabPrompts.delete(requestId)) return;
        try {
          self.postMessage({
            type: 'event',
            event: 'stage1-crypttab-prompt-closed',
            value: { requestId, reason: 'timeout' },
          });
        } catch { /* ignore */ }
        resolve(null);
      }, CRYPTTAB_PROMPT_TIMEOUT_MS);
      pendingCrypttabPrompts.set(requestId, { resolve, timer });
      try {
        self.postMessage({
          type: 'event',
          event: 'stage1-crypttab-prompt',
          value: payload,
        });
      } catch {
        clearTimeout(timer);
        pendingCrypttabPrompts.delete(requestId);
        resolve(null);
      }
    });
  };

  // H3: Subscribe to cross-tab trust-rotation broadcasts so standalone workers also pick up
  // committed revocations immediately for live OCI pulls/mounts.
  if (typeof BroadcastChannel === 'function') {
    try {
      const trustCh = new BroadcastChannel('os-trust-sync');
      trustCh.onmessage = async ({ data: msg }) => {
        if (msg?.type !== 'trust-updated' || typeof indexedDB === 'undefined') return;
        try {
          workerInstaller ??= createOfflineInstaller();
          const st = await workerInstaller.getState();
          if (!st?.trustRoot?.rawTrustB64) return;
          const b64 = st.trustRoot.rawTrustB64.replace(/-/g, '+').replace(/_/g, '/');
          const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
          const raw = Uint8Array.from(atob(padded), c => c.charCodeAt(0));
          const committedTrustJson = new TextDecoder('utf-8', { fatal: true }).decode(raw);
          if (kernel && typeof kernel.set_trust === 'function') {
            kernel.set_trust(committedTrustJson);
          }
          if (lastBootArgs) {
            lastBootArgs.trustText = committedTrustJson;
          }
        } catch { /* keep prior verified trust on transient error */ }
      };
    } catch { /* BroadcastChannel unavailable */ }
  }

  function randomHex32() {
    return bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  }

  function parseKernelErr(error) {
    if (typeof error === 'string') {
      try {
        const parsed = JSON.parse(error);
        if (parsed && typeof parsed === 'object' && parsed.errno) {
          return Object.assign(new Error(parsed.detail ?? parsed.errno), parsed);
        }
      } catch { /* plain string */ }
    }
    if (error && typeof error === 'object' && error.errno) return error;
    return Object.assign(new Error(error?.message ?? String(error)), { errno: 'EIO' });
  }

  async function dispatchStandaloneKernel(type, args = {}) {
    if (!kernel) throw Object.assign(new Error('standalone kernel not booted'), { errno: 'ENODEV' });
    const host = kernelId;
    try {
      switch (type) {
        case 'boot_init': return JSON.parse(await kernel.boot_init(JSON.stringify(args.owner), args.token, host));
        case 'execs': {
          const stages = (args.stages ?? []).map(stage => ({
            path: stage.path,
            local: stage.local,
            runtime: stage.runtime,
            parentPid: stage.parentPid,
            sessionId: stage.sessionId,
            serviceGrant: stage.serviceGrant,
            ...(stage.remote !== undefined ? { remote: stage.remote } : {}),
            argv: stage.argv ?? [],
            env: stage.env ?? [],
            cwd: stage.cwd ?? '/',
            cgroup: stage.cgroup ?? '',
          }));
          return JSON.parse(await kernel.execs(JSON.stringify(stages), !!args.sudo, '', host));
        }
        case 'exec': {
          const [res] = await dispatchStandaloneKernel('execs', { stages: [args], sudo: args.sudo });
          if (res.err) throw res.err;
          return res.ok;
        }
        case 'reexec': {
          const image = JSON.parse(await kernel.reexec(args.pid, JSON.stringify(args.local ?? null), args.path, JSON.stringify(args.argv ?? []), JSON.stringify(args.env ?? []), args.cwd ?? '/', '', host));
          if (args.pid === 1 && (isStage2AfterSwitchRoot(kernel, args.pid) || kernel.is_service_image(1, 'init'))) {
            pid1SwitchedToStage2 = true;
            if (kernel.is_service_image(1, 'init')) await kernel.standalone_prepare_login();
          }
          if (kernel.is_service_image(args.pid, 'mountd')) await executorMod.ensureMountHost();
          return image;
        }
        case 'fork': return JSON.parse(await kernel.fork(args.pid, host, args.emptyMemory === true));
        case 'session': return JSON.parse(await kernel.session(JSON.stringify(args.pids), host));
        case 'process_call': return JSON.parse(await kernel.process_call(args.pid, JSON.stringify(args.call), host));
        case 'exit': return JSON.parse(await kernel.exit(args.pid, args.status ?? 0, args.signal ?? undefined, host));
        case 'wait': return JSON.parse(await kernel.wait(args.pid, host));
        case 'waitchild': return JSON.parse(await kernel.waitchild(args.ppid, args.pid ?? undefined, host));
        case 'kill': return JSON.parse(await kernel.kill(args.pid, args.signal ?? undefined, args.from ?? undefined, host));
        case 'poll': return JSON.parse(await kernel.poll(JSON.stringify(args.pids ?? [])));
        case 'tty_fds': return kernel.terminal(args.pid, args.tty, JSON.stringify(args.fds), host);
        case 'sync': return JSON.parse(await kernel.sync(host, JSON.stringify(args?.acknowledged ?? {})));
        case 'getpid': return JSON.parse(await kernel.getpid(args.pid));
        case 'getcreds_proc': return JSON.parse(await kernel.getcreds_proc(args.pid, host));
        case 'set_proc_cred': return JSON.parse(await kernel.set_proc_cred(args.pid, args.uid, args.gid ?? args.uid, new Uint32Array(args.groups ?? []), args.remote != null ? JSON.stringify(args.remote) : undefined, host));
        case 'reserve_memory': kernel.reserve_memory(args.pid, BigInt(args.bytes ?? 0), host); return null;
        case 'cgroup_create': return JSON.parse(await kernel.cgroup_create(args.path));
        case 'cgroup_set': return JSON.parse(await kernel.cgroup_set(args.path, args.key, args.value));
        case 'cgroup_attach': return JSON.parse(await kernel.cgroup_attach(args.pid, args.path));
        case 'cgroup_remove': return JSON.parse(await kernel.cgroup_remove(args.path));
        case 'cgroup_stat': return JSON.parse(await kernel.cgroup_stat(args.path));
        case 'cgroup_list': return JSON.parse(await kernel.cgroup_list(args.path ?? '/'));
        case 'ack_freeze': await kernel.ack_freeze(args.pid, BigInt(args.freeze_gen ?? 0), !!args.parked); return null;
        case 'request_cpu_slice': return JSON.parse(kernel.request_cpu_slice(args.pid, BigInt(args.quantum_usec ?? 4000)));
        case 'account_cpu_execution': kernel.account_cpu_execution(args.pid, BigInt(args.user_usec ?? 0), BigInt(args.system_usec ?? 0), BigInt(args.reserved_slice_usec ?? 0)); return null;
        case 'login_lifecycle': return JSON.parse(await kernel.login_session_action(JSON.stringify({ op: 'inspect' }), host));
        case 'workspace_credentials': return JSON.parse(kernel.workspace_credentials());
        case 'session_begin': return await kernel.session_begin(args.sessionId, args.uid, args.gid ?? args.uid, new Uint32Array(args.groups ?? []));
        case 'set_active_session': kernel.set_active_session(args.sessionId ?? undefined); return null;
        case 'session_end': await kernel.session_end(args.sessionId); return null;
        case 'proc_spawn_init': return await kernel.proc_spawn_init(typeof args.opts === 'string' ? args.opts : JSON.stringify(args.opts));
        case 'proc_authorize_service_grant': return kernel.proc_authorize_service_grant(args.pid);
        case 'proc_apply_service_grant': return await kernel.proc_apply_service_grant(args.pid, args.parentPid, typeof args.grant === 'string' ? args.grant : JSON.stringify(args.grant));
        case 'proc_fork': return kernel.proc_fork(args.parentPid, args.childPid, args.cloneFlags ?? 0);
        case 'proc_exec_preserve': await kernel.proc_exec_preserve(args.pid); return null;
        case 'proc_set_creds': kernel.proc_set_creds(args.pid, args.uid, args.gid, new Uint32Array(args.groups ?? []), args.token ?? undefined, args.cloudAccess !== false); return null;
        case 'proc_set_umask': return kernel.proc_set_umask(args.pid, args.umask);
        case 'proc_close_server_fds': await kernel.proc_close_server_fds(args.pid); return null;
        case 'proc_exit': await kernel.proc_exit(args.pid); return null;
        case 'sys_chdir': await kernel.sys_chdir(args.pid, args.path); return null;
        case 'sys_fchdir': await kernel.sys_fchdir(args.pid, args.kfd); return null;
        case 'sys_chroot': await kernel.sys_chroot(args.pid, args.path); return null;
        case 'sys_getcwd': return await kernel.sys_getcwd(args.pid);
        case 'sys_mount': await kernel.sys_mount(args.pid, args.source ?? undefined, args.target, args.fstype ?? undefined, BigInt(args.flags ?? 0), args.data ?? undefined); return null;
        case 'sys_umount2': await kernel.sys_umount2(args.pid, args.target, args.flags ?? 0); return null;
        case 'sys_statfs': return await kernel.sys_statfs(args.pid, args.dirfd ?? 0x7ffffffe, args.path);
        case 'sys_fstatfs': return await kernel.sys_fstatfs(args.pid, args.kfd);
        case 'sys_unshare': kernel.sys_unshare(args.pid, args.flags ?? 0); return null;
        case 'sys_setns': kernel.sys_setns(args.pid, args.kfd, args.nstype ?? 0); return null;
        case 'proc_openat': return await kernel.proc_openat(args.pid, args.dirfd, args.path, args.oflags ?? 0, args.mode ?? 0, !!args.cloexec);
        case 'proc_statat': return await kernel.proc_statat(args.pid, args.dirfd, args.path, args.follow !== false);
        case 'proc_accessat': await kernel.proc_accessat(args.pid, args.dirfd, args.path, args.amode ?? 0, args.follow !== false); return null;
        case 'proc_mkdirat': await kernel.proc_mkdirat(args.pid, args.dirfd, args.path, args.mode ?? 0o777); return null;
        case 'proc_mknodat': await kernel.proc_mknodat(args.pid, args.dirfd, args.path, args.mode, args.rdev ?? undefined); return null;
        case 'proc_unlinkat': await kernel.proc_unlinkat(args.pid, args.dirfd, args.path, !!args.removedir); return null;
        case 'proc_renameat': await kernel.proc_renameat(args.pid, args.olddirfd, args.oldpath, args.newdirfd, args.newpath, args.flags ?? 0); return null;
        case 'proc_linkat': await kernel.proc_linkat(args.pid, args.olddirfd, args.oldpath, args.newdirfd, args.newpath, !!args.follow); return null;
        case 'proc_symlinkat': await kernel.proc_symlinkat(args.pid, args.target, args.newdirfd, args.linkpath); return null;
        case 'proc_readlinkat': return await kernel.proc_readlinkat(args.pid, args.dirfd, args.path);
        case 'proc_utimensat': {
          const enc = v => (typeof v === 'string' && (v.startsWith('"') || v.startsWith('{'))) ? v : JSON.stringify(v ?? 'now');
          await kernel.proc_utimensat(args.pid, args.dirfd, args.path, enc(args.atime), enc(args.mtime), args.follow !== false);
          return null;
        }
        case 'proc_sys': {
          const batchStr = typeof args.batch === 'string' ? args.batch : JSON.stringify(args.batch);
          const res = JSON.parse(await kernel.proc_sys(args.pid, batchStr));
          if (batchStr.includes('"kill"') && executorMod?.reconcile) {
            setTimeout(() => {
              void Promise.resolve(executorMod.reconcile())
                .then(() => executorMod.reconcile())
                .catch(() => {});
            }, 0);
          }
          return res;
        }
        case 'kfd_read': return await kernel.kfd_read(args.pid, args.kfd, args.len);
        case 'kfd_write': return await kernel.kfd_write(args.pid, args.kfd, args.data instanceof Uint8Array ? args.data : new Uint8Array(args.data));
        case 'kfd_pread': return await kernel.kfd_pread(args.pid, args.kfd, args.len, BigInt(args.offset ?? 0));
        case 'kfd_pwrite': return await kernel.kfd_pwrite(args.pid, args.kfd, args.data instanceof Uint8Array ? args.data : new Uint8Array(args.data), BigInt(args.offset ?? 0));
        case 'kfd_seek': return (await kernel.kfd_seek(args.pid, args.kfd, BigInt(args.offset ?? 0), args.whence ?? 0)).toString();
        case 'kfd_readdir': return await kernel.kfd_readdir(args.pid, args.kfd);
        case 'kfd_fstat': return await kernel.kfd_fstat(args.pid, args.kfd);
        case 'kfd_ftruncate': await kernel.kfd_ftruncate(args.pid, args.kfd, BigInt(args.size ?? 0)); return null;
        case 'kfd_futimens': {
          const enc = v => (typeof v === 'string' && (v.startsWith('"') || v.startsWith('{'))) ? v : JSON.stringify(v ?? 'now');
          await kernel.kfd_futimens(args.pid, args.kfd, enc(args.atime), enc(args.mtime));
          return null;
        }
        case 'kfd_fsync': await kernel.kfd_fsync(args.pid, args.kfd, !!args.dataOnly); return null;
        case 'kfd_set_append': kernel.kfd_set_append(args.pid, args.kfd, !!args.append); return null;
        case 'kfd_is_append': return kernel.kfd_is_append(args.pid, args.kfd);
        case 'kfd_lock': await kernel.kfd_lock(args.pid, args.kfd, args.family, args.kind, BigInt(args.start ?? 0), args.end != null ? BigInt(args.end) : undefined, !!args.wait); return null;
        case 'kfd_cancel': kernel.kfd_cancel(args.pid, args.kfd); return null;
        case 'kfd_unlock': await kernel.kfd_unlock(args.pid, args.kfd, args.family, BigInt(args.start ?? 0), args.end != null ? BigInt(args.end) : undefined); return null;
        case 'kfd_test_lock': return await kernel.kfd_test_lock(args.pid, args.kfd, args.kind, BigInt(args.start ?? 0), args.end != null ? BigInt(args.end) : undefined);
        case 'kfd_dup': return kernel.kfd_dup(args.pid, args.kfd);
        case 'kfd_dup2': return await kernel.kfd_dup2(args.pid, args.oldKfd, args.newKfd);
        case 'kfd_set_cloexec': kernel.kfd_set_cloexec(args.pid, args.kfd, !!args.cloexec); return null;
        case 'kfd_is_cloexec': return kernel.kfd_is_cloexec(args.pid, args.kfd);
        case 'kfd_close': await kernel.kfd_close(args.pid, args.kfd); return null;
        case 'thread_spawn': return kernel.thread_spawn(args.tgid, args.clearChildTid ?? undefined, args.initialMask ?? 0);
        case 'thread_exit': return kernel.thread_exit(args.tgid, args.tid);
        case 'exit_group': return kernel.exit_group(args.tgid, args.callerTid, args.code ?? 0, args.signal ?? undefined);
        case 'tgkill': return kernel.tgkill(args.callerTgid, args.targetTgid, args.targetTid, args.signal);
        case 'addr_space': return kernel.addr_space(args.pid);
        case 'anon_poll': return kernel.anon_poll(args.pid, args.kfd);
        case 'uring_ring_meta': return kernel.uring_ring_meta(args.pid, args.ringKfd);
        case 'uring_enter': return await kernel.uring_enter(args.pid, args.ringKfd, typeof args.req === 'string' ? args.req : JSON.stringify(args.req));
        case 'pty_register': kernel.pty_register(args.index, args.uid ?? 0, args.gid ?? 0, args.mode ?? 0o600); return null;
        case 'pty_close': return kernel.pty_close(args.index);
        case 'proc_resolve_exec': return await kernel.proc_resolve_exec(args.pid, args.file, typeof args.argv === 'string' ? args.argv : JSON.stringify(args.argv ?? []), args.pathEnv ?? undefined, !!args.searchPath);
        case 'session_resolve_exec': return await kernel.session_resolve_exec(args.sessionId ?? '', args.file, typeof args.argv === 'string' ? args.argv : JSON.stringify(args.argv ?? []), args.cwd ?? '/', args.pathEnv ?? undefined, !!args.searchPath, !!args.sudo);
        case 'release_exec_ticket': kernel.release_exec_ticket(args.ticket); return null;
        case 'take_local_exec_bytes': return kernel.take_local_exec_bytes(args.ticket ?? args.digest, args.checkOnly);
        default:
          throw Object.assign(new Error(`unsupported standalone kernel call ${type}`), { errno: 'ENOSYS' });
      }
    } catch (err) {
      throw parseKernelErr(err);
    }
  }

  async function stopStandalonePid1() {
    if (!pid1Promise && !pid1Job) return;
    if (executorMod && pid1Job && !pid1Ended) {
      try {
        await Promise.race([
          executorMod.exec([['/usr/bin/service', 'poweroff']], {
            stdin: '',
            sudo: true,
            sessionId: standaloneSessionId || undefined,
          }).catch(() => {}),
          new Promise(r => setTimeout(r, 2500)),
        ]);
      } catch { /* fallback to signal */ }
    }
    if (pid1Promise) {
      await Promise.race([pid1Promise.catch(() => {}), new Promise(r => setTimeout(r, 2500))]);
    }
    if (pid1Job && !pid1Ended) {
      try { pid1Job.signal(15); } catch {}
      if (pid1Promise) {
        await Promise.race([pid1Promise.catch(() => {}), new Promise(r => setTimeout(r, 1000))]);
      }
      if (!pid1Ended) {
        try { pid1Job.signal(9); } catch {}
      }
    }
    pid1Job = null;
    pid1Promise = null;
    if (pid1Owner && kernel) {
      await releasePid1Owner(kernel, kernelId, pid1Owner);
    }
    pid1Owner = null;
  }

  // Phase 3 R7-H25: Retain active kernel/runtime handles and share one in-flight close
  // promise until durable close completes (`outcome?.closed !== false`), so flush failures or
  // retryable `{ closed: false }` outcomes preserve handles for retry while keeping data RPCs blocked.
  async function closeActiveRuntime() {
    cancelPendingCrypttabPrompts('shutdown');
    if (inFlightClosePromise) {
      return await inFlightClosePromise;
    }
    if (!kernel && !runtime) {
      closingRuntime = false;
      pendingVolumeClaimUuid = null;
      return null;
    }
    closingRuntime = true;
    const closePromise = (async () => {
      if (kernel) {
        const activeKernel = kernel;
        await stopStandalonePid1();
        if (executorMod) {
          if (standaloneSessionId) {
            await Promise.resolve(executorMod.endWorkspace?.(standaloneSessionId)).catch(() => {});
          }
          await Promise.resolve(executorMod.resetMountHost?.()).catch(() => {});
          await Promise.resolve(executorMod.reconcile?.()).catch(() => {});
        }
        const outcome = JSON.parse(await activeKernel.close_clean_root());
        if (outcome?.closed !== false && kernel === activeKernel) {
          kernel = null;
          self.kernel = null;
          standaloneSessionId = '';
          closingRuntime = false;
          pendingVolumeClaimUuid = null;
        }
        return outcome;
      }
      const activeRuntime = runtime;
      const outcome = await activeRuntime.close_clean_with_prune();
      if (outcome?.closed !== false && runtime === activeRuntime) {
        runtime = null;
        closingRuntime = false;
        pendingVolumeClaimUuid = null;
      }
      return outcome;
    })();
    inFlightClosePromise = closePromise;
    try {
      return await closePromise;
    } finally {
      if (inFlightClosePromise === closePromise) {
        inFlightClosePromise = null;
      }
    }
  }

  // Phase 3 R8 (`R8-H6`): Keep non-isolated `/boot/loader/oneshot` synchronized across retryable
  // close failures (`closingRuntime === true` with `runtime` still open) and in-flight closes, so
  // retrying `reboot_with_boot_entry` with entry B (or clearing to default) never boots stale A.
  async function syncLocalOneshotBeforeClose(targetOneshot) {
    if (!targetOneshot && !pendingLocalOneshotEntry) return;
    while (inFlightClosePromise) {
      try {
        await inFlightClosePromise;
      } catch {
        // Retryable prior close failure retains `runtime` for oneshot update + close retry below.
      }
    }
    if (targetOneshot) {
      const activeRuntime = runtime;
      if (!activeRuntime) {
        // Phase 3 R9 (`R9-W1`): Never drop a requested named entry and silently boot default when
        // the runtime is already closed (including closes finishing during trust refresh).
        if (pendingLocalOneshotEntry !== targetOneshot) {
          throw Object.assign(
            new Error('Runtime already closed before writing /boot/loader/oneshot for requested boot entry.'),
            { errno: 'EBUSY' },
          );
        }
        return;
      }
      const seq = ++oneshotWriteSeq;
      pendingLocalOneshotEntry = ONESHOT_DIRTY;
      await activeRuntime.write_file(
        '/boot/loader/oneshot',
        new TextEncoder().encode(`${targetOneshot}\n`),
        0o644,
        true,
      );
      if (oneshotWriteSeq !== seq || runtime !== activeRuntime || inFlightClosePromise) {
        throw Object.assign(
          new Error('Runtime closed or changed concurrently while updating /boot/loader/oneshot.'),
          { errno: 'EBUSY' },
        );
      }
      pendingLocalOneshotEntry = targetOneshot;
    } else if (pendingLocalOneshotEntry) {
      const activeRuntime = runtime;
      if (!activeRuntime || typeof activeRuntime.unlink !== 'function') {
        throw Object.assign(
          new Error('Stale /boot/loader/oneshot entry cannot be cleared before rebooting default entry.'),
          { errno: 'EBUSY' },
        );
      }
      const seq = ++oneshotWriteSeq;
      pendingLocalOneshotEntry = ONESHOT_DIRTY;
      try {
        // Phase 3 R9 (`R9-W3`): Match `write_file(..., true)` so protected `/boot/loader` under
        // non-root profiles can clear stale oneshot entries as PID 1 (`unlink_sudo`).
        await activeRuntime.unlink('/boot/loader/oneshot', true);
      } catch (err) {
        if (err?.errno !== 'ENOENT' && !/\bENOENT\b/.test(String(err?.message ?? err))) {
          throw err;
        }
      }
      if (oneshotWriteSeq !== seq || runtime !== activeRuntime || inFlightClosePromise) {
        throw Object.assign(
          new Error('Runtime closed or changed concurrently while clearing /boot/loader/oneshot.'),
          { errno: 'EBUSY' },
        );
      }
      pendingLocalOneshotEntry = null;
    }
  }

  async function ensureClosedForReboot() {
    if (inFlightClosePromise || kernel || runtime) {
      const outcome = await closeActiveRuntime();
      if (outcome?.closed === false) {
        throw Object.assign(
          new Error('Standalone root close did not complete; retry close before reboot.'),
          { errno: 'EBUSY' },
        );
      }
    }
  }

  function updatePendingVolumeClaim(baseProfile, status) {
    if (!kernel && !runtime) {
      pendingVolumeClaimUuid = null;
      return;
    }
    const transition = provisionedCowfsTransition(baseProfile, status);
    pendingVolumeClaimUuid = transition ? transition.volumeUuid : null;
  }

  async function bootStandaloneOnKernel(bootProfile, bootArgs, { expectVolumeClaim = false } = {}) {
    cancelPendingCrypttabPrompts('reboot');
    await ensureClosedForReboot();
    if (expectVolumeClaim) {
      pendingVolumeClaimUuid = CLAIM_PENDING_BOOT;
    }
    kernel = new wasmBindgenCached.Kernel('', kernelId);
    if (bootArgs.trustText && typeof kernel.set_trust === 'function') {
      kernel.set_trust(bootArgs.trustText);
    }
    self.kernel = kernel;
    if (typeof kernel.set_cgroup_effect_handler === 'function') {
      kernel.set_cgroup_effect_handler(payload => {
        try {
          const effects = JSON.parse(payload);
          if (typeof globalThis.onKernelCgroupEffects === 'function') {
            globalThis.onKernelCgroupEffects(effects);
          }
        } catch { /* ignore */ }
      });
    }
    self.wasm_bindgen = wasmBindgenCached;
    self.kernelRequest = dispatchStandaloneKernel;
    pid1Job = null;
    pid1Promise = null;
    pid1Owner = null;
    pid1Ended = false;
    pid1Error = '';
    pid1SwitchedToStage2 = false;
    standaloneSessionId = '';

    let stage1Status;
    try {
      stage1Status = JSON.parse(await kernel.boot_stage1_standalone(
        store,
        JSON.stringify(bootProfile),
        bootArgs.initramfsJson,
        bootArgs.rootTemplateJson,
        bootArgs.baseJson,
        bootArgs.extensionsJson ?? [],
        bootArgs.bootOptsJson ?? undefined,
      ));
    } finally {
      cancelPendingCrypttabPrompts('stage1_complete');
    }
    if (stage1Status.stage !== 'stage1') {
      let bootMenu = stage1Status.esp ?? null;
      if (!bootMenu && stage1Status.stage === 'stage0_menu') {
        try { bootMenu = JSON.parse(await kernel.boot_menu_inspect()); } catch { /* best-effort */ }
      }
      return { status: stage1Status, bootHealthy: false, ...(bootMenu ? { bootMenu } : {}), pagerStats: pager.stats() };
    }

    // Execute real packaged Stage 1 `/init` (`early_init.wasm`) -> `/bin/switch_root` ->
    // Stage 2 `/usr/bin/init` (`init.wasm`) as PID 1 through the shared boot path, preserving
    // PID 1 & start time, and wait for real Stage 2 PID 1 to write `/run/os/boot-healthy`!
    const execUrl = new URL(asset('/executor-host.js'), self.location.href).href;
    executorMod ??= await import(/* @vite-ignore */ execUrl);
    const proof = randomHex32();
    const { owner } = await claimPid1Owner(kernel, kernelId, proof);
    pid1Owner = owner;
    const token = randomHex32();
    pid1Promise = execPid1Boot({
      exec: executorMod.exec,
      kernelRequest: self.kernelRequest,
      owner,
      token,
      stage1: true,
      onJob: job => { pid1Job = job; },
      onOutput: (fd, text) => {
        if (fd === 2) pid1Error = (pid1Error + text).slice(-4096);
      },
    }).then(res => {
      pid1Ended = true;
      return res;
    }).catch(err => {
      pid1Ended = true;
      pid1Error = (pid1Error + `\n${err?.message ?? String(err)}`).slice(-4096);
      return { status: 1 };
    });

    const health = await waitForPid1BootHealthy({
      kernel,
      timeoutMs: 30_000,
      pollMs: 40,
      shouldStop: () => pid1Ended,
      requireStage2: true,
      isStage2Verified: () => pid1SwitchedToStage2,
    });
    cancelPendingCrypttabPrompts('pid1_complete');
    if (pid1Ended) {
      const detail = pid1Error.trim() || 'exit';
      const enoexec = isEnoexecFailure(detail);
      await stopStandalonePid1();
      let esp = null;
      try {
        esp = JSON.parse(await kernel.boot_menu_inspect());
      } catch { /* best-effort inspect for standalone Stage 0 menu */ }
      const attemptedId = bootArgs.bootEntry
        ?? esp?.active?.qualified_id
        ?? esp?.active?.entry_id
        ?? null;
      const failure = {
        kind: 'not_bootable',
        ...(enoexec ? { errno: 'ENOEXEC' } : {}),
        message: enoexec
          ? 'Executable Format Not Supported (ENOEXEC): native ELF binaries cannot execute as WebAssembly init.'
          : 'PID 1 init exited prematurely before boot-healthy.',
        detail,
        ...(attemptedId ? { entry_id: stripLocalPrefix(attemptedId), qualified_id: normalizeTargetQualifiedId(attemptedId) } : {}),
      };
      return {
        status: {
          stage: 'stage0_menu',
          failure,
          esp,
          banners: [],
        },
        bootHealthy: false,
        bootMenu: esp,
        pagerStats: pager.stats(),
      };
    }
    if (!health.healthy) {
      throw new Error(`Timed out waiting for PID 1 /usr/bin/init boot-healthy (${pid1Error.trim() || 'no stderr'})`);
    }

    const finalStatus = JSON.parse(await kernel.standalone_finalize_stage2(kernelId));
    if (finalStatus.stage === 'stage2' && finalStatus.console_proc) {
      const workspace = await executorMod.currentWorkspace();
      await executorMod.syncMountSession(workspace);
      standaloneSessionId = workspace.id;
    }
    return {
      status: finalStatus,
      bootHealthy: finalStatus.stage === 'stage2',
      pagerStats: pager.stats(),
    };
  }

  async function loadVerifiedWasmBindgen(jsBytes, wasmBytes, expectedWasmSha384) {
    const actualSha = await sha384Hex(wasmBytes);
    if (expectedWasmSha384 && actualSha !== expectedWasmSha384) {
      throw new Error(`client_kernel_bg.wasm SHA-384 mismatch (got ${actualSha}, expected ${expectedWasmSha384})`);
    }
    const jsText = new TextDecoder('utf-8', { fatal: true }).decode(jsBytes);
    const moduleSrc = `${jsText}\nexport default (typeof wasm_bindgen !== 'undefined' ? wasm_bindgen : globalThis.wasm_bindgen);\n`;
    const blobUrl = URL.createObjectURL(new Blob([moduleSrc], { type: 'text/javascript' }));
    let wasmBindgen;
    try {
      const mod = await import(/* @vite-ignore */ blobUrl);
      wasmBindgen = mod.default;
    } finally {
      URL.revokeObjectURL(blobUrl);
    }
    if (typeof wasmBindgen !== 'function') {
      throw new Error('Verified client_kernel.js did not export wasm_bindgen initializer.');
    }
    await wasmBindgen({ module_or_path: wasmBytes });
    return wasmBindgen;
  }

  function mergeProvisionedBootProfile(baseProfile, status) {
    if (!baseProfile || typeof baseProfile !== 'object') return baseProfile;
    const transition = provisionedCowfsTransition(baseProfile, status);
    if (!transition) return baseProfile;
    const next = structuredClone(baseProfile);
    next.root = {
      cow_fs: {
        volume_uuid: transition.volumeUuid,
        writer_mode: transition.writerMode ?? next.root?.cow_fs?.writer_mode ?? 'fork_on_busy',
      },
    };
    return next;
  }

  function buildStandaloneBootOptsJson(baseArgs, overrides = {}) {
    const opts = {};
    if (typeof baseArgs.trustText === 'string' && baseArgs.trustText) opts.trustJson = baseArgs.trustText;
    if (typeof baseArgs.releaseText === 'string' && baseArgs.releaseText) opts.releaseJson = baseArgs.releaseText;
    if (typeof baseArgs.releaseSigText === 'string' && baseArgs.releaseSigText) opts.releaseSig = baseArgs.releaseSigText;
    if (typeof baseArgs.kernelText === 'string' && baseArgs.kernelText) opts.kernelJson = baseArgs.kernelText;
    if (typeof baseArgs.kernelSigText === 'string' && baseArgs.kernelSigText) opts.kernelSig = baseArgs.kernelSigText;
    if (typeof baseArgs.initramfsDescText === 'string' && baseArgs.initramfsDescText) opts.initramfsDescJson = baseArgs.initramfsDescText;
    if (typeof baseArgs.initramfsSigText === 'string' && baseArgs.initramfsSigText) opts.initramfsSig = baseArgs.initramfsSigText;
    if (typeof overrides.bootEntry === 'string' && overrides.bootEntry.trim()) opts.bootEntry = overrides.bootEntry.trim();
    if (typeof overrides.cmdlineOverride === 'string' && overrides.cmdlineOverride.trim()) opts.cmdlineOverride = overrides.cmdlineOverride.trim();
    return Object.keys(opts).length > 0 ? JSON.stringify(opts) : null;
  }

  // H1: Reload the latest committed Trust v3 root from IndexedDB on every standalone/alternate-entry
  // reboot and re-verify the target release against the latest signed min_release_seq floor &
  // revocations, failing closed if the release was retired post-boot!
  async function refreshStandaloneTrustForReboot() {
    if (!lastBootArgs?.releaseId) return;
    workerInstaller ??= createOfflineInstaller();
    const verified = await workerInstaller.verifyInstalledOffline(lastBootArgs.releaseId, {
      verifyAllBlobs: false,
      verifyCache: false,
    });
    lastBootArgs.trustText = verified.trustText;
    lastBootArgs.releaseText = verified.manifestText;
    lastBootArgs.releaseSigText = verified.signatureText;
    lastBootArgs.kernelText = verified.kernelText;
    lastBootArgs.kernelSigText = verified.kernelSigText;
    lastBootArgs.initramfsDescText = verified.initramfsDescText;
    lastBootArgs.initramfsSigText = verified.initramfsSigText;
    lastBootArgs.initramfsJson = verified.imagesRaw?.[1] ?? JSON.stringify(verified.images.initramfs);
    lastBootArgs.rootTemplateJson = verified.imagesRaw?.[2] ?? JSON.stringify(verified.images.root_template);
    lastBootArgs.baseJson = verified.imagesRaw?.[3] ?? JSON.stringify(verified.images.base);
    lastBootArgs.extensionsJson = verified.imagesRaw
      ? verified.imagesRaw.slice(4)
      : [...(verified.images.sysext ?? []), ...(verified.images.confext ?? [])].map(img => JSON.stringify(img));
    lastBootArgs.bootOptsJson = buildStandaloneBootOptsJson(lastBootArgs);
    if (kernel && typeof kernel.set_trust === 'function') {
      kernel.set_trust(lastBootArgs.trustText);
    }
  }

  function requireActiveRuntime() {
    if (closingRuntime || (!kernel && !runtime)) {
      throw Object.assign(new Error('Standalone runtime is not mounted.'), { errno: 'ENODEV' });
    }
    if (pendingVolumeClaimUuid) {
      const label = typeof pendingVolumeClaimUuid === 'string' ? ` ${pendingVolumeClaimUuid}` : '';
      throw Object.assign(new Error(`Standalone volume${label} claim is pending.`), { errno: 'EBUSY' });
    }
  }

  self.onmessage = async ({ data }) => {
    const { id, cmd, args = {} } = data;
    try {
      let result;
      switch (cmd) {
        case 'stage1_crypttab_reply': {
          const reqId = typeof args.requestId === 'string' ? args.requestId : '';
          const pass = args.passphrase instanceof Uint8Array ? args.passphrase : null;
          const waiter = pendingCrypttabPrompts.get(reqId);
          if (!waiter) {
            zeroizeBufferSafe(pass);
            result = { ok: false, stale: true };
            break;
          }
          clearTimeout(waiter.timer);
          pendingCrypttabPrompts.delete(reqId);
          if (args.cancelled === true || pass === null) {
            zeroizeBufferSafe(pass);
            waiter.resolve(null);
          } else {
            waiter.resolve(pass);
          }
          result = { ok: true };
          break;
        }
        case 'boot': {
          result = await withExclusiveReboot(async () => {
            pager = createImagePager({
              fetch: async () => {
                throw Object.assign(new Error('Offline standalone boot forbids network fetches.'), { errno: 'ENOTCONN' });
              },
            });
            self.imageBlobRead = pager.imageBlobRead;
            store = createCowfsStore({ dbName: args.cowfsDbName ?? 'os-cowfs-v1' });
            wasmBindgenCached ??= await loadVerifiedWasmBindgen(
              args.clientKernelJsBytes,
              args.clientKernelWasmBytes,
              args.expectedWasmSha384,
            );
            lastBootArgs = {
              releaseId: args.releaseId ?? null,
              bootProfile: structuredClone(args.bootProfile),
              initramfsJson: args.initramfsJson,
              rootTemplateJson: args.rootTemplateJson,
              baseJson: args.baseJson,
              extensionsJson: args.extensionsJson ?? [],
              trustText: args.trustText ?? null,
              kernelText: args.kernelText ?? null,
              kernelSigText: args.kernelSigText ?? null,
              releaseText: args.releaseText ?? null,
              releaseSigText: args.releaseSigText ?? null,
              initramfsDescText: args.initramfsDescText ?? null,
              initramfsSigText: args.initramfsSigText ?? null,
              bootEntry: typeof args.bootEntry === 'string' && args.bootEntry.trim() ? args.bootEntry.trim() : null,
              bootOptsJson: args.bootOptsJson ?? null,
            };
            if (!lastBootArgs.bootOptsJson) {
              lastBootArgs.bootOptsJson = buildStandaloneBootOptsJson(lastBootArgs);
            }
            const priorProfile = structuredClone(args.bootProfile);
            const expectVolumeClaim = !priorProfile?.root?.cow_fs?.volume_uuid;
            let bootResult;
            if (globalThis.crossOriginIsolated) {
              bootResult = await bootStandaloneOnKernel(args.bootProfile, lastBootArgs, { expectVolumeClaim });
            } else {
              await syncLocalOneshotBeforeClose('');
              await ensureClosedForReboot();
              pendingLocalOneshotEntry = null;
              pendingVolumeClaimUuid = expectVolumeClaim ? CLAIM_PENDING_BOOT : null;
              runtime = await wasmBindgenCached.OfflineBootRuntime.boot(
                store,
                JSON.stringify(args.bootProfile),
                args.initramfsJson,
                args.rootTemplateJson,
                args.baseJson,
                args.extensionsJson ?? [],
                lastBootArgs.trustText ?? undefined,
                lastBootArgs.kernelText ?? undefined,
                lastBootArgs.kernelSigText ?? undefined,
                lastBootArgs.releaseText ?? undefined,
                false,
                lastBootArgs.releaseSigText ?? undefined,
                lastBootArgs.initramfsDescText ?? undefined,
                lastBootArgs.initramfsSigText ?? undefined,
              );
              bootResult = {
                status: runtime.status(),
                // Never mark a release healthy without real PID 1 readiness (Codex Finding #10).
                bootHealthy: false,
                pagerStats: pager.stats(),
              };
            }
            updatePendingVolumeClaim(priorProfile, bootResult?.status);
            // Phase 3 R5-H20: Keep cached worker bootProfile aligned with first-boot CowFS conversion
            // in both isolated and non-isolated modes until authoritative claim sync arrives.
            lastBootArgs.bootProfile = mergeProvisionedBootProfile(lastBootArgs.bootProfile, bootResult?.status);
            return bootResult;
          });
          break;
        }
        case 'sync_boot_profile': {
          if (lastBootArgs && args.bootProfile && typeof args.bootProfile === 'object') {
            lastBootArgs.bootProfile = structuredClone(args.bootProfile);
          }
          if (
            typeof args.confirmVolumeUuid === 'string'
            && args.confirmVolumeUuid
            && pendingVolumeClaimUuid === args.confirmVolumeUuid
          ) {
            pendingVolumeClaimUuid = null;
          }
          result = true;
          break;
        }
        case 'reboot_with_profile': {
          result = await withExclusiveReboot(async () => {
            await refreshStandaloneTrustForReboot();
            const priorProfile = structuredClone(args.bootProfile);
            const expectVolumeClaim = !priorProfile?.root?.cow_fs?.volume_uuid;
            lastBootArgs.bootProfile = structuredClone(priorProfile);
            let bootResult;
            if (globalThis.crossOriginIsolated) {
              bootResult = await bootStandaloneOnKernel(lastBootArgs.bootProfile, lastBootArgs, { expectVolumeClaim });
            } else {
              await syncLocalOneshotBeforeClose('');
              await ensureClosedForReboot();
              pendingLocalOneshotEntry = null;
              pendingVolumeClaimUuid = expectVolumeClaim ? CLAIM_PENDING_BOOT : null;
              runtime = await wasmBindgenCached.OfflineBootRuntime.boot(
                store,
                JSON.stringify(lastBootArgs.bootProfile),
                lastBootArgs.initramfsJson,
                lastBootArgs.rootTemplateJson,
                lastBootArgs.baseJson,
                lastBootArgs.extensionsJson ?? [],
                lastBootArgs.trustText ?? undefined,
                lastBootArgs.kernelText ?? undefined,
                lastBootArgs.kernelSigText ?? undefined,
                lastBootArgs.releaseText ?? undefined,
                false,
                lastBootArgs.releaseSigText ?? undefined,
                lastBootArgs.initramfsDescText ?? undefined,
                lastBootArgs.initramfsSigText ?? undefined,
              );
              bootResult = {
                status: runtime.status(),
                bootHealthy: false,
                pagerStats: pager.stats(),
              };
            }
            updatePendingVolumeClaim(priorProfile, bootResult?.status);
            lastBootArgs.bootProfile = mergeProvisionedBootProfile(lastBootArgs.bootProfile, bootResult?.status);
            return bootResult;
          });
          break;
        }
        case 'status':
          requireActiveRuntime();
          result = kernel ? JSON.parse(kernel.standalone_status()) : runtime.status();
          break;
        case 'boot_menu_inspect':
          requireActiveRuntime();
          result = kernel ? JSON.parse(await kernel.boot_menu_inspect()) : await runtime.boot_menu_inspect();
          break;
        case 'reboot_with_boot_entry': {
          result = await withExclusiveReboot(async () => {
            await refreshStandaloneTrustForReboot();
            // Phase 3 R5-H20: Always adopt freshly loaded IndexedDB bootProfile passed by the window
            // so standalone menu reboots reopen converted durable CowFS roots instead of provisioning
            // a second volume in either isolated or non-isolated mode.
            if (args.bootProfile && typeof args.bootProfile === 'object') {
              lastBootArgs.bootProfile = structuredClone(args.bootProfile);
            }
            const activeProfile = structuredClone(lastBootArgs.bootProfile);
            const bootOptsJson = buildStandaloneBootOptsJson(lastBootArgs, {
              bootEntry: args.bootEntry,
              cmdlineOverride: args.cmdlineOverride,
            });
            const expectVolumeClaim = !activeProfile?.root?.cow_fs?.volume_uuid;
            let bootResult;
            if (globalThis.crossOriginIsolated) {
              const nextArgs = {
                ...lastBootArgs,
                bootProfile: activeProfile,
                bootEntry: typeof args.bootEntry === 'string' && args.bootEntry.trim() ? args.bootEntry.trim() : null,
                bootOptsJson,
              };
              bootResult = await bootStandaloneOnKernel(activeProfile, nextArgs, { expectVolumeClaim });
            } else {
              if (typeof args.cmdlineOverride === 'string' && args.cmdlineOverride.trim()) {
                throw Object.assign(
                  new Error('Kernel cmdline override requires cross-origin isolation.'),
                  { errno: 'EOPNOTSUPP' },
                );
              }
              const rawEntry = typeof args.bootEntry === 'string' ? args.bootEntry.trim() : '';
              if (rawEntry.startsWith('cloud:')) {
                throw Object.assign(
                  new Error('Cloud ESP boot entries cannot be written to local /boot/loader/oneshot.'),
                  { errno: 'EOPNOTSUPP' },
                );
              }
              await syncLocalOneshotBeforeClose(rawEntry ? stripLocalPrefix(rawEntry) : '');
              await ensureClosedForReboot();
              // Phase 3 R10 (`R10-W1`): Clear before entering `OfflineBootRuntime.boot()`, which
              // durably unlinks `/boot/loader/oneshot` before fallible `switch_root`; if boot
              // rejects, same-name retry with `!activeRuntime` rejects `EBUSY` instead of silently
              // booting default, while empty-entry `''` recovery stays unwedged.
              pendingLocalOneshotEntry = null;
              pendingVolumeClaimUuid = expectVolumeClaim ? CLAIM_PENDING_BOOT : null;
              runtime = await wasmBindgenCached.OfflineBootRuntime.boot(
                store,
                JSON.stringify(activeProfile),
                lastBootArgs.initramfsJson,
                lastBootArgs.rootTemplateJson,
                lastBootArgs.baseJson,
                lastBootArgs.extensionsJson ?? [],
                lastBootArgs.trustText ?? undefined,
                lastBootArgs.kernelText ?? undefined,
                lastBootArgs.kernelSigText ?? undefined,
                lastBootArgs.releaseText ?? undefined,
                false,
                lastBootArgs.releaseSigText ?? undefined,
                lastBootArgs.initramfsDescText ?? undefined,
                lastBootArgs.initramfsSigText ?? undefined,
              );
              bootResult = {
                status: runtime.status(),
                bootHealthy: false,
                pagerStats: pager.stats(),
              };
            }
            updatePendingVolumeClaim(activeProfile, bootResult?.status);
            lastBootArgs.bootProfile = mergeProvisionedBootProfile(lastBootArgs.bootProfile, bootResult?.status);
            return bootResult;
          });
          break;
        }
        case 'exec': {
          requireActiveRuntime();
          if (kernel && executorMod) {
            const st = JSON.parse(kernel.standalone_status());
            const cp = st.console_proc;
            let output = '';
            const res = await executorMod.exec([['/bin/sh', '-c', args.line ?? '']], {
              stdin: '',
              sudo: false,
              sessionId: standaloneSessionId || undefined,
              cwd: cp?.home ?? '/',
              home: cp?.home ?? '/',
              user: cp?.user ?? 'root',
              tty: true,
              onOutput: (_fd, text) => { output += text; },
            });
            result = { code: res?.status ?? 0, output: output || (res?.stdout ?? '') };
          } else {
            result = await runtime.exec_command(args.line ?? '');
          }
          break;
        }
        case 'read_file':
          requireActiveRuntime();
          result = [...(kernel
            ? await kernel.standalone_read_file(args.path, Boolean(args.sudo))
            : await runtime.read_file(args.path, Boolean(args.sudo)))];
          break;
        case 'write_file':
          requireActiveRuntime();
          result = kernel
            ? await kernel.standalone_write_file(args.path, new Uint8Array(args.bytes), args.mode ?? 0o644, Boolean(args.sudo))
            : await runtime.write_file(args.path, new Uint8Array(args.bytes), args.mode ?? 0o644, Boolean(args.sudo));
          break;
        case 'mkdir':
          requireActiveRuntime();
          if (kernel) await kernel.standalone_mkdir(args.path, args.mode ?? 0o755, Boolean(args.sudo));
          else await runtime.mkdir(args.path, args.mode ?? 0o755, Boolean(args.sudo));
          result = true;
          break;
        case 'unlink':
          requireActiveRuntime();
          if (kernel) await kernel.standalone_unlink(args.path, Boolean(args.sudo));
          else await runtime.unlink(args.path, Boolean(args.sudo));
          result = true;
          break;
        case 'stat':
          requireActiveRuntime();
          result = kernel
            ? JSON.parse(await kernel.standalone_stat(args.path, args.follow ?? true, Boolean(args.sudo)))
            : await runtime.stat(args.path, args.follow ?? true, Boolean(args.sudo));
          break;
        case 'statfs':
          requireActiveRuntime();
          result = kernel
            ? JSON.parse(await kernel.standalone_statfs(args.path))
            : await runtime.statfs(args.path);
          break;
        case 'readdir':
          requireActiveRuntime();
          result = kernel
            ? JSON.parse(await kernel.standalone_readdir(args.path, Boolean(args.sudo)))
            : await runtime.readdir(args.path, Boolean(args.sudo));
          break;
        case 'sync_fs':
          requireActiveRuntime();
          result = kernel ? JSON.parse(await kernel.standalone_sync_fs()) : await runtime.sync_fs();
          break;
        case 'snapshot':
          requireActiveRuntime();
          result = kernel ? JSON.parse(await kernel.standalone_snapshot(args.name)) : await runtime.snapshot(args.name);
          break;
        case 'run_cowfsck':
          requireActiveRuntime();
          result = kernel
            ? JSON.parse(await kernel.standalone_run_cowfsck(store, args.volumeUuid ?? null))
            : await runtime.run_cowfsck(args.volumeUuid ?? null);
          break;
        case 'rollback_snapshot':
          requireActiveRuntime();
          await refreshStandaloneTrustForReboot();
          requireActiveRuntime();
          if (kernel) {
            const rolledUuid = await kernel.standalone_rollback_fork(store, args.snapshotName);
            const nextProfile = structuredClone(lastBootArgs.bootProfile);
            nextProfile.recovery = false;
            nextProfile.root = { cow_fs: { volume_uuid: rolledUuid, writer_mode: 'fork_on_busy' } };
            lastBootArgs.bootProfile = nextProfile;
            const rb = await bootStandaloneOnKernel(nextProfile, lastBootArgs);
            result = rb.status;
          } else {
            result = await runtime.rollback_snapshot(args.snapshotName);
          }
          break;
        case 'fork_from_recovery':
          requireActiveRuntime();
          await refreshStandaloneTrustForReboot();
          requireActiveRuntime();
          if (kernel) {
            const nextProfile = structuredClone(lastBootArgs.bootProfile);
            nextProfile.recovery = false;
            if (nextProfile.root?.cow_fs) nextProfile.root.cow_fs.writer_mode = 'fork_on_busy';
            lastBootArgs.bootProfile = nextProfile;
            const fk = await bootStandaloneOnKernel(nextProfile, lastBootArgs);
            result = fk.status;
          } else {
            result = await runtime.fork_from_recovery();
          }
          break;
        case 'reset_legacy_root_volume': {
          result = await withExclusiveReboot(async () => {
            requireActiveRuntime();
            await refreshStandaloneTrustForReboot();
            requireActiveRuntime();
            // Phase 4 R2 H9: Strictly gate legacy root deletion on active Stage 1 recovery
            // `amutable_legacy_etc_reset_required` AND exact `recovery.volume_uuid` match.
            const curStatus = kernel
              ? JSON.parse(kernel.standalone_status())
              : (typeof runtime?.status === 'function' ? runtime.status() : null);
            const rec = curStatus?.stage === 'stage1_recovery' ? curStatus?.recovery : null;
            const expectedUuid = typeof rec?.volume_uuid === 'string' ? rec.volume_uuid.trim() : '';
            if (rec?.reason?.kind !== 'amutable_legacy_etc_reset_required' || !expectedUuid) {
              throw Object.assign(
                new Error('Legacy root reset is only permitted during amutable_legacy_etc_reset_required recovery.'),
                { errno: 'EPERM' },
              );
            }
            const requestedUuid = typeof args?.volumeUuid === 'string' ? args.volumeUuid.trim() : '';
            if (requestedUuid && requestedUuid !== expectedUuid) {
              throw Object.assign(
                new Error('Requested volume UUID does not match the active legacy root recovery volume.'),
                { errno: 'EPERM' },
              );
            }
            const volumeUuid = expectedUuid;
            if (!volumeUuid || volumeUuid === 'os-esp-boot-v1' || volumeUuid.includes('\0') || volumeUuid.includes('/')) {
              throw Object.assign(new Error('Missing or invalid legacy root volume UUID.'), { errno: 'EINVAL' });
            }
            if (kernel && typeof kernel.boot_reset_root_volume === 'function') {
              await kernel.boot_reset_root_volume(volumeUuid);
              const nextProfile = structuredClone(lastBootArgs.bootProfile);
              nextProfile.recovery = false;
              nextProfile.default_user = 'root';
              if (nextProfile.root?.cow_fs) nextProfile.root.cow_fs.volume_uuid = null;
              lastBootArgs.bootProfile = nextProfile;
              const rb = await bootStandaloneOnKernel(nextProfile, lastBootArgs);
              lastBootArgs.bootProfile = mergeProvisionedBootProfile(lastBootArgs.bootProfile, rb?.status);
              return rb.status;
            }
            if (runtime && typeof runtime.reset_legacy_root_volume === 'function') {
              const st = await runtime.reset_legacy_root_volume(volumeUuid);
              const nextProfile = structuredClone(lastBootArgs.bootProfile);
              nextProfile.recovery = false;
              nextProfile.default_user = 'root';
              if (nextProfile.root?.cow_fs) {
                nextProfile.root.cow_fs.volume_uuid = st?.mounted_root?.volume_uuid ?? null;
              }
              lastBootArgs.bootProfile = mergeProvisionedBootProfile(nextProfile, st);
              return st;
            }
            throw Object.assign(new Error('Runtime does not support reset_legacy_root_volume.'), { errno: 'ENOSYS' });
          });
          break;
        }
        case 'switch_root_attempt':
          requireActiveRuntime();
          if (kernel) await kernel.standalone_switch_root_attempt(args.callerPid, args.newroot, args.initPath);
          else await runtime.switch_root_attempt(args.callerPid, args.newroot, args.initPath);
          result = true;
          break;
        case 'list_volumes':
          result = await store.listVolumes({ probeLocks: args.probeLocks ?? true });
          break;
        case 'flush_for_suspend':
          result = (closingRuntime || pendingVolumeClaimUuid)
            ? null
            : kernel
              ? JSON.parse(await kernel.flush_root())
              : (runtime ? await runtime.flush_for_suspend() : null);
          break;
        case 'close_clean_with_prune':
          result = await closeActiveRuntime();
          break;
        default:
          throw new Error(`Unknown standalone worker command: ${cmd}`);
      }
      self.postMessage({ id, ok: true, result });
    } catch (err) {
      const e = parseKernelErr(err);
      self.postMessage({
        id,
        ok: false,
        errno: e?.errno ?? null,
        message: e?.detail ?? e?.message ?? String(err),
      });
    }
  };
}

// =============================================================================
// Window entrypoint: preserves exact attached-terminal behavior when opened
// from a parent terminal (`window.opener`) or when no offline Release v2 is
// installed; otherwise boots Stage 0 -> Stage 1 -> os-cowfs -> switch_root ->
// Stage 2 standalone offline console with ZERO outbound network requests.
// =============================================================================

function runAttachedConsole(owner) {
  const nonce = crypto.randomUUID();
  let listener, peer, activeInput, connected = false, ended = false, access = 'view', state = 'running';
  let status = owner ? 'Connecting to the selected command…' : 'Open this window from a running terminal.';
  const emit = value => listener?.(value);
  const notify = () => emit({ type: 'status', text: status, live: connected && !ended, input: !!activeInput && !ended });
  const left = () => { try { owner?.postMessage({ type: 'os-console-left', nonce }, location.origin); } catch { /* owner gone */ } };
  const close = message => {
    if (ended) return;
    ended = true; connected = false; activeInput = null; status = message; clearTimeout(timeout); notify(); left();
  };
  const describe = () => { if (ended) return; status = state === 'stopped' ? 'Command stopped' : access === 'view' ? 'View only · live output' : activeInput ? 'Keyboard connected' : 'Waiting for foreground input'; notify(); };
  const fit = () => {
    if (!activeInput || ended) return;
    const viewport = document.querySelector('.console-window .transcript');
    if (viewport) void activeInput.resize(dimensions(viewport)).catch(() => {});
  };
  const timeout = owner ? setTimeout(() => close('The connection timed out. Open a new window from the original terminal.'), 30_000) : null;
  window.addEventListener('message', async event => {
    if (ended || connected || !listener || event.origin !== location.origin || event.source !== owner || event.data?.nonce !== nonce) return;
    if (event.data.type === 'os-console-error') { close('The selected command is no longer available.'); return; }
    if (event.data.type !== 'os-console-port' || event.ports.length !== 1) return;
    connected = true; clearTimeout(timeout);
    try {
      peer = await attachConsole(event.ports[0], {
        onOutput: (fd, text) => emit({ type: 'output', text }),
        onMode: mode => emit({ type: 'mode', echo: mode.echo }),
        onSize: size => emit({ type: 'size', columns: size.columns, rows: size.rows }),
        onState: value => { state = value; if (peer) describe(); },
        onTty: input => { activeInput = input; if (peer) { describe(); requestAnimationFrame(fit); } },
        onClose: error => close(error.errno === 'EPIPE' ? 'Command ended' : error.errno === 'ECANCELED' ? 'Sharing ended' : error.errno === 'EOVERFLOW' ? 'Disconnected: output arrived too quickly.' : 'Connection lost. The original window may have closed.'),
      });
      if (ended) { await peer.detach(); return; }
      access = peer.access; describe(); requestAnimationFrame(fit);
    } catch { close('The connection could not be established. Open a new window to try again.'); }
  });
  let writing = Promise.resolve(), queued = 0;
  window.osConsole = {
    listen(callback) {
      listener = callback; notify();
      if (owner) owner.postMessage({ type: 'os-console-ready', nonce }, location.origin);
      const viewport = document.querySelector('.console-window .transcript');
      if (viewport) new ResizeObserver(fit).observe(viewport);
    },
    send(operation, text) {
      if (!activeInput || ended) return;
      const input = activeInput;
      if (queued + text.length > 65536) { status = 'Input is too large; paste a smaller amount.'; notify(); return; }
      queued += text.length;
      writing = writing.then(async () => {
        if (input !== activeInput || ended) return;
        for (let at = 0; at < text.length;) {
          if (input !== activeInput || ended) return;
          let end = Math.min(at + 4096, text.length);
          if (end < text.length && /[\uD800-\uDBFF]/.test(text[end - 1]) && /[\uDC00-\uDFFF]/.test(text[end])) end--;
          await input[operation === 'reply' ? 'reply' : 'write'](text.slice(at, end)); at = end;
        }
      }).catch(() => { if (!ended) { status = 'Input is unavailable; use the original window to restore control.'; notify(); } })
        .finally(() => { queued -= text.length; });
    },
    detach() { void peer?.detach().catch(() => {}); close('Disconnected. The command remains in the original window.'); },
  };
  window.addEventListener('pagehide', () => { void peer?.detach().catch(() => {}); left(); });
  verifyRelease()
    .then(() => import('./pkg/frontend.js'))
    .then(mod => mod.default())
    .catch(() => {
      document.getElementById('app').textContent = 'The terminal could not load. Close this window and try again.';
      left();
    });
}

function createWorkerRpc() {
  const worker = new Worker(import.meta.url, { type: 'module' });
  const pending = new Map();
  const listeners = new Map();
  let nextId = 1;
  worker.onmessage = ({ data }) => {
    if (data?.type === 'event' && typeof data.event === 'string') {
      for (const fn of listeners.get(data.event) ?? []) {
        try { fn(data.value); } catch { /* ignore listener failure */ }
      }
      return;
    }
    const waiter = pending.get(data.id);
    if (!waiter) return;
    pending.delete(data.id);
    if (data.ok) {
      waiter.resolve(data.result);
    } else {
      waiter.reject(Object.assign(new Error(data.message || 'Worker error'), { errno: data.errno }));
    }
  };
  worker.onerror = err => {
    for (const waiter of pending.values()) {
      waiter.reject(new Error(err.message || 'Standalone boot worker crashed'));
    }
    pending.clear();
  };
  function call(cmd, args = {}, transfer = []) {
    return new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      worker.postMessage({ id, cmd, args }, transfer);
    });
  }
  function on(event, fn) {
    if (!listeners.has(event)) listeners.set(event, new Set());
    listeners.get(event).add(fn);
    return () => listeners.get(event)?.delete(fn);
  }
  return { worker, call, on };
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'className') node.className = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
  }
  for (const child of children) {
    if (child == null) continue;
    node.append(typeof child === 'string' ? document.createTextNode(child) : child);
  }
  return node;
}

function resolveConsoleTheme() {
  try {
    const stored = localStorage.getItem('os-theme');
    if (stored === 'dark' || stored === 'light') return stored;
  } catch {}
  try {
    if (window.matchMedia?.('(prefers-color-scheme: dark)').matches) return 'dark';
  } catch {}
  return document.documentElement?.dataset?.theme === 'dark' ? 'dark' : 'light';
}

function applyConsoleTheme(next, { persist = false } = {}) {
  const normalized = next === 'dark' ? 'dark' : 'light';
  document.documentElement.dataset.theme = normalized;
  if (persist) {
    try { localStorage.setItem('os-theme', normalized); } catch {}
    window.dispatchEvent(new CustomEvent('os:theme', { detail: normalized }));
  }
  return normalized;
}

async function runStandaloneOfflineBoot(params) {
  document.title = 'Standalone Console · OS';
  let currentTheme = applyConsoleTheme(resolveConsoleTheme(), { persist: false });
  const app = document.getElementById('app');
  app.removeAttribute('data-attached-console');
  app.setAttribute('data-standalone-console', '1');

  const profileStore = createBootProfileStore();
  const installer = createOfflineInstaller();
  const cowfsDbName = params.get('cowfs_db') || 'os-cowfs-v1';
  const rpc = createWorkerRpc();
  let currentStatus = null;
  let bootMeta = null;
  let bootMenuData = null;
  let bootMenuVisible = params.get('bootmenu') === '1';
  let bootMenuSelectedIdx = 0;
  let bootMenuEditing = false;
  let bootMenuCmdlineDraft = '';
  let bootMenuBusy = false;
  let activeCrypttabPrompt = null;
  let crypttabSubmitting = false;
  let crypttabOverlayEl = null;
  let closed = false;
  let inFlightCloseRpc = null;
  let inFlightCloseClean = null;

  function requestCloseClean() {
    if (inFlightCloseRpc) return inFlightCloseRpc;
    const pending = rpc.call('close_clean_with_prune');
    inFlightCloseRpc = pending;
    pending.then(
      () => { if (inFlightCloseRpc === pending) inFlightCloseRpc = null; },
      () => { if (inFlightCloseRpc === pending) inFlightCloseRpc = null; },
    );
    return pending;
  }

  const transcriptLines = [];

  function unmountCrypttabModal() {
    if (crypttabOverlayEl) {
      const input = crypttabOverlayEl.querySelector('[data-crypttab-input]');
      if (input) input.value = '';
      crypttabOverlayEl.remove();
      crypttabOverlayEl = null;
    }
  }

  async function submitCrypttabPassphrase(inputEl) {
    const prompt = activeCrypttabPrompt;
    if (!prompt || crypttabSubmitting) return;
    crypttabSubmitting = true;
    const submitBtn = crypttabOverlayEl?.querySelector('[data-crypttab-submit]');
    const cancelBtn = crypttabOverlayEl?.querySelector('[data-crypttab-cancel]');
    if (submitBtn) submitBtn.disabled = true;
    if (cancelBtn) cancelBtn.disabled = true;
    const val = inputEl ? inputEl.value : '';
    const rawBuf = new Uint8Array(val.length * 3 + 16);
    let passBuf = null;
    try {
      const { written } = new TextEncoder().encodeInto(val, rawBuf);
      passBuf = new Uint8Array(written);
      passBuf.set(rawBuf.subarray(0, written));
      if (inputEl) inputEl.value = '';
      rawBuf.fill(0);
      await rpc.call(
        'stage1_crypttab_reply',
        { requestId: prompt.requestId, cancelled: false, passphrase: passBuf },
        [passBuf.buffer],
      );
      if (activeCrypttabPrompt?.requestId === prompt.requestId) {
        activeCrypttabPrompt = null;
        unmountCrypttabModal();
      }
    } catch {
      if (activeCrypttabPrompt?.requestId === prompt.requestId) {
        activeCrypttabPrompt = null;
        unmountCrypttabModal();
      }
    } finally {
      if (inputEl) inputEl.value = '';
      rawBuf.fill(0);
      zeroizeBufferSafe(passBuf);
      crypttabSubmitting = false;
    }
  }

  async function cancelCrypttabPrompt(inputEl = null) {
    const prompt = activeCrypttabPrompt;
    if (!prompt || crypttabSubmitting) return;
    crypttabSubmitting = true;
    if (inputEl) inputEl.value = '';
    const existingInput = crypttabOverlayEl?.querySelector('[data-crypttab-input]');
    if (existingInput) existingInput.value = '';
    activeCrypttabPrompt = null;
    unmountCrypttabModal();
    try {
      await rpc.call('stage1_crypttab_reply', {
        requestId: prompt.requestId,
        cancelled: true,
        passphrase: null,
      });
    } catch { /* ignore late cancel failure */ }
    finally {
      crypttabSubmitting = false;
    }
  }

  function mountCrypttabModal() {
    const prompt = activeCrypttabPrompt;
    unmountCrypttabModal();
    if (!prompt || closed) return;
    const titleId = `sc-crypttab-title-${String(prompt.requestId).replace(/[^A-Za-z0-9_-]/g, '')}`;
    const inputId = `sc-crypttab-input-${String(prompt.requestId).replace(/[^A-Za-z0-9_-]/g, '')}`;
    const input = el('input', {
      id: inputId,
      className: 'standalone-input',
      type: 'password',
      name: 'passphrase',
      autocomplete: 'off',
      spellcheck: 'false',
      required: 'required',
      placeholder: 'Enter volume passphrase',
      'data-crypttab-input': '1',
    });
    const metaRow = (label, value, attr) => el('div', { className: 'standalone-crypttab-row' },
      el('dt', {}, label),
      el('dd', {}, el('code', attr ? { [attr]: value } : {}, value)),
    );
    const meta = el('dl', { className: 'standalone-crypttab-meta' },
      metaRow('Locked Boot Entry', prompt.qualifiedEntryId || '(unknown)', 'data-crypttab-entry-id'),
      metaRow('Mapper', prompt.mapperName ? `/dev/mapper/${prompt.mapperName}` : '(unknown)', 'data-crypttab-mapper'),
      metaRow('Device', prompt.device || '(unknown)', 'data-crypttab-device'),
      metaRow('Attempt', `${prompt.attempt} / ${prompt.maxTries}`, 'data-crypttab-attempt'),
    );
    const form = el('form', {
      className: 'standalone-crypttab-form',
      'data-crypttab-form': '1',
      onSubmit: ev => {
        ev.preventDefault();
        void submitCrypttabPassphrase(input);
      },
    },
      el('label', { for: inputId, className: 'standalone-boot-hint' },
        'Volume Passphrase',
        el('span', {
          className: 'info-tip',
          tabindex: '0',
          role: 'img',
          'aria-label': 'More info',
          'data-tooltip': 'LUKS2 encrypted volume passphrase',
        }, 'i'),
      ),
      input,
      el('div', { className: 'standalone-crypttab-actions' },
        el('button', {
          className: 'standalone-btn primary',
          type: 'submit',
          'data-crypttab-submit': '1',
        }, 'Unlock'),
        el('button', {
          className: 'standalone-btn',
          type: 'button',
          'data-crypttab-cancel': '1',
          'data-tooltip': 'Cancel unlock (Esc)',
          onClick: () => { void cancelCrypttabPrompt(input); },
        }, 'Cancel'),
      ),
    );
    const head = el('div', { className: 'standalone-crypttab-head' },
      el('h2', {
        id: titleId,
        className: 'standalone-crypttab-title',
        'data-tooltip': 'Stage 1 crypttab volume unlock',
        'data-tooltip-align': 'start',
      }, 'Unlock Encrypted Volume'),
      prompt.readonly ? el('span', { className: 'standalone-badge ro', 'data-crypttab-readonly': '1' }, 'Read-Only') : null,
    );
    const errBox = prompt.error
      ? el('div', { className: 'standalone-crypttab-error', role: 'alert', 'data-crypttab-error': '1' }, prompt.error)
      : null;
    const dialog = el('div', {
      className: 'standalone-crypttab-dialog',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-labelledby': titleId,
    }, head, meta, errBox, form);
    const backdrop = el('div', {
      className: 'standalone-crypttab-backdrop',
      'data-stage1-crypttab-modal': '1',
      'data-crypttab-request-id': prompt.requestId,
    }, dialog);
    document.body.append(backdrop);
    crypttabOverlayEl = backdrop;
    input.focus();
  }

  rpc.on('stage1-crypttab-prompt', ev => {
    if (!ev || typeof ev !== 'object' || !ev.requestId) return;
    crypttabSubmitting = false;
    activeCrypttabPrompt = {
      requestId: String(ev.requestId),
      qualifiedEntryId: String(ev.qualifiedEntryId ?? ev.qualified_entry_id ?? ''),
      mapperName: String(ev.mapperName ?? ev.mapper_name ?? ''),
      device: String(ev.device ?? ''),
      attempt: Number.isInteger(ev.attempt) && ev.attempt > 0 ? ev.attempt : 1,
      maxTries: Number.isInteger(ev.maxTries ?? ev.max_tries) && (ev.maxTries ?? ev.max_tries) > 0
        ? (ev.maxTries ?? ev.max_tries)
        : 1,
      readonly: Boolean(ev.readonly),
      error: typeof ev.error === 'string' && ev.error ? ev.error : null,
    };
    mountCrypttabModal();
  });

  rpc.on('stage1-crypttab-prompt-closed', ev => {
    const reqId = ev?.requestId ?? ev?.request_id ?? null;
    if (!activeCrypttabPrompt) return;
    if (reqId && activeCrypttabPrompt.requestId !== reqId) return;
    activeCrypttabPrompt = null;
    crypttabSubmitting = false;
    unmountCrypttabModal();
  });

  function normalizedBootEntries(data = bootMenuData) {
    const seen = new Set();
    const out = [];
    const rawLocal = Array.isArray(data?.entries) ? data.entries : [];
    const rawCloud = Array.isArray(data?.cloudEntries) ? data.cloudEntries : [];
    for (const raw of [...rawLocal, ...rawCloud]) {
      if (!raw || typeof raw !== 'object') continue;
      const isCloud = isCloudEspEntry(raw);
      const entry = {
        ...raw,
        source: isCloud ? raw.source : { kind: 'local' },
      };
      entry.qualified_id = entryQualifiedId(entry);
      if (!entry.qualified_id || seen.has(entry.qualified_id)) continue;
      seen.add(entry.qualified_id);
      out.push(entry);
    }
    return out;
  }

  function entryOptionsText(entry) {
    if (!entry) return '';
    if (Array.isArray(entry.options)) return entry.options.join(' ').trim();
    return typeof entry.options === 'string' ? entry.options.trim() : '';
  }

  function applyBootMenuData(nextData, { autoOpen = true, preferredQualifiedId = null } = {}) {
    bootMenuData = nextData;
    const entries = normalizedBootEntries(bootMenuData);
    const activeQid = preferredQualifiedId
      ?? (bootMenuData?.active ? entryQualifiedId(bootMenuData.active) : null)
      ?? normalizeTargetQualifiedId(currentStatus?.failure?.qualified_id ?? currentStatus?.failure?.entry_id)
      ?? normalizeTargetQualifiedId(bootMenuData?.loader?.default);
    const idx = activeQid ? entries.findIndex(e => entryQualifiedId(e) === activeQid) : -1;
    bootMenuSelectedIdx = idx >= 0 ? idx : 0;
    bootMenuCmdlineDraft = entryOptionsText(entries[bootMenuSelectedIdx]) || bootMenuData?.cmdline || '';
    if (autoOpen && (bootMenuData?.loader?.timeout === 'menu_force' || bootMenuData?.loader?.timeout === 'menu-force')) {
      bootMenuVisible = true;
    }
  }

  async function refreshBootMenu({ autoOpen = true, fallbackData = null, preferredQualifiedId = null } = {}) {
    try {
      const inspected = await api.bootMenuInspect();
      applyBootMenuData(inspected, { autoOpen, preferredQualifiedId });
    } catch {
      if (fallbackData) {
        applyBootMenuData(fallbackData, { autoOpen, preferredQualifiedId });
      } else {
        bootMenuData = null;
      }
    }
  }

  function formatLoaderConf(loader, defaultId) {
    const lines = ['# /boot/loader/loader.conf — systemd-boot loader configuration'];
    if (defaultId) lines.push(`default ${defaultId}`);
    if (loader?.timeout != null) {
      if (typeof loader.timeout === 'object' && loader.timeout !== null && 'seconds' in loader.timeout) {
        lines.push(`timeout ${loader.timeout.seconds}`);
      } else if (loader.timeout === 'menu_force' || loader.timeout === 'menu-force') {
        lines.push('timeout menu-force');
      } else if (loader.timeout === 'menu_hidden' || loader.timeout === 'menu-hidden') {
        lines.push('timeout menu-hidden');
      } else if (typeof loader.timeout === 'number' || typeof loader.timeout === 'string') {
        lines.push(`timeout ${loader.timeout}`);
      }
    } else {
      lines.push('timeout 0');
    }
    if (loader?.console_mode) lines.push(`console-mode ${loader.console_mode}`);
    if (loader?.editor === false) lines.push('editor no');
    return lines.join('\n') + '\n';
  }

  async function bootSelectedEntry(customCmdline = null) {
    const entries = normalizedBootEntries();
    const entry = entries[bootMenuSelectedIdx];
    if (!entry || bootMenuBusy) return;
    const qid = entryQualifiedId(entry);
    bootMenuBusy = true;
    const cmdlineOverride = customCmdline != null && customCmdline.trim() && customCmdline.trim() !== entryOptionsText(entry)
      ? customCmdline.trim()
      : null;
    transcriptLines.push(
      `[stage0] Rebooting into BLS entry ${qid} (${entry.title})${cmdlineOverride ? ` [cmdline override: ${cmdlineOverride}]` : ''}...`,
    );
    render();
    try {
      const rb = await api.rebootWithBootEntry(qid, cmdlineOverride);
      currentStatus = rb.status;
      if (currentStatus?.stage === 'stage0_menu') {
        await refreshBootMenu({
          autoOpen: false,
          fallbackData: rb.bootMenu ?? currentStatus.esp ?? bootMenuData,
          preferredQualifiedId: qid,
        });
        bootMenuVisible = true;
        bootMenuEditing = false;
        const fail = currentStatus.failure;
        if (isEnoexecFailure(fail)) {
          transcriptLines.push(`[stage1] Executable Format Not Supported (ENOEXEC): ${fail?.detail || fail?.message || 'ELF init binary rejected'}`);
        } else if (fail) {
          transcriptLines.push(`[stage1] Boot halted: ${fail.message || fail.kind}${fail.detail ? ` (${fail.detail})` : ''}`);
        }
      } else {
        await refreshBootMenu();
        bootMenuVisible = false;
        bootMenuEditing = false;
        if (currentStatus?.stage === 'stage2') {
          const activeLabel = bootMenuData?.active ? entryQualifiedId(bootMenuData.active) : qid;
          transcriptLines.push(
            `[stage2] Booted BLS entry ${activeLabel} · cmdline: ${bootMenuData?.cmdline ?? ''}`,
          );
        }
      }
    } catch (err) {
      transcriptLines.push(`[boot-menu] reboot failed: ${err?.message ?? String(err)}`);
    } finally {
      bootMenuBusy = false;
      render();
    }
  }

  async function setSelectedAsDefault() {
    const entries = normalizedBootEntries();
    const entry = entries[bootMenuSelectedIdx];
    if (!entry || bootMenuBusy) return;
    if (isCloudEspEntry(entry)) {
      transcriptLines.push('[boot-menu] set-default skipped: Cloud ESP entries cannot be set as the local /boot ESP default.');
      render();
      return;
    }
    const qid = entryQualifiedId(entry);
    bootMenuBusy = true;
    try {
      const text = formatLoaderConf(bootMenuData?.loader, stripLocalPrefix(entry.id));
      await api.writeFile('/boot/loader/loader.conf', text, 0o644, { sudo: true });
      await api.syncFs().catch(() => {});
      await refreshBootMenu({ autoOpen: false, preferredQualifiedId: qid });
      transcriptLines.push(`[boot-menu] Default boot entry set to ${qid}`);
    } catch (err) {
      transcriptLines.push(`[boot-menu] set-default failed: ${err?.message ?? String(err)}`);
    } finally {
      bootMenuBusy = false;
      render();
    }
  }

  function render() {
    app.replaceChildren();
    const container = el('div', { className: 'standalone-boot' });
    const stage = currentStatus?.stage ?? 'stage0';
    const rootInfo = currentStatus?.mounted_root ?? null;
    const recovery = currentStatus?.recovery ?? null;

    const badges = el('div', { className: 'standalone-badges' },
      el('span', { className: `standalone-badge${stage === 'stage1_recovery' ? ' recovery' : ''}`, 'data-boot-stage': stage }, `Stage: ${stage}`),
    );
    if (bootMeta?.releaseId) {
      badges.append(el('span', { className: 'standalone-badge', 'data-release-id': bootMeta.releaseId }, `Release: ${bootMeta.releaseId.slice(0, 12)}`));
    }
    if (rootInfo) {
      badges.append(el('span', { className: 'standalone-badge', 'data-volume-uuid': rootInfo.volume_uuid }, `Root: ${rootInfo.volume_uuid.slice(0, 12)}`));
      if (rootInfo.forked_from) {
        badges.append(el('span', { className: 'standalone-badge fork', 'data-forked-from': rootInfo.forked_from }, `Fork of ${rootInfo.forked_from.slice(0, 12)}`));
      }
    }
    if (bootMenuData?.active?.entry_id) {
      const activeQid = entryQualifiedId(bootMenuData.active);
      badges.append(el('span', {
        className: 'standalone-badge',
        'data-active-bls-entry': bootMenuData.active.entry_id,
        'data-active-bls-qualified-id': activeQid,
      }, `BLS: ${activeQid}`));
    }

    const actions = el('div', { className: 'standalone-actions' });
    actions.append(el('button', {
      className: 'standalone-btn',
      type: 'button',
      'data-stage0-theme-toggle': '1',
      'aria-label': `Switch to ${currentTheme === 'dark' ? 'light' : 'dark'} theme`,
      'aria-pressed': currentTheme === 'dark' ? 'true' : 'false',
      onClick: () => {
        currentTheme = applyConsoleTheme(currentTheme === 'dark' ? 'light' : 'dark', { persist: true });
        render();
      },
    }, currentTheme === 'dark' ? 'Light theme' : 'Dark theme'));
    if (!closed && (stage === 'stage2' || stage === 'stage0_menu' || bootMenuData)) {
      actions.append(el('button', {
        className: 'standalone-btn',
        type: 'button',
        'data-action': 'boot-menu',
        onClick: async () => {
          const nextVisible = !bootMenuVisible;
          if (nextVisible) await refreshBootMenu({ autoOpen: false });
          bootMenuVisible = nextVisible;
          bootMenuEditing = false;
          render();
        },
      }, bootMenuVisible ? 'Hide Boot Menu' : 'Boot Menu'));
    }
    if (stage === 'stage2' && !closed) {
      actions.append(el('button', {
        className: 'standalone-btn',
        type: 'button',
        'data-action': 'shutdown',
        onClick: async () => {
          const outcome = await api.closeClean();
          transcriptLines.push(`[shutdown] ${JSON.stringify(outcome)}`);
          render();
        },
      }, 'Clean Shutdown'));
    }

    container.append(el('div', { className: 'standalone-header' }, badges, actions));

    if (currentStatus?.banners?.length) {
      for (const msg of currentStatus.banners) {
        container.append(el('div', { className: 'standalone-banner', 'data-fork-banner': '1' }, msg));
      }
    }

    if (!closed && (bootMenuVisible || stage === 'stage0_menu') && (bootMenuData || stage === 'stage0_menu')) {
      const entries = normalizedBootEntries();
      if (bootMenuSelectedIdx >= entries.length) bootMenuSelectedIdx = Math.max(0, entries.length - 1);
      const selected = entries[bootMenuSelectedIdx] ?? null;
      const selectedIsCloud = isCloudEspEntry(selected);
      const menuBox = el('div', {
        className: 'standalone-boot-menu',
        'data-stage0-boot-menu': '1',
        tabindex: '0',
      });
      const defaultRaw = bootMenuData?.loader?.default ?? null;
      const localDefaultQid = defaultRaw ? normalizeTargetQualifiedId(defaultRaw) : null;
      const oneshotRaw = bootMenuData?.oneshot ?? null;
      const localOneshotQid = oneshotRaw ? normalizeTargetQualifiedId(oneshotRaw) : null;
      const activeQid = bootMenuData?.active ? entryQualifiedId(bootMenuData.active) : null;
      menuBox.append(
        el('div', { className: 'standalone-boot-menu-head' },
          el('strong', {
            tabindex: '0',
            'data-tooltip': 'Stage 0 systemd-boot (/boot/loader/entries/*.conf)',
            'data-tooltip-align': 'start',
          }, 'Boot Menu'),
          el('span', {}, `Active: ${activeQid ?? '(none)'} · Default: ${localDefaultQid ?? '(auto)'}`),
        ),
      );
      if (currentStatus?.failure) {
        const fail = currentStatus.failure;
        const enoexec = isEnoexecFailure(fail);
        const alertAttrs = {
          className: 'standalone-boot-alert',
          role: 'alert',
          'data-stage0-failure': fail.kind ?? 'boot_error',
          ...(enoexec
            ? { 'data-stage0-failure-errno': 'ENOEXEC' }
            : fail.errno
              ? { 'data-stage0-failure-errno': fail.errno }
              : {}),
        };
        const titleText = enoexec
          ? 'Executable Format Not Supported (ENOEXEC)'
          : (fail.kind === 'not_bootable' ? 'Root Filesystem Is Not Bootable' : 'Boot Halted');
        const msgText = fail.message || (enoexec
          ? 'Native ELF binaries cannot execute as WebAssembly init.'
          : 'Boot did not complete.');
        menuBox.append(el('div', alertAttrs,
          el('div', { className: 'standalone-boot-alert-title' }, titleText),
          el('div', {}, msgText),
          fail.detail ? el('div', { className: 'standalone-boot-alert-detail' }, fail.detail) : null,
        ));
      }
      const list = el('ul', { className: 'standalone-boot-menu-list' });
      if (entries.length === 0) {
        list.append(el('li', { className: 'standalone-boot-entry-meta' }, 'No BLS entries found in /boot/loader/entries/.'));
      } else {
        entries.forEach((entry, idx) => {
          const isSel = idx === bootMenuSelectedIdx;
          const qid = entryQualifiedId(entry);
          const isCloud = isCloudEspEntry(entry);
          const tags = [];
          if (activeQid && qid === activeQid) tags.push('active');
          if (!isCloud && localDefaultQid && (qid === localDefaultQid || entry.id === defaultRaw)) tags.push('default');
          if (!isCloud && localOneshotQid && (qid === localOneshotQid || entry.id === oneshotRaw)) tags.push('oneshot');
          const { tenant, volumeId } = isCloud ? parseCloudSourceFromEntry(entry) : { tenant: '', volumeId: '' };
          const sourceBadge = isCloud
            ? el('span', { className: 'standalone-badge cloud-esp' }, `Cloud ESP${tenant && volumeId ? ` · ${tenant}/${volumeId}` : ''}`)
            : el('span', { className: 'standalone-badge local' }, 'Local');
          const attemptMap = bootMenuData?.boot_attempts && typeof bootMenuData.boot_attempts === 'object'
            ? bootMenuData.boot_attempts
            : {};
          const attemptRec = attemptMap[qid] ?? attemptMap[entry.id] ?? null;
          let attemptBadge = null;
          if (attemptRec && typeof attemptRec === 'object') {
            const st = String(attemptRec.status || '').toLowerCase();
            const left = Number.isFinite(Number(attemptRec.tries_left)) ? Math.max(0, Number(attemptRec.tries_left)) : 0;
            if (st === 'good') {
              attemptBadge = el('span', {
                className: 'stage0-badge blessed',
                'data-stage0-attempt-status': 'good',
                'data-stage0-tries-left': String(left),
              }, 'Good');
            } else if (st === 'bad' || (st && left === 0)) {
              attemptBadge = el('span', {
                className: 'stage0-badge bad',
                'data-stage0-attempt-status': 'bad',
                'data-stage0-tries-left': '0',
              }, 'Bad');
            } else if (st === 'unblessed' || st === 'indeterminate') {
              attemptBadge = el('span', {
                className: 'stage0-badge tries',
                'data-stage0-attempt-status': st,
                'data-stage0-tries-left': String(left),
              }, `Tries: ${left}/3`);
            }
          }
          const li = el('li', {
            className: `standalone-boot-entry${isSel ? ' selected' : ''}`,
            'data-bls-entry-id': qid,
            'data-bls-entry-bare-id': entry.id,
            'data-bls-entry-source': isCloud ? 'cloud' : 'local',
            'data-bls-selected': isSel ? '1' : '0',
            onClick: () => {
              bootMenuSelectedIdx = idx;
              bootMenuCmdlineDraft = entryOptionsText(entry);
              render();
            },
          },
            el('div', {},
              el('div', { className: 'standalone-boot-entry-title-row' },
                el('span', {}, `${isSel ? '▸ ' : '  '}${entry.title || entry.id}${tags.length ? ` [${tags.join(', ')}]` : ''}`),
                sourceBadge,
                attemptBadge,
              ),
              el('div', { className: 'standalone-boot-entry-meta' }, `${qid} · linux ${entry.linux}${entry.version ? ` · v${entry.version}` : ''}`),
            ),
            el('span', { className: 'standalone-boot-entry-meta' }, entryOptionsText(entry)),
          );
          list.append(li);
        });
      }
      menuBox.append(list);

      if (selected && (bootMenuEditing || bootMenuData?.loader?.editor !== false)) {
        const cmdInput = el('input', {
          className: 'standalone-input',
          type: 'text',
          value: bootMenuCmdlineDraft,
          placeholder: 'Kernel command line options (e.g. root=cowfs:UUID=... rw quiet)',
          'data-boot-menu-cmdline': '1',
          onInput: ev => { bootMenuCmdlineDraft = ev.target.value; },
          onKeydown: ev => {
            if (ev.key === 'Enter') {
              ev.preventDefault();
              void bootSelectedEntry(bootMenuCmdlineDraft);
            }
          },
        });
        menuBox.append(el('div', { className: 'standalone-boot-cmdline-row' },
          el('span', { className: 'standalone-boot-hint' }, 'options:'),
          cmdInput,
        ));
      }

      const menuActions = el('div', { className: 'standalone-actions' },
        el('button', {
          className: 'standalone-btn primary',
          type: 'button',
          'data-boot-menu-boot': '1',
          'data-tooltip': 'Boot selected entry (Enter)',
          ...(bootMenuBusy || !selected ? { disabled: 'disabled' } : {}),
          onClick: () => { void bootSelectedEntry(bootMenuCmdlineDraft); },
        }, bootMenuBusy ? 'Rebooting…' : 'Boot'),
        el('button', {
          className: 'standalone-btn',
          type: 'button',
          'data-boot-menu-set-default': '1',
          'data-tooltip': selectedIsCloud
            ? 'Local /boot ESP default only accepts local entries'
            : 'Set as default boot entry (d)',
          ...(bootMenuBusy || !selected || selectedIsCloud ? { disabled: 'disabled' } : {}),
          onClick: () => { void setSelectedAsDefault(); },
        }, 'Set Default'),
        el('button', {
          className: 'standalone-btn',
          type: 'button',
          'data-boot-menu-close': '1',
          'data-tooltip': 'Close boot menu (Esc)',
          ...(stage === 'stage0_menu' ? { disabled: 'disabled' } : {}),
          onClick: () => { bootMenuVisible = false; render(); },
        }, 'Close'),
        ...(typeof api.stage0FactoryReset === 'function' ? [
          el('button', {
            className: 'standalone-btn stage0-danger-btn',
            type: 'button',
            'data-stage0-factory-reset': '1',
            ...(bootMenuBusy ? { disabled: 'disabled' } : {}),
            onClick: () => {
              const typed = typeof window !== 'undefined' && typeof window.prompt === 'function'
                ? window.prompt('Type FACTORY-RESET to cryptographically shred /var (preserves min_release_seq & revocations):', '')
                : '';
              if (typed !== 'FACTORY-RESET') return;
              void (async () => {
                bootMenuBusy = true;
                render();
                try {
                  const res = await api.stage0FactoryReset({ confirm: 'FACTORY-RESET', scope: 'local_var_only' });
                  transcriptLines.push(`[stage0] Factory reset completed: ${JSON.stringify(res)}`);
                } catch (err) {
                  transcriptLines.push(`[stage0] Factory reset failed: ${err?.message ?? err}`);
                } finally {
                  bootMenuBusy = false;
                  render();
                }
              })();
            },
          }, 'Factory Reset…'),
        ] : []),
      );
      menuBox.append(menuActions);
      menuBox.append(el('div', { className: 'standalone-boot-hint' }, 'Keys: ↑/↓ select entry · Enter boot · e edit kernel options · d set default (local only) · Esc close'));
      container.append(menuBox);
    }

    if (stage === 'stage1_recovery' && recovery) {
      const recBox = el('div', { className: 'standalone-recovery', 'data-recovery-chooser': '1', 'data-recovery-kind': recovery.reason?.kind ?? 'unknown' },
        el('strong', {}, 'Stage 1 Recovery Chooser'),
        el('div', { 'data-recovery-message': '1' }, recovery.message),
      );
      const recActions = el('div', { className: 'standalone-actions' });
      if (recovery.reason?.kind === 'amutable_legacy_etc_reset_required') {
        const foundLayout = recovery.reason?.found_layout || 'none/legacy';
        const expectedLayout = recovery.reason?.expected_layout || 'amutable-v1';
        recBox.append(el(
          'div',
          { 'data-recovery-guidance': 'amutable_legacy_etc_reset_required' },
          'This root volume uses an older layout and needs to be reset before booting.',
          el('details', { className: 'standalone-recovery-details' },
            el('summary', {}, 'Technical details'),
            el(
              'div',
              {},
              `Detected layout "${foundLayout}" (expected "${expectedLayout}"). Resetting provisions a clean immutable root (create user accounts via homectl and /etc overrides via signed confext images, or boot with systemd.volatile=yes for ephemeral testing).`,
            ),
          ),
        ));
        recActions.append(el('button', {
          className: 'standalone-btn',
          type: 'button',
          'data-recovery-reset-legacy-root': '1',
          onClick: async () => {
            try {
              currentStatus = await api.resetLegacyRootVolume(recovery.volume_uuid ?? null);
              transcriptLines.push(`[recovery] Reset legacy root volume and provisioned ${currentStatus.mounted_root?.volume_uuid ?? 'clean root'}`);
            } catch (err) {
              transcriptLines.push(`[recovery] Legacy root reset failed: ${err?.message ?? err}`);
            }
            render();
          },
        }, 'Reset Legacy Root Volume'));
      }
      if (recovery.reason?.kind === 'volume_busy') {
        recActions.append(el('button', {
          className: 'standalone-btn',
          type: 'button',
          'data-recovery-fork': '1',
          onClick: async () => {
            currentStatus = await api.forkFromRecovery();
            transcriptLines.push(`[recovery] Forked & booted into ${currentStatus.mounted_root?.volume_uuid}`);
            render();
          },
        }, 'Fork & Boot (Copy-on-Write)'));
      }
      if (Array.isArray(recovery.available_snapshots) && recovery.available_snapshots.length > 0) {
        for (const snap of recovery.available_snapshots) {
          recActions.append(el('button', {
            className: 'standalone-btn',
            type: 'button',
            'data-rollback-snapshot': snap,
            onClick: async () => {
              currentStatus = await api.rollbackSnapshot(snap);
              transcriptLines.push(`[recovery] Rolled back to snapshot "${snap}" -> ${currentStatus.mounted_root?.volume_uuid}`);
              render();
            },
          }, `Rollback to snapshot "${snap}"`));
        }
      }
      recActions.append(el('button', {
        className: 'standalone-btn',
        type: 'button',
        'data-recovery-reload': '1',
        onClick: () => location.reload(),
      }, 'Retry Boot'));
      recBox.append(recActions);
      container.append(recBox);
    }

    const output = el('pre', { className: 'standalone-output', 'data-console-output': '1' }, transcriptLines.join('\n'));
    container.append(output);

    if (stage === 'stage2' && !closed) {
      const input = el('input', {
        className: 'standalone-input',
        type: 'text',
        placeholder: 'Type offline command (uname, mount, ls /, cat /etc/sudoers, cowfsck, sync, help)…',
        'data-console-input': '1',
      });
      const form = el('form', {
        className: 'standalone-form',
        onSubmit: async ev => {
          ev.preventDefault();
          const line = input.value.trim();
          if (!line) return;
          input.value = '';
          transcriptLines.push(`$ ${line}`);
          try {
            const res = await api.exec(line);
            if (res.output) transcriptLines.push(res.output.trimEnd());
          } catch (err) {
            transcriptLines.push(`error: ${err.message}`);
          }
          render();
          document.querySelector('[data-console-input]')?.focus();
        },
      }, input, el('button', { className: 'standalone-btn', type: 'submit' }, 'Run'));
      container.append(form);
    }

    app.append(container);
    output.scrollTop = output.scrollHeight;
  }

  // Phase 3 R6-H18: Always restore cached profile, close/prune the unclaimed candidate root,
  // and invalidate active worker runtime dispatch before rethrowing a claimVolumeUuid error.
  async function cleanupFailedVolumeClaim(fallbackProfile) {
    await rpc.call('sync_boot_profile', { bootProfile: fallbackProfile }).catch(syncErr => {
      console.warn('[console-window] failed to restore boot profile after claim error:', syncErr);
    });
    await requestCloseClean().catch(closeErr => {
      console.warn('[console-window] failed to close unclaimed root after claim error:', closeErr);
    });
  }

  async function bootSequence() {
    transcriptLines.push('[stage0] Loading local BootProfile (os-boot-profile-v1)...');
    render();

    const bootProfile = await profileStore.load();
    const overrideRecovery = params.get('recovery') === '1';
    if (overrideRecovery) bootProfile.recovery = true;

    transcriptLines.push('[boot] Verifying installed OS release offline...');
    render();
    const boot = await installer.resolveInstalledForBoot({
      generation: bootProfile.generation,
      verifyAllBlobs: true,
      verifyCache: true,
    });
    bootMeta = { releaseId: boot.releaseId, rolledBack: Boolean(boot.rolledBack) };

    const wasmPath = boot.release.loader.client_kernel_wasm;
    const expectedWasmSha = boot.release.loader.client_kernel_sha384;
    const [clientKernelJsBytes, clientKernelWasmBytes] = await Promise.all([
      installer.readVerifiedBootAsset(boot, '/client_kernel.js'),
      installer.readVerifiedBootAsset(boot, wasmPath),
    ]);

    const actualWasmSha = await sha384Hex(clientKernelWasmBytes);
    if (actualWasmSha !== expectedWasmSha) {
      throw new Error(`Stage 0 loader verification failed: client_kernel_bg.wasm digest mismatch.`);
    }

    const initramfsJson = boot.imagesRaw?.[1] ?? JSON.stringify(boot.images.initramfs);
    const rootTemplateJson = boot.imagesRaw?.[2] ?? JSON.stringify(boot.images.root_template);
    const baseJson = boot.imagesRaw?.[3] ?? JSON.stringify(boot.images.base);
    const extensionsJson = boot.imagesRaw
      ? boot.imagesRaw.slice(4)
      : [
          ...(boot.images.sysext ?? []),
          ...(boot.images.confext ?? []),
        ].map(img => JSON.stringify(img));

    transcriptLines.push('[stage1] Booting Stage 1 initramfs -> cowfsck -> os-cowfs -> switch_root...');
    render();

    const jsCopy = new Uint8Array(clientKernelJsBytes);
    const wasmCopy = new Uint8Array(clientKernelWasmBytes);
    const qBootEntry = params.get('boot_entry')?.trim() || null;
    const qCmdline = params.get('cmdline')?.trim() || null;
    const trustText = typeof boot.trustText === 'string' ? boot.trustText : null;
    const kernelText = typeof boot.kernelText === 'string' ? boot.kernelText : null;
    const kernelSigText = typeof boot.kernelSigText === 'string' ? boot.kernelSigText : null;
    const releaseText = typeof boot.manifestText === 'string' ? boot.manifestText : null;
    const releaseSigText = typeof boot.signatureText === 'string' ? boot.signatureText : null;
    const initramfsDescText = typeof boot.initramfsDescText === 'string' ? boot.initramfsDescText : null;
    const initramfsSigText = typeof boot.initramfsSigText === 'string' ? boot.initramfsSigText : null;
    const initialBootOpts = {};
    if (trustText) initialBootOpts.trustJson = trustText;
    if (releaseText) initialBootOpts.releaseJson = releaseText;
    if (releaseSigText) initialBootOpts.releaseSig = releaseSigText;
    if (kernelText) initialBootOpts.kernelJson = kernelText;
    if (kernelSigText) initialBootOpts.kernelSig = kernelSigText;
    if (initramfsDescText) initialBootOpts.initramfsDescJson = initramfsDescText;
    if (initramfsSigText) initialBootOpts.initramfsSig = initramfsSigText;
    if (qBootEntry) initialBootOpts.bootEntry = qBootEntry;
    if (qCmdline) initialBootOpts.cmdlineOverride = qCmdline;
    const bootOptsJson = Object.keys(initialBootOpts).length > 0 ? JSON.stringify(initialBootOpts) : null;
    const runBootWorker = async profileToBoot => {
      const jBuf = new Uint8Array(jsCopy);
      const wBuf = new Uint8Array(wasmCopy);
      return rpc.call(
        'boot',
        {
          releaseId: boot.releaseId,
          cowfsDbName,
          bootProfile: profileToBoot,
          initramfsJson,
          rootTemplateJson,
          baseJson,
          extensionsJson,
          trustText,
          kernelText,
          kernelSigText,
          releaseText,
          releaseSigText,
          initramfsDescText,
          initramfsSigText,
          bootEntry: qBootEntry,
          bootOptsJson,
          clientKernelJsBytes: jBuf,
          clientKernelWasmBytes: wBuf,
          expectedWasmSha384: expectedWasmSha,
        },
        [jBuf.buffer, wBuf.buffer],
      );
    };

    // Codex Finding #11 + Phase 3 R4-H19: serialize initial first-boot volume provisioning across
    // concurrent tabs whenever the profile has no persisted `cow_fs.volume_uuid` (including
    // `ephemeral`, `snapshot`, and `cloud_opt_in` profiles converted to `cow_fs` by a locked
    // writable `UUID=auto` UKI) and atomically compare-and-set `{ volume_uuid, writer_mode }`.
    let bootRes;
    const needsInitialUuid = !bootProfile?.root?.cow_fs?.volume_uuid;
    if (needsInitialUuid) {
      bootRes = await profileStore.withProvisionLock(async () => {
        const freshProfile = await profileStore.load();
        if (overrideRecovery) freshProfile.recovery = true;
        const firstRes = await runBootWorker(freshProfile);
        const transition = provisionedCowfsTransition(freshProfile, firstRes?.status);
        if (transition) {
          let claim;
          try {
            claim = await profileStore.claimVolumeUuid(transition.volumeUuid, {
              locked: true,
              writerMode: transition.writerMode,
            });
          } catch (err) {
            await cleanupFailedVolumeClaim(freshProfile);
            throw err;
          }
          if (!claim?.won && claim?.volumeUuid && claim.volumeUuid !== transition.volumeUuid) {
            const winnerProfile = structuredClone(claim.profile);
            if (overrideRecovery) winnerProfile.recovery = true;
            const retryCmdline = globalThis.crossOriginIsolated ? qCmdline : null;
            if (qBootEntry || retryCmdline) {
              try {
                return await rpc.call('reboot_with_boot_entry', {
                  bootEntry: qBootEntry,
                  cmdlineOverride: retryCmdline,
                  bootProfile: winnerProfile,
                });
              } catch (err) {
                await rpc.call('sync_boot_profile', { bootProfile: winnerProfile }).catch(() => {});
                await requestCloseClean().catch(() => {});
                throw err;
              }
            }
            await requestCloseClean().catch(() => {});
            return rpc.call('reboot_with_profile', { bootProfile: winnerProfile });
          }
          const confirmedSelf = (claim?.won === true && (!claim.volumeUuid || claim.volumeUuid === transition.volumeUuid))
            || claim?.volumeUuid === transition.volumeUuid;
          if (!confirmedSelf) {
            await cleanupFailedVolumeClaim(freshProfile);
            throw new Error('Boot profile volume UUID claim did not confirm a winning volume.');
          }
          const syncedProfile = claim.profile ? structuredClone(claim.profile) : null;
          if (syncedProfile && overrideRecovery) syncedProfile.recovery = true;
          await rpc.call('sync_boot_profile', {
            ...(syncedProfile ? { bootProfile: syncedProfile } : {}),
            confirmVolumeUuid: transition.volumeUuid,
          });
        }
        return firstRes;
      });
    } else {
      bootRes = await runBootWorker(bootProfile);
    }

    currentStatus = bootRes.status;

    // Codex Finding #10: mark installed Release v2 generation healthy strictly for `boot.releaseId`
    // AND ONLY after PID 1 `/usr/bin/init` writes `/run/os/boot-healthy` (multi-user + user-session).
    if (bootRes.bootHealthy === true && currentStatus.stage === 'stage2' && !boot.pinnedGeneration) {
      await installer.markBootHealthy(boot.releaseId).catch(() => {});
    }

    await refreshBootMenu({
      autoOpen: currentStatus.stage !== 'stage0_menu',
      fallbackData: bootRes.bootMenu ?? currentStatus.esp ?? null,
      preferredQualifiedId: normalizeTargetQualifiedId(
        currentStatus.failure?.qualified_id ?? currentStatus.failure?.entry_id ?? qBootEntry,
      ),
    });
    if (currentStatus.stage === 'stage2') {
      transcriptLines.push(
        `[stage2] Ready on os-cowfs volume ${currentStatus.mounted_root.volume_uuid} (PID 1 = ${currentStatus.pid1.path}, started=${currentStatus.pid1.started})`,
      );
      if (bootMenuData?.active?.entry_id) {
        transcriptLines.push(
          `[boot] Active BLS entry: ${entryQualifiedId(bootMenuData.active)} (${bootMenuData.active.title || 'OS'}) · cmdline: ${bootMenuData.cmdline || ''}`,
        );
      }
    } else if (currentStatus.stage === 'stage0_menu') {
      bootMenuVisible = true;
      const fail = currentStatus.failure;
      if (isEnoexecFailure(fail)) {
        transcriptLines.push(
          `[stage1] Executable Format Not Supported (ENOEXEC): ${fail?.detail || fail?.message || 'native ELF init rejected'} — dropped back to Stage 0 menu.`,
        );
      } else {
        transcriptLines.push(
          `[stage1] Dropped back to Stage 0 menu: ${fail?.message || 'select a boot entry'}${fail?.detail ? ` (${fail.detail})` : ''}`,
        );
      }
    } else if (currentStatus.stage === 'stage1_recovery') {
      transcriptLines.push(`[stage1] Paused in Stage 1 Recovery: ${currentStatus.recovery?.message}`);
    }
    render();

    const summary = {
      status: currentStatus,
      releaseId: boot.releaseId,
      rolledBack: Boolean(boot.rolledBack),
      bootProfile: await profileStore.load(),
      bootMenu: bootMenuData,
      pagerStats: bootRes.pagerStats,
    };
    window.__osStandaloneBoot = summary;
    return summary;
  }

  const api = {
    bootProfileStore: profileStore,
    installer,
    registerOfflineServiceWorker,
    status: () => rpc.call('status'),
    bootMenuInspect: () => rpc.call('boot_menu_inspect'),
    rebootWithBootEntry: async (bootEntry, cmdlineOverride = null) => {
      const priorProfile = await profileStore.load();
      let rb;
      if (!priorProfile?.root?.cow_fs?.volume_uuid) {
        rb = await profileStore.withProvisionLock(async () => {
          const freshProfile = await profileStore.load();
          const attempt = await rpc.call('reboot_with_boot_entry', {
            bootEntry,
            cmdlineOverride,
            bootProfile: freshProfile,
          });
          const transition = provisionedCowfsTransition(freshProfile, attempt?.status);
          if (transition) {
            let claim;
            try {
              claim = await profileStore.claimVolumeUuid(transition.volumeUuid, {
                locked: true,
                writerMode: transition.writerMode,
              });
            } catch (err) {
              await cleanupFailedVolumeClaim(freshProfile);
              throw err;
            }
            if (!claim?.won && claim?.volumeUuid && claim.volumeUuid !== transition.volumeUuid) {
              const winnerProfile = structuredClone(claim.profile);
              // Phase 3 R5-H20: Retain selected `bootEntry` and `cmdlineOverride` across winning-tab
              // CAS-loss retry; `reboot_with_boot_entry` writes local `/boot/loader/oneshot` (when
              // non-COI) and cleanly closes/prunes the unexposed losing root before reopening winner.
              try {
                return await rpc.call('reboot_with_boot_entry', {
                  bootEntry,
                  cmdlineOverride,
                  bootProfile: winnerProfile,
                });
              } catch (err) {
                await rpc.call('sync_boot_profile', { bootProfile: winnerProfile }).catch(() => {});
                await requestCloseClean().catch(() => {});
                throw err;
              }
            }
            const confirmedSelf = (claim?.won === true && (!claim.volumeUuid || claim.volumeUuid === transition.volumeUuid))
              || claim?.volumeUuid === transition.volumeUuid;
            if (!confirmedSelf) {
              await cleanupFailedVolumeClaim(freshProfile);
              throw new Error('Boot profile volume UUID claim did not confirm a winning volume.');
            }
            const syncedProfile = claim.profile ? structuredClone(claim.profile) : null;
            await rpc.call('sync_boot_profile', {
              ...(syncedProfile ? { bootProfile: syncedProfile } : {}),
              confirmVolumeUuid: transition.volumeUuid,
            });
          }
          return attempt;
        });
      } else {
        rb = await rpc.call('reboot_with_boot_entry', {
          bootEntry,
          cmdlineOverride,
          bootProfile: priorProfile,
        });
      }
      currentStatus = rb.status;
      if (window.__osStandaloneBoot) {
        window.__osStandaloneBoot.status = currentStatus;
        window.__osStandaloneBoot.bootProfile = await profileStore.load().catch(() => window.__osStandaloneBoot.bootProfile);
      }
      if (currentStatus?.stage === 'stage0_menu') {
        bootMenuVisible = true;
        await refreshBootMenu({
          autoOpen: false,
          fallbackData: rb.bootMenu ?? currentStatus.esp ?? bootMenuData,
          preferredQualifiedId: normalizeTargetQualifiedId(bootEntry),
        });
      } else {
        await refreshBootMenu();
      }
      render();
      return rb;
    },
    exec: line => rpc.call('exec', { line }),
    readFile: async (path, opts = {}) => new Uint8Array(await rpc.call('read_file', { path, sudo: Boolean(opts?.sudo) })),
    readText: async (path, opts = {}) => new TextDecoder('utf-8').decode(new Uint8Array(await rpc.call('read_file', { path, sudo: Boolean(opts?.sudo) }))),
    writeFile: (path, bytes, mode = 0o644, opts = {}) => {
      const data = typeof bytes === 'string' ? [...new TextEncoder().encode(bytes)] : [...bytes];
      return rpc.call('write_file', { path, bytes: data, mode, sudo: Boolean(opts?.sudo) });
    },
    mkdir: (path, mode = 0o755, opts = {}) => rpc.call('mkdir', { path, mode, sudo: Boolean(opts?.sudo) }),
    unlink: (path, opts = {}) => rpc.call('unlink', { path, sudo: Boolean(opts?.sudo) }),
    stat: (path, follow = true, opts = {}) => rpc.call('stat', { path, follow, sudo: Boolean(opts?.sudo) }),
    statfs: path => rpc.call('statfs', { path }),
    readdir: (path, opts = {}) => rpc.call('readdir', { path, sudo: Boolean(opts?.sudo) }),
    syncFs: () => rpc.call('sync_fs'),
    flushForSuspend: () => rpc.call('flush_for_suspend'),
    snapshot: name => rpc.call('snapshot', { name }),
    runCowfsck: (volumeUuid = null) => rpc.call('run_cowfsck', { volumeUuid }),
    rollbackSnapshot: async snapshotName => {
      currentStatus = await rpc.call('rollback_snapshot', { snapshotName });
      if (currentStatus.mounted_root?.volume_uuid) {
        const updatedProfile = await profileStore.setVolumeUuid(currentStatus.mounted_root.volume_uuid);
        if (updatedProfile) {
          await rpc.call('sync_boot_profile', { bootProfile: structuredClone(updatedProfile) }).catch(() => {});
        }
      }
      render();
      return currentStatus;
    },
    forkFromRecovery: async () => {
      currentStatus = await rpc.call('fork_from_recovery');
      render();
      return currentStatus;
    },
    resetLegacyRootVolume: async volumeUuid => {
      currentStatus = await rpc.call('reset_legacy_root_volume', { volumeUuid });
      // Phase 4 R2 B9: Persist reset `default_user: 'root'`, `recovery: false`, and updated
      // `volume_uuid` (or `null`) so upgraded Phase 3 browser profiles boot cleanly.
      const nextUuid = currentStatus?.mounted_root?.volume_uuid ?? null;
      const updatedProfile = await profileStore.update(p => {
        if (!p.root || typeof p.root !== 'object' || !p.root.cow_fs) {
          p.root = { cow_fs: { volume_uuid: nextUuid, writer_mode: 'fork_on_busy' } };
        } else {
          p.root.cow_fs.volume_uuid = nextUuid;
        }
        p.default_user = 'root';
        p.recovery = false;
        return p;
      });
      if (updatedProfile) {
        await rpc.call('sync_boot_profile', { bootProfile: structuredClone(updatedProfile) }).catch(() => {});
      }
      render();
      return currentStatus;
    },
    switchRootAttempt: (callerPid, newroot, initPath) =>
      rpc.call('switch_root_attempt', { callerPid, newroot, initPath }),
    listVolumes: (probeLocks = true) => rpc.call('list_volumes', { probeLocks }),
    closeClean: async () => {
      if (closed) return null;
      if (inFlightCloseClean) return inFlightCloseClean;
      activeCrypttabPrompt = null;
      unmountCrypttabModal();
      const pending = (async () => {
        const outcome = await requestCloseClean();
        if (outcome?.closed === false) {
          return outcome;
        }
        closed = true;
        rpc.worker.terminate();
        return outcome;
      })();
      inFlightCloseClean = pending;
      try {
        return await pending;
      } finally {
        if (inFlightCloseClean === pending) inFlightCloseClean = null;
      }
    },
  };

  window.addEventListener('storage', ev => {
    if (ev?.key && ev.key !== 'os-theme') return;
    const resolved = resolveConsoleTheme();
    if (resolved !== currentTheme) {
      currentTheme = applyConsoleTheme(resolved, { persist: false });
      render();
    }
  });

  window.addEventListener('keydown', ev => {
    if (activeCrypttabPrompt) {
      if (ev.key === 'Escape') {
        ev.preventDefault();
        void cancelCrypttabPrompt();
      }
      return;
    }
    const stage = currentStatus?.stage;
    if (!bootMenuVisible || closed || (stage !== 'stage2' && stage !== 'stage0_menu')) return;
    if (document.activeElement?.matches?.('[data-boot-menu-cmdline], [data-console-input]')) {
      if (ev.key === 'Escape') {
        bootMenuEditing = false;
        document.activeElement.blur();
      }
      return;
    }
    const entries = normalizedBootEntries();
    if (ev.key === 'ArrowDown' && entries.length > 0) {
      ev.preventDefault();
      bootMenuSelectedIdx = (bootMenuSelectedIdx + 1) % entries.length;
      bootMenuCmdlineDraft = entryOptionsText(entries[bootMenuSelectedIdx]);
      render();
    } else if (ev.key === 'ArrowUp' && entries.length > 0) {
      ev.preventDefault();
      bootMenuSelectedIdx = (bootMenuSelectedIdx - 1 + entries.length) % entries.length;
      bootMenuCmdlineDraft = entryOptionsText(entries[bootMenuSelectedIdx]);
      render();
    } else if (ev.key === 'Enter' && entries.length > 0) {
      ev.preventDefault();
      void bootSelectedEntry(bootMenuCmdlineDraft);
    } else if ((ev.key === 'e' || ev.key === 'E') && entries.length > 0) {
      ev.preventDefault();
      bootMenuEditing = true;
      render();
      document.querySelector('[data-boot-menu-cmdline]')?.focus();
    } else if ((ev.key === 'd' || ev.key === 'D') && entries.length > 0) {
      ev.preventDefault();
      void setSelectedAsDefault();
    } else if (ev.key === 'Escape' && stage === 'stage2') {
      ev.preventDefault();
      bootMenuVisible = false;
      render();
    }
  });

  window.addEventListener('pagehide', event => {
    if (!closed) {
      // Codex Finding #16: preserve mounted root on bfcache suspension (`event.persisted === true`).
      if (event.persisted) {
        void rpc.call('flush_for_suspend').catch(() => {});
      } else {
        void requestCloseClean().catch(() => {});
      }
    }
  });

  window.osStandaloneConsole = api;
  api.ready = bootSequence().catch(err => {
    transcriptLines.push(`[boot-error] ${err?.message ?? String(err)}`);
    currentStatus = {
      stage: 'stage1_recovery',
      recovery: {
        reason: { kind: 'boot_error' },
        message: err?.message ?? String(err),
        available_snapshots: [],
      },
      banners: [],
    };
    render();
    const failed = { error: err?.message ?? String(err), status: currentStatus };
    window.__osStandaloneBoot = failed;
    return failed;
  });
}

if (!IS_WORKER) {
  const owner = window.opener;
  const params = new URLSearchParams(location.search);
  if (owner) {
    runAttachedConsole(owner);
  } else if (params.get('standalone') === '1') {
    void runStandaloneOfflineBoot(params);
  } else {
    // Codex Finding #33: check installed generation state (not only readable active manifest!)
    // so a corrupt active manifest still enters standalone boot and triggers trusted-generation
    // fallback inside `resolveInstalledForBoot()` instead of dropping into attached-console mode!
    const checkInstalled = async () => {
      try {
        const st = await createOfflineInstaller().getState();
        if (st && (st.active || st.previous || Object.keys(st.generations ?? {}).length > 0)) {
          return true;
        }
      } catch { /* fall through to quick OPFS check */ }
      return Boolean(await resolveOfflineInstalledRelease().catch(() => null));
    };
    checkInstalled()
      .then(hasInstalled => {
        if (hasInstalled) {
          void runStandaloneOfflineBoot(params);
        } else {
          runAttachedConsole(null);
        }
      })
      .catch(() => runAttachedConsole(null));
  }
}
