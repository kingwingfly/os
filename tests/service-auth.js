// Shared ServiceAuth v2 and HostAdapter v2 (client-kernel Worker) helpers
// for migrated E2E and authority tests (Contract v2 / #54).
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const DEFAULT_ORIGIN = process.env.OS_TEST_URL || 'http://127.0.0.1:8787';

export function readAdminPassword() {
  if (process.env.OS_TEST_ADMIN_PASSWORD) return process.env.OS_TEST_ADMIN_PASSWORD;
  if (process.env.OS_PASSWORD) return process.env.OS_PASSWORD;
  try {
    const match = readFileSync('.dev.vars', 'utf8').match(/^ADMIN_PASSWORD=(.+)$/m);
    if (match?.[1]) return match[1].trim();
  } catch {}
  try {
    const local = readFileSync('.local-password', 'utf8').trim();
    if (local) return local;
  } catch {}
  return '';
}

export const FULL_SCOPE = Object.freeze({
  cloud_fs: true,
  devices: ['archive', 'media', 'snd'],
  containers: true,
  relay: true,
});

export const CLOUD_SCOPE = Object.freeze({
  cloud_fs: true,
  devices: [],
  containers: false,
  relay: false,
});

export const NO_CLOUD_SCOPE = Object.freeze({
  cloud_fs: false,
  devices: [],
  containers: false,
  relay: false,
});

let syntheticPid = 100;
const nextSyntheticPid = () => ++syntheticPid;

export async function serviceAuth(request, payload, extraHeaders = {}, { origin = DEFAULT_ORIGIN } = {}) {
  const response = await request.post(`${origin}/api/service-auth`, {
    headers: {
      Origin: origin,
      'Content-Type': 'application/json',
      ...extraHeaders,
    },
    data: payload,
  });
  const text = await response.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    body = { raw: text };
  }
  return { ok: response.ok(), status: response.status(), body };
}

function unwrapAuth(res, key, label) {
  if (!res.ok) {
    const err = new Error(`ServiceAuth ${label} failed (${res.status}): ${JSON.stringify(res.body)}`);
    err.errno = res.body?.errno;
    err.status = res.status;
    err.body = res.body;
    throw err;
  }
  return key ? res.body?.[key] ?? res.body : res.body;
}

export async function attachInstance(
  request,
  {
    instanceId = `inst-${randomUUID()}`,
    host = 'test-host',
    hostProof = randomBytes(32).toString('hex'),
    headers = {},
    origin = DEFAULT_ORIGIN,
  } = {},
) {
  const res = await serviceAuth(
    request,
    {
      attach_instance: {
        instance: { instance: instanceId, host },
        host_proof: hostProof,
      },
    },
    headers,
    { origin },
  );
  const attached = unwrapAuth(res, 'attached', 'attach_instance');
  const instanceHeaders = { 'X-OS-Instance': instanceId };

  return {
    instanceId,
    host,
    hostProof,
    hostEpoch: attached.host_epoch,
    leaseSeconds: attached.lease_seconds,
    origin,
    headers: instanceHeaders,
    fsHeaders(extra = {}) {
      return { Origin: origin, ...instanceHeaders, ...extra };
    },
    raw(payload, extraHeaders = {}) {
      return serviceAuth(request, payload, { ...headers, ...extraHeaders }, { origin });
    },
    async mint({
      scope = FULL_SCOPE,
      cloud_access = true,
      umask = 0o022,
      cgroup = '/user',
      generation,
      sudo = false,
      headers: extraHeaders = {},
    } = {}) {
      const payload = {
        mint_service_cred: {
          instance_id: instanceId,
          host_proof: hostProof,
          scope,
          cloud_access,
          umask,
          cgroup,
          ...(generation != null ? { generation } : {}),
          sudo,
        },
      };
      const out = await serviceAuth(request, payload, { ...headers, ...extraHeaders }, { origin });
      const cred = unwrapAuth(out, 'cred', 'mint_service_cred');
      return { ...cred, pid: nextSyntheticPid(), instanceId };
    },
    async derive(
      parentToken,
      {
        scope = FULL_SCOPE,
        cloud_access = true,
        umask,
        cgroup,
        revoke_parent = false,
        headers: extraHeaders = {},
      } = {},
    ) {
      const payload = {
        derive_service_cred: {
          instance_id: instanceId,
          host_proof: hostProof,
          parent_token: parentToken,
          scope,
          cloud_access,
          ...(umask != null ? { umask } : {}),
          ...(cgroup != null ? { cgroup } : {}),
          revoke_parent,
        },
      };
      const out = await serviceAuth(request, payload, { ...headers, ...extraHeaders }, { origin });
      const cred = unwrapAuth(out, 'cred', 'derive_service_cred');
      return { ...cred, pid: nextSyntheticPid(), instanceId };
    },
    async renew(activeTokens = [], extraHeaders = {}) {
      const out = await serviceAuth(
        request,
        {
          renew_instance: {
            instance_id: instanceId,
            host_proof: hostProof,
            active_tokens: activeTokens,
          },
        },
        { ...headers, ...extraHeaders },
        { origin },
      );
      return unwrapAuth(out, 'renewed', 'renew_instance');
    },
    async revoke(tokens, extraHeaders = {}) {
      const list = Array.isArray(tokens) ? tokens : [tokens];
      const out = await serviceAuth(
        request,
        {
          revoke_tokens: {
            instance_id: instanceId,
            host_proof: hostProof,
            tokens: list,
          },
        },
        { ...headers, ...extraHeaders },
        { origin },
      );
      return unwrapAuth(out, 'revoked', 'revoke_tokens');
    },
    async detach(extraHeaders = {}) {
      const out = await serviceAuth(
        request,
        {
          detach_instance: {
            instance_id: instanceId,
            host_proof: hostProof,
          },
        },
        { ...headers, ...extraHeaders },
        { origin },
      );
      return unwrapAuth(out, 'detached', 'detach_instance');
    },
    async setIoQuota({ token, cgroup = '/user', rbps = null, wbps = null, headers: extraHeaders = {} }) {
      const out = await serviceAuth(
        request,
        {
          set_remote_io_quota: {
            instance_id: instanceId,
            host_proof: hostProof,
            token,
            cgroup,
            ...(rbps !== undefined ? { rbps } : {}),
            ...(wbps !== undefined ? { wbps } : {}),
          },
        },
        { ...headers, ...extraHeaders },
        { origin },
      );
      return unwrapAuth(out, null, 'set_remote_io_quota');
    },
  };
}

const isInternalKernelCall = type =>
  typeof type === 'string' &&
  (type.startsWith('proc_') ||
    type.startsWith('kfd_') ||
    ['sys_mount', 'sys_umount2', 'session_begin', 'session_end', 'set_active_session'].includes(type));

const callInWorker = (worker, type, args = {}) =>
  worker.evaluate(
    async ([t, a]) => {
      try {
        return { v: 2, ok: await self.kernelRequest(t, a) };
      } catch (error) {
        return {
          v: 2,
          err: {
            errno: error?.errno ?? 'EIO',
            detail: error?.detail ?? error?.message ?? String(error),
          },
        };
      }
    },
    [type, args],
  );

// Dedicated HostAdapter v2 client-kernel Worker connection inside a Playwright page.
export async function connectKernel(page, { name = '__testKernel', tab, hold = false, init = true } = {}) {
  const tag = `tk-${randomUUID()}`;
  const launched = page.waitForEvent('worker', w => w.url().includes(tag));
  await page.evaluate(
    async ({ name, tab, hold, tag }) => {
      if (hold && tab) {
        await new Promise(resolve => {
          void navigator.locks.request(`tw-tab-${tab}`, () => {
            resolve();
            return new Promise(() => {});
          });
        });
      }
      const worker = new Worker(`/client-kernel.js?${tag}`);
      const pending = new Map();
      const events = [];
      let next = 0;
      worker.onmessage = ({ data }) => {
        if (data?.type === 'event') events.push(data);
        if (data?.id != null && pending.has(data.id)) {
          pending.get(data.id)(data);
          pending.delete(data.id);
        }
      };
      const raw = msg =>
        new Promise(resolve => {
          const id = ++next;
          pending.set(id, resolve);
          worker.postMessage({ ...msg, id });
        });
      window[name] = {
        raw,
        call: (type, args = {}) => raw({ v: 2, type, args, ...(tab != null ? { tab } : {}) }),
        hello: (versions = [2], boundary = 'host-adapter') =>
          raw({ v: 2, type: 'hello', boundary, versions, ...(tab != null ? { tab } : {}) }),
        events: () => events.slice(),
        clearEvents: () => {
          events.length = 0;
        },
        terminate: () => worker.terminate(),
      };
    },
    { name, tab, hold, tag },
  );
  const worker = await launched;

  const client = {
    raw: msg => page.evaluate(([n, m]) => window[n].raw(m), [name, msg]),
    hello: (versions = [2], boundary = 'host-adapter') =>
      page.evaluate(([n, v, b]) => window[n].hello(v, b), [name, versions, boundary]),
    call: (type, args = {}) =>
      isInternalKernelCall(type)
        ? callInWorker(worker, type, args)
        : page.evaluate(([n, t, a]) => window[n].call(t, a), [name, type, args]),
    async value(type, args = {}) {
      const reply = await client.call(type, args);
      if (reply?.err) {
        const err = new Error(`${type}: ${reply.err.detail ?? reply.err.errno}`);
        err.errno = reply.err.errno;
        err.detail = reply.err.detail;
        throw err;
      }
      return reply?.ok;
    },
    events: () => page.evaluate(n => window[n].events(), name),
    clearEvents: () => page.evaluate(n => window[n].clearEvents(), name),
    terminate: () => page.evaluate(n => window[n].terminate(), name),
  };

  if (init) await client.value('init');
  return client;
}

// Intercept the page's own `/client-kernel.js` Worker so tests can inspect/signal the page's
// live LocalProcessTable, login coordinator, cgroups, and machine init coordinator directly.
export async function hookPageKernel(page, { name = '__pageKernel' } = {}) {
  await page.addInitScript(hookName => {
    const NativeWorker = window.Worker;
    window.Worker = class extends NativeWorker {
      constructor(url, options) {
        super(url, options);
        if (new URL(String(url), location.href).pathname.endsWith('/client-kernel.js')) {
          const worker = this;
          const pending = new Map();
          let next = 900_000;
          worker.addEventListener('message', ({ data }) => {
            if (data?.id != null && pending.has(data.id)) {
              pending.get(data.id)(data);
              pending.delete(data.id);
            }
          });
          const raw = msg =>
            new Promise(resolve => {
              const id = ++next;
              pending.set(id, resolve);
              worker.postMessage({ ...msg, id });
            });
          window[hookName] = {
            raw,
            call: (type, args = {}) => raw({ v: 2, type, args }),
          };
        }
      }
    };
  }, name);

  const client = {
    ready: () => page.waitForFunction(n => Boolean(window[n]), name),
    raw: msg => page.evaluate(([n, m]) => window[n].raw(m), [name, msg]),
    call: (type, args = {}) => {
      if (isInternalKernelCall(type)) {
        const worker = page.workers().find(w => {
          try { return new URL(w.url()).pathname.endsWith('/client-kernel.js'); } catch { return false; }
        });
        if (worker) return callInWorker(worker, type, args);
      }
      return page.evaluate(([n, t, a]) => window[n].call(t, a), [name, type, args]);
    },
    async value(type, args = {}) {
      const reply = await client.call(type, args);
      if (reply?.err) {
        const err = new Error(`${type}: ${reply.err.detail ?? reply.err.errno}`);
        err.errno = reply.err.errno;
        err.detail = reply.err.detail;
        throw err;
      }
      return reply?.ok;
    },
  };
  return client;
}
