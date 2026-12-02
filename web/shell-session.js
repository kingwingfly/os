import { verifyRelease } from './release.js';
import init from './pkg/frontend.js';
import './session-viewport.js';
import { installLocalFiles } from './local-files.js';
import { kernelCall, kernelPort } from './kernel/protocol.js';
import { ShellSession } from './shell-session-controller.js';
import { executionSupport } from './kernel/capabilities.js';

async function boot() {
  await verifyRelease();
  installLocalFiles();
  const { exec, closeConsole, loginSession, endLoginSession, restartLoginSession, bootStatus, cloudStatus, cloudSignInKernel } = await import('./kernel/page.js');
  window.os = { ...(window.os ?? {}), exec, loginSession, endLoginSession, restartLoginSession, bootStatus, cloudStatus };
  const attachPendingCloudFromGreeter = async () => {
    let raw = null;
    try {
      raw = sessionStorage.getItem('os-cloud-pending-attach');
      if (raw) sessionStorage.removeItem('os-cloud-pending-attach');
    } catch { return; }
    if (!raw) return;
    let pending;
    try { pending = JSON.parse(raw); } catch { return; }
    if (!pending || typeof pending.cloudUid !== 'number' || !Number.isInteger(pending.cloudUid) || pending.cloudUid < 0) return;
    if (!pending.scope || typeof pending.scope !== 'object' || Array.isArray(pending.scope)
      || Object.getPrototypeOf(pending.scope) !== Object.prototype) {
      console.warn('Ignoring greeter Cloud handoff with missing or invalid scope.');
      return;
    }
    if (pending.scope.volumes === true && (!Array.isArray(pending.scope.volume_ids) || pending.scope.volume_ids.length === 0)) {
      console.warn('Ignoring greeter Cloud handoff with wildcard volume scope.');
      return;
    }
    if ((pending.scope.registry_pull === true || pending.scope.registry_push === true)
      && (!Array.isArray(pending.scope.registry_repos) || pending.scope.registry_repos.length === 0)) {
      console.warn('Ignoring greeter Cloud handoff with wildcard registry scope.');
      return;
    }
    await cloudSignInKernel({
      cloudUser: String(pending.cloudUser || 'root'),
      cloudUid: pending.cloudUid,
      cloudGid: typeof pending.cloudGid === 'number' && Number.isInteger(pending.cloudGid) ? pending.cloudGid : pending.cloudUid,
      cloudGroups: Array.isArray(pending.cloudGroups) ? pending.cloudGroups : [],
      scope: pending.scope,
    });
  };
  let listener;
  const windows = 'BroadcastChannel' in window ? new BroadcastChannel('os-session') : null;
  if (windows) windows.onmessage = () => dispatchEvent(new Event('os:login-changed'));
  const session = new ShellSession({
    identity: async () => {
      const status = await bootStatus();
      const who = status?.account ?? {
        uid: 1000,
        gid: 1000,
        groups: [1000, 27],
        user: 'user',
        group: 'user',
        home: '/home/user',
        shell: '/usr/bin/dash',
        signed_in: true,
      };
      await kernelCall('login_refresh', { fromServer: false }).catch(() => {});
      return who;
    },
    execute: exec, close: closeConsole,
    emit: event => listener?.(event) });
  const port = kernelPort();
  port.on('cli-loading', info => {
    listener?.({ type: 'loading', text: info?.active ? String(info.label || '') : '' });
  });
  window.osConsole = {
    listen(callback) { listener = callback; session.notify(); },
    send: (operation, text) => session.send(operation, text),
    detach: () => session.stop(), restart: () => { void session.start(); },
  };
  window.addEventListener('pagehide', () => session.stop());
  await init();
  void session.start();
  void attachPendingCloudFromGreeter().catch(() => {});
}
const support = executionSupport();
if (!support.supported) {
  const root = document.getElementById('app');
  root.textContent = support.reason + ' ';
  const link = document.createElement('a'); link.href = '/'; link.textContent = 'Open the desktop'; root.append(link);
} else {
  boot().catch(() => { document.getElementById('app').textContent = 'The shell could not load. Refresh to try again.'; });
}
