import { verifyRelease } from './release.js';
import init from './pkg/frontend.js';
import './session-viewport.js';
import { installLocalFiles } from './local-files.js';
import { kernelCall, kernelPort } from './kernel/protocol.js';
import { ShellSession } from './shell-session-controller.js';
import { executionSupport } from './kernel/capabilities.js';
import {
  validateExplicitCloudScope,
  clearPendingCloudHandoff,
  renderCloudAttachBanner,
  clearCloudAttachBanner,
  renderBootErrorCard,
  attachPendingCloudHandoff,
} from './cloud-session-binding.js';

function renderShellBootError(error) {
  renderBootErrorCard(document.getElementById('app'), {
    title: 'Shell could not start',
    message: 'Check your connection or open the Boot & Recovery Menu to inspect your system image.',
    error,
    includeDesktopLink: true,
  });
}

async function boot() {
  await verifyRelease();
  installLocalFiles();
  const { exec, closeConsole, loginSession, endLoginSession, restartLoginSession, bootStatus, cloudStatus, cloudSignInKernel } = await import('./kernel/page.js');
  window.os = { ...(window.os ?? {}), exec, loginSession, endLoginSession, restartLoginSession, bootStatus, cloudStatus };
  const currentShellIdentity = async () => {
    const [st, bootSt] = await Promise.all([
      cloudStatus().catch(() => null),
      bootStatus().catch(() => null),
    ]);
    return {
      localUid: Number.isInteger(st?.local_uid)
        ? st.local_uid
        : (Number.isInteger(bootSt?.account?.uid) ? bootSt.account.uid : null),
      volumeUuid: bootSt?.mounted_root?.volume_uuid ?? null,
    };
  };
  const attachPendingCloudFromGreeter = async () => attachPendingCloudHandoff({
    storage: window.sessionStorage,
    validateScope: validateExplicitCloudScope,
    getIdentity: currentShellIdentity,
    attachCloudKernel: cloudSignInKernel,
    onIdentityMismatch: () => {
      clearCloudAttachBanner();
    },
    onSuccess: () => {
      clearCloudAttachBanner();
    },
    onError: (err, { retryable, pending, dismiss } = {}) => {
      console.warn('Greeter Cloud handoff failed in shell:', err);
      const userSuffix = pending?.cloudUser ? ` (${pending.cloudUser})` : '';
      renderCloudAttachBanner({
        state: 'error',
        message: `Could not attach Cloud account${userSuffix}: ${err?.message || String(err)} Local shell remains available.`,
        onRetry: retryable ? () => attachPendingCloudFromGreeter() : null,
        onDismiss: dismiss,
      });
    },
  });
  let listener;
  const windows = 'BroadcastChannel' in window ? new BroadcastChannel('os-session') : null;
  if (windows) {
    windows.onmessage = () => {
      clearPendingCloudHandoff(window.sessionStorage);
      clearCloudAttachBanner();
      dispatchEvent(new Event('os:login-changed'));
    };
  }
  const session = new ShellSession({
    identity: async () => {
      const status = await bootStatus();
      const who = status?.account ?? {
        uid: 0,
        gid: 0,
        groups: [0, 10],
        user: 'root',
        group: 'root',
        home: '/root',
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
  boot().catch(error => {
    console.error(error);
    renderShellBootError(error);
  });
}
