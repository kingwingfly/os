import { verifyRelease } from './release.js';
import init from './pkg/frontend.js';
import './session-viewport.js';
import './gui/tooltip.js';
import { kernelCall, kernelPort } from './kernel/protocol.js';
import { enterSession, sessionTarget } from './session-targets.js';
import {
  PENDING_CLOUD_ATTACH_KEY,
  validateExplicitCloudScope,
  clearPendingCloudHandoff,
  renderBootErrorCard,
} from './cloud-session-binding.js';
import {
  CLOUD_USERNAME_RE,
  pqcCloudLogin,
  pqcCloudRegister,
  pqcBootstrapRoot,
  pqcEnrollVault,
  pqcWipeVaultOnLogout,
  pqcCloudStatus,
  formatRecoveryKeyDisplay,
  isReservedCloudUsername,
  markRecoveryKeyVerified,
} from './pqc-auth-client.js';
import {
  promptRootBootstrapCredentials,
  showOneTimeSecretDialog,
} from './pqc-bootstrap-modal.js';

let target = new URLSearchParams(location.search).get('target') ?? 'desktop';
try { sessionTarget(target); } catch { target = 'desktop'; }
const windows = 'BroadcastChannel' in window ? new BroadcastChannel('os-session') : null;
let expected;
let session, boot;
let controlsInspected = false;

function parseScope(scopeJson, mode) {
  if (mode === 'guest' && (scopeJson == null || (typeof scopeJson === 'string' && !scopeJson.trim()))) return null;
  if (typeof scopeJson !== 'string' || !scopeJson.trim()) throw new TypeError('Choose the requested Cloud scopes.');
  const scope = JSON.parse(scopeJson);
  if (!scope || Object.getPrototypeOf(scope) !== Object.prototype) throw new TypeError('Cloud scope must be an object.');
  for (const [key, value] of Object.entries(scope)) {
    if (['cloud_fs', 'containers', 'relay', 'volumes', 'volumes_ro'].includes(key) && typeof value === 'boolean') continue;
    if (['devices', 'volume_ids', 'ro_volume_ids'].includes(key) && Array.isArray(value) && value.every(v => typeof v === 'string')) continue;
    throw new TypeError(`Invalid requested Cloud scope field "${key}".`);
  }
  return validateExplicitCloudScope(scope);
}

function setPendingCloudAttach(payload, scope, localUid = null) {
  try {
    if (!payload) {
      clearPendingCloudHandoff(sessionStorage);
      return;
    }
    const uid = payload.uid;
    if (typeof uid !== 'number' || !Number.isInteger(uid) || uid < 0) return;
    sessionStorage.setItem(PENDING_CLOUD_ATTACH_KEY, JSON.stringify({
      cloudUser: payload.username ?? payload.user ?? 'root',
      cloudUid: uid,
      cloudGid: typeof payload.gid === 'number' && Number.isInteger(payload.gid) ? payload.gid : uid,
      cloudGroups: Array.isArray(payload.groups) ? payload.groups : [],
      ...(typeof payload.user_id === 'string' && payload.user_id ? { userId: payload.user_id } : {}),
      ...(typeof localUid === 'number' && Number.isInteger(localUid) && localUid >= 0 ? { localUid } : {}),
      scope,
    }));
  } catch { /* ignore storage restrictions */ }
}

async function currentLocalUidBestEffort() {
  try {
    const who = await localAccount();
    return Number.isInteger(who?.uid) && who.uid >= 0 ? who.uid : null;
  } catch {
    return null;
  }
}

async function greeterCall(op, args, scope) {
  if (op && typeof op === 'object') {
    if ('login_session' in op) return kernelCall('login_session_action', { action: op.login_session.action });
    if ('machine_init' in op) return kernelCall('machine_init_action', { action: op.machine_init.action });
  }
  if (op === 'getcreds') {
    if (expected?.signed_in) {
      const cloud = await cloudAccount();
      if (!cloud || cloud.uid !== expected.uid) throw new Error('The Cloud account changed. Refresh to try again.');
      setPendingCloudAttach(cloud, scope, await currentLocalUidBestEffort());
      return cloud;
    }
    const local = await localAccount();
    return { uid: local.uid, signed_in: false };
  }
  if (op === 'login') {
    const username = args?.username ?? 'root';
    const password = args?.password ?? '';
    const port = kernelPort();
    const vaultBefore = port ? await port.request('vault_status', {}).catch(() => null) : null;
    const startLockEpoch = typeof vaultBefore?.lockEpoch === 'number' ? vaultBefore.lockEpoch : null;
    let body;
    const status = username === 'root'
      ? await pqcCloudStatus({ origin: location.origin }).catch(() => null)
      : null;
    if (username === 'root' && status?.root_bootstrapped === false) {
      // Codex B2 & M3: Collect an independent new root passphrase separate from the deployment
      // bootstrap secret, then block navigation until the user acknowledges the one-time Recovery Key.
      let bootstrapSecret = typeof args?.bootstrapSecret === 'string' ? args.bootstrapSecret : '';
      let rootPassword = typeof args?.rootPassword === 'string' ? args.rootPassword : '';
      if (bootstrapSecret && !rootPassword && password && password !== bootstrapSecret) {
        rootPassword = password;
      }
      if (!bootstrapSecret || !rootPassword || bootstrapSecret === rootPassword) {
        const creds = await promptRootBootstrapCredentials({
          initialBootstrapSecret: bootstrapSecret || password || '',
        });
        bootstrapSecret = creds.bootstrapSecret;
        rootPassword = creds.rootPassword;
      }
      let recoveryModalShown = false;
      const presentRootRecoveryKey = async ({ recovery_key_display }) => {
        if (recoveryModalShown || !recovery_key_display || args?.skipRecoveryModal) return;
        recoveryModalShown = true;
        await showOneTimeSecretDialog({
          kind: 'root-recovery-key',
          title: 'Save Your One-Time Root Recovery Key',
          subtitle: 'Root account ready. Save this one-time recovery key offline — it will not be shown again.',
          badgeLabel: 'PQC',
          badgeTooltip: '256-bit post-quantum recovery key (ML-KEM-1024 + ML-DSA-87). Deployment bootstrap secret is now disabled.',
          secretText: recovery_key_display,
          filename: 'os-root-recovery-key.txt',
          username: 'root',
          userId: 'u-root-0000000000000000000000000000',
          keyVersion: 1,
          requireAck: true,
        });
      };
      body = await pqcBootstrapRoot(bootstrapSecret, rootPassword, {
        origin: location.origin,
        kernelPort: port,
        ...(startLockEpoch !== null ? { startLockEpoch } : {}),
        onRecoveryKeyCommitted: presentRootRecoveryKey,
      });
      if (body?.recovery_key_display && !recoveryModalShown) {
        await presentRootRecoveryKey({ recovery_key_display: body.recovery_key_display });
      }
    } else {
      body = await pqcCloudLogin(username, password, {
        origin: location.origin,
        kernelPort: port,
        ...(startLockEpoch !== null ? { startLockEpoch } : {}),
        autoBootstrapRoot: false,
      });
    }
    if (body?.switchedOrLocked === true || body?.recovery_key_suppressed === true) {
      setPendingCloudAttach(null);
      throw Object.assign(
        new Error('Local session changed or vault locked during Cloud sign-in; aborted credential attachment.'),
        { errno: 'ECANCELED' },
      );
    }
    if (body?.keyless === true && args?.enrollPassphrase) {
      const enrolled = await pqcEnrollVault(body.user_id, args.enrollPassphrase, {
        origin: location.origin,
        kernelPort: kernelPort(),
        expectedUserId: body.user_id,
        expectedUsername: body.username ?? body.user ?? username,
        expectedUid: typeof body.uid === 'number' ? body.uid : undefined,
      });
      if (enrolled?.recovery_key_display && !args?.skipRecoveryModal) {
        await showOneTimeSecretDialog({
          kind: 'recovery-key',
          title: 'Save Your Account Recovery Key',
          subtitle: 'Your encrypted vault is ready. Save this one-time recovery key offline before continuing — it will not be shown again.',
          badgeLabel: 'PQC',
          badgeTooltip: 'Encrypted on this device · ML-KEM-1024 + ML-DSA-87 + AES-256-GCM',
          secretText: formatRecoveryKeyDisplay(enrolled.recovery_key_display),
          filename: `os-recovery-key-${enrolled.user_id || 'account'}.txt`,
          username: body.username ?? body.user ?? username,
          userId: enrolled.user_id || body.user_id,
          keyVersion: enrolled.key_version ?? 1,
          requireAck: true,
        });
      }
    }
    setPendingCloudAttach({
      username: body.username ?? body.user ?? username,
      uid: body.uid,
      gid: body.gid,
      groups: body.groups,
      user_id: body.user_id,
    }, scope, await currentLocalUidBestEffort());
    return body;
  }
  if (op === 'register') {
    const cleanUser = typeof args?.username === 'string' ? args.username.trim() : '';
    const password = args?.password ?? '';
    if (!cleanUser) throw new Error('Cloud username is required.');
    if (isReservedCloudUsername(cleanUser)) {
      throw new Error('That username is reserved and cannot be registered.');
    }
    if (!CLOUD_USERNAME_RE.test(cleanUser)) {
      throw new Error('Username must start with a lowercase letter and use up to 32 lowercase letters, digits, underscores, or hyphens.');
    }
    if (typeof password !== 'string' || !password) {
      throw new Error('Cloud passphrase is required.');
    }
    const port = kernelPort();
    const vaultBefore = port ? await port.request('vault_status', {}).catch(() => null) : null;
    const startLockEpoch = typeof vaultBefore?.lockEpoch === 'number' ? vaultBefore.lockEpoch : null;
    let recoveryModalShown = false;
    const presentRecoveryKey = async ({ user_id, recovery_key_display, body: regBody }) => {
      if (recoveryModalShown || !recovery_key_display) return;
      recoveryModalShown = true;
      const displayKey = formatRecoveryKeyDisplay(recovery_key_display);
      const keyVer = Number.isInteger(Number(regBody?.key_version)) && Number(regBody?.key_version) >= 1
        ? Number(regBody.key_version)
        : 1;
      if (args?.skipRecoveryModal !== true) {
        await showOneTimeSecretDialog({
          kind: 'recovery-key',
          title: 'Save & Verify Your One-Time Recovery Key',
          subtitle: 'Account created. Copy or download this recovery key offline and verify two groups below — it will not be shown again.',
          badgeLabel: 'PQC',
          badgeTooltip: 'Encrypted on this device · ML-KEM-1024 + ML-DSA-87 + AES-256-GCM',
          secretText: displayKey,
          filename: `os-recovery-key-${user_id || cleanUser}.txt`,
          username: regBody?.username ?? cleanUser,
          userId: user_id,
          keyVersion: keyVer,
          requireAck: true,
          requireSpotCheck: true,
        });
        markRecoveryKeyVerified(user_id, keyVer);
      }
    };
    const body = await pqcCloudRegister(cleanUser, password, {
      origin: location.origin,
      kernelPort: port,
      ...(startLockEpoch !== null ? { startLockEpoch } : {}),
      onRecoveryKeyCommitted: presentRecoveryKey,
    });
    if (body?.switchedOrLocked === true || body?.recovery_key_suppressed === true) {
      setPendingCloudAttach(null);
      throw Object.assign(
        new Error('Local session changed or vault locked during Cloud registration; aborted credential attachment.'),
        { errno: 'ECANCELED' },
      );
    }
    if (body?.recovery_key_display && !recoveryModalShown) {
      await presentRecoveryKey({
        user_id: body.user_id,
        recovery_key_display: body.recovery_key_display,
        body,
      });
    }
    setPendingCloudAttach({
      username: body.username ?? body.user ?? cleanUser,
      uid: body.uid,
      gid: body.gid,
      groups: body.groups,
      user_id: body.user_id,
    }, scope, await currentLocalUidBestEffort());
    return body;
  }
  if (op === 'logout') {
    setPendingCloudAttach(null);
    await pqcWipeVaultOnLogout({ origin: location.origin, kernelPort: kernelPort() }).catch(() => {});
    if (!expected?.signed_in || navigator.onLine === false) return;
    const res = await fetch('/api/cloud-auth/logout', { method: 'POST' });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(body.error || `Sign-out failed (${res.status})`);
    return body;
  }
  throw new TypeError('Unsupported greeter operation.');
}

function normalizeRegistrationMode(raw) {
  const norm = typeof raw === 'string' ? raw.trim().toLowerCase() : 'closed';
  return norm === 'open' || norm === 'invite' || norm === 'closed' ? norm : 'closed';
}

async function cloudAuthStatus() {
  if (navigator.onLine === false) return null;
  try {
    const res = await fetch('/api/cloud-auth/status', { cache: 'no-store', signal: AbortSignal.timeout(3000) });
    if (!res.ok) return null;
    const status = await res.json();
    return status && typeof status === 'object' ? status : null;
  } catch { /* Cloud is optional when entering a local session. */ }
  return null;
}

async function cloudAccount() {
  const status = await cloudAuthStatus();
  if (status && status.signed_in === true && Number.isInteger(status.uid) && typeof status.cloud_user === 'string') {
    return { ...status, user: status.cloud_user };
  }
  return null;
}

async function localAccount() {
  const { account } = await kernelCall('boot_status');
  if (!Number.isInteger(account?.uid)) throw new Error('The local account is unavailable.');
  return account;
}

async function inspectControls() {
  controlsInspected = true;
  const who = await localAccount();
  const nextSession = await kernelCall('login_session_action', { action: { op: 'inspect' } });
  if (nextSession && nextSession.uid !== who.uid) {
    throw new Error('The account changed while loading. Refresh to try again.');
  }
  const nextBoot = who.uid === 0
    ? await kernelCall('machine_init_action', { action: { op: 'inspect' } })
    : null;
  session = nextSession;
  boot = nextBoot;
  return who;
}

window.osGreeter = {
  target: () => target,
  state: () => ({ session, boot }),
  localAccounts: async () => kernelCall('gui_greeter_status').catch(() => ({
    username: 'root',
    uid: 0,
    has_password: false,
    accounts: [],
  })),
  switchLocalUser: async (username, password = '') => {
    setPendingCloudAttach(null);
    return kernelCall('gui_greeter_switch_user', {
      username: String(username ?? ''),
      password: typeof password === 'string' ? password : '',
    });
  },
  pqcCloudLogin: (username, password, opts = {}) => pqcCloudLogin(username, password, { origin: location.origin, ...opts }),
  pqcCloudRegister: (username, password, opts = {}) => pqcCloudRegister(username, password, { origin: location.origin, ...opts }),
  cloudRegister: (username, password, scope, opts = {}) => greeterCall('register', { username, password, ...opts }, scope),
  pqcBootstrapRoot: (bootstrapSecret, rootPassword, opts = {}) => pqcBootstrapRoot(bootstrapSecret, rootPassword, { origin: location.origin, ...opts }),
  pqcEnrollVault: (userId, passphrase, opts = {}) => pqcEnrollVault(userId, passphrase, { origin: location.origin, ...opts }),
  identity: async () => {
    const status = await cloudAuthStatus();
    const cloud = status && status.signed_in === true && Number.isInteger(status.uid) && typeof status.cloud_user === 'string'
      ? { ...status, user: status.cloud_user }
      : null;
    // A cold greeter can offer local entry before starting the kernel.
    const local = controlsInspected ? await inspectControls().catch(() => {
      session = boot = null;
      return null;
    }) : null;
    expected = { uid: cloud?.uid ?? local?.uid, signed_in: !!cloud };
    return {
      user: cloud?.user ?? local?.user ?? '',
      signed_in: !!cloud,
      can_end: !controlsInspected || (!!session && !session.shutdown?.complete),
      root: local?.uid === 0,
      registration_mode: normalizeRegistrationMode(status?.registration_mode),
      registration_enabled: status?.registration_enabled === true,
    };
  },
  lifecycle: async operation => {
    if (!['end', 'reboot'].includes(operation)) throw new TypeError('Unknown session operation.');
    setPendingCloudAttach(null);
    if (operation === 'end') {
      if (!session?.id) await inspectControls();
      if (!session?.id) throw new Error('Refresh the account before ending its session.');
      const id = session.id;
      let view = await kernelCall('login_session_action', { action: { op: 'end', session: id } });
      const deadline = performance.now() + 45000;
      while (!view?.shutdown?.complete) {
        if (performance.now() >= deadline) throw new Error('Shutdown is still pending. Refresh to check its status.');
        await new Promise(resolve => setTimeout(resolve, 500));
        view = await kernelCall('login_session_action', { action: { op: 'inspect' } });
        if (view?.id !== id) throw new Error('The account or session changed. Refresh to check its status.');
      }
    } else {
      await verifyRelease();
      if (!boot?.boot) await inspectControls();
      if (!boot?.boot) throw new Error('Refresh the local root account before restarting this Machine.');
      const id = boot.boot;
      let view = await kernelCall('machine_init_action', { action: { op: 'reboot', boot: id } });
      const deadline = performance.now() + 45000;
      while (view.boot === id) {
        if (performance.now() >= deadline) throw new Error('Restart is still pending. Refresh to check its status.');
        await new Promise(resolve => setTimeout(resolve, 500));
        view = await kernelCall('machine_init_action', { action: { op: 'inspect' } });
      }
    }
    windows?.postMessage('changed');
  },
  enter: async (mode, target, username, password, scopeJson) => {
    setPendingCloudAttach(null);
    const scope = parseScope(scopeJson, mode);
    if (mode === 'register') {
      const path = sessionTarget(target);
      await greeterCall('register', { username, password }, scope);
      windows?.postMessage('changed');
      const activeSession = await greeterCall({ login_session: { action: { op: 'inspect' } } }, null, scope);
      if (activeSession?.shutdown) {
        if (!activeSession.shutdown.complete) {
          throw new Error('The previous session is still shutting down. Try again shortly.');
        }
        await greeterCall({ login_session: { action: { op: 'restart', session: activeSession.id } } }, null, scope);
      }
      location.replace(path);
      return;
    }
    if (mode === 'current' && expected && !expected.signed_in && expected.uid == null) {
      expected.uid = (await inspectControls()).uid;
    }
    return enterSession({ mode, target, username, password, expected }, {
      call: (op, args) => greeterCall(op, args, scope),
      changed: () => windows?.postMessage('changed'), navigate: path => location.replace(path),
    });
  },
};
function renderGreeterLoadError(error) {
  renderBootErrorCard(document.getElementById('app'), {
    title: 'Sign-in could not load',
    message: navigator.onLine === false
      ? 'You appear to be offline and the sign-in assets are not cached. Reconnect and retry, or open the Boot & Recovery Menu.'
      : 'A required system asset failed verification or could not be loaded. Retry, open the local desktop, or use the Boot & Recovery Menu.',
    error,
    includeDesktopLink: true,
  });
}

verifyRelease().then(() => init()).catch(error => {
  console.error(error);
  renderGreeterLoadError(error);
});
