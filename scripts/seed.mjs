import { constants as fsConstants } from 'node:fs';
import { open, readFile, readdir, unlink } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { pathToFileURL } from 'node:url';
import { pqcBootstrapRoot, pqcCloudLogin, pqcCloudStatus } from '../web/pqc-auth-client.js';

export function maskRecoveryKey(raw) {
  const text = String(raw || '').trim();
  if (!text) return '****';
  if (text.length <= 10) return '****';
  return `${text.slice(0, 4)}-****-****-${text.slice(-4)}`;
}

export async function writeRecoveryKeyExclusive(outPath, recoveryKey) {
  const fh = await open(outPath, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, 0o600);
  try {
    await fh.chmod(0o600).catch(() => {});
    await fh.writeFile(`${String(recoveryKey).trim()}\n`, 'utf8');
    await fh.sync().catch(() => {});
  } finally {
    await fh.close();
  }
}

export function resolveSeedCredentials({
  cliBootstrapSecret = '',
  cliRootPassword = '',
  env = process.env,
  devVarsText = '',
  localPasswordText = '',
} = {}) {
  const devAdminPassword = devVarsText.match(/^ADMIN_PASSWORD=(.+)$/m)?.[1]?.trim() || '';
  const bootstrapSecret = String(
    cliBootstrapSecret
    || env.OS_BOOTSTRAP_SECRET
    || env.BOOTSTRAP_SECRET
    || devAdminPassword
    || '',
  ).trim();
  const localPassword = String(localPasswordText || '').trim();
  const explicitRootPassword = String(
    cliRootPassword
    || env.ROOT_PASSWORD
    || env.OS_ROOT_PASSWORD
    || env.OS_PASSWORD
    || '',
  ).trim();
  // Codex B2: NEVER fall back to `.dev.vars` ADMIN_PASSWORD for the root passphrase.
  const rootPassword = explicitRootPassword
    || (localPassword && localPassword !== bootstrapSecret ? localPassword : '');
  return { bootstrapSecret, rootPassword };
}

export async function seedAuthenticate({
  origin,
  bootstrapSecret,
  rootPassword,
  recoveryOut = '',
  fetchFn,
  log = console.log,
} = {}) {
  const status = await pqcCloudStatus({ origin, fetchFn }).catch(() => null);
  let auth;
  if (status?.root_bootstrapped === false) {
    if (!bootstrapSecret) {
      throw new Error('Root bootstrap requires deployment bootstrap secret (--bootstrap-secret, BOOTSTRAP_SECRET, or .dev.vars ADMIN_PASSWORD). Run npm run setup first.');
    }
    if (!rootPassword) {
      throw new Error('Root bootstrap requires an independent root passphrase (--root-password, ROOT_PASSWORD, or .local-password) distinct from ADMIN_PASSWORD.');
    }
    if (rootPassword === bootstrapSecret) {
      throw new Error('Root passphrase MUST be distinct from the deployment bootstrap secret (ADMIN_PASSWORD).');
    }
    // Pre-open `--recovery-out` exclusively (`0o600`, O_CREAT|O_EXCL) before bootstrapping so a
    // colliding or unwritable output path fails cleanly before root is enrolled.
    let preOpenedFh = null;
    if (recoveryOut) {
      preOpenedFh = await open(
        recoveryOut,
        fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY,
        0o600,
      );
      await preOpenedFh.chmod(0o600).catch(() => {});
    }
    try {
      auth = await pqcBootstrapRoot(bootstrapSecret, rootPassword, {
        origin,
        persistReload: false,
        fetchFn,
      });
      if (preOpenedFh) {
        await preOpenedFh.writeFile(`${String(auth.recovery_key_display || '').trim()}\n`, 'utf8');
        await preOpenedFh.sync().catch(() => {});
        await preOpenedFh.close();
        preOpenedFh = null;
        log(`Bootstrapped root PQC vault (${auth.user_id}). Recovery key written exclusively (0600) to ${recoveryOut} [redacted from stdout].`);
      } else if (auth.recovery_key_display) {
        log(`Bootstrapped root PQC vault (${auth.user_id}). Recovery key masked on stdout: ${maskRecoveryKey(auth.recovery_key_display)} (pass --recovery-out <path> to save securely with 0600 permissions).`);
      }
    } catch (err) {
      if (preOpenedFh) {
        await preOpenedFh.close().catch(() => {});
        await unlink(recoveryOut).catch(() => {});
      }
      throw err;
    }
  } else {
    if (!rootPassword) {
      throw new Error('Root sign-in requires the root passphrase (--root-password, ROOT_PASSWORD, or .local-password).');
    }
    auth = await pqcCloudLogin('root', rootPassword, {
      origin,
      persistReload: false,
      autoBootstrapRoot: false,
      fetchFn,
    });
  }
  return auth;
}

async function main() {
  const { values } = parseArgs({
    options: {
      port: { type: 'string' },
      'bootstrap-secret': { type: 'string' },
      'root-password': { type: 'string' },
      'recovery-out': { type: 'string' },
    },
    strict: true,
    allowPositionals: false,
  });

  const port = values.port || process.env.OS_PORT || '8787';
  if (!/^\d+$/.test(port)) throw new Error('Invalid local port');
  const origin = `http://127.0.0.1:${port}`; // Deliberately local-only; never seed a remote account.

  const devVarsText = await readFile('.dev.vars', 'utf8').catch(() => '');
  const localPasswordText = await readFile('.local-password', 'utf8').catch(() => '');
  const { bootstrapSecret, rootPassword } = resolveSeedCredentials({
    cliBootstrapSecret: values['bootstrap-secret'] || '',
    cliRootPassword: values['root-password'] || '',
    env: process.env,
    devVarsText,
    localPasswordText,
  });

  // Sign in as cloud root via CNSA 2.0 challenge-response (or one-time /bootstrap-root with an
  // independent root passphrase on a fresh store).
  const auth = await seedAuthenticate({
    origin,
    bootstrapSecret,
    rootPassword,
    recoveryOut: values['recovery-out'] || '',
  });

  const cookie = auth.response.headers.getSetCookie().map(set => set.split(';')[0]).find(set => set.startsWith('os_session='));
  if (!cookie) throw new Error('Local login failed: missing os_session cookie');
  const headers = { Origin: origin, Cookie: cookie };
  // System calls, as a page makes them: each call's `{ok}` or `{err}`.
  async function sys(calls) {
    const response = await fetch(origin + '/api/sys', { method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ calls }) });
    if (!response.ok) throw new Error(`/api/sys: ${response.status} ${await response.text()}`);
    return (await response.json()).results;
  }
  // A new file, through a descriptor: open, one pwrite, close. One there already is kept.
  async function upload(path, body) {
    const [opened] = await sys([{ open: { path, flags: 0o1 | 0o100 | 0o200, mode: 0o644, size: body.length } }]);
    if (opened.err?.errno === 'EEXIST') return console.log(`Keeping existing ${path}`);
    if (opened.err) throw new Error(`${path}: ${opened.err.detail || opened.err.errno}`);
    const fd = opened.ok.fd;
    if (body.length) {
      const written = await fetch(`${origin}/api/pwrite?fd=${fd}&index=0`, { method: 'PUT', headers, body });
      if (!written.ok) throw new Error(`${path}: ${written.status} ${await written.text()}`);
    }
    const [closed] = await sys([{ close: { fd } }]);
    if (closed.err) throw new Error(`${path}: ${closed.err.detail || closed.err.errno}`);
    console.log(`Wrote ${path}`);
  }
  for (const name of await readdir('seed')) await upload('/' + name, await readFile('seed/' + name));
  // mkdir(2); one that is there already is fine.
  const [result] = await sys([{ mkdir: { path: '/media', mode: 0o755 } }]);
  if (result.err && result.err.errno !== 'EEXIST') throw new Error(`mkdir /media: ${result.err.detail || result.err.errno}`);
  // A generated, quiet two-second sine wave; no external media or network dependencies.
  const sampleRate = 22050, count = sampleRate * 2, wav = Buffer.alloc(44 + count * 2);
  wav.write('RIFF', 0); wav.writeUInt32LE(wav.length - 8, 4); wav.write('WAVEfmt ', 8); wav.writeUInt32LE(16, 16);
  wav.writeUInt16LE(1, 20); wav.writeUInt16LE(1, 22); wav.writeUInt32LE(sampleRate, 24); wav.writeUInt32LE(sampleRate * 2, 28);
  wav.writeUInt16LE(2, 32); wav.writeUInt16LE(16, 34); wav.write('data', 36); wav.writeUInt32LE(count * 2, 40);
  for (let i = 0; i < count; i++) wav.writeInt16LE(Math.round(Math.sin(i / sampleRate * Math.PI * 220 * 2) * 1000 * Math.sin(Math.PI * i / count)), 44 + i * 2);
  await upload('/media/signal.wav', wav);
  console.log('Local examples are ready.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}
