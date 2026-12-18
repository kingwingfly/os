import { constants as fsConstants } from 'node:fs';
import { open, readFile, readdir, unlink } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { pqcBootstrapRoot, pqcCloudLogin, pqcCloudStatus } from '../web/pqc-auth-client.js';
import { devDir } from './paths.mjs';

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
  allowStdoutRecoveryKey = false,
  env = process.env,
  fetchFn,
  log = console.log,
  openFile = open,
  unlinkFile = unlink,
} = {}) {
  const status = await pqcCloudStatus({ origin, fetchFn }).catch(() => null);
  let auth;
  if (status?.root_bootstrapped === false) {
    if (!bootstrapSecret) {
      throw new Error('Root bootstrap requires deployment bootstrap secret (--bootstrap-secret, BOOTSTRAP_SECRET, or <TARGET_DIR>/os/dev/.dev.vars ADMIN_PASSWORD). Run `cargo xtask dev` first.');
    }
    if (!rootPassword) {
      throw new Error('Root bootstrap requires an independent root passphrase (--root-password, ROOT_PASSWORD, or <TARGET_DIR>/os/dev/local-password) distinct from ADMIN_PASSWORD.');
    }
    if (rootPassword === bootstrapSecret) {
      throw new Error('Root passphrase MUST be distinct from the deployment bootstrap secret (ADMIN_PASSWORD).');
    }
    const resolvedRecoveryOut = String(recoveryOut || env?.OS_RECOVERY_OUT || '').trim();
    // Codex M3: NEVER execute first-time root bootstrap without a durable recovery-key handoff!
    // Require `--recovery-out <path>` / `OS_RECOVERY_OUT` (or explicit `--allow-stdout-recovery-key`
    // for interactive local dev) BEFORE calling `/api/cloud-auth/bootstrap-root`.
    if (!resolvedRecoveryOut && !allowStdoutRecoveryKey) {
      throw new Error(
        'First-time root bootstrap requires --recovery-out <path> (or OS_RECOVERY_OUT) to durably save the one-time recovery key with 0600 permissions, or pass --allow-stdout-recovery-key for interactive local dev.',
      );
    }

    // Codex M3: Pre-open `--recovery-out` exclusively (`0o600`, O_CREAT|O_EXCL), write AND fsync
    // the locally generated recovery key BEFORE sending `POST /api/cloud-auth/bootstrap-root`,
    // and remove the file ONLY if writing fails or the HTTP POST itself fails (NEVER delete it
    // after the server has already committed root enrollment!).
    let preOpenedFh = null;
    let fileCreated = false;
    let beforeCommitCompleted = false;
    let bootstrapCommitted = false;
    if (resolvedRecoveryOut) {
      preOpenedFh = await openFile(
        resolvedRecoveryOut,
        fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY,
        0o600,
      );
      fileCreated = true;
      await preOpenedFh.chmod(0o600).catch(() => {});
    }
    try {
      auth = await pqcBootstrapRoot(bootstrapSecret, rootPassword, {
        origin,
        persistReload: false,
        fetchFn,
        onBeforeCommit: preOpenedFh
          ? async ({ recovery_key_display }) => {
              const keyText = String(recovery_key_display || '').trim();
              if (!keyText) {
                throw new Error('Enrollment did not produce a usable root recovery key.');
              }
              await preOpenedFh.writeFile(`${keyText}\n`, 'utf8');
              await preOpenedFh.sync();
              await preOpenedFh.close();
              preOpenedFh = null;
              beforeCommitCompleted = true;
            }
          : undefined,
      });
      bootstrapCommitted = true;
    } catch (err) {
      if (preOpenedFh) {
        await preOpenedFh.close().catch(() => {});
        preOpenedFh = null;
      }
      // Codex M3: Once the pre-fsynced recovery key is written and POST /bootstrap-root is sent,
      // ONLY unlink the file if the server explicitly returned a 4xx HTTP rejection proving root
      // was NOT bootstrapped! NEVER unlink on ambiguous network/timeout/5xx/response-lost failures!
      const explicitClientRejection = typeof err?.status === 'number' && err.status >= 400 && err.status < 500;
      if (fileCreated && !bootstrapCommitted && (!beforeCommitCompleted || explicitClientRejection)) {
        await unlinkFile(resolvedRecoveryOut).catch(() => {});
      } else if (fileCreated && beforeCommitCompleted && !bootstrapCommitted) {
        log(`WARNING: Root bootstrap outcome was ambiguous (${err?.message ?? err}); preserved fsynced recovery key at ${resolvedRecoveryOut}.`);
      }
      throw err;
    }

    if (resolvedRecoveryOut) {
      log(`Bootstrapped root PQC vault (${auth.user_id}). Recovery key written & fsynced exclusively (0600) to ${resolvedRecoveryOut} [redacted from stdout].`);
    } else if (auth.recovery_key_display) {
      log(`Bootstrapped root PQC vault (${auth.user_id}). One-time root recovery key (--allow-stdout-recovery-key): ${auth.recovery_key_display}`);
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

const RETIRED_DEFAULT_SYSROOT = 'sr:default:default:default';

/**
 * Resolve or provision an explicit generation-bound `cloudfs` claim so `scripts/seed.mjs`
 * never writes into the retired implicit default authority (`sr:default:default:default`).
 */
export async function resolveSeedSysroot({
  origin,
  headers,
  requestedSysroot = '',
  slug = 'seed',
  fetchFn = fetch,
  log = console.log,
} = {}) {
  const wanted = String(requestedSysroot || '').trim();
  if (wanted === RETIRED_DEFAULT_SYSROOT) {
    throw new Error(`Sysroot ${RETIRED_DEFAULT_SYSROOT} is retired; choose an explicit cloudfs claim.`);
  }
  const ctxRes = await fetchFn(`${origin}/api/cloud/context`, { method: 'GET', headers });
  if (!ctxRes.ok) {
    throw new Error(`/api/cloud/context: ${ctxRes.status} ${await ctxRes.text()}`);
  }
  const ctx = await ctxRes.json();
  const sysroots = Array.isArray(ctx?.sysroots) ? ctx.sysroots : [];

  const validCloudfs = sr => (
    sr
    && sr.backing === 'cloudfs'
    && typeof sr.id === 'string'
    && sr.id !== RETIRED_DEFAULT_SYSROOT
    && Number.isInteger(sr.claim_generation)
    && sr.claim_generation >= 1
  );

  if (wanted) {
    const match = sysroots.find(sr => sr?.id === wanted);
    if (!match) {
      throw new Error(`Requested sysroot not found or inaccessible: ${wanted}`);
    }
    if (!validCloudfs(match)) {
      throw new Error(`Requested sysroot ${wanted} is not an active cloudfs claim (backing=${match.backing ?? 'unknown'}).`);
    }
    return { sysrootId: match.id, claimGeneration: match.claim_generation };
  }

  const orgId = String(ctx?.default_org_id || '');
  const nsId = String(ctx?.default_namespace_id || '');
  const orgSlug = orgId.startsWith('org:') ? orgId.slice(4) : '';
  const nsParts = nsId.startsWith('ns:') ? nsId.slice(3).split(':') : [];
  const nsSlug = nsParts.length === 2 ? nsParts[1] : '';
  if (!orgSlug || !nsSlug) {
    throw new Error('Signed-in account has no personal workspace; pass --sysroot <sr:org:ns:slug>.');
  }
  const cleanSlug = String(slug || 'seed').trim() || 'seed';
  const expectedId = `sr:${orgSlug}:${nsSlug}:${cleanSlug}`;
  const existing = sysroots.find(sr => sr?.id === expectedId && validCloudfs(sr));
  if (existing) {
    return { sysrootId: existing.id, claimGeneration: existing.claim_generation };
  }

  const createUrl = `${origin}/api/cloud/orgs/${encodeURIComponent(orgSlug)}/namespaces/${encodeURIComponent(nsSlug)}/sysroots`;
  const createRes = await fetchFn(createUrl, {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      slug: cleanSlug,
      display_name: 'Seed Examples',
      backing: 'cloudfs',
    }),
  });
  if (!createRes.ok) {
    throw new Error(`Create cloudfs claim ${expectedId} failed: ${createRes.status} ${await createRes.text()}`);
  }
  const created = (await createRes.json())?.sysroot;
  if (!validCloudfs(created)) {
    throw new Error(`Created sysroot ${expectedId} did not return a valid cloudfs claim generation.`);
  }
  log(`Created cloudfs claim ${created.id} (generation ${created.claim_generation}).`);
  return { sysrootId: created.id, claimGeneration: created.claim_generation };
}

async function main() {
  const { values } = parseArgs({
    options: {
      port: { type: 'string' },
      'bootstrap-secret': { type: 'string' },
      'root-password': { type: 'string' },
      'recovery-out': { type: 'string' },
      'allow-stdout-recovery-key': { type: 'boolean', default: false },
      sysroot: { type: 'string' },
      slug: { type: 'string' },
    },
    strict: true,
    allowPositionals: false,
  });

  const port = values.port || process.env.OS_PORT || '8787';
  if (!/^\d+$/.test(port)) throw new Error('Invalid local port');
  const origin = `http://127.0.0.1:${port}`; // Deliberately local-only; never seed a remote account.

  let resolvedDevDir = null;
  try { resolvedDevDir = devDir(); } catch {}
  const devVarsText = (resolvedDevDir && await readFile(join(resolvedDevDir, '.dev.vars'), 'utf8').catch(() => ''))
    || await readFile('.dev.vars', 'utf8').catch(() => '');
  const localPasswordText = (resolvedDevDir && await readFile(join(resolvedDevDir, 'local-password'), 'utf8').catch(() => ''))
    || await readFile('.local-password', 'utf8').catch(() => '');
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
    recoveryOut: values['recovery-out'] || process.env.OS_RECOVERY_OUT || '',
    allowStdoutRecoveryKey: Boolean(values['allow-stdout-recovery-key']),
  });

  const cookie = auth.response.headers.getSetCookie().map(set => set.split(';')[0]).find(set => set.startsWith('os_session='));
  if (!cookie) throw new Error('Local login failed: missing os_session cookie');
  const baseHeaders = { Origin: origin, Cookie: cookie };
  const { sysrootId, claimGeneration } = await resolveSeedSysroot({
    origin,
    headers: baseHeaders,
    requestedSysroot: values.sysroot || process.env.OS_SYSROOT || '',
    slug: values.slug || 'seed',
  });
  console.log(`Seeding cloudfs claim ${sysrootId} (generation ${claimGeneration})...`);
  const headers = {
    ...baseHeaders,
    'X-OS-Sysroot': sysrootId,
    'X-OS-Sysroot-Generation': String(claimGeneration),
  };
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
  try {
    await main();
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  }
}
