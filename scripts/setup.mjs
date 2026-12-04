import { randomBytes } from 'node:crypto';
import { writeFile, access, readFile } from 'node:fs/promises';

let bootstrapSecret = null;
try {
  await access('.dev.vars');
  const existing = await readFile('.dev.vars', 'utf8');
  bootstrapSecret = existing.match(/^ADMIN_PASSWORD=(.+)$/m)?.[1]?.trim() || null;
  console.log('.dev.vars already exists; keeping the deployment bootstrap secret configuration.');
} catch {
  bootstrapSecret = randomBytes(18).toString('base64url');
  const sessionSecret = randomBytes(32).toString('hex');
  const fakeSaltSecret = randomBytes(32).toString('hex');
  await writeFile(
    '.dev.vars',
    `ADMIN_PASSWORD=${bootstrapSecret}\nSESSION_SECRET=${sessionSecret}\nFAKE_SALT_SECRET=${fakeSaltSecret}\n`,
    { mode: 0o600, flag: 'wx' },
  );
  console.log('Deployment bootstrap secret written to .dev.vars (gitignored). Used once to authorize /api/cloud-auth/bootstrap-root.');
}

try {
  await access('.local-password');
  const existingRootPw = (await readFile('.local-password', 'utf8')).trim();
  if (bootstrapSecret && existingRootPw === bootstrapSecret) {
    console.warn('Warning: .local-password matches ADMIN_PASSWORD in .dev.vars. Replace .local-password with an independent root passphrase before bootstrapping.');
  } else {
    console.log('.local-password already exists; keeping independent root passphrase.');
  }
} catch {
  // Codex B2: Root passphrase MUST be independent of the one-time deployment bootstrap secret.
  let rootPassword = randomBytes(24).toString('base64url');
  while (rootPassword === bootstrapSecret) {
    rootPassword = randomBytes(24).toString('base64url');
  }
  await writeFile('.local-password', rootPassword + '\n', { mode: 0o600, flag: 'wx' });
  console.log('Independent root passphrase written to .local-password (0600, gitignored). Distinct from .dev.vars ADMIN_PASSWORD.');
}
