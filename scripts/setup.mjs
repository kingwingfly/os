import { randomBytes } from 'node:crypto';
import { writeFile, access } from 'node:fs/promises';
try { await access('.dev.vars'); console.log('.dev.vars already exists; keeping the bootstrap root secret configuration.'); }
catch {
  const password = randomBytes(18).toString('base64url');
  const sessionSecret = randomBytes(32).toString('hex');
  const fakeSaltSecret = randomBytes(32).toString('hex');
  await writeFile(
    '.dev.vars',
    `ADMIN_PASSWORD=${password}\nSESSION_SECRET=${sessionSecret}\nFAKE_SALT_SECRET=${fakeSaltSecret}\n`,
    { mode: 0o600, flag: 'wx' },
  );
  await writeFile('.local-password', password + '\n', { mode: 0o600, flag: 'wx' });
  console.log('One-time root bootstrap secret written to .local-password (gitignored). Used once by /api/cloud-auth/bootstrap-root to enroll root PQC keys.');
}
