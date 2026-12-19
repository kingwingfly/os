import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

export const CLIENT_KERNEL_FILES = [
  'web/kernel/client.js',
  'web/kernel/client/lifecycle.js',
  'web/kernel/client/soft-reboot.js',
  'web/kernel/client/boot.js',
  'web/kernel/client/gui-session.js',
  'web/kernel/client/portal-mint.js',
  'web/kernel/client/rpc-dispatch.js',
];

export async function readClientKernelSource(rootDir) {
  const parts = await Promise.all(
    CLIENT_KERNEL_FILES.map(rel => readFile(join(rootDir, rel), 'utf8')),
  );
  return parts.join('\n');
}

export function readClientKernelSourceSync(rootDir) {
  return CLIENT_KERNEL_FILES.map(rel => readFileSync(join(rootDir, rel), 'utf8')).join('\n');
}
