// Phase 0 gate: binaryen asyncify-at-load transforms an uninstrumented WAT module and the Rust
// WASIX runtime forks it; when WASIX_DASH is set, it also runs and forks a prebuilt WASIX dash.
import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';

test('asyncify-at-load forks an uninstrumented module', () => {
  const result = spawnSync(process.execPath, ['scripts/wasix-phase0.mjs'], {
    cwd: new URL('..', import.meta.url),
    encoding: 'utf8',
    env: { ...process.env, WASIX_WAT: 'tests/fixtures/wasix-fork.wat', WASIX_DASH: '' },
  });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /child/);
  assert.match(result.stdout, /parent/);
  assert.match(result.stdout, /\[2 exit 0\]/);
  assert.match(result.stdout, /\[1 exit 0\]/);
});

const dash = process.env.WASIX_DASH;

test('the Rust WASIX runtime forks dash', { skip: dash ? false : 'set WASIX_DASH to a WASIX dash binary' }, () => {
  const result = spawnSync(
    process.execPath,
    ['scripts/wasix-phase0.mjs', 'dash', '-c', 'echo one; (echo two); echo three'],
    { cwd: new URL('..', import.meta.url), encoding: 'utf8', env: process.env },
  );
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /one/);
  assert.match(result.stdout, /two/);
  assert.match(result.stdout, /three/);
  assert.match(result.stdout, /\[2 exit 0\]/);
  assert.match(result.stdout, /\[1 exit 0\]/);
});
