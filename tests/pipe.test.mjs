import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Pipe, pipeBuffer, PAGE } from '../web/wasi/pipe.js';

test('nonblocking pipe writes preserve PIPE_BUF atomicity and report partial larger writes', () => {
  const pipe = new Pipe(pipeBuffer()); pipe.hold(PAGE, 'r'); pipe.hold(PAGE, 'w');
  const input = new Uint8Array(65536).fill(7);
  assert.equal(pipe.tryWrite(input).written, input.length);
  assert.equal(pipe.tryWrite(Uint8Array.of(9)).written, 0);
  pipe.read(1000);
  assert.equal(pipe.tryWrite(new Uint8Array(4096)).written, 0);
  assert.equal(pipe.tryWrite(new Uint8Array(4097)).written, 1000);
  assert.equal(pipe.queued, 65536);
  pipe.release(PAGE);
  assert.equal(pipe.tryWrite(Uint8Array.of(9)).broken, true);
  assert.deepEqual(pipe.tryWrite(new Uint8Array()), { written: 0, broken: false });
});

test('nonblocking reads distinguish would-block from EOF and retain canonical line boundaries', () => {
  const pipe = new Pipe(pipeBuffer()); pipe.hold(PAGE, 'r'); pipe.hold(PAGE, 'w');
  assert.equal(pipe.read(100, undefined, true, true), null);
  pipe.tryWrite(new TextEncoder().encode('one\ntwo\n'));
  assert.equal(new TextDecoder().decode(pipe.read(100, undefined, true, true)), 'one\n');
  assert.equal(new TextDecoder().decode(pipe.read(100, undefined, true, true)), 'two\n');
  pipe.endOfFile(); assert.equal(pipe.read(100, undefined, true, true).length, 0);
  assert.equal(pipe.read(100, undefined, true, true), null);
  pipe.release(PAGE); assert.equal(pipe.read(100, undefined, true, true).length, 0);
});

test('blocking pipe wait hook runs only when actually waiting, never on ready reads or writes', () => {
  const pipe = new Pipe(pipeBuffer()); pipe.hold(PAGE, 'r'); pipe.hold(PAGE, 'w');
  let waits = 0;
  const countWait = (...args) => { waits++; return Atomics.wait(...args); };

  const payload = new TextEncoder().encode('alpha\nbeta\n');
  assert.deepEqual(pipe.write(payload, () => {}, countWait), { written: payload.length, broken: false });
  assert.equal(new TextDecoder().decode(pipe.read(64, () => {}, true, false, countWait)), 'alpha\n');
  assert.equal(new TextDecoder().decode(pipe.read(64, () => {}, true, false, countWait)), 'beta\n');
  assert.equal(waits, 0, 'ready pipe write/read must not invoke blocked wait hook');

  // Empty pipe read enters the wait hook exactly when blocked (interrupt via closeWriter on first wait).
  let blockedWaits = 0;
  const out = pipe.read(64, () => {}, false, false, () => {
    blockedWaits++;
    pipe.closeWriter();
    return 'ok';
  });
  assert.equal(out.length, 0);
  assert.equal(blockedWaits, 1, 'empty pipe read must invoke wait hook when blocking');
});
