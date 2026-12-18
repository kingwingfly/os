import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  Signals, bit, CONTROL_WORDS,
  WORD_EXEC_FLAGS, WORD_SCHED_GEN, WORD_WAKE_SEQ, WORD_FREEZE_ACK_GEN, WORD_THREAD_STATE,
  EXEC_THROTTLED, EXEC_FREEZE_REQ, EXEC_KILLED,
} from '../web/wasi/signals.mjs';
import { Pipe, pipeBuffer } from '../web/wasi/pipe.js';
const fresh = state => new Signals(new Int32Array(new SharedArrayBuffer(4 * CONTROL_WORDS)), state);

test('standard signals coalesce while blocked and uncatchable signals remain unblocked', () => {
  const signals = fresh();
  signals.mask = bit(10) | bit(9) | bit(19);
  signals.queue(10); signals.queue(10);
  assert.equal(signals.take(), null);
  signals.queue(9);
  assert.equal(signals.take().n, 9);
  signals.mask = 0;
  assert.equal(signals.take().n, 10);
  assert.equal(signals.take(), null);
  assert.equal(signals.action(9, 1, 0, 0), -28);
  assert.equal(signals.action(19, 2, 0, 0), -28);
});

test('fork copies dispositions and mask but not pending signals; exec retains ignored dispositions', () => {
  const parent = fresh(); parent.callback = 'handler';
  parent.action(10, 2, bit(12), 0); parent.action(15, 1, 0, 0);
  parent.mask = bit(10); parent.queue(10);
  const child = fresh(parent.snapshot());
  assert.equal(child.mask, bit(10));
  assert.equal(child.take(), null);
  child.action(10, 0, 0, 0);
  assert.equal(parent.action(10, -1), 2);
  child.exec();
  assert.equal(child.callback, null);
  assert.equal(child.action(10, -1), 0);
  assert.equal(child.action(15, -1), 1);
  assert.equal(child.mask, bit(10));
});

test('ignoring a pending signal discards it without discarding other pending signals', () => {
  const signals = fresh(); signals.queue(10); signals.queue(12);
  signals.action(10, 1, 0, 0);
  assert.equal(signals.take().n, 12);
  assert.equal(signals.take(), null);
  assert.equal(signals.queue(32), 28);
  assert.equal(signals.action(0, 2, 0, 0), -28);
});

test('sigpending reports only blocked signals without consuming queued delivery', () => {
  const signals = fresh();
  signals.mask = bit(10);
  signals.queue(10); signals.queue(17);
  // SIGCHLD can arrive as wait returns. It must not appear as a blocked signal.
  assert.equal(signals.pending, bit(10));
  signals.mask = bit(17);
  assert.equal(signals.pending, bit(17));
  signals.mask = 0;
  assert.equal(signals.pending, 0);
  assert.equal(signals.take().n, 10);
  assert.equal(signals.take().n, 17);
  assert.equal(signals.take(), null);
});

test('an interrupted pipe write reports bytes already transferred without duplicating them', () => {
  const pipe = new Pipe(pipeBuffer(64));
  const data = Uint8Array.from({ length: 8192 }, (_, index) => index % 251);
  const result = pipe.write(data, () => false);
  assert.deepEqual(result, { written: 64, broken: false });
  assert.deepEqual(pipe.read(64), data.slice(0, 64));
  pipe.closeReader();
  assert.deepEqual(pipe.write(data), { written: 0, broken: true });
});

test('cgroup v2 execution gate words coexist cleanly with signal control words 0..4', () => {
  assert.equal(CONTROL_WORDS, 12);
  const words = new Int32Array(new SharedArrayBuffer(4 * CONTROL_WORDS));
  const signals = new Signals(words);
  signals.queue(15);
  Atomics.store(words, WORD_SCHED_GEN, 7);
  Atomics.or(words, WORD_EXEC_FLAGS, EXEC_FREEZE_REQ | EXEC_THROTTLED);
  Atomics.store(words, WORD_FREEZE_ACK_GEN, 7);
  Atomics.store(words, WORD_THREAD_STATE, 1);
  Atomics.add(words, WORD_WAKE_SEQ, 1);
  assert.equal(signals.take().n, 15);
  assert.equal(Atomics.load(words, WORD_EXEC_FLAGS), EXEC_FREEZE_REQ | EXEC_THROTTLED);
  assert.equal(Atomics.load(words, WORD_SCHED_GEN), 7);
  assert.equal(Atomics.load(words, WORD_FREEZE_ACK_GEN), 7);
  assert.equal(Atomics.load(words, WORD_THREAD_STATE), 1);
  assert.equal(Atomics.load(words, WORD_WAKE_SEQ), 1);
  assert.equal(EXEC_KILLED, 4);
});
