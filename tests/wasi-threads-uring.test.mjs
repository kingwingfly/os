import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Worker } from 'node:worker_threads';
import { Shares, Bytes, threadLockKey, lockKeyPid } from '../web/wasi/shared.js';
import {
  URING_HEADER_MAGIC, URING_HEADER_VERSION, URING_HEADER_SIZE, URING_SQE_SIZE, URING_CQE_SIZE,
  OFF_SQ_HEAD, OFF_SQ_TAIL, OFF_CQ_HEAD, OFF_CQ_TAIL, OP,
  loadU32, storeU32, writeUringHeader, readUringHeader,
  encodeUringSqe, decodeUringSqe, encodeUringCqe, decodeUringCqe,
  bytesToBase64, base64ToBytes,
  sabFutexWait, sabFutexWake,
} from '../web/wasi/uring-threads.mjs';
import {
  CONTROL_WORDS, WORD_EXEC_FLAGS, WORD_SCHED_GEN, WORD_WAKE_SEQ, EXEC_FREEZE_REQ,
} from '../web/wasi/signals.mjs';

test('threadLockKey encodes unique per-thread keys and lockKeyPid recovers owning TGID', () => {
  assert.equal(threadLockKey(42, 42), 42);
  assert.equal(threadLockKey(42), 42);
  const k1 = threadLockKey(42, 43);
  const k2 = threadLockKey(42, 44);
  const kOther = threadLockKey(43, 43);
  assert.notEqual(k1, 42);
  assert.notEqual(k1, k2);
  assert.notEqual(k1, kOther);
  assert.equal(lockKeyPid(42), 42);
  assert.equal(lockKeyPid(k1), 42);
  assert.equal(lockKeyPid(k2), 42);
  assert.equal(lockKeyPid(kOther), 43);
});

test('Shares & Bytes releaseThread frees only the exiting thread lock while release(pid) cleans all sibling locks', () => {
  const shares = new Shares();
  const slotA = shares.claim(10, 2, 0);
  const slotB = shares.claim(10, 1, 0);
  assert.ok(slotA >= 0 && slotB >= 0);

  // Worker tid=11 locks slotA; worker tid=12 locks slotB.
  shares.lock(slotA, threadLockKey(10, 11));
  shares.lock(slotB, threadLockKey(10, 12));

  // Single-thread exit of tid=11 releases slotA lock WITHOUT dropping TGID 10's fd refs or tid=12's lock.
  shares.releaseThread(10, 11);
  shares.lock(slotA, threadLockKey(10, 10)); // must succeed immediately without blocking
  shares.unlock(slotA);
  // Process-wide release(10) recovers tid=12's abandoned lock on slotB AND closes refs.
  const closed = shares.release(10);
  assert.equal(closed.length, 2);

  // Bytes: verify releaseThread + release(pid).
  const bytes = Bytes.create(4096, 1024);
  bytes.lock(threadLockKey(20, 21));
  bytes.releaseThread(20, 21);
  bytes.lock(threadLockKey(20, 22));
  bytes.release(20);
  bytes.lock(30); // must acquire immediately after TGID 20 released
  bytes.unlock();
});

test('binary io_uring header, SQE (64B), and CQE (16B) round-trip cleanly in SharedArrayBuffer', () => {
  const sab = new SharedArrayBuffer(4096);
  const ringAddr = 64; // 64-byte aligned
  writeUringHeader(sab, ringAddr, 8, 16, 0);
  const hdr = readUringHeader(sab, ringAddr);
  assert.equal(hdr.magic, URING_HEADER_MAGIC);
  assert.equal(hdr.version, URING_HEADER_VERSION);
  assert.equal(hdr.sq_entries, 8);
  assert.equal(hdr.cq_entries, 16);
  assert.equal(hdr.sq_mask, 7);
  assert.equal(hdr.cq_mask, 15);
  assert.equal(hdr.sq_ring_off, URING_HEADER_SIZE);
  assert.equal(hdr.cq_ring_off, URING_HEADER_SIZE + 8 * URING_SQE_SIZE);

  const sqeOff = ringAddr + hdr.sq_ring_off;
  encodeUringSqe(sab, sqeOff, {
    opcode: OP.WRITE,
    flags: 1,
    fd: 3,
    offset: 128,
    addr: 1024,
    len: 64,
    op_flags: 0,
    user_data: 0x12345678n,
  });
  storeU32(sab, ringAddr + OFF_SQ_TAIL, 1);
  assert.equal(loadU32(sab, ringAddr + OFF_SQ_TAIL), 1);

  const decodedSqe = decodeUringSqe(sab, sqeOff);
  assert.equal(decodedSqe.opcode, OP.WRITE);
  assert.equal(decodedSqe.flags, 1);
  assert.equal(decodedSqe.fd, 3);
  assert.equal(decodedSqe.offset, 128);
  assert.equal(decodedSqe.addr, 1024);
  assert.equal(decodedSqe.len, 64);
  assert.equal(decodedSqe.user_data, 0x12345678);

  const cqeOff = ringAddr + hdr.cq_ring_off;
  encodeUringCqe(sab, cqeOff, { user_data: 0x12345678n, result: 64, flags: 0 });
  storeU32(sab, ringAddr + OFF_CQ_TAIL, 1);
  const decodedCqe = decodeUringCqe(sab, cqeOff);
  assert.equal(decodedCqe.user_data, 0x12345678n);
  assert.equal(decodedCqe.result, 64);
  assert.equal(decodedCqe.flags, 0);
  assert.equal(loadU32(sab, ringAddr + OFF_SQ_HEAD), 0);
  assert.equal(loadU32(sab, ringAddr + OFF_CQ_HEAD), 0);
  assert.equal(URING_CQE_SIZE, 16);
});

test('sabFutexWait validates alignment, value mismatch, timeout, freeze interrupt, and real multi-worker wake', async () => {
  const sab = new SharedArrayBuffer(4096);
  const i32 = new Int32Array(sab);
  assert.equal(sabFutexWait(sab, 2, 0, 10), 'inval');
  Atomics.store(i32, 0, 7);
  assert.equal(sabFutexWait(sab, 0, 5, 10), 'again');
  assert.equal(sabFutexWait(sab, 0, 7, 15), 'timed-out');

  // Verify chunked onTick interrupts parked futex cleanly when cgroup.freeze is raised.
  const control = new Int32Array(new SharedArrayBuffer(CONTROL_WORDS * 4));
  let ticks = 0;
  assert.throws(() => {
    sabFutexWait(sab, 0, 7, 5000, () => {
      ticks++;
      if (ticks === 2) {
        Atomics.store(control, WORD_SCHED_GEN, 1);
        Atomics.or(control, WORD_EXEC_FLAGS, EXEC_FREEZE_REQ);
        Atomics.add(control, WORD_WAKE_SEQ, 1);
        throw new Error('FROZEN_INTERRUPT');
      }
    }, 5);
  }, /FROZEN_INTERRUPT/);
  assert.equal(ticks, 2);

  // Real cross-worker SharedArrayBuffer atomic increment + sabFutexWake barrier (4 worker threads).
  const N = 4;
  const ITERS = 1000;
  Atomics.store(i32, 4, 0); // counter at byte 16
  Atomics.store(i32, 5, 0); // done count at byte 20

  const workerCode = `
    import { workerData, parentPort } from 'node:worker_threads';
    const { sab, iters } = workerData;
    const i32 = new Int32Array(sab);
    for (let i = 0; i < iters; i++) Atomics.add(i32, 4, 1);
    Atomics.add(i32, 5, 1);
    Atomics.notify(i32, 5, 1);
    parentPort.postMessage('done');
  `;
  const workers = [];
  for (let i = 0; i < N; i++) {
    workers.push(new Worker(workerCode, { eval: true, workerData: { sab, iters: ITERS } }));
  }

  // Wait using sabFutexWait until all N workers finish.
  let done;
  while ((done = Atomics.load(i32, 5)) < N) {
    const res = sabFutexWait(sab, 20, done, 5000, null, 20);
    assert.notEqual(res, 'timed-out', 'worker barrier must not time out');
  }
  await Promise.all(workers.map(w => new Promise((res, rej) => {
    w.once('exit', code => (code === 0 ? res() : rej(new Error(`worker exit ${code}`))));
    w.once('error', rej);
  })));
  assert.equal(Atomics.load(i32, 4), N * ITERS);
  assert.equal(sabFutexWake(sab, 20, 1), 0);
});

test('lossless 64-bit SQE/CQE tags above 2^53 and base64 payload roundtrip', () => {
  const sab = new SharedArrayBuffer(4096);
  const tagA = (1n << 53n);
  const tagB = (1n << 53n) + 1n;
  encodeUringSqe(sab, 64, { opcode: OP.READ, fd: 4, offset: 0xffffffffffffffffn, addr: 2048, len: 16, user_data: tagA });
  encodeUringSqe(sab, 128, { opcode: OP.READ, fd: 4, offset: 4096n, addr: 2064, len: 16, user_data: tagB });
  const decA = decodeUringSqe(sab, 64);
  const decB = decodeUringSqe(sab, 128);
  assert.equal(decA.user_data_big, tagA);
  assert.equal(decB.user_data_big, tagB);
  assert.notEqual(decA.user_data_lo, decB.user_data_lo);
  assert.equal(decA.offsetBig, 0xffffffffffffffffn);
  assert.equal(decA.offset_lo, 0xffffffff);
  assert.equal(decA.offset_hi, 0xffffffff);

  encodeUringCqe(sab, 256, { user_data_lo: decA.user_data_lo, user_data_hi: decA.user_data_hi, result: 16, flags: 0 });
  encodeUringCqe(sab, 272, { user_data_lo: decB.user_data_lo, user_data_hi: decB.user_data_hi, result: 16, flags: 0 });
  assert.equal(decodeUringCqe(sab, 256).user_data, tagA);
  assert.equal(decodeUringCqe(sab, 272).user_data, tagB);

  const sample = new Uint8Array(65537);
  for (let i = 0; i < sample.length; i++) sample[i] = (i * 131 + 7) & 0xff;
  const round = base64ToBytes(bytesToBase64(sample));
  assert.deepEqual(round, sample);
});

test('browser thread loader/transform allowlist, freeze ack, and worker runtime invariants', () => {
  const loaderSrc = readFileSync(new URL('../web/kernel/loader.js', import.meta.url), 'utf8');
  const transformSrc = readFileSync(new URL('../web/kernel/transform.js', import.meta.url), 'utf8');
  const execSrc = readFileSync(new URL('../web/wasi/exec.mjs', import.meta.url), 'utf8');
  const processSrc = readFileSync(new URL('../web/wasi/process.js', import.meta.url), 'utf8');

  assert.match(loaderSrc, /entry\.module === 'wasi' && entry\.name === 'thread-spawn'/);
  assert.match(transformSrc, /entry\.module === 'wasi' && entry\.name === 'thread-spawn'/);
  assert.doesNotMatch(execSrc, /ack_cgroup_freeze/);
  assert.match(execSrc, /kernelCall\('ack_freeze'/);
  assert.doesNotMatch(processSrc, /signals\.mask\(\)/);
  assert.match(processSrc, /initialMask:\s*signals\.mask\b/);
  assert.match(processSrc, /futex_requeue:[\s\S]*?return ERRNO\.EOPNOTSUPP/);
  assert.match(processSrc, /if \(existingWasmMemory\) \{[\s\S]*?linearBytes = existingWasmMemory\.buffer\.byteLength/);
});
