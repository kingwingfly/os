// Shared binary `/dev/io-uring` ring codecs and SharedArrayBuffer futex primitives for
// `web/wasi/process.js` and `web/wasi/exec.mjs` (Phase 2 Priority 3).
//
// Binary layouts match `crates/abi/src/io_uring.rs` byte-for-byte.

export const URING_IOC_SETUP = 0x54570901;
export const URING_IOC_ENTER = 0x54570902;
export const URING_IOC_REGISTER_FILES = 0x54570903;
export const URING_IOC_UNREGISTER_FILES = 0x54570904;
export const URING_IOC_REGISTER_EVENTFD = 0x54570905;
export const URING_IOC_UNREGISTER_EVENTFD = 0x54570906;
export const URING_IOC_PARAMS = 0x54570907;

export const URING_HEADER_MAGIC = 0x55524947;
export const URING_HEADER_VERSION = 1;
export const URING_HEADER_SIZE = 64;
export const URING_SQE_SIZE = 64;
export const URING_CQE_SIZE = 16;
export const URING_MAX_SQ_ENTRIES = 256;
export const URING_MAX_CQ_ENTRIES = 512;
export const MAX_RING_RW_BYTES = 1024 * 1024;
export const MAX_BROWSER_RING_RW_BYTES = 256 * 1024;
export const MAX_BROWSER_BATCH_WRITE_BYTES = 512 * 1024;

export const IOSQE_FIXED_FILE = 1 << 0;
export const IOSQE_VALID_FLAGS = IOSQE_FIXED_FILE;
export const IORING_ENTER_GETEVENTS = 1 << 0;
export const IORING_ENTER_SQ_WAKEUP = 1 << 1;
export const IORING_ENTER_VALID_FLAGS = IORING_ENTER_GETEVENTS | IORING_ENTER_SQ_WAKEUP;

export const OFF_SQ_HEAD = 8;
export const OFF_SQ_TAIL = 12;
export const OFF_CQ_HEAD = 16;
export const OFF_CQ_TAIL = 20;
export const OFF_DROPPED = 44;
export const OFF_CQ_OVERFLOW = 48;

export const OP = Object.freeze({
  NOP: 0,
  READ: 1,
  WRITE: 2,
  READV: 3,
  WRITEV: 4,
  FSYNC: 5,
  POLL_ADD: 6,
  POLL_REMOVE: 7,
  TIMEOUT: 8,
  TIMEOUT_REMOVE: 9,
  ASYNC_CANCEL: 10,
  SEND: 11,
  RECV: 12,
  ACCEPT: 13,
});

export function isSharedMemoryBuffer(buf) {
  return typeof SharedArrayBuffer === 'function' && buf instanceof SharedArrayBuffer;
}

export function loadU32(buffer, byteOffset) {
  if (isSharedMemoryBuffer(buffer) && (byteOffset & 3) === 0) {
    return Atomics.load(new Int32Array(buffer, byteOffset, 1), 0) >>> 0;
  }
  return new DataView(buffer).getUint32(byteOffset, true);
}

export function storeU32(buffer, byteOffset, value) {
  const v = value | 0;
  if (isSharedMemoryBuffer(buffer) && (byteOffset & 3) === 0) {
    Atomics.store(new Int32Array(buffer, byteOffset, 1), 0, v);
    return;
  }
  new DataView(buffer).setUint32(byteOffset, value >>> 0, true);
}

/**
 * Initialize a 64-byte `IoUringHeader` at `ringAddr` inside `buffer` (`ArrayBuffer` or `SharedArrayBuffer`).
 */
export function writeUringHeader(buffer, ringAddr, sqEntries, cqEntries, flags = 0) {
  const sqRingOff = URING_HEADER_SIZE;
  const cqRingOff = sqRingOff + sqEntries * URING_SQE_SIZE;
  const words = [
    URING_HEADER_MAGIC,
    URING_HEADER_VERSION,
    0, // sq_head
    0, // sq_tail
    0, // cq_head
    0, // cq_tail
    (sqEntries - 1) >>> 0, // sq_mask
    (cqEntries - 1) >>> 0, // cq_mask
    sqEntries >>> 0,
    cqEntries >>> 0,
    flags >>> 0,
    0, // dropped
    0, // cq_overflow
    sqRingOff >>> 0,
    cqRingOff >>> 0,
    0, // reserved
  ];
  for (let i = 0; i < words.length; i++) {
    storeU32(buffer, ringAddr + i * 4, words[i]);
  }
}

export function readUringHeader(buffer, ringAddr) {
  const r = idx => loadU32(buffer, ringAddr + idx * 4);
  return {
    magic: r(0),
    version: r(1),
    sq_head: r(2),
    sq_tail: r(3),
    cq_head: r(4),
    cq_tail: r(5),
    sq_mask: r(6),
    cq_mask: r(7),
    sq_entries: r(8),
    cq_entries: r(9),
    flags: r(10),
    dropped: r(11),
    cq_overflow: r(12),
    sq_ring_off: r(13),
    cq_ring_off: r(14),
    reserved: r(15),
  };
}

export function bytesToBase64(bytes) {
  if (!bytes || bytes.length === 0) return '';
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  if (!b64) return new Uint8Array(0);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function decodeUringSqe(buffer, byteOffset) {
  const view = new DataView(buffer, byteOffset, URING_SQE_SIZE);
  const reserved = new Array(20);
  for (let i = 0; i < 20; i++) reserved[i] = view.getUint8(44 + i);
  const offset_lo = view.getUint32(8, true);
  const offset_hi = view.getUint32(12, true);
  const addr_lo = view.getUint32(16, true);
  const addr_hi = view.getUint32(20, true);
  const user_data_lo = view.getUint32(32, true);
  const user_data_hi = view.getUint32(36, true);
  const offsetBig = BigInt(offset_lo) | (BigInt(offset_hi) << 32n);
  const addrBig = BigInt(addr_lo) | (BigInt(addr_hi) << 32n);
  const user_data_big = BigInt(user_data_lo) | (BigInt(user_data_hi) << 32n);
  return {
    opcode: view.getUint8(0),
    flags: view.getUint8(1),
    ioprio: view.getUint16(2, true),
    fd: view.getInt32(4, true),
    offset: Number(offsetBig),
    offsetBig,
    offset_lo,
    offset_hi,
    addr: Number(addrBig),
    addrBig,
    addr_lo,
    addr_hi,
    len: view.getUint32(24, true),
    op_flags: view.getUint32(28, true),
    user_data: Number(user_data_big),
    user_data_big,
    user_data_lo,
    user_data_hi,
    buf_index: view.getUint16(40, true),
    personality: view.getUint16(42, true),
    reserved,
  };
}

export function encodeUringSqe(buffer, byteOffset, sqe) {
  const view = new DataView(buffer, byteOffset, URING_SQE_SIZE);
  view.setUint8(0, (sqe.opcode ?? 0) & 0xff);
  view.setUint8(1, (sqe.flags ?? 0) & 0xff);
  view.setUint16(2, (sqe.ioprio ?? 0) & 0xffff, true);
  view.setInt32(4, (sqe.fd ?? -1) | 0, true);
  view.setBigUint64(8, BigInt(sqe.offset ?? 0), true);
  view.setBigUint64(16, BigInt(sqe.addr ?? 0), true);
  view.setUint32(24, (sqe.len ?? 0) >>> 0, true);
  view.setUint32(28, (sqe.op_flags ?? 0) >>> 0, true);
  view.setBigUint64(32, BigInt(sqe.user_data ?? 0), true);
  view.setUint16(40, (sqe.buf_index ?? 0) & 0xffff, true);
  view.setUint16(42, (sqe.personality ?? 0) & 0xffff, true);
  for (let i = 0; i < 20; i++) view.setUint8(44 + i, sqe.reserved?.[i] ?? 0);
}

export function encodeUringCqe(buffer, byteOffset, cqe) {
  const view = new DataView(buffer, byteOffset, URING_CQE_SIZE);
  if (cqe.user_data_lo !== undefined || cqe.user_data_hi !== undefined) {
    view.setUint32(0, (cqe.user_data_lo ?? 0) >>> 0, true);
    view.setUint32(4, (cqe.user_data_hi ?? 0) >>> 0, true);
  } else {
    view.setBigUint64(0, BigInt(cqe.user_data ?? 0), true);
  }
  view.setInt32(8, (cqe.result ?? 0) | 0, true);
  view.setUint32(12, (cqe.flags ?? 0) >>> 0, true);
}

export function decodeUringCqe(buffer, byteOffset) {
  const view = new DataView(buffer, byteOffset, URING_CQE_SIZE);
  return {
    user_data: view.getBigUint64(0, true),
    result: view.getInt32(8, true),
    flags: view.getUint32(12, true),
  };
}

/**
 * SharedArrayBuffer-backed futex wait honoring chunked `onTick()` checks (for `cgroup.freeze`,
 * `SIGKILL`, and POSIX signal delivery without ever deadlocking a parked Worker).
 *
 * Returns `'ok'`, `'again'` (value mismatch), `'timed-out'`, `'inval'` (misaligned/OOB), or
 * propagates any exception thrown by `onTick()`.
 */
export function sabFutexWait(buffer, addr, expected, timeoutMs, onTick, sliceMs = 15, wait = Atomics.wait) {
  const a = addr >>> 0;
  if ((a & 3) !== 0 || a + 4 > buffer.byteLength) return 'inval';
  const exp = expected | 0;
  if (!isSharedMemoryBuffer(buffer) || typeof Atomics.wait !== 'function') {
    const cur = new DataView(buffer).getInt32(a, true);
    if (cur !== exp) return 'again';
    return timeoutMs != null && timeoutMs >= 0 ? 'timed-out' : 'again';
  }
  const i32 = new Int32Array(buffer);
  const idx = a >>> 2;
  const deadline = timeoutMs != null && timeoutMs >= 0 ? performance.now() + timeoutMs : null;
  for (;;) {
    onTick?.();
    let waitMs = sliceMs;
    if (deadline != null) {
      const rem = deadline - performance.now();
      if (rem <= 0) return 'timed-out';
      waitMs = Math.min(waitMs, rem);
    }
    const res = wait(i32, idx, exp, waitMs);
    if (res === 'not-equal') return 'again';
    if (res === 'ok') return 'ok';
    // Chunk slice timed out: re-check signals/freeze and overall deadline.
    if (deadline != null && performance.now() >= deadline) {
      onTick?.();
      return 'timed-out';
    }
  }
}

export function sabFutexWake(buffer, addr, maxWake) {
  const a = addr >>> 0;
  if ((a & 3) !== 0 || a + 4 > buffer.byteLength) return -1;
  if (!isSharedMemoryBuffer(buffer) || typeof Atomics.notify !== 'function') return 0;
  const i32 = new Int32Array(buffer);
  const count = maxWake >>> 0;
  return Atomics.notify(i32, a >>> 2, count === 0xffffffff ? Infinity : count);
}
