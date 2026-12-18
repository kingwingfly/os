// Ephemeral, isolated WASI sandbox Worker for kubelet task execution (Phase 9.1b #84).
//
// Runs identically in a browser dedicated Web Worker (`self`) OR Node `worker_threads`
// (`parentPort`). Holds ZERO credentials, ZERO cookies, ZERO network handles, and ZERO access to
// the host OS kernel. All filesystem, device, and `/proc` syscalls traverse a `SharedArrayBuffer`
// doorbell into the parent `SandboxKernel` (`crates/client-kernel/src/sandbox.rs`).
//
// Preemption on cancellation, timeout, or self-fencing is enforced by the parent calling
// `worker.terminate()`, which immediately aborts even infinite-loop Wasm code.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const WASI_ESUCCESS = 0;
const WASI_EBADF = 8;
const WASI_EFAULT = 21;
const WASI_EINVAL = 28;
const WASI_EIO = 29;
const WASI_ENOMEM = 48;
const WASI_ENOSYS = 52;
const WASI_ENOTSUP = 58;
const WASI_ERANGE = 68;
const WASI_ENOTCAPABLE = 76;

const RIGHT_FD_DATASYNC = 1n << 0n;
const RIGHT_FD_READ = 1n << 1n;
const RIGHT_FD_SEEK = 1n << 2n;
const RIGHT_FD_FDSTAT_SET_FLAGS = 1n << 3n;
const RIGHT_FD_SYNC = 1n << 4n;
const RIGHT_FD_TELL = 1n << 5n;
const RIGHT_FD_WRITE = 1n << 6n;
const RIGHT_FD_ADVISE = 1n << 7n;
const RIGHT_FD_ALLOCATE = 1n << 8n;
const RIGHT_PATH_CREATE_DIRECTORY = 1n << 9n;
const RIGHT_PATH_CREATE_FILE = 1n << 10n;
const RIGHT_PATH_LINK_SOURCE = 1n << 11n;
const RIGHT_PATH_LINK_TARGET = 1n << 12n;
const RIGHT_PATH_OPEN = 1n << 13n;
const RIGHT_FD_READDIR = 1n << 14n;
const RIGHT_PATH_READLINK = 1n << 15n;
const RIGHT_PATH_RENAME_SOURCE = 1n << 16n;
const RIGHT_PATH_RENAME_TARGET = 1n << 17n;
const RIGHT_PATH_FILESTAT_GET = 1n << 18n;
const RIGHT_PATH_FILESTAT_SET_SIZE = 1n << 19n;
const RIGHT_PATH_FILESTAT_SET_TIMES = 1n << 20n;
const RIGHT_FD_FILESTAT_GET = 1n << 21n;
const RIGHT_FD_FILESTAT_SET_SIZE = 1n << 22n;
const RIGHT_FD_FILESTAT_SET_TIMES = 1n << 23n;
const RIGHT_PATH_SYMLINK = 1n << 24n;
const RIGHT_PATH_REMOVE_DIRECTORY = 1n << 25n;
const RIGHT_PATH_UNLINK_FILE = 1n << 26n;
const RIGHT_POLL_FD_READWRITE = 1n << 27n;

const ALL_RIGHTS = (1n << 29n) - 1n;
const MAX_IOVS = 1024;
const MAX_POLL_SUBS = 1024;
const sleepFutex = new Int32Array(new SharedArrayBuffer(4));

class WasmReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.pos = 0;
  }

  byte() {
    if (this.pos >= this.bytes.length) throw new WebAssembly.CompileError('Truncated Wasm section');
    return this.bytes[this.pos++];
  }

  uint(bits) {
    let value = 0n;
    for (let shift = 0; shift < bits; shift += 7) {
      const byte = this.byte();
      value |= BigInt(byte & 127) << BigInt(shift);
      if (byte < 128 && value < (1n << BigInt(bits))) return value;
    }
    throw new WebAssembly.CompileError('Invalid Wasm LEB128 integer');
  }

  field() {
    const length = Number(this.uint(32));
    const start = this.pos;
    this.pos += length;
    if (this.pos > this.bytes.length) throw new WebAssembly.CompileError('Truncated Wasm field');
    return this.bytes.subarray(start, this.pos);
  }

  valueType() {
    const type = this.byte();
    if (type === 0x63 || type === 0x64) {
      // A typed reference carries a signed 33-bit heap type.
      for (let i = 0; i < 5; i++) if (this.byte() < 128) return;
      throw new WebAssembly.CompileError('Invalid Wasm heap type');
    }
  }
}

function pushUint(out, value) {
  do {
    const low = Number(value & 127n);
    value >>= 7n;
    out.push(value ? low | 128 : low);
  } while (value);
}

function clampSandboxMemories(bytes, memoryMaxBytes) {
  const maxPages = BigInt(Math.floor(memoryMaxBytes / 65536));
  let totalInitial = 0n;
  let memoryCount = 0;
  const oom = () => Object.assign(new Error(`Sandbox memory exceeds memory.max (${memoryMaxBytes} bytes)`), { errno: 'ENOMEM' });
  if (maxPages < 1n) throw oom();

  function limits(section, memory, out) {
    const flags = section.byte();
    if (flags & ~7) throw new WebAssembly.CompileError('Unsupported Wasm limits flags');
    const bits = flags & 4 ? 64 : 32;
    const initial = section.uint(bits);
    const declaredMax = flags & 1 ? section.uint(bits) : null;
    if (!memory) return;
    if (++memoryCount > 1) throw new WebAssembly.CompileError('Multiple memories are unsupported in sandbox');
    totalInitial += initial;
    if (totalInitial > maxPages) throw oom();
    if ((declaredMax !== null && declaredMax < initial) || ((flags & 2) && declaredMax === null)) {
      throw new WebAssembly.CompileError('Invalid Wasm memory limits');
    }
    if (out) {
      const ceiling = bits === 32 && maxPages > 65536n ? 65536n : maxPages;
      out.push(flags | 1);
      pushUint(out, initial);
      pushUint(out, declaredMax !== null && declaredMax < ceiling ? declaredMax : ceiling);
    }
  }

  const source = new WasmReader(bytes);
  source.pos = 8;
  const parts = [bytes.subarray(0, 8)];
  while (source.pos < bytes.length) {
    const start = source.pos;
    const id = source.byte();
    const section = new WasmReader(source.field());
    if (id === 2) {
      const count = Number(section.uint(32));
      for (let i = 0; i < count; i++) {
        section.field(); // module name
        section.field(); // import name
        switch (section.byte()) {
          case 0: section.uint(32); break; // function type index
          case 1: section.valueType(); limits(section, false); break; // table
          case 2: limits(section, true); break; // memory
          case 3: section.valueType(); section.byte(); break; // global type and mutability
          case 4: section.byte(); section.uint(32); break; // tag attribute and type index
          default: throw new WebAssembly.CompileError('Unsupported Wasm import kind');
        }
      }
    } else if (id === 5) {
      const count = section.uint(32);
      const payload = [];
      pushUint(payload, count);
      for (let i = 0; i < Number(count); i++) limits(section, true, payload);
      const header = [id];
      pushUint(header, BigInt(payload.length));
      parts.push(header, payload);
    }
    if ((id === 2 || id === 5) && section.pos !== section.bytes.length) {
      throw new WebAssembly.CompileError('Unexpected trailing Wasm section data');
    }
    if (id !== 5) parts.push(bytes.subarray(start, source.pos));
  }
  const patched = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    patched.set(part, offset);
    offset += part.length;
  }
  return patched;
}

function writeFilestat(dv, ptr, st) {
  dv.setBigUint64(ptr + 0, BigInt(st.dev ?? 1), true);
  dv.setBigUint64(ptr + 8, BigInt(st.ino ?? 1), true);
  dv.setUint8(ptr + 16, Number(st.filetype ?? 4));
  dv.setBigUint64(ptr + 24, BigInt(st.nlink ?? 1), true);
  dv.setBigUint64(ptr + 32, BigInt(st.size ?? 0), true);
  dv.setBigUint64(ptr + 40, BigInt(st.atim ?? 0), true);
  dv.setBigUint64(ptr + 48, BigInt(st.mtim ?? 0), true);
  dv.setBigUint64(ptr + 56, BigInt(st.ctim ?? 0), true);
}

async function runSandbox(msg, post) {
  const { wasmBytes, argv = [], env = [], memoryMaxBytes: effectiveMemoryMax = 128 * 1024 * 1024, sab } = msg;
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  // Defense in depth: reject ELF or non-Wasm even before compilation.
  if (bytes.byteLength < 8 ||
      (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) ||
      bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) {
    post({ type: 'error', errno: 'ENOEXEC', code: 126, message: 'ENOEXEC: non-Wasm or ELF binary rejected' });
    return;
  }

  const ctrl = new Int32Array(sab, 0, 16);
  const data = new Uint8Array(sab, 64);
  let lastCpuSliceMs = typeof performance !== 'undefined' ? performance.now() : Date.now();
  let reservedSliceUsec = 0;
  let inCpuGate = false;

  function nowMonoMs() {
    return typeof performance !== 'undefined' ? performance.now() : Date.now();
  }

  function callHostRaw(reqObj, binBytes = null) {
    checkMemoryBound();
    const reqJson = encoder.encode(JSON.stringify(reqObj));
    const binLen = binBytes ? binBytes.byteLength : 0;
    if (reqJson.byteLength + binLen > data.byteLength) {
      return { errno: WASI_EINVAL, json: {}, bytes: new Uint8Array(0) };
    }
    data.set(reqJson, 0);
    if (binLen > 0) data.set(binBytes, reqJson.byteLength);
    Atomics.store(ctrl, 1, reqJson.byteLength);
    Atomics.store(ctrl, 2, binLen);
    Atomics.store(ctrl, 0, 1);
    post({ type: 'wasi_req' });
    while (Atomics.load(ctrl, 0) === 1) {
      Atomics.wait(ctrl, 0, 1, 50);
    }
    const state = Atomics.load(ctrl, 0);
    if (state !== 2) {
      return { errno: WASI_EIO, json: {}, bytes: new Uint8Array(0) };
    }
    const errno = Atomics.load(ctrl, 5);
    const respJsonLen = Atomics.load(ctrl, 3);
    const respBinLen = Atomics.load(ctrl, 4);
    const json = respJsonLen > 0
      ? JSON.parse(decoder.decode(data.slice(0, respJsonLen)))
      : {};
    const outBytes = respBinLen > 0
      ? data.slice(respJsonLen, respJsonLen + respBinLen)
      : new Uint8Array(0);
    Atomics.store(ctrl, 0, 0);
    return { errno, json, bytes: outBytes };
  }

  function paceSandboxCpu() {
    if (inCpuGate) return;
    const elapsedMs = nowMonoMs() - lastCpuSliceMs;
    if (elapsedMs < 4) return;
    inCpuGate = true;
    try {
      let userUsec = Math.min(100_000, Math.max(0, Math.round(elapsedMs * 1000)));
      let reserved = reservedSliceUsec;
      reservedSliceUsec = 0;
      for (;;) {
        const res = callHostRaw({
          op: 'cgroup_slice',
          user_usec: userUsec,
          system_usec: 0,
          reserved_slice_usec: reserved,
          quantum_usec: 4000,
        });
        userUsec = 0;
        reserved = 0;
        if (res.errno !== WASI_ESUCCESS || res.json?.granted !== false) {
          reservedSliceUsec = Number(res.json?.slice_usec ?? 4000);
          lastCpuSliceMs = nowMonoMs();
          break;
        }
        const waitMs = Math.max(1, Math.min(50, Math.ceil(Number(res.json?.wait_usec ?? 4000) / 1000)));
        Atomics.wait(sleepFutex, 0, 0, waitMs);
      }
    } finally {
      inCpuGate = false;
    }
  }

  function callHost(reqObj, binBytes = null) {
    paceSandboxCpu();
    return callHostRaw(reqObj, binBytes);
  }

  const encodedArgs = argv.map(s => encoder.encode(String(s) + '\0'));
  const encodedEnv = env.map(s => encoder.encode(String(s) + '\0'));
  let memory = null;

  // Bounded per-syscall SAB transfer budget to prevent guest-triggered JS OOM.
  const MAX_SAB_TRANSFER = Math.max(1, Math.min(256 * 1024, data.byteLength - 4096));

  const memU8 = () => new Uint8Array(memory.buffer);
  const memDV = () => new DataView(memory.buffer);
  const validSpan = (ptr, len, totalLen) => {
    const p = ptr >>> 0;
    const l = len >>> 0;
    return p <= totalLen && l <= totalLen - p;
  };
  const readStrChecked = (ptr, len) => {
    const u8 = memU8();
    const p = ptr >>> 0;
    const l = len >>> 0;
    if (!validSpan(p, l, u8.byteLength)) return null;
    return decoder.decode(u8.subarray(p, p + l));
  };

  // Track and enforce WASI Preview 1 descriptor rights + inherited rights per FD (WEB-R2-P1-14).
  const fdRights = new Map([
    [0, { base: RIGHT_FD_READ | RIGHT_FD_FILESTAT_GET | RIGHT_POLL_FD_READWRITE, inheriting: 0n }],
    [1, { base: RIGHT_FD_WRITE | RIGHT_FD_FILESTAT_GET | RIGHT_POLL_FD_READWRITE, inheriting: 0n }],
    [2, { base: RIGHT_FD_WRITE | RIGHT_FD_FILESTAT_GET | RIGHT_POLL_FD_READWRITE, inheriting: 0n }],
    [3, { base: ALL_RIGHTS, inheriting: ALL_RIGHTS }],
  ]);

  function checkFdRight(fd, requiredMask) {
    const entry = fdRights.get(fd);
    if (!entry) return WASI_EBADF;
    if ((entry.base & requiredMask) !== requiredMask) return WASI_ENOTCAPABLE;
    return WASI_ESUCCESS;
  }

  function clockNowNs(clockId) {
    if (clockId === 0) return BigInt(Date.now()) * 1_000_000n;
    const ms = typeof performance !== 'undefined' ? performance.now() : Date.now();
    return BigInt(Math.floor(ms * 1_000_000));
  }

  function checkMemoryBound() {
    if (memory && memory.buffer.byteLength > effectiveMemoryMax) {
      throw Object.assign(new Error(`sandbox memory ${memory.buffer.byteLength} exceeds memory.max ${effectiveMemoryMax}`), { errno: 'ENOMEM' });
    }
  }

  const wasi = {
    args_sizes_get(argcPtr, argvBufSizePtr) {
      const dv = memDV();
      dv.setUint32(argcPtr, encodedArgs.length, true);
      let total = 0;
      for (const a of encodedArgs) total += a.byteLength;
      dv.setUint32(argvBufSizePtr, total, true);
      return WASI_ESUCCESS;
    },
    args_get(argvPtr, argvBufPtr) {
      const dv = memDV();
      const u8 = memU8();
      let bufPos = argvBufPtr;
      for (let i = 0; i < encodedArgs.length; i++) {
        dv.setUint32(argvPtr + i * 4, bufPos, true);
        u8.set(encodedArgs[i], bufPos);
        bufPos += encodedArgs[i].byteLength;
      }
      return WASI_ESUCCESS;
    },
    environ_sizes_get(countPtr, bufSizePtr) {
      const dv = memDV();
      dv.setUint32(countPtr, encodedEnv.length, true);
      let total = 0;
      for (const e of encodedEnv) total += e.byteLength;
      dv.setUint32(bufSizePtr, total, true);
      return WASI_ESUCCESS;
    },
    environ_get(environPtr, environBufPtr) {
      const dv = memDV();
      const u8 = memU8();
      let bufPos = environBufPtr;
      for (let i = 0; i < encodedEnv.length; i++) {
        dv.setUint32(environPtr + i * 4, bufPos, true);
        u8.set(encodedEnv[i], bufPos);
        bufPos += encodedEnv[i].byteLength;
      }
      return WASI_ESUCCESS;
    },
    clock_res_get(id, resPtr) {
      if (id !== 0 && id !== 1) return WASI_EINVAL;
      memDV().setBigUint64(resPtr, 1_000_000n, true);
      return WASI_ESUCCESS;
    },
    clock_time_get(id, _precision, timePtr) {
      const dv = memDV();
      if (id === 0) {
        dv.setBigUint64(timePtr, BigInt(Date.now()) * 1_000_000n, true);
        return WASI_ESUCCESS;
      }
      if (id === 1) {
        const ms = typeof performance !== 'undefined' ? performance.now() : Date.now();
        dv.setBigUint64(timePtr, BigInt(Math.floor(ms * 1_000_000)), true);
        return WASI_ESUCCESS;
      }
      return WASI_EINVAL;
    },
    random_get(bufPtr, bufLen) {
      const u8 = memU8();
      let off = 0;
      while (off < bufLen) {
        const step = Math.min(65536, bufLen - off);
        crypto.getRandomValues(u8.subarray(bufPtr + off, bufPtr + off + step));
        off += step;
      }
      return WASI_ESUCCESS;
    },
    fd_prestat_get(fd, bufPtr) {
      if (fd !== 3) return WASI_EBADF;
      const dv = memDV();
      dv.setUint8(bufPtr, 0); // PREOPENTYPE_DIR
      dv.setUint32(bufPtr + 4, 1, true); // "/".length
      return WASI_ESUCCESS;
    },
    fd_prestat_dir_name(fd, pathPtr, pathLen) {
      if (fd !== 3) return WASI_EBADF;
      if (pathLen < 1) return WASI_ERANGE;
      memU8()[pathPtr] = 0x2f; // '/'
      return WASI_ESUCCESS;
    },
    fd_fdstat_get(fd, statPtr) {
      const rights = fdRights.get(fd);
      if (!rights) return WASI_EBADF;
      const u8 = memU8();
      if (!validSpan(statPtr, 24, u8.byteLength)) return WASI_EFAULT;
      const res = callHost({ op: 'fd_fdstat_get', fd });
      if (res.errno !== 0) return res.errno;
      const dv = memDV();
      dv.setUint8(statPtr + 0, Number(res.json.filetype ?? 4));
      dv.setUint16(statPtr + 2, Number(res.json.fdflags ?? 0), true);
      dv.setBigUint64(statPtr + 8, rights.base, true);
      dv.setBigUint64(statPtr + 16, rights.inheriting, true);
      return WASI_ESUCCESS;
    },
    fd_fdstat_set_flags(fd, flags) {
      const err = checkFdRight(fd, RIGHT_FD_FDSTAT_SET_FLAGS);
      if (err !== WASI_ESUCCESS) return err;
      return callHost({ op: 'fd_fdstat_set_flags', fd, flags }).errno;
    },
    fd_fdstat_set_rights(fd, fsRightsBase, fsRightsInheriting) {
      const entry = fdRights.get(fd);
      if (!entry) return WASI_EBADF;
      const nextBase = BigInt.asUintN(64, BigInt(fsRightsBase));
      const nextInh = BigInt.asUintN(64, BigInt(fsRightsInheriting));
      // Rights may only be attenuated, never widened.
      if ((nextBase & ~entry.base) !== 0n || (nextInh & ~entry.inheriting) !== 0n) {
        return WASI_ENOTCAPABLE;
      }
      entry.base = nextBase;
      entry.inheriting = nextInh;
      return WASI_ESUCCESS;
    },
    fd_advise(fd) {
      return checkFdRight(fd, RIGHT_FD_ADVISE);
    },
    fd_allocate(fd) {
      return checkFdRight(fd, RIGHT_FD_ALLOCATE);
    },
    fd_filestat_get(fd, bufPtr) {
      const err = checkFdRight(fd, RIGHT_FD_FILESTAT_GET);
      if (err !== WASI_ESUCCESS) return err;
      if (!validSpan(bufPtr, 64, memU8().byteLength)) return WASI_EFAULT;
      const res = callHost({ op: 'fd_filestat_get', fd });
      if (res.errno !== 0) return res.errno;
      writeFilestat(memDV(), bufPtr, res.json);
      return WASI_ESUCCESS;
    },
    fd_filestat_set_size(fd, size) {
      const err = checkFdRight(fd, RIGHT_FD_FILESTAT_SET_SIZE);
      if (err !== WASI_ESUCCESS) return err;
      return callHost({ op: 'fd_filestat_set_size', fd, size: Number(size) }).errno;
    },
    fd_filestat_set_times(fd) {
      return checkFdRight(fd, RIGHT_FD_FILESTAT_SET_TIMES);
    },
    fd_sync(fd) {
      const err = checkFdRight(fd, RIGHT_FD_SYNC);
      if (err !== WASI_ESUCCESS) return err;
      return callHost({ op: 'fd_sync', fd }).errno;
    },
    fd_datasync(fd) {
      const err = checkFdRight(fd, RIGHT_FD_DATASYNC);
      if (err !== WASI_ESUCCESS) return err;
      return callHost({ op: 'fd_datasync', fd }).errno;
    },
    fd_close(fd) {
      if (!fdRights.has(fd)) return WASI_EBADF;
      const errno = callHost({ op: 'fd_close', fd }).errno;
      if (errno === WASI_ESUCCESS) fdRights.delete(fd);
      return errno;
    },
    fd_read(fd, iovsPtr, iovsLen, nreadPtr) {
      checkMemoryBound();
      const rightErr = checkFdRight(fd, RIGHT_FD_READ);
      if (rightErr !== WASI_ESUCCESS) return rightErr;
      const u8 = memU8();
      const dv = memDV();
      const count = iovsLen >>> 0;
      if (count > MAX_IOVS || !validSpan(iovsPtr, count * 8, u8.byteLength) || !validSpan(nreadPtr, 4, u8.byteLength)) {
        return WASI_EFAULT;
      }
      let totalWant = 0;
      const iovs = [];
      for (let i = 0; i < count; i++) {
        const base = dv.getUint32((iovsPtr >>> 0) + i * 8, true);
        const len = dv.getUint32((iovsPtr >>> 0) + i * 8 + 4, true);
        if (!validSpan(base, len, u8.byteLength)) return WASI_EFAULT;
        iovs.push([base, len]);
        totalWant = Math.min(MAX_SAB_TRANSFER, totalWant + len);
      }
      if (totalWant === 0) {
        dv.setUint32(nreadPtr >>> 0, 0, true);
        return WASI_ESUCCESS;
      }
      const res = callHost({ op: 'fd_read', fd, len: totalWant });
      if (res.errno !== 0) return res.errno;
      const u8After = memU8();
      let srcOff = 0;
      for (const [base, len] of iovs) {
        if (srcOff >= res.bytes.byteLength) break;
        const take = Math.min(len, res.bytes.byteLength - srcOff);
        u8After.set(res.bytes.subarray(srcOff, srcOff + take), base);
        srcOff += take;
      }
      memDV().setUint32(nreadPtr >>> 0, srcOff, true);
      return WASI_ESUCCESS;
    },
    fd_pread(fd, iovsPtr, iovsLen, offset, nreadPtr) {
      checkMemoryBound();
      const rightErr = checkFdRight(fd, RIGHT_FD_READ | RIGHT_FD_SEEK);
      if (rightErr !== WASI_ESUCCESS) return rightErr;
      const u8 = memU8();
      const dv = memDV();
      const count = iovsLen >>> 0;
      if (count > MAX_IOVS || !validSpan(iovsPtr, count * 8, u8.byteLength) || !validSpan(nreadPtr, 4, u8.byteLength)) {
        return WASI_EFAULT;
      }
      let totalWant = 0;
      const iovs = [];
      for (let i = 0; i < count; i++) {
        const base = dv.getUint32((iovsPtr >>> 0) + i * 8, true);
        const len = dv.getUint32((iovsPtr >>> 0) + i * 8 + 4, true);
        if (!validSpan(base, len, u8.byteLength)) return WASI_EFAULT;
        iovs.push([base, len]);
        totalWant = Math.min(MAX_SAB_TRANSFER, totalWant + len);
      }
      if (totalWant === 0) {
        dv.setUint32(nreadPtr >>> 0, 0, true);
        return WASI_ESUCCESS;
      }
      const res = callHost({ op: 'fd_pread', fd, len: totalWant, offset: Number(offset) });
      if (res.errno !== 0) return res.errno;
      const u8After = memU8();
      let srcOff = 0;
      for (const [base, len] of iovs) {
        if (srcOff >= res.bytes.byteLength) break;
        const take = Math.min(len, res.bytes.byteLength - srcOff);
        u8After.set(res.bytes.subarray(srcOff, srcOff + take), base);
        srcOff += take;
      }
      memDV().setUint32(nreadPtr >>> 0, srcOff, true);
      return WASI_ESUCCESS;
    },
    fd_write(fd, iovsPtr, iovsLen, nwrittenPtr) {
      checkMemoryBound();
      const rightErr = checkFdRight(fd, RIGHT_FD_WRITE);
      if (rightErr !== WASI_ESUCCESS) return rightErr;
      const dv = memDV();
      const u8 = memU8();
      const count = iovsLen >>> 0;
      if (count > MAX_IOVS || !validSpan(iovsPtr, count * 8, u8.byteLength) || !validSpan(nwrittenPtr, 4, u8.byteLength)) {
        return WASI_EFAULT;
      }
      let boundedTotal = 0;
      const chunks = [];
      for (let i = 0; i < count; i++) {
        const base = dv.getUint32((iovsPtr >>> 0) + i * 8, true);
        const len = dv.getUint32((iovsPtr >>> 0) + i * 8 + 4, true);
        if (!validSpan(base, len, u8.byteLength)) return WASI_EFAULT;
        if (len > 0 && boundedTotal < MAX_SAB_TRANSFER) {
          const take = Math.min(len, MAX_SAB_TRANSFER - boundedTotal);
          chunks.push(u8.subarray(base, base + take));
          boundedTotal += take;
        }
      }
      if (boundedTotal === 0) {
        dv.setUint32(nwrittenPtr >>> 0, 0, true);
        return WASI_ESUCCESS;
      }
      const merged = new Uint8Array(boundedTotal);
      let off = 0;
      for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
      const res = callHost({ op: 'fd_write', fd }, merged);
      if (res.errno !== 0) return res.errno;
      memDV().setUint32(nwrittenPtr >>> 0, Number(res.json.written ?? boundedTotal), true);
      return WASI_ESUCCESS;
    },
    fd_pwrite(fd, iovsPtr, iovsLen, offset, nwrittenPtr) {
      checkMemoryBound();
      const rightErr = checkFdRight(fd, RIGHT_FD_WRITE | RIGHT_FD_SEEK);
      if (rightErr !== WASI_ESUCCESS) return rightErr;
      const dv = memDV();
      const u8 = memU8();
      const count = iovsLen >>> 0;
      if (count > MAX_IOVS || !validSpan(iovsPtr, count * 8, u8.byteLength) || !validSpan(nwrittenPtr, 4, u8.byteLength)) {
        return WASI_EFAULT;
      }
      let boundedTotal = 0;
      const chunks = [];
      for (let i = 0; i < count; i++) {
        const base = dv.getUint32((iovsPtr >>> 0) + i * 8, true);
        const len = dv.getUint32((iovsPtr >>> 0) + i * 8 + 4, true);
        if (!validSpan(base, len, u8.byteLength)) return WASI_EFAULT;
        if (len > 0 && boundedTotal < MAX_SAB_TRANSFER) {
          const take = Math.min(len, MAX_SAB_TRANSFER - boundedTotal);
          chunks.push(u8.subarray(base, base + take));
          boundedTotal += take;
        }
      }
      if (boundedTotal === 0) {
        dv.setUint32(nwrittenPtr >>> 0, 0, true);
        return WASI_ESUCCESS;
      }
      const merged = new Uint8Array(boundedTotal);
      let off = 0;
      for (const c of chunks) { merged.set(c, off); off += c.byteLength; }
      const res = callHost({ op: 'fd_pwrite', fd, offset: Number(offset) }, merged);
      if (res.errno !== 0) return res.errno;
      memDV().setUint32(nwrittenPtr >>> 0, Number(res.json.written ?? boundedTotal), true);
      return WASI_ESUCCESS;
    },
    fd_seek(fd, offset, whence, newOffsetPtr) {
      const err = checkFdRight(fd, RIGHT_FD_SEEK);
      if (err !== WASI_ESUCCESS) return err;
      if (!validSpan(newOffsetPtr, 8, memU8().byteLength)) return WASI_EFAULT;
      const res = callHost({ op: 'fd_seek', fd, offset: Number(offset), whence });
      if (res.errno !== 0) return res.errno;
      memDV().setBigUint64(newOffsetPtr >>> 0, BigInt(res.json.pos ?? 0), true);
      return WASI_ESUCCESS;
    },
    fd_tell(fd, offsetPtr) {
      const err = checkFdRight(fd, RIGHT_FD_TELL);
      if (err !== WASI_ESUCCESS) return err;
      if (!validSpan(offsetPtr, 8, memU8().byteLength)) return WASI_EFAULT;
      const res = callHost({ op: 'fd_tell', fd });
      if (res.errno !== 0) return res.errno;
      memDV().setBigUint64(offsetPtr >>> 0, BigInt(res.json.pos ?? 0), true);
      return WASI_ESUCCESS;
    },
    fd_readdir(fd, bufPtr, bufLen, cookie, bufUsedPtr) {
      const err = checkFdRight(fd, RIGHT_FD_READDIR);
      if (err !== WASI_ESUCCESS) return err;
      const u8 = memU8();
      if (!validSpan(bufPtr, bufLen, u8.byteLength) || !validSpan(bufUsedPtr, 4, u8.byteLength)) {
        return WASI_EFAULT;
      }
      const res = callHost({ op: 'fd_readdir', fd });
      if (res.errno !== 0) return res.errno;
      const entries = Array.isArray(res.json.entries) ? res.json.entries : [];
      const u8After = memU8();
      const dv = memDV();
      const start = Number(cookie);
      let pos = 0;
      for (let i = start; i < entries.length; i++) {
        const e = entries[i];
        const nameBytes = encoder.encode(String(e.name ?? ''));
        const rec = new Uint8Array(24 + nameBytes.byteLength);
        const rdv = new DataView(rec.buffer);
        rdv.setBigUint64(0, BigInt(i + 1), true);
        rdv.setBigUint64(8, BigInt(e.ino ?? (i + 1)), true);
        rdv.setUint32(16, nameBytes.byteLength, true);
        rdv.setUint8(20, Number(e.filetype ?? 4));
        rec.set(nameBytes, 24);
        const avail = (bufLen >>> 0) - pos;
        if (avail <= 0) break;
        const copyLen = Math.min(avail, rec.byteLength);
        u8After.set(rec.subarray(0, copyLen), (bufPtr >>> 0) + pos);
        pos += copyLen;
        if (copyLen < rec.byteLength) break;
      }
      dv.setUint32(bufUsedPtr >>> 0, pos, true);
      return WASI_ESUCCESS;
    },
    path_open(dirFd, _dirFlags, pathPtr, pathLen, oflags, rightsBase, rightsInh, fdflags, openedFdPtr) {
      checkMemoryBound();
      const parent = fdRights.get(dirFd);
      if (!parent) return WASI_EBADF;
      let needed = RIGHT_PATH_OPEN;
      if ((oflags & 1) !== 0) needed |= RIGHT_PATH_CREATE_FILE;
      if ((oflags & 8) !== 0) needed |= RIGHT_PATH_FILESTAT_SET_SIZE;
      if ((parent.base & needed) !== needed) return WASI_ENOTCAPABLE;
      if (!validSpan(openedFdPtr, 4, memU8().byteLength)) return WASI_EFAULT;
      const path = readStrChecked(pathPtr, pathLen);
      if (path === null) return WASI_EFAULT;

      const reqBase = BigInt.asUintN(64, BigInt(rightsBase)) & ALL_RIGHTS;
      const reqInh = BigInt.asUintN(64, BigInt(rightsInh)) & ALL_RIGHTS;
      // Enforce inherited rights ceiling from parent directory descriptor.
      if ((reqBase & ~parent.inheriting) !== 0n || (reqInh & ~parent.inheriting) !== 0n) {
        return WASI_ENOTCAPABLE;
      }
      const effBase = reqBase & parent.inheriting;
      const effInh = reqInh & parent.inheriting;
      const res = callHost({
        op: 'path_open',
        dir_fd: dirFd,
        path,
        oflags,
        fdflags,
        rights_base: Number(BigInt.asUintN(32, effBase)),
      });
      if (res.errno !== 0) return res.errno;
      const newFd = Number(res.json.fd);
      fdRights.set(newFd, { base: effBase, inheriting: effInh });
      memDV().setUint32(openedFdPtr >>> 0, newFd, true);
      return WASI_ESUCCESS;
    },
    path_filestat_get(dirFd, flags, pathPtr, pathLen, bufPtr) {
      const err = checkFdRight(dirFd, RIGHT_PATH_FILESTAT_GET);
      if (err !== WASI_ESUCCESS) return err;
      if (!validSpan(bufPtr, 64, memU8().byteLength)) return WASI_EFAULT;
      const path = readStrChecked(pathPtr, pathLen);
      if (path === null) return WASI_EFAULT;
      const res = callHost({ op: 'path_filestat_get', dir_fd: dirFd, path, follow: (flags & 1) !== 0 });
      if (res.errno !== 0) return res.errno;
      writeFilestat(memDV(), bufPtr >>> 0, res.json);
      return WASI_ESUCCESS;
    },
    path_filestat_set_times(dirFd, _flags, pathPtr, pathLen) {
      const err = checkFdRight(dirFd, RIGHT_PATH_FILESTAT_SET_TIMES);
      if (err !== WASI_ESUCCESS) return err;
      return readStrChecked(pathPtr, pathLen) === null ? WASI_EFAULT : WASI_ESUCCESS;
    },
    path_create_directory(dirFd, pathPtr, pathLen) {
      const err = checkFdRight(dirFd, RIGHT_PATH_CREATE_DIRECTORY);
      if (err !== WASI_ESUCCESS) return err;
      const path = readStrChecked(pathPtr, pathLen);
      if (path === null) return WASI_EFAULT;
      return callHost({ op: 'path_create_directory', dir_fd: dirFd, path }).errno;
    },
    path_unlink_file(dirFd, pathPtr, pathLen) {
      const err = checkFdRight(dirFd, RIGHT_PATH_UNLINK_FILE);
      if (err !== WASI_ESUCCESS) return err;
      const path = readStrChecked(pathPtr, pathLen);
      if (path === null) return WASI_EFAULT;
      return callHost({ op: 'path_unlink_file', dir_fd: dirFd, path }).errno;
    },
    path_remove_directory(dirFd, pathPtr, pathLen) {
      const err = checkFdRight(dirFd, RIGHT_PATH_REMOVE_DIRECTORY);
      if (err !== WASI_ESUCCESS) return err;
      const path = readStrChecked(pathPtr, pathLen);
      if (path === null) return WASI_EFAULT;
      return callHost({ op: 'path_remove_directory', dir_fd: dirFd, path }).errno;
    },
    path_rename(oldFd, oldPathPtr, oldPathLen, newFd, newPathPtr, newPathLen) {
      const errOld = checkFdRight(oldFd, RIGHT_PATH_RENAME_SOURCE);
      if (errOld !== WASI_ESUCCESS) return errOld;
      const errNew = checkFdRight(newFd, RIGHT_PATH_RENAME_TARGET);
      if (errNew !== WASI_ESUCCESS) return errNew;
      const oldPath = readStrChecked(oldPathPtr, oldPathLen);
      const newPath = readStrChecked(newPathPtr, newPathLen);
      if (oldPath === null || newPath === null) return WASI_EFAULT;
      return callHost({
        op: 'path_rename',
        old_fd: oldFd,
        old_path: oldPath,
        new_fd: newFd,
        new_path: newPath,
      }).errno;
    },
    path_readlink(dirFd, pathPtr, pathLen, bufPtr, bufLen, bufUsedPtr) {
      const err = checkFdRight(dirFd, RIGHT_PATH_READLINK);
      if (err !== WASI_ESUCCESS) return err;
      const u8 = memU8();
      if (!validSpan(bufPtr, bufLen, u8.byteLength) || !validSpan(bufUsedPtr, 4, u8.byteLength)) {
        return WASI_EFAULT;
      }
      const path = readStrChecked(pathPtr, pathLen);
      if (path === null) return WASI_EFAULT;
      const res = callHost({ op: 'path_readlink', dir_fd: dirFd, path });
      if (res.errno !== 0) return res.errno;
      const targetBytes = encoder.encode(String(res.json.target ?? ''));
      const take = Math.min(bufLen >>> 0, targetBytes.byteLength);
      memU8().set(targetBytes.subarray(0, take), bufPtr >>> 0);
      memDV().setUint32(bufUsedPtr >>> 0, take, true);
      return WASI_ESUCCESS;
    },
    path_link() { return WASI_ENOSYS; },
    path_symlink() { return WASI_ENOSYS; },
    poll_oneoff(inPtr, outPtr, nsubscriptions, neventsPtr) {
      checkMemoryBound();
      const u8 = memU8();
      const dv = memDV();
      const count = nsubscriptions >>> 0;
      if (!validSpan(neventsPtr, 4, u8.byteLength)) return WASI_EFAULT;
      if (count === 0) {
        dv.setUint32(neventsPtr >>> 0, 0, true);
        return WASI_EINVAL;
      }
      if (count > MAX_POLL_SUBS
        || !validSpan(inPtr, count * 48, u8.byteLength)
        || !validSpan(outPtr, count * 32, u8.byteLength)) {
        return WASI_EFAULT;
      }

      const clockSubs = [];
      const readyEvents = [];

      for (let i = 0; i < count; i++) {
        const sub = (inPtr >>> 0) + i * 48;
        const userdata = dv.getBigUint64(sub, true);
        const tag = dv.getUint8(sub + 8);
        if (tag === 0) { // EVENTTYPE_CLOCK
          const clockId = dv.getUint32(sub + 16, true);
          if (clockId !== 0 && clockId !== 1) {
            readyEvents.push({ userdata, error: WASI_EINVAL, type: 0, nbytes: 0n, flags: 0 });
            continue;
          }
          const timeoutNs = dv.getBigUint64(sub + 24, true);
          const subFlags = dv.getUint16(sub + 40, true);
          const nowNs = clockNowNs(clockId);
          const deadlineNs = (subFlags & 1) !== 0 ? timeoutNs : nowNs + timeoutNs;
          clockSubs.push({ userdata, clockId, deadlineNs });
        } else if (tag === 1 || tag === 2) { // EVENTTYPE_FD_READ | EVENTTYPE_FD_WRITE
          const fd = dv.getUint32(sub + 16, true);
          const needed = RIGHT_POLL_FD_READWRITE | (tag === 1 ? RIGHT_FD_READ : RIGHT_FD_WRITE);
          const rightErr = checkFdRight(fd, needed);
          if (rightErr !== WASI_ESUCCESS) {
            readyEvents.push({ userdata, error: rightErr, type: tag, nbytes: 0n, flags: 0 });
            continue;
          }
          if (fd === 0 && tag === 1) {
            // Sandbox stdin is closed/EOF immediately.
            readyEvents.push({ userdata, error: WASI_ESUCCESS, type: 1, nbytes: 0n, flags: 1 });
            continue;
          }
          if ((fd === 1 || fd === 2) && tag === 2) {
            readyEvents.push({ userdata, error: WASI_ESUCCESS, type: 2, nbytes: BigInt(MAX_SAB_TRANSFER), flags: 0 });
            continue;
          }
          const statRes = callHost({ op: 'fd_filestat_get', fd });
          if (statRes.errno !== 0) {
            readyEvents.push({ userdata, error: statRes.errno, type: tag, nbytes: 0n, flags: 0 });
            continue;
          }
          const ft = Number(statRes.json.filetype ?? 0);
          if (ft === 4) { // REGULAR_FILE
            const tellRes = callHost({ op: 'fd_tell', fd });
            if (tellRes.errno !== 0) {
              readyEvents.push({ userdata, error: tellRes.errno, type: tag, nbytes: 0n, flags: 0 });
              continue;
            }
            const size = BigInt(statRes.json.size ?? 0);
            const pos = BigInt(tellRes.json.pos ?? 0);
            const avail = tag === 1 ? (size > pos ? size - pos : 0n) : BigInt(MAX_SAB_TRANSFER);
            readyEvents.push({
              userdata,
              error: WASI_ESUCCESS,
              type: tag,
              nbytes: avail,
              flags: tag === 1 && avail === 0n ? 1 : 0,
            });
          } else {
            // Unsupported non-regular descriptor polling: fail explicitly instead of spinning ready.
            readyEvents.push({ userdata, error: WASI_ENOTSUP, type: tag, nbytes: 0n, flags: 0 });
          }
        } else {
          return WASI_ENOTSUP;
        }
      }

      // If no fd/error events are ready yet, wait until at least one clock deadline ACTUALLY expires.
      if (readyEvents.length === 0 && clockSubs.length > 0) {
        while (true) {
          checkMemoryBound();
          let minRemainNs = null;
          let anyReady = false;
          for (const c of clockSubs) {
            const nowNs = clockNowNs(c.clockId);
            if (nowNs >= c.deadlineNs) {
              anyReady = true;
              break;
            }
            const rem = c.deadlineNs - nowNs;
            if (minRemainNs === null || rem < minRemainNs) minRemainNs = rem;
          }
          if (anyReady) break;
          // Sleep in bounded slices (rechecking exact deadline after every wakeup; never cap total sleep!).
          const sleepMs = Math.max(1, Math.min(500, Math.ceil(Number(minRemainNs) / 1_000_000)));
          Atomics.wait(sleepFutex, 0, 0, sleepMs);
        }
      }

      // Collect ONLY clock subscriptions whose deadlines have actually elapsed.
      for (const c of clockSubs) {
        if (clockNowNs(c.clockId) >= c.deadlineNs) {
          readyEvents.push({ userdata: c.userdata, error: WASI_ESUCCESS, type: 0, nbytes: 0n, flags: 0 });
        }
      }

      const outDv = memDV();
      let outCount = 0;
      for (const ev of readyEvents) {
        const ep = (outPtr >>> 0) + outCount * 32;
        outDv.setBigUint64(ep + 0, ev.userdata, true);
        outDv.setUint16(ep + 8, ev.error, true);
        outDv.setUint8(ep + 10, ev.type);
        outDv.setUint8(ep + 11, 0);
        outDv.setUint32(ep + 12, 0, true);
        outDv.setBigUint64(ep + 16, ev.nbytes ?? 0n, true);
        outDv.setUint16(ep + 24, ev.flags ?? 0, true);
        outCount++;
      }
      outDv.setUint32(neventsPtr >>> 0, outCount, true);
      return WASI_ESUCCESS;
    },
    proc_exit(code) {
      checkMemoryBound();
      throw { __wasiExit: true, code: code >>> 0 };
    },
    proc_raise() { return WASI_ENOSYS; },
    sched_yield() { paceSandboxCpu(); return WASI_ESUCCESS; },
    sock_accept() { return WASI_ENOSYS; },
    sock_recv() { return WASI_ENOSYS; },
    sock_send() { return WASI_ENOSYS; },
    sock_shutdown() { return WASI_ENOSYS; },
  };

  try {
    if (!Number.isSafeInteger(effectiveMemoryMax) || effectiveMemoryMax <= 0) {
      throw Object.assign(new Error('Invalid sandbox memory.max'), { errno: 'ENOMEM' });
    }
    const mod = await WebAssembly.compile(clampSandboxMemories(bytes, effectiveMemoryMax));
    const instance = await WebAssembly.instantiate(mod, {
      wasi_snapshot_preview1: wasi,
      wasix_32v1: { proc_id: () => 1 },
      os_runtime: { execution_checkpoint: paceSandboxCpu },
    });
    memory = instance.exports.memory;
    if (!memory) {
      post({ type: 'error', errno: 'ENOEXEC', code: 126, message: 'WASI module missing exported memory' });
      return;
    }
    checkMemoryBound();
    if (typeof instance.exports._start !== 'function') {
      post({ type: 'error', errno: 'ENOEXEC', code: 126, message: 'WASI module missing _start entrypoint' });
      return;
    }
    instance.exports._start();
    checkMemoryBound();
    post({ type: 'exit', code: 0 });
  } catch (err) {
    if (err && err.__wasiExit) {
      post({ type: 'exit', code: err.code });
    } else if (err?.errno === 'ENOMEM' || /out of memory|allocat(?:ion failed|e memory)|insufficient memory/i.test(err?.message)) {
      post({ type: 'error', errno: 'ENOMEM', code: 137, message: err.message });
    } else if (err instanceof WebAssembly.CompileError) {
      post({ type: 'error', errno: 'ENOEXEC', code: 126, message: err.message });
    } else {
      post({ type: 'error', errno: 'EIO', code: 1, message: String(err?.message ?? err) });
    }
  }
}

// Bootstrap in EITHER Node `worker_threads` OR a browser dedicated Web Worker.
if (typeof process !== 'undefined' && process.versions?.node) {
  import('node:worker_threads').then(({ parentPort }) => {
    if (!parentPort) return;
    parentPort.on('message', msg => {
      if (msg?.type === 'boot') {
        void runSandbox(msg, m => parentPort.postMessage(m));
      }
    });
  });
} else if (typeof self !== 'undefined') {
  self.onmessage = ev => {
    if (ev.data?.type === 'boot') {
      void runSandbox(ev.data, m => self.postMessage(m));
    }
  };
}
