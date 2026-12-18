//! Audited uniform-width atomic accessors for Wasmtime [`SharedMemory`] (`&[UnsafeCell<u8>]`)
//! preventing Rust/LLVM data-race UB and mixed-width atomic UB when multiple guest OS threads
//! share linear memory concurrently.
//!
//! Safety guarantees enforced at every entry point:
//! 1. Strict 4 GiB wasm32 address overflow check (`<= 1u64 << 32`) using uniform 64-bit math.
//! 2. Exact bounds check against live `SharedMemory::data().len()` (which is always a multiple of
//!    the 64 KiB Wasm page size and page-aligned in virtual memory).
//! 3. **Uniform 32-bit `AtomicU32` width across ALL shared-memory operations**:
//!    - Control words (`futex`, `clear_child_tid`, `io_uring` header/indices) enforce natural
//!      4-byte alignment and use [`AtomicU32::from_ptr`].
//!    - Bulk byte transfers (`read_bytes_atomic` / `write_bytes_atomic`) operate strictly via
//!      aligned 4-byte [`AtomicU32`] loads/stores and CAS (`fetch_update`) for partial leading /
//!      trailing unaligned bytes. This eliminates conflicting mixed-width (`AtomicU8` vs
//!      `AtomicU32` vs `AtomicU64`) accesses anywhere in host Rust code even under adversarial
//!      overlapping guest pointers, while preserving untouched neighboring bytes on unaligned
//!      concurrent writes.
//! 4. Reads always snapshot into an owned `Vec<u8>` before syscall validation (no TOCTOU).

use abi::Errno;
use std::cell::UnsafeCell;
use std::ops::Range;
use std::sync::atomic::{AtomicU32, Ordering, fence};
use wasmtime::SharedMemory;

/// Validate `[ptr, ptr + len)` against both the 4 GiB wasm32 address space (`<= 1u64 << 32`)
/// and `mem_len`, using identical 64-bit arithmetic across admission and copyout.
#[inline]
pub fn checked_wasm32_range(ptr: u32, len: u32, mem_len: usize) -> Result<Range<usize>, Errno> {
    let start_u64 = u64::from(ptr);
    let end_u64 = start_u64.checked_add(u64::from(len)).ok_or(Errno::EINVAL)?;
    if end_u64 > (1u64 << 32) || end_u64 > mem_len as u64 {
        return Err(Errno::EINVAL);
    }
    Ok(start_u64 as usize..end_u64 as usize)
}

/// Borrow the aligned [`AtomicU32`] at 4-byte-aligned byte offset `word_off` inside `cells`.
#[inline]
fn atomic_u32_at(cells: &[UnsafeCell<u8>], word_off: usize) -> Result<&AtomicU32, Errno> {
    if !word_off.is_multiple_of(4) || word_off.checked_add(4).is_none_or(|e| e > cells.len()) {
        return Err(Errno::EINVAL);
    }
    let raw_ptr = cells[word_off].get().cast::<u32>();
    if !(raw_ptr as usize).is_multiple_of(std::mem::align_of::<AtomicU32>()) {
        return Err(Errno::EINVAL);
    }
    // SAFETY: `word_off..word_off + 4` is in-bounds of live `SharedMemory::data()`, `raw_ptr` is
    // 4-byte aligned for `AtomicU32`, and every host access to `SharedMemory` in this module uses
    // strictly uniform 4-byte `AtomicU32` width.
    Ok(unsafe { AtomicU32::from_ptr(raw_ptr) })
}

/// Atomically snapshot `len` bytes from `mem` at `ptr` into an owned buffer using uniform
/// 4-byte-aligned [`AtomicU32`] loads.
pub fn read_bytes_atomic(mem: &SharedMemory, ptr: u32, len: u32) -> Result<Vec<u8>, Errno> {
    let cells = mem.data();
    let range = checked_wasm32_range(ptr, len, cells.len())?;
    if range.is_empty() {
        fence(Ordering::Acquire);
        return Ok(Vec::new());
    }
    if !cells.len().is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }

    let mut out = Vec::with_capacity(range.len());
    let mut pos = range.start;
    let end = range.end;
    while pos < end {
        let word_off = pos & !3usize;
        let lane_start = pos - word_off;
        let lane_end = (end - word_off).min(4);
        let atom = atomic_u32_at(cells, word_off)?;
        let word_bytes = u32::from_le(atom.load(Ordering::Relaxed)).to_le_bytes();
        out.extend_from_slice(&word_bytes[lane_start..lane_end]);
        pos += lane_end - lane_start;
    }
    fence(Ordering::Acquire);
    Ok(out)
}

/// Atomically write `src` into `mem` at `ptr` using uniform 4-byte-aligned [`AtomicU32`] stores
/// (and `fetch_update` CAS for partial unaligned leading/trailing words so concurrent writes to
/// adjacent bytes within the same 4-byte word are never lost).
pub fn write_bytes_atomic(mem: &SharedMemory, ptr: u32, src: &[u8]) -> Result<(), Errno> {
    let len_u32 = u32::try_from(src.len()).map_err(|_| Errno::EINVAL)?;
    let cells = mem.data();
    let range = checked_wasm32_range(ptr, len_u32, cells.len())?;
    if range.is_empty() {
        fence(Ordering::Release);
        return Ok(());
    }
    if !cells.len().is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }

    fence(Ordering::Release);
    let mut pos = range.start;
    let end = range.end;
    let mut src_off = 0usize;
    while pos < end {
        let word_off = pos & !3usize;
        let lane_start = pos - word_off;
        let lane_end = (end - word_off).min(4);
        let take = lane_end - lane_start;
        let atom = atomic_u32_at(cells, word_off)?;
        if take == 4 {
            let w = u32::from_le_bytes([
                src[src_off],
                src[src_off + 1],
                src[src_off + 2],
                src[src_off + 3],
            ]);
            atom.store(w.to_le(), Ordering::Relaxed);
        } else {
            let chunk = &src[src_off..src_off + take];
            let _ = atom.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                let mut bytes = u32::from_le(cur).to_le_bytes();
                bytes[lane_start..lane_end].copy_from_slice(chunk);
                Some(u32::from_le_bytes(bytes).to_le())
            });
        }
        pos += take;
        src_off += take;
    }
    fence(Ordering::Release);
    Ok(())
}

/// Atomically load a naturally 4-byte-aligned little-endian `u32` from `mem` at `ptr`.
pub fn read_atomic_u32(mem: &SharedMemory, ptr: u32, order: Ordering) -> Result<u32, Errno> {
    if !ptr.is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    let cells = mem.data();
    let range = checked_wasm32_range(ptr, 4, cells.len())?;
    let atom = atomic_u32_at(cells, range.start)?;
    Ok(u32::from_le(atom.load(order)))
}

/// Atomically store a naturally 4-byte-aligned little-endian `u32` into `mem` at `ptr`.
pub fn write_atomic_u32(
    mem: &SharedMemory,
    ptr: u32,
    val: u32,
    order: Ordering,
) -> Result<(), Errno> {
    if !ptr.is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    let cells = mem.data();
    let range = checked_wasm32_range(ptr, 4, cells.len())?;
    let atom = atomic_u32_at(cells, range.start)?;
    atom.store(val.to_le(), order);
    Ok(())
}

/// Atomically load `count` consecutive 4-byte-aligned little-endian `u32` words from `mem`.
pub fn read_atomic_u32_words(
    mem: &SharedMemory,
    ptr: u32,
    count: usize,
    order: Ordering,
) -> Result<Vec<u32>, Errno> {
    if !ptr.is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    let byte_len = u32::try_from(count.checked_mul(4).ok_or(Errno::EINVAL)?)
        .map_err(|_| Errno::EINVAL)?;
    let cells = mem.data();
    let range = checked_wasm32_range(ptr, byte_len, cells.len())?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let atom = atomic_u32_at(cells, range.start + i * 4)?;
        out.push(u32::from_le(atom.load(order)));
    }
    Ok(out)
}

/// Atomically store consecutive 4-byte-aligned little-endian `u32` words into `mem`.
pub fn write_atomic_u32_words(
    mem: &SharedMemory,
    ptr: u32,
    words: &[u32],
    order: Ordering,
) -> Result<(), Errno> {
    if !ptr.is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    let byte_len = u32::try_from(words.len().checked_mul(4).ok_or(Errno::EINVAL)?)
        .map_err(|_| Errno::EINVAL)?;
    let cells = mem.data();
    let range = checked_wasm32_range(ptr, byte_len, cells.len())?;
    for (i, &w) in words.iter().enumerate() {
        let atom = atomic_u32_at(cells, range.start + i * 4)?;
        atom.store(w.to_le(), order);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::{Config, Engine, MemoryType};

    #[test]
    fn shared_mem_atomic_bounds_alignment_overflow_and_mt_stress() {
        let mut cfg = Config::new();
        cfg.wasm_threads(true);
        cfg.shared_memory(true);
        let engine = Engine::new(&cfg).unwrap();
        let ty = MemoryType::shared(1, 4).unwrap();
        let mem = SharedMemory::new(&engine, ty).unwrap();

        // 4 GiB wasm32 overflow & OOB checks fail closed with EINVAL, while exact 4 GiB end
        // succeeds in range validation if `mem_len` actually covered 4 GiB.
        assert_eq!(read_bytes_atomic(&mem, u32::MAX - 4, 8), Err(Errno::EINVAL));
        assert_eq!(
            checked_wasm32_range(u32::MAX - 3, 4, (1u64 << 32) as usize),
            Ok((u32::MAX as usize - 3)..(1usize << 32))
        );
        assert_eq!(
            checked_wasm32_range(u32::MAX - 3, 5, usize::MAX),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            write_bytes_atomic(&mem, 65_530, &[1u8; 16]),
            Err(Errno::EINVAL)
        );

        // Misaligned atomic words fail closed with EINVAL.
        assert_eq!(read_atomic_u32(&mem, 2, Ordering::Acquire), Err(Errno::EINVAL));
        assert_eq!(write_atomic_u32(&mem, 3, 1, Ordering::Release), Err(Errno::EINVAL));
        assert_eq!(
            read_atomic_u32_words(&mem, 2, 4, Ordering::Acquire),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            write_atomic_u32_words(&mem, 2, &[1, 2], Ordering::Release),
            Err(Errno::EINVAL)
        );

        // Unaligned byte roundtrip preserving adjacent lanes.
        write_bytes_atomic(&mem, 256, &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]).unwrap();
        write_bytes_atomic(&mem, 257, &[0x11, 0x22, 0x33]).unwrap();
        assert_eq!(
            read_bytes_atomic(&mem, 256, 6).unwrap(),
            vec![0xAA, 0x11, 0x22, 0x33, 0xEE, 0xFF]
        );

        // Concurrent multi-thread writes to adjacent bytes in the SAME 4-byte word must not
        // clobber each other (verified via CAS partial-word updates).
        write_atomic_u32(&mem, 512, 0, Ordering::Release).unwrap();
        std::thread::scope(|s| {
            for lane in 0..4u32 {
                let m = mem.clone();
                s.spawn(move || {
                    for iter in 1..=200u8 {
                        write_bytes_atomic(&m, 512 + lane, &[iter]).unwrap();
                    }
                });
            }
        });
        assert_eq!(
            read_bytes_atomic(&mem, 512, 4).unwrap(),
            vec![200, 200, 200, 200]
        );

        // Concurrent overlapping read_bytes_atomic + read_atomic_u32_words + write_atomic_u32
        // on the exact same 64-byte header address range (uniform AtomicU32 width).
        std::thread::scope(|s| {
            let m_writer = mem.clone();
            s.spawn(move || {
                for iter in 0..400u32 {
                    write_atomic_u32(&m_writer, 1024 + 8, iter, Ordering::Release).unwrap();
                    write_atomic_u32(&m_writer, 1024 + 20, iter, Ordering::Release).unwrap();
                }
            });
            let m_words = mem.clone();
            s.spawn(move || {
                for _ in 0..400u32 {
                    let words =
                        read_atomic_u32_words(&m_words, 1024, 16, Ordering::Acquire).unwrap();
                    assert_eq!(words.len(), 16);
                }
            });
            let m_bytes = mem.clone();
            s.spawn(move || {
                for _ in 0..400u32 {
                    let bytes = read_bytes_atomic(&m_bytes, 1024, 64).unwrap();
                    assert_eq!(bytes.len(), 64);
                }
            });
        });
    }
}
