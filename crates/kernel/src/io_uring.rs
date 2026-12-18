#![forbid(unsafe_code)]
//! Portable `/dev/io-uring` ring ownership, pre-reserved CQ backpressure, generation-safe
//! staged read copyouts, cancellation, and close teardown (Phase 2 Priority 3).

use crate::reactor::CancelToken;
use abi::Errno;
use abi::io_uring::{
    IOSQE_FIXED_FILE, IOSQE_VALID_FLAGS, IoUringCqe, IoUringOpcode, IoUringSqe, MAX_FIXED_FILES,
    MAX_RINGS_PER_PROCESS, URING_HEADER_SIZE, UringParamsResponse, ring_layout,
};
use std::collections::{BTreeMap, VecDeque};

/// Staged read/recv buffer waiting for safe generation-checked copyout into guest linear memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedReadCopyout {
    pub tgid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    /// `(guest_ptr, max_len)` scatter-gather destinations (length 1 for `READ`/`RECV`, `N` for `READV`).
    pub segments: Vec<(u32, usize)>,
    pub data: Vec<u8>,
}

/// Completed CQE plus optional staged read copyout to materialize before publishing `cq_tail`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedRingEntry {
    pub cqe: IoUringCqe,
    pub copyout: Option<StagedReadCopyout>,
}

/// Tracked in-flight SQE inside an [`IoUringInstance`].
#[derive(Clone, Debug)]
pub struct InFlightRingOp {
    pub op_id: u64,
    pub user_data: u64,
    pub opcode: IoUringOpcode,
    pub cancel_token: CancelToken,
    pub uses_fixed_file: bool,
}

/// One process-owned `io_uring` instance backing an `anon_inode:[io_uring]` descriptor.
#[derive(Debug)]
pub struct IoUringInstance {
    pub ring_id: u64,
    pub tgid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub sq_ring_off: u32,
    pub cq_ring_off: u32,
    pub ring_addr: u32,
    pub ring_bytes: u32,
    pub flags: u32,
    /// Kernel-authoritative consumer index into the SQ ring (monotonically wrapping `u32`).
    pub sq_head: u32,
    /// Kernel-authoritative producer index into the CQ ring (monotonically wrapping `u32`).
    pub cq_tail: u32,
    /// Last guest `cq_head` observed by the kernel.
    pub cq_head_observed: u32,
    /// Number of invalid/malformed SQEs rejected or dropped.
    pub dropped: u32,
    /// Number of completions that encountered CQ backpressure overflow (never silent!).
    pub cq_overflow: u32,
    next_op_id: u64,
    in_flight: BTreeMap<u64, InFlightRingOp>,
    ready_cqes: VecDeque<CompletedRingEntry>,
    fixed_files: Vec<Option<u32>>,
    eventfd: Option<u32>,
    closing: bool,
}

impl IoUringInstance {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ring_id: u64,
        tgid: u32,
        addr_space_id: u64,
        addr_space_gen: u64,
        sq_entries: u32,
        cq_entries: u32,
        ring_addr: u32,
        ring_bytes: u32,
        flags: u32,
    ) -> Result<Self, Errno> {
        let (sq, cq, sq_off, cq_off, required_bytes) = ring_layout(sq_entries, cq_entries)?;
        if ring_addr != 0 {
            if !ring_addr.is_multiple_of(URING_HEADER_SIZE as u32) {
                return Err(Errno::EINVAL);
            }
            if ring_bytes < required_bytes {
                return Err(Errno::EINVAL);
            }
            ring_addr.checked_add(ring_bytes).ok_or(Errno::EINVAL)?;
        }
        Ok(Self {
            ring_id,
            tgid,
            addr_space_id,
            addr_space_gen,
            sq_entries: sq,
            cq_entries: cq,
            sq_ring_off: sq_off,
            cq_ring_off: cq_off,
            ring_addr,
            ring_bytes: if ring_addr == 0 {
                required_bytes
            } else {
                ring_bytes
            },
            flags,
            sq_head: 0,
            cq_tail: 0,
            cq_head_observed: 0,
            dropped: 0,
            cq_overflow: 0,
            next_op_id: 0,
            in_flight: BTreeMap::new(),
            ready_cqes: VecDeque::new(),
            fixed_files: Vec::new(),
            eventfd: None,
            closing: false,
        })
    }

    pub fn is_closing(&self) -> bool {
        self.closing
    }

    /// Number of already-published CQEs still unread in guest ring memory (`cq_tail - cq_head`).
    pub fn published_unread_cqes(&self) -> usize {
        if self.ring_addr == 0 {
            0
        } else {
            self.cq_tail.wrapping_sub(self.cq_head_observed) as usize
        }
    }

    /// Number of currently reserved CQ slots (`in_flight + buffered ready_cqes + published unread`).
    pub fn reserved_cq_slots(&self) -> usize {
        self.in_flight
            .len()
            .saturating_add(self.ready_cqes.len())
            .saturating_add(self.published_unread_cqes())
    }

    /// Remaining CQ slots available to admit new SQEs without overflowing the completion ring.
    pub fn available_cq_slots(&self) -> usize {
        (self.cq_entries as usize).saturating_sub(self.reserved_cq_slots())
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn ready_cqe_count(&self) -> usize {
        self.ready_cqes.len()
    }

    /// Snapshot ring parameters and live counters for `URING_IOC_PARAMS`.
    pub fn params(&self) -> UringParamsResponse {
        UringParamsResponse {
            ring_id: self.ring_id,
            sq_entries: self.sq_entries,
            cq_entries: self.cq_entries,
            ring_addr: self.ring_addr,
            ring_bytes: self.ring_bytes,
            sq_ring_off: self.sq_ring_off,
            cq_ring_off: self.cq_ring_off,
            sq_head: self.sq_head,
            cq_tail: self.cq_tail,
            in_flight: self.in_flight.len() as u32,
            cq_ready: self.ready_cqes.len() as u32,
            cq_overflow: self.cq_overflow,
            dropped: self.dropped,
            fixed_files: self.fixed_files.len() as u32,
            has_eventfd: self.eventfd.is_some(),
        }
    }

    /// Register a bounded fixed-file descriptor table (`<= MAX_FIXED_FILES`).
    /// Fails with `EBUSY` if an existing table is registered or fixed-file ops are in flight.
    pub fn register_files(&mut self, fds: Vec<i32>) -> Result<(), Errno> {
        if self.closing {
            return Err(Errno::EBADF);
        }
        if !self.fixed_files.is_empty() || self.in_flight.values().any(|op| op.uses_fixed_file) {
            return Err(Errno::EBUSY);
        }
        if fds.is_empty() || fds.len() > MAX_FIXED_FILES {
            return Err(Errno::EINVAL);
        }
        let mut table = Vec::with_capacity(fds.len());
        for fd in fds {
            if fd < 0 {
                table.push(None);
            } else {
                table.push(Some(fd as u32));
            }
        }
        self.fixed_files = table;
        Ok(())
    }

    /// Unregister the fixed-file table; fails with `EBUSY` while fixed-file ops are in flight.
    pub fn unregister_files(&mut self) -> Result<Vec<u32>, Errno> {
        if self.in_flight.values().any(|op| op.uses_fixed_file) {
            return Err(Errno::EBUSY);
        }
        if self.fixed_files.is_empty() {
            return Err(Errno::ENXIO);
        }
        let prev: Vec<u32> = self.fixed_files.drain(..).flatten().collect();
        Ok(prev)
    }

    /// Resolve a fixed-file slot index to its registered fd.
    pub fn resolve_fixed_file(&self, index: i32) -> Result<u32, Errno> {
        let idx = usize::try_from(index).map_err(|_| Errno::EBADF)?;
        self.fixed_files
            .get(idx)
            .copied()
            .flatten()
            .ok_or(Errno::EBADF)
    }

    pub fn register_eventfd(&mut self, fd: u32) -> Result<(), Errno> {
        if self.closing {
            return Err(Errno::EBADF);
        }
        if self.eventfd.is_some() {
            return Err(Errno::EBUSY);
        }
        self.eventfd = Some(fd);
        Ok(())
    }

    pub fn unregister_eventfd(&mut self) -> Result<u32, Errno> {
        self.eventfd.take().ok_or(Errno::ENXIO)
    }

    pub fn eventfd(&self) -> Option<u32> {
        self.eventfd
    }

    /// Validate and advance observed guest `cq_head` monotonically (preventing forged rewind or
    /// overshoot past `cq_tail`).
    pub fn observe_cq_head(&mut self, guest_cq_head: u32) -> Result<(), Errno> {
        if self.ring_addr == 0 {
            self.cq_head_observed = self.cq_tail;
            return Ok(());
        }
        let advance = guest_cq_head.wrapping_sub(self.cq_head_observed);
        let unread = self.cq_tail.wrapping_sub(self.cq_head_observed);
        if advance > unread {
            return Err(Errno::EINVAL);
        }
        self.cq_head_observed = guest_cq_head;
        Ok(())
    }

    /// Validate and admit one SQE, pre-reserving its CQ slot BEFORE starting async execution!
    ///
    /// Returns `Err(Errno::EAGAIN)` when CQ capacity (`in_flight + ready_cqes >= cq_entries`) is
    /// exhausted so CQEs are never silently dropped, accounting `cq_overflow` cleanly.
    pub fn admit_sqe(&mut self, sqe: &IoUringSqe) -> Result<InFlightRingOp, Errno> {
        if self.closing {
            return Err(Errno::EBADF);
        }
        if self.reserved_cq_slots() >= self.cq_entries as usize {
            self.cq_overflow = self.cq_overflow.saturating_add(1);
            return Err(Errno::EAGAIN);
        }
        if (sqe.flags & !IOSQE_VALID_FLAGS) != 0 {
            self.dropped = self.dropped.saturating_add(1);
            return Err(Errno::EINVAL);
        }
        let opcode = match sqe.parsed_opcode() {
            Ok(op) => op,
            Err(e) => {
                self.dropped = self.dropped.saturating_add(1);
                return Err(e);
            }
        };
        let uses_fixed_file = (sqe.flags & IOSQE_FIXED_FILE) != 0;
        self.next_op_id = self.next_op_id.saturating_add(1).max(1);
        let op_id = self.next_op_id;
        let op = InFlightRingOp {
            op_id,
            user_data: sqe.user_data,
            opcode,
            cancel_token: CancelToken::new(),
            uses_fixed_file,
        };
        self.in_flight.insert(op_id, op.clone());
        self.sq_head = self.sq_head.wrapping_add(1);
        Ok(op)
    }

    /// Complete an admitted in-flight operation **exactly once**.
    ///
    /// If `current_addr_space_gen != Some(self.addr_space_gen)` or the ring is closing, any
    /// staged read buffer is discarded cleanly (preventing use-after-exit/exec memory corruption).
    pub fn complete_op(
        &mut self,
        op_id: u64,
        result: i32,
        cqe_flags: u32,
        copyout: Option<StagedReadCopyout>,
        current_addr_space_gen: Option<u64>,
    ) -> Option<IoUringCqe> {
        let op = self.in_flight.remove(&op_id)?;
        let gen_live = current_addr_space_gen == Some(self.addr_space_gen);
        if self.closing || !gen_live {
            // Owning task/memory exited or exec'd: drop staged copyout cleanly!
            drop(copyout);
            return None;
        }
        let safe_copyout = copyout.filter(|c| {
            c.tgid == self.tgid
                && c.addr_space_id == self.addr_space_id
                && c.addr_space_gen == self.addr_space_gen
        });
        let cqe = IoUringCqe {
            user_data: op.user_data,
            result,
            flags: cqe_flags,
        };
        if self.ready_cqes.len() >= self.cq_entries as usize {
            self.cq_overflow = self.cq_overflow.saturating_add(1);
            return None;
        }
        self.ready_cqes.push_back(CompletedRingEntry {
            cqe,
            copyout: safe_copyout,
        });
        Some(cqe)
    }

    pub fn is_op_in_flight(&self, op_id: u64) -> bool {
        self.in_flight.contains_key(&op_id)
    }

    /// Cancel pending in-flight operations matching `target_user_data` (or any/all based on
    /// `IORING_ASYNC_CANCEL_{ALL,ANY}` flags), completing each cancelled op exactly once with
    /// `-ECANCELED` (`-125` Linux / `-wasi_ecanceled`).
    ///
    /// Returns the number of cancelled operations (0 if none matched -> caller reports `-ENOENT`).
    pub fn cancel_matching(
        &mut self,
        target_user_data: u64,
        cancel_all: bool,
        cancel_any: bool,
        canceled_errno_neg: i32,
        current_addr_space_gen: Option<u64>,
    ) -> u32 {
        let mut matched_ids = Vec::new();
        for (&op_id, op) in &self.in_flight {
            if cancel_any || op.user_data == target_user_data {
                matched_ids.push(op_id);
                if !cancel_all {
                    break;
                }
            }
        }
        let mut count = 0u32;
        for op_id in matched_ids {
            if let Some(op) = self.in_flight.get(&op_id) {
                op.cancel_token.cancel();
            }
            if self
                .complete_op(op_id, canceled_errno_neg, 0, None, current_addr_space_gen)
                .is_some()
            {
                count += 1;
            }
        }
        count
    }

    /// Drain up to `max` ready CQEs (bounded by free published CQ slots so unread CQEs are NEVER
    /// overwritten) and advance `cq_tail`.
    pub fn drain_ready_cqes(
        &mut self,
        max: usize,
        current_addr_space_gen: Option<u64>,
    ) -> Vec<CompletedRingEntry> {
        self.drain_ready_cqes_bounded(max, usize::MAX, current_addr_space_gen)
    }

    /// Drain ready CQEs bounded by BOTH free published CQ ring slots AND `max_copyout_bytes`
    /// (ensuring browser channel serialization never drops a drained completion on `E2BIG`).
    pub fn drain_ready_cqes_bounded(
        &mut self,
        max: usize,
        max_copyout_bytes: usize,
        current_addr_space_gen: Option<u64>,
    ) -> Vec<CompletedRingEntry> {
        let live = !self.closing && current_addr_space_gen == Some(self.addr_space_gen);
        let free_ring = if self.ring_addr == 0 {
            self.cq_entries as usize
        } else {
            (self.cq_entries as usize).saturating_sub(self.published_unread_cqes())
        };
        let take = max.min(self.ready_cqes.len()).min(free_ring);
        let mut out = Vec::with_capacity(take);
        let mut used_bytes = 0usize;
        for _ in 0..take {
            if let Some(front) = self.ready_cqes.front() {
                let payload_len = front.copyout.as_ref().map_or(0, |c| c.data.len());
                if !out.is_empty() && used_bytes.saturating_add(payload_len) > max_copyout_bytes {
                    break;
                }
                used_bytes = used_bytes.saturating_add(payload_len);
            }
            if let Some(mut entry) = self.ready_cqes.pop_front() {
                if !live {
                    entry.copyout = None;
                } else {
                    self.cq_tail = self.cq_tail.wrapping_add(1);
                    if self.ring_addr == 0 {
                        // Ringless JSON ioctl returns CQEs directly in the reply (consumed immediately).
                        self.cq_head_observed = self.cq_tail;
                    }
                    out.push(entry);
                }
            }
        }
        out
    }

    /// Close this ring: reject future admissions, cancel all in-flight ops, discard pending
    /// copyouts, and release fixed-file / eventfd bindings.
    pub fn close(&mut self) -> Vec<InFlightRingOp> {
        self.closing = true;
        let ops: Vec<InFlightRingOp> = self.in_flight.values().cloned().collect();
        for op in &ops {
            op.cancel_token.cancel();
        }
        self.in_flight.clear();
        self.ready_cqes.clear();
        self.fixed_files.clear();
        self.eventfd = None;
        ops
    }
}

/// Instance-wide table owning all active `io_uring` rings across processes.
#[derive(Debug, Default)]
pub struct IoUringTable {
    next_ring_id: u64,
    rings: BTreeMap<u64, IoUringInstance>,
}

impl IoUringTable {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_ring(
        &mut self,
        tgid: u32,
        addr_space_id: u64,
        addr_space_gen: u64,
        sq_entries: u32,
        cq_entries: u32,
        ring_addr: u32,
        ring_bytes: u32,
        flags: u32,
    ) -> Result<&IoUringInstance, Errno> {
        let existing_for_tgid = self.rings.values().filter(|r| r.tgid == tgid).count();
        if existing_for_tgid >= MAX_RINGS_PER_PROCESS {
            return Err(Errno::EMFILE);
        }
        self.next_ring_id = self.next_ring_id.saturating_add(1).max(1);
        let ring_id = self.next_ring_id;
        let inst = IoUringInstance::new(
            ring_id,
            tgid,
            addr_space_id,
            addr_space_gen,
            sq_entries,
            cq_entries,
            ring_addr,
            ring_bytes,
            flags,
        )?;
        self.rings.insert(ring_id, inst);
        Ok(self.rings.get(&ring_id).expect("just inserted"))
    }

    pub fn get(&self, ring_id: u64) -> Option<&IoUringInstance> {
        self.rings.get(&ring_id)
    }

    pub fn get_mut(&mut self, ring_id: u64) -> Option<&mut IoUringInstance> {
        self.rings.get_mut(&ring_id)
    }

    /// Look up a ring verifying it belongs to `(tgid, addr_space_gen)` (`EPERM` if foreign process).
    pub fn get_owned_mut(
        &mut self,
        ring_id: u64,
        tgid: u32,
        addr_space_gen: u64,
    ) -> Result<&mut IoUringInstance, Errno> {
        let ring = self.rings.get_mut(&ring_id).ok_or(Errno::EBADF)?;
        if ring.tgid != tgid || ring.addr_space_gen != addr_space_gen {
            return Err(Errno::EPERM);
        }
        if ring.is_closing() {
            return Err(Errno::EBADF);
        }
        Ok(ring)
    }

    /// Close and remove a single ring by ID, returning its cancelled in-flight ops.
    pub fn close_ring(&mut self, ring_id: u64) -> Vec<InFlightRingOp> {
        if let Some(mut ring) = self.rings.remove(&ring_id) {
            ring.close()
        } else {
            Vec::new()
        }
    }

    /// Close all rings belonging to `tgid` (e.g. on process exit or exec).
    pub fn close_for_tgid(&mut self, tgid: u32) -> Vec<InFlightRingOp> {
        let ids: Vec<u64> = self
            .rings
            .values()
            .filter(|r| r.tgid == tgid)
            .map(|r| r.ring_id)
            .collect();
        let mut all = Vec::new();
        for id in ids {
            all.extend(self.close_ring(id));
        }
        all
    }

    pub fn len(&self) -> usize {
        self.rings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rings.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nop_sqe(user_data: u64) -> IoUringSqe {
        IoUringSqe {
            opcode: IoUringOpcode::Nop.as_u8(),
            user_data,
            ..IoUringSqe::default()
        }
    }

    #[test]
    fn io_uring_prereserved_cq_backpressure_and_overflow_accounting() {
        let mut tbl = IoUringTable::new();
        let id = tbl
            .create_ring(10, 1, 1, 2, 2, 4096, 4096, 0)
            .unwrap()
            .ring_id;
        let ring = tbl.get_mut(id).unwrap();

        // Admit 2 SQEs fills CQ reservation (cq_entries = 2).
        let op1 = ring.admit_sqe(&nop_sqe(1)).unwrap();
        let op2 = ring.admit_sqe(&nop_sqe(2)).unwrap();
        assert_eq!(ring.available_cq_slots(), 0);

        // 3rd SQE rejected cleanly with EAGAIN + cq_overflow incremented (zero silent drop!).
        assert_eq!(ring.admit_sqe(&nop_sqe(3)).unwrap_err(), Errno::EAGAIN);
        assert_eq!(ring.cq_overflow, 1);

        // Complete both ops and drain CQEs -> slots reopen cleanly.
        assert!(ring.complete_op(op1.op_id, 0, 0, None, Some(1)).is_some());
        assert!(ring.complete_op(op2.op_id, 7, 0, None, Some(1)).is_some());
        // Duplicate completion is ignored (exactly-once!).
        assert!(ring.complete_op(op1.op_id, 99, 0, None, Some(1)).is_none());

        let drained = ring.drain_ready_cqes(8, Some(1));
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].cqe.user_data, 1);
        assert_eq!(drained[1].cqe.result, 7);
        assert_eq!(ring.cq_tail, 2);
        // Published CQEs are still unread by the guest -> slots remain reserved until cq_head advances.
        assert_eq!(ring.available_cq_slots(), 0);
        ring.observe_cq_head(2).unwrap();
        assert_eq!(ring.available_cq_slots(), 2);
    }

    #[test]
    fn io_uring_stale_generation_discards_copyout_and_cancel_is_exactly_once() {
        let mut tbl = IoUringTable::new();
        let id = tbl
            .create_ring(20, 2, 1, 4, 8, 4096, 4096, 0)
            .unwrap()
            .ring_id;
        let ring = tbl.get_mut(id).unwrap();

        let op_read = ring
            .admit_sqe(&IoUringSqe {
                opcode: IoUringOpcode::Read.as_u8(),
                user_data: 0x101,
                ..IoUringSqe::default()
            })
            .unwrap();
        let op_cancel = ring
            .admit_sqe(&IoUringSqe {
                opcode: IoUringOpcode::Timeout.as_u8(),
                user_data: 0x202,
                ..IoUringSqe::default()
            })
            .unwrap();

        // Cancel 0x202 before completion.
        let cancelled = ring.cancel_matching(0x202, false, false, -11, Some(1));
        assert_eq!(cancelled, 1);
        assert!(op_cancel.cancel_token.is_cancelled());
        // Late completion after cancel must NOT produce a second CQE.
        assert!(ring.complete_op(op_cancel.op_id, 0, 0, None, Some(1)).is_none());

        // Staged read completion when owning address space has moved to gen=2 MUST discard copyout!
        let staged = StagedReadCopyout {
            tgid: 20,
            addr_space_id: 2,
            addr_space_gen: 1,
            segments: vec![(0x8000, 4)],
            data: b"abcd".to_vec(),
        };
        assert!(
            ring.complete_op(op_read.op_id, 4, 0, Some(staged), Some(2))
                .is_none()
        );
        // Only the cancelled CQE was queued when gen==1; draining under stale gen=2 drops it cleanly.
        assert!(ring.drain_ready_cqes(8, Some(2)).is_empty());

        // Foreign TGID cannot access the ring.
        assert_eq!(tbl.get_owned_mut(id, 99, 1).unwrap_err(), Errno::EPERM);
    }

    #[test]
    fn io_uring_fixed_files_and_close_teardown() {
        let mut tbl = IoUringTable::new();
        let id = tbl
            .create_ring(30, 3, 1, 4, 8, 4096, 4096, 0)
            .unwrap()
            .ring_id;
        let ring = tbl.get_mut(id).unwrap();
        ring.register_files(vec![5, -1, 9]).unwrap();
        assert_eq!(ring.resolve_fixed_file(0), Ok(5));
        assert_eq!(ring.resolve_fixed_file(1), Err(Errno::EBADF));
        assert_eq!(ring.resolve_fixed_file(2), Ok(9));

        // Admit an op referencing fixed file -> unregister must fail EBUSY.
        let op = ring
            .admit_sqe(&IoUringSqe {
                opcode: IoUringOpcode::Read.as_u8(),
                flags: IOSQE_FIXED_FILE,
                fd: 0,
                user_data: 77,
                ..IoUringSqe::default()
            })
            .unwrap();
        assert_eq!(ring.unregister_files().unwrap_err(), Errno::EBUSY);

        // Closing ring cancels in-flight op and cleans up.
        let cancelled = tbl.close_ring(id);
        assert_eq!(cancelled.len(), 1);
        assert_eq!(cancelled[0].op_id, op.op_id);
        assert!(op.cancel_token.is_cancelled());
        assert!(tbl.is_empty());
    }

    #[test]
    fn io_uring_unread_published_cqe_prevents_overwrite_and_validates_head() {
        let mut tbl = IoUringTable::new();
        let (_, _, _, _, min_bytes) = abi::io_uring::ring_layout(1, 1).unwrap();
        let id = tbl
            .create_ring(40, 4, 1, 1, 1, 4096, min_bytes, 0)
            .unwrap()
            .ring_id;
        let ring = tbl.get_mut(id).unwrap();

        let op1 = ring
            .admit_sqe(&IoUringSqe {
                opcode: IoUringOpcode::Nop.as_u8(),
                user_data: 1,
                ..IoUringSqe::default()
            })
            .unwrap();
        assert!(ring.complete_op(op1.op_id, 0, 0, None, Some(1)).is_some());
        let drained = ring.drain_ready_cqes(4, Some(1));
        assert_eq!(drained.len(), 1);
        assert_eq!(ring.cq_tail, 1);
        assert_eq!(ring.published_unread_cqes(), 1);

        // Guest has NOT advanced cq_head yet: admitting another NOP MUST return EAGAIN instead of
        // overwriting the unread CQE at slot 0!
        let err = ring
            .admit_sqe(&IoUringSqe {
                opcode: IoUringOpcode::Nop.as_u8(),
                user_data: 2,
                ..IoUringSqe::default()
            })
            .unwrap_err();
        assert_eq!(err, Errno::EAGAIN);
        assert_eq!(ring.cq_overflow, 1);

        // Overshooting or rewinding cq_head fails with EINVAL.
        assert_eq!(ring.observe_cq_head(2), Err(Errno::EINVAL));
        assert_eq!(ring.observe_cq_head(u32::MAX), Err(Errno::EINVAL));

        // Advancing cq_head to 1 frees the slot cleanly.
        ring.observe_cq_head(1).unwrap();
        assert_eq!(ring.published_unread_cqes(), 0);
        assert!(
            ring.admit_sqe(&IoUringSqe {
                opcode: IoUringOpcode::Nop.as_u8(),
                user_data: 2,
                ..IoUringSqe::default()
            })
            .is_ok()
        );
    }
}
