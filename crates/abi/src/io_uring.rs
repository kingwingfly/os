#![forbid(unsafe_code)]
//! `/dev/io-uring` setup/enter/register ioctls, fixed-width SQE/CQE ring wire layouts,
//! and portable futex/threading ABI constants (Phase 2 Priority 3).
//!
//! Exposes `io_uring`-style batched async submission/completion rings via instance-local
//! character device `/dev/io-uring` -> `anon_inode:[io_uring]` + fast binary `os.uring_enter`
//! host import so `abi::Call` remains frozen at 74 variants.

use crate::Errno;
use serde::{Deserialize, Serialize};

/// Instance-local character device node for allocating `anon_inode:[io_uring]` instances (`0o666`).
pub const IO_URING_DEVICE: &str = "/dev/io-uring";
/// Character device `rdev` tag registered by `DevTmpFs` for `/dev/io-uring`.
pub const IO_URING_RDEV: &str = "io-uring";

/// Fixed little-endian magic stored at offset 0 of every shared ring header (`"URIG"`).
pub const URING_HEADER_MAGIC: u32 = 0x5552_4947;
/// Ring binary header layout version.
pub const URING_HEADER_VERSION: u32 = 1;

/// Fixed byte sizes for ring header, SQE, and CQE records.
pub const URING_HEADER_SIZE: usize = 64;
pub const URING_SQE_SIZE: usize = 64;
pub const URING_CQE_SIZE: usize = 16;

/// Bounded ring capacity & transfer guardrails.
pub const MAX_SQ_ENTRIES: u32 = 256;
pub const MAX_CQ_ENTRIES: u32 = 512;
pub const MAX_FIXED_FILES: usize = 256;
pub const MAX_RING_RW_BYTES: u32 = 1024 * 1024; // 1 MiB per single op
pub const MAX_IOV_COUNT: usize = 64;
pub const MAX_IO_URING_IOCTL_BYTES: usize = 256 * 1024;
pub const MAX_RINGS_PER_PROCESS: usize = 32;

/// Allocate a new `anon_inode:[io_uring]` ring fd (ioctl on `/dev/io-uring`).
pub const URING_IOC_SETUP: u32 = 0x5457_0901;
/// Submit SQEs and optionally wait for CQEs via ioctl fallback (ioctl on `anon_inode:[io_uring]`).
pub const URING_IOC_ENTER: u32 = 0x5457_0902;
/// Register a bounded fixed-file descriptor table on an `anon_inode:[io_uring]` fd.
pub const URING_IOC_REGISTER_FILES: u32 = 0x5457_0903;
/// Unregister the fixed-file table on an `anon_inode:[io_uring]` fd.
pub const URING_IOC_UNREGISTER_FILES: u32 = 0x5457_0904;
/// Register an `eventfd` descriptor signaled whenever CQEs are published.
pub const URING_IOC_REGISTER_EVENTFD: u32 = 0x5457_0905;
/// Unregister the completion `eventfd` notifier.
pub const URING_IOC_UNREGISTER_EVENTFD: u32 = 0x5457_0906;
/// Query current ring parameters and accounting counters (`sq_head`, `cq_tail`, `cq_overflow`, etc.).
pub const URING_IOC_PARAMS: u32 = 0x5457_0907;

/// Returns `true` if `request` is a `/dev/io-uring` or `anon_inode:[io_uring]` ioctl code.
pub const fn is_io_uring_ioctl(request: u32) -> bool {
    matches!(
        request,
        URING_IOC_SETUP
            | URING_IOC_ENTER
            | URING_IOC_REGISTER_FILES
            | URING_IOC_UNREGISTER_FILES
            | URING_IOC_REGISTER_EVENTFD
            | URING_IOC_UNREGISTER_EVENTFD
            | URING_IOC_PARAMS
    )
}

/// `os.uring_enter` / `URING_IOC_ENTER` flags.
pub const IORING_ENTER_GETEVENTS: u32 = 1 << 0;
pub const IORING_ENTER_SQ_WAKEUP: u32 = 1 << 1;
pub const IORING_ENTER_VALID_FLAGS: u32 = IORING_ENTER_GETEVENTS | IORING_ENTER_SQ_WAKEUP;

/// SQE `flags` bits.
pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
pub const IOSQE_VALID_FLAGS: u8 = IOSQE_FIXED_FILE;

/// CQE `flags` bits.
pub const IORING_CQE_F_BUFFER: u32 = 1 << 0;
pub const IORING_CQE_F_MORE: u32 = 1 << 1;

/// `IORING_OP_TIMEOUT` `op_flags` bits.
pub const IORING_TIMEOUT_ABS: u32 = 1 << 0;
/// `IORING_OP_ASYNC_CANCEL` `op_flags` bits.
pub const IORING_ASYNC_CANCEL_ALL: u32 = 1 << 0;
pub const IORING_ASYNC_CANCEL_ANY: u32 = 1 << 1;

/// Portable Linux-compatible futex operation constants.
pub const FUTEX_WAIT: u32 = 0;
pub const FUTEX_WAKE: u32 = 1;
pub const FUTEX_REQUEUE: u32 = 3;
pub const FUTEX_WAIT_BITSET: u32 = 9;
pub const FUTEX_WAKE_BITSET: u32 = 10;
pub const FUTEX_PRIVATE_FLAG: u32 = 128;
pub const FUTEX_BITSET_MATCH_ANY: u32 = 0xffff_ffff;

/// MVP `io_uring` submission queue opcodes.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IoUringOpcode {
    Nop = 0,
    Read = 1,
    Write = 2,
    Readv = 3,
    Writev = 4,
    Fsync = 5,
    PollAdd = 6,
    PollRemove = 7,
    Timeout = 8,
    TimeoutRemove = 9,
    AsyncCancel = 10,
    Send = 11,
    Recv = 12,
    Accept = 13,
}

impl IoUringOpcode {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Nop),
            1 => Some(Self::Read),
            2 => Some(Self::Write),
            3 => Some(Self::Readv),
            4 => Some(Self::Writev),
            5 => Some(Self::Fsync),
            6 => Some(Self::PollAdd),
            7 => Some(Self::PollRemove),
            8 => Some(Self::Timeout),
            9 => Some(Self::TimeoutRemove),
            10 => Some(Self::AsyncCancel),
            11 => Some(Self::Send),
            12 => Some(Self::Recv),
            13 => Some(Self::Accept),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Fixed 64-byte little-endian header at the start of a shared guest `io_uring` region.
///
/// Layout (16 x `u32` = 64 bytes, 64-byte aligned in guest linear memory):
/// - `0..4`: `magic` (`URING_HEADER_MAGIC`)
/// - `4..8`: `version` (`URING_HEADER_VERSION`)
/// - `8..12`: `sq_head` (kernel-written consumer index)
/// - `12..16`: `sq_tail` (guest-written producer index)
/// - `16..20`: `cq_head` (guest-written consumer index)
/// - `20..24`: `cq_tail` (kernel-written producer index)
/// - `24..28`: `sq_mask` (`sq_entries - 1`)
/// - `28..32`: `cq_mask` (`cq_entries - 1`)
/// - `32..36`: `sq_entries`
/// - `36..40`: `cq_entries`
/// - `40..44`: `flags`
/// - `44..48`: `dropped`
/// - `48..52`: `cq_overflow`
/// - `52..56`: `sq_ring_off`
/// - `56..60`: `cq_ring_off`
/// - `60..64`: `reserved`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoUringHeader {
    pub magic: u32,
    pub version: u32,
    pub sq_head: u32,
    pub sq_tail: u32,
    pub cq_head: u32,
    pub cq_tail: u32,
    pub sq_mask: u32,
    pub cq_mask: u32,
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub dropped: u32,
    pub cq_overflow: u32,
    pub sq_ring_off: u32,
    pub cq_ring_off: u32,
    pub reserved: u32,
}

impl IoUringHeader {
    /// Byte offset of `sq_head` within the header.
    pub const OFF_SQ_HEAD: u32 = 8;
    /// Byte offset of `sq_tail` within the header.
    pub const OFF_SQ_TAIL: u32 = 12;
    /// Byte offset of `cq_head` within the header.
    pub const OFF_CQ_HEAD: u32 = 16;
    /// Byte offset of `cq_tail` within the header.
    pub const OFF_CQ_TAIL: u32 = 20;
    /// Byte offset of `dropped` within the header.
    pub const OFF_DROPPED: u32 = 44;
    /// Byte offset of `cq_overflow` within the header.
    pub const OFF_CQ_OVERFLOW: u32 = 48;

    pub const fn new(sq_entries: u32, cq_entries: u32, flags: u32) -> Self {
        let sq_ring_off = URING_HEADER_SIZE as u32;
        let cq_ring_off = sq_ring_off + sq_entries * (URING_SQE_SIZE as u32);
        Self {
            magic: URING_HEADER_MAGIC,
            version: URING_HEADER_VERSION,
            sq_head: 0,
            sq_tail: 0,
            cq_head: 0,
            cq_tail: 0,
            sq_mask: sq_entries.saturating_sub(1),
            cq_mask: cq_entries.saturating_sub(1),
            sq_entries,
            cq_entries,
            flags,
            dropped: 0,
            cq_overflow: 0,
            sq_ring_off,
            cq_ring_off,
            reserved: 0,
        }
    }

    pub fn to_words(&self) -> [u32; 16] {
        [
            self.magic,
            self.version,
            self.sq_head,
            self.sq_tail,
            self.cq_head,
            self.cq_tail,
            self.sq_mask,
            self.cq_mask,
            self.sq_entries,
            self.cq_entries,
            self.flags,
            self.dropped,
            self.cq_overflow,
            self.sq_ring_off,
            self.cq_ring_off,
            self.reserved,
        ]
    }

    pub fn from_words(words: &[u32]) -> Result<Self, Errno> {
        if words.len() < 16 {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            magic: words[0],
            version: words[1],
            sq_head: words[2],
            sq_tail: words[3],
            cq_head: words[4],
            cq_tail: words[5],
            sq_mask: words[6],
            cq_mask: words[7],
            sq_entries: words[8],
            cq_entries: words[9],
            flags: words[10],
            dropped: words[11],
            cq_overflow: words[12],
            sq_ring_off: words[13],
            cq_ring_off: words[14],
            reserved: words[15],
        })
    }

    pub fn encode(&self) -> [u8; URING_HEADER_SIZE] {
        let mut buf = [0u8; URING_HEADER_SIZE];
        let words = self.to_words();
        for (i, w) in words.iter().enumerate() {
            buf[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < URING_HEADER_SIZE {
            return Err(Errno::EINVAL);
        }
        let mut words = [0u32; 16];
        for (idx, slot) in words.iter_mut().enumerate() {
            *slot = u32::from_le_bytes([
                bytes[idx * 4],
                bytes[idx * 4 + 1],
                bytes[idx * 4 + 2],
                bytes[idx * 4 + 3],
            ]);
        }
        Self::from_words(&words)
    }
}

/// Fixed 64-byte little-endian Submission Queue Entry (SQE).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoUringSqe {
    pub opcode: u8,
    #[serde(default)]
    pub flags: u8,
    #[serde(default)]
    pub ioprio: u16,
    #[serde(default)]
    pub fd: i32,
    #[serde(default)]
    pub offset: u64,
    #[serde(default)]
    pub addr: u64,
    #[serde(default)]
    pub len: u32,
    #[serde(default)]
    pub op_flags: u32,
    #[serde(default)]
    pub user_data: u64,
    #[serde(default)]
    pub buf_index: u16,
    #[serde(default)]
    pub personality: u16,
    #[serde(default)]
    pub reserved: [u8; 20],
}

impl IoUringSqe {
    pub fn encode(&self) -> [u8; URING_SQE_SIZE] {
        let mut buf = [0u8; URING_SQE_SIZE];
        buf[0] = self.opcode;
        buf[1] = self.flags;
        buf[2..4].copy_from_slice(&self.ioprio.to_le_bytes());
        buf[4..8].copy_from_slice(&self.fd.to_le_bytes());
        buf[8..16].copy_from_slice(&self.offset.to_le_bytes());
        buf[16..24].copy_from_slice(&self.addr.to_le_bytes());
        buf[24..28].copy_from_slice(&self.len.to_le_bytes());
        buf[28..32].copy_from_slice(&self.op_flags.to_le_bytes());
        buf[32..40].copy_from_slice(&self.user_data.to_le_bytes());
        buf[40..42].copy_from_slice(&self.buf_index.to_le_bytes());
        buf[42..44].copy_from_slice(&self.personality.to_le_bytes());
        buf[44..64].copy_from_slice(&self.reserved);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < URING_SQE_SIZE {
            return Err(Errno::EINVAL);
        }
        let mut reserved = [0u8; 20];
        reserved.copy_from_slice(&bytes[44..64]);
        Ok(Self {
            opcode: bytes[0],
            flags: bytes[1],
            ioprio: u16::from_le_bytes([bytes[2], bytes[3]]),
            fd: i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            offset: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            addr: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            len: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            op_flags: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
            user_data: u64::from_le_bytes([
                bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38],
                bytes[39],
            ]),
            buf_index: u16::from_le_bytes([bytes[40], bytes[41]]),
            personality: u16::from_le_bytes([bytes[42], bytes[43]]),
            reserved,
        })
    }

    pub fn parsed_opcode(&self) -> Result<IoUringOpcode, Errno> {
        IoUringOpcode::from_u8(self.opcode).ok_or(Errno::EINVAL)
    }
}

/// Fixed 16-byte little-endian Completion Queue Entry (CQE).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoUringCqe {
    pub user_data: u64,
    pub result: i32,
    #[serde(default)]
    pub flags: u32,
}

impl IoUringCqe {
    pub fn encode(&self) -> [u8; URING_CQE_SIZE] {
        let mut buf = [0u8; URING_CQE_SIZE];
        buf[0..8].copy_from_slice(&self.user_data.to_le_bytes());
        buf[8..12].copy_from_slice(&self.result.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Errno> {
        if bytes.len() < URING_CQE_SIZE {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            user_data: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            result: i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            flags: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        })
    }
}

/// Compute exact required ring buffer byte size for `(sq_entries, cq_entries)`.
pub fn ring_layout(sq_entries: u32, cq_entries: u32) -> Result<(u32, u32, u32, u32, u32), Errno> {
    if sq_entries == 0 || sq_entries > MAX_SQ_ENTRIES || !sq_entries.is_power_of_two() {
        return Err(Errno::EINVAL);
    }
    let cq = if cq_entries == 0 {
        sq_entries.saturating_mul(2).min(MAX_CQ_ENTRIES)
    } else {
        cq_entries
    };
    if cq < sq_entries || cq > MAX_CQ_ENTRIES || !cq.is_power_of_two() {
        return Err(Errno::EINVAL);
    }
    let sq_off = URING_HEADER_SIZE as u32;
    let sq_bytes = sq_entries
        .checked_mul(URING_SQE_SIZE as u32)
        .ok_or(Errno::EINVAL)?;
    let cq_off = sq_off.checked_add(sq_bytes).ok_or(Errno::EINVAL)?;
    let cq_bytes = cq
        .checked_mul(URING_CQE_SIZE as u32)
        .ok_or(Errno::EINVAL)?;
    let total = cq_off.checked_add(cq_bytes).ok_or(Errno::EINVAL)?;
    Ok((sq_entries, cq, sq_off, cq_off, total))
}

/// Request payload for `URING_IOC_SETUP` on `/dev/io-uring`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringSetupRequest {
    pub sq_entries: u32,
    #[serde(default)]
    pub cq_entries: u32,
    /// Optional 64-byte-aligned guest linear memory address of the shared ring buffer (`0` for
    /// ioctl-only rings without a mapped guest buffer).
    #[serde(default)]
    pub ring_addr: u32,
    /// Byte length of the guest linear memory region starting at `ring_addr`.
    #[serde(default)]
    pub ring_bytes: u32,
    #[serde(default)]
    pub flags: u32,
}

/// Response payload for `URING_IOC_SETUP`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringSetupResponse {
    pub ring_fd: u32,
    pub ring_id: u64,
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub sq_ring_off: u32,
    pub cq_ring_off: u32,
    pub ring_bytes: u32,
}

/// Request payload for `URING_IOC_ENTER` ioctl fallback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringEnterRequest {
    #[serde(default)]
    pub sqes: Vec<IoUringSqe>,
    #[serde(default)]
    pub to_submit: u32,
    #[serde(default)]
    pub min_complete: u32,
    #[serde(default)]
    pub flags: u32,
}

/// Response payload for `URING_IOC_ENTER`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringEnterResponse {
    pub submitted: u32,
    pub cqes: Vec<IoUringCqe>,
    pub cq_overflow: u32,
    pub dropped: u32,
}

/// Request payload for `URING_IOC_REGISTER_FILES`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringRegisterFilesRequest {
    pub fds: Vec<i32>,
}

/// Request payload for `URING_IOC_REGISTER_EVENTFD`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringRegisterEventfdRequest {
    pub eventfd: u32,
}

/// Response payload for `URING_IOC_PARAMS`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UringParamsResponse {
    pub ring_id: u64,
    pub sq_entries: u32,
    pub cq_entries: u32,
    pub ring_addr: u32,
    pub ring_bytes: u32,
    pub sq_ring_off: u32,
    pub cq_ring_off: u32,
    pub sq_head: u32,
    pub cq_tail: u32,
    pub in_flight: u32,
    pub cq_ready: u32,
    pub cq_overflow: u32,
    pub dropped: u32,
    pub fixed_files: u32,
    pub has_eventfd: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_sqe_cqe_wire_roundtrip_and_layout_bounds() {
        let hdr = IoUringHeader::new(16, 32, 0);
        let raw_hdr = hdr.encode();
        assert_eq!(raw_hdr.len(), URING_HEADER_SIZE);
        let decoded_hdr = IoUringHeader::decode(&raw_hdr).unwrap();
        assert_eq!(decoded_hdr, hdr);
        assert_eq!(decoded_hdr.magic, URING_HEADER_MAGIC);
        assert_eq!(decoded_hdr.sq_mask, 15);
        assert_eq!(decoded_hdr.cq_mask, 31);
        assert_eq!(decoded_hdr.sq_ring_off, 64);
        assert_eq!(decoded_hdr.cq_ring_off, 64 + 16 * 64);

        let sqe = IoUringSqe {
            opcode: IoUringOpcode::Read.as_u8(),
            flags: IOSQE_FIXED_FILE,
            ioprio: 1,
            fd: 7,
            offset: 4096,
            addr: 0x20000,
            len: 512,
            op_flags: 0x10,
            user_data: 0xdead_beef_cafe_babe,
            buf_index: 2,
            personality: 0,
            reserved: [0u8; 20],
        };
        let raw_sqe = sqe.encode();
        assert_eq!(raw_sqe.len(), URING_SQE_SIZE);
        assert_eq!(IoUringSqe::decode(&raw_sqe).unwrap(), sqe);
        assert_eq!(sqe.parsed_opcode(), Ok(IoUringOpcode::Read));

        let cqe = IoUringCqe {
            user_data: 0xdead_beef_cafe_babe,
            result: -11,
            flags: IORING_CQE_F_MORE,
        };
        let raw_cqe = cqe.encode();
        assert_eq!(raw_cqe.len(), URING_CQE_SIZE);
        assert_eq!(IoUringCqe::decode(&raw_cqe).unwrap(), cqe);

        assert_eq!(ring_layout(0, 0), Err(Errno::EINVAL));
        assert_eq!(ring_layout(3, 8), Err(Errno::EINVAL));
        assert_eq!(ring_layout(512, 512), Err(Errno::EINVAL));
        assert_eq!(ring_layout(16, 8), Err(Errno::EINVAL));
        assert_eq!(ring_layout(16, 1024), Err(Errno::EINVAL));
        assert_eq!(
            ring_layout(16, 0).unwrap(),
            (16, 32, 64, 64 + 16 * 64, 64 + 16 * 64 + 32 * 16)
        );
    }

    #[test]
    fn dto_deny_unknown_fields_enforced() {
        let ok: UringSetupRequest =
            serde_json::from_str(r#"{"sq_entries":16,"cq_entries":32,"ring_addr":4096,"ring_bytes":2048}"#)
                .unwrap();
        assert_eq!(ok.sq_entries, 16);
        assert!(
            serde_json::from_str::<UringSetupRequest>(r#"{"sq_entries":16,"extra":1}"#).is_err()
        );
        assert!(
            serde_json::from_str::<UringRegisterFilesRequest>(r#"{"fds":[1],"extra":true}"#)
                .is_err()
        );
    }
}
