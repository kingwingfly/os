//! Minimal `/dev/gui` kernel ioctl constants, seat identifiers, and length-prefixed JSON
//! wire framing (`Boundary::Gui` v1).
//!
//! Full seat messages, app-specific portals (`Files`, `Settings`, `Editor`, `Preview`, `Mounts`,
//! `Terminal`, `DesktopShell`), and document bundle verification live in `crates/gui-proto`
//! (`os-gui-proto`).

use crate::Errno;
use serde::{Serialize, de::DeserializeOwned};

pub const SOCKET: &str = "/run/gui/seat0.sock";
pub const MAX_FRAME: usize = 4 << 20;
pub const IDS_PER_SEAT: u64 = 1 << 20;
pub const MAX_SURFACES: usize = 64;

pub type SurfaceId = u64;
pub type LeaseId = u64;

pub mod gui_ioctl {
    pub const INFO: u32 = 0x4755_0001;
    pub const NEXT_EVENT: u32 = 0x4755_0002;
    pub const DISPLAY_CMD: u32 = 0x4755_0003;
    pub const BIND_SURFACE: u32 = 0x4755_0004;
    pub const SIMULATE_LOSS: u32 = 0x4755_0005;
    pub const READ_BUNDLE: u32 = 0x4755_0009;
    pub const ARM_PICK: u32 = 0x4755_0008;
    pub const CHECK_BUNDLE: u32 = 0x4755_0007;
    pub const POLL: u32 = 0x4755_0006;
    pub const WATCH_SHELL: u32 = 0x4755_000a;
    pub const TAKE_SHELL: u32 = 0x4755_000b;
    pub const PEER_ROLES: u32 = 0x4755_000c;
    pub const PIN_FD: u32 = 0x4755_000d;
    pub const UNPIN_SURFACE: u32 = 0x4755_000e;
}


pub fn frame<T: Serialize>(value: &T) -> Result<Vec<u8>, Errno> {
    let payload = serde_json::to_vec(value).map_err(|_| Errno::EINVAL)?;
    if payload.len() > MAX_FRAME {
        return Err(Errno::E2BIG);
    }
    let mut bytes = (payload.len() as u32).to_le_bytes().to_vec();
    bytes.extend(payload);
    Ok(bytes)
}
pub fn take_frame<T: DeserializeOwned>(bytes: &mut Vec<u8>) -> Result<Option<T>, Errno> {
    let Some(header) = bytes.get(..4) else {
        return Ok(None);
    };
    let len = u32::from_le_bytes(header.try_into().unwrap()) as usize;
    if len > MAX_FRAME {
        return Err(Errno::E2BIG);
    }
    let Some(raw) = bytes.get(4..4 + len) else {
        return Ok(None);
    };
    let value = serde_json::from_slice(raw).map_err(|_| Errno::EINVAL)?;
    bytes.drain(..4 + len);
    Ok(Some(value))
}

