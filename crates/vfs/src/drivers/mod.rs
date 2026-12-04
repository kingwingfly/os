//! Virtual device drivers (mirroring Linux `drivers/`):
//! - `vblk`: virtual block & `os-cowfs` volume devices (`/dev/vdN`)
//! - `loopdev`: dynamic loop devices (`/dev/loop-control`, `/dev/loopN`)
//! - `dmcrypt`: kernel `dm-crypt` / LUKS2 device-mapper (`/dev/mapper/control`, `/dev/mapper/<name>`)
//! - `tundev`: L3 tenant overlay virtual NIC (`/dev/net/tun`)
//! - `guidev` & `gui_headless`: compositor display/input devices (`/dev/display`, `/dev/input`)

pub mod dmcrypt;
pub mod gui_headless;
pub mod guidev;
pub mod loopdev;
pub mod tundev;
pub mod vblk;
