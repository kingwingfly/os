//! Phase 10b (`#87`) `/dev/net/tun` L3 interface, tenant L3 overlay capability scope,
//! deterministic tenant subnet allocation (`10.64.0.0/10` + `fd50:6f73::/32`), shared L3
//! packet validation & anti-spoofing/cross-tenant firewall, and `OverlayRelay` wire codecs
//! (`docs/architecture/contract.md` §2.16, §6 `Boundary::Network` v1).

use crate::contract::NETWORK_VERSION;
use crate::{Errno, Error};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Active `Boundary::Network` v1 overlay wire protocol version.
pub const OVERLAY_VERSION: u32 = NETWORK_VERSION;

/// Canonical `/dev/net/tun` path and character device driver tag.
pub const TUN_DEV_PATH: &str = "/dev/net/tun";
pub const TUN_RDEV: &str = "net:tun";

/// Negotiable inner L3 TUN MTU bounds (RFC 8200 §5 IPv6 minimum 1280, WireGuard/overlay default
/// 1420, Ethernet 1500). Worst-case Pure-PQC `[0x02]` encapsulation adds
/// `OVERLAY_PQC_MTU_OVERHEAD = 288` B, yielding outer wire frames of `1568..=1788` B (default
/// `1708` B), all strictly within `OVERLAY_OUTER_WIRE_MAX_BYTES = 2048` B carried by
/// `OverlayRelay` WebSocket and WebRTC DataChannel SCTP (WebTransport datagrams dynamically inspect
/// `maxDatagramSize` and fall back to WS whenever a wire frame exceeds QUIC datagram PMTU).
pub const TUN_MIN_MTU: u16 = 1280;
/// Minimum valid inner TUN MTU for Pure-PQC overlays: strictly equals [`TUN_MIN_MTU`] (`1280` B)
/// so every dual-stack overlay TUN honors RFC 8200 §5's mandatory 1,280-byte IPv6 minimum link MTU.
pub const TUN_PQC_MIN_INNER_MTU: u16 = TUN_MIN_MTU;
pub const TUN_DEFAULT_MTU: u16 = 1420;
pub const TUN_MAX_MTU: u16 = 1500;

/// Maximum queued payload bytes per direction (RX and TX) on one `/dev/net/tun` open description.
pub const TUN_QUEUE_MAX_BYTES: usize = 1024 * 1024; // 1 MiB

/// Maximum concurrent TUN interfaces per OS instance.
pub const TUN_MAX_INTERFACES: usize = 16;

/// Server-enforced hard ceilings for `OverlayScope`.
pub const OVERLAY_MAX_INTERFACES_CEILING: u16 = 16;
pub const OVERLAY_MAX_BPS_CEILING: u64 = 16 * 1024 * 1024; // 16 MiB/s
pub const OVERLAY_DEFAULT_LEASE_TTL_SECS: u64 = 60;
pub const OVERLAY_MAX_NETWORKS: usize = 8;
pub const OVERLAY_MAX_PEER_CIDRS: usize = 16;

/// Legacy plaintext L3 frame tag (`0x01`) — REJECTED by Wave D Pure-PQC overlay relay & peers.
pub const OVERLAY_FRAME_L3_PACKET: u8 = 0x01;

/// Wave D encrypted Pure-PQC relay envelope tag (`0x02`):
/// `[0x02][src_id_len: u8][src_id][dst_id_len: u8][dst_id][pqc_tunnel_datagram]`.
pub const OVERLAY_FRAME_PQC_DATAGRAM: u8 = 0x02;

/// Canonical `pqc-tunnel` prologue `channel_kind` for Tenant L3 Overlay tunnels.
pub const OVERLAY_PROLOGUE_CHANNEL_KIND: &str = "overlay";

/// `pqc-tunnel` per-frame encryption overhead in bytes (`13`-byte header + `16`-byte AES-256-GCM tag).
pub const OVERLAY_PQC_FRAME_OVERHEAD: u16 = 29;

/// Maximum single endpoint ID length carried inside an `[0x02]` relay envelope (bytes).
pub const OVERLAY_ENDPOINT_ID_MAX_LEN: usize = 128;

/// Exact worst-case `[0x02]` envelope header budget in bytes:
/// `[0x02: 1][src_id_len: 1][src_id: <= 128][dst_id_len: 1][dst_id: <= 128] = 259` B.
pub const OVERLAY_PQC_ENVELOPE_HEADER_BUDGET: u16 =
    1 + 1 + (OVERLAY_ENDPOINT_ID_MAX_LEN as u16) + 1 + (OVERLAY_ENDPOINT_ID_MAX_LEN as u16);

/// Exact worst-case total inner-MTU overhead for Pure-PQC overlay datagrams
/// (`259` B max `[0x02]` envelope header + `29` B `pqc-tunnel` AEAD overhead = `288` B).
pub const OVERLAY_PQC_MTU_OVERHEAD: u16 =
    OVERLAY_PQC_ENVELOPE_HEADER_BUDGET + OVERLAY_PQC_FRAME_OVERHEAD;

/// Hard byte ceiling on a single `[0x02]` binary frame accepted by `OverlayRelay` DO
/// (comfortably covers `TUN_MAX_MTU` + piggybacked 49B `ClientFinished` + worst-case 288B
/// envelope/AEAD overhead = `1837` B, as well as 1568B ML-KEM-1024 PCS `RekeyInit`/`RekeyResp`
/// + 288B overhead = `1856` B).
pub const OVERLAY_MAX_PQC_DATAGRAM_BYTES: usize = 2048;

/// Authoritative outer wire envelope ceiling (bytes) guaranteed by reliable overlay carriers
/// (`OverlayRelay` WebSocket and WebRTC DataChannel SCTP).
pub const OVERLAY_OUTER_WIRE_MAX_BYTES: usize = OVERLAY_MAX_PQC_DATAGRAM_BYTES;

/// Minimum outer carrier wire MTU (bytes) required to encapsulate a full RFC 8200 §5 1,280-byte
/// IPv6 packet inside a worst-case `[0x02]` Pure-PQC envelope (`1280 + 288 = 1568` B).
pub const OVERLAY_MIN_OUTER_WIRE_MTU: u16 = TUN_MIN_MTU + OVERLAY_PQC_MTU_OVERHEAD;

const _: () = assert!(OVERLAY_MIN_OUTER_WIRE_MTU == 1568);
const _: () = assert!((OVERLAY_MIN_OUTER_WIRE_MTU as usize) <= OVERLAY_OUTER_WIRE_MAX_BYTES);
const _: () = assert!(
    (TUN_MAX_MTU as usize) + (OVERLAY_PQC_MTU_OVERHEAD as usize) + 49
        <= OVERLAY_OUTER_WIRE_MAX_BYTES
);
const _: () = assert!(1568 + (OVERLAY_PQC_MTU_OVERHEAD as usize) <= OVERLAY_OUTER_WIRE_MAX_BYTES);

/// Canonical FIPS 204 ML-DSA-87 encoded public key length (bytes).
pub const OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;

/// Canonical SHA-384 identity key ID length (bytes; 96 lowercase hex chars).
pub const OVERLAY_KEY_ID_LEN: usize = 48;

/// Fresh per-session `relay_session_nonce` length (bytes; 43-char unpadded base64url).
pub const OVERLAY_SESSION_NONCE_LEN: usize = 32;

/// Maximum serialized byte size of a `Signal` frame (32 KiB, accommodating PQC handshake flights).
pub const OVERLAY_SIGNAL_MAX_BYTES: usize = 32 * 1024;

/// Single-use WebSocket upgrade ticket TTL (seconds).
pub const OVERLAY_TICKET_TTL_SECS: u64 = 30;

/// Maximum concurrent active WebSockets inside one `OverlayRelay` DO shard.
pub const OVERLAY_MAX_SOCKETS_PER_DO: usize = 128;

/// Linux `TUNSETIFF` / `TUNGETIFF` / `TUNGETFEATURES` and OS-specific TUN inspection ioctls.
pub mod tun_ioctl {
    /// Linux `TUNSETIFF` (`_IOW('T', 202, int)`): attach an unbound `/dev/net/tun` clone fd.
    pub const TUNSETIFF: u32 = 0x4004_54ca;
    /// Linux `TUNGETIFF` (`_IOR('T', 210, unsigned int)`): query bound interface name & flags.
    pub const TUNGETIFF: u32 = 0x8004_54d2;
    /// Linux `TUNGETFEATURES` (`_IOR('T', 207, unsigned int)`): query supported `IFF_*` bits.
    pub const TUNGETFEATURES: u32 = 0x8004_54cf;
    /// OS-native query returning full [`super::TunInfo`] JSON.
    pub const TUN_IOC_INFO: u32 = 0x5457_0301;
    /// OS-native query returning [`super::TunStats`] packet/byte/drop counters.
    pub const TUN_IOC_STATS: u32 = 0x5457_0302;
    /// OS-native request updating interface MTU within `1280..=negotiated_max_mtu`.
    pub const TUN_IOC_SET_MTU: u32 = 0x5457_0303;

    /// Linux `IFF_TUN`: Layer-3 raw IP packets (no Ethernet header).
    pub const IFF_TUN: u16 = 0x0001;
    /// Linux `IFF_TAP`: Layer-2 Ethernet frames (explicitly unsupported — rejected with `EINVAL`).
    pub const IFF_TAP: u16 = 0x0002;
    /// Linux `IFF_NO_PI`: omit 4-byte Linux packet info header (required).
    pub const IFF_NO_PI: u16 = 0x1000;
    /// Exact required flag combination accepted by `TUNSETIFF`.
    pub const IFF_REQUIRED: u16 = IFF_TUN | IFF_NO_PI;

    /// Returns `true` if `request` is one of the `/dev/net/tun` ioctl command codes.
    pub const fn is_tun_ioctl(request: u32) -> bool {
        matches!(
            request,
            TUNSETIFF | TUNGETIFF | TUNGETFEATURES | TUN_IOC_INFO | TUN_IOC_STATS | TUN_IOC_SET_MTU
        )
    }
}

fn default_max_interfaces() -> u16 {
    OVERLAY_MAX_INTERFACES_CEILING
}

fn default_overlay_mtu() -> u16 {
    TUN_DEFAULT_MTU
}

fn default_overlay_network() -> String {
    "default".to_string()
}

/// Validate an overlay network name: `[a-z0-9_-]{1,32}`.
pub fn valid_overlay_network_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Validate an explicit TUN interface name (`^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`, max 15 ASCII bytes).
pub fn valid_tun_ifname(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 15
        && bytes[0].is_ascii_alphabetic()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

// =============================================================================
// CIDR Types & Deterministic Tenant Subnet Allocation
// =============================================================================

/// Canonical IPv4 CIDR block (`net` always masked to `prefix_len`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv4Cidr {
    pub net: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub const fn new(addr: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = ipv4_mask(prefix_len);
        let net = Ipv4Addr::from_bits(addr.to_bits() & mask);
        Some(Self { net, prefix_len })
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let (ip_str, pfx_str) = raw.split_once('/')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let pfx: u8 = pfx_str.parse().ok()?;
        Self::new(ip, pfx)
    }

    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        let mask = ipv4_mask(self.prefix_len);
        (ip.to_bits() & mask) == self.net.to_bits()
    }

    pub const fn covers(self, other: Self) -> bool {
        self.prefix_len <= other.prefix_len && self.contains(other.net)
    }

    pub const fn intersect(self, other: Self) -> Option<Self> {
        if self.covers(other) {
            Some(other)
        } else if other.covers(self) {
            Some(self)
        } else {
            None
        }
    }

    pub const fn network_addr(self) -> Ipv4Addr {
        self.net
    }

    pub const fn broadcast_addr(self) -> Ipv4Addr {
        let mask = ipv4_mask(self.prefix_len);
        Ipv4Addr::from_bits(self.net.to_bits() | !mask)
    }

    pub const fn gateway_addr(self) -> Option<Ipv4Addr> {
        if self.prefix_len >= 31 {
            return None;
        }
        Some(Ipv4Addr::from_bits(self.net.to_bits() + 1))
    }

    /// Returns `true` if `ip` is a valid assignable host address inside this subnet
    /// (strictly inside the CIDR, not network `.0`, not gateway `.1`, not broadcast `.255`).
    pub const fn is_valid_host_ip(self, ip: Ipv4Addr) -> bool {
        if self.prefix_len >= 30 || !self.contains(ip) {
            return false;
        }
        let bits = ip.to_bits();
        let net = self.net.to_bits();
        let bcast = self.broadcast_addr().to_bits();
        bits > net + 1 && bits < bcast
    }

    /// Return the `idx`-th host IP (`0`-based -> `.2`, `1` -> `.3`, ...).
    pub const fn host_ip(self, idx: u32) -> Option<Ipv4Addr> {
        if self.prefix_len >= 30 {
            return None;
        }
        let host_bits = 32 - self.prefix_len;
        let max_hosts = (1u32 << host_bits).saturating_sub(3); // excludes .0, .1 (gw), .255 (bcast)
        if idx >= max_hosts {
            return None;
        }
        Some(Ipv4Addr::from_bits(self.net.to_bits() + 2 + idx))
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix_len)
    }
}

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

/// Canonical IPv6 CIDR block (`net` always masked to `prefix_len`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ipv6Cidr {
    pub net: Ipv6Addr,
    pub prefix_len: u8,
}

impl Ipv6Cidr {
    pub const fn new(addr: Ipv6Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 128 {
            return None;
        }
        let mask = ipv6_mask(prefix_len);
        let net = Ipv6Addr::from_bits(addr.to_bits() & mask);
        Some(Self { net, prefix_len })
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let (ip_str, pfx_str) = raw.split_once('/')?;
        let ip: Ipv6Addr = ip_str.parse().ok()?;
        let pfx: u8 = pfx_str.parse().ok()?;
        Self::new(ip, pfx)
    }

    pub const fn contains(self, ip: Ipv6Addr) -> bool {
        let mask = ipv6_mask(self.prefix_len);
        (ip.to_bits() & mask) == self.net.to_bits()
    }

    pub const fn covers(self, other: Self) -> bool {
        self.prefix_len <= other.prefix_len && self.contains(other.net)
    }

    pub const fn intersect(self, other: Self) -> Option<Self> {
        if self.covers(other) {
            Some(other)
        } else if other.covers(self) {
            Some(self)
        } else {
            None
        }
    }

    /// Subnet router-anycast address (all-zeros host bits).
    pub const fn network_addr(self) -> Ipv6Addr {
        self.net
    }

    pub const fn gateway_addr(self) -> Option<Ipv6Addr> {
        if self.prefix_len >= 127 {
            return None;
        }
        Some(Ipv6Addr::from_bits(self.net.to_bits() + 1))
    }

    /// Return the `idx`-th host IP (`0`-based -> `::2`, `1` -> `::3`, ...).
    pub const fn host_ip(self, idx: u16) -> Option<Ipv6Addr> {
        if self.prefix_len > 64 {
            return None;
        }
        let host = (idx as u128) + 2;
        if host > 0xfffe {
            return None;
        }
        Some(Ipv6Addr::from_bits(self.net.to_bits() | host))
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.net, self.prefix_len)
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Dual-stack IPv4 or IPv6 CIDR block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpCidr {
    V4(Ipv4Cidr),
    V6(Ipv6Cidr),
}

impl IpCidr {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.contains(':') {
            Ipv6Cidr::parse(raw).map(Self::V6)
        } else {
            Ipv4Cidr::parse(raw).map(Self::V4)
        }
    }

    pub const fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4(c), IpAddr::V4(a)) => c.contains(a),
            (Self::V6(c), IpAddr::V6(a)) => c.contains(a),
            _ => false,
        }
    }

    pub const fn intersect(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::V4(a), Self::V4(b)) => match a.intersect(b) {
                Some(c) => Some(Self::V4(c)),
                None => None,
            },
            (Self::V6(a), Self::V6(b)) => match a.intersect(b) {
                Some(c) => Some(Self::V6(c)),
                None => None,
            },
            _ => None,
        }
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(c) => fmt::Display::fmt(c, f),
            Self::V6(c) => fmt::Display::fmt(c, f),
        }
    }
}

// =============================================================================
// Capability Scope (`RemoteScope.overlay`)
// =============================================================================

/// Explicit tenant L3 overlay capability embedded in `RemoteScope.overlay`
/// (strictly default-deny when `None`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayScope {
    /// Non-empty permitted overlay network names (`[a-z0-9_-]{1,32}`, e.g. `["default"]`).
    pub networks: Vec<String>,
    /// Max concurrent TUN/overlay endpoints (`1..=16`).
    #[serde(default = "default_max_interfaces")]
    pub max_interfaces: u16,
    /// Max negotiated MTU ceiling (`1280..=1500`, default `1420`).
    #[serde(default = "default_overlay_mtu")]
    pub max_mtu: u16,
    /// Optional per-endpoint bandwidth ceiling (bytes/sec, clamped to 16 MiB/s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_sec: Option<u64>,
    /// Permits `os-cni` / kubelet pod IPAM allocation on bound node.
    #[serde(default)]
    pub cni_ipam: bool,
    /// Optional peer destination CIDR allowlist inside tenant subnet (empty = entire tenant CIDR).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_peer_cidrs: Vec<String>,
}

impl OverlayScope {
    /// Default single-network scope for an authenticated tenant user or service (`"default"`).
    pub fn default_network() -> Self {
        Self {
            networks: vec!["default".to_string()],
            max_interfaces: OVERLAY_MAX_INTERFACES_CEILING,
            max_mtu: TUN_DEFAULT_MTU,
            max_bytes_per_sec: None,
            cni_ipam: false,
            allowed_peer_cidrs: Vec::new(),
        }
    }

    /// Maximum overlay scope ceiling for an enrolled worker node (`RemoteScope::node_ceiling`).
    /// Never granted silently unless the caller explicitly requests `scope.overlay = Some(...)`
    /// (which is then intersected with this ceiling via `.attenuate()`).
    pub fn node_ceiling() -> Self {
        Self {
            networks: vec!["default".to_string()],
            max_interfaces: OVERLAY_MAX_INTERFACES_CEILING,
            max_mtu: TUN_MAX_MTU,
            max_bytes_per_sec: Some(OVERLAY_MAX_BPS_CEILING),
            cni_ipam: true,
            allowed_peer_cidrs: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.networks.is_empty() || self.max_interfaces == 0
    }

    pub fn allows_network(&self, network: &str) -> bool {
        valid_overlay_network_name(network) && self.networks.iter().any(|n| n == network)
    }

    pub fn validate(&self) -> Result<(), Error> {
        if self.networks.is_empty() || self.networks.len() > OVERLAY_MAX_NETWORKS {
            return Err(Error::because(
                Errno::EINVAL,
                "overlay scope must specify 1..=8 valid network names",
            ));
        }
        if !self.networks.iter().all(|n| valid_overlay_network_name(n)) {
            return Err(Error::because(
                Errno::EINVAL,
                "invalid overlay network name in scope",
            ));
        }
        if self.max_interfaces == 0 || self.max_interfaces > OVERLAY_MAX_INTERFACES_CEILING {
            return Err(Error::because(
                Errno::EINVAL,
                "overlay max_interfaces must be in 1..=16",
            ));
        }
        if !(TUN_MIN_MTU..=TUN_MAX_MTU).contains(&self.max_mtu) {
            return Err(Error::because(
                Errno::EINVAL,
                "overlay max_mtu must be in 1280..=1500",
            ));
        }
        if self.max_bytes_per_sec == Some(0) {
            return Err(Error::because(
                Errno::EINVAL,
                "overlay max_bytes_per_sec must be non-zero",
            ));
        }
        if self.allowed_peer_cidrs.len() > OVERLAY_MAX_PEER_CIDRS {
            return Err(Error::because(
                Errno::EINVAL,
                "too many allowed_peer_cidrs entries",
            ));
        }
        for cidr in &self.allowed_peer_cidrs {
            if IpCidr::parse(cidr).is_none() {
                return Err(Error::because(
                    Errno::EINVAL,
                    format!("invalid CIDR '{cidr}' in overlay allowed_peer_cidrs"),
                ));
            }
        }
        Ok(())
    }

    /// Return a validated & server-ceiling-clamped copy of this scope.
    pub fn clamped(&self) -> Result<Self, Error> {
        self.validate()?;
        let mut networks = Vec::with_capacity(self.networks.len());
        for n in &self.networks {
            if !networks.contains(n) {
                networks.push(n.clone());
            }
        }
        let mut cidrs = Vec::with_capacity(self.allowed_peer_cidrs.len());
        for raw in &self.allowed_peer_cidrs {
            let canonical = IpCidr::parse(raw)
                .ok_or_else(|| Error::because(Errno::EINVAL, "invalid CIDR"))?
                .to_string();
            if !cidrs.contains(&canonical) {
                cidrs.push(canonical);
            }
        }
        Ok(Self {
            networks,
            max_interfaces: self.max_interfaces.clamp(1, OVERLAY_MAX_INTERFACES_CEILING),
            max_mtu: self.max_mtu.clamp(TUN_MIN_MTU, TUN_MAX_MTU),
            max_bytes_per_sec: self
                .max_bytes_per_sec
                .map(|b| b.clamp(1, OVERLAY_MAX_BPS_CEILING)),
            cni_ipam: self.cni_ipam,
            allowed_peer_cidrs: cidrs,
        })
    }

    /// Parse `allowed_peer_cidrs` into typed [`IpCidr`] entries.
    pub fn parsed_peer_cidrs(&self) -> Result<Vec<IpCidr>, Error> {
        let mut out = Vec::with_capacity(self.allowed_peer_cidrs.len());
        for raw in &self.allowed_peer_cidrs {
            let c =
                IpCidr::parse(raw).ok_or_else(|| Error::because(Errno::EINVAL, "invalid CIDR"))?;
            out.push(c);
        }
        Ok(out)
    }

    pub fn contains(&self, child: &Self) -> bool {
        self.validate().is_ok()
            && child.validate().is_ok()
            && child.networks.iter().all(|n| self.networks.contains(n))
            && child.max_interfaces <= self.max_interfaces
            && child.max_mtu <= self.max_mtu
            && self
                .max_bytes_per_sec
                .is_none_or(|max| child.max_bytes_per_sec.is_some_and(|n| n <= max))
            && (!child.cni_ipam || self.cni_ipam)
            && (self.allowed_peer_cidrs.is_empty()
                || (!child.allowed_peer_cidrs.is_empty()
                    && child.allowed_peer_cidrs.iter().all(|c| {
                        IpCidr::parse(c).is_some_and(|inner| {
                            self.allowed_peer_cidrs.iter().any(|p| {
                                IpCidr::parse(p).and_then(|outer| outer.intersect(inner))
                                    == Some(inner)
                            })
                        })
                    })))
    }

    /// Monotonic attenuation: derived scope can NEVER exceed `self` or server ceilings.
    pub fn attenuate(&self, requested: &OverlayScope) -> Option<OverlayScope> {
        let parent = self.clamped().ok()?;
        let req = requested.clamped().ok()?;

        // Exact set intersection on network names (must be non-empty).
        let networks: Vec<String> = req
            .networks
            .iter()
            .filter(|n| parent.networks.contains(n))
            .cloned()
            .collect();
        if networks.is_empty() {
            return None;
        }

        let max_interfaces = parent
            .max_interfaces
            .min(req.max_interfaces)
            .clamp(1, OVERLAY_MAX_INTERFACES_CEILING);
        let max_mtu = parent.max_mtu.min(req.max_mtu);
        if !(TUN_MIN_MTU..=TUN_MAX_MTU).contains(&max_mtu) {
            return None;
        }
        let max_bytes_per_sec = match (parent.max_bytes_per_sec, req.max_bytes_per_sec) {
            (Some(a), Some(b)) => Some(a.min(b).clamp(1, OVERLAY_MAX_BPS_CEILING)),
            (Some(a), None) | (None, Some(a)) => Some(a.clamp(1, OVERLAY_MAX_BPS_CEILING)),
            (None, None) => None,
        };
        let cni_ipam = parent.cni_ipam && req.cni_ipam;

        let allowed_peer_cidrs = if parent.allowed_peer_cidrs.is_empty() {
            req.allowed_peer_cidrs
        } else if req.allowed_peer_cidrs.is_empty() {
            parent.allowed_peer_cidrs
        } else {
            let p_cidrs: Vec<IpCidr> = parent
                .allowed_peer_cidrs
                .iter()
                .filter_map(|s| IpCidr::parse(s))
                .collect();
            let r_cidrs: Vec<IpCidr> = req
                .allowed_peer_cidrs
                .iter()
                .filter_map(|s| IpCidr::parse(s))
                .collect();
            let mut out = Vec::new();
            for pc in &p_cidrs {
                for rc in &r_cidrs {
                    if let Some(inter) = pc.intersect(*rc) {
                        let s = inter.to_string();
                        if !out.contains(&s) {
                            out.push(s);
                        }
                    }
                }
            }
            if out.is_empty() || out.len() > OVERLAY_MAX_PEER_CIDRS {
                return None;
            }
            out
        };

        Some(OverlayScope {
            networks,
            max_interfaces,
            max_mtu,
            max_bytes_per_sec,
            cni_ipam,
            allowed_peer_cidrs,
        })
    }
}

// =============================================================================
// `/dev/net/tun` Ioctl Request/Response & Stats Schemas
// =============================================================================

/// Request payload for `TUNSETIFF` (`0x4004_54ca`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunSetIffReq {
    /// Interface name (`""` or `"tun%d"` auto-allocates lowest free `tun0..tun15`, or explicit
    /// `^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`).
    #[serde(default)]
    pub name: String,
    /// Must strictly equal `IFF_TUN | IFF_NO_PI` (`0x1001`).
    pub flags: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_ip: Option<String>,
}

/// Parse a `TUNSETIFF` ioctl payload accepting either:
/// - JSON [`TunSetIffReq`]
/// - Raw 40-byte Linux `struct ifreq` (`[u8; 40]`: 16-byte NUL-terminated `ifr_name`, LE `u16` `ifr_flags`)
/// - JSON array of 40 bytes or JSON `{"ifreq_b64": "<base64 of 40 bytes>"}`.
pub fn parse_tun_set_iff_payload(payload: &[u8]) -> Result<TunSetIffReq, Errno> {
    if payload.len() == 40 && !payload.starts_with(b"{") && !payload.starts_with(b"[") {
        return parse_linux_ifreq(payload);
    }
    if let Ok(req) = serde_json::from_slice::<TunSetIffReq>(payload) {
        return Ok(req);
    }
    if let Ok(raw_vec) = serde_json::from_slice::<Vec<u8>>(payload)
        && raw_vec.len() == 40
    {
        return parse_linux_ifreq(&raw_vec);
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct B64Ifreq {
        ifreq_b64: String,
    }
    if let Ok(b64) = serde_json::from_slice::<B64Ifreq>(payload)
        && let Ok(raw) = STANDARD.decode(&b64.ifreq_b64)
        && raw.len() == 40
    {
        return parse_linux_ifreq(&raw);
    }
    Err(Errno::EINVAL)
}

fn parse_linux_ifreq(raw: &[u8]) -> Result<TunSetIffReq, Errno> {
    if raw.len() < 18 {
        return Err(Errno::EINVAL);
    }
    let name_field = &raw[..16];
    let nul_pos = name_field.iter().position(|&b| b == 0).unwrap_or(16);
    if nul_pos == 16 {
        // Linux IFNAMSIZ is 16 including NUL terminator (max 15 chars).
        return Err(Errno::EINVAL);
    }
    let name = std::str::from_utf8(&name_field[..nul_pos])
        .map_err(|_| Errno::EINVAL)?
        .to_string();
    let flags = u16::from_le_bytes([raw[16], raw[17]]);
    Ok(TunSetIffReq {
        name,
        flags,
        mtu: None,
        network: None,
        static_ip: None,
    })
}

/// Response returned by `TUNSETIFF`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunSetIffResp {
    pub name: String,
    pub flags: u16,
    pub mtu: u16,
    pub ip: String,
    pub prefix_len: u8,
    pub gateway: String,
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    pub tenant: String,
    pub network: String,
    pub endpoint_id: String,
    pub lease_id: u64,
}

/// Response returned by `TUNGETIFF`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunGetIffResp {
    pub name: String,
    pub flags: u16,
}

/// Operational state of a bound TUN interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunState {
    Up,
    Hungup,
}

/// Full metadata returned by `TUN_IOC_INFO`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunInfo {
    pub name: String,
    pub flags: u16,
    pub mtu: u16,
    pub ip: String,
    pub prefix_len: u8,
    pub gateway: String,
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    pub tenant: String,
    pub network: String,
    pub endpoint_id: String,
    pub lease_id: u64,
    pub state: TunState,
    pub rx_queued_bytes: usize,
    pub tx_queued_bytes: usize,
    pub queue_max_bytes: usize,
}

/// Per-interface L3 packet/byte/drop counters returned by `TUN_IOC_STATS`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunStats {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_dropped_spoofed_src: u64,
    pub tx_dropped_cross_tenant: u64,
    pub tx_dropped_outside_cidr: u64,
    pub tx_dropped_malformed: u64,
    pub tx_dropped_self_loop: u64,
    pub tx_dropped_queue_full: u64,
    pub tx_dropped_no_route: u64,
    pub rx_dropped_queue_full: u64,
    pub rx_dropped_policy: u64,
    pub rx_truncated_reads: u64,
}

/// Request payload for `TUN_IOC_SET_MTU`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunSetMtuReq {
    pub mtu: u16,
}

// =============================================================================
// ClusterState IPAM & Endpoint Records
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    MalformedHeader,
    UnsupportedIpVersion,
    ExceedsMtu,
    ForbiddenAddress,
    SpoofedSource,
    SelfLoop,
    CrossTenant,
    OutsideCidr,
    RxPolicyDenied,
}

impl DropReason {
    /// Local POSIX errno returned synchronously on `write()` to `/dev/net/tun` for header/MTU
    /// errors (`EINVAL` / `EMSGSIZE`). Policy drops (spoofed source, cross-tenant, self-loop,
    /// outside-CIDR) are dropped silently after incrementing stats, mirroring Linux netfilter/TUN
    /// behavior (so callers can observe drop counters without crashing packet loops).
    pub const fn local_write_errno(self) -> Option<Errno> {
        match self {
            Self::ExceedsMtu => Some(Errno::EMSGSIZE),
            Self::MalformedHeader | Self::UnsupportedIpVersion => Some(Errno::EINVAL),
            _ => None,
        }
    }
}

// =============================================================================
// Worker Overlay Edge Gateway & `OverlayRelay` DO Wire Protocol
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayAttachRequest {
    #[serde(default = "default_overlay_network")]
    pub network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ifname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayAttachReply {
    pub version: u32,
    pub ticket: String,
    pub tenant: String,
    pub network: String,
    pub endpoint_id: String,
    pub ip: String,
    pub prefix_len: u8,
    pub gateway: String,
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    pub mtu: u16,
    pub lease_id: u64,
    pub lease_ttl_secs: u64,
    pub expires_at: u64,
    pub ws_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webtransport_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayRenewRequest {
    pub endpoint_id: String,
    pub lease_id: u64,
    #[serde(default = "default_overlay_network")]
    pub network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayRenewReply {
    pub version: u32,
    pub endpoint_id: String,
    pub lease_id: u64,
    pub lease_ttl_secs: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayDetachRequest {
    pub endpoint_id: String,
    pub lease_id: u64,
    #[serde(default = "default_overlay_network")]
    pub network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub endpoint_id: String,
    /// Peer's leased IPv4 address, present **only** when IPv4 is mutually permitted between this
    /// peer and the recipient endpoint's `allowed_peer_cidrs` policy (omitted / `None` otherwise
    /// so receivers strictly drop rogue IPv4 packets even under an unrestricted local policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Peer's leased IPv6 address, present **only** when IPv6 is mutually permitted between this
    /// peer and the recipient endpoint's `allowed_peer_cidrs` policy (omitted / `None` otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    pub host_kind: String,
    pub mtu: u16,
    /// Peer's 2592-byte ML-DSA-87 public key encoded as canonical unpadded base64url.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_87_pk_b64: Option<String>,
    /// 96-hex-character `SHA-384(ml_dsa_87_pk)` identity key identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id_hex: Option<String>,
    /// Fresh per-session 32-byte relay session nonce (unpadded base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_session_nonce: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub dropped_spoofed_src: u64,
    pub dropped_cross_tenant: u64,
    pub dropped_outside_cidr: u64,
    pub dropped_malformed: u64,
    pub dropped_no_route: u64,
    pub active_peers: u32,
}

/// Client-to-server JSON control / WebRTC signaling frame on `/api/overlay/connect`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OverlayClientFrame {
    Hello {
        versions: Vec<u32>,
        /// Client's 2592-byte ML-DSA-87 public key (canonical unpadded base64url).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ml_dsa_87_pk_b64: Option<String>,
    },
    Signal {
        to_endpoint_id: String,
        payload: serde_json::Value,
    },
    KeepAlive {
        seq: u64,
    },
    Stats {},
}

/// Server-to-client JSON control / WebRTC signaling frame on `/api/overlay/connect`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OverlayServerFrame {
    Welcome {
        version: u32,
        tenant: String,
        network: String,
        endpoint_id: String,
        ip: String,
        cidr: String,
        gateway: String,
        mtu: u16,
        lease_id: u64,
        /// Fresh per-session 32-byte relay session nonce (unpadded base64url) bound into
        /// `pqc_tunnel::build_prologue("overlay", ...)`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_session_nonce: Option<String>,
        /// Authoritative effective credential `allowed_peer_cidrs` policy propagated from the
        /// server-verified relay ticket (empty = full tenant subnet; non-empty = strict
        /// per-IP-family egress destination AND ingress source allowlist).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_peer_cidrs: Vec<String>,
        peers: Vec<PeerInfo>,
    },
    PeerJoined(PeerInfo),
    PeerLeft {
        endpoint_id: String,
        ip: String,
    },
    Signal {
        from_endpoint_id: String,
        payload: serde_json::Value,
    },
    KeepAliveAck {
        seq: u64,
        lease_expires_at: u64,
    },
    StatsReply(OverlayStats),
    DropNotice {
        reason: DropReason,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        src: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dst: Option<String>,
    },
    Error {
        errno: Errno,
        message: String,
        /// Target peer endpoint ID when this error pertains to a peer-directed signal or datagram
        /// (e.g. `EAGAIN` rate-limit rejection so clients target the exact peer instead of guessing).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_endpoint_id: Option<String>,
        /// Signal payload type (e.g. `"pqc_hello"`, `"pqc_server_hello"`, `"pqc_client_finished"`,
        /// `"offer"`, `"candidate"`) when this error pertains to an `OverlayClientFrame::Signal`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signal_kind: Option<String>,
    },
}

impl OverlayServerFrame {
    /// Construct a general `OverlayServerFrame::Error` without peer/signal metadata.
    pub fn error(errno: Errno, message: impl Into<String>) -> Self {
        Self::Error {
            errno,
            message: message.into(),
            to_endpoint_id: None,
            signal_kind: None,
        }
    }
}

/// Canonical `channel_id` bound into `pqc_tunnel::build_prologue("overlay", ...)` across both
/// browser and native peers (`"{tenant}/{network}"`).
pub fn overlay_channel_id(tenant: &str, network: &str) -> String {
    format!("{tenant}/{network}")
}

/// Validate an endpoint ID carried inside an `[0x02]` relay envelope.
pub fn valid_overlay_envelope_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= OVERLAY_ENDPOINT_ID_MAX_LEN
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
}

/// Compute the exact inner TUN MTU ceiling guaranteeing that an encrypted `[0x02]` envelope
/// fits within `min(outer_wire_mtu, OVERLAY_OUTER_WIRE_MAX_BYTES)` even for worst-case
/// `OVERLAY_ENDPOINT_ID_MAX_LEN` (`128` B) source and destination endpoint IDs
/// (`1 + 1 + 128 + 1 + 128 + 29 = 288` B overhead).
///
/// NEVER reports an inner MTU above `outer_wire_mtu.saturating_sub(OVERLAY_PQC_MTU_OVERHEAD)`
/// (returns `0` if `local_id_len > OVERLAY_ENDPOINT_ID_MAX_LEN` or `outer_wire_mtu <= 288`).
pub fn effective_pqc_inner_mtu(outer_wire_mtu: u16, local_id_len: usize) -> u16 {
    if local_id_len > OVERLAY_ENDPOINT_ID_MAX_LEN {
        return 0;
    }
    let clamped_outer = outer_wire_mtu.min(OVERLAY_OUTER_WIRE_MAX_BYTES as u16);
    clamped_outer
        .saturating_sub(OVERLAY_PQC_MTU_OVERHEAD)
        .min(TUN_MAX_MTU)
}

/// Checked variant of [`effective_pqc_inner_mtu`] returning `None` when `local_id_len` exceeds
/// `OVERLAY_ENDPOINT_ID_MAX_LEN` or `outer_wire_mtu` is below [`OVERLAY_MIN_OUTER_WIRE_MTU`]
/// (`1280 + 288 = 1568` B), ensuring every valid dual-stack overlay link honors RFC 8200 §5's
/// 1,280-byte IPv6 minimum inner MTU while fitting its exact 288-byte worst-case `[0x02]` envelope.
pub fn checked_pqc_inner_mtu(outer_wire_mtu: u16, local_id_len: usize) -> Option<u16> {
    let inner = effective_pqc_inner_mtu(outer_wire_mtu, local_id_len);
    (inner >= TUN_MIN_MTU).then_some(inner)
}

/// Derive the worst-case `[0x02]` outer wire envelope byte size for an inner L3 TUN MTU in
/// `TUN_MIN_MTU..=TUN_MAX_MTU` (`1280..=1500`), returning `None` if `local_id_len` exceeds
/// `OVERLAY_ENDPOINT_ID_MAX_LEN`, `inner_mtu` violates RFC 8200 §5 (`< 1280`) or exceeds
/// `TUN_MAX_MTU` (`1500`), or `inner_mtu + 288 > OVERLAY_OUTER_WIRE_MAX_BYTES` (`2048`).
pub fn pqc_outer_wire_mtu_for_inner(inner_mtu: u16, local_id_len: usize) -> Option<u16> {
    if local_id_len > OVERLAY_ENDPOINT_ID_MAX_LEN || !(TUN_MIN_MTU..=TUN_MAX_MTU).contains(&inner_mtu)
    {
        return None;
    }
    let outer = inner_mtu.checked_add(OVERLAY_PQC_MTU_OVERHEAD)?;
    (usize::from(outer) <= OVERLAY_OUTER_WIRE_MAX_BYTES).then_some(outer)
}

/// Negotiate the effective inner L3 TUN MTU from a requested/authorized inner MTU (`1280..=1500`)
/// and a carrier's outer wire ceiling (default [`OVERLAY_OUTER_WIRE_MAX_BYTES`] = `2048` B).
///
/// Guarantees BOTH invariants simultaneously:
/// - RFC 8200 §5: `1280 <= inner_mtu <= 1500` (rejects `None` if `< 1280` or `> 1500`, or if
///   `carrier_outer_wire_max < 1568`).
/// - Exact 288-byte worst-case envelope budget: `inner_mtu + 288 <= min(carrier_outer_wire_max, 2048)`.
pub fn negotiated_pqc_inner_mtu(
    requested_inner_mtu: u16,
    carrier_outer_wire_max: u16,
    local_id_len: usize,
) -> Option<u16> {
    if !(TUN_MIN_MTU..=TUN_MAX_MTU).contains(&requested_inner_mtu) {
        return None;
    }
    let carrier_inner_cap = checked_pqc_inner_mtu(carrier_outer_wire_max, local_id_len)?;
    let inner = requested_inner_mtu.min(carrier_inner_cap);
    (inner >= TUN_MIN_MTU).then_some(inner)
}

/// Decoded Wave D Pure-PQC overlay binary envelope (`[0x02]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OverlayPqcEnvelope<'a> {
    pub src_id: &'a str,
    pub dst_id: &'a str,
    pub payload: &'a [u8],
}

/// Encode an encrypted `pqc-tunnel` datagram into the canonical `[0x02]` overlay envelope:
/// `[0x02][src_id_len: u8][src_id][dst_id_len: u8][dst_id][pqc_tunnel_datagram]`.
pub fn encode_overlay_pqc_envelope(
    src_id: &str,
    dst_id: &str,
    payload: &[u8],
) -> Result<Vec<u8>, DropReason> {
    if !valid_overlay_envelope_id(src_id) || !valid_overlay_envelope_id(dst_id) {
        return Err(DropReason::MalformedHeader);
    }
    if src_id == dst_id {
        return Err(DropReason::SelfLoop);
    }
    if payload.is_empty() {
        return Err(DropReason::MalformedHeader);
    }
    let total = 3usize
        .checked_add(src_id.len())
        .and_then(|n| n.checked_add(dst_id.len()))
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(DropReason::ExceedsMtu)?;
    if total > OVERLAY_MAX_PQC_DATAGRAM_BYTES {
        return Err(DropReason::ExceedsMtu);
    }
    let mut out = Vec::with_capacity(total);
    out.push(OVERLAY_FRAME_PQC_DATAGRAM);
    out.push(src_id.len() as u8);
    out.extend_from_slice(src_id.as_bytes());
    out.push(dst_id.len() as u8);
    out.extend_from_slice(dst_id.as_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode and strictly validate a Wave D `[0x02]` encrypted overlay envelope.
///
/// Explicitly rejects legacy plaintext `[0x01]` frames (zero backwards compatibility).
pub fn decode_overlay_pqc_envelope(frame: &[u8]) -> Result<OverlayPqcEnvelope<'_>, DropReason> {
    if frame.len() > OVERLAY_MAX_PQC_DATAGRAM_BYTES {
        return Err(DropReason::ExceedsMtu);
    }
    if frame.len() < 4 || frame[0] != OVERLAY_FRAME_PQC_DATAGRAM {
        return Err(DropReason::MalformedHeader);
    }
    let src_len = frame[1] as usize;
    if src_len == 0 || src_len > OVERLAY_ENDPOINT_ID_MAX_LEN {
        return Err(DropReason::MalformedHeader);
    }
    let dst_len_pos = 2 + src_len;
    if dst_len_pos >= frame.len() {
        return Err(DropReason::MalformedHeader);
    }
    let src_id =
        std::str::from_utf8(&frame[2..dst_len_pos]).map_err(|_| DropReason::MalformedHeader)?;
    if !valid_overlay_envelope_id(src_id) {
        return Err(DropReason::MalformedHeader);
    }
    let dst_len = frame[dst_len_pos] as usize;
    if dst_len == 0 || dst_len > OVERLAY_ENDPOINT_ID_MAX_LEN {
        return Err(DropReason::MalformedHeader);
    }
    let payload_pos = dst_len_pos + 1 + dst_len;
    if payload_pos >= frame.len() {
        return Err(DropReason::MalformedHeader);
    }
    let dst_id = std::str::from_utf8(&frame[dst_len_pos + 1..payload_pos])
        .map_err(|_| DropReason::MalformedHeader)?;
    if !valid_overlay_envelope_id(dst_id) {
        return Err(DropReason::MalformedHeader);
    }
    Ok(OverlayPqcEnvelope {
        src_id,
        dst_id,
        payload: &frame[payload_pos..],
    })
}

/// Encode a legacy raw L3 IPv4/IPv6 packet (`[0x01][pkt]`).
/// Retained only for negative rejection tests; Wave D relays and peers reject `0x01`.
#[deprecated(note = "legacy plaintext 0x01 framing is rejected; use encode_overlay_pqc_envelope")]
pub fn encode_overlay_l3_frame(pkt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + pkt.len());
    out.push(OVERLAY_FRAME_L3_PACKET);
    out.extend_from_slice(pkt);
    out
}

/// Legacy plaintext `[0x01]` decoder — always rejects (`MalformedHeader`) under Wave D.
#[deprecated(note = "legacy plaintext 0x01 framing is rejected; use decode_overlay_pqc_envelope")]
pub fn decode_overlay_l3_frame(_frame: &[u8]) -> Result<&[u8], DropReason> {
    Err(DropReason::MalformedHeader)
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_v2::RemoteScope;

    #[test]
    fn ov01_remote_scope_default_deny_and_monotonic_attenuation() {
        // Default / cloud_only / full MUST all set overlay = None.
        assert!(RemoteScope::default().overlay.is_none());
        assert!(RemoteScope::default().is_empty());
        assert!(RemoteScope::cloud_only().overlay.is_none());
        assert!(RemoteScope::full().overlay.is_none());

        // node_ceiling grants overlay/* and OverlayScope::node_ceiling(), but intersecting with
        // default/full keeps overlay = None (default-deny unless explicitly requested).
        let ceil = RemoteScope::node_ceiling("node-1");
        assert!(ceil.overlay.is_some());
        assert!(ceil.cluster_prefixes.iter().any(|p| p == "overlay/*"));
        assert!(ceil.attenuate_without_net(&RemoteScope::full()).overlay.is_none());

        // Overlay-only scope is NOT empty!
        let ov_only = RemoteScope {
            overlay: Some(OverlayScope::default_network()),
            ..RemoteScope::default()
        };
        assert!(!ov_only.is_empty());
        assert!(ov_only.has_overlay());

        // Monotonic attenuation clamps ceilings, intersects networks & CIDRs, ANDs cni_ipam.
        let parent = OverlayScope {
            networks: vec!["default".into(), "mesh".into()],
            max_interfaces: 8,
            max_mtu: 1420,
            max_bytes_per_sec: Some(4 * 1024 * 1024),
            cni_ipam: true,
            allowed_peer_cidrs: vec!["10.64.1.0/24".into()],
        };
        let req = OverlayScope {
            networks: vec!["mesh".into(), "other".into()],
            max_interfaces: 16, // tries to escalate -> clamped to 8
            max_mtu: 1500,      // tries to escalate -> clamped to 1420
            max_bytes_per_sec: Some(99 * 1024 * 1024), // clamped to 4 MiB/s
            cni_ipam: false,
            allowed_peer_cidrs: vec!["10.64.1.0/25".into(), "10.64.2.0/24".into()],
        };
        let eff = parent.attenuate(&req).expect("attenuated");
        assert_eq!(eff.networks, vec!["mesh"]);
        assert_eq!(eff.max_interfaces, 8);
        assert_eq!(eff.max_mtu, 1420);
        assert_eq!(eff.max_bytes_per_sec, Some(4 * 1024 * 1024));
        assert!(!eff.cni_ipam);
        assert_eq!(eff.allowed_peer_cidrs, vec!["10.64.1.0/25"]);

        // Disjoint networks -> None.
        let disjoint_net = OverlayScope {
            networks: vec!["isolated".into()],
            ..OverlayScope::default_network()
        };
        assert!(parent.attenuate(&disjoint_net).is_none());

        // Disjoint CIDRs -> None.
        let disjoint_cidr = OverlayScope {
            networks: vec!["default".into()],
            allowed_peer_cidrs: vec!["10.64.99.0/24".into()],
            ..OverlayScope::default_network()
        };
        assert!(parent.attenuate(&disjoint_cidr).is_none());
    }


    #[test]
    fn ov01_ifreq_binary_and_json_parsing() {
        let mut ifreq = [0u8; 40];
        ifreq[..4].copy_from_slice(b"tun0");
        ifreq[16..18].copy_from_slice(&tun_ioctl::IFF_REQUIRED.to_le_bytes());
        let parsed = parse_tun_set_iff_payload(&ifreq).expect("raw ifreq");
        assert_eq!(parsed.name, "tun0");
        assert_eq!(parsed.flags, tun_ioctl::IFF_REQUIRED);

        let j = serde_json::json!({"name": "tun%d", "flags": 0x1001, "mtu": 1400});
        let parsed2 = parse_tun_set_iff_payload(&serde_json::to_vec(&j).unwrap()).unwrap();
        assert_eq!(parsed2.name, "tun%d");
        assert_eq!(parsed2.mtu, Some(1400));
    }

    #[test]
    fn ov02_pqc_envelope_roundtrip_legacy_rejection_and_mtu_lowering() {
        assert_eq!(OVERLAY_SIGNAL_MAX_BYTES, 32 * 1024);
        assert_eq!(OVERLAY_PQC_FRAME_OVERHEAD, 29);

        let payload = vec![0x10u8; 64];
        let encoded = encode_overlay_pqc_envelope("ep_alpha", "ep_beta", &payload).unwrap();
        assert_eq!(encoded[0], OVERLAY_FRAME_PQC_DATAGRAM);
        assert_eq!(encoded[1], 8);
        assert_eq!(&encoded[2..10], b"ep_alpha");
        assert_eq!(encoded[10], 7);
        assert_eq!(&encoded[11..18], b"ep_beta");
        assert_eq!(&encoded[18..], payload.as_slice());

        let decoded = decode_overlay_pqc_envelope(&encoded).unwrap();
        assert_eq!(decoded.src_id, "ep_alpha");
        assert_eq!(decoded.dst_id, "ep_beta");
        assert_eq!(decoded.payload, payload.as_slice());

        // Legacy plaintext [0x01] frame MUST fail closed!
        let mut legacy = vec![OVERLAY_FRAME_L3_PACKET];
        legacy.extend_from_slice(&[0x45; 20]);
        assert_eq!(
            decode_overlay_pqc_envelope(&legacy),
            Err(DropReason::MalformedHeader)
        );
        #[allow(deprecated)]
        {
            assert_eq!(
                decode_overlay_l3_frame(&legacy),
                Err(DropReason::MalformedHeader)
            );
        }

        // Self-loop, empty IDs, control characters, truncated frames, oversized frames rejected.
        assert_eq!(
            encode_overlay_pqc_envelope("ep_a", "ep_a", &payload),
            Err(DropReason::SelfLoop)
        );
        assert_eq!(
            encode_overlay_pqc_envelope("", "ep_b", &payload),
            Err(DropReason::MalformedHeader)
        );
        assert_eq!(
            encode_overlay_pqc_envelope("ep_a\n", "ep_b", &payload),
            Err(DropReason::MalformedHeader)
        );
        assert_eq!(
            decode_overlay_pqc_envelope(&[0x02, 4, b'e', b'p', b'_', b'a', 4, b'e', b'p', b'_', b'b']),
            Err(DropReason::MalformedHeader)
        );
        assert_eq!(
            decode_overlay_pqc_envelope(&vec![0x02; OVERLAY_MAX_PQC_DATAGRAM_BYTES + 1]),
            Err(DropReason::ExceedsMtu)
        );

        // Exact worst-case envelope overhead (`1 + 1 + 128 + 1 + 128 + 29 = 288` B) AND RFC 8200 §5
        // IPv6 minimum inner MTU (`1280` B) over `OVERLAY_OUTER_WIRE_MAX_BYTES = 2048` B!
        assert_eq!(OVERLAY_PQC_ENVELOPE_HEADER_BUDGET, 259);
        assert_eq!(OVERLAY_PQC_MTU_OVERHEAD, 288);
        assert_eq!(OVERLAY_OUTER_WIRE_MAX_BYTES, 2048);
        assert_eq!(OVERLAY_MIN_OUTER_WIRE_MTU, 1568);
        assert_eq!(TUN_PQC_MIN_INNER_MTU, 1280);
        assert_eq!(effective_pqc_inner_mtu(1568, 128), 1280);
        assert_eq!(effective_pqc_inner_mtu(1708, 27), 1420);
        assert_eq!(effective_pqc_inner_mtu(1788, 128), 1500);
        assert_eq!(effective_pqc_inner_mtu(2048, 128), 1500);
        assert_eq!(effective_pqc_inner_mtu(1420, 27), 1132);
        assert_eq!(effective_pqc_inner_mtu(288, 27), 0);
        assert_eq!(effective_pqc_inner_mtu(200, 27), 0);
        assert_eq!(effective_pqc_inner_mtu(2048, OVERLAY_ENDPOINT_ID_MAX_LEN + 1), 0);

        // `checked_pqc_inner_mtu` rejects any outer wire ceiling below `1280 + 288 = 1568` B!
        assert_eq!(checked_pqc_inner_mtu(1420, 27), None);
        assert_eq!(checked_pqc_inner_mtu(1567, 27), None);
        assert_eq!(checked_pqc_inner_mtu(1568, 27), Some(1280));
        assert_eq!(checked_pqc_inner_mtu(1708, 128), Some(1420));
        assert_eq!(checked_pqc_inner_mtu(1788, 128), Some(1500));
        assert_eq!(checked_pqc_inner_mtu(2048, 128), Some(1500));

        // Inner MTU -> worst-case outer wire ceiling and carrier negotiation:
        assert_eq!(pqc_outer_wire_mtu_for_inner(1279, 27), None);
        assert_eq!(pqc_outer_wire_mtu_for_inner(1280, 128), Some(1568));
        assert_eq!(pqc_outer_wire_mtu_for_inner(1420, 128), Some(1708));
        assert_eq!(pqc_outer_wire_mtu_for_inner(1500, 128), Some(1788));
        assert_eq!(pqc_outer_wire_mtu_for_inner(1501, 27), None);
        assert_eq!(
            pqc_outer_wire_mtu_for_inner(1420, OVERLAY_ENDPOINT_ID_MAX_LEN + 1),
            None
        );
        assert_eq!(negotiated_pqc_inner_mtu(1279, 2048, 27), None);
        assert_eq!(negotiated_pqc_inner_mtu(1501, 2048, 27), None);
        assert_eq!(negotiated_pqc_inner_mtu(1280, 2048, 128), Some(1280));
        assert_eq!(negotiated_pqc_inner_mtu(1420, 2048, 128), Some(1420));
        assert_eq!(negotiated_pqc_inner_mtu(1500, 2048, 128), Some(1500));
        assert_eq!(negotiated_pqc_inner_mtu(1420, 1600, 128), Some(1312));
        assert_eq!(negotiated_pqc_inner_mtu(1420, 1567, 128), None);

        // Prove every valid inner MTU (`1280..=1500`) carries a full 1280B IPv6 packet AND its
        // worst-case 128B src + 128B dst + inner_mtu + 29B AEAD fits strictly <= derived outer wire
        // ceiling AND <= OVERLAY_OUTER_WIRE_MAX_BYTES (2048 B)!
        let max_src = "s".repeat(OVERLAY_ENDPOINT_ID_MAX_LEN);
        let max_dst = "d".repeat(OVERLAY_ENDPOINT_ID_MAX_LEN);
        for req_inner in [1280u16, 1360, 1420, 1500] {
            let inner = negotiated_pqc_inner_mtu(
                req_inner,
                OVERLAY_OUTER_WIRE_MAX_BYTES as u16,
                max_src.len(),
            )
            .expect("valid inner MTU must negotiate cleanly over 2048B carrier");
            assert!(inner >= 1280, "must satisfy RFC 8200 §5 IPv6 min MTU");
            let outer = pqc_outer_wire_mtu_for_inner(inner, max_src.len()).unwrap();
            let sealed_len = usize::from(inner) + usize::from(OVERLAY_PQC_FRAME_OVERHEAD);
            let env = encode_overlay_pqc_envelope(&max_src, &max_dst, &vec![0x10u8; sealed_len])
                .expect("worst-case envelope must fit OVERLAY_OUTER_WIRE_MAX_BYTES");
            assert_eq!(env.len(), usize::from(outer));
            assert!(env.len() <= OVERLAY_OUTER_WIRE_MAX_BYTES);
        }

        // `PeerInfo` supports family-stripped advertisements (IPv4-only and IPv6-only mutual).
        let v6_only_peer = PeerInfo {
            endpoint_id: "ep_v6".into(),
            ip: None,
            ipv6: Some("fd50:6f73:1111:2222::3".into()),
            host_kind: "native".into(),
            mtu: 1420,
            ml_dsa_87_pk_b64: None,
            key_id_hex: None,
            relay_session_nonce: None,
        };
        let encoded_p = serde_json::to_string(&v6_only_peer).unwrap();
        assert!(!encoded_p.contains("\"ip\""));
        assert_eq!(serde_json::from_str::<PeerInfo>(&encoded_p).unwrap(), v6_only_peer);

        // `OverlayServerFrame::Error` keeps legacy JSON compatibility and round-trips M5 metadata.
        let legacy_err: OverlayServerFrame =
            serde_json::from_str(r#"{"kind":"error","errno":"EAGAIN","message":"slow down"}"#)
                .unwrap();
        assert_eq!(
            legacy_err,
            OverlayServerFrame::error(Errno::EAGAIN, "slow down")
        );
        let targeted_err = OverlayServerFrame::Error {
            errno: Errno::EAGAIN,
            message: "overlay signal rate limit exceeded".into(),
            to_endpoint_id: Some("ep_beta".into()),
            signal_kind: Some("pqc_hello".into()),
        };
        let encoded_err = serde_json::to_string(&targeted_err).unwrap();
        assert_eq!(
            serde_json::from_str::<OverlayServerFrame>(&encoded_err).unwrap(),
            targeted_err
        );

        // `Welcome.allowed_peer_cidrs` defaults cleanly when omitted and round-trips when set.
        let legacy_welcome = serde_json::json!({
            "kind": "welcome",
            "version": 1,
            "tenant": "u1000",
            "network": "default",
            "endpoint_id": "ep_a",
            "ip": "10.64.10.2",
            "cidr": "10.64.10.0/24",
            "gateway": "10.64.10.1",
            "mtu": 1420,
            "lease_id": 1,
            "peers": []
        });
        let parsed_legacy: OverlayServerFrame = serde_json::from_value(legacy_welcome).unwrap();
        let OverlayServerFrame::Welcome {
            allowed_peer_cidrs, ..
        } = parsed_legacy
        else {
            panic!("expected Welcome");
        };
        assert!(allowed_peer_cidrs.is_empty());

        let policy_welcome = OverlayServerFrame::Welcome {
            version: 1,
            tenant: "u1000".into(),
            network: "default".into(),
            endpoint_id: "ep_a".into(),
            ip: "10.64.10.2".into(),
            cidr: "10.64.10.0/24".into(),
            gateway: "10.64.10.1".into(),
            mtu: 1420,
            lease_id: 1,
            relay_session_nonce: Some("abc".into()),
            allowed_peer_cidrs: vec!["fd50:6f73:1111:2222::/64".into()],
            peers: vec![],
        };
        let encoded_w = serde_json::to_string(&policy_welcome).unwrap();
        let decoded_w: OverlayServerFrame = serde_json::from_str(&encoded_w).unwrap();
        assert_eq!(decoded_w, policy_welcome);
        assert_eq!(overlay_channel_id("u1000", "default"), "u1000/default");
    }
}
