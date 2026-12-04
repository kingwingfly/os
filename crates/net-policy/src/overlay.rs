//! Tenant L3 overlay subnet derivation (`10.64.0.0/10` + `fd50:6f73::/32`), `ClusterState`
//! IPAM/endpoint KV schemas, strict L3 IPv4/IPv6 packet parser, and defense-in-depth
//! anti-spoofing / cross-tenant [`OverlayFirewall`] (`#87`, `#118`).

use abi::overlay::{
    DropReason, IpCidr, Ipv4Cidr, Ipv6Cidr, OVERLAY_VERSION, TUN_DEFAULT_MTU, TUN_MAX_MTU,
    TUN_MIN_MTU,
};
use abi::{Errno, Error};
use os_sha256::ResumableSha256;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn default_overlay_network() -> String {
    "default".into()
}

/// Reserved overlay IPv4 supernet (`10.64.0.0/10`, `10.64.0.0` - `10.127.255.255`).
pub const OVERLAY_V4_SUPERNET: Ipv4Cidr = Ipv4Cidr {
    net: Ipv4Addr::new(10, 64, 0, 0),
    prefix_len: 10,
};

/// Reserved overlay IPv6 ULA supernet (`fd50:6f73::/32`).
pub const OVERLAY_V6_SUPERNET: Ipv6Cidr = Ipv6Cidr {
    net: Ipv6Addr::new(0xfd50, 0x6f73, 0, 0, 0, 0, 0, 0),
    prefix_len: 32,
};

fn sha256_bytes(prefix: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = ResumableSha256::new();
    h.update(prefix);
    h.update(data);
    h.finalize_bytes()
}

/// Deterministically derive a tenant's default IPv4 `/24` inside `10.64.0.0/10`.
/// `h = SHA-256("os-overlay-v1-v4:" || tenant)` -> `10.(64 + (h[0] & 0x3f)).h[1].0/24`.
pub fn derive_tenant_v4_cidr(tenant: &str) -> Ipv4Cidr {
    let h = sha256_bytes(b"os-overlay-v1-v4:", tenant.as_bytes());
    let b = 64 + (h[0] & 0x3f);
    let c = h[1];
    Ipv4Cidr {
        net: Ipv4Addr::new(10, b, c, 0),
        prefix_len: 24,
    }
}

/// Deterministically derive a tenant's default IPv6 `/64` inside `fd50:6f73::/32`.
/// `h = SHA-256("os-overlay-v1-v6:" || tenant)` -> `fd50:6f73:<h0h1>:<h2h3>::/64`.
pub fn derive_tenant_v6_cidr(tenant: &str) -> Ipv6Cidr {
    let h = sha256_bytes(b"os-overlay-v1-v6:", tenant.as_bytes());
    let s2 = u16::from_be_bytes([h[0], h[1]]);
    let s3 = u16::from_be_bytes([h[2], h[3]]);
    Ipv6Cidr {
        net: Ipv6Addr::new(0xfd50, 0x6f73, s2, s3, 0, 0, 0, 0),
        prefix_len: 64,
    }
}

/// Format an IPv4 address for use as a `ClusterState` key segment (`a-b-c-d`).
pub fn ipv4_key_segment(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{a}-{b}-{c}-{d}")
}

/// Parse an IPv4 `ClusterState` key segment (`a-b-c-d`).
pub fn parse_ipv4_key_segment(seg: &str) -> Option<Ipv4Addr> {
    let mut parts = seg.split('-');
    let a: u8 = parts.next()?.parse().ok()?;
    let b: u8 = parts.next()?.parse().ok()?;
    let c: u8 = parts.next()?.parse().ok()?;
    let d: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::new(a, b, c, d))
}

/// Format an IPv6 address as a 32-char lowercase hex `ClusterState` key segment.
pub fn ipv6_key_segment(ip: Ipv6Addr) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in ip.octets() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn overlay_network_root(tenant: &str, network: &str) -> String {
    if network == "default" {
        format!("/t/{tenant}/overlay")
    } else {
        format!("/t/{tenant}/overlay/networks/{network}")
    }
}

/// Canonical network-aware `ClusterState` key builders under `/t/<tenant>/overlay/...`
/// (and `/t/<tenant>/overlay/networks/<network>/...` for named networks).
pub fn overlay_network_config_key(tenant: &str, network: &str) -> String {
    format!("{}/config", overlay_network_root(tenant, network))
}

pub fn overlay_network_ipam_v4_prefix(tenant: &str, network: &str) -> String {
    format!("{}/ipam/v4/", overlay_network_root(tenant, network))
}

pub fn overlay_network_ipam_v4_key(tenant: &str, network: &str, ip: Ipv4Addr) -> String {
    format!(
        "{}/ipam/v4/{}",
        overlay_network_root(tenant, network),
        ipv4_key_segment(ip)
    )
}

pub fn overlay_network_ipam_v6_prefix(tenant: &str, network: &str) -> String {
    format!("{}/ipam/v6/", overlay_network_root(tenant, network))
}

pub fn overlay_network_ipam_v6_key(tenant: &str, network: &str, ip: Ipv6Addr) -> String {
    format!(
        "{}/ipam/v6/{}",
        overlay_network_root(tenant, network),
        ipv6_key_segment(ip)
    )
}

pub fn overlay_network_endpoint_prefix(tenant: &str, network: &str) -> String {
    format!("{}/endpoints/", overlay_network_root(tenant, network))
}

pub fn overlay_network_endpoint_key(tenant: &str, network: &str, endpoint_id: &str) -> String {
    format!(
        "{}/endpoints/{endpoint_id}",
        overlay_network_root(tenant, network)
    )
}

pub fn overlay_network_node_endpoint_prefix(
    tenant: &str,
    network: &str,
    node_id: &str,
) -> String {
    format!(
        "{}/node-endpoints/{node_id}/",
        overlay_network_root(tenant, network)
    )
}

pub fn overlay_network_node_endpoint_key(
    tenant: &str,
    network: &str,
    node_id: &str,
    endpoint_id: &str,
) -> String {
    format!(
        "{}/node-endpoints/{node_id}/{endpoint_id}",
        overlay_network_root(tenant, network)
    )
}

/// Canonical `ClusterState` key builders for the `"default"` network under `/t/<tenant>/overlay/...`.
pub fn overlay_config_key(tenant: &str) -> String {
    overlay_network_config_key(tenant, "default")
}

pub fn overlay_ipam_v4_prefix(tenant: &str) -> String {
    overlay_network_ipam_v4_prefix(tenant, "default")
}

pub fn overlay_ipam_v4_key(tenant: &str, ip: Ipv4Addr) -> String {
    overlay_network_ipam_v4_key(tenant, "default", ip)
}

pub fn overlay_ipam_v6_prefix(tenant: &str) -> String {
    overlay_network_ipam_v6_prefix(tenant, "default")
}

pub fn overlay_ipam_v6_key(tenant: &str, ip: Ipv6Addr) -> String {
    overlay_network_ipam_v6_key(tenant, "default", ip)
}

pub fn overlay_endpoint_prefix(tenant: &str) -> String {
    overlay_network_endpoint_prefix(tenant, "default")
}

pub fn overlay_endpoint_key(tenant: &str, endpoint_id: &str) -> String {
    overlay_network_endpoint_key(tenant, "default", endpoint_id)
}

pub fn overlay_node_endpoint_key(tenant: &str, node_id: &str, endpoint_id: &str) -> String {
    overlay_network_node_endpoint_key(tenant, "default", node_id, endpoint_id)
}


/// Durable (unleased) tenant overlay subnet configuration stored at `/t/<tenant>/overlay/config`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantOverlayConfig {
    pub version: u32,
    pub tenant: String,
    #[serde(default = "default_overlay_network")]
    pub network: String,
    pub cidr_v4: String,
    pub gateway_v4: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidr_v6: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_v6: Option<String>,
    pub mtu: u16,
}

impl TenantOverlayConfig {
    /// Construct the deterministic default config for `(tenant, network)`.
    pub fn default_for(tenant: &str, network: &str) -> Self {
        let v4 = derive_tenant_v4_cidr(tenant);
        let v6 = derive_tenant_v6_cidr(tenant);
        Self {
            version: OVERLAY_VERSION,
            tenant: tenant.to_string(),
            network: network.to_string(),
            cidr_v4: v4.to_string(),
            gateway_v4: v4.gateway_addr().unwrap().to_string(),
            cidr_v6: Some(v6.to_string()),
            gateway_v6: Some(v6.gateway_addr().unwrap().to_string()),
            mtu: TUN_DEFAULT_MTU,
        }
    }

    pub fn validate(&self) -> Result<(Ipv4Cidr, Option<Ipv6Cidr>), Error> {
        if self.version != OVERLAY_VERSION {
            return Err(Error::because(
                Errno::EPROTONOSUPPORT,
                "unsupported TenantOverlayConfig version",
            ));
        }
        let v4 = Ipv4Cidr::parse(&self.cidr_v4)
            .filter(|c| OVERLAY_V4_SUPERNET.covers(*c) && c.prefix_len <= 29)
            .ok_or_else(|| {
                Error::because(
                    Errno::EINVAL,
                    "tenant cidr_v4 must lie within 10.64.0.0/10 with prefix <= /29",
                )
            })?;
        let v6 = match &self.cidr_v6 {
            Some(raw) => {
                let parsed = Ipv6Cidr::parse(raw)
                    .filter(|c| OVERLAY_V6_SUPERNET.covers(*c) && c.prefix_len <= 64)
                    .ok_or_else(|| {
                        Error::because(
                            Errno::EINVAL,
                            "tenant cidr_v6 must lie within fd50:6f73::/32 with prefix <= /64",
                        )
                    })?;
                Some(parsed)
            }
            None => None,
        };
        if !(TUN_MIN_MTU..=TUN_MAX_MTU).contains(&self.mtu) {
            return Err(Error::because(Errno::EINVAL, "invalid overlay config mtu"));
        }
        Ok((v4, v6))
    }
}

/// Lease-bound IPAM allocation record stored at `/t/<tenant>/overlay/ipam/v4/<a-b-c-d>`
/// (and `/t/<tenant>/overlay/ipam/v6/<compact_hex>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpamLeaseRecord {
    pub tenant: String,
    pub network: String,
    pub ip: String,
    pub prefix_len: u8,
    pub endpoint_id: String,
    pub node_id: String,
    pub ifname: String,
    pub host_kind: String,
    pub mtu: u16,
    pub lease_id: u64,
    pub fence_epoch: u64,
    pub allocated_at: u64,
}

/// Lease-bound reverse endpoint index stored at `/t/<tenant>/overlay/endpoints/<endpoint_id>`
/// and `/t/<tenant>/overlay/node-endpoints/<node_id>/<endpoint_id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayEndpointRecord {
    pub tenant: String,
    pub network: String,
    pub endpoint_id: String,
    pub ip: String,
    pub prefix_len: u8,
    pub gateway: String,
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6: Option<String>,
    pub node_id: String,
    pub ifname: String,
    pub host_kind: String,
    pub mtu: u16,
    pub lease_id: u64,
    pub fence_epoch: u64,
    pub allocated_at: u64,
}

// =============================================================================

/// Validated L3 header metadata extracted by [`parse_l3_packet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3PacketMeta {
    pub version: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub ttl_or_hop: u8,
    pub header_len: usize,
    pub total_len: usize,
}

/// Returns `true` if `ip` is an IPv4 bogon/loopback/link-local/IMDS/multicast/reserved address
/// unconditionally forbidden inside the overlay data plane.
pub const fn is_forbidden_overlay_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _c, _d] = ip.octets();
    // 0.0.0.0/8 (this network)
    if a == 0 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local / cloud IMDS)
    if a == 169 && b == 254 {
        return true;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved / limited broadcast)
    if a >= 224 {
        return true;
    }
    false
}

/// Returns `true` if `ip` is an IPv6 unspecified/loopback/link-local/multicast/mapped/NAT64
/// address unconditionally forbidden inside the overlay data plane.
pub const fn is_forbidden_overlay_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // ::/128 (unspecified) and ::1/128 (loopback)
    if ip.is_unspecified() || ip.is_loopback() {
        return true;
    }
    // fe80::/10 (link-local)
    if (s[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // ff00::/8 (multicast)
    if (s[0] & 0xff00) == 0xff00 {
        return true;
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
        return true;
    }
    // 64:ff9b::/96 (NAT64 well-known prefix)
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    false
}

/// Strictly parse and validate a raw L3 IPv4 or IPv6 packet against `mtu` and bogon rules.
///
/// Blocks truncation, trailing-byte smuggling (`total_len == pkt.len()`), bad IHL, `TTL == 0`,
/// non-IPv4/IPv6 versions, oversized frames (`> mtu`), and forbidden bogon/multicast/IMDS/loopback
/// addresses.
pub fn parse_l3_packet(pkt: &[u8], mtu: u16) -> Result<L3PacketMeta, DropReason> {
    if pkt.is_empty() {
        return Err(DropReason::MalformedHeader);
    }
    if pkt.len() > mtu as usize {
        return Err(DropReason::ExceedsMtu);
    }
    let version = pkt[0] >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return Err(DropReason::MalformedHeader);
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ihl > pkt.len() {
                return Err(DropReason::MalformedHeader);
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl || total_len != pkt.len() {
                return Err(DropReason::MalformedHeader);
            }
            let ttl = pkt[8];
            if ttl == 0 {
                return Err(DropReason::MalformedHeader);
            }
            let proto = pkt[9];
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            if is_forbidden_overlay_ipv4(src) || is_forbidden_overlay_ipv4(dst) {
                return Err(DropReason::ForbiddenAddress);
            }
            Ok(L3PacketMeta {
                version: 4,
                src: IpAddr::V4(src),
                dst: IpAddr::V4(dst),
                proto,
                ttl_or_hop: ttl,
                header_len: ihl,
                total_len,
            })
        }
        6 => {
            if pkt.len() < 40 {
                return Err(DropReason::MalformedHeader);
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let Some(total_len) = 40usize.checked_add(payload_len) else {
                return Err(DropReason::MalformedHeader);
            };
            if total_len != pkt.len() {
                return Err(DropReason::MalformedHeader);
            }
            let proto = pkt[6];
            let hop_limit = pkt[7];
            if hop_limit == 0 {
                return Err(DropReason::MalformedHeader);
            }
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).unwrap());
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).unwrap());
            if is_forbidden_overlay_ipv6(src) || is_forbidden_overlay_ipv6(dst) {
                return Err(DropReason::ForbiddenAddress);
            }
            Ok(L3PacketMeta {
                version: 6,
                src: IpAddr::V6(src),
                dst: IpAddr::V6(dst),
                proto,
                ttl_or_hop: hop_limit,
                header_len: 40,
                total_len,
            })
        }
        _ => Err(DropReason::UnsupportedIpVersion),
    }
}

/// Endpoint L3 identity and tenant subnet policy evaluated identically at:
/// (1) `os-vfs` `TunRegistry`, (2) `os-native` `NativeOverlaySwitch`, and (3) Worker `OverlayRelay`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayEndpointPolicy {
    pub tenant: String,
    pub leased_ip: Ipv4Addr,
    pub tenant_cidr_v4: Ipv4Cidr,
    pub leased_ipv6: Option<Ipv6Addr>,
    pub tenant_cidr_v6: Option<Ipv6Cidr>,
    pub mtu: u16,
    pub allowed_peer_cidrs: Vec<IpCidr>,
}

/// Shared stateless L3 packet firewall enforcing anti-spoofing, cross-tenant denial, and RX checks.
pub struct OverlayFirewall;

impl OverlayFirewall {
    /// Validate an outbound TX packet from an endpoint bound to `policy`.
    pub fn check_tx(
        policy: &OverlayEndpointPolicy,
        pkt: &[u8],
    ) -> Result<L3PacketMeta, DropReason> {
        let meta = parse_l3_packet(pkt, policy.mtu)?;
        match (meta.src, meta.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                // 1. Source-IP anti-spoofing.
                if src != policy.leased_ip {
                    return Err(DropReason::SpoofedSource);
                }
                // 2. Reject self-loop.
                if dst == policy.leased_ip {
                    return Err(DropReason::SelfLoop);
                }
                // 3. Reject own subnet network (.0) and directed broadcast (.255).
                if dst == policy.tenant_cidr_v4.network_addr()
                    || dst == policy.tenant_cidr_v4.broadcast_addr()
                {
                    return Err(DropReason::ForbiddenAddress);
                }
                // 4. Require destination inside tenant CIDR (classify other overlay subnets as CrossTenant).
                if !policy.tenant_cidr_v4.contains(dst) {
                    if OVERLAY_V4_SUPERNET.contains(dst) {
                        return Err(DropReason::CrossTenant);
                    }
                    return Err(DropReason::OutsideCidr);
                }
                // 5. Optional peer destination CIDR allowlist.
                if !policy.allowed_peer_cidrs.is_empty()
                    && !policy
                        .allowed_peer_cidrs
                        .iter()
                        .any(|c| c.contains(IpAddr::V4(dst)))
                {
                    return Err(DropReason::OutsideCidr);
                }
                Ok(meta)
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let (Some(leased_v6), Some(cidr_v6)) = (policy.leased_ipv6, policy.tenant_cidr_v6)
                else {
                    return Err(DropReason::SpoofedSource);
                };
                if src != leased_v6 {
                    return Err(DropReason::SpoofedSource);
                }
                if dst == leased_v6 {
                    return Err(DropReason::SelfLoop);
                }
                // Reject subnet router-anycast (all-zeros host identifier).
                if dst == cidr_v6.network_addr() {
                    return Err(DropReason::ForbiddenAddress);
                }
                if !cidr_v6.contains(dst) {
                    if OVERLAY_V6_SUPERNET.contains(dst) {
                        return Err(DropReason::CrossTenant);
                    }
                    return Err(DropReason::OutsideCidr);
                }
                if !policy.allowed_peer_cidrs.is_empty()
                    && !policy
                        .allowed_peer_cidrs
                        .iter()
                        .any(|c| c.contains(IpAddr::V6(dst)))
                {
                    return Err(DropReason::OutsideCidr);
                }
                Ok(meta)
            }
            _ => Err(DropReason::MalformedHeader),
        }
    }

    /// Defense-in-depth validation of an inbound RX packet before enqueuing into a local TUN device.
    pub fn check_rx(
        policy: &OverlayEndpointPolicy,
        pkt: &[u8],
    ) -> Result<L3PacketMeta, DropReason> {
        let meta = parse_l3_packet(pkt, policy.mtu).map_err(|_| DropReason::RxPolicyDenied)?;
        match (meta.src, meta.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                if dst != policy.leased_ip
                    || src == policy.leased_ip
                    || !policy.tenant_cidr_v4.contains(src)
                    || src == policy.tenant_cidr_v4.network_addr()
                    || src == policy.tenant_cidr_v4.broadcast_addr()
                {
                    return Err(DropReason::RxPolicyDenied);
                }
                if !policy.allowed_peer_cidrs.is_empty()
                    && !policy
                        .allowed_peer_cidrs
                        .iter()
                        .any(|c| c.contains(IpAddr::V4(src)))
                {
                    return Err(DropReason::RxPolicyDenied);
                }
                Ok(meta)
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let (Some(leased_v6), Some(cidr_v6)) = (policy.leased_ipv6, policy.tenant_cidr_v6)
                else {
                    return Err(DropReason::RxPolicyDenied);
                };
                if dst != leased_v6
                    || src == leased_v6
                    || !cidr_v6.contains(src)
                    || src == cidr_v6.network_addr()
                {
                    return Err(DropReason::RxPolicyDenied);
                }
                if !policy.allowed_peer_cidrs.is_empty()
                    && !policy
                        .allowed_peer_cidrs
                        .iter()
                        .any(|c| c.contains(IpAddr::V6(src)))
                {
                    return Err(DropReason::RxPolicyDenied);
                }
                Ok(meta)
            }
            _ => Err(DropReason::RxPolicyDenied),
        }
    }
}


/// Build a minimal valid IPv4 header + payload (useful for guests, tests, and ICMP/UDP builders).
pub fn build_ipv4_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    ttl: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45); // ver=4, ihl=5 (20 bytes)
    pkt.push(0x00); // dscp/ecn
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01]); // identification
    pkt.extend_from_slice(&[0x40, 0x00]); // DF
    pkt.push(ttl);
    pkt.push(proto);
    pkt.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    let csum = internet_checksum(&pkt[..20]);
    pkt[10] = (csum >> 8) as u8;
    pkt[11] = (csum & 0xff) as u8;
    pkt.extend_from_slice(payload);
    pkt
}

/// RFC 1071 16-bit one's complement checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, rem) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}


#[cfg(test)]
mod tests {
    use super::*;

    fn make_v4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        build_ipv4_packet(src, dst, 17, 64, payload)
    }

    fn make_v6(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(40 + payload.len());
        pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt.push(17); // UDP
        pkt.push(64); // hop_limit
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(payload);
        pkt
    }


    #[test]
    fn ov01_ipv4_and_ipv6_parser_strict_validation_and_bogons() {
        let src = Ipv4Addr::new(10, 64, 10, 2);
        let dst = Ipv4Addr::new(10, 64, 10, 3);
        let valid = make_v4(src, dst, b"hello");
        let meta = parse_l3_packet(&valid, 1420).expect("valid v4");
        assert_eq!(meta.version, 4);
        assert_eq!(meta.src, IpAddr::V4(src));
        assert_eq!(meta.dst, IpAddr::V4(dst));
        assert_eq!(meta.total_len, 25);

        // Empty & truncated.
        assert_eq!(parse_l3_packet(&[], 1420), Err(DropReason::MalformedHeader));
        assert_eq!(
            parse_l3_packet(&valid[..19], 1420),
            Err(DropReason::MalformedHeader)
        );
        assert_eq!(
            parse_l3_packet(&valid[..24], 1420),
            Err(DropReason::MalformedHeader)
        );

        // Trailing-byte smuggling (total_len < pkt.len()).
        let mut smuggled = valid.clone();
        smuggled.push(0xaa);
        assert_eq!(
            parse_l3_packet(&smuggled, 1420),
            Err(DropReason::MalformedHeader)
        );

        // Bad IHL (< 5) and IHL > pkt.len().
        let mut bad_ihl = valid.clone();
        bad_ihl[0] = 0x44;
        assert_eq!(
            parse_l3_packet(&bad_ihl, 1420),
            Err(DropReason::MalformedHeader)
        );
        let mut huge_ihl = valid.clone();
        huge_ihl[0] = 0x4f; // 60 bytes > 25 bytes
        assert_eq!(
            parse_l3_packet(&huge_ihl, 1420),
            Err(DropReason::MalformedHeader)
        );

        // TTL == 0 rejected.
        let mut zero_ttl = valid.clone();
        zero_ttl[8] = 0;
        assert_eq!(
            parse_l3_packet(&zero_ttl, 1420),
            Err(DropReason::MalformedHeader)
        );

        // Bad IP version.
        let mut bad_ver = valid.clone();
        bad_ver[0] = 0x55;
        assert_eq!(
            parse_l3_packet(&bad_ver, 1420),
            Err(DropReason::UnsupportedIpVersion)
        );

        // Exceeds MTU.
        let big = make_v4(src, dst, &vec![0u8; 1401]);
        assert_eq!(parse_l3_packet(&big, 1420), Err(DropReason::ExceedsMtu));

        // Forbidden IPv4 bogons/IMDS/loopback/multicast/broadcast.
        for bad_ip in [
            Ipv4Addr::new(0, 0, 0, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(240, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            assert_eq!(
                parse_l3_packet(&make_v4(src, bad_ip, b"x"), 1420),
                Err(DropReason::ForbiddenAddress)
            );
            assert_eq!(
                parse_l3_packet(&make_v4(bad_ip, dst, b"x"), 1420),
                Err(DropReason::ForbiddenAddress)
            );
        }

        // Valid IPv6 + trailing bytes + hop_limit=0 + forbidden ranges.
        let v6_a = Ipv6Addr::new(0xfd50, 0x6f73, 0x1111, 0x2222, 0, 0, 0, 2);
        let v6_b = Ipv6Addr::new(0xfd50, 0x6f73, 0x1111, 0x2222, 0, 0, 0, 3);
        let valid6 = make_v6(v6_a, v6_b, b"v6!");
        assert_eq!(parse_l3_packet(&valid6, 1420).unwrap().version, 6);

        let mut smug6 = valid6.clone();
        smug6.push(1);
        assert_eq!(
            parse_l3_packet(&smug6, 1420),
            Err(DropReason::MalformedHeader)
        );
        let mut hop0 = valid6.clone();
        hop0[7] = 0;
        assert_eq!(
            parse_l3_packet(&hop0, 1420),
            Err(DropReason::MalformedHeader)
        );
        for bad_v6 in [
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::LOCALHOST,
            "fe80::1".parse::<Ipv6Addr>().unwrap(),
            "ff02::1".parse::<Ipv6Addr>().unwrap(),
            "::ffff:10.64.10.3".parse::<Ipv6Addr>().unwrap(),
            "64:ff9b::10.64.10.3".parse::<Ipv6Addr>().unwrap(),
        ] {
            assert_eq!(
                parse_l3_packet(&make_v6(v6_a, bad_v6, b"x"), 1420),
                Err(DropReason::ForbiddenAddress)
            );
        }
    }

    #[test]
    fn ov01_firewall_anti_spoofing_cross_tenant_and_rx_defense() {
        let tenant_a_cidr = Ipv4Cidr::parse("10.64.10.0/24").unwrap();
        let tenant_b_ip = Ipv4Addr::new(10, 64, 20, 2);
        let policy = OverlayEndpointPolicy {
            tenant: "u1000".into(),
            leased_ip: Ipv4Addr::new(10, 64, 10, 2),
            tenant_cidr_v4: tenant_a_cidr,
            leased_ipv6: Some("fd50:6f73:1111:2222::2".parse().unwrap()),
            tenant_cidr_v6: Some(Ipv6Cidr::parse("fd50:6f73:1111:2222::/64").unwrap()),
            mtu: 1420,
            allowed_peer_cidrs: Vec::new(),
        };

        // Allowed intra-tenant TX.
        let ok_pkt = make_v4(
            Ipv4Addr::new(10, 64, 10, 2),
            Ipv4Addr::new(10, 64, 10, 3),
            b"ok",
        );
        assert!(OverlayFirewall::check_tx(&policy, &ok_pkt).is_ok());

        // Spoofed source IP -> SpoofedSource.
        let spoof = make_v4(
            Ipv4Addr::new(10, 64, 10, 9),
            Ipv4Addr::new(10, 64, 10, 3),
            b"bad",
        );
        assert_eq!(
            OverlayFirewall::check_tx(&policy, &spoof),
            Err(DropReason::SpoofedSource)
        );

        // Self-loop -> SelfLoop.
        let sloop = make_v4(
            Ipv4Addr::new(10, 64, 10, 2),
            Ipv4Addr::new(10, 64, 10, 2),
            b"me",
        );
        assert_eq!(
            OverlayFirewall::check_tx(&policy, &sloop),
            Err(DropReason::SelfLoop)
        );

        // Subnet network (.0) & directed broadcast (.255) -> ForbiddenAddress.
        assert_eq!(
            OverlayFirewall::check_tx(
                &policy,
                &make_v4(
                    Ipv4Addr::new(10, 64, 10, 2),
                    Ipv4Addr::new(10, 64, 10, 0),
                    b"n"
                )
            ),
            Err(DropReason::ForbiddenAddress)
        );
        assert_eq!(
            OverlayFirewall::check_tx(
                &policy,
                &make_v4(
                    Ipv4Addr::new(10, 64, 10, 2),
                    Ipv4Addr::new(10, 64, 10, 255),
                    b"b"
                )
            ),
            Err(DropReason::ForbiddenAddress)
        );

        // Cross-tenant (another tenant inside 10.64.0.0/10) -> CrossTenant.
        let xtenant = make_v4(Ipv4Addr::new(10, 64, 10, 2), tenant_b_ip, b"leak");
        assert_eq!(
            OverlayFirewall::check_tx(&policy, &xtenant),
            Err(DropReason::CrossTenant)
        );

        // Outside overlay supernet (public IP) -> OutsideCidr.
        let pub_dst = make_v4(
            Ipv4Addr::new(10, 64, 10, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            b"pub",
        );
        assert_eq!(
            OverlayFirewall::check_tx(&policy, &pub_dst),
            Err(DropReason::OutsideCidr)
        );

        // RX defense-in-depth: valid packet addressed to local.leased_ip from same tenant.
        let rx_ok = make_v4(
            Ipv4Addr::new(10, 64, 10, 3),
            Ipv4Addr::new(10, 64, 10, 2),
            b"hi",
        );
        assert!(OverlayFirewall::check_rx(&policy, &rx_ok).is_ok());
        // RX from another tenant or wrong dst -> RxPolicyDenied.
        assert_eq!(
            OverlayFirewall::check_rx(
                &policy,
                &make_v4(tenant_b_ip, Ipv4Addr::new(10, 64, 10, 2), b"x")
            ),
            Err(DropReason::RxPolicyDenied)
        );
        assert_eq!(
            OverlayFirewall::check_rx(&policy, &ok_pkt),
            Err(DropReason::RxPolicyDenied)
        );

        // IPv6 subnet router-anycast rejected.
        let anycast = make_v6(
            "fd50:6f73:1111:2222::2".parse().unwrap(),
            "fd50:6f73:1111:2222::".parse().unwrap(),
            b"a",
        );
        assert_eq!(
            OverlayFirewall::check_tx(&policy, &anycast),
            Err(DropReason::ForbiddenAddress)
        );

        // Deterministic tenant CIDR derivation stays inside supernets.
        let c1 = derive_tenant_v4_cidr("u1000");
        let c2 = derive_tenant_v4_cidr("u1001");
        assert!(OVERLAY_V4_SUPERNET.covers(c1));
        assert!(OVERLAY_V4_SUPERNET.covers(c2));
        assert_ne!(c1, c2);
        let v6_1 = derive_tenant_v6_cidr("u1000");
        assert!(OVERLAY_V6_SUPERNET.covers(v6_1));
    }

}
