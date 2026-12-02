//! Outbound egress policy, SSRF/bogon/private-IPv4/IPv6 firewall, hostname obfuscation
//! defense, CIDR intersection, and two-key loopback test allowlist (`#86`, `#118`).

use abi::net_ctl::{
    EgressRule, HostMatch, NET_MAX_PORT_RANGES, NET_MAX_RULES, NetErrorKind, NetFailure, NetScope,
    PortRange, TlsMode,
};
use abi::{Errno, Error};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

// =============================================================================
// Hostname, IP, CIDR & SSRF / Private-IP / Bogon / Obfuscation Validation
// =============================================================================

/// Parsed target host (either canonical IP address or canonical lowercase DNS hostname).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedHost {
    Ip(IpAddr),
    Domain(String),
}

/// Returns true if a single DNS label looks like an integer/octal/hex numeric IP component.
fn is_numeric_or_hex_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(rest) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    false
}

/// Returns true when a raw input string contains forbidden characters, whitespace, zone IDs,
/// URL delimiters, or control characters.
fn has_forbidden_host_chars(raw: &str) -> bool {
    raw.bytes().any(|b| {
        b <= 0x20
            || b >= 0x7f
            || matches!(
                b,
                b'%' | b'@'
                    | b'/'
                    | b'\\'
                    | b'?'
                    | b'#'
                    | b'['
                    | b']'
                    | b' '
                    | b'\t'
                    | b'\r'
                    | b'\n'
            )
    })
}

/// Validate a canonical DNS hostname (never an IP literal, never an obfuscated/short/octal/hex IP).
/// Returns canonical lowercase ASCII hostname without trailing dot.
pub fn parse_valid_hostname(raw: &str) -> Result<String, NetFailure> {
    if raw.is_empty() || has_forbidden_host_chars(raw) || raw.contains(':') {
        return Err(NetFailure::new(
            Errno::EINVAL,
            NetErrorKind::InvalidArgument,
            "invalid hostname syntax",
        ));
    }
    // Reject IPv4 literals outright here (callers should parse IpAddr first if IPs are allowed).
    if raw.parse::<Ipv4Addr>().is_ok() {
        return Err(NetFailure::new(
            Errno::EINVAL,
            NetErrorKind::InvalidArgument,
            "IP literal is not a DNS hostname",
        ));
    }
    // Reject trailing `..` or leading `.`
    if raw.starts_with('.') || raw.ends_with("..") {
        return Err(NetFailure::new(
            Errno::EINVAL,
            NetErrorKind::InvalidArgument,
            "invalid empty label in hostname",
        ));
    }
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(NetFailure::new(
            Errno::EINVAL,
            NetErrorKind::InvalidArgument,
            "hostname length out of bounds",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.is_empty() {
        return Err(NetFailure::new(
            Errno::EINVAL,
            NetErrorKind::InvalidArgument,
            "empty hostname",
        ));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(NetFailure::new(
                Errno::EINVAL,
                NetErrorKind::InvalidArgument,
                "invalid DNS label length",
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(NetFailure::new(
                Errno::EINVAL,
                NetErrorKind::InvalidArgument,
                "DNS label cannot start or end with hyphen",
            ));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(NetFailure::new(
                Errno::EINVAL,
                NetErrorKind::InvalidArgument,
                "invalid character in DNS label",
            ));
        }
    }
    // Reject obfuscated IP forms: all labels numeric/hex (e.g. `2130706433`, `0177.0.0.1`,
    // `127.1`, `0x7f000001`, `0x7f.1`) or trailing numeric/hex TLD (RFC 1123 / WHATWG URL).
    if labels.iter().all(|l| is_numeric_or_hex_label(l))
        || labels.last().is_some_and(|l| is_numeric_or_hex_label(l))
    {
        return Err(NetFailure::new(
            Errno::EINVAL,
            NetErrorKind::InvalidArgument,
            "non-canonical numeric or obfuscated IP host rejected",
        ));
    }
    Ok(lower)
}

/// Public HTTPS fetches have no local socket allowlist.
pub fn public_fetch_host(host: &str, port: u16) -> bool {
    match prevalidate_connect_target(host, port) {
        Ok(ParsedHost::Ip(ip)) => !is_denied_ip(ip),
        Ok(ParsedHost::Domain(domain)) => domain.contains('.'),
        Err(_) => false,
    }
}

/// Parse a target `host` string as either a canonical IP literal or a valid DNS hostname.
/// Strictly rejects obfuscated IPs (`2130706433`, `0177.0.0.1`, `127.1`, `0x7f000001`),
/// zone IDs (`%`), brackets, whitespace, control characters, and URL metacharacters.
pub fn parse_target_host(raw: &str) -> Result<ParsedHost, NetFailure> {
    if raw.is_empty() || has_forbidden_host_chars(raw) {
        return Err(NetFailure::new(
            Errno::EINVAL,
            NetErrorKind::InvalidArgument,
            "invalid host syntax",
        ));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ParsedHost::Ip(ip));
    }
    if raw.contains(':') {
        // Any string containing `:` that failed `IpAddr::from_str` is a malformed IPv6 or host:port.
        return Err(NetFailure::new(
            Errno::EINVAL,
            NetErrorKind::InvalidArgument,
            "malformed IPv6 literal",
        ));
    }
    Ok(ParsedHost::Domain(parse_valid_hostname(raw)?))
}

/// Returns true if `ip` falls inside any denied private, loopback, link-local, multicast,
/// carrier-grade NAT, documentation, benchmarking, translation, or reserved bogon range.
pub fn is_denied_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    // 0.0.0.0/8 (This network)
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if a == 100 && (b & 0xc0) == 64 {
        return true;
    }
    // 127.0.0.0/8 (Loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (Link-local / Cloud IMDS)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (b & 0xf0) == 16 {
        return true;
    }
    // 192.0.0.0/24 (IETF Protocol Assignments)
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 0 && c == 2 {
        return true;
    }
    // 192.88.99.0/24 (6to4 Relay Anycast)
    if a == 192 && b == 88 && c == 99 {
        return true;
    }
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return true;
    }
    // 198.18.0.0/15 (Benchmarking)
    if a == 198 && (b & 0xfe) == 18 {
        return true;
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if a == 198 && b == 51 && c == 100 {
        return true;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return true;
    }
    // 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved / Broadcast)
    if a >= 224 {
        return true;
    }
    false
}

/// Returns true if `ip` falls inside any denied IPv6 special, private, loopback, link-local,
/// mapped/translated/NAT64/Teredo/6to4/documentation/multicast/reserved range.
pub fn is_denied_ipv6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // ::/128 (unspecified) & ::1/128 (loopback)
    if ip.is_unspecified() || ip.is_loopback() {
        return true;
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6): unmap and check IPv4 (and ALWAYS deny mapped loopback)
    if let Some(v4) = ip.to_ipv4_mapped() {
        if v4.is_loopback() || is_denied_ipv4(v4) {
            return true;
        }
        // Reject ALL IPv4-mapped IPv6 addresses to prevent policy/allowlist bypass via ::ffff:x.x.x.x
        return true;
    }
    // ::/96 (deprecated IPv4-compatible IPv6)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    // ::ffff:0:0:0/96 (IPv4-translated SIIT)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
        return true;
    }
    // 64:ff9b::/96 (NAT64 well-known prefix)
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return true;
    }
    // 64:ff9b:1::/48 (NAT64 local-use prefix)
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
        return true;
    }
    // 100::/64 (Discard-only)
    if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
        return true;
    }
    // 2001::/32 (Teredo)
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return true;
    }
    // 2001:2::/48 (Benchmarking)
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000 {
        return true;
    }
    // 2001:10::/28 (ORCHID) & 2001:20::/28 (ORCHIDv2)
    if s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020) {
        return true;
    }
    // 2001:db8::/32 (Documentation)
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return true;
    }
    // 2002::/16 (6to4)
    if s[0] == 0x2002 {
        return true;
    }
    // fc00::/7 (Unique Local Address)
    if (s[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 (Link-local)
    if (s[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // fec0::/10 (Deprecated site-local)
    if (s[0] & 0xffc0) == 0xfec0 {
        return true;
    }
    // ff00::/8 (Multicast)
    if (s[0] & 0xff00) == 0xff00 {
        return true;
    }
    false
}

/// Returns true if `ip` is denied by the shared SSRF/private/bogon filter.
pub fn is_denied_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_denied_ipv4(v4),
        IpAddr::V6(v6) => is_denied_ipv6(v6),
    }
}

/// Denied internal/local DNS hostnames and suffixes.
const DENIED_HOST_SUFFIXES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "localdomain",
    "local",
    "internal",
    "home.arpa",
    "arpa",
    "lan",
    "home",
    "corp",
    "intranet",
    "metadata.goog",
];

/// Returns true if a canonical lowercase DNS hostname is single-label (preventing
/// `/etc/resolv.conf` search-domain SSRF) or matches any denied local/internal suffix.
pub fn is_denied_hostname(lower_host: &str) -> bool {
    if !lower_host.contains('.') {
        return true;
    }
    for suffix in DENIED_HOST_SUFFIXES {
        if lower_host == *suffix {
            return true;
        }
        if let Some(prefix) = lower_host.strip_suffix(suffix)
            && prefix.ends_with('.')
        {
            return true;
        }
    }
    false
}

/// Two-key test-only loopback allowlist (empty by default).
///
/// Only accepts exact `127.0.0.1:<port>` or `[::1]:<port>` (`port != 0`).
/// Egress to a loopback address is permitted ONLY when BOTH:
/// 1. This host-side allowlist contains that exact `SocketAddr`, AND
/// 2. The caller's `NetScope` contains an explicit `HostMatch::Exact("127.0.0.1" | "::1")` rule
///    matching that port and TLS mode.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoopbackTestAllowlist {
    addrs: BTreeSet<SocketAddr>,
}

impl LoopbackTestAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }

    pub fn insert(&mut self, addr: SocketAddr) -> Result<(), Error> {
        if addr.port() == 0 {
            return Err(Error::because(
                Errno::EINVAL,
                "loopback test allowlist port must be non-zero",
            ));
        }
        let ok_ip = match addr.ip() {
            IpAddr::V4(v4) => v4 == Ipv4Addr::LOCALHOST,
            IpAddr::V6(v6) => v6 == Ipv6Addr::LOCALHOST,
        };
        if !ok_ip {
            return Err(Error::because(
                Errno::EINVAL,
                format!(
                    "loopback test allowlist only accepts exact 127.0.0.1:<port> or [::1]:<port> (got {addr})"
                ),
            ));
        }
        self.addrs.insert(addr);
        Ok(())
    }

    /// Parse comma-separated `127.0.0.1:<port>,[::1]:<port>` list; rejects any non-loopback entry.
    pub fn parse_csv(raw: &str) -> Result<Self, Error> {
        let mut out = Self::new();
        for item in raw.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let addr: SocketAddr = trimmed.parse().map_err(|_| {
                Error::because(
                    Errno::EINVAL,
                    format!("invalid loopback test address '{trimmed}'"),
                )
            })?;
            out.insert(addr)?;
        }
        Ok(out)
    }

    pub fn contains(&self, addr: &SocketAddr) -> bool {
        self.addrs.contains(addr)
    }

    pub fn iter(&self) -> impl Iterator<Item = &SocketAddr> {
        self.addrs.iter()
    }
}

// =============================================================================
// CIDR & HostMatch Validation / Matching / Intersection
// =============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParsedCidr {
    V4 { net: u32, prefix_len: u8 },
    V6 { net: u128, prefix_len: u8 },
}

impl ParsedCidr {
    fn parse(addr: &str, prefix_len: u8) -> Option<Self> {
        if has_forbidden_host_chars(addr) {
            return None;
        }
        match addr.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix_len)
                };
                Some(Self::V4 {
                    net: u32::from(v4) & mask,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return None;
                }
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                Some(Self::V6 {
                    net: u128::from(v6) & mask,
                    prefix_len,
                })
            }
        }
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, prefix_len }, IpAddr::V4(v4)) => {
                let mask = if prefix_len == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix_len)
                };
                (u32::from(v4) & mask) == net
            }
            (Self::V6 { net, prefix_len }, IpAddr::V6(v6)) => {
                let mask = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                (u128::from(v6) & mask) == net
            }
            _ => false,
        }
    }

    fn intersect(self, other: Self) -> Option<Self> {
        match (self, other) {
            (
                Self::V4 {
                    net: n1,
                    prefix_len: p1,
                },
                Self::V4 {
                    net: n2,
                    prefix_len: p2,
                },
            ) => {
                let p_min = p1.min(p2);
                let mask = if p_min == 0 {
                    0u32
                } else {
                    !0u32 << (32 - p_min)
                };
                if (n1 & mask) != (n2 & mask) {
                    return None;
                }
                if p1 >= p2 {
                    Some(Self::V4 {
                        net: n1,
                        prefix_len: p1,
                    })
                } else {
                    Some(Self::V4 {
                        net: n2,
                        prefix_len: p2,
                    })
                }
            }
            (
                Self::V6 {
                    net: n1,
                    prefix_len: p1,
                },
                Self::V6 {
                    net: n2,
                    prefix_len: p2,
                },
            ) => {
                let p_min = p1.min(p2);
                let mask = if p_min == 0 {
                    0u128
                } else {
                    !0u128 << (128 - p_min)
                };
                if (n1 & mask) != (n2 & mask) {
                    return None;
                }
                if p1 >= p2 {
                    Some(Self::V6 {
                        net: n1,
                        prefix_len: p1,
                    })
                } else {
                    Some(Self::V6 {
                        net: n2,
                        prefix_len: p2,
                    })
                }
            }
            _ => None,
        }
    }

    fn to_host_match(self) -> HostMatch {
        match self {
            Self::V4 { net, prefix_len } => HostMatch::Cidr {
                addr: Ipv4Addr::from(net).to_string(),
                prefix_len,
            },
            Self::V6 { net, prefix_len } => HostMatch::Cidr {
                addr: Ipv6Addr::from(net).to_string(),
                prefix_len,
            },
        }
    }

    /// True if the entire CIDR is wholly contained within a single denied
    /// private/loopback/bogon range (used when intersecting with `AnyPublic`).
    fn is_wholly_denied(self) -> bool {
        match self {
            Self::V4 { net, prefix_len } => {
                // Exact list matching `is_denied_ipv4` (224.0.0.0/4 + 240.0.0.0/4 == 224.0.0.0/3).
                const DENIED_V4: &[(u32, u8)] = &[
                    (u32::from_be_bytes([0, 0, 0, 0]), 8),
                    (u32::from_be_bytes([10, 0, 0, 0]), 8),
                    (u32::from_be_bytes([100, 64, 0, 0]), 10),
                    (u32::from_be_bytes([127, 0, 0, 0]), 8),
                    (u32::from_be_bytes([169, 254, 0, 0]), 16),
                    (u32::from_be_bytes([172, 16, 0, 0]), 12),
                    (u32::from_be_bytes([192, 0, 0, 0]), 24),
                    (u32::from_be_bytes([192, 0, 2, 0]), 24),
                    (u32::from_be_bytes([192, 88, 99, 0]), 24),
                    (u32::from_be_bytes([192, 168, 0, 0]), 16),
                    (u32::from_be_bytes([198, 18, 0, 0]), 15),
                    (u32::from_be_bytes([198, 51, 100, 0]), 24),
                    (u32::from_be_bytes([203, 0, 113, 0]), 24),
                    (u32::from_be_bytes([224, 0, 0, 0]), 3),
                ];
                DENIED_V4.iter().any(|&(d_net, d_len)| {
                    if prefix_len < d_len {
                        return false;
                    }
                    let mask = if d_len == 0 { 0 } else { !0u32 << (32 - d_len) };
                    (net & mask) == d_net
                })
            }
            Self::V6 { net, prefix_len } => {
                // Exact list matching `is_denied_ipv6`.
                const DENIED_V6: &[(u128, u8)] = &[
                    (0u128, 96),                                         // ::/96 (covers ::/128, ::1/128)
                    (0x0000_0000_0000_0000_0000_ffff_0000_0000u128, 96), // ::ffff:0:0/96
                    (0x0000_0000_0000_0000_ffff_0000_0000_0000u128, 96), // ::ffff:0:0:0/96
                    (0x0064_ff9b_0000_0000_0000_0000_0000_0000u128, 96), // 64:ff9b::/96
                    (0x0064_ff9b_0001_0000_0000_0000_0000_0000u128, 48), // 64:ff9b:1::/48
                    (0x0100_0000_0000_0000_0000_0000_0000_0000u128, 64), // 100::/64
                    (0x2001_0000_0000_0000_0000_0000_0000_0000u128, 32), // 2001::/32
                    (0x2001_0002_0000_0000_0000_0000_0000_0000u128, 48), // 2001:2::/48
                    (0x2001_0010_0000_0000_0000_0000_0000_0000u128, 28), // 2001:10::/28
                    (0x2001_0020_0000_0000_0000_0000_0000_0000u128, 28), // 2001:20::/28
                    (0x2001_0db8_0000_0000_0000_0000_0000_0000u128, 32), // 2001:db8::/32
                    (0x2002_0000_0000_0000_0000_0000_0000_0000u128, 16), // 2002::/16
                    (0xfc00_0000_0000_0000_0000_0000_0000_0000u128, 7),  // fc00::/7
                    (0xfe80_0000_0000_0000_0000_0000_0000_0000u128, 10), // fe80::/10
                    (0xfec0_0000_0000_0000_0000_0000_0000_0000u128, 10), // fec0::/10
                    (0xff00_0000_0000_0000_0000_0000_0000_0000u128, 8),  // ff00::/8
                ];
                DENIED_V6.iter().any(|&(d_net, d_len)| {
                    if prefix_len < d_len {
                        return false;
                    }
                    let mask = if d_len == 0 {
                        0
                    } else {
                        !0u128 << (128 - d_len)
                    };
                    (net & mask) == d_net
                })
            }
        }
    }
}

fn valid_suffix_domain(raw: &str) -> Result<String, Error> {
    let lower = parse_valid_hostname(raw).map_err(|f| f.into_error())?;
    let label_count = lower.split('.').count();
    if label_count < 2 {
        return Err(Error::because(
            Errno::EINVAL,
            "HostMatch::Suffix requires at least 2 DNS labels",
        ));
    }
    Ok(lower)
}

fn is_strict_subdomain(candidate: &str, suffix: &str) -> bool {
    candidate
        .strip_suffix(suffix)
        .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() >= 2)
}

pub trait HostMatchExt: Sized {
    fn canonicalize(&self) -> Result<Self, Error>;
    fn validate(&self) -> Result<(), Error>;
    fn matches_parsed(&self, target: &ParsedHost) -> bool;
    fn intersect(&self, other: &Self) -> Option<Self>;
}

impl HostMatchExt for HostMatch {
    /// Validate and canonicalize this `HostMatch`.
    fn canonicalize(&self) -> Result<Self, Error> {
        match self {
            Self::Exact(s) => match parse_target_host(s).map_err(|f| f.into_error())? {
                ParsedHost::Ip(ip) => Ok(Self::Exact(ip.to_string())),
                ParsedHost::Domain(d) => Ok(Self::Exact(d)),
            },
            Self::Suffix(s) => Ok(Self::Suffix(valid_suffix_domain(s)?)),
            Self::Cidr { addr, prefix_len } => {
                let parsed = ParsedCidr::parse(addr, *prefix_len).ok_or_else(|| {
                    Error::because(Errno::EINVAL, "invalid CIDR address or prefix length")
                })?;
                Ok(parsed.to_host_match())
            }
            Self::AnyPublic => Ok(Self::AnyPublic),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        self.canonicalize().map(|_| ())
    }

    /// True if this matcher matches a canonical target host (excluding SSRF/loopback checks).
    /// Note: `AnyPublic` matches only non-denied public hosts/IPs.
    fn matches_parsed(&self, target: &ParsedHost) -> bool {
        match (self, target) {
            (Self::Exact(rule), ParsedHost::Ip(ip)) => rule.parse::<IpAddr>().ok() == Some(*ip),
            (Self::Exact(rule), ParsedHost::Domain(dom)) => {
                parse_valid_hostname(rule).ok().as_deref() == Some(dom.as_str())
            }
            (Self::Suffix(suf), ParsedHost::Domain(dom)) => valid_suffix_domain(suf)
                .ok()
                .is_some_and(|s| is_strict_subdomain(dom, &s)),
            (Self::Suffix(_), ParsedHost::Ip(_)) => false,
            (Self::Cidr { addr, prefix_len }, ParsedHost::Ip(ip)) => {
                ParsedCidr::parse(addr, *prefix_len).is_some_and(|c| c.contains(*ip))
            }
            (Self::Cidr { .. }, ParsedHost::Domain(_)) => false,
            (Self::AnyPublic, ParsedHost::Ip(ip)) => !is_denied_ip(*ip),
            (Self::AnyPublic, ParsedHost::Domain(dom)) => !is_denied_hostname(dom),
        }
    }

    /// Exact monotonic intersection of two validated `HostMatch` matchers.
    fn intersect(&self, other: &Self) -> Option<Self> {
        let a = self.canonicalize().ok()?;
        let b = other.canonicalize().ok()?;
        match (a, b) {
            (Self::AnyPublic, Self::AnyPublic) => Some(Self::AnyPublic),
            (Self::AnyPublic, other) | (other, Self::AnyPublic) => match &other {
                Self::Exact(s) => match parse_target_host(s).ok()? {
                    ParsedHost::Ip(ip) if !is_denied_ip(ip) => Some(other),
                    ParsedHost::Domain(d) if !is_denied_hostname(&d) => Some(other),
                    _ => None,
                },
                Self::Suffix(s) => (!is_denied_hostname(s)).then_some(other),
                Self::Cidr { addr, prefix_len } => {
                    let c = ParsedCidr::parse(addr, *prefix_len)?;
                    (!c.is_wholly_denied()).then_some(other)
                }
                Self::AnyPublic => Some(Self::AnyPublic),
            },
            (Self::Exact(x), Self::Exact(y)) => (x == y).then_some(Self::Exact(x)),
            (Self::Exact(x), Self::Suffix(s)) | (Self::Suffix(s), Self::Exact(x)) => {
                match parse_target_host(&x).ok()? {
                    ParsedHost::Domain(d) if is_strict_subdomain(&d, &s) => Some(Self::Exact(d)),
                    _ => None,
                }
            }
            (Self::Exact(x), Self::Cidr { addr, prefix_len })
            | (Self::Cidr { addr, prefix_len }, Self::Exact(x)) => {
                let ip = x.parse::<IpAddr>().ok()?;
                // Never allow `Cidr` (e.g. `0.0.0.0/0` or `::/0` obtained via `AnyPublic`) to
                // elevate into an explicit `Exact` grant for a private/loopback/bogon IP!
                // Only `Exact(ip) ∩ Exact(ip)` preserves a loopback grant.
                if is_denied_ip(ip) {
                    return None;
                }
                let c = ParsedCidr::parse(&addr, prefix_len)?;
                c.contains(ip).then_some(Self::Exact(ip.to_string()))
            }
            (Self::Suffix(s1), Self::Suffix(s2)) => {
                if s1 == s2 || is_strict_subdomain(&s1, &s2) {
                    Some(Self::Suffix(s1))
                } else if is_strict_subdomain(&s2, &s1) {
                    Some(Self::Suffix(s2))
                } else {
                    None
                }
            }
            (
                Self::Cidr {
                    addr: a1,
                    prefix_len: p1,
                },
                Self::Cidr {
                    addr: a2,
                    prefix_len: p2,
                },
            ) => {
                let c1 = ParsedCidr::parse(&a1, p1)?;
                let c2 = ParsedCidr::parse(&a2, p2)?;
                c1.intersect(c2).map(ParsedCidr::to_host_match)
            }
            (Self::Suffix(_), Self::Cidr { .. }) | (Self::Cidr { .. }, Self::Suffix(_)) => None,
        }
    }
}

fn coalesce_port_ranges(mut ranges: Vec<PortRange>) -> Vec<PortRange> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort();
    let mut out: Vec<PortRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = out.last_mut()
            && r.start <= last.end.saturating_add(1)
        {
            last.end = last.end.max(r.end);
            continue;
        }
        out.push(r);
    }
    out
}

fn intersect_port_ranges(a: &[PortRange], b: &[PortRange]) -> Option<Vec<PortRange>> {
    let mut overlaps = Vec::new();
    for r1 in a {
        for r2 in b {
            if let Some(ov) = r1.intersect(r2) {
                overlaps.push(ov);
            }
        }
    }
    let coalesced = coalesce_port_ranges(overlaps);
    if coalesced.is_empty() || coalesced.len() > NET_MAX_PORT_RANGES {
        return None;
    }
    Some(coalesced)
}

pub trait EgressRuleExt {
    fn validate(&self) -> Result<(), Error>;
    fn allows_port_and_tls(&self, port: u16, tls: TlsMode) -> bool;
}

impl EgressRuleExt for EgressRule {
    fn validate(&self) -> Result<(), Error> {
        self.host.validate()?;
        if self.ports.is_empty() || self.ports.len() > NET_MAX_PORT_RANGES {
            return Err(Error::because(
                Errno::EINVAL,
                "EgressRule must contain between 1 and NET_MAX_PORT_RANGES port ranges",
            ));
        }
        if self.ports.iter().any(|p| !p.is_valid()) {
            return Err(Error::because(
                Errno::EINVAL,
                "invalid port range (must satisfy 1 <= start <= end)",
            ));
        }
        Ok(())
    }

    fn allows_port_and_tls(&self, port: u16, tls: TlsMode) -> bool {
        port != 0 && self.tls.allows(tls) && self.ports.iter().any(|r| r.contains(port))
    }
}

pub trait NetScopeExt: Sized {
    fn validate(&self) -> Result<(), Error>;
    fn attenuate(&self, requested: &Self) -> Option<Self>;
    fn check_egress(
        &self,
        host: &str,
        port: u16,
        tls: TlsMode,
        allowlist: &LoopbackTestAllowlist,
    ) -> Result<ParsedHost, NetFailure>;
    fn check_resolved_ip(
        &self,
        original: &ParsedHost,
        ip: IpAddr,
        port: u16,
        tls: TlsMode,
        allowlist: &LoopbackTestAllowlist,
    ) -> Result<(), NetFailure>;
    fn check_resolve(
        &self,
        host: &str,
        port: u16,
        allowlist: &LoopbackTestAllowlist,
    ) -> Result<ParsedHost, NetFailure>;
}

impl NetScopeExt for NetScope {
    fn validate(&self) -> Result<(), Error> {
        if self.rules.len() > NET_MAX_RULES {
            return Err(Error::because(
                Errno::EINVAL,
                format!("NetScope exceeds maximum {NET_MAX_RULES} rules"),
            ));
        }
        for rule in &self.rules {
            rule.validate()?;
        }
        self.quota.validate()?;
        Ok(())
    }

    /// Monotonic pairwise intersection of two `NetScope` policies.
    /// Fails closed to `None` when empty, disjoint, invalid, or exceeding `NET_MAX_RULES`.
    fn attenuate(&self, requested: &Self) -> Option<Self> {
        if self.rules.is_empty() || requested.rules.is_empty() {
            return None;
        }
        self.validate().ok()?;
        requested.validate().ok()?;
        let quota = self.quota.attenuate(&requested.quota)?;
        let mut rules: Vec<EgressRule> = Vec::new();
        for r1 in &self.rules {
            for r2 in &requested.rules {
                let Some(host) = r1.host.intersect(&r2.host) else {
                    continue;
                };
                let Some(tls) = r1.tls.intersect(r2.tls) else {
                    continue;
                };
                let Some(ports) = intersect_port_ranges(&r1.ports, &r2.ports) else {
                    continue;
                };
                let candidate = EgressRule { host, ports, tls };
                if !rules.contains(&candidate) {
                    if rules.len() >= NET_MAX_RULES {
                        return None;
                    }
                    rules.push(candidate);
                }
            }
        }
        if rules.is_empty() {
            return None;
        }
        Some(Self { rules, quota })
    }

    /// Evaluate whether an outbound stream request `(host, port, tls)` is permitted under `self`
    /// and the optional two-key `allowlist` (which is empty in production).
    fn check_egress(
        &self,
        host: &str,
        port: u16,
        tls: TlsMode,
        allowlist: &LoopbackTestAllowlist,
    ) -> Result<ParsedHost, NetFailure> {
        if port == 0 {
            return Err(NetFailure::new(
                Errno::EINVAL,
                NetErrorKind::InvalidArgument,
                "port 0 is not allowed",
            ));
        }
        let parsed = parse_target_host(host)?;
        if self.rules.is_empty() {
            return Err(NetFailure::new(
                Errno::EACCES,
                NetErrorKind::PolicyDenied,
                "outbound network access denied by policy",
            ));
        }
        if self.validate().is_err() {
            return Err(NetFailure::new(
                Errno::EACCES,
                NetErrorKind::PolicyDenied,
                "invalid network egress policy",
            ));
        }
        match &parsed {
            ParsedHost::Ip(ip) => {
                let addr = SocketAddr::new(*ip, port);
                if allowlist.contains(&addr) {
                    // Two-key test-only loopback gate: requires BOTH allowlist entry AND explicit
                    // `HostMatch::Exact("127.0.0.1" | "::1")` matching `(port, tls)`.
                    let explicit_exact = self.rules.iter().any(|r| {
                        r.allows_port_and_tls(port, tls)
                            && matches!(&r.host, HostMatch::Exact(s) if s.parse::<IpAddr>().ok() == Some(*ip))
                    });
                    if explicit_exact {
                        return Ok(parsed);
                    }
                    return Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PolicyDenied,
                        "loopback test target requires explicit Exact host rule in NetScope",
                    ));
                }
                if is_denied_ip(*ip) {
                    return Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PrivateAddressDenied,
                        format!("egress to private/bogon/loopback address {ip} is prohibited"),
                    ));
                }
                if self
                    .rules
                    .iter()
                    .any(|r| r.allows_port_and_tls(port, tls) && r.host.matches_parsed(&parsed))
                {
                    Ok(parsed)
                } else {
                    Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PolicyDenied,
                        format!("egress to {ip}:{port} denied by policy"),
                    ))
                }
            }
            ParsedHost::Domain(dom) => {
                if is_denied_hostname(dom) {
                    return Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PrivateAddressDenied,
                        format!("egress to internal/local hostname '{dom}' is prohibited"),
                    ));
                }
                if self
                    .rules
                    .iter()
                    .any(|r| r.allows_port_and_tls(port, tls) && r.host.matches_parsed(&parsed))
                {
                    Ok(parsed)
                } else {
                    Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PolicyDenied,
                        format!("egress to {dom}:{port} denied by policy"),
                    ))
                }
            }
        }
    }

    /// Re-verify a concrete resolved or connected `IpAddr` before/after TCP connect to prevent
    /// DNS rebinding into private, bogon, or loopback ranges.
    fn check_resolved_ip(
        &self,
        original: &ParsedHost,
        ip: IpAddr,
        port: u16,
        tls: TlsMode,
        allowlist: &LoopbackTestAllowlist,
    ) -> Result<(), NetFailure> {
        let addr = SocketAddr::new(ip, port);
        if allowlist.contains(&addr) {
            // Never permit a DNS hostname to rebind to an allowlisted loopback address!
            let was_exact_ip = matches!(original, ParsedHost::Ip(orig_ip) if *orig_ip == ip);
            let explicit_exact = self.rules.iter().any(|r| {
                r.allows_port_and_tls(port, tls)
                    && matches!(&r.host, HostMatch::Exact(s) if s.parse::<IpAddr>().ok() == Some(ip))
            });
            if was_exact_ip && explicit_exact {
                return Ok(());
            }
            return Err(NetFailure::new(
                Errno::EACCES,
                NetErrorKind::PrivateAddressDenied,
                "DNS resolution or connection to loopback address is prohibited",
            ));
        }
        if is_denied_ip(ip) {
            return Err(NetFailure::new(
                Errno::EACCES,
                NetErrorKind::PrivateAddressDenied,
                "resolved address is in a prohibited private/bogon range",
            ));
        }
        Ok(())
    }

    /// Evaluate whether resolving `host` is permitted (checks syntax, SSRF hostname denial, and
    /// at least one rule matching `host`; if `port != 0`, requires the rule to also permit `port`).
    fn check_resolve(
        &self,
        host: &str,
        port: u16,
        allowlist: &LoopbackTestAllowlist,
    ) -> Result<ParsedHost, NetFailure> {
        let parsed = parse_target_host(host)?;
        if self.rules.is_empty() || self.validate().is_err() {
            return Err(NetFailure::new(
                Errno::EACCES,
                NetErrorKind::PolicyDenied,
                "network resolution denied by policy",
            ));
        }
        let port_ok = |r: &EgressRule| port == 0 || r.ports.iter().any(|pr| pr.contains(port));
        match &parsed {
            ParsedHost::Ip(ip) => {
                if port != 0 && allowlist.contains(&SocketAddr::new(*ip, port)) {
                    let ok = self.rules.iter().any(|r| {
                        port_ok(r)
                            && matches!(&r.host, HostMatch::Exact(s) if s.parse::<IpAddr>().ok() == Some(*ip))
                    });
                    if ok {
                        return Ok(parsed);
                    }
                    return Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PolicyDenied,
                        "loopback resolve denied by policy",
                    ));
                }
                if is_denied_ip(*ip) {
                    return Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PrivateAddressDenied,
                        format!("private/bogon address {ip} prohibited"),
                    ));
                }
                if self
                    .rules
                    .iter()
                    .any(|r| port_ok(r) && r.host.matches_parsed(&parsed))
                {
                    Ok(parsed)
                } else {
                    Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PolicyDenied,
                        "resolve target denied by policy",
                    ))
                }
            }
            ParsedHost::Domain(dom) => {
                if is_denied_hostname(dom) {
                    return Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PrivateAddressDenied,
                        format!("internal/local hostname '{dom}' prohibited"),
                    ));
                }
                if self
                    .rules
                    .iter()
                    .any(|r| port_ok(r) && r.host.matches_parsed(&parsed))
                {
                    Ok(parsed)
                } else {
                    Err(NetFailure::new(
                        Errno::EACCES,
                        NetErrorKind::PolicyDenied,
                        "resolve target denied by policy",
                    ))
                }
            }
        }
    }
}

/// Fast client-side / `netd`-side syntactic & SSRF pre-validation (runs before calling host).
/// Note: allows `127.0.0.1` and `::1` through to the host bridge ONLY so the host's two-key
/// `LoopbackTestAllowlist` can decide (the host denies them unless explicitly allowlisted AND
/// permitted by `NetScope`). Always denies non-canonical/obfuscated IPs, port 0, `::ffff:*`,
/// private RFC1918/IMDS ranges, and internal hostnames (`localhost`, `*.local`, etc.).
pub fn prevalidate_connect_target(host: &str, port: u16) -> Result<ParsedHost, NetFailure> {
    if port == 0 {
        return Err(NetFailure::new(
            Errno::EINVAL,
            NetErrorKind::InvalidArgument,
            "port 0 is not allowed",
        ));
    }
    let parsed = parse_target_host(host)?;
    match &parsed {
        ParsedHost::Ip(ip) => {
            let is_exact_loopback = matches!(
                ip,
                IpAddr::V4(v4) if *v4 == Ipv4Addr::LOCALHOST
            ) || matches!(
                ip,
                IpAddr::V6(v6) if *v6 == Ipv6Addr::LOCALHOST
            );
            if !is_exact_loopback && is_denied_ip(*ip) {
                return Err(NetFailure::new(
                    Errno::EACCES,
                    NetErrorKind::PrivateAddressDenied,
                    format!("egress to private/bogon address {ip} is prohibited"),
                ));
            }
        }
        ParsedHost::Domain(dom) => {
            if is_denied_hostname(dom) {
                return Err(NetFailure::new(
                    Errno::EACCES,
                    NetErrorKind::PrivateAddressDenied,
                    format!("egress to internal/local hostname '{dom}' is prohibited"),
                ));
            }
        }
    }
    Ok(parsed)
}


/// Parse a `host:port` or `[ipv6]:port` string (such as `SocketInfo.remote_address`) into `IpAddr`.
pub fn extract_ip_from_socket_addr_str(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    // Handle `[ipv6]` without port
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(ip));
    }
    None
}


#[cfg(test)]
mod tests {
    use super::*;
    use abi::net_ctl::*;

    fn rule(host: HostMatch, ports: Vec<PortRange>, tls: TlsPolicy) -> EgressRule {
        EgressRule { host, ports, tls }
    }

    fn scope(rules: Vec<EgressRule>) -> NetScope {
        NetScope {
            rules,
            quota: NetQuota::default(),
        }
    }

    #[test]
    fn nt02_policy_attenuation_is_exact_and_monotonic() {
        let empty = NetScope::default();
        assert!(empty.is_empty());
        let any_https = scope(vec![rule(
            HostMatch::AnyPublic,
            vec![PortRange {
                start: 80,
                end: 443,
            }],
            TlsPolicy::Any,
        )]);
        assert!(empty.attenuate(&any_https).is_none());
        assert!(any_https.attenuate(&empty).is_none());

        // Suffix matching: strict subdomains only, never bare domain or sibling suffix.
        let suf = scope(vec![rule(
            HostMatch::Suffix("example.com".into()),
            vec![PortRange::single(443)],
            TlsPolicy::TlsOnly,
        )]);
        let no_lo = LoopbackTestAllowlist::new();
        assert!(
            suf.check_egress("api.example.com", 443, TlsMode::On, &no_lo)
                .is_ok()
        );
        assert!(
            suf.check_egress("a.b.example.com", 443, TlsMode::On, &no_lo)
                .is_ok()
        );
        // Bare domain MUST NOT match Suffix!
        assert_eq!(
            suf.check_egress("example.com", 443, TlsMode::On, &no_lo)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            suf.check_egress("badexample.com", 443, TlsMode::On, &no_lo)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        // PlainOnly / Off rejected when TlsOnly!
        assert_eq!(
            suf.check_egress("api.example.com", 443, TlsMode::Off, &no_lo)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        // Single-label suffix invalid.
        let single_label = scope(vec![rule(
            HostMatch::Suffix("com".into()),
            vec![PortRange::single(443)],
            TlsPolicy::Any,
        )]);
        assert!(single_label.validate().is_err());
        assert!(any_https.attenuate(&single_label).is_none());

        // Suffix ∩ Exact -> Exact; Suffix ∩ narrower Suffix -> narrower Suffix.
        let exact = scope(vec![rule(
            HostMatch::Exact("API.Example.COM".into()),
            vec![PortRange {
                start: 400,
                end: 500,
            }],
            TlsPolicy::Any,
        )]);
        let inter = suf.attenuate(&exact).unwrap();
        assert_eq!(inter.rules.len(), 1);
        assert_eq!(
            inter.rules[0].host,
            HostMatch::Exact("api.example.com".into())
        );
        assert_eq!(inter.rules[0].ports, vec![PortRange::single(443)]);
        assert_eq!(inter.rules[0].tls, TlsPolicy::TlsOnly);

        // Cannot widen back after attenuation.
        assert_eq!(inter.attenuate(&any_https).unwrap().rules, inter.rules);

        // PlainOnly ∩ TlsOnly -> None.
        let plain = scope(vec![rule(
            HostMatch::Exact("api.example.com".into()),
            vec![PortRange::single(443)],
            TlsPolicy::PlainOnly,
        )]);
        assert!(suf.attenuate(&plain).is_none());

        // CIDR ∩ CIDR -> narrower CIDR; disjoint CIDRs -> None.
        let c16 = scope(vec![rule(
            HostMatch::Cidr {
                addr: "93.184.0.0".into(),
                prefix_len: 16,
            },
            vec![PortRange {
                start: 1,
                end: 1024,
            }],
            TlsPolicy::Any,
        )]);
        let c24 = scope(vec![rule(
            HostMatch::Cidr {
                addr: "93.184.216.99".into(),
                prefix_len: 24,
            },
            vec![PortRange {
                start: 80,
                end: 8080,
            }],
            TlsPolicy::PlainOnly,
        )]);
        let ci = c16.attenuate(&c24).unwrap();
        assert_eq!(
            ci.rules[0].host,
            HostMatch::Cidr {
                addr: "93.184.216.0".into(),
                prefix_len: 24
            }
        );
        assert_eq!(
            ci.rules[0].ports,
            vec![PortRange {
                start: 80,
                end: 1024
            }]
        );
        assert_eq!(ci.rules[0].tls, TlsPolicy::PlainOnly);

        // AnyPublic ∩ Exact("127.0.0.1") MUST fail closed (never elevate into loopback exact!).
        let lo_exact = scope(vec![rule(
            HostMatch::Exact("127.0.0.1".into()),
            vec![PortRange::single(8080)],
            TlsPolicy::PlainOnly,
        )]);
        assert!(any_https.attenuate(&lo_exact).is_none());

        // Multi-step attenuation chain AnyPublic -> Cidr("0.0.0.0/0") -> Exact("127.0.0.1") and
        // AnyPublic -> Cidr("::/0") -> Exact("::1") MUST NEVER elevate into a loopback Exact grant!
        let any_all = scope(vec![rule(
            HostMatch::AnyPublic,
            vec![PortRange {
                start: 1,
                end: 65535,
            }],
            TlsPolicy::Any,
        )]);
        let cidr_v4_all = scope(vec![rule(
            HostMatch::Cidr {
                addr: "0.0.0.0".into(),
                prefix_len: 0,
            },
            vec![PortRange {
                start: 1,
                end: 65535,
            }],
            TlsPolicy::Any,
        )]);
        let step1_v4 = any_all.attenuate(&cidr_v4_all).unwrap();
        assert!(step1_v4.attenuate(&lo_exact).is_none());
        assert!(cidr_v4_all.attenuate(&lo_exact).is_none());

        let cidr_v6_all = scope(vec![rule(
            HostMatch::Cidr {
                addr: "::".into(),
                prefix_len: 0,
            },
            vec![PortRange {
                start: 1,
                end: 65535,
            }],
            TlsPolicy::Any,
        )]);
        let lo6_exact = scope(vec![rule(
            HostMatch::Exact("::1".into()),
            vec![PortRange::single(8080)],
            TlsPolicy::PlainOnly,
        )]);
        let step1_v6 = any_all.attenuate(&cidr_v6_all).unwrap();
        assert!(step1_v6.attenuate(&lo6_exact).is_none());
        assert!(cidr_v6_all.attenuate(&lo6_exact).is_none());

        // Only Exact(loopback) ∩ Exact(loopback) preserves an explicit loopback grant.
        assert_eq!(lo_exact.attenuate(&lo_exact).unwrap().rules, lo_exact.rules);
        assert_eq!(
            lo6_exact.attenuate(&lo6_exact).unwrap().rules,
            lo6_exact.rules
        );

        // Public CIDR ∩ public Exact still intersects cleanly.
        let pub_exact = scope(vec![rule(
            HostMatch::Exact("93.184.216.34".into()),
            vec![PortRange::single(443)],
            TlsPolicy::Any,
        )]);
        assert_eq!(
            c16.attenuate(&pub_exact).unwrap().rules[0].host,
            HostMatch::Exact("93.184.216.34".into())
        );

        // IPv6 CIDR `2001::/27` spans public space (`2001:1::/32..2001:f::/32`) so must NOT be
        // over-denied when intersected with `AnyPublic`, whereas `2001:db8::/32` IS wholly denied.
        let v6_mixed = scope(vec![rule(
            HostMatch::Cidr {
                addr: "2001::".into(),
                prefix_len: 27,
            },
            vec![PortRange::single(443)],
            TlsPolicy::Any,
        )]);
        assert!(any_all.attenuate(&v6_mixed).is_some());
        let v6_doc = scope(vec![rule(
            HostMatch::Cidr {
                addr: "2001:db8::".into(),
                prefix_len: 32,
            },
            vec![PortRange::single(443)],
            TlsPolicy::Any,
        )]);
        assert!(any_all.attenuate(&v6_doc).is_none());

        // Quota clamps to hard ceilings and takes min field-wise.
        let mut big = any_https.clone();
        big.quota = NetQuota {
            max_concurrent_streams: 999,
            max_bytes_per_stream: u64::MAX,
            max_bytes_per_sec: Some(1_000_000),
            connect_timeout_ms: 999_999,
            idle_timeout_ms: 999_999,
            max_stream_lifetime_ms: 999_999_999,
        };
        let mut small = any_https.clone();
        small.quota = NetQuota {
            max_concurrent_streams: 4,
            max_bytes_per_stream: 4096,
            max_bytes_per_sec: None,
            connect_timeout_ms: 5000,
            idle_timeout_ms: 999_999,
            max_stream_lifetime_ms: 60_000,
        };
        let q = big.attenuate(&small).unwrap().quota;
        assert_eq!(q.max_concurrent_streams, 4);
        assert_eq!(q.max_bytes_per_stream, 4096);
        assert_eq!(q.max_bytes_per_sec, Some(1_000_000));
        assert_eq!(q.connect_timeout_ms, 5000);
        assert_eq!(q.idle_timeout_ms, IDLE_TIMEOUT_MS_CEILING);
        assert_eq!(q.max_stream_lifetime_ms, 60_000);
    }

    #[test]
    fn nt05_ssrf_private_bogon_obfuscation_and_two_key_loopback() {
        let any = scope(vec![rule(
            HostMatch::AnyPublic,
            vec![PortRange {
                start: 1,
                end: 65535,
            }],
            TlsPolicy::Any,
        )]);
        let empty_lo = LoopbackTestAllowlist::new();

        // Public IPv4 / IPv6 & domain permitted by AnyPublic.
        assert!(
            any.check_egress("93.184.216.34", 443, TlsMode::On, &empty_lo)
                .is_ok()
        );
        assert!(
            any.check_egress(
                "2606:2800:220:1:248:1893:25c8:1946",
                443,
                TlsMode::On,
                &empty_lo
            )
            .is_ok()
        );
        assert!(
            any.check_egress("example.com", 443, TlsMode::On, &empty_lo)
                .is_ok()
        );

        // Private / bogon IPv4s denied.
        for ip in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.12.34.56",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            let err = any
                .check_egress(ip, 80, TlsMode::Off, &empty_lo)
                .unwrap_err();
            assert_eq!(err.errno, Errno::EACCES, "expected EACCES for {ip}");
            assert_eq!(
                err.kind,
                NetErrorKind::PrivateAddressDenied,
                "expected PrivateAddressDenied for {ip}"
            );
        }

        // Private / bogon / mapped IPv6s denied.
        for ip in [
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:93.184.216.34",
            "::127.0.0.1",
            "::ffff:0:127.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "100::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:db8::1",
            "2002::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            let err = any
                .check_egress(ip, 80, TlsMode::Off, &empty_lo)
                .unwrap_err();
            assert_eq!(err.errno, Errno::EACCES, "expected EACCES for {ip}");
            assert_eq!(err.kind, NetErrorKind::PrivateAddressDenied, "for {ip}");
        }

        // Internal/local/single-label hostnames denied.
        for host in [
            "localhost",
            "intranet",
            "redis",
            "metadata",
            "metadata.goog",
            "sub.metadata.goog",
            "sub.localhost",
            "localhost.localdomain",
            "a.localdomain",
            "printer.local",
            "metadata.google.internal",
            "router.home.arpa",
            "1.0.0.127.in-addr.arpa",
            "nas.lan",
            "box.home",
            "wiki.corp",
            "hr.intranet",
        ] {
            let err = any
                .check_egress(host, 80, TlsMode::Off, &empty_lo)
                .unwrap_err();
            assert_eq!(err.errno, Errno::EACCES, "for {host}");
            assert_eq!(err.kind, NetErrorKind::PrivateAddressDenied, "for {host}");
        }

        // Redaction check: check_resolved_ip must not echo the resolved private IP.
        let rerr = any
            .check_resolved_ip(
                &ParsedHost::Domain("rebind.example.com".into()),
                IpAddr::V4(Ipv4Addr::new(10, 42, 7, 99)),
                443,
                TlsMode::On,
                &empty_lo,
            )
            .unwrap_err();
        assert_eq!(rerr.errno, Errno::EACCES);
        assert_eq!(rerr.kind, NetErrorKind::PrivateAddressDenied);
        assert!(
            !rerr.message.contains("10.42.7.99"),
            "resolved private IP must be redacted from error message: {}",
            rerr.message
        );

        // Obfuscated numeric/octal/hex/short IPs, zone IDs, and bad syntax rejected with EINVAL.
        for bad in [
            "2130706433",
            "0177.0.0.1",
            "127.1",
            "127.0.1",
            "0x7f000001",
            "0x7f.0.0.1",
            "fe80::1%eth0",
            "user@example.com",
            "example.com/path",
            "example.com?q=1",
            "example.com#frag",
            "example..com",
            ".example.com",
            "-bad.example.com",
            "bad-.example.com",
            "exa mple.com",
            "",
        ] {
            let err = any
                .check_egress(bad, 80, TlsMode::Off, &empty_lo)
                .unwrap_err();
            assert_eq!(err.errno, Errno::EINVAL, "expected EINVAL for '{bad}'");
        }
        // Port 0 rejected.
        assert_eq!(
            any.check_egress("example.com", 0, TlsMode::Off, &empty_lo)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        // Two-key test-only loopback allowlist.
        assert!(LoopbackTestAllowlist::parse_csv("10.0.0.1:80").is_err());
        assert!(LoopbackTestAllowlist::parse_csv("127.0.0.2:80").is_err());
        assert!(LoopbackTestAllowlist::parse_csv("[::ffff:127.0.0.1]:80").is_err());
        assert!(LoopbackTestAllowlist::parse_csv("127.0.0.1:0").is_err());
        let lo = LoopbackTestAllowlist::parse_csv("127.0.0.1:19001,[::1]:19002").unwrap();

        // Key 1 alone (allowlist without Exact rule in NetScope) -> DENIED!
        assert_eq!(
            any.check_egress("127.0.0.1", 19001, TlsMode::Off, &lo)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // Key 2 alone (Exact rule in NetScope without allowlist) -> DENIED!
        let lo_scope = scope(vec![
            rule(
                HostMatch::Exact("127.0.0.1".into()),
                vec![PortRange::single(19001)],
                TlsPolicy::PlainOnly,
            ),
            rule(
                HostMatch::Exact("::1".into()),
                vec![PortRange::single(19002)],
                TlsPolicy::PlainOnly,
            ),
        ]);
        assert_eq!(
            lo_scope
                .check_egress("127.0.0.1", 19001, TlsMode::Off, &empty_lo)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // BOTH keys present -> PERMITTED for exact addr:port only!
        let p4 = lo_scope
            .check_egress("127.0.0.1", 19001, TlsMode::Off, &lo)
            .unwrap();
        assert!(
            lo_scope
                .check_resolved_ip(
                    &p4,
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    19001,
                    TlsMode::Off,
                    &lo
                )
                .is_ok()
        );
        assert!(
            lo_scope
                .check_egress("::1", 19002, TlsMode::Off, &lo)
                .is_ok()
        );

        // Wrong port (e.g. 8787) or mapped IPv6 (::ffff:127.0.0.1) STILL DENIED even with test allowlist!
        assert_eq!(
            lo_scope
                .check_egress("127.0.0.1", 8787, TlsMode::Off, &lo)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            lo_scope
                .check_egress("::ffff:127.0.0.1", 19001, TlsMode::Off, &lo)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        // DNS rebinding from public domain -> allowlisted loopback IP MUST BE DENIED!
        assert_eq!(
            lo_scope
                .check_resolved_ip(
                    &ParsedHost::Domain("rebind.example.com".into()),
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    19001,
                    TlsMode::Off,
                    &lo,
                )
                .unwrap_err()
                .kind,
            NetErrorKind::PrivateAddressDenied
        );
    }
}
