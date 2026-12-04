//! Phase 10a `netd` outbound stream socket gateway protocol, egress policy,
//! SSRF/private-IP/bogon/obfuscation validator, framing, and WASIX `AddrPort` codecs
//! (`#86`, `docs/architecture/contract.md` §2.16, §6 `Boundary::Network` v1).

use crate::contract::NETWORK_VERSION;
use crate::{Errno, Error};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Active `Boundary::Network` v1 `netd` wire protocol version.
pub const NETD_VERSION: u32 = NETWORK_VERSION;

/// Public local Unix stream socket served by `/usr/bin/netd` (`0666`, `SO_PEERCRED`-checked).
pub const NETD_SOCK: &str = "/run/netd.sock";

/// Privileged host bridge Unix stream socket (`0600`, uid 0 + verified `/usr/bin/netd` image).
pub const NET_HOST_SOCK: &str = "/run/net/host.sock";

/// Hard upper bound for a single length-prefixed JSON control message (16 KiB).
pub const NET_CONTROL_MAX_BYTES: usize = 16 * 1024;

/// Maximum payload bytes carried in a single stream `DATA` frame (16 KiB).
pub const NET_DATA_CHUNK_MAX: usize = 16 * 1024;

/// Initial per-direction flow-control window granted at stream open (64 KiB).
pub const NET_INITIAL_WINDOW_BYTES: u32 = 64 * 1024;

/// Maximum egress rules permitted inside one `NetScope`.
pub const NET_MAX_RULES: usize = 64;

/// Maximum port ranges permitted inside one `EgressRule`.
pub const NET_MAX_PORT_RANGES: usize = 16;

/// Server-enforced hard ceilings that no client-requested quota may exceed.
pub const MAX_CONCURRENT_STREAMS_CEILING: u32 = 32;
pub const MAX_BYTES_PER_STREAM_CEILING: u64 = 256 * 1024 * 1024;
pub const CONNECT_TIMEOUT_MS_CEILING: u64 = 30_000;
pub const IDLE_TIMEOUT_MS_CEILING: u64 = 300_000;
pub const MAX_STREAM_LIFETIME_MS_CEILING: u64 = 1_800_000;

/// Default quota values when omitted from `NetScope`.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 8;
pub const DEFAULT_MAX_BYTES_PER_STREAM: u64 = 16 * 1024 * 1024;
pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_MAX_STREAM_LIFETIME_MS: u64 = 300_000;

/// Binary data-plane frame tags shared between Unix socket (`[u8 tag][u32_be len][payload]`)
/// and WebSocket binary messages (`[u8 tag][payload]`).
pub const FRAME_DATA: u8 = 0x01;
pub const FRAME_CREDIT: u8 = 0x02;
pub const FRAME_HALF_CLOSE: u8 = 0x03;
pub const FRAME_CANCEL: u8 = 0x04;
pub const FRAME_CLOSED: u8 = 0x05;

/// Canonical WASIX `wasix_32v1` address family discriminants.
pub const WASIX_AF_UNSPEC: u8 = 0;
pub const WASIX_AF_INET4: u8 = 1;
pub const WASIX_AF_INET6: u8 = 2;
pub const WASIX_AF_UNIX: u8 = 3;

/// Canonical WASIX `wasix_32v1` socket type discriminants.
pub const WASIX_SOCK_UNKNOWN: u8 = 0;
pub const WASIX_SOCK_DGRAM: u8 = 1;
pub const WASIX_SOCK_STREAM: u8 = 2;
pub const WASIX_SOCK_RAW: u8 = 3;
pub const WASIX_SOCK_SEQPACKET: u8 = 4;

/// Canonical WASIX `AddrPort` (`__wasi_addr_port_t`) byte size & tags.
pub const WASIX_ADDR_PORT_SIZE: usize = 20;
pub const WASIX_ADDR_UNSPEC: u8 = 0;
pub const WASIX_ADDR_INET4: u8 = 1;
pub const WASIX_ADDR_INET6: u8 = 2;

/// WASI `sdflags` shutdown bitmask (`sock_shutdown`).
pub const WASI_SD_RD: u8 = 1;
pub const WASI_SD_WR: u8 = 2;

fn default_max_concurrent_streams() -> u32 {
    DEFAULT_MAX_CONCURRENT_STREAMS
}
fn default_max_bytes_per_stream() -> u64 {
    DEFAULT_MAX_BYTES_PER_STREAM
}
fn default_connect_timeout_ms() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_MS
}
fn default_idle_timeout_ms() -> u64 {
    DEFAULT_IDLE_TIMEOUT_MS
}
fn default_max_stream_lifetime_ms() -> u64 {
    DEFAULT_MAX_STREAM_LIFETIME_MS
}

/// Outbound network egress policy embedded in `RemoteScope.net` (default-deny when `None` or empty).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetScope {
    pub rules: Vec<EgressRule>,
    #[serde(default)]
    pub quota: NetQuota,
}

/// Single allowlist rule permitting outbound stream connections matching `(host, ports, tls)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRule {
    pub host: HostMatch,
    pub ports: Vec<PortRange>,
    #[serde(default)]
    pub tls: TlsPolicy,
}

/// Target host matcher for an [`EgressRule`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum HostMatch {
    /// Exact canonical hostname (case-insensitive) or canonical IP literal.
    Exact(String),
    /// Strict subdomain suffix (`>= 2` valid DNS labels; matches `*.<suffix>` only,
    /// NEVER the bare domain itself and NEVER IP literals).
    Suffix(String),
    /// IPv4 or IPv6 CIDR block.
    Cidr { addr: String, prefix_len: u8 },
    /// Any public hostname or public IP (still subject to SSRF/private-IP/bogon denials
    /// and NEVER satisfies the two-key loopback test allowlist).
    AnyPublic,
}

/// Inclusive TCP port range (`1 <= start <= end`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub const fn is_valid(&self) -> bool {
        self.start >= 1 && self.start <= self.end
    }

    pub const fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }

    pub fn intersect(&self, other: &Self) -> Option<Self> {
        let start = self.start.max(other.start);
        let end = self.end.min(other.end);
        (start >= 1 && start <= end).then_some(Self { start, end })
    }
}

/// TLS policy permitted by an [`EgressRule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsPolicy {
    #[default]
    PlainOnly,
    TlsOnly,
    Any,
}

impl TlsPolicy {
    pub const fn allows(self, mode: TlsMode) -> bool {
        match self {
            Self::PlainOnly => matches!(mode, TlsMode::Off),
            Self::TlsOnly => matches!(mode, TlsMode::On),
            Self::Any => true,
        }
    }

    pub const fn intersect(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::PlainOnly, Self::PlainOnly) => Some(Self::PlainOnly),
            (Self::TlsOnly, Self::TlsOnly) => Some(Self::TlsOnly),
            (Self::Any, x) | (x, Self::Any) => Some(x),
            (Self::PlainOnly, Self::TlsOnly) | (Self::TlsOnly, Self::PlainOnly) => None,
        }
    }
}

/// Requested TLS mode on a stream open request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    #[default]
    Off,
    On,
    StartTls,
}

/// Data-plane mode between a local guest and `netd` over `/run/netd.sock`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamMode {
    #[default]
    Raw,
    Framed,
}

/// Per-credential outbound stream resource quotas (strictly clamped to server ceilings).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetQuota {
    #[serde(default = "default_max_concurrent_streams")]
    pub max_concurrent_streams: u32,
    #[serde(default = "default_max_bytes_per_stream")]
    pub max_bytes_per_stream: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_sec: Option<u64>,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u64,
    #[serde(default = "default_max_stream_lifetime_ms")]
    pub max_stream_lifetime_ms: u64,
}

impl Default for NetQuota {
    fn default() -> Self {
        Self {
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            max_bytes_per_stream: DEFAULT_MAX_BYTES_PER_STREAM,
            max_bytes_per_sec: None,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            idle_timeout_ms: DEFAULT_IDLE_TIMEOUT_MS,
            max_stream_lifetime_ms: DEFAULT_MAX_STREAM_LIFETIME_MS,
        }
    }
}

impl NetQuota {
    pub fn validate(&self) -> Result<(), Error> {
        if self.max_concurrent_streams == 0
            || self.max_bytes_per_stream == 0
            || self.max_bytes_per_sec == Some(0)
            || self.connect_timeout_ms == 0
            || self.idle_timeout_ms == 0
            || self.max_stream_lifetime_ms == 0
        {
            return Err(Error::because(
                Errno::EINVAL,
                "network quota values must be non-zero",
            ));
        }
        Ok(())
    }

    pub fn clamped(&self) -> Result<Self, Error> {
        self.validate()?;
        Ok(Self {
            max_concurrent_streams: self
                .max_concurrent_streams
                .min(MAX_CONCURRENT_STREAMS_CEILING),
            max_bytes_per_stream: self.max_bytes_per_stream.min(MAX_BYTES_PER_STREAM_CEILING),
            max_bytes_per_sec: self.max_bytes_per_sec,
            connect_timeout_ms: self.connect_timeout_ms.min(CONNECT_TIMEOUT_MS_CEILING),
            idle_timeout_ms: self.idle_timeout_ms.min(IDLE_TIMEOUT_MS_CEILING),
            max_stream_lifetime_ms: self
                .max_stream_lifetime_ms
                .min(MAX_STREAM_LIFETIME_MS_CEILING),
        })
    }

    pub fn attenuate(&self, requested: &Self) -> Option<Self> {
        let a = self.clamped().ok()?;
        let b = requested.clamped().ok()?;
        let max_bytes_per_sec = match (a.max_bytes_per_sec, b.max_bytes_per_sec) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        };
        Some(Self {
            max_concurrent_streams: a.max_concurrent_streams.min(b.max_concurrent_streams),
            max_bytes_per_stream: a.max_bytes_per_stream.min(b.max_bytes_per_stream),
            max_bytes_per_sec,
            connect_timeout_ms: a.connect_timeout_ms.min(b.connect_timeout_ms),
            idle_timeout_ms: a.idle_timeout_ms.min(b.idle_timeout_ms),
            max_stream_lifetime_ms: a.max_stream_lifetime_ms.min(b.max_stream_lifetime_ms),
        })
    }
}

/// Structured network error classification returned alongside POSIX `Errno`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetErrorKind {
    PolicyDenied,
    PrivateAddressDenied,
    Offline,
    QuotaExceeded,
    Unsupported,
    Timeout,
    ConnectFailed,
    Canceled,
    ProtocolError,
    HostUnavailable,
    InvalidArgument,
    StreamReset,
}

/// Structured error returned by SSRF & policy evaluators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetFailure {
    pub errno: Errno,
    pub kind: NetErrorKind,
    pub message: String,
}

impl NetFailure {
    pub fn new(errno: Errno, kind: NetErrorKind, message: impl Into<String>) -> Self {
        Self {
            errno,
            kind,
            message: message.into(),
        }
    }

    pub fn into_error(self) -> Error {
        Error::because(self.errno, self.message)
    }
}

impl From<Errno> for NetFailure {
    fn from(errno: Errno) -> Self {
        let kind = match errno {
            Errno::EACCES | Errno::EPERM => NetErrorKind::PolicyDenied,
            Errno::ENOTCONN => NetErrorKind::Offline,
            Errno::EDQUOT | Errno::ENOSPC => NetErrorKind::QuotaExceeded,
            Errno::EOPNOTSUPP
            | Errno::EPROTONOSUPPORT
            | Errno::EAFNOSUPPORT
            | Errno::EPROTOTYPE => NetErrorKind::Unsupported,
            Errno::ETIMEDOUT => NetErrorKind::Timeout,
            Errno::ECANCELED => NetErrorKind::Canceled,
            Errno::ECONNREFUSED | Errno::ECONNABORTED | Errno::EADDRNOTAVAIL => {
                NetErrorKind::ConnectFailed
            }
            Errno::ECONNRESET | Errno::EPIPE => NetErrorKind::StreamReset,
            Errno::ENOENT | Errno::ENODEV => NetErrorKind::HostUnavailable,
            _ => NetErrorKind::InvalidArgument,
        };
        Self::new(errno, kind, errno.text())
    }
}

/// Control request sent from a local guest to `/usr/bin/netd` over `/run/netd.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetdReq {
    Hello {
        versions: Vec<u32>,
    },
    Connect {
        host: String,
        port: u16,
        #[serde(default)]
        tls: TlsMode,
        #[serde(default)]
        mode: StreamMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    Resolve {
        host: String,
        #[serde(default)]
        port: u16,
    },
    Status {},
}

/// Control reply sent from `/usr/bin/netd` to a local guest over `/run/netd.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NetdResp {
    Welcome {
        version: u32,
        max_chunk: usize,
        initial_window: u32,
    },
    Connected {
        stream_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_addr: Option<String>,
        mode: StreamMode,
        initial_window: u32,
        quota: NetQuota,
    },
    Resolved {
        addrs: Vec<String>,
    },
    Status {
        version: u32,
        host_kind: String,
        active_streams: u32,
        ready: bool,
    },
    Error {
        errno: Errno,
        error: NetErrorKind,
        message: String,
    },
}

/// Control request sent from `/usr/bin/netd` to the host bridge over `/run/net/host.sock`
/// (with `SCM_RIGHTS = [client_sock_fd]` on `Open` and `Resolve`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostNetReq {
    Hello {
        versions: Vec<u32>,
    },
    Open {
        host: String,
        port: u16,
        #[serde(default)]
        tls: TlsMode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    Resolve {
        host: String,
        #[serde(default)]
        port: u16,
    },
    Status {},
}

/// Control reply sent from the host bridge to `/usr/bin/netd` over `/run/net/host.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostNetResp {
    Welcome {
        version: u32,
        host_kind: String,
    },
    Opened {
        stream_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer_addr: Option<String>,
        initial_window: u32,
        quota: NetQuota,
    },
    Resolved {
        addrs: Vec<String>,
    },
    Status {
        version: u32,
        host_kind: String,
        active_streams: u32,
        ready: bool,
    },
    Error {
        errno: Errno,
        error: NetErrorKind,
        message: String,
    },
}

/// Terminal stream closure payload carried in `FRAME_CLOSED` (`0x05`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamClosed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errno: Option<Errno>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<NetErrorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub bytes_sent: u64,
    #[serde(default)]
    pub bytes_received: u64,
}

/// Parsed data-plane frame exchanged across `/run/net/host.sock`, WebSocket, and `Framed` clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataFrame {
    Data(Vec<u8>),
    Credit(u32),
    HalfClose,
    Cancel,
    Closed(StreamClosed),
}

impl HostMatch {
    fn ip_range(&self) -> Option<crate::overlay::IpCidr> {
        use crate::overlay::{IpCidr, Ipv4Cidr, Ipv6Cidr};
        let (addr, prefix) = match self {
            Self::Cidr { addr, prefix_len } => (addr.parse::<IpAddr>().ok()?, Some(*prefix_len)),
            Self::Exact(host) => (host.parse::<IpAddr>().ok()?, None),
            _ => return None,
        };
        match addr {
            IpAddr::V4(ip) => Ipv4Cidr::new(ip, prefix.unwrap_or(32)).map(IpCidr::V4),
            IpAddr::V6(ip) => Ipv6Cidr::new(ip, prefix.unwrap_or(128)).map(IpCidr::V6),
        }
    }

    fn valid(&self) -> bool {
        match self {
            Self::AnyPublic => true,
            Self::Cidr { .. } => self.ip_range().is_some(),
            Self::Exact(s) if s.parse::<IpAddr>().is_ok() => true,
            Self::Exact(s) | Self::Suffix(s) => {
                let host = s.strip_suffix('.').unwrap_or(s);
                let last = host.rsplit('.').next().unwrap_or("");
                let numeric = last.bytes().all(|b| b.is_ascii_digit())
                    || last
                        .strip_prefix("0x")
                        .or_else(|| last.strip_prefix("0X"))
                        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()));
                !numeric
                    && host.len() <= 253
                    && (!matches!(self, Self::Suffix(_)) || host.contains('.'))
                    && host.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            }
        }
    }

    fn covers(&self, child: &Self) -> bool {
        use crate::overlay::IpCidr;

        // CIDR rules still pass through the broker's private-address filter.
        // An explicit Exact grant for a denied IP has different authority.
        fn public_range(inner: IpCidr) -> bool {
            const RESERVED: &[&str] = &[
                "0.0.0.0/8",
                "10.0.0.0/8",
                "100.64.0.0/10",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.0.0.0/24",
                "192.0.2.0/24",
                "192.88.99.0/24",
                "192.168.0.0/16",
                "198.18.0.0/15",
                "198.51.100.0/24",
                "203.0.113.0/24",
                "224.0.0.0/3",
                "::/96",
                "::ffff:0:0/96",
                "::ffff:0:0:0/96",
                "64:ff9b::/96",
                "64:ff9b:1::/48",
                "100::/64",
                "2001::/32",
                "2001:2::/48",
                "2001:10::/28",
                "2001:20::/28",
                "2001:db8::/32",
                "2002::/16",
                "fc00::/7",
                "fe80::/10",
                "fec0::/10",
                "ff00::/8",
            ];
            !RESERVED
                .iter()
                .any(|r| IpCidr::parse(r).and_then(|p| p.intersect(inner)) == Some(inner))
        }
        let domain = |s: &str| s.trim_end_matches('.').to_ascii_lowercase();
        let subdomain = |c: &str, p: &str| c.strip_suffix(p).is_some_and(|s| s.ends_with('.'));
        match (self, child) {
            (Self::AnyPublic, Self::AnyPublic) => true,
            (Self::AnyPublic, other) => {
                if let Some(ip) = other.ip_range() {
                    return public_range(ip);
                }
                let (Self::Exact(host) | Self::Suffix(host)) = other else {
                    return false;
                };
                let s = domain(host);
                s.contains('.')
                    && ![
                        "localhost",
                        "localdomain",
                        "local",
                        "internal",
                        "arpa",
                        "lan",
                        "home",
                        "corp",
                        "intranet",
                        "metadata.goog",
                    ]
                    .iter()
                    .any(|p| s == *p || subdomain(&s, p))
            }
            (Self::Exact(p), Self::Exact(c)) => match (p.parse::<IpAddr>(), c.parse::<IpAddr>()) {
                (Ok(a), Ok(b)) => a == b,
                (Err(_), Err(_)) => domain(p) == domain(c),
                _ => false,
            },
            (Self::Exact(_), Self::Cidr { .. }) => self
                .ip_range()
                .is_some_and(|ip| Some(ip) == child.ip_range()),
            (Self::Suffix(p), Self::Exact(c)) => {
                c.parse::<IpAddr>().is_err() && subdomain(&domain(c), &domain(p))
            }
            (Self::Suffix(p), Self::Suffix(c)) => {
                domain(c) == domain(p) || subdomain(&domain(c), &domain(p))
            }
            (Self::Cidr { .. }, _) => child.ip_range().is_some_and(|inner| {
                (!matches!(child, Self::Exact(_)) || public_range(inner))
                    && self.ip_range().and_then(|outer| outer.intersect(inner)) == Some(inner)
            }),
            _ => false,
        }
    }
}

impl NetScope {
    /// Every child destination, port and TLS mode must be granted within the parent's quotas.
    pub fn contains(&self, child: &Self) -> bool {
        let valid_rules = |scope: &NetScope| {
            scope.rules.len() <= NET_MAX_RULES
                && scope.rules.iter().all(|r| {
                    r.host.valid()
                        && !r.ports.is_empty()
                        && r.ports.len() <= NET_MAX_PORT_RANGES
                        && r.ports.iter().all(PortRange::is_valid)
                })
        };
        if !valid_rules(self)
            || !valid_rules(child)
            || self.quota.attenuate(&child.quota).as_ref() != Some(&child.quota)
        {
            return false;
        }
        child.rules.iter().all(|rule| {
            [TlsMode::On, TlsMode::Off]
                .into_iter()
                .filter(|&tls| rule.tls.allows(tls))
                .all(|tls| {
                    let mut ranges: Vec<_> = self
                        .rules
                        .iter()
                        .filter(|p| p.tls.allows(tls) && p.host.covers(&rule.host))
                        .flat_map(|p| p.ports.iter().copied())
                        .collect();
                    ranges.sort();
                    rule.ports.iter().all(|r| {
                        let mut next = u32::from(r.start);
                        for p in &ranges {
                            if u32::from(p.start) > next {
                                break;
                            }
                            next = next.max(u32::from(p.end) + 1);
                        }
                        next > u32::from(r.end)
                    })
                })
        })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

// =============================================================================
// Control & Data Framing Codecs
// =============================================================================

/// Encode a length-prefixed JSON control message (`[u32_be len][json]`, `1 <= len <= NET_CONTROL_MAX_BYTES`).
pub fn encode_control_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    let payload =
        serde_json::to_vec(value).map_err(|e| Error::because(Errno::EINVAL, e.to_string()))?;
    if payload.is_empty() || payload.len() > NET_CONTROL_MAX_BYTES {
        return Err(Error::because(
            Errno::E2BIG,
            format!("netd control frame exceeds {NET_CONTROL_MAX_BYTES} bytes"),
        ));
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode a JSON control payload (without the 4-byte length prefix).
pub fn decode_control_payload<T: DeserializeOwned>(payload: &[u8]) -> Result<T, Error> {
    if payload.is_empty() {
        return Err(Error::because(Errno::EINVAL, "empty netd control payload"));
    }
    if payload.len() > NET_CONTROL_MAX_BYTES {
        return Err(Errno::E2BIG.into());
    }
    serde_json::from_slice(payload).map_err(|e| Error::because(Errno::EINVAL, e.to_string()))
}

/// Read one `[u32_be len][json]` control frame from a byte reader closure.
pub fn read_control_frame(
    mut recv: impl FnMut(&mut [u8]) -> Result<usize, Errno>,
) -> Result<Vec<u8>, Error> {
    let mut hdr = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        match recv(&mut hdr[got..]) {
            Ok(0) => {
                return Err(Error::because(
                    Errno::ECONNRESET,
                    "peer closed before netd control header",
                ));
            }
            Ok(n) => got += n,
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > NET_CONTROL_MAX_BYTES {
        return Err(Error::because(
            if len == 0 {
                Errno::EINVAL
            } else {
                Errno::E2BIG
            },
            "invalid netd control frame length",
        ));
    }
    let mut payload = vec![0u8; len];
    let mut pos = 0usize;
    while pos < len {
        match recv(&mut payload[pos..]) {
            Ok(0) => {
                return Err(Error::because(
                    Errno::ECONNRESET,
                    "peer closed mid netd control frame",
                ));
            }
            Ok(n) => pos += n,
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(payload)
}

/// Write a complete frame to a byte writer closure.
pub fn write_all_frame(
    frame: &[u8],
    mut send: impl FnMut(&[u8]) -> Result<usize, Errno>,
) -> Result<(), Error> {
    let mut remaining = frame;
    while !remaining.is_empty() {
        match send(remaining) {
            Ok(0) => return Err(Errno::EPIPE.into()),
            Ok(n) => remaining = &remaining[n..],
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Encode a `DataFrame` in Unix-socket wire format: `[u8 tag][u32_be len][payload]`.
pub fn encode_unix_data_frame(frame: &DataFrame) -> Result<Vec<u8>, Error> {
    let (tag, payload): (u8, Vec<u8>) = match frame {
        DataFrame::Data(bytes) => {
            if bytes.len() > NET_DATA_CHUNK_MAX {
                return Err(Error::because(
                    Errno::EMSGSIZE,
                    "DATA frame exceeds NET_DATA_CHUNK_MAX",
                ));
            }
            (FRAME_DATA, bytes.clone())
        }
        DataFrame::Credit(n) => {
            if *n == 0 {
                return Err(Error::because(Errno::EINVAL, "CREDIT must be non-zero"));
            }
            (FRAME_CREDIT, n.to_be_bytes().to_vec())
        }
        DataFrame::HalfClose => (FRAME_HALF_CLOSE, Vec::new()),
        DataFrame::Cancel => (FRAME_CANCEL, Vec::new()),
        DataFrame::Closed(info) => {
            let json = serde_json::to_vec(info)
                .map_err(|e| Error::because(Errno::EINVAL, e.to_string()))?;
            if json.len() > NET_CONTROL_MAX_BYTES {
                return Err(Errno::E2BIG.into());
            }
            (FRAME_CLOSED, json)
        }
    };
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(tag);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode a `DataFrame` from `(tag, payload)` (shared between Unix-socket and WebSocket codecs).
pub fn decode_data_frame_body(tag: u8, payload: &[u8]) -> Result<DataFrame, Error> {
    match tag {
        FRAME_DATA => {
            if payload.len() > NET_DATA_CHUNK_MAX {
                return Err(Error::because(
                    Errno::EMSGSIZE,
                    "DATA frame exceeds NET_DATA_CHUNK_MAX",
                ));
            }
            Ok(DataFrame::Data(payload.to_vec()))
        }
        FRAME_CREDIT => {
            if payload.len() != 4 {
                return Err(Error::because(
                    Errno::EINVAL,
                    "CREDIT frame must carry 4 bytes",
                ));
            }
            let n = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if n == 0 {
                return Err(Error::because(Errno::EINVAL, "CREDIT must be non-zero"));
            }
            Ok(DataFrame::Credit(n))
        }
        FRAME_HALF_CLOSE => {
            if !payload.is_empty() {
                return Err(Error::because(
                    Errno::EINVAL,
                    "HALF_CLOSE frame must be empty",
                ));
            }
            Ok(DataFrame::HalfClose)
        }
        FRAME_CANCEL => {
            if !payload.is_empty() {
                return Err(Error::because(Errno::EINVAL, "CANCEL frame must be empty"));
            }
            Ok(DataFrame::Cancel)
        }
        FRAME_CLOSED => {
            if payload.len() > NET_CONTROL_MAX_BYTES {
                return Err(Errno::E2BIG.into());
            }
            let closed = if payload.is_empty() {
                StreamClosed::default()
            } else {
                serde_json::from_slice(payload)
                    .map_err(|e| Error::because(Errno::EINVAL, e.to_string()))?
            };
            Ok(DataFrame::Closed(closed))
        }
        _ => Err(Error::because(
            Errno::EINVAL,
            format!("unknown netd data frame tag 0x{tag:02x}"),
        )),
    }
}

/// Try decoding one Unix-socket `[u8 tag][u32_be len][payload]` frame from a streaming buffer.
/// Returns `Ok(Some((frame, consumed_bytes)))` if complete, `Ok(None)` if more bytes are needed.
pub fn try_decode_unix_data_frame(buf: &[u8]) -> Result<Option<(DataFrame, usize)>, Error> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let tag = buf[0];
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    let max_len = match tag {
        FRAME_DATA => NET_DATA_CHUNK_MAX,
        FRAME_CREDIT => 4,
        FRAME_HALF_CLOSE | FRAME_CANCEL => 0,
        FRAME_CLOSED => NET_CONTROL_MAX_BYTES,
        _ => {
            return Err(Error::because(
                Errno::EINVAL,
                format!("unknown netd data frame tag 0x{tag:02x}"),
            ));
        }
    };
    if len > max_len {
        return Err(Error::because(
            Errno::EMSGSIZE,
            "netd data frame length exceeds bound",
        ));
    }
    let total = 5 + len;
    if buf.len() < total {
        return Ok(None);
    }
    let frame = decode_data_frame_body(tag, &buf[5..total])?;
    Ok(Some((frame, total)))
}

/// Encode a `DataFrame` in WebSocket binary message format: `[u8 tag][payload]`.
pub fn encode_ws_data_frame(frame: &DataFrame) -> Result<Vec<u8>, Error> {
    let unix = encode_unix_data_frame(frame)?;
    let mut out = Vec::with_capacity(unix.len() - 4);
    out.push(unix[0]);
    out.extend_from_slice(&unix[5..]);
    Ok(out)
}

/// Decode a `DataFrame` from a WebSocket binary message (`[u8 tag][payload]`).
pub fn decode_ws_data_frame(msg: &[u8]) -> Result<DataFrame, Error> {
    if msg.is_empty() {
        return Err(Error::because(
            Errno::EINVAL,
            "empty WebSocket binary data frame",
        ));
    }
    decode_data_frame_body(msg[0], &msg[1..])
}

// =============================================================================
// WASIX `AddrPort` (`__wasi_addr_port_t`) Codec
// =============================================================================

/// Encode a `SocketAddr` into the 20-byte WASIX `wasix_32v1` `__wasi_addr_port_t` layout:
/// - byte 0: tag (`1 = Inet4`, `2 = Inet6`)
/// - byte 1: 0 (alignment padding)
/// - bytes 2..4: `port` (u16 LE)
/// - bytes 4..8 (Inet4): 4 IPv4 octets `[n0, n1, n2, n3]`
/// - bytes 4..20 (Inet6): 8 `u16` segments in LE
pub fn encode_wasix_addr_port(addr: SocketAddr) -> [u8; WASIX_ADDR_PORT_SIZE] {
    let mut out = [0u8; WASIX_ADDR_PORT_SIZE];
    out[2..4].copy_from_slice(&addr.port().to_le_bytes());
    match addr {
        SocketAddr::V4(v4) => {
            out[0] = WASIX_ADDR_INET4;
            out[4..8].copy_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out[0] = WASIX_ADDR_INET6;
            for (i, seg) in v6.ip().segments().iter().enumerate() {
                let off = 4 + i * 2;
                out[off..off + 2].copy_from_slice(&seg.to_le_bytes());
            }
        }
    }
    out
}

/// Decode a 20-byte WASIX `wasix_32v1` `__wasi_addr_port_t` buffer into a `SocketAddr`.
pub fn decode_wasix_addr_port(buf: &[u8]) -> Result<SocketAddr, Errno> {
    if buf.len() < WASIX_ADDR_PORT_SIZE {
        return Err(Errno::EINVAL);
    }
    let tag = buf[0];
    let port = u16::from_le_bytes([buf[2], buf[3]]);
    match tag {
        WASIX_ADDR_INET4 => {
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        WASIX_ADDR_INET6 => {
            let mut segs = [0u16; 8];
            for (i, slot) in segs.iter_mut().enumerate() {
                let off = 4 + i * 2;
                *slot = u16::from_le_bytes([buf[off], buf[off + 1]]);
            }
            let ip = Ipv6Addr::from(segs);
            Ok(SocketAddr::new(IpAddr::V6(ip), port))
        }
        WASIX_ADDR_UNSPEC => Err(Errno::EAFNOSUPPORT),
        _ => Err(Errno::EAFNOSUPPORT),
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nt01_protocol_framing_and_deny_unknown_fields() {
        let req = NetdReq::Connect {
            host: "api.example.com".into(),
            port: 443,
            tls: TlsMode::On,
            mode: StreamMode::Framed,
            timeout_ms: Some(5000),
        };
        let encoded = encode_control_frame(&req).unwrap();
        let mut cursor = encoded.as_slice();
        let body = read_control_frame(|buf| {
            let n = buf.len().min(cursor.len()).min(11);
            buf[..n].copy_from_slice(&cursor[..n]);
            cursor = &cursor[n..];
            Ok(n)
        })
        .unwrap();
        assert_eq!(decode_control_payload::<NetdReq>(&body).unwrap(), req);

        // Unknown fields strictly rejected across all wire types.
        assert!(serde_json::from_str::<NetdReq>(r#"{"op":"status","uid":0}"#).is_err());
        assert!(serde_json::from_str::<HostNetReq>(r#"{"op":"status","token":"x"}"#).is_err());
        assert!(serde_json::from_str::<NetScope>(r#"{"rules":[],"extra":1}"#).is_err());
        assert!(
            serde_json::from_str::<NetQuota>(r#"{"max_concurrent_streams":4,"evil":true}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<PortRange>(r#"{"start":80,"end":443,"extra":1}"#).is_err());

        // Data frames round-trip over both Unix-socket and WebSocket binary codecs.
        let frames = vec![
            DataFrame::Data(b"hello world".to_vec()),
            DataFrame::Credit(4096),
            DataFrame::HalfClose,
            DataFrame::Cancel,
            DataFrame::Closed(StreamClosed {
                errno: Some(Errno::EDQUOT),
                error: Some(NetErrorKind::QuotaExceeded),
                message: Some("byte cap".into()),
                bytes_sent: 100,
                bytes_received: 200,
            }),
        ];
        for f in frames {
            let u = encode_unix_data_frame(&f).unwrap();
            let (decoded_u, consumed) = try_decode_unix_data_frame(&u).unwrap().unwrap();
            assert_eq!(decoded_u, f);
            assert_eq!(consumed, u.len());
            // Partial frame returns Ok(None)
            assert!(
                try_decode_unix_data_frame(&u[..u.len() - 1])
                    .unwrap()
                    .is_none()
            );

            let w = encode_ws_data_frame(&f).unwrap();
            assert_eq!(decode_ws_data_frame(&w).unwrap(), f);
        }

        // Oversized DATA frame rejected.
        assert_eq!(
            encode_unix_data_frame(&DataFrame::Data(vec![0u8; NET_DATA_CHUNK_MAX + 1]))
                .unwrap_err()
                .errno,
            Errno::EMSGSIZE
        );
        // Zero CREDIT rejected.
        assert_eq!(
            encode_unix_data_frame(&DataFrame::Credit(0))
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        // WASIX AddrPort roundtrip for IPv4 & IPv6.
        let v4: SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert_eq!(
            decode_wasix_addr_port(&encode_wasix_addr_port(v4)).unwrap(),
            v4
        );
        let v6: SocketAddr = "[2606:2800:220:1:248:1893:25c8:1946]:8443".parse().unwrap();
        assert_eq!(
            decode_wasix_addr_port(&encode_wasix_addr_port(v6)).unwrap(),
            v6
        );
        let lo6: SocketAddr = "[::1]:9999".parse().unwrap();
        assert_eq!(
            decode_wasix_addr_port(&encode_wasix_addr_port(lo6)).unwrap(),
            lo6
        );
    }

}
