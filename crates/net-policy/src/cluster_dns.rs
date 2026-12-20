//! Pure-Rust Cluster DNS name parser and record types (`*.svc.cluster.local`) shared by
//! `os-cluster-state`, `os-cni`, `os-native` (`netd`), and userspace networking.
//!
//! Supported forms (case-insensitive ASCII, optional trailing dot):
//! - `<service>.<namespace>.svc.cluster.local` (A / AAAA)
//! - `<pod>.<service>.<namespace>.svc.cluster.local` (headless per-pod A / AAAA)
//! - `_<port>._<proto>.<service>.<namespace>.svc.cluster.local` (SRV; `_tcp` or `_udp`)

use serde::{Deserialize, Serialize};

/// Canonical cluster DNS suffix for service discovery.
pub const CLUSTER_DNS_DOMAIN: &str = "cluster.local";
pub const CLUSTER_SVC_SUFFIX: &str = "svc.cluster.local";

/// Transport protocol for a cluster service port and SRV query.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceProtocol {
    #[default]
    Tcp,
    Udp,
}

impl ServiceProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    pub fn parse_proto(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
}

/// DNS query record type supported by the cluster service resolver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRecordType {
    A,
    Aaaa,
    Srv,
    #[default]
    Any,
}

/// Canonical DNS SRV answer record (`RFC 2782`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrvRecord {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

/// Parsed `*.svc.cluster.local` DNS query target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedClusterDnsName {
    /// `<service>.<namespace>.svc.cluster.local`
    Service { service: String, namespace: String },
    /// `<pod>.<service>.<namespace>.svc.cluster.local`
    PodEndpoint {
        pod: String,
        service: String,
        namespace: String,
    },
    /// `_<port>._<proto>.<service>.<namespace>.svc.cluster.local`
    Srv {
        port_name: String,
        protocol: ServiceProtocol,
        service: String,
        namespace: String,
    },
}

/// Validate an RFC 1123 lowercase DNS label (`[a-z0-9-]`, `1..=63`, no leading/trailing `-`).
pub fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// True when `raw` targets the `.svc.cluster.local` zone (case-insensitive, optional trailing `.`).
pub fn is_cluster_service_dns_name(raw: &str) -> bool {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    trimmed.ends_with(".svc.cluster.local")
}

/// Parse a `*.svc.cluster.local` DNS name strictly; returns `None` for non-cluster or invalid names.
pub fn parse_cluster_dns_name(raw: &str) -> Option<ParsedClusterDnsName> {
    if raw.is_empty() || raw.len() > 254 || raw.starts_with('.') || raw.ends_with("..") {
        return None;
    }
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if !trimmed.is_ascii() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 5 {
        return None;
    }
    let n = labels.len();
    if labels[n - 3] != "svc" || labels[n - 2] != "cluster" || labels[n - 1] != "local" {
        return None;
    }
    let namespace = labels[n - 4];
    let service = labels[n - 5];
    if !valid_dns_label(namespace) || !valid_dns_label(service) {
        return None;
    }

    match labels.len() {
        5 => Some(ParsedClusterDnsName::Service {
            service: service.to_string(),
            namespace: namespace.to_string(),
        }),
        6 => {
            let pod = labels[0];
            if !valid_dns_label(pod) {
                return None;
            }
            Some(ParsedClusterDnsName::PodEndpoint {
                pod: pod.to_string(),
                service: service.to_string(),
                namespace: namespace.to_string(),
            })
        }
        7 => {
            let port_lbl = labels[0].strip_prefix('_')?;
            let proto_lbl = labels[1].strip_prefix('_')?;
            if !valid_dns_label(port_lbl) {
                return None;
            }
            let protocol = ServiceProtocol::parse_proto(proto_lbl)?;
            Some(ParsedClusterDnsName::Srv {
                port_name: port_lbl.to_string(),
                protocol,
                service: service.to_string(),
                namespace: namespace.to_string(),
            })
        }
        _ => None,
    }
}

/// Format the canonical FQDN for a cluster service (`<service>.<namespace>.svc.cluster.local`).
pub fn service_fqdn(service: &str, namespace: &str) -> String {
    format!("{service}.{namespace}.{CLUSTER_SVC_SUFFIX}")
}

/// Format the canonical FQDN for a headless pod endpoint (`<pod>.<service>.<namespace>.svc.cluster.local`).
pub fn pod_service_fqdn(pod: &str, service: &str, namespace: &str) -> String {
    format!("{pod}.{service}.{namespace}.{CLUSTER_SVC_SUFFIX}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_headless_and_srv_names_strictly() {
        assert_eq!(
            parse_cluster_dns_name("api.prod.svc.cluster.local."),
            Some(ParsedClusterDnsName::Service {
                service: "api".into(),
                namespace: "prod".into(),
            })
        );
        assert_eq!(
            parse_cluster_dns_name("API.PROD.SVC.CLUSTER.LOCAL"),
            Some(ParsedClusterDnsName::Service {
                service: "api".into(),
                namespace: "prod".into(),
            })
        );
        assert_eq!(
            parse_cluster_dns_name("pod-0.db.data.svc.cluster.local"),
            Some(ParsedClusterDnsName::PodEndpoint {
                pod: "pod-0".into(),
                service: "db".into(),
                namespace: "data".into(),
            })
        );
        assert_eq!(
            parse_cluster_dns_name("_http._tcp.web.default.svc.cluster.local"),
            Some(ParsedClusterDnsName::Srv {
                port_name: "http".into(),
                protocol: ServiceProtocol::Tcp,
                service: "web".into(),
                namespace: "default".into(),
            })
        );
        assert_eq!(
            parse_cluster_dns_name("_dns._UDP.coredns.kube-system.svc.cluster.local."),
            Some(ParsedClusterDnsName::Srv {
                port_name: "dns".into(),
                protocol: ServiceProtocol::Udp,
                service: "coredns".into(),
                namespace: "kube-system".into(),
            })
        );

        // Invalid / non-cluster names fail closed.
        assert!(parse_cluster_dns_name("example.com").is_none());
        assert!(parse_cluster_dns_name("svc.cluster.local").is_none());
        assert!(parse_cluster_dns_name("bad_svc.prod.svc.cluster.local").is_none());
        assert!(parse_cluster_dns_name("_http._sctp.web.prod.svc.cluster.local").is_none());
        assert!(parse_cluster_dns_name("-bad.prod.svc.cluster.local").is_none());
        assert!(parse_cluster_dns_name("a.b.c.d.svc.cluster.local").is_none());
    }
}
