//! Network egress SSRF/bogon/CIDR firewall policy (`egress`) and L3 overlay packet-inspection
//! firewall, anti-spoofing, tenant subnet derivation, and IPAM KV schemas (`overlay`).
//!
//! Extracted from `crates/abi` (`#118`) so unrelated OS/WASM binaries never carry network firewall
//! or packet-inspection policy engines.

pub mod cluster_dns;
pub mod egress;
pub mod overlay;

pub use egress::{EgressRuleExt, HostMatchExt, NetScopeExt};

use abi::auth_v2::RemoteScope;

/// Full `RemoteScope` capability attenuation including `NetScope` CIDR/host intersection.
pub trait RemoteScopeExt {
    fn attenuate(&self, requested: &Self) -> Self;
}

impl RemoteScopeExt for RemoteScope {
    fn attenuate(&self, requested: &Self) -> Self {
        self.attenuate_with_net(requested, |parent_net, req_net| {
            parent_net.attenuate(req_net)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::net_ctl::{EgressRule, HostMatch, NetQuota, NetScope, PortRange, TlsPolicy};

    #[test]
    fn net_scope_is_default_deny_and_monotonically_attenuated() {
        // Default / cloud_only / full MUST all set net = None (default-deny).
        assert!(RemoteScope::default().net.is_none());
        assert!(RemoteScope::default().is_empty());
        assert!(RemoteScope::cloud_only().net.is_none());
        assert!(RemoteScope::full().net.is_none());

        let net_parent = NetScope {
            rules: vec![EgressRule {
                host: HostMatch::Suffix("example.com".into()),
                ports: vec![PortRange {
                    start: 80,
                    end: 443,
                }],
                tls: TlsPolicy::Any,
            }],
            quota: NetQuota::default(),
        };
        let parent = RemoteScope {
            net: Some(net_parent),
            ..RemoteScope::default()
        };
        assert!(!parent.is_empty());
        assert!(parent.has_net());

        // Intersecting with full() (net: None) drops net -> default deny.
        assert!(parent.attenuate(&RemoteScope::full()).net.is_none());
        assert!(RemoteScope::full().attenuate(&parent).net.is_none());

        // Narrowing suffix -> exact subdomain, port range -> 443, tls Any -> Required.
        let req = RemoteScope {
            net: Some(NetScope {
                rules: vec![EgressRule {
                    host: HostMatch::Exact("api.example.com".into()),
                    ports: vec![PortRange::single(443)],
                    tls: TlsPolicy::TlsOnly,
                }],
                quota: NetQuota {
                    max_concurrent_streams: 2,
                    ..NetQuota::default()
                },
            }),
            ..RemoteScope::default()
        };
        let child = parent.attenuate(&req);
        let child_net = child.net.as_ref().expect("narrowed net scope");
        assert_eq!(child_net.rules.len(), 1);
        assert_eq!(
            child_net.rules[0].host,
            HostMatch::Exact("api.example.com".into())
        );
        assert_eq!(child_net.rules[0].ports, vec![PortRange::single(443)]);
        assert_eq!(child_net.rules[0].tls, TlsPolicy::TlsOnly);
        assert_eq!(child_net.quota.max_concurrent_streams, 2);

        // Re-widening attempt back to parent stays clamped to child.
        let re_widened = child.attenuate(&parent);
        assert_eq!(re_widened.net, child.net);
    }
}
