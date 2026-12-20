//! Tenant-scoped Cluster DNS & VIP Service Discovery (`ServiceRecord`, `EndpointSliceRecord`,
//! deterministic ClusterIP VIP allocator, ready-endpoint reconciliation, and A/AAAA/SRV resolver).
//!
//! All state lives strictly under `/t/<tenant>/...` in `ClusterState`:
//! - `/t/<tenant>/services/<namespace>/<service_name>`
//! - `/t/<tenant>/endpointslices/<namespace>/<service_name>`
//! - `/t/<tenant>/service-vips/v4/<a-b-c-d>`
//! - `/t/<tenant>/service-vips/v6/<32-hex>`
//!
//! VIP pools (`10.128.0.0/10` RFC 1918 and `fd50:6f74::/32` RFC 4193 ULA) are strictly disjoint
//! from the pod L3 overlay pools (`10.64.0.0/10` and `fd50:6f73::/32`) and are deterministically
//! partitioned per tenant with zero cross-tenant sharing.

use crate::fencing::{decode_record, encode_record, node_key};
use crate::range::scan_prefix;
use crate::scheduler::{
    BindingPhase, DEFAULT_HEARTBEAT_TIMEOUT_SECS, WorkloadBinding, check_grant_scope,
    workload_binding_key,
};
use crate::{
    ClusterCall, ClusterError, ClusterGrant, ClusterReply, ClusterStore, Compare, CompareOp,
    CompareTarget, KeyValue, NodeRecord, RangeEnd, TxnOp, valid_tenant_name,
};
use abi::Errno;
use abi::overlay::{Ipv4Cidr, Ipv6Cidr};
pub use os_net_policy::cluster_dns::{
    CLUSTER_DNS_DOMAIN, CLUSTER_SVC_SUFFIX, DnsRecordType, ParsedClusterDnsName, ServiceProtocol,
    SrvRecord, is_cluster_service_dns_name, parse_cluster_dns_name, pod_service_fqdn, service_fqdn,
    valid_dns_label,
};
use os_net_policy::overlay::{ipv4_key_segment, ipv6_key_segment};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Reserved RFC 1918 IPv4 ClusterIP / VIP supernet (`10.128.0.0/10`, disjoint from pod `10.64.0.0/10`).
pub const SERVICE_VIP_V4_SUPERNET: Ipv4Cidr = Ipv4Cidr {
    net: Ipv4Addr::new(10, 128, 0, 0),
    prefix_len: 10,
};

/// Reserved RFC 4193 ULA IPv6 ClusterIP / VIP supernet (`fd50:6f74::/32`, disjoint from pod `fd50:6f73::/32`).
pub const SERVICE_VIP_V6_SUPERNET: Ipv6Cidr = Ipv6Cidr {
    net: Ipv6Addr::new(0xfd50, 0x6f74, 0, 0, 0, 0, 0, 0),
    prefix_len: 32,
};

/// Maximum usable host offsets in a tenant's `/24` VIP subnet (`.1..=.254`).
const MAX_TENANT_VIPS: u16 = 254;

fn sha384_labeled(prefix: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(prefix);
    for p in parts {
        h.update(((*p).len() as u32).to_be_bytes());
        h.update(p);
    }
    let digest = h.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    out
}

/// Derive canonical `org:<slug>` scope identifier when `tenant` is an org tenant (`org-<slug>`).
fn derive_org_id_for_tenant(tenant: &str) -> Option<String> {
    tenant
        .strip_prefix("org-")
        .filter(|slug| !slug.is_empty())
        .map(|slug| format!("org:{slug}"))
}

/// Deterministically derive a tenant's `/24` IPv4 ClusterIP VIP pool inside `10.128.0.0/10`.
pub fn derive_tenant_vip_v4_cidr(tenant: &str) -> Ipv4Cidr {
    let h = sha384_labeled(b"os-svc-vip-v1-v4:", &[tenant.as_bytes()]);
    let b = 128 + (h[0] & 0x3f);
    let c = h[1];
    Ipv4Cidr {
        net: Ipv4Addr::new(10, b, c, 0),
        prefix_len: 24,
    }
}

/// Deterministically derive a tenant's `/64` IPv6 ULA ClusterIP VIP pool inside `fd50:6f74::/32`.
pub fn derive_tenant_vip_v6_cidr(tenant: &str) -> Ipv6Cidr {
    let h = sha384_labeled(b"os-svc-vip-v1-v6:", &[tenant.as_bytes()]);
    let s2 = u16::from_be_bytes([h[0], h[1]]);
    let s3 = u16::from_be_bytes([h[2], h[3]]);
    Ipv6Cidr {
        net: Ipv6Addr::new(0xfd50, 0x6f74, s2, s3, 0, 0, 0, 0),
        prefix_len: 64,
    }
}

/// Compute the deterministic starting host offset `1..=254` for `(tenant, namespace, service_name)`.
pub fn deterministic_vip_slot(tenant: &str, namespace: &str, service_name: &str) -> u8 {
    let h = sha384_labeled(
        b"os-svc-vip-v1-slot:",
        &[tenant.as_bytes(), namespace.as_bytes(), service_name.as_bytes()],
    );
    let raw = u16::from_be_bytes([h[0], h[1]]);
    ((raw % MAX_TENANT_VIPS) as u8) + 1
}

/// Compute the IPv4 and IPv6 ClusterIP pair for a given `slot` (`1..=254`) within `tenant`'s pools.
pub fn vip_pair_for_slot(tenant: &str, slot: u8) -> (Ipv4Addr, Ipv6Addr) {
    let v4_cidr = derive_tenant_vip_v4_cidr(tenant);
    let [a, b, c, _] = v4_cidr.net.octets();
    let v4 = Ipv4Addr::new(a, b, c, slot);

    let v6_cidr = derive_tenant_vip_v6_cidr(tenant);
    let s = v6_cidr.net.segments();
    let v6 = Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, u16::from(slot));
    (v4, v6)
}

fn check_service_coords(
    tenant: &str,
    namespace: &str,
    service_name: &str,
) -> Result<(), ClusterError> {
    if !valid_tenant_name(tenant) || !valid_dns_label(namespace) || !valid_dns_label(service_name) {
        return Err(ClusterError::because(
            Errno::EINVAL,
            "invalid tenant, namespace, or service DNS name",
        ));
    }
    Ok(())
}

pub fn service_key(
    tenant: &str,
    namespace: &str,
    service_name: &str,
) -> Result<String, ClusterError> {
    check_service_coords(tenant, namespace, service_name)?;
    Ok(format!("/t/{tenant}/services/{namespace}/{service_name}"))
}

pub fn endpoint_slice_key(
    tenant: &str,
    namespace: &str,
    service_name: &str,
) -> Result<String, ClusterError> {
    check_service_coords(tenant, namespace, service_name)?;
    Ok(format!(
        "/t/{tenant}/endpointslices/{namespace}/{service_name}"
    ))
}

pub fn service_vip_v4_key(tenant: &str, ip: Ipv4Addr) -> Result<String, ClusterError> {
    if !valid_tenant_name(tenant) {
        return Err(ClusterError::because(Errno::EINVAL, "invalid tenant"));
    }
    Ok(format!(
        "/t/{tenant}/service-vips/v4/{}",
        ipv4_key_segment(ip)
    ))
}

pub fn service_vip_v6_key(tenant: &str, ip: Ipv6Addr) -> Result<String, ClusterError> {
    if !valid_tenant_name(tenant) {
        return Err(ClusterError::because(Errno::EINVAL, "invalid tenant"));
    }
    Ok(format!(
        "/t/{tenant}/service-vips/v6/{}",
        ipv6_key_segment(ip)
    ))
}

/// Service exposure type (`ClusterIp` allocates a tenant-scoped VIP; `Headless` exposes pod IPs directly).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceType {
    #[default]
    ClusterIp,
    Headless,
}

/// Named port mapping exposed by a cluster [`ServiceRecord`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicePort {
    pub name: String,
    #[serde(default)]
    pub protocol: ServiceProtocol,
    pub port: u16,
    pub target_port: u16,
}

impl ServicePort {
    pub fn validate(&self) -> Result<(), ClusterError> {
        if !valid_dns_label(&self.name) || self.port == 0 || self.target_port == 0 {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid service port definition",
            ));
        }
        Ok(())
    }
}

/// Input specification for creating a tenant-scoped Cluster Service.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    pub tenant: String,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub service_type: ServiceType,
    pub selector: BTreeMap<String, String>,
    pub ports: Vec<ServicePort>,
}

impl ServiceSpec {
    pub fn validate(&self) -> Result<(), ClusterError> {
        check_service_coords(&self.tenant, &self.namespace, &self.name)?;
        if self.selector.is_empty()
            || self.selector.len() > 32
            || self.ports.is_empty()
            || self.ports.len() > 32
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "service must declare 1..=32 selector labels and 1..=32 ports",
            ));
        }
        let mut names = BTreeSet::new();
        for p in &self.ports {
            p.validate()?;
            if !names.insert((p.name.as_str(), p.protocol)) {
                return Err(ClusterError::because(
                    Errno::EINVAL,
                    "duplicate service port name and protocol",
                ));
            }
        }
        Ok(())
    }
}

/// First-class Service resource stored at `/t/<tenant>/services/<namespace>/<name>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRecord {
    pub tenant: String,
    pub namespace: String,
    pub name: String,
    pub service_type: ServiceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_ip_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_ip_v6: Option<String>,
    pub selector: BTreeMap<String, String>,
    pub ports: Vec<ServicePort>,
    pub created_at: u64,
}

impl ServiceRecord {
    pub fn validate(&self) -> Result<(), ClusterError> {
        check_service_coords(&self.tenant, &self.namespace, &self.name)?;
        if self.selector.is_empty() || self.ports.is_empty() {
            return Err(ClusterError::because(Errno::EINVAL, "invalid service record"));
        }
        for p in &self.ports {
            p.validate()?;
        }
        match self.service_type {
            ServiceType::ClusterIp => {
                let Some(ref v4) = self.cluster_ip_v4 else {
                    return Err(ClusterError::because(
                        Errno::EINVAL,
                        "ClusterIp service requires cluster_ip_v4",
                    ));
                };
                let parsed_v4: Ipv4Addr = v4.parse().map_err(|_| {
                    ClusterError::because(Errno::EINVAL, "invalid cluster_ip_v4")
                })?;
                if !derive_tenant_vip_v4_cidr(&self.tenant).contains(parsed_v4) {
                    return Err(ClusterError::because(
                        Errno::EINVAL,
                        "cluster_ip_v4 outside tenant VIP CIDR",
                    ));
                }
                if let Some(ref v6) = self.cluster_ip_v6 {
                    let parsed_v6: Ipv6Addr = v6.parse().map_err(|_| {
                        ClusterError::because(Errno::EINVAL, "invalid cluster_ip_v6")
                    })?;
                    if !derive_tenant_vip_v6_cidr(&self.tenant).contains(parsed_v6) {
                        return Err(ClusterError::because(
                            Errno::EINVAL,
                            "cluster_ip_v6 outside tenant VIP ULA CIDR",
                        ));
                    }
                }
            }
            ServiceType::Headless => {
                if self.cluster_ip_v4.is_some() || self.cluster_ip_v6.is_some() {
                    return Err(ClusterError::because(
                        Errno::EINVAL,
                        "headless service must not hold a ClusterIP VIP",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Tenant-scoped VIP reservation stored at `/t/<tenant>/service-vips/{v4,v6}/<ip>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceVipRecord {
    pub tenant: String,
    pub namespace: String,
    pub service_name: String,
    pub ip: String,
    pub allocated_at: u64,
}

/// One Ready backing pod endpoint projected into an [`EndpointSliceRecord`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceEndpoint {
    pub workload_id: String,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_v6: Option<String>,
    pub ports: Vec<ServicePort>,
    pub ready: bool,
    pub schedule_generation: u64,
    pub lease_epoch: u64,
}

/// Ready-endpoint projection stored at `/t/<tenant>/endpointslices/<namespace>/<service_name>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointSliceRecord {
    pub tenant: String,
    pub namespace: String,
    pub service_name: String,
    pub slice_generation: u64,
    #[serde(default)]
    pub endpoints: Vec<ServiceEndpoint>,
    pub updated_at: u64,
}

impl EndpointSliceRecord {
    pub fn validate(&self) -> Result<(), ClusterError> {
        check_service_coords(&self.tenant, &self.namespace, &self.service_name)?;
        if self.slice_generation == 0 {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "slice_generation must be >= 1",
            ));
        }
        Ok(())
    }
}

/// Resolved Cluster DNS answer returned by [`ServiceDiscovery::resolve_dns`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterDnsAnswer {
    pub qname: String,
    pub service_type: ServiceType,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub a: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aaaa: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub srv: Vec<SrvRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<ServiceEndpoint>,
}

/// Tenant-scoped Service Discovery, VIP Allocator, EndpointSlice Reconciler, and Cluster DNS Resolver.
pub struct ServiceDiscovery<S: ClusterStore> {
    store: S,
    grant: ClusterGrant,
    heartbeat_timeout_secs: u64,
}

impl<S: ClusterStore> ServiceDiscovery<S> {
    pub fn new(store: S, grant: ClusterGrant) -> Self {
        Self {
            store,
            grant,
            heartbeat_timeout_secs: DEFAULT_HEARTBEAT_TIMEOUT_SECS,
        }
    }

    pub fn with_heartbeat_timeout_secs(mut self, secs: u64) -> Self {
        self.heartbeat_timeout_secs = secs.max(1);
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn grant(&self) -> &ClusterGrant {
        &self.grant
    }

    async fn get_exact(&self, key: &str, now_secs: u64) -> Result<Option<KeyValue>, ClusterError> {
        match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Range {
                    key: key.to_string(),
                    range_end: RangeEnd::Exact,
                    revision: 0,
                    limit: Some(1),
                    keys_only: false,
                    count_only: false,
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::Range { kvs, .. } => Ok(kvs.into_iter().next()),
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    async fn filter_live_ready_endpoints(
        &self,
        tenant: &str,
        namespace: &str,
        candidates: Vec<ServiceEndpoint>,
        now_secs: u64,
    ) -> Result<Vec<ServiceEndpoint>, ClusterError> {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let mut node_cache: BTreeMap<String, Option<(u64, u64)>> = BTreeMap::new();
        let mut live = Vec::with_capacity(candidates.len());
        for ep in candidates {
            if !ep.ready {
                continue;
            }
            let node_info = if let Some(cached) = node_cache.get(&ep.node_id) {
                *cached
            } else {
                let nk = node_key(tenant, &ep.node_id)?;
                let resolved = match self.get_exact(&nk, now_secs).await? {
                    Some(kv) => decode_record::<NodeRecord>(&kv).ok().and_then(|rec| {
                        if rec.lease_id == kv.lease_id
                            && rec.status == "ready"
                            && now_secs.saturating_sub(rec.heartbeat_at)
                                <= self.heartbeat_timeout_secs
                        {
                            Some((rec.node_generation, rec.lease_id))
                        } else {
                            None
                        }
                    }),
                    None => None,
                };
                node_cache.insert(ep.node_id.clone(), resolved);
                resolved
            };
            let Some((live_gen, live_lease)) = node_info else {
                continue;
            };
            let bk = workload_binding_key(tenant, namespace, &ep.workload_id)?;
            let Some(b_kv) = self.get_exact(&bk, now_secs).await? else {
                continue;
            };
            let Ok(b) = decode_record::<WorkloadBinding>(&b_kv) else {
                continue;
            };
            if b.tenant != tenant
                || b.namespace != namespace
                || b.phase != BindingPhase::Running
                || !b.ready
                || b.node_id != ep.node_id
                || b.node_generation != live_gen
                || b.node_lease_id != live_lease
                || b.schedule_generation != ep.schedule_generation
                || b.lease_epoch != ep.lease_epoch
            {
                continue;
            }
            live.push(ep);
        }
        Ok(live)
    }

    /// Create a tenant-scoped Service, atomically allocating a collision-free deterministic
    /// IPv4 + IPv6 ULA ClusterIP VIP (for `ServiceType::ClusterIp`) and initializing its empty
    /// `EndpointSliceRecord`.
    pub async fn create_service(
        &self,
        spec: &ServiceSpec,
        now_secs: u64,
    ) -> Result<ServiceRecord, ClusterError> {
        spec.validate()?;
        let org_id = derive_org_id_for_tenant(&spec.tenant);
        check_grant_scope(&self.grant, &spec.tenant, &spec.namespace, org_id.as_deref())?;

        let svc_k = service_key(&spec.tenant, &spec.namespace, &spec.name)?;
        let slice_k = endpoint_slice_key(&spec.tenant, &spec.namespace, &spec.name)?;
        let initial_slice = EndpointSliceRecord {
            tenant: spec.tenant.clone(),
            namespace: spec.namespace.clone(),
            service_name: spec.name.clone(),
            slice_generation: 1,
            endpoints: Vec::new(),
            updated_at: now_secs,
        };

        if spec.service_type == ServiceType::Headless {
            let record = ServiceRecord {
                tenant: spec.tenant.clone(),
                namespace: spec.namespace.clone(),
                name: spec.name.clone(),
                service_type: ServiceType::Headless,
                cluster_ip_v4: None,
                cluster_ip_v6: None,
                selector: spec.selector.clone(),
                ports: spec.ports.clone(),
                created_at: now_secs,
            };
            record.validate()?;
            let reply = self
                .store
                .rpc(
                    &self.grant,
                    ClusterCall::Txn {
                        compare: vec![Compare {
                            key: svc_k.clone(),
                            op: CompareOp::Equal,
                            target: CompareTarget::Version(0),
                        }],
                        success: vec![
                            TxnOp::Put {
                                key: svc_k,
                                value_b64: encode_record(&record)?,
                                lease_id: 0,
                                prev_kv: false,
                            },
                            TxnOp::Put {
                                key: slice_k,
                                value_b64: encode_record(&initial_slice)?,
                                lease_id: 0,
                                prev_kv: false,
                            },
                        ],
                        failure: vec![],
                    },
                    now_secs,
                )
                .await?;
            return match reply {
                ClusterReply::Txn {
                    succeeded: true, ..
                } => Ok(record),
                ClusterReply::Txn {
                    succeeded: false, ..
                } => Err(ClusterError::because(
                    Errno::EEXIST,
                    "service already exists",
                )),
                _ => Err(ClusterError::new(Errno::EIO)),
            };
        }

        // ClusterIp: deterministically probe slots starting from SHA-384(tenant, ns, name).
        let start_slot = deterministic_vip_slot(&spec.tenant, &spec.namespace, &spec.name);
        for offset in 0..MAX_TENANT_VIPS {
            if self.get_exact(&svc_k, now_secs).await?.is_some() {
                return Err(ClusterError::because(
                    Errno::EEXIST,
                    "service already exists",
                ));
            }
            let slot = (((u16::from(start_slot - 1) + offset) % MAX_TENANT_VIPS) as u8) + 1;
            let (v4, v6) = vip_pair_for_slot(&spec.tenant, slot);
            let vip4_k = service_vip_v4_key(&spec.tenant, v4)?;
            let vip6_k = service_vip_v6_key(&spec.tenant, v6)?;

            let record = ServiceRecord {
                tenant: spec.tenant.clone(),
                namespace: spec.namespace.clone(),
                name: spec.name.clone(),
                service_type: ServiceType::ClusterIp,
                cluster_ip_v4: Some(v4.to_string()),
                cluster_ip_v6: Some(v6.to_string()),
                selector: spec.selector.clone(),
                ports: spec.ports.clone(),
                created_at: now_secs,
            };
            record.validate()?;

            let vip4_rec = ServiceVipRecord {
                tenant: spec.tenant.clone(),
                namespace: spec.namespace.clone(),
                service_name: spec.name.clone(),
                ip: v4.to_string(),
                allocated_at: now_secs,
            };
            let vip6_rec = ServiceVipRecord {
                tenant: spec.tenant.clone(),
                namespace: spec.namespace.clone(),
                service_name: spec.name.clone(),
                ip: v6.to_string(),
                allocated_at: now_secs,
            };

            let reply = self
                .store
                .rpc(
                    &self.grant,
                    ClusterCall::Txn {
                        compare: vec![
                            Compare {
                                key: svc_k.clone(),
                                op: CompareOp::Equal,
                                target: CompareTarget::Version(0),
                            },
                            Compare {
                                key: vip4_k.clone(),
                                op: CompareOp::Equal,
                                target: CompareTarget::Version(0),
                            },
                            Compare {
                                key: vip6_k.clone(),
                                op: CompareOp::Equal,
                                target: CompareTarget::Version(0),
                            },
                        ],
                        success: vec![
                            TxnOp::Put {
                                key: svc_k.clone(),
                                value_b64: encode_record(&record)?,
                                lease_id: 0,
                                prev_kv: false,
                            },
                            TxnOp::Put {
                                key: vip4_k,
                                value_b64: encode_record(&vip4_rec)?,
                                lease_id: 0,
                                prev_kv: false,
                            },
                            TxnOp::Put {
                                key: vip6_k,
                                value_b64: encode_record(&vip6_rec)?,
                                lease_id: 0,
                                prev_kv: false,
                            },
                            TxnOp::Put {
                                key: slice_k.clone(),
                                value_b64: encode_record(&initial_slice)?,
                                lease_id: 0,
                                prev_kv: false,
                            },
                        ],
                        failure: vec![],
                    },
                    now_secs,
                )
                .await?;
            if let ClusterReply::Txn {
                succeeded: true, ..
            } = reply
            {
                return Ok(record);
            }
        }

        Err(ClusterError::because(
            Errno::ENOSPC,
            "tenant ClusterIP VIP pool exhausted",
        ))
    }

    /// Delete a service and atomically release its ClusterIP VIPs and EndpointSlice.
    pub async fn delete_service(
        &self,
        namespace: &str,
        service_name: &str,
        now_secs: u64,
    ) -> Result<(), ClusterError> {
        let tenant = &self.grant.tenant;
        let org_id = derive_org_id_for_tenant(tenant);
        check_grant_scope(&self.grant, tenant, namespace, org_id.as_deref())?;
        let svc_k = service_key(tenant, namespace, service_name)?;
        let slice_k = endpoint_slice_key(tenant, namespace, service_name)?;

        let Some(svc_kv) = self.get_exact(&svc_k, now_secs).await? else {
            return Err(ClusterError::because(Errno::ENOENT, "service not found"));
        };
        let svc: ServiceRecord = decode_record(&svc_kv)?;

        let mut ops = vec![
            TxnOp::DeleteRange {
                key: svc_k.clone(),
                range_end: RangeEnd::Exact,
                prev_kv: false,
            },
            TxnOp::DeleteRange {
                key: slice_k,
                range_end: RangeEnd::Exact,
                prev_kv: false,
            },
        ];
        if let Some(ref v4_str) = svc.cluster_ip_v4
            && let Ok(v4) = v4_str.parse::<Ipv4Addr>()
        {
            ops.push(TxnOp::DeleteRange {
                key: service_vip_v4_key(tenant, v4)?,
                range_end: RangeEnd::Exact,
                prev_kv: false,
            });
        }
        if let Some(ref v6_str) = svc.cluster_ip_v6
            && let Ok(v6) = v6_str.parse::<Ipv6Addr>()
        {
            ops.push(TxnOp::DeleteRange {
                key: service_vip_v6_key(tenant, v6)?,
                range_end: RangeEnd::Exact,
                prev_kv: false,
            });
        }

        match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Txn {
                    compare: vec![Compare {
                        key: svc_k,
                        op: CompareOp::Equal,
                        target: CompareTarget::ModRevision(svc_kv.mod_revision),
                    }],
                    success: ops,
                    failure: vec![],
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::Txn {
                succeeded: true, ..
            } => Ok(()),
            ClusterReply::Txn {
                succeeded: false, ..
            } => Err(ClusterError::because(
                Errno::ESTALE,
                "service modified concurrently during delete",
            )),
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    /// Reconcile a single Service's [`EndpointSliceRecord`] from live, Running+Ready, same-tenant,
    /// same-namespace bindings matching `service.selector` on live healthy nodes.
    pub async fn reconcile_service_endpoints(
        &self,
        namespace: &str,
        service_name: &str,
        now_secs: u64,
    ) -> Result<EndpointSliceRecord, ClusterError> {
        let tenant = &self.grant.tenant;
        let org_id = derive_org_id_for_tenant(tenant);
        check_grant_scope(&self.grant, tenant, namespace, org_id.as_deref())?;
        let svc_k = service_key(tenant, namespace, service_name)?;
        let slice_k = endpoint_slice_key(tenant, namespace, service_name)?;

        let Some(svc_kv) = self.get_exact(&svc_k, now_secs).await? else {
            return Err(ClusterError::because(Errno::ENOENT, "service not found"));
        };
        let svc: ServiceRecord = decode_record(&svc_kv)?;
        svc.validate()?;

        // Scan live nodes to filter out bindings whose node lease expired or timed out.
        let (_, node_kvs) =
            scan_prefix(&self.store, &self.grant, &format!("/t/{tenant}/nodes/"), 256, now_secs)
                .await?;
        let mut live_nodes: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for kv in node_kvs {
            if let Ok(rec) = decode_record::<NodeRecord>(&kv)
                && rec.lease_id == kv.lease_id
                && rec.status == "ready"
                && now_secs.saturating_sub(rec.heartbeat_at) <= self.heartbeat_timeout_secs
            {
                live_nodes.insert(rec.node_id, (rec.node_generation, rec.lease_id));
            }
        }

        // Scan strictly within `/t/<tenant>/scheduler/bindings/<namespace>/`.
        let bind_prefix = format!("/t/{tenant}/scheduler/bindings/{namespace}/");
        let (_, bind_kvs) =
            scan_prefix(&self.store, &self.grant, &bind_prefix, 256, now_secs).await?;

        let mut endpoints = Vec::new();
        for kv in bind_kvs {
            let Ok(b) = decode_record::<WorkloadBinding>(&kv) else {
                continue;
            };
            if b.tenant != svc.tenant || b.namespace != svc.namespace {
                continue;
            }
            if b.phase != BindingPhase::Running || !b.ready {
                continue;
            }
            let Some(&(live_gen, live_lease)) = live_nodes.get(&b.node_id) else {
                continue;
            };
            if live_gen != b.node_generation || live_lease != b.node_lease_id {
                continue;
            }
            if b.pod_ip_v4.is_none() && b.pod_ip_v6.is_none() {
                continue;
            }
            let matches_selector = !svc.selector.is_empty()
                && svc
                    .selector
                    .iter()
                    .all(|(k, v)| b.labels.get(k).is_some_and(|lv| lv == v));
            if !matches_selector {
                continue;
            }
            endpoints.push(ServiceEndpoint {
                workload_id: b.workload_id,
                node_id: b.node_id,
                ip_v4: b.pod_ip_v4,
                ip_v6: b.pod_ip_v6,
                ports: svc.ports.clone(),
                ready: true,
                schedule_generation: b.schedule_generation,
                lease_epoch: b.lease_epoch,
            });
        }
        endpoints.sort_by(|a, b| a.workload_id.cmp(&b.workload_id));

        let prev_slice_kv = self.get_exact(&slice_k, now_secs).await?;
        let next_gen = prev_slice_kv
            .as_ref()
            .and_then(|kv| decode_record::<EndpointSliceRecord>(kv).ok())
            .map_or(1, |s| s.slice_generation.saturating_add(1));

        let slice = EndpointSliceRecord {
            tenant: svc.tenant.clone(),
            namespace: svc.namespace.clone(),
            service_name: svc.name.clone(),
            slice_generation: next_gen,
            endpoints,
            updated_at: now_secs,
        };
        slice.validate()?;

        let mut compares = vec![Compare {
            key: svc_k,
            op: CompareOp::Equal,
            target: CompareTarget::ModRevision(svc_kv.mod_revision),
        }];
        match prev_slice_kv {
            Some(kv) => compares.push(Compare {
                key: slice_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(kv.mod_revision),
            }),
            None => compares.push(Compare {
                key: slice_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::Version(0),
            }),
        }

        match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Txn {
                    compare: compares,
                    success: vec![TxnOp::Put {
                        key: slice_k,
                        value_b64: encode_record(&slice)?,
                        lease_id: 0,
                        prev_kv: false,
                    }],
                    failure: vec![],
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::Txn {
                succeeded: true, ..
            } => Ok(slice),
            ClusterReply::Txn {
                succeeded: false, ..
            } => Err(ClusterError::because(
                Errno::ESTALE,
                "endpoint slice updated concurrently",
            )),
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    /// Reconcile EndpointSlices for every Service belonging to `self.grant.tenant`.
    pub async fn reconcile_all_services(
        &self,
        now_secs: u64,
    ) -> Result<Vec<EndpointSliceRecord>, ClusterError> {
        let tenant = &self.grant.tenant;
        let (_, svc_kvs) = scan_prefix(
            &self.store,
            &self.grant,
            &format!("/t/{tenant}/services/"),
            256,
            now_secs,
        )
        .await?;
        let mut out = Vec::new();
        for kv in svc_kvs {
            if let Ok(svc) = decode_record::<ServiceRecord>(&kv)
                && svc.tenant == *tenant
            {
                let slice = self
                    .reconcile_service_endpoints(&svc.namespace, &svc.name, now_secs)
                    .await?;
                out.push(slice);
            }
        }
        Ok(out)
    }

    /// Look up the [`ServiceRecord`] and Ready [`ServiceEndpoint`]s backing a tenant-scoped ClusterIP VIP.
    pub async fn lookup_vip_endpoints(
        &self,
        vip: IpAddr,
        now_secs: u64,
    ) -> Result<Option<(ServiceRecord, Vec<ServiceEndpoint>)>, ClusterError> {
        let tenant = &self.grant.tenant;
        let vip_k = match vip {
            IpAddr::V4(v4) => service_vip_v4_key(tenant, v4)?,
            IpAddr::V6(v6) => service_vip_v6_key(tenant, v6)?,
        };
        let Some(vip_kv) = self.get_exact(&vip_k, now_secs).await? else {
            return Ok(None);
        };
        let vip_rec: ServiceVipRecord = decode_record(&vip_kv)?;
        if vip_rec.tenant != *tenant {
            return Ok(None);
        }
        let org_id = derive_org_id_for_tenant(tenant);
        check_grant_scope(&self.grant, tenant, &vip_rec.namespace, org_id.as_deref())?;
        let svc_k = service_key(tenant, &vip_rec.namespace, &vip_rec.service_name)?;
        let Some(svc_kv) = self.get_exact(&svc_k, now_secs).await? else {
            return Ok(None);
        };
        let svc: ServiceRecord = decode_record(&svc_kv)?;
        let slice_k = endpoint_slice_key(tenant, &vip_rec.namespace, &vip_rec.service_name)?;
        let candidates = match self.get_exact(&slice_k, now_secs).await? {
            Some(kv) => decode_record::<EndpointSliceRecord>(&kv)?.endpoints,
            None => Vec::new(),
        };
        let endpoints = self
            .filter_live_ready_endpoints(tenant, &vip_rec.namespace, candidates, now_secs)
            .await?;
        Ok(Some((svc, endpoints)))
    }

    /// Resolve a tenant-scoped Cluster DNS query (`A`, `AAAA`, `SRV`, or `Any`) for:
    /// - `<service>.<namespace>.svc.cluster.local`
    /// - `<pod>.<service>.<namespace>.svc.cluster.local`
    /// - `_<port>._<proto>.<service>.<namespace>.svc.cluster.local`
    pub async fn resolve_dns(
        &self,
        qname: &str,
        qtype: DnsRecordType,
        now_secs: u64,
    ) -> Result<ClusterDnsAnswer, ClusterError> {
        let parsed = parse_cluster_dns_name(qname).ok_or_else(|| {
            ClusterError::because(Errno::EINVAL, "invalid cluster.local service DNS name")
        })?;
        let tenant = &self.grant.tenant;

        let (namespace, service_name) = match &parsed {
            ParsedClusterDnsName::Service { service, namespace }
            | ParsedClusterDnsName::PodEndpoint {
                service, namespace, ..
            }
            | ParsedClusterDnsName::Srv {
                service, namespace, ..
            } => (namespace.as_str(), service.as_str()),
        };

        let org_id = derive_org_id_for_tenant(tenant);
        check_grant_scope(&self.grant, tenant, namespace, org_id.as_deref())?;
        let svc_k = service_key(tenant, namespace, service_name)?;
        let Some(svc_kv) = self.get_exact(&svc_k, now_secs).await? else {
            return Err(ClusterError::because(Errno::ENOENT, "service not found"));
        };
        let svc: ServiceRecord = decode_record(&svc_kv)?;
        if svc.tenant != *tenant {
            return Err(ClusterError::because(Errno::ENOENT, "service not found"));
        }

        let slice_k = endpoint_slice_key(tenant, namespace, service_name)?;
        let candidates = match self.get_exact(&slice_k, now_secs).await? {
            Some(kv) => decode_record::<EndpointSliceRecord>(&kv)?.endpoints,
            None => Vec::new(),
        };
        let ready_endpoints = self
            .filter_live_ready_endpoints(tenant, namespace, candidates, now_secs)
            .await?;

        let mut answer = ClusterDnsAnswer {
            qname: qname.strip_suffix('.').unwrap_or(qname).to_ascii_lowercase(),
            service_type: svc.service_type,
            a: Vec::new(),
            aaaa: Vec::new(),
            srv: Vec::new(),
            endpoints: ready_endpoints.clone(),
        };

        let want_a = matches!(qtype, DnsRecordType::A | DnsRecordType::Any);
        let want_aaaa = matches!(qtype, DnsRecordType::Aaaa | DnsRecordType::Any);
        let want_srv = matches!(qtype, DnsRecordType::Srv | DnsRecordType::Any);

        match parsed {
            ParsedClusterDnsName::Service { service, namespace } => {
                match svc.service_type {
                    ServiceType::ClusterIp => {
                        if want_a && let Some(ref ip) = svc.cluster_ip_v4 {
                            answer.a.push(ip.clone());
                        }
                        if want_aaaa && let Some(ref ip) = svc.cluster_ip_v6 {
                            answer.aaaa.push(ip.clone());
                        }
                        if want_srv {
                            let target = service_fqdn(&service, &namespace);
                            for p in &svc.ports {
                                answer.srv.push(SrvRecord {
                                    priority: 0,
                                    weight: 100,
                                    port: p.port,
                                    target: target.clone(),
                                });
                            }
                        }
                    }
                    ServiceType::Headless => {
                        let mut v4s = BTreeSet::new();
                        let mut v6s = BTreeSet::new();
                        for ep in &ready_endpoints {
                            if want_a && let Some(ref ip) = ep.ip_v4 {
                                v4s.insert(ip.clone());
                            }
                            if want_aaaa && let Some(ref ip) = ep.ip_v6 {
                                v6s.insert(ip.clone());
                            }
                            if want_srv {
                                let target = pod_service_fqdn(&ep.workload_id, &service, &namespace);
                                for p in &svc.ports {
                                    answer.srv.push(SrvRecord {
                                        priority: 0,
                                        weight: 100,
                                        port: p.target_port,
                                        target: target.clone(),
                                    });
                                }
                            }
                        }
                        answer.a.extend(v4s);
                        answer.aaaa.extend(v6s);
                    }
                }
            }
            ParsedClusterDnsName::PodEndpoint {
                pod,
                service,
                namespace,
            } => {
                let Some(ep) = ready_endpoints.iter().find(|e| e.workload_id == pod) else {
                    return Err(ClusterError::because(
                        Errno::ENOENT,
                        "ready pod endpoint not found",
                    ));
                };
                if want_a && let Some(ref ip) = ep.ip_v4 {
                    answer.a.push(ip.clone());
                }
                if want_aaaa && let Some(ref ip) = ep.ip_v6 {
                    answer.aaaa.push(ip.clone());
                }
                if want_srv {
                    let target = pod_service_fqdn(&pod, &service, &namespace);
                    for p in &svc.ports {
                        answer.srv.push(SrvRecord {
                            priority: 0,
                            weight: 100,
                            port: p.target_port,
                            target: target.clone(),
                        });
                    }
                }
                answer.endpoints = vec![ep.clone()];
            }
            ParsedClusterDnsName::Srv {
                port_name,
                protocol,
                service,
                namespace,
            } => {
                let Some(matched_port) = svc
                    .ports
                    .iter()
                    .find(|p| p.name == port_name && p.protocol == protocol)
                else {
                    return Err(ClusterError::because(
                        Errno::ENOENT,
                        "matching service port not found for SRV query",
                    ));
                };
                match svc.service_type {
                    ServiceType::ClusterIp => {
                        if want_srv {
                            answer.srv.push(SrvRecord {
                                priority: 0,
                                weight: 100,
                                port: matched_port.port,
                                target: service_fqdn(&service, &namespace),
                            });
                        }
                        if matches!(qtype, DnsRecordType::Any) {
                            if let Some(ref ip) = svc.cluster_ip_v4 {
                                answer.a.push(ip.clone());
                            }
                            if let Some(ref ip) = svc.cluster_ip_v6 {
                                answer.aaaa.push(ip.clone());
                            }
                        }
                    }
                    ServiceType::Headless => {
                        for ep in &ready_endpoints {
                            if want_srv {
                                answer.srv.push(SrvRecord {
                                    priority: 0,
                                    weight: 100,
                                    port: matched_port.target_port,
                                    target: pod_service_fqdn(&ep.workload_id, &service, &namespace),
                                });
                            }
                            if matches!(qtype, DnsRecordType::Any) {
                                if let Some(ref ip) = ep.ip_v4 {
                                    answer.a.push(ip.clone());
                                }
                                if let Some(ref ip) = ep.ip_v6 {
                                    answer.aaaa.push(ip.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        answer.srv.sort();
        Ok(answer)
    }
}
