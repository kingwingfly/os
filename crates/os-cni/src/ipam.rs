//! Atomic lease-backed IPAM over `ClusterState` with CAS-guarded idempotent `DEL`.

use crate::spec::{
    CNI_ERR_INTERNAL, CNI_ERR_INVALID_CONFIG, CNI_ERR_IO_FAILURE, CNI_ERR_TRY_AGAIN_LATER,
    CniAttachmentDescriptor, CniError,
};
use abi::Errno;
use abi::overlay::Ipv4Cidr;
use os_cluster_state::fencing::{decode_record, encode_record};
use os_cluster_state::{
    ClusterCall, ClusterError, ClusterReply, Compare, CompareOp, CompareTarget, KeyValue, RangeEnd,
    TxnOp,
};
use os_cluster_state::{ClusterGrant, ClusterStore};
use os_net_policy::overlay::{
    IpamLeaseRecord, OVERLAY_V4_SUPERNET, OverlayEndpointRecord, TenantOverlayConfig,
    overlay_config_key, overlay_endpoint_key, overlay_ipam_v4_key, overlay_ipam_v4_prefix,
    overlay_node_endpoint_key,
};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock_secs() -> ClockFn {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000)
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpamAllocRequest {
    pub tenant: String,
    pub network: String,
    pub endpoint_id: String,
    pub node_id: String,
    pub ifname: String,
    pub host_kind: String,
    pub mtu: u16,
    pub lease_ttl_secs: u64,
    pub static_ip: Option<Ipv4Addr>,
    pub requested_cidr: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocatedIpam {
    pub tenant: String,
    pub network: String,
    pub endpoint_id: String,
    pub node_id: String,
    pub ifname: String,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    pub cidr: Ipv4Cidr,
    pub ipv6: Option<String>,
    pub mtu: u16,
    pub lease_id: u64,
    pub fence_epoch: u64,
    pub allocated_at: u64,
}

fn map_cluster_err(err: ClusterError, ctx: &str) -> CniError {
    let code = match err.errno {
        Errno::ENOSPC | Errno::EBUSY | Errno::EAGAIN => CNI_ERR_TRY_AGAIN_LATER,
        Errno::EINVAL => CNI_ERR_INVALID_CONFIG,
        Errno::EACCES | Errno::EPERM | Errno::EIO | Errno::ETIMEDOUT => CNI_ERR_IO_FAILURE,
        _ => CNI_ERR_INTERNAL,
    };
    let detail = match err.detail {
        Some(ref msg) if !msg.is_empty() => format!("{ctx}: {:?}: {msg}", err.errno),
        _ => format!("{ctx}: {:?}", err.errno),
    };
    CniError::new(code, format!("ClusterState error during {ctx}"), detail)
}

async fn get_single_kv<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    key: &str,
    now_secs: u64,
) -> Result<(u64, Option<KeyValue>), CniError> {
    let reply = store
        .rpc(
            grant,
            ClusterCall::Range {
                key: key.to_string(),
                range_end: RangeEnd::Exact,
                limit: Some(1),
                revision: 0,
                keys_only: false,
                count_only: false,
            },
            now_secs,
        )
        .await
        .map_err(|e| map_cluster_err(e, "range"))?;
    match reply {
        ClusterReply::Range { revision, kvs, .. } => Ok((revision, kvs.into_iter().next())),
        _ => Err(CniError::new(
            CNI_ERR_INTERNAL,
            "unexpected ClusterState reply",
            "expected Range reply",
        )),
    }
}

async fn list_prefix<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    prefix: &str,
    now_secs: u64,
) -> Result<(u64, Vec<KeyValue>), CniError> {
    os_cluster_state::range::scan_prefix(store, grant, prefix, 256, now_secs)
        .await
        .map_err(|e| map_cluster_err(e, "range prefix"))
}

fn network_key(key: String, tenant: &str, network: &str) -> String {
    if network == "default" {
        key
    } else {
        key.replacen(
            &format!("/t/{tenant}/overlay/"),
            &format!("/t/{tenant}/overlay/networks/{network}/"),
            1,
        )
    }
}

fn endpoint_id(container: &str, ifname: &str) -> String {
    if ifname == "eth0" {
        container.to_owned()
    } else {
        format!("{container}/{ifname}")
    }
}

fn endpoint_key(tenant: &str, network: &str, container: &str, ifname: &str) -> String {
    network_key(
        overlay_endpoint_key(tenant, &endpoint_id(container, ifname)),
        tenant,
        network,
    )
}

fn ip_key(tenant: &str, network: &str, ip: Ipv4Addr) -> String {
    network_key(overlay_ipam_v4_key(tenant, ip), tenant, network)
}

/// Older plugins stored every interface at the container-only endpoint key. Move an
/// existing generation as one transaction, preserving its lease and all three indexes.
async fn upgrade_endpoint<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    tenant: &str,
    container: &str,
    now: u64,
) -> Result<(), CniError> {
    let old = overlay_endpoint_key(tenant, container);
    let Some(kv) = get_single_kv(store, grant, &old, now).await?.1 else {
        return Ok(());
    };
    let ep: OverlayEndpointRecord =
        decode_record(&kv).map_err(|e| map_cluster_err(e, "decode old endpoint"))?;
    let new = endpoint_key(tenant, &ep.network, container, &ep.ifname);
    if old == new {
        return Ok(());
    }
    let invalid = || {
        CniError::new(
            CNI_ERR_INTERNAL,
            "invalid legacy attachment generation",
            &old,
        )
    };
    if ep.tenant != tenant
        || ep.endpoint_id != container
        || ep.lease_id == 0
        || ep.lease_id != kv.lease_id
        || ep.fence_epoch == 0
    {
        return Err(invalid());
    }
    let ip = ep.ip.parse().map_err(|_| invalid())?;
    let node = overlay_node_endpoint_key(tenant, &ep.node_id, container);
    let scoped_node = network_key(
        overlay_node_endpoint_key(tenant, &ep.node_id, &endpoint_id(container, &ep.ifname)),
        tenant,
        &ep.network,
    );
    let mut compare = Vec::new();
    let mut success = Vec::new();
    for (src, dst) in [
        (old.clone(), new),
        (node, scoped_node),
        (
            overlay_ipam_v4_key(tenant, ip),
            ip_key(tenant, &ep.network, ip),
        ),
    ] {
        let row = if src == old {
            kv.clone()
        } else {
            get_single_kv(store, grant, &src, now)
                .await?
                .1
                .ok_or_else(invalid)?
        };
        if row.lease_id != ep.lease_id {
            return Err(invalid());
        }
        compare.push(Compare {
            key: src.clone(),
            op: CompareOp::Equal,
            target: CompareTarget::ModRevision(row.mod_revision),
        });
        if src != dst {
            compare.push(Compare {
                key: dst.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::Version(0),
            });
            success.push(TxnOp::Put {
                key: dst,
                value_b64: row.value_b64,
                lease_id: ep.lease_id,
                prev_kv: false,
            });
            success.push(TxnOp::DeleteRange {
                key: src,
                range_end: RangeEnd::Exact,
                prev_kv: false,
            });
        }
    }
    match store
        .rpc(
            grant,
            ClusterCall::Txn {
                compare,
                success,
                failure: vec![],
            },
            now,
        )
        .await
        .map_err(|e| map_cluster_err(e, "upgrade attachment"))?
    {
        ClusterReply::Txn {
            succeeded: true, ..
        } => Ok(()),
        _ => Err(CniError::new(
            CNI_ERR_TRY_AGAIN_LATER,
            "attachment migration raced",
            old,
        )),
    }
}

async fn ensure_tenant_config<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    tenant: &str,
    network: &str,
    requested_cidr: Option<&str>,
    mtu: u16,
    now_secs: u64,
) -> Result<TenantOverlayConfig, CniError> {
    let key = network_key(overlay_config_key(tenant), tenant, network);
    if let (_, Some(kv)) = get_single_kv(store, grant, &key, now_secs).await? {
        return decode_record::<TenantOverlayConfig>(&kv)
            .map_err(|e| map_cluster_err(e, "decode TenantOverlayConfig"));
    }

    let mut cfg = TenantOverlayConfig::default_for(tenant, network);
    cfg.mtu = mtu;
    if let Some(raw_cidr) = requested_cidr {
        let parsed = Ipv4Cidr::parse(raw_cidr).ok_or_else(|| {
            CniError::new(
                CNI_ERR_INVALID_CONFIG,
                "invalid overlay cidr",
                format!("'{raw_cidr}' is not a valid IPv4 CIDR"),
            )
        })?;
        if !OVERLAY_V4_SUPERNET.covers(parsed) || parsed.prefix_len > 29 {
            return Err(CniError::new(
                CNI_ERR_INVALID_CONFIG,
                "overlay cidr outside 10.64.0.0/10 supernet",
                format!("cidr '{raw_cidr}' must be inside {OVERLAY_V4_SUPERNET} with prefix <= 29"),
            ));
        }
        let gw = parsed.gateway_addr().ok_or_else(|| {
            CniError::new(
                CNI_ERR_INVALID_CONFIG,
                "overlay cidr too small for gateway",
                raw_cidr.to_string(),
            )
        })?;
        cfg.cidr_v4 = parsed.to_string();
        cfg.gateway_v4 = gw.to_string();
    }

    if network != "default"
        && let Some(old) = get_single_kv(store, grant, &overlay_config_key(tenant), now_secs)
            .await?
            .1
    {
        let old: TenantOverlayConfig =
            decode_record(&old).map_err(|e| map_cluster_err(e, "decode legacy network config"))?;
        if old.tenant == tenant && old.network == network {
            cfg = old;
        }
    }
    let val_b64 =
        encode_record(&cfg).map_err(|e| map_cluster_err(e, "encode TenantOverlayConfig"))?;
    let txn = store
        .rpc(
            grant,
            ClusterCall::Txn {
                compare: vec![Compare {
                    key: key.clone(),
                    op: CompareOp::Equal,
                    target: CompareTarget::Version(0),
                }],
                success: vec![TxnOp::Put {
                    key: key.clone(),
                    value_b64: val_b64,
                    lease_id: 0,
                    prev_kv: false,
                }],
                failure: vec![],
            },
            now_secs,
        )
        .await
        .map_err(|e| map_cluster_err(e, "init overlay config"))?;
    if let ClusterReply::Txn {
        succeeded: true, ..
    } = txn
    {
        return Ok(cfg);
    }
    if let (_, Some(kv)) = get_single_kv(store, grant, &key, now_secs).await? {
        return decode_record::<TenantOverlayConfig>(&kv)
            .map_err(|e| map_cluster_err(e, "decode TenantOverlayConfig"));
    }
    Ok(cfg)
}

async fn grant_lease<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    ttl_secs: u64,
    node_id: &str,
    now_secs: u64,
) -> Result<u64, CniError> {
    let first = store
        .rpc(
            grant,
            ClusterCall::LeaseGrant {
                ttl_secs,
                node_id: Some(node_id.to_string()),
            },
            now_secs,
        )
        .await;
    let reply = match first {
        Ok(r) => r,
        Err(e) if e.errno == Errno::EACCES => store
            .rpc(
                grant,
                ClusterCall::LeaseGrant {
                    ttl_secs,
                    node_id: None,
                },
                now_secs,
            )
            .await
            .map_err(|e2| map_cluster_err(e2, "lease_grant"))?,
        Err(e) => return Err(map_cluster_err(e, "lease_grant")),
    };
    match reply {
        ClusterReply::LeaseGranted { lease_id, .. } => Ok(lease_id),
        _ => Err(CniError::new(
            CNI_ERR_INTERNAL,
            "unexpected LeaseGrant reply",
            "",
        )),
    }
}

async fn lease_is_alive<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    lease_id: u64,
    now_secs: u64,
) -> Result<bool, CniError> {
    if lease_id == 0 {
        return Ok(false);
    }
    match store
        .rpc(
            grant,
            ClusterCall::LeaseTimeToLive {
                lease_id,
                keys: false,
            },
            now_secs,
        )
        .await
    {
        Ok(ClusterReply::LeaseTtl {
            remaining_ttl_secs, ..
        }) => Ok(remaining_ttl_secs > 0),
        Err(e) if e.errno == Errno::ENOENT => Ok(false),
        Err(e) => Err(map_cluster_err(e, "lease_ttl")),
        _ => Ok(false),
    }
}

async fn existing_allocation<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    req: &IpamAllocRequest,
    key: &str,
    now: u64,
) -> Result<Option<AllocatedIpam>, CniError> {
    let Some(kv) = get_single_kv(store, grant, key, now).await?.1 else {
        return Ok(None);
    };
    let ep: OverlayEndpointRecord =
        decode_record(&kv).map_err(|e| map_cluster_err(e, "decode endpoint"))?;
    let invalid = || {
        CniError::new(
            CNI_ERR_INVALID_CONFIG,
            "incompatible existing IPAM attachment",
            key,
        )
    };
    if ep.tenant != req.tenant
        || ep.network != req.network
        || ep.endpoint_id != req.endpoint_id
        || ep.ifname != req.ifname
        || ep.node_id != req.node_id
        || ep.lease_id != kv.lease_id
        || ep.fence_epoch == 0
    {
        return Err(invalid());
    }
    if !lease_is_alive(store, grant, ep.lease_id, now).await? {
        return Err(invalid());
    }
    let ip = ep.ip.parse().map_err(|_| invalid())?;
    if req.static_ip.is_some_and(|wanted| wanted != ip) {
        return Err(invalid());
    }
    let address_key = ip_key(&req.tenant, &req.network, ip);
    let address = get_single_kv(store, grant, &address_key, now)
        .await?
        .1
        .ok_or_else(invalid)?;
    let rec: IpamLeaseRecord =
        decode_record(&address).map_err(|e| map_cluster_err(e, "decode IPAM lease"))?;
    if address.lease_id != ep.lease_id
        || rec.lease_id != ep.lease_id
        || rec.fence_epoch != ep.fence_epoch
        || rec.tenant != ep.tenant
        || rec.network != ep.network
        || rec.ifname != ep.ifname
        || rec.node_id != ep.node_id
        || rec.endpoint_id != ep.endpoint_id
        || rec.ip != ep.ip
    {
        return Err(invalid());
    }
    Ok(Some(AllocatedIpam {
        ip,
        prefix_len: ep.prefix_len,
        gateway: ep.gateway.parse().map_err(|_| invalid())?,
        cidr: Ipv4Cidr::parse(&ep.cidr).ok_or_else(invalid)?,
        tenant: ep.tenant,
        network: ep.network,
        endpoint_id: ep.endpoint_id,
        node_id: ep.node_id,
        ifname: ep.ifname,
        ipv6: ep.ipv6,
        mtu: ep.mtu,
        lease_id: ep.lease_id,
        fence_epoch: ep.fence_epoch,
        allocated_at: ep.allocated_at,
    }))
}

/// Atomically allocate (or idempotently return existing live) lease-backed IP in `ClusterState`.
pub async fn allocate_ipam<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    req: &IpamAllocRequest,
    now_secs: u64,
) -> Result<AllocatedIpam, CniError> {
    upgrade_endpoint(store, grant, &req.tenant, &req.endpoint_id, now_secs).await?;
    let cfg = ensure_tenant_config(
        store,
        grant,
        &req.tenant,
        &req.network,
        req.requested_cidr.as_deref(),
        req.mtu,
        now_secs,
    )
    .await?;
    let cidr = Ipv4Cidr::parse(&cfg.cidr_v4).ok_or_else(|| {
        CniError::new(
            CNI_ERR_INTERNAL,
            "invalid tenant CIDR in ClusterState",
            cfg.cidr_v4.clone(),
        )
    })?;
    let gateway: Ipv4Addr = cfg
        .gateway_v4
        .parse()
        .ok()
        .or_else(|| cidr.gateway_addr())
        .ok_or_else(|| {
            CniError::new(CNI_ERR_INTERNAL, "no gateway in CIDR", cfg.cidr_v4.clone())
        })?;
    let ep_key = endpoint_key(&req.tenant, &req.network, &req.endpoint_id, &req.ifname);
    let node_ep_key = network_key(
        overlay_node_endpoint_key(
            &req.tenant,
            &req.node_id,
            &endpoint_id(&req.endpoint_id, &req.ifname),
        ),
        &req.tenant,
        &req.network,
    );

    if let Some(alloc) = existing_allocation(store, grant, req, &ep_key, now_secs).await? {
        return Ok(alloc);
    }

    if let Some(static_ip) = req.static_ip
        && !cidr.is_valid_host_ip(static_ip)
    {
        return Err(CniError::new(
            CNI_ERR_INVALID_CONFIG,
            "staticIp outside tenant host range",
            format!("staticIp {static_ip} is not a usable host inside {cidr} (gateway {gateway})"),
        ));
    }

    let lease_id = grant_lease(store, grant, req.lease_ttl_secs, &req.node_id, now_secs).await?;
    let prefix = network_key(
        overlay_ipam_v4_prefix(&req.tenant),
        &req.tenant,
        &req.network,
    );

    for _attempt in 0..16 {
        let (rev, kvs) = match list_prefix(store, grant, &prefix, now_secs).await {
            Ok(v) => v,
            Err(e) => {
                let _ = store
                    .rpc(grant, ClusterCall::LeaseRevoke { lease_id }, now_secs)
                    .await;
                return Err(e);
            }
        };

        // Live leases from before per-network indexing still own addresses in this network.
        let mut used = BTreeSet::new();
        if req.network != "default" {
            for kv in list_prefix(store, grant, &overlay_ipam_v4_prefix(&req.tenant), now_secs)
                .await?
                .1
            {
                let rec: IpamLeaseRecord =
                    decode_record(&kv).map_err(|e| map_cluster_err(e, "decode legacy address"))?;
                if rec.network == req.network
                    && let Ok(ip) = rec.ip.parse::<Ipv4Addr>()
                {
                    used.insert(ip);
                }
            }
        }
        for kv in &kvs {
            if let Some(seg) = kv.key.rsplit('/').next()
                && let Some(ip) = os_net_policy::overlay::parse_ipv4_key_segment(seg)
            {
                used.insert(ip);
            }
            if let Ok(rec) = decode_record::<IpamLeaseRecord>(kv)
                && let Ok(ip) = rec.ip.parse::<Ipv4Addr>()
            {
                used.insert(ip);
            }
        }

        let candidate = if let Some(static_ip) = req.static_ip {
            if used.contains(&static_ip) {
                let _ = store
                    .rpc(grant, ClusterCall::LeaseRevoke { lease_id }, now_secs)
                    .await;
                return Err(CniError::new(
                    CNI_ERR_TRY_AGAIN_LATER,
                    "requested staticIp already allocated",
                    format!("{static_ip} is currently leased"),
                ));
            }
            Some(static_ip)
        } else {
            let mut idx = 0u32;
            let mut found = None;
            while let Some(ip) = cidr.host_ip(idx) {
                if !used.contains(&ip) {
                    found = Some(ip);
                    break;
                }
                idx += 1;
            }
            found
        };

        let Some(chosen_ip) = candidate else {
            let _ = store
                .rpc(grant, ClusterCall::LeaseRevoke { lease_id }, now_secs)
                .await;
            return Err(CniError::new(
                CNI_ERR_TRY_AGAIN_LATER,
                "tenant IPv4 subnet exhausted",
                format!("no free host IPs remaining in {cidr}"),
            ));
        };

        let fence_epoch = rev.saturating_add(1);
        let ip_key = ip_key(&req.tenant, &req.network, chosen_ip);
        let ip_rec = IpamLeaseRecord {
            tenant: req.tenant.clone(),
            network: req.network.clone(),
            ip: chosen_ip.to_string(),
            prefix_len: cidr.prefix_len,
            endpoint_id: req.endpoint_id.clone(),
            node_id: req.node_id.clone(),
            ifname: req.ifname.clone(),
            host_kind: req.host_kind.clone(),
            mtu: req.mtu,
            lease_id,
            fence_epoch,
            allocated_at: now_secs,
        };
        let ep_rec = OverlayEndpointRecord {
            tenant: req.tenant.clone(),
            network: req.network.clone(),
            endpoint_id: req.endpoint_id.clone(),
            ip: chosen_ip.to_string(),
            prefix_len: cidr.prefix_len,
            gateway: gateway.to_string(),
            cidr: cidr.to_string(),
            ipv6: None,
            node_id: req.node_id.clone(),
            ifname: req.ifname.clone(),
            mtu: req.mtu,
            lease_id,
            fence_epoch,
            host_kind: req.host_kind.clone(),
            allocated_at: now_secs,
        };
        let ip_b64 =
            encode_record(&ip_rec).map_err(|e| map_cluster_err(e, "encode IpamLeaseRecord"))?;
        let ep_b64 = encode_record(&ep_rec)
            .map_err(|e| map_cluster_err(e, "encode OverlayEndpointRecord"))?;

        let txn_res = store
            .rpc(
                grant,
                ClusterCall::Txn {
                    compare: vec![
                        Compare {
                            key: ip_key.clone(),
                            op: CompareOp::Equal,
                            target: CompareTarget::Version(0),
                        },
                        Compare {
                            key: ep_key.clone(),
                            op: CompareOp::Equal,
                            target: CompareTarget::Version(0),
                        },
                    ],
                    success: vec![
                        TxnOp::Put {
                            key: ip_key,
                            value_b64: ip_b64,
                            lease_id,
                            prev_kv: false,
                        },
                        TxnOp::Put {
                            key: ep_key.clone(),
                            value_b64: ep_b64.clone(),
                            lease_id,
                            prev_kv: false,
                        },
                        TxnOp::Put {
                            key: node_ep_key.clone(),
                            value_b64: ep_b64,
                            lease_id,
                            prev_kv: false,
                        },
                    ],
                    failure: vec![],
                },
                now_secs,
            )
            .await;

        match txn_res {
            Ok(ClusterReply::Txn {
                succeeded: true, ..
            }) => {
                return Ok(AllocatedIpam {
                    tenant: req.tenant.clone(),
                    network: req.network.clone(),
                    endpoint_id: req.endpoint_id.clone(),
                    node_id: req.node_id.clone(),
                    ifname: req.ifname.clone(),
                    ip: chosen_ip,
                    prefix_len: cidr.prefix_len,
                    gateway,
                    cidr,
                    ipv6: None,
                    mtu: req.mtu,
                    lease_id,
                    fence_epoch,
                    allocated_at: now_secs,
                });
            }
            Ok(ClusterReply::Txn {
                succeeded: false, ..
            }) => {
                match existing_allocation(store, grant, req, &ep_key, now_secs).await {
                    Ok(None) => {}
                    existing => {
                        let _ = store
                            .rpc(grant, ClusterCall::LeaseRevoke { lease_id }, now_secs)
                            .await;
                        return existing.and_then(|v| {
                            v.ok_or_else(|| {
                                CniError::new(CNI_ERR_INTERNAL, "missing allocation", "")
                            })
                        });
                    }
                }
                continue;
            }
            Err(e) => {
                let _ = store
                    .rpc(grant, ClusterCall::LeaseRevoke { lease_id }, now_secs)
                    .await;
                return Err(map_cluster_err(e, "allocate ipam txn"));
            }
            _ => {
                let _ = store
                    .rpc(grant, ClusterCall::LeaseRevoke { lease_id }, now_secs)
                    .await;
                return Err(CniError::new(
                    CNI_ERR_INTERNAL,
                    "unexpected ClusterState Txn reply",
                    "",
                ));
            }
        }
    }

    let _ = store
        .rpc(grant, ClusterCall::LeaseRevoke { lease_id }, now_secs)
        .await;
    Err(CniError::new(
        CNI_ERR_TRY_AGAIN_LATER,
        "IPAM allocation contention",
        "exceeded CAS retry budget",
    ))
}

/// Verify that the local attachment matches live `ClusterState` IPAM, endpoint record, and lease TTL.
pub async fn check_ipam<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    desc: &CniAttachmentDescriptor,
    now_secs: u64,
) -> Result<(), CniError> {
    upgrade_endpoint(store, grant, &desc.tenant, &desc.container_id, now_secs).await?;
    if !lease_is_alive(store, grant, desc.lease_id, now_secs).await? {
        return Err(CniError::new(
            CNI_ERR_INTERNAL,
            "IPAM lease expired or missing",
            format!(
                "lease {} for container {} is not live",
                desc.lease_id, desc.container_id
            ),
        ));
    }

    let ep_key = endpoint_key(
        &desc.tenant,
        &desc.network,
        &desc.container_id,
        &desc.ifname,
    );
    let (_, ep_kv) = get_single_kv(store, grant, &ep_key, now_secs).await?;
    let ep_kv = ep_kv.ok_or_else(|| {
        CniError::new(
            CNI_ERR_INTERNAL,
            "endpoint record missing in ClusterState",
            format!("key {ep_key} not found"),
        )
    })?;
    let ep_rec: OverlayEndpointRecord =
        decode_record(&ep_kv).map_err(|e| map_cluster_err(e, "decode endpoint record"))?;
    if ep_rec.tenant != desc.tenant
        || ep_rec.network != desc.network
        || ep_rec.node_id != desc.node_id
        || ep_rec.endpoint_id != desc.container_id
        || ep_kv.lease_id != desc.lease_id
        || desc.fence_epoch == 0
        || ep_rec.ip != desc.ip
        || ep_rec.lease_id != desc.lease_id
        || ep_rec.fence_epoch != desc.fence_epoch
        || ep_rec.ifname != desc.ifname
    {
        return Err(CniError::new(
            CNI_ERR_INTERNAL,
            "endpoint drift detected in ClusterState",
            format!(
                "local=({}, lease {}, epoch {}) remote=({}, lease {}, epoch {})",
                desc.ip,
                desc.lease_id,
                desc.fence_epoch,
                ep_rec.ip,
                ep_rec.lease_id,
                ep_rec.fence_epoch
            ),
        ));
    }

    let ip: Ipv4Addr = desc.ip.parse().map_err(|_| {
        CniError::new(
            CNI_ERR_INVALID_CONFIG,
            "invalid IP in attachment descriptor",
            desc.ip.clone(),
        )
    })?;
    let ip_key = ip_key(&desc.tenant, &desc.network, ip);
    let (_, ip_kv) = get_single_kv(store, grant, &ip_key, now_secs).await?;
    let ip_kv = ip_kv.ok_or_else(|| {
        CniError::new(
            CNI_ERR_INTERNAL,
            "IPAM lease record missing in ClusterState",
            format!("key {ip_key} not found"),
        )
    })?;
    let ip_rec: IpamLeaseRecord =
        decode_record(&ip_kv).map_err(|e| map_cluster_err(e, "decode IPAM record"))?;
    if ip_rec.network != desc.network
        || ip_rec.ifname != desc.ifname
        || ip_rec.node_id != desc.node_id
        || ip_rec.tenant != desc.tenant
        || ip_rec.ip != desc.ip
        || ip_kv.lease_id != desc.lease_id
        || ip_rec.endpoint_id != desc.container_id
        || ip_rec.lease_id != desc.lease_id
        || ip_rec.fence_epoch != desc.fence_epoch
    {
        return Err(CniError::new(
            CNI_ERR_INTERNAL,
            "IPAM ownership mismatch",
            format!(
                "ip {} is owned by endpoint '{}' (lease {}, epoch {}), expected '{}'",
                desc.ip, ip_rec.endpoint_id, ip_rec.lease_id, ip_rec.fence_epoch, desc.container_id
            ),
        ));
    }

    Ok(())
}

/// Resolve the exact live generation before removing any interface. All three IPAM
/// indexes are attached to this unique lease and are removed atomically by LeaseRevoke.
pub(crate) async fn teardown_lease<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    cfg: &crate::spec::CniNetConfig,
    env: &crate::spec::CniEnv,
    local: Option<&CniAttachmentDescriptor>,
    now: u64,
) -> Result<Option<u64>, CniError> {
    attachment_lease(
        store,
        grant,
        &cfg.tenant,
        &cfg.name,
        &env.container_id,
        &env.ifname,
        &cfg.node_id,
        local,
        now,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn attachment_lease<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    tenant: &str,
    network: &str,
    container: &str,
    ifname: &str,
    node: &str,
    local: Option<&CniAttachmentDescriptor>,
    now: u64,
) -> Result<Option<u64>, CniError> {
    upgrade_endpoint(store, grant, tenant, container, now).await?;
    let key = endpoint_key(tenant, network, container, ifname);
    let Some(kv) = get_single_kv(store, grant, &key, now).await?.1 else {
        return Ok(None);
    };
    let ep: OverlayEndpointRecord =
        decode_record(&kv).map_err(|e| map_cluster_err(e, "decode endpoint"))?;
    if ep.tenant != tenant
        || ep.network != network
        || ep.ifname != ifname
        || ep.node_id != node
        || ep.endpoint_id != container
        || ep.fence_epoch == 0
        || kv.lease_id == 0
        || kv.lease_id != ep.lease_id
        || local.is_some_and(|d| {
            d.lease_id != ep.lease_id || d.fence_epoch != ep.fence_epoch || d.ip != ep.ip
        })
    {
        return Err(CniError::new(
            CNI_ERR_INVALID_CONFIG,
            "attachment generation or owner changed",
            key,
        ));
    }
    Ok(Some(ep.lease_id))
}

/// Release IPAM after successful interface teardown. Single-interface callers without
/// a local descriptor address the primary network and interface.
pub async fn release_ipam<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    tenant: &str,
    node_id_hint: &str,
    container_id: &str,
    local_hint: Option<&CniAttachmentDescriptor>,
    now_secs: u64,
) -> Result<(), CniError> {
    if local_hint.is_some_and(|d| {
        d.tenant != tenant
            || d.container_id != container_id
            || (!node_id_hint.is_empty() && d.node_id != node_id_hint)
    }) {
        return Err(CniError::new(
            CNI_ERR_INVALID_CONFIG,
            "attachment identity mismatch",
            container_id,
        ));
    }
    let (network, ifname, node) = local_hint
        .map(|d| (d.network.as_str(), d.ifname.as_str(), d.node_id.as_str()))
        .unwrap_or(("default", "eth0", node_id_hint));
    if let Some(lease) = attachment_lease(
        store,
        grant,
        tenant,
        network,
        container_id,
        ifname,
        node,
        local_hint,
        now_secs,
    )
    .await?
    {
        revoke(store, grant, lease, now_secs).await?;
    }
    Ok(())
}

pub(crate) async fn revoke<C: ClusterStore>(
    store: &C,
    grant: &ClusterGrant,
    lease_id: u64,
    now: u64,
) -> Result<(), CniError> {
    match store
        .rpc(grant, ClusterCall::LeaseRevoke { lease_id }, now)
        .await
    {
        Ok(ClusterReply::LeaseRevoked { .. }) => Ok(()),
        Err(e) if e.errno == Errno::ENOENT => Ok(()),
        Err(e) => Err(map_cluster_err(e, "revoke attachment lease")),
        _ => Err(CniError::new(
            CNI_ERR_INTERNAL,
            "unexpected lease revoke reply",
            "",
        )),
    }
}
