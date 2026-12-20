//! CNI Spec v1.0.0 plugin (`os-cni`) for tenant L3 overlay networking backed by `ClusterState`.
//!
//! Supports `VERSION`, `ADD`, `CHECK`, and strictly idempotent, host-loss-safe `DEL` with
//! CAS-guarded IPAM release and atomic `0600` attachment descriptors.

pub mod http;
pub mod ipam;
pub mod keepalive;
pub mod netns;
pub mod spec;

use crate::ipam::{
    ClockFn, IpamAllocRequest, allocate_ipam, check_ipam, revoke, system_clock_secs, teardown_lease,
};
use crate::netns::{LinuxTunNetnsDriver, NetnsDriver, UserspaceNetnsDriver};
use crate::spec::{
    CNI_ERR_INTERNAL, CNI_SPEC_VERSION, CniAttachmentDescriptor, CniCommand, CniDns, CniEnv,
    CniError, CniInterface, CniIpConfig, CniNetConfig, CniResult, CniRoute, CniVersionResult,
    DriverMode, attachment_lock, load_attachment, remove_attachment,
};
use os_cluster_state::discovery::{
    CLUSTER_DNS_DOMAIN, CLUSTER_SVC_SUFFIX, ClusterDnsAnswer, DnsRecordType, ServiceDiscovery,
    ServiceEndpoint, ServiceRecord,
};
use os_cluster_state::{ClusterGrant, ClusterStore};
use std::net::IpAddr;
use std::sync::Arc;

pub struct OsCniPlugin<C: ClusterStore> {
    store: Arc<C>,
    grant: ClusterGrant,
    clock: ClockFn,
}

impl<C: ClusterStore> OsCniPlugin<C> {
    pub fn new(store: Arc<C>, grant: ClusterGrant) -> Self {
        Self {
            store,
            grant,
            clock: system_clock_secs(),
        }
    }

    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    fn now_secs(&self) -> u64 {
        (self.clock)()
    }

    /// Resolve a tenant-scoped `*.svc.cluster.local` DNS query (`A`, `AAAA`, `SRV`, or `Any`).
    pub async fn resolve_service_dns(
        &self,
        qname: &str,
        qtype: DnsRecordType,
    ) -> Result<ClusterDnsAnswer, CniError> {
        let discovery = ServiceDiscovery::new(Arc::clone(&self.store), self.grant.clone());
        discovery
            .resolve_dns(qname, qtype, self.now_secs())
            .await
            .map_err(|e| CniError::new(CNI_ERR_INTERNAL, "cluster DNS resolution failed", e.to_string()))
    }

    /// Look up the backing [`ServiceRecord`] and Ready [`ServiceEndpoint`]s for a tenant ClusterIP VIP.
    pub async fn lookup_service_vip(
        &self,
        vip: IpAddr,
    ) -> Result<Option<(ServiceRecord, Vec<ServiceEndpoint>)>, CniError> {
        let discovery = ServiceDiscovery::new(Arc::clone(&self.store), self.grant.clone());
        discovery
            .lookup_vip_endpoints(vip, self.now_secs())
            .await
            .map_err(|e| CniError::new(CNI_ERR_INTERNAL, "cluster VIP lookup failed", e.to_string()))
    }

    fn driver_for(mode: DriverMode) -> Box<dyn NetnsDriver> {
        match mode {
            DriverMode::Userspace => Box::new(UserspaceNetnsDriver),
            DriverMode::Auto | DriverMode::Linux => Box::new(LinuxTunNetnsDriver { mode }),
        }
    }

    /// Execute a CNI v1.0.0 command and return optional stdout JSON.
    pub async fn execute(
        &self,
        env: &CniEnv,
        stdin_bytes: &[u8],
    ) -> Result<Option<String>, CniError> {
        let cmd = env.validate()?;
        if cmd == CniCommand::Version {
            let out = serde_json::to_string(&CniVersionResult::default()).map_err(|e| {
                CniError::new(CNI_ERR_INTERNAL, "encode version result", e.to_string())
            })?;
            return Ok(Some(out));
        }

        let cfg = CniNetConfig::parse_json(stdin_bytes)?;
        let driver = Self::driver_for(cfg.driver);
        let now = self.now_secs();

        let _lock = attachment_lock(&cfg.state_dir, &env.container_id).await?;
        let local = load_attachment(
            &cfg.state_dir,
            &cfg.tenant,
            &cfg.name,
            &env.container_id,
            &env.ifname,
        )?;
        if let Some(ref d) = local
            && (d.node_id != cfg.node_id
                || d.cluster != cfg.cluster
                || (!env.netns.is_empty() && d.netns != env.netns)
                || d.driver != driver.driver_name())
        {
            return Err(CniError::new(
                CNI_ERR_INTERNAL,
                "attachment configuration changed",
                &env.container_id,
            ));
        }

        match cmd {
            CniCommand::Version => unreachable!(),
            CniCommand::Add => {
                if driver.driver_name() == "linux-tun"
                    && !cfg.allow_unmanaged_lease
                    && !crate::keepalive::keepalive_lock_held(&cfg.state_dir)?
                {
                    return Err(CniError::new(
                        crate::spec::CNI_ERR_TRY_AGAIN_LATER,
                        "node CNI lease keepalive daemon is not running",
                        "run `os-cni keepalive` against stateDir so persisted linux-tun interfaces renew their IPAM leases and self-fence on expiry",
                    ));
                }
                let static_ip = cfg.requested_static_ip(env)?;
                if let Some(existing) = &local {
                    check_ipam(self.store.as_ref(), &self.grant, existing, now).await?;
                }
                let alloc = allocate_ipam(
                    self.store.as_ref(),
                    &self.grant,
                    &IpamAllocRequest {
                        tenant: cfg.tenant.clone(),
                        network: cfg.name.clone(),
                        endpoint_id: env.container_id.clone(),
                        node_id: cfg.node_id.clone(),
                        ifname: env.ifname.clone(),
                        host_kind: "cni".to_string(),
                        mtu: cfg.effective_mtu(),
                        lease_ttl_secs: cfg.effective_lease_ttl(),
                        static_ip,
                        requested_cidr: cfg.cidr.clone(),
                    },
                    now,
                )
                .await?;

                let desc = CniAttachmentDescriptor {
                    version: 1,
                    container_id: env.container_id.clone(),
                    ifname: env.ifname.clone(),
                    netns: env.netns.clone(),
                    tenant: alloc.tenant.clone(),
                    cluster: cfg.cluster.clone(),
                    network: alloc.network.clone(),
                    node_id: alloc.node_id.clone(),
                    ip: alloc.ip.to_string(),
                    prefix_len: alloc.prefix_len,
                    gateway: alloc.gateway.to_string(),
                    cidr: alloc.cidr.to_string(),
                    ipv6: alloc.ipv6.clone(),
                    mtu: alloc.mtu,
                    lease_id: alloc.lease_id,
                    fence_epoch: alloc.fence_epoch,
                    driver: driver.driver_name().to_string(),
                    created_at: alloc.allocated_at,
                };

                if let Some(ref existing) = local {
                    if existing.fence_epoch != desc.fence_epoch
                        || existing.lease_id != desc.lease_id
                    {
                        return Err(CniError::new(
                            CNI_ERR_INTERNAL,
                            "existing attachment has a different generation",
                            &desc.container_id,
                        ));
                    }
                    driver.check_interface(&cfg.state_dir, existing)?;
                } else if let Err(setup_err) = driver.setup_interface(&cfg.state_dir, &desc) {
                    // A setup that could not roll back retains its generation for DEL.
                    if setup_err.code != crate::spec::CNI_ERR_TRY_AGAIN_LATER {
                        revoke(self.store.as_ref(), &self.grant, desc.lease_id, now).await?;
                        remove_attachment(&cfg.state_dir, &desc)?;
                    }
                    return Err(setup_err);
                }

                let result = CniResult {
                    cni_version: CNI_SPEC_VERSION.to_string(),
                    interfaces: vec![CniInterface {
                        name: env.ifname.clone(),
                        mac: None,
                        sandbox: Some(env.netns.clone()),
                    }],
                    ips: vec![CniIpConfig {
                        interface: 0,
                        address: format!("{}/{}", alloc.ip, alloc.prefix_len),
                        gateway: Some(alloc.gateway.to_string()),
                    }],
                    routes: vec![CniRoute {
                        dst: alloc.cidr.to_string(),
                        gw: Some(alloc.gateway.to_string()),
                    }],
                    dns: cfg.dns.clone().unwrap_or_else(|| CniDns {
                        nameservers: Vec::new(),
                        domain: Some(CLUSTER_DNS_DOMAIN.to_string()),
                        search: vec![
                            CLUSTER_SVC_SUFFIX.to_string(),
                            CLUSTER_DNS_DOMAIN.to_string(),
                        ],
                        options: Vec::new(),
                    }),
                };
                let out = serde_json::to_string(&result).map_err(|e| {
                    CniError::new(CNI_ERR_INTERNAL, "encode CNI ADD result", e.to_string())
                })?;
                Ok(Some(out))
            }
            CniCommand::Check => {
                let Some(desc) = local else {
                    return Err(CniError::new(
                        CNI_ERR_INTERNAL,
                        "CNI attachment not found",
                        format!(
                            "no local attachment descriptor for container '{}'",
                            env.container_id
                        ),
                    ));
                };
                if desc.ifname != env.ifname || desc.netns != env.netns || desc.tenant != cfg.tenant
                {
                    return Err(CniError::new(
                        CNI_ERR_INTERNAL,
                        "CNI attachment metadata mismatch",
                        format!(
                            "expected (ifname={}, netns={}, tenant={}) got ({}, {}, {})",
                            env.ifname, env.netns, cfg.tenant, desc.ifname, desc.netns, desc.tenant
                        ),
                    ));
                }
                check_ipam(self.store.as_ref(), &self.grant, &desc, now).await?;
                driver.check_interface(&cfg.state_dir, &desc)?;
                Ok(None)
            }
            CniCommand::Del => {
                let lease = teardown_lease(
                    self.store.as_ref(),
                    &self.grant,
                    &cfg,
                    env,
                    local.as_ref(),
                    now,
                )
                .await?;
                if local.is_some() || lease.is_some() {
                    let netns = local
                        .as_ref()
                        .map(|d| d.netns.as_str())
                        .unwrap_or(&env.netns);
                    driver.delete_interface(
                        &cfg.state_dir,
                        &env.container_id,
                        netns,
                        &env.ifname,
                    )?;
                }
                if let Some(id) = lease {
                    revoke(self.store.as_ref(), &self.grant, id, now).await?;
                }
                if let Some(desc) = &local {
                    remove_attachment(&cfg.state_dir, desc)?;
                }
                Ok(None)
            }
        }
    }
}
