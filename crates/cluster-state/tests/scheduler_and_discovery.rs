//! Comprehensive multi-node scheduling, CAS overcommit fencing, dead-node & NoExecute
//! eviction/rescheduling, tenant isolation, ClusterIP VIP allocation, EndpointSlice
//! reconciliation, and Cluster DNS (A/AAAA/SRV/headless) integration tests.

use abi::Errno;
use abi::auth_v2::RemoteScope;
use os_cluster_state::discovery::{
    DnsRecordType, EndpointSliceRecord, SERVICE_VIP_V4_SUPERNET, SERVICE_VIP_V6_SUPERNET,
    ServiceDiscovery, ServicePort, ServiceProtocol, ServiceRecord, ServiceSpec, ServiceType,
    derive_tenant_vip_v4_cidr, derive_tenant_vip_v6_cidr,
};
use os_cluster_state::memory::MemoryClusterStore;
use os_cluster_state::scheduler::{
    BindOutcome, BindingPhase, BindingStatusReport, NodeAllocationRecord, NodeRegistrationSpec,
    ScheduledWorkloadSpec, SchedulerController, TOPOLOGY_KEY_REGION, TOPOLOGY_KEY_ZONE,
    WorkloadBinding,
};
use os_cluster_state::{
    ClusterGrant, NodeCapacity, NodeTaint, PodAntiAffinity, ResourceRequests, TaintEffect,
    Toleration, TolerationOperator, TopologySpreadConstraint,
};
use os_net_policy::overlay::{OVERLAY_V4_SUPERNET, OVERLAY_V6_SUPERNET};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

fn block_on<F: Future>(fut: F) -> F::Output {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(fut);
    loop {
        match Pin::as_mut(&mut fut).poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => panic!("MemoryClusterStore futures are immediately ready"),
        }
    }
}

fn tenant_admin_grant(tenant: &str) -> ClusterGrant {
    ClusterGrant {
        tenant: tenant.to_string(),
        owner: format!("ctrl:{tenant}"),
        admin: true,
        scope: RemoteScope::full(),
    }
}

fn node_grant(tenant: &str, node_id: &str) -> ClusterGrant {
    ClusterGrant {
        tenant: tenant.to_string(),
        owner: format!("node:{node_id}"),
        admin: false,
        scope: RemoteScope::node_ceiling(node_id),
    }
}

fn make_node(
    node_id: &str,
    cpu_millicores: u64,
    memory_bytes: u64,
    max_pods: u32,
    region: &str,
    zone: &str,
    labels: BTreeMap<String, String>,
    taints: Vec<NodeTaint>,
) -> NodeRegistrationSpec {
    NodeRegistrationSpec {
        node_id: node_id.into(),
        host_kind: "os-native".into(),
        instance_id: format!("inst-{node_id}"),
        capacity: NodeCapacity {
            cpu_millicores,
            memory_bytes,
            ephemeral_bytes: 1024 * 1024 * 1024,
            max_pods,
        },
        labels,
        capabilities: vec!["wasix".into()],
        region: Some(region.into()),
        zone: Some(zone.into()),
        taints,
        lease_ttl_secs: 30,
    }
}

fn make_workload(
    tenant: &str,
    namespace: &str,
    workload_id: &str,
    cpu_millicores: u64,
    memory_bytes: u64,
) -> ScheduledWorkloadSpec {
    ScheduledWorkloadSpec {
        tenant: tenant.into(),
        namespace: namespace.into(),
        workload_id: workload_id.into(),
        org_id: Some("org:acme".into()),
        project_id: Some("proj-core".into()),
        image_ref: "oci:acme/svc@sha256:0123456789abcdef".into(),
        labels: BTreeMap::from([("app".into(), "web".into())]),
        requests: ResourceRequests {
            cpu_millicores,
            memory_bytes,
            ephemeral_bytes: 16 * 1024 * 1024,
        },
        node_selector: BTreeMap::new(),
        tolerations: Vec::new(),
        anti_affinity: Vec::new(),
        topology_spread: Vec::new(),
        ports: vec![8080],
        desired_state: "pending".into(),
        created_at: 1000,
    }
}

#[test]
fn scheduler_capacity_taints_selectors_anti_affinity_and_topology_spread() {
    let store = Arc::new(MemoryClusterStore::new("prod"));
    let grant = tenant_admin_grant("u1");
    let ctrl = SchedulerController::new(Arc::clone(&store), grant);

    // Register 3 nodes across 2 zones, one with GPU label + NoSchedule taint,
    // one with PreferNoSchedule taint.
    block_on(ctrl.register_node(
        &make_node(
            "node-z1-a",
            2000,
            2 * 1024 * 1024 * 1024,
            4,
            "us-east-1",
            "us-east-1a",
            BTreeMap::from([("tier".into(), "compute".into())]),
            vec![],
        ),
        1000,
    ))
    .unwrap();
    block_on(ctrl.register_node(
        &make_node(
            "node-z2-b",
            2000,
            2 * 1024 * 1024 * 1024,
            4,
            "us-east-1",
            "us-east-1b",
            BTreeMap::from([("tier".into(), "compute".into())]),
            vec![NodeTaint {
                key: "spot".into(),
                value: Some("true".into()),
                effect: TaintEffect::PreferNoSchedule,
            }],
        ),
        1000,
    ))
    .unwrap();
    block_on(ctrl.register_node(
        &make_node(
            "node-gpu",
            4000,
            8 * 1024 * 1024 * 1024,
            2,
            "us-east-1",
            "us-east-1a",
            BTreeMap::from([("gpu".into(), "a100".into()), ("tier".into(), "gpu".into())]),
            vec![NodeTaint {
                key: "dedicated".into(),
                value: Some("gpu".into()),
                effect: TaintEffect::NoSchedule,
            }],
        ),
        1000,
    ))
    .unwrap();

    // 1. Workload without toleration avoids NoSchedule GPU node and prefers untainted node-z1-a.
    let mut w1 = make_workload("u1", "prod", "web-1", 500, 256 * 1024 * 1024);
    w1.node_selector.insert("tier".into(), "compute".into());
    w1.topology_spread.push(TopologySpreadConstraint {
        topology_key: TOPOLOGY_KEY_ZONE.into(),
        max_skew: 1,
        label_selector: BTreeMap::from([("app".into(), "web".into())]),
    });
    block_on(ctrl.submit_workload(&w1, 1001)).unwrap();

    let r1 = block_on(ctrl.reconcile_once(1001)).unwrap();
    assert_eq!(r1.bound, vec![("prod/web-1".into(), "node-z1-a".into(), 1)]);

    // 2. Second workload with same zone spread constraint (max_skew=1) MUST go to zone us-east-1b (node-z2-b),
    // even though node-z2-b has a PreferNoSchedule taint (hard spread beats soft taint).
    let mut w2 = w1.clone();
    w2.workload_id = "web-2".into();
    w2.anti_affinity.push(PodAntiAffinity {
        topology_key: TOPOLOGY_KEY_ZONE.into(),
        label_selector: BTreeMap::from([("app".into(), "web".into())]),
    });
    block_on(ctrl.submit_workload(&w2, 1002)).unwrap();

    let r2 = block_on(ctrl.reconcile_once(1002)).unwrap();
    assert_eq!(r2.bound, vec![("prod/web-2".into(), "node-z2-b".into(), 1)]);

    // 3. Third workload with zone anti-affinity against app=web fails closed (both zones occupied!).
    let mut w3 = w2.clone();
    w3.workload_id = "web-3".into();
    block_on(ctrl.submit_workload(&w3, 1003)).unwrap();
    let r3 = block_on(ctrl.reconcile_once(1003)).unwrap();
    assert!(r3.bound.is_empty());
    assert!(r3.unschedulable.contains_key("prod/web-3"));

    // 4. GPU workload with selector + matching toleration schedules strictly onto node-gpu.
    let mut gpu_wl = make_workload("u1", "prod", "ml-train", 3000, 4 * 1024 * 1024 * 1024);
    gpu_wl.labels = BTreeMap::from([("app".into(), "ml".into())]);
    gpu_wl.node_selector.insert("gpu".into(), "a100".into());
    gpu_wl
        .node_selector
        .insert(TOPOLOGY_KEY_REGION.into(), "us-east-1".into());
    gpu_wl.tolerations.push(Toleration {
        key: "dedicated".into(),
        operator: TolerationOperator::Equal,
        value: Some("gpu".into()),
        effect: Some(TaintEffect::NoSchedule),
    });
    block_on(ctrl.submit_workload(&gpu_wl, 1004)).unwrap();
    let r4 = block_on(ctrl.reconcile_once(1004)).unwrap();
    assert_eq!(r4.bound, vec![("prod/ml-train".into(), "node-gpu".into(), 1)]);

    // 5. Oversized workload exceeding remaining capacity on all nodes fails closed Unschedulable.
    let mut huge = make_workload("u1", "prod", "huge-1", 10_000, 256 * 1024 * 1024);
    huge.labels = BTreeMap::from([("app".into(), "huge".into())]);
    block_on(ctrl.submit_workload(&huge, 1005)).unwrap();
    let r5 = block_on(ctrl.reconcile_once(1005)).unwrap();
    assert!(r5.bound.is_empty());
    let reasons = r5.unschedulable.get("prod/huge-1").unwrap();
    assert!(
        reasons
            .values()
            .flatten()
            .any(|m| m.contains("cpu_millicores")),
        "expected insufficient cpu_millicores diagnostic: {reasons:?}"
    );
}

#[test]
fn scheduler_cas_prevents_overcommit_race_between_concurrent_controllers() {
    let store = Arc::new(MemoryClusterStore::new("prod"));
    let grant = tenant_admin_grant("u1");
    let ctrl_a = SchedulerController::new(Arc::clone(&store), grant.clone());
    let ctrl_b = SchedulerController::new(Arc::clone(&store), grant);

    // Single node with 1000m CPU; two 700m workloads CANNOT both fit!
    block_on(ctrl_a.register_node(
        &make_node(
            "node-tight",
            1000,
            1024 * 1024 * 1024,
            4,
            "us-east-1",
            "us-east-1a",
            BTreeMap::new(),
            vec![],
        ),
        1000,
    ))
    .unwrap();

    let w1 = make_workload("u1", "prod", "race-1", 700, 128 * 1024 * 1024);
    let w2 = make_workload("u1", "prod", "race-2", 700, 128 * 1024 * 1024);
    let rev1 = block_on(ctrl_a.submit_workload(&w1, 1001)).unwrap();
    let rev2 = block_on(ctrl_b.submit_workload(&w2, 1001)).unwrap();

    // Both controllers read the SAME stale snapshot (showing 0m committed on node-tight).
    let (nodes_snap, _, _, _, bindings_snap) = block_on(ctrl_a.snapshot_cluster_state(1002)).unwrap();
    let all_b: Vec<WorkloadBinding> = bindings_snap.values().map(|(b, _)| b.clone()).collect();

    // Controller A commits first -> succeeds!
    let out_a = block_on(ctrl_a.try_bind_workload_cas(&w1, rev1, None, &nodes_snap, &all_b, 1002))
        .unwrap();
    assert!(matches!(out_a, BindOutcome::Bound(_)));

    // Controller B attempts CAS against the SAME stale snapshot -> MUST fail with Conflict (ZERO overcommit!).
    let out_b = block_on(ctrl_b.try_bind_workload_cas(&w2, rev2, None, &nodes_snap, &all_b, 1002))
        .unwrap();
    assert_eq!(out_b, BindOutcome::Conflict);

    // When Controller B retries on fresh state, node-tight only has 300m remaining -> Unschedulable!
    let (fresh_nodes, _, allocs, _, fresh_bindings) =
        block_on(ctrl_b.snapshot_cluster_state(1003)).unwrap();
    assert_eq!(allocs["node-tight"].0.committed_cpu_millicores, 700);
    assert_eq!(allocs["node-tight"].0.committed_pods, 1);
    let fresh_all_b: Vec<WorkloadBinding> =
        fresh_bindings.values().map(|(b, _)| b.clone()).collect();
    let out_b_retry = block_on(
        ctrl_b.try_bind_workload_cas(&w2, rev2, None, &fresh_nodes, &fresh_all_b, 1003),
    )
    .unwrap();
    assert!(matches!(out_b_retry, BindOutcome::Unschedulable(_)));
}

#[test]
fn dead_node_eviction_reschedule_and_stale_generation_fencing() {
    let store = Arc::new(MemoryClusterStore::new("prod"));
    let ctrl = SchedulerController::new(Arc::clone(&store), tenant_admin_grant("u1"))
        .with_heartbeat_timeout_secs(20);

    let (_, node_a, _) = block_on(ctrl.register_node(
        &make_node(
            "node-a",
            2000,
            2 * 1024 * 1024 * 1024,
            4,
            "us-east-1",
            "us-east-1a",
            BTreeMap::new(),
            vec![],
        ),
        1000,
    ))
    .unwrap();
    let (_, node_b, _) = block_on(ctrl.register_node(
        &make_node(
            "node-b",
            2000,
            2 * 1024 * 1024 * 1024,
            4,
            "us-east-1",
            "us-east-1b",
            BTreeMap::new(),
            vec![],
        ),
        1000,
    ))
    .unwrap();

    let wl = make_workload("u1", "prod", "api-1", 500, 256 * 1024 * 1024);
    block_on(ctrl.submit_workload(&wl, 1001)).unwrap();

    // Deterministic tie-break selects node-a at schedule_generation = 1.
    let rep1 = block_on(ctrl.reconcile_once(1001)).unwrap();
    assert_eq!(rep1.bound, vec![("prod/api-1".into(), "node-a".into(), 1)]);

    // node-a discovers its binding and reports Running + Ready using its own node-scoped grant.
    let node_a_ctrl = SchedulerController::new(Arc::clone(&store), node_grant("u1", "node-a"));
    let assigned_a = block_on(node_a_ctrl.list_bound_workloads_for_node(
        "node-a",
        node_a.node_generation,
        node_a.lease_id,
        1002,
    ))
    .unwrap();
    assert_eq!(assigned_a.len(), 1);
    let b1 = &assigned_a[0];
    assert_eq!(b1.schedule_generation, 1);

    let running_b1 = block_on(node_a_ctrl.report_binding_status(
        &BindingStatusReport {
            namespace: "prod".into(),
            workload_id: "api-1".into(),
            node_id: "node-a".into(),
            node_generation: node_a.node_generation,
            node_lease_id: node_a.lease_id,
            schedule_generation: b1.schedule_generation,
            lease_epoch: b1.lease_epoch,
            phase: BindingPhase::Running,
            ready: true,
            pod_ip_v4: Some("10.64.1.10".into()),
            pod_ip_v6: None,
        },
        1003,
    ))
    .unwrap();
    assert_eq!(running_b1.phase, BindingPhase::Running);
    assert!(running_b1.ready);

    // Advance time to t=1035: node-b renews heartbeat, while node-a's 30s lease expires!
    block_on(ctrl.heartbeat_node("node-b", node_b.lease_id, Some("ready"), None, 1020)).unwrap();
    block_on(ctrl.heartbeat_node("node-b", node_b.lease_id, Some("ready"), None, 1035)).unwrap();

    // Controller detects node-a expiry -> evicts prod/api-1 and reschedules onto node-b at gen 2!
    let rep2 = block_on(ctrl.reconcile_once(1035)).unwrap();
    assert_eq!(rep2.evicted, vec!["prod/api-1".to_string()]);
    assert_eq!(rep2.bound, vec![("prod/api-1".into(), "node-b".into(), 2)]);

    // Stale node-a tries to report status for old generation 1 -> MUST fail closed with ESTALE!
    let stale_err = block_on(node_a_ctrl.report_binding_status(
        &BindingStatusReport {
            namespace: "prod".into(),
            workload_id: "api-1".into(),
            node_id: "node-a".into(),
            node_generation: node_a.node_generation,
            node_lease_id: node_a.lease_id,
            schedule_generation: b1.schedule_generation,
            lease_epoch: b1.lease_epoch,
            phase: BindingPhase::Succeeded,
            ready: false,
            pod_ip_v4: None,
            pod_ip_v6: None,
        },
        1036,
    ))
    .unwrap_err();
    assert_eq!(stale_err.errno, Errno::ESTALE);

    // Now test NoExecute taint eviction on live node-b: taint node-b with maintenance:NoExecute
    // while node-c is healthy -> prod/api-1 is evicted from node-b and rescheduled onto node-c at gen 3!
    let (_, _node_c, _) = block_on(ctrl.register_node(
        &make_node(
            "node-c",
            2000,
            2 * 1024 * 1024 * 1024,
            4,
            "us-east-1",
            "us-east-1c",
            BTreeMap::new(),
            vec![],
        ),
        1036,
    ))
    .unwrap();
    block_on(ctrl.heartbeat_node(
        "node-b",
        node_b.lease_id,
        Some("ready"),
        Some(vec![NodeTaint {
            key: "maintenance".into(),
            value: Some("drain".into()),
            effect: TaintEffect::NoExecute,
        }]),
        1037,
    ))
    .unwrap();
    let rep3 = block_on(ctrl.reconcile_once(1038)).unwrap();
    assert_eq!(rep3.evicted, vec!["prod/api-1".to_string()]);
    assert_eq!(rep3.bound, vec![("prod/api-1".into(), "node-c".into(), 3)]);
}

#[test]
fn service_discovery_vip_endpoints_dns_and_strict_tenant_isolation() {
    let store = Arc::new(MemoryClusterStore::new("prod"));
    let ctrl_a = SchedulerController::new(Arc::clone(&store), tenant_admin_grant("org-alpha"));
    let disc_a = ServiceDiscovery::new(Arc::clone(&store), tenant_admin_grant("org-alpha"));
    let disc_b = ServiceDiscovery::new(Arc::clone(&store), tenant_admin_grant("org-beta"));

    // Verify VIP pools are strictly disjoint from pod overlay supernets and deterministic per tenant.
    let vip_cidr_a = derive_tenant_vip_v4_cidr("org-alpha");
    let vip_cidr_b = derive_tenant_vip_v4_cidr("org-beta");
    assert!(SERVICE_VIP_V4_SUPERNET.covers(vip_cidr_a));
    assert!(!OVERLAY_V4_SUPERNET.covers(vip_cidr_a));
    assert!(SERVICE_VIP_V6_SUPERNET.covers(derive_tenant_vip_v6_cidr("org-alpha")));
    assert!(!OVERLAY_V6_SUPERNET.covers(derive_tenant_vip_v6_cidr("org-alpha")));
    assert_ne!(vip_cidr_a, vip_cidr_b);

    // Register node in org-alpha and schedule 3 pods: 2 Ready matching `app=api` (in prod),
    // 1 Unready matching `app=api`, and 1 Ready in different namespace `staging`.
    let (_, node_a, _) = block_on(ctrl_a.register_node(
        &make_node(
            "node-a",
            4000,
            4 * 1024 * 1024 * 1024,
            16,
            "us-east-1",
            "us-east-1a",
            BTreeMap::new(),
            vec![],
        ),
        2000,
    ))
    .unwrap();

    for (ns, wid) in [
        ("prod", "api-0"),
        ("prod", "api-1"),
        ("prod", "api-unready"),
        ("staging", "api-staging"),
    ] {
        let mut wl = make_workload("org-alpha", ns, wid, 200, 128 * 1024 * 1024);
        wl.labels = BTreeMap::from([("app".into(), "api".into())]);
        block_on(ctrl_a.submit_workload(&wl, 2001)).unwrap();
    }
    let rec = block_on(ctrl_a.reconcile_once(2001)).unwrap();
    assert_eq!(rec.bound.len(), 4);

    let bindings = block_on(ctrl_a.list_bound_workloads_for_node(
        "node-a",
        node_a.node_generation,
        node_a.lease_id,
        2002,
    ))
    .unwrap();
    for b in bindings {
        let (ready, v4, v6) = match b.workload_id.as_str() {
            "api-0" => (true, "10.64.5.10", "fd50:6f73:1:1::10"),
            "api-1" => (true, "10.64.5.11", "fd50:6f73:1:1::11"),
            "api-unready" => (false, "10.64.5.12", "fd50:6f73:1:1::12"),
            _ => (true, "10.64.5.99", "fd50:6f73:1:1::99"),
        };
        block_on(ctrl_a.report_binding_status(
            &BindingStatusReport {
                namespace: b.namespace.clone(),
                workload_id: b.workload_id.clone(),
                node_id: "node-a".into(),
                node_generation: node_a.node_generation,
                node_lease_id: node_a.lease_id,
                schedule_generation: b.schedule_generation,
                lease_epoch: b.lease_epoch,
                phase: BindingPhase::Running,
                ready,
                pod_ip_v4: Some(v4.into()),
                pod_ip_v6: Some(v6.into()),
            },
            2002,
        ))
        .unwrap();
    }

    // Create ClusterIP service + Headless service in `prod`.
    let api_svc = block_on(disc_a.create_service(
        &ServiceSpec {
            tenant: "org-alpha".into(),
            namespace: "prod".into(),
            name: "api".into(),
            service_type: ServiceType::ClusterIp,
            selector: BTreeMap::from([("app".into(), "api".into())]),
            ports: vec![ServicePort {
                name: "http".into(),
                protocol: ServiceProtocol::Tcp,
                port: 80,
                target_port: 8080,
            }],
        },
        2003,
    ))
    .unwrap();
    let vip_v4: Ipv4Addr = api_svc.cluster_ip_v4.as_ref().unwrap().parse().unwrap();
    let vip_v6: Ipv6Addr = api_svc.cluster_ip_v6.as_ref().unwrap().parse().unwrap();
    assert!(vip_cidr_a.contains(vip_v4));

    let headless_svc = block_on(disc_a.create_service(
        &ServiceSpec {
            tenant: "org-alpha".into(),
            namespace: "prod".into(),
            name: "api-headless".into(),
            service_type: ServiceType::Headless,
            selector: BTreeMap::from([("app".into(), "api".into())]),
            ports: vec![ServicePort {
                name: "http".into(),
                protocol: ServiceProtocol::Tcp,
                port: 80,
                target_port: 8080,
            }],
        },
        2003,
    ))
    .unwrap();
    assert!(headless_svc.cluster_ip_v4.is_none());

    // Reconcile EndpointSlices: ONLY `api-0` and `api-1` (Running+Ready in `prod`) appear!
    let slices = block_on(disc_a.reconcile_all_services(2004)).unwrap();
    assert_eq!(slices.len(), 2);
    for slice in &slices {
        let ids: Vec<&str> = slice.endpoints.iter().map(|e| e.workload_id.as_str()).collect();
        assert_eq!(ids, vec!["api-0", "api-1"]);
    }

    // ClusterIP A, AAAA, SRV resolution + VIP lookup.
    let ans_a = block_on(disc_a.resolve_dns("api.prod.svc.cluster.local", DnsRecordType::A, 2005))
        .unwrap();
    assert_eq!(ans_a.a, vec![vip_v4.to_string()]);
    assert!(ans_a.aaaa.is_empty());

    let ans_aaaa =
        block_on(disc_a.resolve_dns("api.prod.svc.cluster.local.", DnsRecordType::Aaaa, 2005))
            .unwrap();
    assert_eq!(ans_aaaa.aaaa, vec![vip_v6.to_string()]);

    let ans_srv = block_on(disc_a.resolve_dns(
        "_http._tcp.api.prod.svc.cluster.local",
        DnsRecordType::Srv,
        2005,
    ))
    .unwrap();
    assert_eq!(ans_srv.srv.len(), 1);
    assert_eq!(ans_srv.srv[0].port, 80);
    assert_eq!(ans_srv.srv[0].target, "api.prod.svc.cluster.local");

    let (vip_svc, vip_eps) = block_on(disc_a.lookup_vip_endpoints(IpAddr::V4(vip_v4), 2005))
        .unwrap()
        .expect("VIP resolves to service + ready endpoints");
    assert_eq!(vip_svc.name, "api");
    assert_eq!(vip_eps.len(), 2);

    // Headless multi-A / multi-AAAA / per-pod / SRV resolution.
    let ans_hl = block_on(disc_a.resolve_dns(
        "api-headless.prod.svc.cluster.local",
        DnsRecordType::Any,
        2005,
    ))
    .unwrap();
    assert_eq!(ans_hl.a, vec!["10.64.5.10", "10.64.5.11"]);
    assert_eq!(ans_hl.aaaa, vec!["fd50:6f73:1:1::10", "fd50:6f73:1:1::11"]);

    let ans_hl_srv = block_on(disc_a.resolve_dns(
        "_http._tcp.api-headless.prod.svc.cluster.local",
        DnsRecordType::Srv,
        2005,
    ))
    .unwrap();
    assert_eq!(ans_hl_srv.srv.len(), 2);
    assert_eq!(ans_hl_srv.srv[0].port, 8080);
    assert_eq!(
        ans_hl_srv.srv[0].target,
        "api-0.api-headless.prod.svc.cluster.local"
    );

    let ans_pod = block_on(disc_a.resolve_dns(
        "api-1.api-headless.prod.svc.cluster.local",
        DnsRecordType::A,
        2005,
    ))
    .unwrap();
    assert_eq!(ans_pod.a, vec!["10.64.5.11"]);

    // Strict cross-tenant isolation: tenant-b CANNOT resolve tenant-a's DNS or VIP!
    let cross_dns =
        block_on(disc_b.resolve_dns("api.prod.svc.cluster.local", DnsRecordType::A, 2005))
            .unwrap_err();
    assert_eq!(cross_dns.errno, Errno::ENOENT);
    assert!(
        block_on(disc_b.lookup_vip_endpoints(IpAddr::V4(vip_v4), 2005))
            .unwrap()
            .is_none()
    );

    // Delete service releases VIP cleanly and allows recreation with deterministic VIP reuse.
    block_on(disc_a.delete_service("prod", "api", 2006)).unwrap();
    assert!(
        block_on(disc_a.lookup_vip_endpoints(IpAddr::V4(vip_v4), 2006))
            .unwrap()
            .is_none()
    );
    let recreated = block_on(disc_a.create_service(
        &ServiceSpec {
            tenant: "org-alpha".into(),
            namespace: "prod".into(),
            name: "api".into(),
            service_type: ServiceType::ClusterIp,
            selector: BTreeMap::from([("app".into(), "api".into())]),
            ports: vec![ServicePort {
                name: "http".into(),
                protocol: ServiceProtocol::Tcp,
                port: 80,
                target_port: 8080,
            }],
        },
        2007,
    ))
    .unwrap();
    assert_eq!(recreated.cluster_ip_v4, Some(vip_v4.to_string()));
}

#[test]
fn scheduler_and_discovery_records_strictly_deny_unknown_fields_and_cross_tenant_bypass() {
    // Unknown fields rejected on all new records.
    assert!(
        serde_json::from_str::<NodeAllocationRecord>(
            r#"{"tenant":"u1","node_id":"n1","allocation_epoch":1,"committed_cpu_millicores":0,"committed_memory_bytes":0,"committed_ephemeral_bytes":0,"committed_pods":0,"updated_at":1,"extra":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<ServiceRecord>(
            r#"{"tenant":"u1","namespace":"prod","name":"api","service_type":"headless","selector":{"a":"b"},"ports":[{"name":"http","protocol":"tcp","port":80,"target_port":80}],"created_at":1,"rogue":true}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<EndpointSliceRecord>(
            r#"{"tenant":"u1","namespace":"prod","name":"api","service_name":"api","slice_generation":1,"endpoints":[],"updated_at":1}"#
        )
        .is_err()
    );

    // Even an admin grant for org-alpha cannot submit a workload for org-beta or retired org:default.
    let store = Arc::new(MemoryClusterStore::new("prod"));
    let ctrl_a = SchedulerController::new(Arc::clone(&store), tenant_admin_grant("org-alpha"));
    let cross = make_workload("org-beta", "prod", "evil", 100, 1024);
    assert_eq!(
        block_on(ctrl_a.submit_workload(&cross, 100)).unwrap_err().errno,
        Errno::EACCES
    );

    let mut retired_org = make_workload("org-alpha", "prod", "bad-org", 100, 1024);
    retired_org.org_id = Some("org:default".into());
    assert_eq!(
        block_on(ctrl_a.submit_workload(&retired_org, 100))
            .unwrap_err()
            .errno,
        Errno::EINVAL
    );
}

#[test]
fn codex_regression_multi_eviction_monotonic_gen_org_discovery_live_expiry_and_node_authz() {
    let store = Arc::new(MemoryClusterStore::new("prod"));
    let ctrl = SchedulerController::new(Arc::clone(&store), tenant_admin_grant("org-alpha"))
        .with_heartbeat_timeout_secs(20);

    // 1. Multi-binding same-node eviction in a SINGLE reconcile_once sweep.
    let (_meta_a, node_a, _rev_a) = block_on(ctrl.register_node(
        &NodeRegistrationSpec {
            node_id: "node-a".into(),
            host_kind: "os-native".into(),
            instance_id: "inst-a".into(),
            labels: BTreeMap::new(),
            capabilities: vec!["wasix".into()],
            capacity: NodeCapacity {
                cpu_millicores: 4000,
                memory_bytes: 4 * 1024 * 1024 * 1024,
                ephemeral_bytes: 8 * 1024 * 1024 * 1024,
                max_pods: 8,
            },
            region: Some("us-east-1".into()),
            zone: Some("us-east-1a".into()),
            taints: Vec::new(),
            lease_ttl_secs: 30,
        },
        1000,
    ))
    .unwrap();
    assert_eq!(node_a.node_generation, 1);

    for i in 0..3 {
        let mut wl = make_workload("org-alpha", "prod", &format!("web-{i}"), 500, 128 * 1024 * 1024);
        wl.labels.insert("app".into(), "web".into());
        block_on(ctrl.submit_workload(&wl, 1001)).unwrap();
    }
    let r1 = block_on(ctrl.reconcile_once(1002)).unwrap();
    assert_eq!(r1.bound.len(), 3);
    assert_eq!(r1.evicted.len(), 0);

    // Register healthy node-b at t=1025 while node-a's heartbeat (1000) is now expired (> 20s).
    let (_meta_b, node_b, _rev_b) = block_on(ctrl.register_node(
        &NodeRegistrationSpec {
            node_id: "node-b".into(),
            host_kind: "os-native".into(),
            instance_id: "inst-b".into(),
            labels: BTreeMap::new(),
            capabilities: vec!["wasix".into()],
            capacity: NodeCapacity {
                cpu_millicores: 4000,
                memory_bytes: 4 * 1024 * 1024 * 1024,
                ephemeral_bytes: 8 * 1024 * 1024 * 1024,
                max_pods: 8,
            },
            region: Some("us-east-1".into()),
            zone: Some("us-east-1b".into()),
            taints: Vec::new(),
            lease_ttl_secs: 60,
        },
        1025,
    ))
    .unwrap();

    // ONE reconcile_once MUST evict all 3 bindings from node-a and reschedule all 3 onto node-b!
    let r2 = block_on(ctrl.reconcile_once(1025)).unwrap();
    assert_eq!(r2.evicted.len(), 3, "all 3 bindings on expired node-a must evict in 1 sweep");
    assert_eq!(r2.bound.len(), 3, "all 3 evicted bindings must reschedule onto node-b");
    let b_on_b = block_on(ctrl.list_bound_workloads_for_node(
        "node-b",
        node_b.node_generation,
        node_b.lease_id,
        1025,
    ))
    .unwrap();
    assert_eq!(b_on_b.len(), 3);

    // 2. Monotonic node_generation across full lease expiry (`node-a` TTL=30 expires at t=1035).
    let (_meta_a2, node_a2, _rev_a2) = block_on(ctrl.register_node(
        &NodeRegistrationSpec {
            node_id: "node-a".into(),
            host_kind: "os-native".into(),
            instance_id: "inst-a-restarted".into(),
            labels: BTreeMap::new(),
            capabilities: vec!["wasix".into()],
            capacity: NodeCapacity {
                cpu_millicores: 4000,
                memory_bytes: 4 * 1024 * 1024 * 1024,
                ephemeral_bytes: 8 * 1024 * 1024 * 1024,
                max_pods: 8,
            },
            region: Some("us-east-1".into()),
            zone: Some("us-east-1a".into()),
            taints: Vec::new(),
            lease_ttl_secs: 60,
        },
        1035,
    ))
    .unwrap();
    assert_eq!(
        node_a2.node_generation, 2,
        "node_generation must be strictly monotonic even after prior lease expired"
    );

    // 3. Node-bound credential authz: node-a CANNOT mutate services, workloads, or node-b's bindings!
    let mut node_a_scope = RemoteScope::node_ceiling("node-a");
    node_a_scope.org_id = Some("org:alpha".into());
    let node_a_grant = ClusterGrant {
        tenant: "org-alpha".into(),
        owner: "node:node-a".into(),
        admin: false,
        scope: node_a_scope,
    };
    let node_a_disc = ServiceDiscovery::new(Arc::clone(&store), node_a_grant.clone());
    assert_eq!(
        block_on(node_a_disc.create_service(
            &ServiceSpec {
                tenant: "org-alpha".into(),
                namespace: "prod".into(),
                name: "hijack".into(),
                service_type: ServiceType::ClusterIp,
                selector: BTreeMap::from([("app".into(), "web".into())]),
                ports: vec![ServicePort {
                    name: "http".into(),
                    protocol: ServiceProtocol::Tcp,
                    port: 80,
                    target_port: 8080,
                }],
            },
            1036,
        ))
        .unwrap_err()
        .errno,
        Errno::EACCES
    );
    // node-a cannot overwrite node-b's binding either!
    let node_a_ctrl = SchedulerController::new(Arc::clone(&store), node_a_grant);
    assert_eq!(
        block_on(node_a_ctrl.report_binding_status(
            &BindingStatusReport {
                namespace: "prod".into(),
                workload_id: "web-0".into(),
                node_id: "node-b".into(),
                node_generation: node_b.node_generation,
                node_lease_id: node_b.lease_id,
                schedule_generation: b_on_b[0].schedule_generation,
                lease_epoch: b_on_b[0].lease_epoch,
                phase: BindingPhase::Running,
                ready: true,
                pod_ip_v4: Some("10.64.9.1".into()),
                pod_ip_v6: None,
            },
            1036,
        ))
        .unwrap_err()
        .errno,
        Errno::EACCES
    );

    // 4. Org-pinned service discovery grant works for `org:alpha` and fails closed for `org:beta`.
    let mut org_alpha_scope = RemoteScope::full();
    org_alpha_scope.org_id = Some("org:alpha".into());
    let org_alpha_disc = ServiceDiscovery::new(
        Arc::clone(&store),
        ClusterGrant {
            tenant: "org-alpha".into(),
            owner: "svc-admin".into(),
            admin: true,
            scope: org_alpha_scope,
        },
    )
    .with_heartbeat_timeout_secs(20);
    let mut org_wrong_scope = RemoteScope::full();
    org_wrong_scope.org_id = Some("org:beta".into());
    let org_wrong_disc = ServiceDiscovery::new(
        Arc::clone(&store),
        ClusterGrant {
            tenant: "org-alpha".into(),
            owner: "svc-admin".into(),
            admin: true,
            scope: org_wrong_scope,
        },
    );

    let svc = block_on(org_alpha_disc.create_service(
        &ServiceSpec {
            tenant: "org-alpha".into(),
            namespace: "prod".into(),
            name: "web-hl".into(),
            service_type: ServiceType::Headless,
            selector: BTreeMap::from([("app".into(), "web".into())]),
            ports: vec![ServicePort {
                name: "http".into(),
                protocol: ServiceProtocol::Tcp,
                port: 80,
                target_port: 8080,
            }],
        },
        1036,
    ))
    .unwrap();
    assert_eq!(svc.name, "web-hl");
    assert_eq!(
        block_on(org_wrong_disc.resolve_dns(
            "web-hl.prod.svc.cluster.local",
            DnsRecordType::A,
            1036,
        ))
        .unwrap_err()
        .errno,
        Errno::EACCES
    );

    // Mark web-0 Running+Ready on node-b (whose heartbeat is at 1025).
    block_on(ctrl.report_binding_status(
        &BindingStatusReport {
            namespace: "prod".into(),
            workload_id: "web-0".into(),
            node_id: "node-b".into(),
            node_generation: node_b.node_generation,
            node_lease_id: node_b.lease_id,
            schedule_generation: b_on_b
                .iter()
                .find(|b| b.workload_id == "web-0")
                .unwrap()
                .schedule_generation,
            lease_epoch: b_on_b
                .iter()
                .find(|b| b.workload_id == "web-0")
                .unwrap()
                .lease_epoch,
            phase: BindingPhase::Running,
            ready: true,
            pod_ip_v4: Some("10.64.8.10".into()),
            pod_ip_v6: None,
        },
        1036,
    ))
    .unwrap();
    let sl = block_on(org_alpha_disc.reconcile_service_endpoints("prod", "web-hl", 1036)).unwrap();
    assert_eq!(sl.endpoints.len(), 1);
    let live_ans = block_on(org_alpha_disc.resolve_dns(
        "web-hl.prod.svc.cluster.local",
        DnsRecordType::A,
        1036,
    ))
    .unwrap();
    assert_eq!(live_ans.a, vec!["10.64.8.10"]);

    // 5. Immediate stale endpoint filtering at lookup time WITHOUT manual reconcile!
    // At t=1060, node-b's heartbeat (1025) is expired (> 20s timeout).
    let expired_ans = block_on(org_alpha_disc.resolve_dns(
        "web-hl.prod.svc.cluster.local",
        DnsRecordType::A,
        1060,
    ))
    .unwrap();
    assert!(
        expired_ans.a.is_empty(),
        "stale endpoint on expired node must be filtered out immediately without manual reconcile"
    );
}
