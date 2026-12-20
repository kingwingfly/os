//! OV-03: CNI Spec v1.0.0 conformance tests for `os-cni` (library + compiled CLI binary).

use abi::auth_v2::RemoteScope;
use os_cluster_state::memory::MemoryClusterStore;
use os_cluster_state::{ClusterCall, ClusterReply, ClusterRpcRequest, RangeEnd};
use os_cluster_state::{ClusterGrant, ClusterStore};
use os_cni::OsCniPlugin;
use os_cni::spec::{
    CNI_ERR_INCOMPATIBLE_VERSION, CNI_ERR_INVALID_CONFIG, CNI_ERR_INVALID_ENV,
    CNI_ERR_TRY_AGAIN_LATER, CNI_SPEC_VERSION, CniEnv, CniError, CniResult, CniVersionResult,
    load_attachment, load_cni_attachment,
};
use os_net_policy::overlay::{overlay_endpoint_key, overlay_ipam_v4_key};
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

fn unique_temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("os-cni-test-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn node_grant(tenant: &str, node_id: &str) -> ClusterGrant {
    ClusterGrant {
        tenant: tenant.to_string(),
        owner: format!("node:{node_id}"),
        admin: false,
        scope: RemoteScope::node_ceiling(node_id),
    }
}

fn base_config_json(state_dir: &std::path::Path, extra: &str) -> Vec<u8> {
    let dir = state_dir.to_string_lossy();
    let comma = if extra.trim().is_empty() { "" } else { "," };
    format!(
        r#"{{"cniVersion":"1.0.0","name":"default","type":"os-cni","tenant":"u1000","cluster":"default","nodeId":"node-a","stateDir":"{dir}","driver":"userspace","mtu":1420,"leaseTtlSecs":30{comma}{extra}}}"#
    )
    .into_bytes()
}

fn cni_env(cmd: &str, cid: &str, ifname: &str, netns: &str) -> CniEnv {
    CniEnv {
        command: cmd.to_string(),
        container_id: cid.to_string(),
        netns: netns.to_string(),
        ifname: ifname.to_string(),
        args: String::new(),
        path: String::new(),
    }
}

#[tokio::test]
async fn ov03_config_validation_and_hygiene() {
    let dir = unique_temp_dir("hygiene");
    let store = Arc::new(MemoryClusterStore::new("default"));
    let plugin = OsCniPlugin::new(store, node_grant("u1000", "node-a"));

    // Incompatible cniVersion -> code 1
    let bad_ver = br#"{"cniVersion":"0.4.0","name":"default","type":"os-cni"}"#;
    let err = plugin
        .execute(&cni_env("ADD", "pod-1", "eth0", "/run/netns/p1"), bad_ver)
        .await
        .unwrap_err();
    assert_eq!(err.code, CNI_ERR_INCOMPATIBLE_VERSION);

    // Invalid CNI_COMMAND / container id / ifname -> code 4
    let cfg = base_config_json(&dir, "");
    let err = plugin
        .execute(&cni_env("BOGUS", "pod-1", "eth0", "/run/netns/p1"), &cfg)
        .await
        .unwrap_err();
    assert_eq!(err.code, CNI_ERR_INVALID_ENV);

    let err = plugin
        .execute(&cni_env("ADD", "../escape", "eth0", "/run/netns/p1"), &cfg)
        .await
        .unwrap_err();
    assert_eq!(err.code, CNI_ERR_INVALID_ENV);

    let err = plugin
        .execute(&cni_env("ADD", "pod-1", "bad/name", "/run/netns/p1"), &cfg)
        .await
        .unwrap_err();
    assert_eq!(err.code, CNI_ERR_INVALID_ENV);

    // Path traversal in netns and stateDir rejected
    let err = plugin
        .execute(&cni_env("ADD", "pod-1", "eth0", "/run/netns/../etc"), &cfg)
        .await
        .unwrap_err();
    assert_eq!(err.code, CNI_ERR_INVALID_CONFIG);

    let bad_state = format!(
        r#"{{"cniVersion":"1.0.0","name":"default","type":"os-cni","stateDir":"{}/../escape"}}"#,
        dir.display()
    );
    let err = plugin
        .execute(
            &cni_env("ADD", "pod-1", "eth0", "/run/netns/p1"),
            bad_state.as_bytes(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, CNI_ERR_INVALID_CONFIG);

    // Symlink stateDir rejected (O_NOFOLLOW)
    let real_target = dir.join("real");
    let link_path = dir.join("sym-state");
    std::fs::create_dir_all(&real_target).unwrap();
    std::os::unix::fs::symlink(&real_target, &link_path).unwrap();
    let sym_cfg = base_config_json(&link_path, "");
    let err = plugin
        .execute(&cni_env("ADD", "pod-1", "eth0", "/run/netns/p1"), &sym_cfg)
        .await
        .unwrap_err();
    assert_eq!(err.code, CNI_ERR_INVALID_CONFIG);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ov03_ipam_add_check_del_exhaustion_and_host_loss_cas() {
    let dir = unique_temp_dir("hostloss");
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let now_clone = Arc::clone(&now);
    let store = Arc::new(MemoryClusterStore::new("default"));
    let grant = node_grant("u1000", "node-a");
    let plugin = OsCniPlugin::new(Arc::clone(&store), grant.clone())
        .with_clock(Arc::new(move || now_clone.load(Ordering::SeqCst)));

    // Use a /29 inside 10.64.0.0/10 -> 10.65.0.0/29: .0 net, .1 gw, .2..=.6 hosts (5 total), .7 bcast.
    let cfg = base_config_json(&dir, r#""cidr":"10.65.0.0/29""#);

    // 1. ADD pod-1
    let res1_json = plugin
        .execute(&cni_env("ADD", "pod-1", "eth0", "/run/netns/pod1"), &cfg)
        .await
        .expect("ADD pod-1")
        .expect("ADD result");
    let res1: CniResult = serde_json::from_str(&res1_json).unwrap();
    assert_eq!(res1.cni_version, "1.0.0");
    assert_eq!(res1.ips.len(), 1);
    assert_eq!(res1.ips[0].address, "10.65.0.2/29");
    assert_eq!(res1.ips[0].gateway.as_deref(), Some("10.65.0.1"));

    // Idempotent retry for same pod-1 returns same IP & lease.
    let res1_retry_json = plugin
        .execute(&cni_env("ADD", "pod-1", "eth0", "/run/netns/pod1"), &cfg)
        .await
        .expect("ADD pod-1 retry")
        .expect("retry result");
    let res1_retry: CniResult = serde_json::from_str(&res1_retry_json).unwrap();
    assert_eq!(res1_retry.ips[0].address, "10.65.0.2/29");

    // CHECK succeeds while lease is live.
    assert!(
        plugin
            .execute(&cni_env("CHECK", "pod-1", "eth0", "/run/netns/pod1"), &cfg)
            .await
            .is_ok()
    );

    // 2. Static IP allocation for pod-2 (.5) and fill remaining hosts (.3, .4, .6) -> 6th fails.
    let static_cfg = base_config_json(&dir, r#""cidr":"10.65.0.0/29","staticIp":"10.65.0.5""#);
    let res2_json = plugin
        .execute(
            &cni_env("ADD", "pod-2", "eth0", "/run/netns/pod2"),
            &static_cfg,
        )
        .await
        .unwrap()
        .unwrap();
    let res2: CniResult = serde_json::from_str(&res2_json).unwrap();
    assert_eq!(res2.ips[0].address, "10.65.0.5/29");

    // Static IP conflict fails cleanly.
    let conflict = plugin
        .execute(
            &cni_env("ADD", "pod-dup", "eth0", "/run/netns/dup"),
            &static_cfg,
        )
        .await
        .unwrap_err();
    assert_eq!(conflict.code, CNI_ERR_TRY_AGAIN_LATER);

    for cid in ["pod-3", "pod-4", "pod-5"] {
        plugin
            .execute(
                &cni_env("ADD", cid, "eth0", &format!("/run/netns/{cid}")),
                &cfg,
            )
            .await
            .expect("allocate remaining host");
    }
    // Subnet exhausted (5 of 5 host IPs allocated).
    let full_err = plugin
        .execute(&cni_env("ADD", "pod-6", "eth0", "/run/netns/pod6"), &cfg)
        .await
        .unwrap_err();
    assert_eq!(full_err.code, CNI_ERR_TRY_AGAIN_LATER);

    // 3. Normal DEL + idempotent double-DEL on pod-5.
    assert!(
        plugin
            .execute(&cni_env("DEL", "pod-5", "eth0", "/run/netns/pod-5"), &cfg)
            .await
            .is_ok()
    );
    assert!(
        load_attachment(&dir, "u1000", "default", "pod-5", "eth0")
            .unwrap()
            .is_none()
    );
    assert!(
        plugin
            .execute(&cni_env("DEL", "pod-5", "eth0", "/run/netns/pod-5"), &cfg)
            .await
            .is_ok()
    );

    // 4. Simulated host loss while lease is STILL active: wipe pod-4's local state, then DEL!
    let pod4_desc = load_attachment(&dir, "u1000", "default", "pod-4", "eth0")
        .unwrap()
        .unwrap();
    let pod4_ip: Ipv4Addr = pod4_desc.ip.parse().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    assert!(
        plugin
            .execute(&cni_env("DEL", "pod-4", "eth0", ""), &cfg)
            .await
            .is_ok()
    );
    // ClusterState IP key for pod-4 must have been recovered and freed.
    let check_pod4 = store
        .rpc(
            &grant,
            ClusterCall::Range {
                key: overlay_ipam_v4_key("u1000", pod4_ip),
                range_end: RangeEnd::Exact,
                limit: Some(1),
                revision: 0,
                keys_only: false,
                count_only: false,
            },
            now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();
    match check_pod4 {
        ClusterReply::Range { kvs, .. } => assert!(kvs.is_empty(), "pod-4 IP should be released"),
        _ => panic!("expected Range"),
    }

    // 5. Simulated host loss + lease expiry + IP reallocation + delayed DEL CAS guard!
    // Advance clock past 30s TTL so pod-1, pod-2, pod-3 leases expire.
    now.fetch_add(60, Ordering::SeqCst);
    // Re-create pod-1's local file just to verify CHECK detects lease expiry too.
    // First confirm pod-new allocates 10.65.0.2 (which previously belonged to pod-1!).
    let res_new_json = plugin
        .execute(
            &cni_env("ADD", "pod-new", "eth0", "/run/netns/podnew"),
            &cfg,
        )
        .await
        .expect("ADD pod-new after lease expiry")
        .expect("result");
    let res_new: CniResult = serde_json::from_str(&res_new_json).unwrap();
    assert_eq!(res_new.ips[0].address, "10.65.0.2/29");

    // Now simulate delayed DEL for pod-1 (even if pod-1's stale local file still pointed at 10.65.0.2!).
    // Persist a stale descriptor for pod-1 pointing to 10.65.0.2 with old lease_id.
    let stale_desc = os_cni::spec::CniAttachmentDescriptor {
        version: 1,
        container_id: "pod-1".into(),
        ifname: "eth0".into(),
        netns: "/run/netns/pod1".into(),
        tenant: "u1000".into(),
        cluster: "default".into(),
        network: "default".into(),
        node_id: "node-a".into(),
        ip: "10.65.0.2".into(),
        prefix_len: 29,
        gateway: "10.65.0.1".into(),
        cidr: "10.65.0.0/29".into(),
        ipv6: None,
        mtu: 1420,
        lease_id: 1, // old expired lease
        fence_epoch: 1,
        driver: "userspace".into(),
        created_at: 1_700_000_000,
    };
    os_cni::spec::save_cni_attachment(&dir, &stale_desc).unwrap();

    // CHECK on stale pod-1 MUST fail!
    assert!(
        plugin
            .execute(&cni_env("CHECK", "pod-1", "eth0", "/run/netns/pod1"), &cfg)
            .await
            .is_err()
    );

    // Delayed DEL on pod-1 MUST exit cleanly AND MUST NOT clobber pod-new's 10.65.0.2!
    assert!(
        plugin
            .execute(&cni_env("DEL", "pod-1", "eth0", "/run/netns/pod1"), &cfg)
            .await
            .is_ok()
    );
    // pod-new's CHECK MUST still pass and 10.65.0.2 MUST still belong to pod-new!
    assert!(
        plugin
            .execute(
                &cni_env("CHECK", "pod-new", "eth0", "/run/netns/podnew"),
                &cfg
            )
            .await
            .is_ok(),
        "delayed DEL for pod-1 MUST NOT clobber pod-new's reallocated IP!"
    );

    let ep_new = store
        .rpc(
            &grant,
            ClusterCall::Range {
                key: overlay_endpoint_key("u1000", "pod-new"),
                range_end: RangeEnd::Exact,
                limit: Some(1),
                revision: 0,
                keys_only: false,
                count_only: false,
            },
            now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();
    match ep_new {
        ClusterReply::Range { kvs, .. } => assert_eq!(kvs.len(), 1),
        _ => panic!("expected Range"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ov03_cli_binary_over_http_cluster_rpc() {
    let dir = unique_temp_dir("cli");
    let store = Arc::new(MemoryClusterStore::new("default"));
    let grant = node_grant("u1000", "node-cli");

    // Start tiny HTTP/1.1 mock server for POST /api/cluster/rpc backed by MemoryClusterStore.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_store = Arc::clone(&store);
    let srv_grant = grant.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&srv_store);
            let gr = srv_grant.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if reader.read_exact(&mut body).await.is_err() {
                    return;
                }
                let rpc_req: ClusterRpcRequest = serde_json::from_slice(&body).unwrap();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (status, resp_body) = match st.rpc(&gr, rpc_req.call, now).await {
                    Ok(reply) => (200, serde_json::to_vec(&reply).unwrap()),
                    Err(err) => (400, serde_json::to_vec(&err).unwrap()),
                };
                let mut stream = reader.into_inner();
                let hdr = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(hdr.as_bytes()).await;
                let _ = stream.write_all(&resp_body).await;
                let _ = stream.flush().await;
            });
        }
    });

    let bin = env!("CARGO_BIN_EXE_os-cni");
    let run_cli = move |cmd: &str, cid: &str, ifname: &str, netns: &str, stdin_bytes: &[u8]| {
        let mut child = Command::new(bin)
            .env("CNI_COMMAND", cmd)
            .env("CNI_CONTAINERID", cid)
            .env("CNI_IFNAME", ifname)
            .env("CNI_NETNS", netns)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn os-cni");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_bytes)
            .unwrap();
        child.wait_with_output().unwrap()
    };

    // VERSION via CLI binary
    let ver_out = run_cli("VERSION", "", "", "", b"");
    assert!(ver_out.status.success());
    let ver: CniVersionResult = serde_json::from_slice(&ver_out.stdout).unwrap();
    assert_eq!(ver.cni_version, CNI_SPEC_VERSION);
    assert_eq!(ver.supported_versions, [CNI_SPEC_VERSION]);

    // ADD -> CHECK -> DEL -> DEL via CLI binary
    let cfg = format!(
        r#"{{"cniVersion":"1.0.0","name":"default","type":"os-cni","tenant":"u1000","cluster":"default","nodeId":"node-cli","endpointUrl":"http://{addr}","stateDir":"{}","driver":"userspace"}}"#,
        dir.display()
    );
    let add_out = tokio::task::spawn_blocking({
        let cfg = cfg.clone();
        move || {
            run_cli(
                "ADD",
                "cli-pod-1",
                "eth0",
                "/run/netns/cli1",
                cfg.as_bytes(),
            )
        }
    })
    .await
    .unwrap();
    assert!(
        add_out.status.success(),
        "ADD failed: stdout={} stderr={}",
        String::from_utf8_lossy(&add_out.stdout),
        String::from_utf8_lossy(&add_out.stderr)
    );
    let add_res: CniResult = serde_json::from_slice(&add_out.stdout).unwrap();
    assert_eq!(add_res.ips.len(), 1);
    assert!(add_res.ips[0].address.starts_with("10."));

    let check_out = tokio::task::spawn_blocking({
        let cfg = cfg.clone();
        move || {
            run_cli(
                "CHECK",
                "cli-pod-1",
                "eth0",
                "/run/netns/cli1",
                cfg.as_bytes(),
            )
        }
    })
    .await
    .unwrap();
    assert!(check_out.status.success());
    assert!(check_out.stdout.is_empty());

    // Incompatible version via CLI binary returns exit 1 with CNI error JSON code 1.
    let bad_out = tokio::task::spawn_blocking(move || {
        run_cli(
            "ADD",
            "cli-bad",
            "eth0",
            "/run/netns/bad",
            br#"{"cniVersion":"0.3.1","name":"default","type":"os-cni"}"#,
        )
    })
    .await
    .unwrap();
    assert!(!bad_out.status.success());
    let bad_err: CniError = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_err.code, CNI_ERR_INCOMPATIBLE_VERSION);

    for _ in 0..2 {
        let del_out = tokio::task::spawn_blocking({
            let cfg = cfg.clone();
            move || {
                run_cli(
                    "DEL",
                    "cli-pod-1",
                    "eth0",
                    "/run/netns/cli1",
                    cfg.as_bytes(),
                )
            }
        })
        .await
        .unwrap();
        assert!(del_out.status.success());
    }

    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn interfaces_and_networks_have_independent_attachments() {
    use os_cni::spec::load_attachment;
    let dir = unique_temp_dir("tuples");
    let store = Arc::new(MemoryClusterStore::new("default"));
    let plugin = OsCniPlugin::new(store, node_grant("u1000", "node-a"));
    let config = |network: &str| {
        let mut v: serde_json::Value = serde_json::from_slice(&base_config_json(&dir, "")).unwrap();
        v["name"] = network.into();
        serde_json::to_vec(&v).unwrap()
    };
    let mut leases = std::collections::HashSet::new();
    for (net, iface) in [("default", "eth0"), ("default", "eth1"), ("other", "eth1")] {
        let env = cni_env("ADD", "pod", iface, "/run/netns/p");
        let first = plugin.execute(&env, &config(net)).await.unwrap();
        assert_eq!(first, plugin.execute(&env, &config(net)).await.unwrap());
        let desc = load_attachment(&dir, "u1000", net, "pod", iface)
            .unwrap()
            .unwrap();
        assert!(leases.insert(desc.lease_id));
    }
    let del = cni_env("DEL", "pod", "eth1", "");
    plugin.execute(&del, &config("default")).await.unwrap();
    plugin.execute(&del, &config("default")).await.unwrap();
    for (net, iface) in [("default", "eth0"), ("other", "eth1")] {
        plugin
            .execute(
                &cni_env("CHECK", "pod", iface, "/run/netns/p"),
                &config(net),
            )
            .await
            .unwrap();
    }
    plugin
        .execute(&cni_env("DEL", "pod", "eth0", ""), &config("default"))
        .await
        .unwrap();
    // Host-global `<container_id>.json` alias MUST never exist (CLOUD2-P1-11).
    assert!(load_cni_attachment(&dir, "pod").unwrap().is_none());
    assert_eq!(
        load_attachment(&dir, "u1000", "other", "pod", "eth1")
            .unwrap()
            .unwrap()
            .network,
        "other"
    );
    // Cross-tenant lookup for the same container_id must return None.
    assert!(
        load_attachment(&dir, "u2000", "other", "pod", "eth1")
            .unwrap()
            .is_none()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_teardown_error_retains_lease_and_absent_namespace_allows_retry() {
    use os_cni::spec::{load_attachment, save_cni_attachment};
    let dir = unique_temp_dir("del-retry");
    let netns = dir.join("namespace");
    std::fs::write(&netns, b"not a network namespace").unwrap();
    let store = Arc::new(MemoryClusterStore::new("default"));
    let plugin = OsCniPlugin::new(store.clone(), node_grant("u1000", "node-a"));
    let cfg = base_config_json(&dir, "");
    let env = cni_env("ADD", "pod", "eth0", netns.to_str().unwrap());
    plugin.execute(&env, &cfg).await.unwrap();
    let mut d = load_attachment(&dir, "u1000", "default", "pod", "eth0")
        .unwrap()
        .unwrap();
    d.driver = "linux-tun".into();
    save_cni_attachment(&dir, &d).unwrap();
    let linux = String::from_utf8(cfg)
        .unwrap()
        .replace("userspace", "linux");
    let del = cni_env("DEL", "pod", "eth0", "");
    assert!(plugin.execute(&del, linux.as_bytes()).await.is_err());
    let grant = node_grant("u1000", "node-a");
    assert!(
        store
            .rpc(
                &grant,
                ClusterCall::LeaseTimeToLive {
                    lease_id: d.lease_id,
                    keys: false
                },
                0
            )
            .await
            .is_ok()
    );
    std::fs::remove_file(&netns).unwrap();
    plugin.execute(&del, linux.as_bytes()).await.unwrap();
    assert!(
        load_attachment(&dir, "u1000", "default", "pod", "eth0")
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .rpc(
                &grant,
                ClusterCall::LeaseTimeToLive {
                    lease_id: d.lease_id,
                    keys: false
                },
                0
            )
            .await
            .is_err()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn ipam_detects_addresses_beyond_first_range_page() {
    use os_cluster_state::TxnOp;
    let dir = unique_temp_dir("ipam-pages");
    let grant = node_grant("u1000", "node-a");
    let store = Arc::new(MemoryClusterStore::new("default"));
    let plugin = OsCniPlugin::new(store.clone(), grant.clone());
    for n in 2..302 {
        let ip = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 65, 0, 0)) + n);
        store
            .rpc(
                &grant,
                ClusterCall::Txn {
                    compare: vec![],
                    failure: vec![],
                    success: vec![TxnOp::Put {
                        key: overlay_ipam_v4_key("u1000", ip),
                        value_b64: String::new(),
                        lease_id: 0,
                        prev_kv: false,
                    }],
                },
                1,
            )
            .await
            .unwrap();
    }
    let cfg = base_config_json(&dir, r#""cidr":"10.65.0.0/22""#);
    let res = plugin
        .execute(&cni_env("ADD", "pod", "eth0", "/ns/p"), &cfg)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<CniResult>(&res).unwrap().ips[0].address,
        "10.65.1.46/22"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn auto_setup_failure_never_becomes_a_userspace_attachment() {
    let dir = unique_temp_dir("auto");
    let grant = node_grant("u1000", "node-a");
    let store = Arc::new(MemoryClusterStore::new("default"));
    let plugin = OsCniPlugin::new(store.clone(), grant.clone());
    let cfg = String::from_utf8(base_config_json(&dir, ""))
        .unwrap()
        .replace("userspace", "auto");
    assert!(
        plugin
            .execute(
                &cni_env("ADD", "pod", "eth0", dir.join("absent").to_str().unwrap()),
                cfg.as_bytes()
            )
            .await
            .is_err()
    );
    assert!(load_cni_attachment(&dir, "pod").unwrap().is_none());
    let reply = store
        .rpc(
            &grant,
            ClusterCall::Range {
                key: overlay_endpoint_key("u1000", "pod"),
                range_end: RangeEnd::Exact,
                revision: 0,
                keys_only: true,
                count_only: false,
                limit: None,
            },
            0,
        )
        .await
        .unwrap();
    assert!(matches!(reply,ClusterReply::Range{kvs,..} if kvs.is_empty()));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn stale_fence_epoch_del_cannot_release_active_scoped_lease() {
    use os_cni::spec::save_cni_attachment;
    let dir = unique_temp_dir("fence-del");
    let grant = node_grant("u1000", "node-a");
    let store = Arc::new(MemoryClusterStore::new("default"));
    let plugin = OsCniPlugin::new(store.clone(), grant.clone());
    let cfg = base_config_json(&dir, "");
    let env = cni_env("ADD", "pod", "eth1", "/ns/p");
    plugin.execute(&env, &cfg).await.unwrap();
    let mut desc = load_attachment(&dir, "u1000", "default", "pod", "eth1")
        .unwrap()
        .unwrap();
    let epoch = desc.fence_epoch;
    desc.fence_epoch += 1;
    save_cni_attachment(&dir, &desc).unwrap();
    let del = cni_env("DEL", "pod", "eth1", "");
    assert!(plugin.execute(&del, &cfg).await.is_err());
    assert!(
        store
            .rpc(
                &grant,
                ClusterCall::LeaseTimeToLive {
                    lease_id: desc.lease_id,
                    keys: false
                },
                0
            )
            .await
            .is_ok()
    );
    desc.fence_epoch = epoch;
    save_cni_attachment(&dir, &desc).unwrap();
    plugin.execute(&del, &cfg).await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn lease_keeper_renews_past_ttl_and_self_fences_on_lease_loss() {
    use os_cni::keepalive::{CniLeaseKeeper, KeepaliveLock, keepalive_lock_held};
    use os_cni::netns::UserspaceNetnsDriver;
    use std::sync::atomic::AtomicUsize;

    let dir = unique_temp_dir("keepalive");
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock: os_cni::ipam::ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let grant = node_grant("u1000", "node-a");
    let store = Arc::new(MemoryClusterStore::new("default"));
    let plugin = OsCniPlugin::new(Arc::clone(&store), grant.clone()).with_clock(Arc::clone(&clock));

    // Verify keepalive lock lifecycle.
    assert!(!keepalive_lock_held(&dir).unwrap());
    let lock = KeepaliveLock::acquire(&dir).unwrap();
    assert!(keepalive_lock_held(&dir).unwrap());

    let cfg = base_config_json(&dir, r#""cidr":"10.65.0.0/29""#);
    let res_json = plugin
        .execute(&cni_env("ADD", "pod-long", "eth0", "/run/netns/long"), &cfg)
        .await
        .unwrap()
        .unwrap();
    let res: CniResult = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res.ips[0].address, "10.65.0.2/29");

    let fenced_count = Arc::new(AtomicUsize::new(0));
    let mut keeper = CniLeaseKeeper::new(
        Arc::clone(&store),
        grant.clone(),
        dir.clone(),
        "u1000".into(),
        "node-a".into(),
        Arc::new(UserspaceNetnsDriver),
    )
    .with_clock(Arc::clone(&clock))
    .with_fence_callback({
        let fenced_count = Arc::clone(&fenced_count);
        Arc::new(move |_| {
            fenced_count.fetch_add(1, Ordering::SeqCst);
        })
    });

    // Advance 6 * 15s = 90s (3x the 30s TTL!), renewing every 15s.
    for _ in 0..6 {
        now.fetch_add(15, Ordering::SeqCst);
        let rep = keeper.reconcile_once().await.unwrap();
        assert_eq!(rep.renewed, 1);
        assert!(rep.fenced.is_empty());
    }
    // CHECK must still pass at t+90s and a new pod must NOT steal 10.65.0.2!
    plugin
        .execute(
            &cni_env("CHECK", "pod-long", "eth0", "/run/netns/long"),
            &cfg,
        )
        .await
        .expect("lease kept alive past 3x TTL");
    let res2_json = plugin
        .execute(&cni_env("ADD", "pod-other", "eth0", "/run/netns/other"), &cfg)
        .await
        .unwrap()
        .unwrap();
    let res2: CniResult = serde_json::from_str(&res2_json).unwrap();
    assert_ne!(res2.ips[0].address, "10.65.0.2/29");

    // Simulate authoritative lease revocation -> keeper must self-fence immediately!
    let desc = load_attachment(&dir, "u1000", "default", "pod-long", "eth0")
        .unwrap()
        .unwrap();
    store
        .rpc(
            &grant,
            ClusterCall::LeaseRevoke {
                lease_id: desc.lease_id,
            },
            now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();
    let rep = keeper.reconcile_once().await.unwrap();
    assert_eq!(rep.fenced, vec!["pod-long".to_string()]);
    assert_eq!(fenced_count.load(Ordering::SeqCst), 1);
    assert!(
        load_attachment(&dir, "u1000", "default", "pod-long", "eth0")
            .unwrap()
            .is_none(),
        "fenced attachment descriptor must be removed locally"
    );

    drop(lock);
    assert!(!keepalive_lock_held(&dir).unwrap());
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn http_client_refuses_non_loopback_plaintext_credentials() {
    use os_cni::http::HttpClusterStore;
    let store = HttpClusterStore::new(
        "http://10.0.0.5:8787",
        "default",
        "u1000",
        Some("secret-token".into()),
        Some("inst-1".into()),
    );
    let grant = node_grant("u1000", "node-a");
    let err = store
        .rpc(
            &grant,
            ClusterCall::LeaseTimeToLive {
                lease_id: 1,
                keys: false,
            },
            0,
        )
        .await
        .unwrap_err();
    assert_eq!(err.errno, abi::Errno::EACCES);
}

#[tokio::test]
async fn lease_keeper_propagates_non_not_found_delete_interface_error_and_retries() {
    use os_cni::keepalive::{CniLeaseKeeper, KeepaliveLock};
    use os_cni::netns::NetnsDriver;
    use os_cni::spec::{CNI_ERR_IO_FAILURE, CNI_ERR_UNKNOWN_CONTAINER, CniAttachmentDescriptor, CniError};
    use std::path::Path;
    use std::sync::atomic::AtomicUsize;

    struct FlakyDeleteDriver {
        fail_calls: AtomicUsize,
    }

    impl NetnsDriver for FlakyDeleteDriver {
        fn driver_name(&self) -> &'static str {
            "flaky"
        }

        fn setup_interface(
            &self,
            _state_dir: &Path,
            _desc: &CniAttachmentDescriptor,
        ) -> Result<String, CniError> {
            Ok("flaky".into())
        }

        fn check_interface(
            &self,
            _state_dir: &Path,
            _desc: &CniAttachmentDescriptor,
        ) -> Result<(), CniError> {
            Ok(())
        }

        fn delete_interface(
            &self,
            _state_dir: &Path,
            _container_id: &str,
            _netns: &str,
            _ifname: &str,
        ) -> Result<(), CniError> {
            let n = self.fail_calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Err(CniError::new(
                    CNI_ERR_IO_FAILURE,
                    "transient netns error",
                    "busy",
                ))
            } else {
                Err(CniError::new(
                    CNI_ERR_UNKNOWN_CONTAINER,
                    "interface already absent",
                    "not found",
                ))
            }
        }
    }

    let dir = unique_temp_dir("keepalive-del-err");
    let now = Arc::new(AtomicU64::new(1_700_000_000));
    let clock: os_cni::ipam::ClockFn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let grant = node_grant("u1000", "node-a");
    let store = Arc::new(MemoryClusterStore::new("default"));
    let plugin = OsCniPlugin::new(Arc::clone(&store), grant.clone()).with_clock(Arc::clone(&clock));
    let _lock = KeepaliveLock::acquire(&dir).unwrap();
    let cfg = base_config_json(&dir, r#""cidr":"10.65.0.0/29""#);
    plugin
        .execute(&cni_env("ADD", "pod-flaky", "eth0", "/run/netns/flaky"), &cfg)
        .await
        .unwrap();

    // Revoke lease so keepalive attempts to fence immediately.
    let desc = load_attachment(&dir, "u1000", "default", "pod-flaky", "eth0")
        .unwrap()
        .unwrap();
    store
        .rpc(
            &grant,
            ClusterCall::LeaseRevoke {
                lease_id: desc.lease_id,
            },
            now.load(Ordering::SeqCst),
        )
        .await
        .unwrap();

    let driver = Arc::new(FlakyDeleteDriver {
        fail_calls: AtomicUsize::new(0),
    });
    let fenced_cb = Arc::new(AtomicUsize::new(0));
    let mut keeper = CniLeaseKeeper::new(
        Arc::clone(&store),
        grant,
        dir.clone(),
        "u1000".into(),
        "node-a".into(),
        driver,
    )
    .with_clock(clock)
    .with_fence_callback({
        let fenced_cb = Arc::clone(&fenced_cb);
        Arc::new(move |_| {
            fenced_cb.fetch_add(1, Ordering::SeqCst);
        })
    });

    // First tick: transient IO failure from delete_interface MUST propagate and preserve descriptor!
    let err = keeper.reconcile_once().await.unwrap_err();
    assert_eq!(err.code, CNI_ERR_IO_FAILURE);
    assert_eq!(fenced_cb.load(Ordering::SeqCst), 0);
    assert!(
        load_attachment(&dir, "u1000", "default", "pod-flaky", "eth0")
            .unwrap()
            .is_some(),
        "descriptor must remain on disk so next tick retries fencing"
    );

    // Second tick: NotFound (CNI_ERR_UNKNOWN_CONTAINER) allows descriptor cleanup and completes fence.
    let rep = keeper.reconcile_once().await.unwrap();
    assert_eq!(rep.fenced, vec!["pod-flaky".to_string()]);
    assert_eq!(fenced_cb.load(Ordering::SeqCst), 1);
    assert!(
        load_attachment(&dir, "u1000", "default", "pod-flaky", "eth0")
            .unwrap()
            .is_none()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn cni_plugin_resolves_tenant_cluster_dns_and_vip_endpoints() {
    use os_cluster_state::discovery::{
        DnsRecordType, ServiceDiscovery, ServicePort, ServiceProtocol, ServiceSpec, ServiceType,
    };
    use os_cluster_state::scheduler::{
        BindingPhase, BindingStatusReport, NodeRegistrationSpec, ScheduledWorkloadSpec,
        SchedulerController,
    };
    use os_cluster_state::{NodeCapacity, ResourceRequests};
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    let store = Arc::new(MemoryClusterStore::new("default"));
    let admin = ClusterGrant {
        tenant: "u1000".into(),
        owner: "ctrl".into(),
        admin: true,
        scope: RemoteScope::full(),
    };
    let ctrl = SchedulerController::new(Arc::clone(&store), admin.clone());
    let disc = ServiceDiscovery::new(Arc::clone(&store), admin.clone());

    let (_, node, _) = ctrl
        .register_node(
            &NodeRegistrationSpec {
                node_id: "node-a".into(),
                host_kind: "os-native".into(),
                instance_id: "inst-a".into(),
                capacity: NodeCapacity {
                    cpu_millicores: 2000,
                    memory_bytes: 2 * 1024 * 1024 * 1024,
                    ephemeral_bytes: 1024 * 1024 * 1024,
                    max_pods: 8,
                },
                labels: BTreeMap::new(),
                capabilities: vec!["wasix".into()],
                region: Some("us-east-1".into()),
                zone: Some("us-east-1a".into()),
                taints: Vec::new(),
                lease_ttl_secs: 60,
            },
            1000,
        )
        .await
        .unwrap();

    ctrl.submit_workload(
        &ScheduledWorkloadSpec {
            tenant: "u1000".into(),
            namespace: "prod".into(),
            workload_id: "cache-0".into(),
            org_id: None,
            project_id: None,
            image_ref: "oci:apps/cache@sha256:00".into(),
            labels: BTreeMap::from([("app".into(), "cache".into())]),
            requests: ResourceRequests {
                cpu_millicores: 250,
                memory_bytes: 64 * 1024 * 1024,
                ephemeral_bytes: 0,
            },
            node_selector: BTreeMap::new(),
            tolerations: Vec::new(),
            anti_affinity: Vec::new(),
            topology_spread: Vec::new(),
            ports: vec![6379],
            desired_state: "pending".into(),
            created_at: 1001,
        },
        1001,
    )
    .await
    .unwrap();
    ctrl.reconcile_once(1001).await.unwrap();
    let b = &ctrl
        .list_bound_workloads_for_node("node-a", node.node_generation, node.lease_id, 1002)
        .await
        .unwrap()[0];
    ctrl.report_binding_status(
        &BindingStatusReport {
            namespace: "prod".into(),
            workload_id: "cache-0".into(),
            node_id: "node-a".into(),
            node_generation: node.node_generation,
            node_lease_id: node.lease_id,
            schedule_generation: b.schedule_generation,
            lease_epoch: b.lease_epoch,
            phase: BindingPhase::Running,
            ready: true,
            pod_ip_v4: Some("10.65.0.10".into()),
            pod_ip_v6: None,
        },
        1002,
    )
    .await
    .unwrap();

    let svc = disc
        .create_service(
            &ServiceSpec {
                tenant: "u1000".into(),
                namespace: "prod".into(),
                name: "cache".into(),
                service_type: ServiceType::ClusterIp,
                selector: BTreeMap::from([("app".into(), "cache".into())]),
                ports: vec![ServicePort {
                    name: "redis".into(),
                    protocol: ServiceProtocol::Tcp,
                    port: 6379,
                    target_port: 6379,
                }],
            },
            1003,
        )
        .await
        .unwrap();
    disc.reconcile_all_services(1003).await.unwrap();

    let plugin = OsCniPlugin::new(Arc::clone(&store), admin).with_clock(Arc::new(|| 1004));
    let dns = plugin
        .resolve_service_dns("cache.prod.svc.cluster.local", DnsRecordType::A)
        .await
        .unwrap();
    assert_eq!(dns.a, vec![svc.cluster_ip_v4.clone().unwrap()]);
    let vip: IpAddr = svc.cluster_ip_v4.unwrap().parse().unwrap();
    let (resolved_svc, eps) = plugin.lookup_service_vip(vip).await.unwrap().unwrap();
    assert_eq!(resolved_svc.name, "cache");
    assert_eq!(eps.len(), 1);
    assert_eq!(eps[0].ip_v4.as_deref(), Some("10.65.0.10"));
}
