use abi::Errno;
use abi::auth_v2::RemoteScope;
use os_cluster_state::ClusterGrant;
use os_cluster_state::memory::MemoryClusterStore;
use os_csi::controller::{CsiControllerConfig, OsCsiController};
use os_csi::grpc_unix::{CsiGrpcClient, CsiGrpcServerHandle, CsiServiceRouter};
use os_csi::node::{CsiNodeConfig, OsCsiNode, StageMode, load_published_descriptor};
use os_csi::spec::*;
use os_nbd::{NBD_EIO, NBD_EPERM, NbdClient, NbdClientError};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

fn unique_test_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let base = std::env::var_os("TMPDIR")
        .map(PathBuf::from)
        .filter(|p| p.as_os_str().len() <= 55)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let dir = base.join(format!(
        "os-csi-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn b64url_no_pad(bytes: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TBL[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TBL[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn write_test_key_bundle(dir: &std::path::Path) -> PathBuf {
    let bundle = os_csi::volume_crypto::NativeVolumeKeyBundle::generate().unwrap();
    let json = serde_json::json!({
        "ml_kem_1024_seed_b64": b64url_no_pad(bundle.kem_seed()),
        "ml_dsa_87_seed_b64": b64url_no_pad(bundle.dsa_seed()),
        "ml_kem_1024_pk_b64": b64url_no_pad(bundle.kem_pk()),
        "ml_dsa_87_pk_b64": b64url_no_pad(bundle.dsa_pk()),
    });
    let path = dir.join("test-csi-key.json");
    os_csi::volume_crypto::write_private_file_0600_exclusive(
        &path,
        &serde_json::to_vec(&json).unwrap(),
    )
    .unwrap();
    path
}

fn csi_grant(tenant: &str) -> ClusterGrant {
    ClusterGrant {
        tenant: tenant.to_string(),
        owner: "csi-test".into(),
        admin: true,
        scope: RemoteScope {
            cluster_read: true,
            cluster_write: true,
            cluster_watch: true,
            cluster_lease: true,
            ..RemoteScope::default()
        },
    }
}

#[test]
fn csi_grpc_unix_fs_and_block_lifecycle_snapshots_ro_and_fencing() {
    let dir = unique_test_dir("full");
    let store_dir = dir.join("store");
    let node1_state = dir.join("node1");
    let node2_state = dir.join("node2");
    let mounts_root = dir.join("mounts");
    std::fs::create_dir_all(&mounts_root).unwrap();
    let sock_n1 = dir.join("csi-node1.sock");
    let sock_n2 = dir.join("csi-node2.sock");

    let clock_secs = Arc::new(AtomicU64::new(1_700_000_000));
    let clk = Arc::clone(&clock_secs);
    let clock_fn: os_csi::controller::ClockFn = Arc::new(move || clk.load(Ordering::SeqCst));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let cluster = Arc::new(MemoryClusterStore::new("default"));
        let grant = csi_grant("u0");

        let key_bundle = write_test_key_bundle(&dir);
        let mut ctrl_cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
        ctrl_cfg.lease_ttl_secs = 5;
        ctrl_cfg.clock = Arc::clone(&clock_fn);
        ctrl_cfg.key_bundle_path = Some(key_bundle.clone());
        let ctrl = Arc::new(OsCsiController::new(Arc::clone(&cluster), ctrl_cfg));

        let mut n1_cfg = CsiNodeConfig::new(
            "node-1",
            "u0",
            grant.clone(),
            node1_state.clone(),
            store_dir.clone(),
        );
        n1_cfg.allowed_mount_root = Some(mounts_root.clone());
        n1_cfg.stage_mode = StageMode::HostSubvol;
        n1_cfg.clock = Arc::clone(&clock_fn);
        n1_cfg.keepalive_interval_override = Some(Duration::from_secs(60));
        n1_cfg.key_bundle_path = Some(key_bundle.clone());
        let node1 = Arc::new(OsCsiNode::new(Arc::clone(&cluster), n1_cfg));

        let mut n2_cfg = CsiNodeConfig::new(
            "node-2",
            "u0",
            grant.clone(),
            node2_state.clone(),
            store_dir.clone(),
        );
        n2_cfg.allowed_mount_root = Some(mounts_root.clone());
        n2_cfg.stage_mode = StageMode::HostSubvol;
        n2_cfg.clock = Arc::clone(&clock_fn);
        n2_cfg.keepalive_interval_override = Some(Duration::from_secs(60));
        n2_cfg.key_bundle_path = Some(key_bundle);
        let node2 = Arc::new(OsCsiNode::new(Arc::clone(&cluster), n2_cfg));

        let mut srv1 = CsiGrpcServerHandle::bind_and_spawn(
            sock_n1.clone(),
            CsiServiceRouter::new(ctrl.clone(), Some(ctrl.clone()), Some(node1.clone())),
        )
        .unwrap();
        let mut srv2 = CsiGrpcServerHandle::bind_and_spawn(
            sock_n2.clone(),
            CsiServiceRouter::new(ctrl.clone(), Some(ctrl.clone()), Some(node2.clone())),
        )
        .unwrap();

        assert_eq!(
            std::fs::metadata(&sock_n1).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let mut c1 = CsiGrpcClient::connect_unix(&sock_n1).await.unwrap();
        let mut c2 = CsiGrpcClient::connect_unix(&sock_n2).await.unwrap();

        // 1. Identity Probe + GetPluginInfo + NodeGetInfo
        let info = c1.get_plugin_info().await.unwrap();
        assert_eq!(info.name, os_csi::CSI_DRIVER_NAME);
        assert_eq!(c1.probe().await.unwrap().ready, Some(true));
        assert_eq!(c1.node_get_info().await.unwrap().node_id, "node-1");

        // 2. MULTI_NODE_MULTI_WRITER refused on CreateVolume & ControllerPublishVolume!
        let bad_create = c1
            .create_volume(&CreateVolumeRequest {
                name: "bad-rwx".into(),
                volume_capabilities: vec![VolumeCapability::mount(
                    "cowfs",
                    AccessMode::MultiNodeMultiWriter,
                )],
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(bad_create.code, CsiStatusCode::InvalidArgument);

        // 3. Create cowfs FS volume (idempotent) -> Publish -> Stage -> Publish -> Write -> Snapshot -> O(1) Restore!
        let fs_cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);
        let v_fs = c1
            .create_volume(&CreateVolumeRequest {
                name: "app-data".into(),
                capacity_range: Some(CapacityRange {
                    required_bytes: 16 * 1024 * 1024,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![fs_cap.clone()],
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;
        // Idempotent repeat returns same volume_id.
        let v_fs_again = c1
            .create_volume(&CreateVolumeRequest {
                name: "app-data".into(),
                capacity_range: Some(CapacityRange {
                    required_bytes: 16 * 1024 * 1024,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![fs_cap.clone()],
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;
        assert_eq!(v_fs.volume_id, v_fs_again.volume_id);

        let pub1 = c1
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: v_fs.volume_id.clone(),
                node_id: "node-1".into(),
                volume_capability: Some(fs_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(pub1.publish_context["os.csi/fence_epoch"], "1");

        // DeleteVolume MUST refuse while published!
        let del_busy = c1
            .delete_volume(&DeleteVolumeRequest {
                volume_id: v_fs.volume_id.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(del_busy.code, CsiStatusCode::FailedPrecondition);

        // Second node RW publish MUST be refused while node-1 lease is live!
        let rw_conflict = c2
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: v_fs.volume_id.clone(),
                node_id: "node-2".into(),
                volume_capability: Some(fs_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(rw_conflict.code, CsiStatusCode::FailedPrecondition);

        // Traversal path rejected by NodeStageVolume!
        let bad_stage = c1
            .node_stage_volume(&NodeStageVolumeRequest {
                volume_id: v_fs.volume_id.clone(),
                publish_context: pub1.publish_context.clone(),
                staging_target_path: format!("{}/../escape", mounts_root.display()),
                volume_capability: Some(fs_cap.clone()),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(bad_stage.code, CsiStatusCode::InvalidArgument);

        let stage1 = mounts_root.join("stage-fs-1");
        let target1 = mounts_root.join("pub-fs-1");
        c1.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: v_fs.volume_id.clone(),
            publish_context: pub1.publish_context.clone(),
            staging_target_path: stage1.to_string_lossy().into_owned(),
            volume_capability: Some(fs_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        let failure = c1
            .node_publish_volume(&NodePublishVolumeRequest {
                volume_id: v_fs.volume_id.clone(),
                publish_context: pub1.publish_context.clone(),
                staging_target_path: stage1.to_string_lossy().into_owned(),
                target_path: target1.to_string_lossy().into_owned(),
                volume_capability: Some(fs_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(failure.code, CsiStatusCode::FailedPrecondition);
        assert!(!target1.exists());

        // Published descriptor stored strictly in $NODE_STATE/published/ (NOT inside target dir!).
        assert!(load_published_descriptor(&node1_state, &target1).is_none());

        // Write file through live fenced CowFs actor + commit.
        node1
            .write_staged_file(&v_fs.volume_id, "state/msg.txt", b"hello-csi-cowfs", true)
            .await
            .unwrap();
        assert_eq!(
            node1
                .read_staged_file(&v_fs.volume_id, "state/msg.txt")
                .await
                .unwrap(),
            b"hello-csi-cowfs"
        );

        // Create O(1) snapshot and restore into a brand-new volume!
        let snap = c1
            .create_snapshot(&CreateSnapshotRequest {
                source_volume_id: v_fs.volume_id.clone(),
                name: "snap-app-1".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .snapshot;
        assert!(snap.ready_to_use);

        let restored = c1
            .create_volume(&CreateVolumeRequest {
                name: "app-data-restored".into(),
                volume_capabilities: vec![fs_cap.clone()],
                volume_content_source: Some(VolumeContentSource::Snapshot {
                    snapshot_id: snap.snapshot_id.clone(),
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;

        let pub_r = c2
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: restored.volume_id.clone(),
                node_id: "node-2".into(),
                volume_capability: Some(fs_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap();
        let stage_r = mounts_root.join("stage-fs-restored");
        c2.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: restored.volume_id.clone(),
            publish_context: pub_r.publish_context.clone(),
            staging_target_path: stage_r.to_string_lossy().into_owned(),
            volume_capability: Some(fs_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(
            node2
                .read_staged_file(&restored.volume_id, "state/msg.txt")
                .await
                .unwrap(),
            b"hello-csi-cowfs"
        );

        // 4. Lease expiry -> node-2 takeover -> stale node-1 FS write fails closed with ESTALE!
        clock_secs.fetch_add(10, Ordering::SeqCst); // expire 5s lease!
        let pub_takeover = c2
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: v_fs.volume_id.clone(),
                node_id: "node-2".into(),
                volume_capability: Some(fs_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(pub_takeover.publish_context["os.csi/fence_epoch"], "2");
        let stage2 = mounts_root.join("stage-fs-2");
        c2.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: v_fs.volume_id.clone(),
            publish_context: pub_takeover.publish_context.clone(),
            staging_target_path: stage2.to_string_lossy().into_owned(),
            volume_capability: Some(fs_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        node2
            .write_staged_file(&v_fs.volume_id, "state/msg.txt", b"node2-wins", true)
            .await
            .unwrap();

        // Stale node-1 fails closed with ESTALE BOTH on CowFs commit CAS AND on fence check!
        assert_eq!(
            node1
                .write_staged_file(&v_fs.volume_id, "state/msg.txt", b"node1-stale", true)
                .await,
            Err(Errno::ESTALE)
        );
        assert!(node1.is_volume_fenced(&v_fs.volume_id));
        assert_eq!(
            node1.check_and_enforce_fence(&v_fs.volume_id).await,
            Err(Errno::ESTALE)
        );

        // 5. Raw Block volume -> NBD Unix socket export -> write/read -> snapshot -> restore -> competing takeover fencing!
        let blk_cap = VolumeCapability::block(AccessMode::SingleNodeWriter);
        let mut blk_params = BTreeMap::new();
        blk_params.insert("block_size".into(), "4096".into());
        let v_blk = c1
            .create_volume(&CreateVolumeRequest {
                name: "raw-disk-0".into(),
                capacity_range: Some(CapacityRange {
                    required_bytes: 128 * 1024,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![blk_cap.clone()],
                parameters: blk_params,
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;
        let pub_b1 = c1
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: v_blk.volume_id.clone(),
                node_id: "node-1".into(),
                volume_capability: Some(blk_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap();
        let stage_b1 = mounts_root.join("stage-blk-1");
        let target_b1 = mounts_root.join("pub-blk-1.bind");
        c1.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: v_blk.volume_id.clone(),
            publish_context: pub_b1.publish_context.clone(),
            staging_target_path: stage_b1.to_string_lossy().into_owned(),
            volume_capability: Some(blk_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        let failure = c1
            .node_publish_volume(&NodePublishVolumeRequest {
                volume_id: v_blk.volume_id.clone(),
                publish_context: pub_b1.publish_context.clone(),
                staging_target_path: stage_b1.to_string_lossy().into_owned(),
                target_path: target_b1.to_string_lossy().into_owned(),
                volume_capability: Some(blk_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(failure.code, CsiStatusCode::FailedPrecondition);
        assert!(!target_b1.exists());

        let nbd1_sock = node1.nbd_socket_for_volume(&v_blk.volume_id).unwrap();
        let mut nbd1 = NbdClient::connect_unix(&nbd1_sock).await.unwrap();
        let exp = nbd1.go(&v_blk.volume_id).await.unwrap();
        assert_eq!(exp.size_bytes, 128 * 1024);
        nbd1.write(4096, b"CSI-RAW-BLOCK-V1", true).await.unwrap();
        assert_eq!(&nbd1.read(4096, 16).await.unwrap(), b"CSI-RAW-BLOCK-V1");

        // Snapshot raw block volume & O(1) restore!
        let bsnap = c1
            .create_snapshot(&CreateSnapshotRequest {
                source_volume_id: v_blk.volume_id.clone(),
                name: "raw-snap-1".into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .snapshot;
        let v_blk_clone = c1
            .create_volume(&CreateVolumeRequest {
                name: "raw-disk-clone".into(),
                volume_capabilities: vec![VolumeCapability::block(AccessMode::MultiNodeReaderOnly)],
                volume_content_source: Some(VolumeContentSource::Snapshot {
                    snapshot_id: bsnap.snapshot_id.clone(),
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;

        // Concurrent RO publish on BOTH node-1 and node-2!
        let ro_cap = VolumeCapability::block(AccessMode::MultiNodeReaderOnly);
        let pub_ro1 = c1
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: v_blk_clone.volume_id.clone(),
                node_id: "node-1".into(),
                volume_capability: Some(ro_cap.clone()),
                readonly: true,
                ..Default::default()
            })
            .await
            .unwrap();
        let pub_ro2 = c2
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: v_blk_clone.volume_id.clone(),
                node_id: "node-2".into(),
                volume_capability: Some(ro_cap.clone()),
                readonly: true,
                ..Default::default()
            })
            .await
            .unwrap();
        c1.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: v_blk_clone.volume_id.clone(),
            publish_context: pub_ro1.publish_context.clone(),
            staging_target_path: mounts_root
                .join("stage-ro-1")
                .to_string_lossy()
                .into_owned(),
            volume_capability: Some(ro_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        c2.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: v_blk_clone.volume_id.clone(),
            publish_context: pub_ro2.publish_context.clone(),
            staging_target_path: mounts_root
                .join("stage-ro-2")
                .to_string_lossy()
                .into_owned(),
            volume_capability: Some(ro_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut nbd_ro2 =
            NbdClient::connect_unix(&node2.nbd_socket_for_volume(&v_blk_clone.volume_id).unwrap())
                .await
                .unwrap();
        nbd_ro2.go(&v_blk_clone.volume_id).await.unwrap();
        assert_eq!(&nbd_ro2.read(4096, 16).await.unwrap(), b"CSI-RAW-BLOCK-V1");
        assert!(matches!(
            nbd_ro2.write(0, b"ro-deny", false).await,
            Err(NbdClientError::ServerError(NBD_EPERM))
        ));
        nbd_ro2.disconnect().await.unwrap();

        // Lease expiry -> node-2 takes over raw block volume -> stale node-1 NBD FUA write fails closed with NBD_EIO!
        clock_secs.fetch_add(10, Ordering::SeqCst);
        let pub_b2 = c2
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: v_blk.volume_id.clone(),
                node_id: "node-2".into(),
                volume_capability: Some(blk_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(pub_b2.publish_context["os.csi/fence_epoch"], "2");
        c2.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: v_blk.volume_id.clone(),
            publish_context: pub_b2.publish_context.clone(),
            staging_target_path: mounts_root
                .join("stage-blk-2")
                .to_string_lossy()
                .into_owned(),
            volume_capability: Some(blk_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut nbd2 =
            NbdClient::connect_unix(&node2.nbd_socket_for_volume(&v_blk.volume_id).unwrap())
                .await
                .unwrap();
        nbd2.go(&v_blk.volume_id).await.unwrap();
        nbd2.write(4096, b"NODE2-BLK-WINNER", true).await.unwrap();

        // Stale node-1 NBD client MUST fail closed with NBD_EIO, flip `node1.is_volume_fenced`
        // to `true` (P1-3), AND propagate `ESTALE` from `NodeUnstageVolume` (P1-1b)!
        assert!(matches!(
            nbd1.write(4096, b"NODE1-BLK-STALE!", true).await,
            Err(NbdClientError::ServerError(NBD_EIO))
        ));
        assert!(
            node1.is_volume_fenced(&v_blk.volume_id),
            "NBD CAS ESTALE must flip node1's external fence_flag to true"
        );
        assert_eq!(&nbd2.read(4096, 16).await.unwrap(), b"NODE2-BLK-WINNER");

        nbd1.disconnect().await.unwrap();
        let unstage_stale_err = c1
            .node_unstage_volume(&NodeUnstageVolumeRequest {
                volume_id: v_blk.volume_id.clone(),
                staging_target_path: stage_b1.to_string_lossy().into_owned(),
            })
            .await
            .expect_err("NodeUnstageVolume on fenced NBD volume must propagate ESTALE");
        assert_eq!(unstage_stale_err.code, CsiStatusCode::FailedPrecondition);
        assert!(
            unstage_stale_err.message.contains("ESTALE"),
            "unexpected unstage error: {unstage_stale_err}"
        );
        nbd2.disconnect().await.unwrap();

        // 6. P1-1(a) & P1-6 regressions:
        //    (a) Non-FUA buffered NBD write persists across `NodeUnstageVolume` + re-stage;
        //    (b) Re-staging a volume with a newer `fence_epoch` without unstaging first stops the
        //        old stage BEFORE creating the new NBD socket so the new socket stays live!
        let v_blk_nf = c1
            .create_volume(&CreateVolumeRequest {
                name: "raw-nonfua-restage".into(),
                capacity_range: Some(CapacityRange {
                    required_bytes: 64 * 1024,
                    limit_bytes: 0,
                }),
                volume_capabilities: vec![blk_cap.clone()],
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;
        let pub_nf1 = c1
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: v_blk_nf.volume_id.clone(),
                node_id: "node-1".into(),
                volume_capability: Some(blk_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap();
        let stage_nf = mounts_root.join("stage-nonfua");
        c1.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: v_blk_nf.volume_id.clone(),
            publish_context: pub_nf1.publish_context.clone(),
            staging_target_path: stage_nf.to_string_lossy().into_owned(),
            volume_capability: Some(blk_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        {
            let sock_nf = node1.nbd_socket_for_volume(&v_blk_nf.volume_id).unwrap();
            let mut nbd_nf = NbdClient::connect_unix(&sock_nf).await.unwrap();
            nbd_nf.go(&v_blk_nf.volume_id).await.unwrap();
            // Intentionally non-FUA write with NO flush before disconnect + NodeUnstageVolume!
            nbd_nf.write(0, b"NON-FUA-BUFFERED", false).await.unwrap();
            nbd_nf.disconnect().await.unwrap();
        }
        c1.node_unstage_volume(&NodeUnstageVolumeRequest {
            volume_id: v_blk_nf.volume_id.clone(),
            staging_target_path: stage_nf.to_string_lossy().into_owned(),
        })
        .await
        .unwrap();
        // Re-stage with same lease and verify the non-FUA buffered write persisted on unstage!
        c1.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: v_blk_nf.volume_id.clone(),
            publish_context: pub_nf1.publish_context.clone(),
            staging_target_path: stage_nf.to_string_lossy().into_owned(),
            volume_capability: Some(blk_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        {
            let sock_nf = node1.nbd_socket_for_volume(&v_blk_nf.volume_id).unwrap();
            let mut nbd_nf = NbdClient::connect_unix(&sock_nf).await.unwrap();
            nbd_nf.go(&v_blk_nf.volume_id).await.unwrap();
            assert_eq!(
                &nbd_nf.read(0, 16).await.unwrap(),
                b"NON-FUA-BUFFERED",
                "non-FUA buffered NBD write must flush cleanly on NodeUnstageVolume"
            );
            nbd_nf.disconnect().await.unwrap();
        }

        // Now expire lease and re-publish on node-1 with newer `fence_epoch` (2), then re-stage
        // directly over the existing staged entry (P1-6): the new NBD socket must stay live!
        clock_secs.fetch_add(10, Ordering::SeqCst);
        let pub_nf2 = c1
            .controller_publish_volume(&ControllerPublishVolumeRequest {
                volume_id: v_blk_nf.volume_id.clone(),
                node_id: "node-1".into(),
                volume_capability: Some(blk_cap.clone()),
                readonly: false,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(pub_nf2.publish_context["os.csi/fence_epoch"], "2");
        c1.node_stage_volume(&NodeStageVolumeRequest {
            volume_id: v_blk_nf.volume_id.clone(),
            publish_context: pub_nf2.publish_context.clone(),
            staging_target_path: stage_nf.to_string_lossy().into_owned(),
            volume_capability: Some(blk_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        {
            let sock_nf2 = node1.nbd_socket_for_volume(&v_blk_nf.volume_id).unwrap();
            assert!(
                sock_nf2.exists(),
                "re-staged NBD socket must not be unlinked by old stage teardown"
            );
            let mut nbd_nf2 = NbdClient::connect_unix(&sock_nf2).await.unwrap();
            nbd_nf2.go(&v_blk_nf.volume_id).await.unwrap();
            assert_eq!(&nbd_nf2.read(0, 16).await.unwrap(), b"NON-FUA-BUFFERED");
            nbd_nf2.write(512, b"RESTAGE-EPOCH-2!", true).await.unwrap();
            assert_eq!(&nbd_nf2.read(512, 16).await.unwrap(), b"RESTAGE-EPOCH-2!");
            nbd_nf2.disconnect().await.unwrap();
        }

        // ListVolumes + ListSnapshots over gRPC-h2c
        let vols = c1
            .list_volumes(&ListVolumesRequest::default())
            .await
            .unwrap();
        assert!(vols.entries.len() >= 5);
        let snaps = c1
            .list_snapshots(&ListSnapshotsRequest::default())
            .await
            .unwrap();
        assert_eq!(snaps.entries.len(), 2);

        srv1.shutdown().await;
        srv2.shutdown().await;
    });

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn catalog_reservation_survives_backing_failure_and_tenant_names_are_isolated() {
    let dir = unique_test_dir("catalog");
    let root = dir.join("store");
    std::fs::write(&root, b"blocks backing creation").unwrap();
    let cluster = Arc::new(MemoryClusterStore::new("default"));
    let make = |tenant: &str| {
        OsCsiController::new(
            cluster.clone(),
            CsiControllerConfig::new(tenant, csi_grant(tenant), root.clone()),
        )
    };
    let ctrl = make("u0");
    let request = CreateVolumeRequest {
        name: "disk".into(),
        volume_capabilities: vec![VolumeCapability::block(AccessMode::SingleNodeWriter)],
        capacity_range: Some(CapacityRange {
            required_bytes: 0,
            limit_bytes: 8193,
        }),
        ..Default::default()
    };
    assert!(ctrl.create_volume(request.clone()).await.is_err());
    let incompatible = CreateVolumeRequest {
        volume_capabilities: vec![VolumeCapability::mount(
            "cowfs",
            AccessMode::SingleNodeWriter,
        )],
        ..request.clone()
    };
    assert_eq!(
        ctrl.create_volume(incompatible).await.unwrap_err().code,
        CsiStatusCode::AlreadyExists
    );
    std::fs::remove_file(&root).unwrap();
    let vol = ctrl.create_volume(request.clone()).await.unwrap().volume;
    assert_eq!(vol.capacity_bytes, 8192);
    let other = make("u1")
        .create_volume(request.clone())
        .await
        .unwrap()
        .volume;
    assert_ne!(other.volume_id, vol.volume_id);
    let small = CreateVolumeRequest {
        capacity_range: Some(CapacityRange {
            required_bytes: 1,
            limit_bytes: 4096,
        }),
        ..request.clone()
    };
    assert_eq!(
        ctrl.create_volume(small).await.unwrap_err().code,
        CsiStatusCode::AlreadyExists
    );
    let clone = CreateVolumeRequest {
        volume_content_source: Some(VolumeContentSource::Volume {
            volume_id: "other".into(),
        }),
        ..request.clone()
    };
    assert_eq!(
        ctrl.create_volume(clone).await.unwrap_err().code,
        CsiStatusCode::AlreadyExists
    );
    std::fs::rename(&root, dir.join("saved")).unwrap();
    std::fs::write(&root, b"blocks backing cleanup").unwrap();
    let del = DeleteVolumeRequest {
        volume_id: vol.volume_id.clone(),
        ..Default::default()
    };
    assert!(ctrl.delete_volume(del.clone()).await.is_err());
    assert_eq!(
        ctrl.create_volume(request.clone()).await.unwrap_err().code,
        CsiStatusCode::Aborted
    );
    std::fs::remove_file(&root).unwrap();
    std::fs::rename(dir.join("saved"), &root).unwrap();
    ctrl.delete_volume(del.clone()).await.unwrap();
    ctrl.delete_volume(del).await.unwrap();
    assert!(
        ctrl.list_volumes(Default::default())
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    assert_eq!(
        make("u1")
            .list_volumes(Default::default())
            .await
            .unwrap()
            .entries
            .len(),
        1
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn catalog_lists_pin_revision_and_validate_continuations_past_512() {
    use os_cluster_state::fencing::encode_record;
    use os_cluster_state::{ClusterCall, ClusterStore, TxnOp};
    use os_csi::fencing::*;
    let dir = unique_test_dir("pages");
    let store = Arc::new(MemoryClusterStore::new("default"));
    let grant = csi_grant("u0");
    let ctrl = OsCsiController::new(
        store.clone(),
        CsiControllerConfig::new("u0", grant.clone(), dir.clone()),
    );
    for i in 0..514 {
        let id = format!("v-{i:04}");
        let v = CsiVolumeRecord {
            volume_id: id.clone(),
            name: id.clone(),
            name_hash: id.clone(),
            kind: CsiVolumeKind::Cowfs,
            capacity_bytes: 4096,
            block_size: 4096,
            source_snapshot_id: None,
            source_volume_id: None,
            encryption_mode: None,
            dek_wrap_path: None,
            created_at: 1,
            state: VolumeState::Ready,
            spec_hash: None,
            topology_node: None,
        };
        let s = CsiSnapshotRecord {
            state: VolumeState::Ready,
            snapshot_id: id.clone(),
            name: id.clone(),
            name_hash: id.clone(),
            source_volume_id: "s".into(),
            cowfs_snapshot_name: id.clone(),
            volume_kind: CsiVolumeKind::Cowfs,
            size_bytes: 4096,
            encryption_mode: None,
            dek_wrap_path: None,
            created_at: 1,
            block_size: None,
        };
        for (key, value_b64) in [
            (
                csi_volume_key("u0", &id).unwrap(),
                encode_record(&v).unwrap(),
            ),
            (
                csi_snapshot_key("u0", &id).unwrap(),
                encode_record(&s).unwrap(),
            ),
        ] {
            store
                .rpc(
                    &grant,
                    ClusterCall::Txn {
                        compare: vec![],
                        success: vec![TxnOp::Put {
                            key,
                            value_b64,
                            lease_id: 0,
                            prev_kv: false,
                        }],
                        failure: vec![],
                    },
                    1,
                )
                .await
                .unwrap();
        }
    }
    let page = ctrl
        .list_volumes(ListVolumesRequest {
            max_entries: 512,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(page.entries.len(), 512);
    let snaps = ctrl
        .list_snapshots(ListSnapshotsRequest {
            max_entries: 512,
            source_volume_id: "s".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(snaps.entries.len(), 512);
    for key in [
        csi_volume_key("u0", "v-0512").unwrap(),
        csi_snapshot_key("u0", "v-0512").unwrap(),
    ] {
        store
            .rpc(
                &grant,
                ClusterCall::Txn {
                    compare: vec![],
                    success: vec![TxnOp::DeleteRange {
                        key,
                        range_end: os_cluster_state::RangeEnd::Exact,
                        prev_kv: false,
                    }],
                    failure: vec![],
                },
                2,
            )
            .await
            .unwrap();
    }
    let tail = ctrl
        .list_volumes(ListVolumesRequest {
            starting_token: page.next_token,
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(tail.entries.len(), 2);
    assert_eq!(tail.entries[0].volume.volume_id, "v-0512");
    assert!(tail.next_token.is_empty());
    assert!(
        ctrl.list_snapshots(ListSnapshotsRequest {
            starting_token: snaps.next_token.clone(),
            ..Default::default()
        })
        .await
        .is_err()
    );
    let tail = ctrl
        .list_snapshots(ListSnapshotsRequest {
            starting_token: snaps.next_token,
            source_volume_id: "s".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(tail.entries.len(), 2);
    assert!(
        ctrl.list_volumes(ListVolumesRequest {
            starting_token: "123".into(),
            ..Default::default()
        })
        .await
        .is_err()
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn unpublish_validates_persisted_actor_before_touching_target_and_retains_failed_writeback() {
    use os_csi::fencing::{CsiVolumeKind, sha256_hex};
    use os_csi::node::{
        FenceStateFile, PublishedVolumeDescriptor, verify_live_publication, write_fence_state_file,
    };
    let root = unique_test_dir("unpublish");
    let target = root.join("target");
    std::fs::write(&target, b"untouched").unwrap();
    let state = root.join("node");
    let node = OsCsiNode::new(
        Arc::new(MemoryClusterStore::new("default")),
        CsiNodeConfig::new(
            "node",
            "u0",
            csi_grant("u0"),
            state.clone(),
            root.join("store"),
        ),
    );
    let hash = sha256_hex("vol");
    let fence_path = state.join("fences").join(format!("{}.json", &hash[..16]));
    let lock_path = state.join("locks").join(format!("{}.lock", &hash[..16]));
    std::fs::create_dir_all(lock_path.parent().unwrap()).unwrap();
    let guest = std::fs::File::create(&lock_path).unwrap();
    guest.lock().unwrap();
    let owner = std::fs::File::create(lock_path.with_extension("stage")).unwrap();
    owner.lock().unwrap();
    let d = PublishedVolumeDescriptor {
        state: os_csi::node::PublicationState::Published,
        mount_id: None,
        volume_id: "vol".into(),
        volume_kind: CsiVolumeKind::Cowfs,
        store_dir: root.join("store"),
        staging_target_path: root.join("stage"),
        target_path: target.clone(),
        readonly: false,
        fence_epoch: 2,
        lease_id: 3,
        node_id: "node".into(),
        block_size: 4096,
        capacity_bytes: 8192,
        stage_backend: "shim".into(),
        nbd_socket: None,
        fence_file: Some(fence_path.clone()),
        handoff_socket: None,
        lock_file: Some(lock_path),
        encryption_mode: None,
        public_unencrypted_ro: false,
        dek_wrap_path: None,
        keyring_path: None,
    };
    let desc_path = state
        .join("published")
        .join(format!("{}.json", sha256_hex(target.to_str().unwrap())));
    std::fs::write(&desc_path, serde_json::to_vec(&d).unwrap()).unwrap();
    let mut fence = FenceStateFile {
        volume_id: "vol".into(),
        fence_epoch: 2,
        lease_id: 3,
        node_id: "node".into(),
        fenced: false,
    };
    write_fence_state_file(&fence_path, &fence).unwrap();
    let del = |v: &str| NodeUnpublishVolumeRequest {
        volume_id: v.into(),
        target_path: target.display().to_string(),
    };
    assert!(node.node_unpublish_volume(del("other")).await.is_err());
    assert!(node.node_unpublish_volume(del("vol")).await.is_err());
    assert!(desc_path.exists());
    verify_live_publication(&state, &d).unwrap();
    drop(owner);
    assert!(verify_live_publication(&state, &d).is_err());
    drop(guest);
    assert!(node.node_unpublish_volume(del("vol")).await.is_err()); // actor absent after restart
    fence.fence_epoch += 1;
    write_fence_state_file(&fence_path, &fence).unwrap();
    assert!(node.node_unpublish_volume(del("vol")).await.is_err());
    assert!(desc_path.exists());
    fence.fence_epoch = d.fence_epoch;
    fence.fenced = true;
    write_fence_state_file(&fence_path, &fence).unwrap();
    node.node_unpublish_volume(del("vol")).await.unwrap();
    node.node_unpublish_volume(del("vol")).await.unwrap();
    assert!(!desc_path.exists());
    assert_eq!(std::fs::read(target).unwrap(), b"untouched");
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn private_shim_rpc_publishes_fenced_backing_without_a_host_projection() {
    use os_csi::node::verify_live_publication;
    let root = unique_test_dir("shim-rpc");
    let store = root.join("store");
    let state = root.join("state");
    let grant = csi_grant("u0");
    let cluster = Arc::new(MemoryClusterStore::new("default"));
    let key_bundle = write_test_key_bundle(&root);
    let mut ctrl_cfg = CsiControllerConfig::new("u0", grant.clone(), store.clone());
    ctrl_cfg.key_bundle_path = Some(key_bundle.clone());
    let ctrl = Arc::new(OsCsiController::new(cluster.clone(), ctrl_cfg));
    let mut cfg = CsiNodeConfig::new("node", "u0", grant, state.clone(), store);
    cfg.stage_mode = StageMode::HostSubvol;
    cfg.key_bundle_path = Some(key_bundle);
    let node = Arc::new(OsCsiNode::new(cluster, cfg));
    let router = CsiServiceRouter::new(ctrl.clone(), Some(ctrl.clone()), Some(node.clone()));
    let cap = VolumeCapability::mount("cowfs", AccessMode::MultiNodeReaderOnly);
    let vol = ctrl
        .create_volume(CreateVolumeRequest {
            name: "data".into(),
            volume_capabilities: vec![cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    let ctx = ctrl
        .controller_publish_volume(ControllerPublishVolumeRequest {
            volume_id: vol.volume_id.clone(),
            node_id: "node".into(),
            readonly: true,
            volume_capability: Some(cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap()
        .publish_context;
    let stage = root.join("stage");
    node.node_stage_volume(NodeStageVolumeRequest {
        volume_id: vol.volume_id.clone(),
        publish_context: ctx.clone(),
        staging_target_path: stage.display().to_string(),
        volume_capability: Some(cap.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    let target = root.join("guest-path");
    let req = NodePublishVolumeRequest {
        volume_id: vol.volume_id.clone(),
        publish_context: ctx,
        staging_target_path: stage.display().to_string(),
        target_path: target.display().to_string(),
        volume_capability: Some(cap),
        readonly: true,
        ..Default::default()
    };
    let wire = os_csi::proto::encode_node_publish_req(&req);
    assert_eq!(
        router
            .dispatch("/csi.v1.Node/NodePublishVolume", &wire)
            .await
            .unwrap_err()
            .code,
        CsiStatusCode::FailedPrecondition
    );
    router
        .dispatch("/os.csi.NativeNode/PublishForShim", &wire)
        .await
        .unwrap();
    assert!(!target.exists());
    let desc = load_published_descriptor(&state, &target).unwrap();
    assert!(desc.readonly);
    verify_live_publication(&state, &desc).unwrap();
    node.node_unpublish_volume(NodeUnpublishVolumeRequest {
        volume_id: vol.volume_id.clone(),
        target_path: req.target_path,
    })
    .await
    .unwrap();
    node.node_unstage_volume(NodeUnstageVolumeRequest {
        volume_id: vol.volume_id,
        staging_target_path: req.staging_target_path,
    })
    .await
    .unwrap();
    assert!(verify_live_publication(&state, &desc).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn publish_and_validate_require_ready_state_enforce_topology_and_align_block_caps() {
    use os_cluster_state::fencing::encode_record;
    use os_cluster_state::{ClusterCall, ClusterStore, TxnOp};
    use os_csi::controller::TOPOLOGY_KEY_NODE;
    use os_csi::fencing::{CsiVolumeKind, CsiVolumeRecord, VolumeState, csi_volume_key};

    let root = unique_test_dir("r2-controller");
    let store_dir = root.join("store");
    let grant = csi_grant("u0");
    let cluster = Arc::new(MemoryClusterStore::new("default"));
    let key_bundle = write_test_key_bundle(&root);
    let mut cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
    cfg.local_node_topology = Some("node-1".into());
    cfg.key_bundle_path = Some(key_bundle);
    let ctrl = OsCsiController::new(Arc::clone(&cluster), cfg);

    // 1. Plugin capabilities advertise VolumeAccessibilityConstraints when node-local.
    let caps = ctrl
        .get_plugin_capabilities(GetPluginCapabilitiesRequest {})
        .await
        .unwrap();
    assert!(
        caps.service_capabilities
            .contains(&PluginServiceCapability::VolumeAccessibilityConstraints)
    );

    // 2. Provisioned volume carries node-1 accessible_topology and rejects cross-node publish.
    let fs_cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);
    let vol = ctrl
        .create_volume(CreateVolumeRequest {
            name: "local-vol".into(),
            volume_capabilities: vec![fs_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    assert_eq!(vol.accessible_topology.len(), 1);
    assert_eq!(
        vol.accessible_topology[0]
            .segments
            .get(TOPOLOGY_KEY_NODE)
            .map(String::as_str),
        Some("node-1")
    );
    let wrong_node = ctrl
        .controller_publish_volume(ControllerPublishVolumeRequest {
            volume_id: vol.volume_id.clone(),
            node_id: "node-2".into(),
            volume_capability: Some(fs_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(wrong_node.code, CsiStatusCode::FailedPrecondition);

    // 3. ValidateVolumeCapabilities confirms Mount(cowfs) but refuses to confirm Block (CLOUD2-P2-12).
    let val_fs = ctrl
        .validate_volume_capabilities(ValidateVolumeCapabilitiesRequest {
            volume_id: vol.volume_id.clone(),
            volume_capabilities: vec![fs_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(val_fs.confirmed.is_some());

    let blk_cap = VolumeCapability::block(AccessMode::SingleNodeWriter);
    let blk_vol = ctrl
        .create_volume(CreateVolumeRequest {
            name: "blk-vol".into(),
            volume_capabilities: vec![blk_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    let val_blk = ctrl
        .validate_volume_capabilities(ValidateVolumeCapabilitiesRequest {
            volume_id: blk_vol.volume_id.clone(),
            volume_capabilities: vec![blk_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(val_blk.confirmed.is_none());

    // 4. Provisioning and Deleting volumes MUST be rejected by ControllerPublishVolume &
    //    ValidateVolumeCapabilities (CLOUD2-P1-21).
    for (id, st) in [
        ("vol-prov", VolumeState::Provisioning),
        ("vol-del", VolumeState::Deleting),
    ] {
        let rec = CsiVolumeRecord {
            state: st,
            spec_hash: None,
            topology_node: Some("node-1".into()),
            volume_id: id.into(),
            name: id.into(),
            name_hash: id.into(),
            kind: CsiVolumeKind::Cowfs,
            capacity_bytes: 4096,
            block_size: 4096,
            source_snapshot_id: None,
            source_volume_id: None,
            encryption_mode: None,
            dek_wrap_path: None,
            created_at: 1,
        };
        cluster
            .rpc(
                &grant,
                ClusterCall::Txn {
                    compare: vec![],
                    success: vec![TxnOp::Put {
                        key: csi_volume_key("u0", id).unwrap(),
                        value_b64: encode_record(&rec).unwrap(),
                        lease_id: 0,
                        prev_kv: false,
                    }],
                    failure: vec![],
                },
                1,
            )
            .await
            .unwrap();
        assert_eq!(
            ctrl.controller_publish_volume(ControllerPublishVolumeRequest {
                volume_id: id.into(),
                node_id: "node-1".into(),
                volume_capability: Some(fs_cap.clone()),
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code,
            CsiStatusCode::FailedPrecondition
        );
        assert_eq!(
            ctrl.validate_volume_capabilities(ValidateVolumeCapabilitiesRequest {
                volume_id: id.into(),
                volume_capabilities: vec![fs_cap.clone()],
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code,
            CsiStatusCode::FailedPrecondition
        );
    }

    // 5. Snapshot reservation survives backing failure, tenant-scoped IDs, DeleteSnapshot
    //    propagates backing failure until resolved (CLOUD2-P2-10).
    let snap_req = CreateSnapshotRequest {
        source_volume_id: vol.volume_id.clone(),
        name: "s1".into(),
        ..Default::default()
    };
    let saved_store = root.join("store-saved");
    std::fs::rename(&store_dir, &saved_store).unwrap();
    std::fs::write(&store_dir, b"block snap creation").unwrap();
    assert!(ctrl.create_snapshot(snap_req.clone()).await.is_err());
    // Pending Provisioning snapshot must not appear in ListSnapshots.
    assert!(
        ctrl.list_snapshots(ListSnapshotsRequest::default())
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    // Restoring backing dir allows idempotent retry to succeed!
    std::fs::remove_file(&store_dir).unwrap();
    std::fs::rename(&saved_store, &store_dir).unwrap();
    let snap = ctrl.create_snapshot(snap_req.clone()).await.unwrap().snapshot;
    assert!(snap.ready_to_use);

    // Block backing dir during DeleteSnapshot -> MUST fail (not silently drop catalog!).
    std::fs::rename(&store_dir, &saved_store).unwrap();
    std::fs::write(&store_dir, b"block snap delete").unwrap();
    let del_snap = DeleteSnapshotRequest {
        snapshot_id: snap.snapshot_id.clone(),
        ..Default::default()
    };
    assert!(ctrl.delete_snapshot(del_snap.clone()).await.is_err());
    assert_eq!(
        ctrl.create_snapshot(snap_req).await.unwrap_err().code,
        CsiStatusCode::Aborted
    );
    std::fs::remove_file(&store_dir).unwrap();
    std::fs::rename(&saved_store, &store_dir).unwrap();
    ctrl.delete_snapshot(del_snap.clone()).await.unwrap();
    ctrl.delete_snapshot(del_snap).await.unwrap();
    assert!(
        ctrl.list_snapshots(ListSnapshotsRequest::default())
            .await
            .unwrap()
            .entries
            .is_empty()
    );

    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn monotonic_deadline_fences_staged_writer_even_when_keepalive_rpc_stalls() {
    use os_cluster_state::{BoxFuture, ClusterCall, ClusterError, ClusterReply, ClusterStore, WatchBatch, WatchCursor};
    use std::sync::atomic::AtomicBool;

    struct StallingKeepaliveStore {
        inner: Arc<MemoryClusterStore>,
        stall_keepalive: Arc<AtomicBool>,
    }

    impl ClusterStore for StallingKeepaliveStore {
        fn rpc<'a>(
            &'a self,
            grant: &'a ClusterGrant,
            call: ClusterCall,
            now_secs: u64,
        ) -> BoxFuture<'a, Result<ClusterReply, ClusterError>> {
            let stall = self.stall_keepalive.load(Ordering::SeqCst);
            let is_ka = matches!(call, ClusterCall::LeaseKeepAlive { .. });
            Box::pin(async move {
                if stall && is_ka {
                    // Simulate hung network RPC during keepalive!
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
                self.inner.rpc(grant, call, now_secs).await
            })
        }

        fn poll_watch<'a>(
            &'a self,
            grant: &'a ClusterGrant,
            cursor: &'a mut WatchCursor,
            limit: u32,
            now_secs: u64,
        ) -> BoxFuture<'a, Result<WatchBatch, ClusterError>> {
            self.inner.poll_watch(grant, cursor, limit, now_secs)
        }
    }

    let root = unique_test_dir("monotonic-fence");
    let store_dir = root.join("store");
    let node_state = root.join("node");
    let grant = csi_grant("u0");
    let inner = Arc::new(MemoryClusterStore::new("default"));
    let stall_flag = Arc::new(AtomicBool::new(true));
    let cluster = Arc::new(StallingKeepaliveStore {
        inner: Arc::clone(&inner),
        stall_keepalive: Arc::clone(&stall_flag),
    });

    // 5s lease TTL, then advance clock 3s BEFORE NodeStageVolume so authoritative
    // remaining_ttl_secs is only 2s (proving node enforces remaining_ttl_secs instead of 5s
    // publish_context TTL, even while keepalive RPC is hung for 60s!).
    let clock_secs = Arc::new(AtomicU64::new(1_700_000_000));
    let clk_fn: os_csi::controller::ClockFn = {
        let c = Arc::clone(&clock_secs);
        Arc::new(move || c.load(Ordering::SeqCst))
    };
    let key_bundle = write_test_key_bundle(&root);
    let mut ctrl_cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
    ctrl_cfg.lease_ttl_secs = 5;
    ctrl_cfg.clock = Arc::clone(&clk_fn);
    ctrl_cfg.key_bundle_path = Some(key_bundle.clone());
    let ctrl = OsCsiController::new(Arc::clone(&cluster), ctrl_cfg);

    let mut node_cfg = CsiNodeConfig::new("node-1", "u0", grant, node_state, store_dir);
    node_cfg.stage_mode = StageMode::HostSubvol;
    node_cfg.clock = Arc::clone(&clk_fn);
    node_cfg.keepalive_interval_override = Some(Duration::from_millis(100));
    node_cfg.key_bundle_path = Some(key_bundle);
    let node = OsCsiNode::new(Arc::clone(&cluster), node_cfg);

    let fs_cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);
    let vol = ctrl
        .create_volume(CreateVolumeRequest {
            name: "stall-vol".into(),
            volume_capabilities: vec![fs_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    let pub_ctx = ctrl
        .controller_publish_volume(ControllerPublishVolumeRequest {
            volume_id: vol.volume_id.clone(),
            node_id: "node-1".into(),
            volume_capability: Some(fs_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap()
        .publish_context;
    // 3s elapse between ControllerPublishVolume and NodeStageVolume -> only 2s remain!
    clock_secs.fetch_add(3, Ordering::SeqCst);
    let stage = root.join("stage");
    node.node_stage_volume(NodeStageVolumeRequest {
        volume_id: vol.volume_id.clone(),
        publish_context: pub_ctx,
        staging_target_path: stage.display().to_string(),
        volume_capability: Some(fs_cap),
        ..Default::default()
    })
    .await
    .unwrap();

    // Immediately writable before deadline expires.
    node.write_staged_file(&vol.volume_id, "ok.txt", b"before", true)
        .await
        .unwrap();

    // Wait just past the 2s monotonic deadline while keepalive RPC is hung for 60s!
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert!(
        node.is_volume_fenced(&vol.volume_id),
        "independent monotonic expiry enforcer must trip fence even while keepalive RPC is hung"
    );
    let err = node
        .write_staged_file(&vol.volume_id, "late.txt", b"after", true)
        .await
        .unwrap_err();
    assert_eq!(err, Errno::ESTALE);

    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn release_publish_lease_returns_retryable_error_when_store_fails() {
    use os_cluster_state::{BoxFuture, ClusterCall, ClusterError, ClusterReply, ClusterStore, WatchBatch, WatchCursor};
    use std::sync::atomic::AtomicBool;

    struct FailingDeleteStore {
        inner: Arc<MemoryClusterStore>,
        fail_writes: Arc<AtomicBool>,
    }

    impl ClusterStore for FailingDeleteStore {
        fn rpc<'a>(
            &'a self,
            grant: &'a ClusterGrant,
            call: ClusterCall,
            now_secs: u64,
        ) -> BoxFuture<'a, Result<ClusterReply, ClusterError>> {
            let fail = self.fail_writes.load(Ordering::SeqCst);
            let is_mut = matches!(call, ClusterCall::Txn { .. } | ClusterCall::LeaseRevoke { .. });
            Box::pin(async move {
                if fail && is_mut {
                    return Err(ClusterError::because(Errno::EIO, "transient store outage"));
                }
                self.inner.rpc(grant, call, now_secs).await
            })
        }

        fn poll_watch<'a>(
            &'a self,
            grant: &'a ClusterGrant,
            cursor: &'a mut WatchCursor,
            limit: u32,
            now_secs: u64,
        ) -> BoxFuture<'a, Result<WatchBatch, ClusterError>> {
            self.inner.poll_watch(grant, cursor, limit, now_secs)
        }
    }

    let root = unique_test_dir("release-err");
    let store_dir = root.join("store");
    let grant = csi_grant("u0");
    let inner = Arc::new(MemoryClusterStore::new("default"));
    let fail_flag = Arc::new(AtomicBool::new(false));
    let cluster = Arc::new(FailingDeleteStore {
        inner: Arc::clone(&inner),
        fail_writes: Arc::clone(&fail_flag),
    });
    let key_bundle = write_test_key_bundle(&root);
    let mut ctrl_cfg = CsiControllerConfig::new("u0", grant, store_dir);
    ctrl_cfg.key_bundle_path = Some(key_bundle);
    let ctrl = OsCsiController::new(Arc::clone(&cluster), ctrl_cfg);
    let fs_cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);
    let vol = ctrl
        .create_volume(CreateVolumeRequest {
            name: "rel-vol".into(),
            volume_capabilities: vec![fs_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    ctrl.controller_publish_volume(ControllerPublishVolumeRequest {
        volume_id: vol.volume_id.clone(),
        node_id: "node-1".into(),
        volume_capability: Some(fs_cap),
        ..Default::default()
    })
    .await
    .unwrap();

    // Inject store outage during unpublish -> MUST fail retryably (NOT return OK!).
    fail_flag.store(true, Ordering::SeqCst);
    let err = ctrl
        .controller_unpublish_volume(ControllerUnpublishVolumeRequest {
            volume_id: vol.volume_id.clone(),
            node_id: "node-1".into(),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, CsiStatusCode::Unavailable);

    // Recover store -> retry succeeds cleanly.
    fail_flag.store(false, Ordering::SeqCst);
    ctrl.controller_unpublish_volume(ControllerUnpublishVolumeRequest {
        volume_id: vol.volume_id,
        node_id: "node-1".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn wave_e_csi_encryption_policy_fail_closed_and_authorized_stage() {
    let root = unique_test_dir("wave-e");
    let store_dir = root.join("store");
    std::fs::create_dir_all(&store_dir).unwrap();
    let cluster = Arc::new(MemoryClusterStore::new("default"));
    let grant = csi_grant("u0");
    let key_bundle = write_test_key_bundle(&root);
    let mut ctrl_cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
    ctrl_cfg.key_bundle_path = Some(key_bundle);
    let ctrl = Arc::new(OsCsiController::new(Arc::clone(&cluster), ctrl_cfg));
    let mut node_cfg = CsiNodeConfig::new(
        "node-e",
        "u0",
        grant.clone(),
        root.join("node"),
        store_dir.clone(),
    );
    node_cfg.stage_mode = StageMode::HostSubvol;
    let crypto_map = Arc::clone(&node_cfg.volume_crypto);
    let node = Arc::new(OsCsiNode::new(Arc::clone(&cluster), node_cfg));

    // 1. Controller refuses `public_unencrypted` mount flag on a writable volume capability!
    let bad_rw_pub = VolumeCapability {
        access_type: AccessType::Mount {
            fs_type: "cowfs".into(),
            mount_flags: vec!["rootflags=public_unencrypted".into()],
        },
        access_mode: AccessMode::SingleNodeWriter,
    };
    let err = ctrl
        .create_volume(CreateVolumeRequest {
            name: "bad-rw-pub".into(),
            volume_capabilities: vec![bad_rw_pub],
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, CsiStatusCode::PermissionDenied);

    // 2. Provision a CowFS volume, then reformat its head as Option 2 Encrypted (`COWE` v2).
    let fs_cap = VolumeCapability {
        access_type: AccessType::Mount {
            fs_type: "cowfs".into(),
            mount_flags: vec![],
        },
        access_mode: AccessMode::SingleNodeWriter,
    };
    let vol = ctrl
        .create_volume(CreateVolumeRequest {
            name: "enc-vol".into(),
            volume_capabilities: vec![fs_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;

    let lineage = cowtree::generate_lineage_id().unwrap();
    let dek = cowtree::VolumeDek::generate().unwrap();
    let mut kr = cowtree::LineageKeyring::new();
    kr.insert(lineage, 1, dek).unwrap();
    let enc_ctx = cowtree::VolumeCryptoContext::encrypted_rw(lineage, 1, Arc::new(kr)).unwrap();
    {
        let hs = os_cowfs::native_sqlite::NativeSqliteHeadStore::open(&store_dir).unwrap();
        let now = abi::fs::Timespec {
            sec: 1_700_000_000,
            nsec: 0,
        };
        let vid = cowtree::VolumeId(vol.volume_id.clone());
        let lease = vfs::now_or_never(cowtree::HeadStore::acquire_writer(
            &hs,
            &vid,
            cowtree::WriterMode::Exclusive,
        ))
        .unwrap()
        .unwrap();
        let (new_head, init_nodes) = os_cowfs::CowFs::<
            os_cowfs::native_sqlite::NativeSqliteHeadStore,
            os_cowfs::native_sqlite::NativePackStore,
        >::build_initial_volume_nodes_with_crypto(
            vid,
            0,
            0,
            0o755,
            now,
            None,
            Some(&enc_ctx),
        )
        .unwrap();
        vfs::now_or_never(cowtree::HeadStore::reformat_volume_with_lease(
            &hs,
            lease,
            &new_head,
            &init_nodes,
        ))
        .unwrap()
        .unwrap();
    }

    let pub_resp = ctrl
        .controller_publish_volume(ControllerPublishVolumeRequest {
            volume_id: vol.volume_id.clone(),
            node_id: "node-e".into(),
            volume_capability: Some(fs_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap();

    // 3. Staging Encrypted volume WITHOUT VolumeCryptoContext MUST fail closed (PermissionDenied)!
    let stage_path = root.join("stage-enc");
    let stage_err = node
        .node_stage_volume(NodeStageVolumeRequest {
            volume_id: vol.volume_id.clone(),
            publish_context: pub_resp.publish_context.clone(),
            staging_target_path: stage_path.to_str().unwrap().into(),
            volume_capability: Some(fs_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(stage_err.code, CsiStatusCode::PermissionDenied);

    // 4. Staging WITH valid VolumeCryptoContext succeeds cleanly!
    crypto_map
        .lock()
        .unwrap()
        .insert(vol.volume_id.clone(), enc_ctx);
    node.node_stage_volume(NodeStageVolumeRequest {
        volume_id: vol.volume_id.clone(),
        publish_context: pub_resp.publish_context.clone(),
        staging_target_path: stage_path.to_str().unwrap().into(),
        volume_capability: Some(fs_cap),
        ..Default::default()
    })
    .await
    .unwrap();

    // Publish via private shim RPC and confirm descriptor marks `encryption_mode = Some(Encrypted)`
    // and `!public_unencrypted_ro`.
    let target_path = root.join("target-enc");
    let pub_req = NodePublishVolumeRequest {
        volume_id: vol.volume_id.clone(),
        publish_context: pub_resp.publish_context,
        staging_target_path: stage_path.to_str().unwrap().into(),
        target_path: target_path.to_str().unwrap().into(),
        volume_capability: Some(VolumeCapability {
            access_type: AccessType::Mount {
                fs_type: "cowfs".into(),
                mount_flags: vec![],
            },
            access_mode: AccessMode::SingleNodeWriter,
        }),
        readonly: false,
        ..Default::default()
    };
    let router = CsiServiceRouter::new(ctrl.clone(), Some(ctrl.clone()), Some(node.clone()));
    let wire = os_csi::proto::encode_node_publish_req(&pub_req);
    router
        .dispatch("/os.csi.NativeNode/PublishForShim", &wire)
        .await
        .unwrap();
    let desc = os_csi::node::read_published_descriptor(&root.join("node"), &target_path)
        .unwrap()
        .expect("published descriptor exists");
    assert_eq!(
        desc.encryption_mode,
        Some(cowtree::VolumeEncryptionMode::Encrypted)
    );
    assert!(!desc.public_unencrypted_ro);

    node.node_unpublish_volume(NodeUnpublishVolumeRequest {
        volume_id: vol.volume_id.clone(),
        target_path: target_path.to_str().unwrap().into(),
    })
    .await
    .unwrap();
    node.node_unstage_volume(NodeUnstageVolumeRequest {
        volume_id: vol.volume_id.clone(),
        staging_target_path: stage_path.to_str().unwrap().into(),
    })
    .await
    .unwrap();
    ctrl.controller_unpublish_volume(ControllerUnpublishVolumeRequest {
        volume_id: vol.volume_id,
        node_id: "node-e".into(),
        ..Default::default()
    })
    .await
    .unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn b4_explicit_encrypted_mode_fails_closed_without_keys_and_rejects_plaintext_with_default_flags() {
    use os_cluster_state::fencing::encode_record;
    use os_cluster_state::{ClusterCall, ClusterStore, TxnOp};
    use os_csi::fencing::{CsiVolumeKind, CsiVolumeRecord, VolumeState, csi_volume_key, sha256_hex};

    let root = unique_test_dir("wave-e-b4");
    let store_dir = root.join("store");
    std::fs::create_dir_all(&store_dir).unwrap();
    let cluster = Arc::new(MemoryClusterStore::new("default"));
    let grant = csi_grant("u0");

    // 1. Controller WITHOUT key bundle MUST fail closed (PermissionDenied) on both omitted and
    //    explicit `os.csi/encryption_mode=encrypted` CowFS provisioning — NEVER silently format plaintext!
    let keyless_ctrl = Arc::new(OsCsiController::new(
        Arc::clone(&cluster),
        CsiControllerConfig::new("u0", grant.clone(), store_dir.clone()),
    ));
    let fs_cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);
    let mut enc_params = BTreeMap::new();
    enc_params.insert("os.csi/encryption_mode".into(), "encrypted".into());
    for (name, params) in [("default-enc", BTreeMap::new()), ("explicit-enc", enc_params.clone())] {
        let err = keyless_ctrl
            .create_volume(CreateVolumeRequest {
                name: name.into(),
                volume_capabilities: vec![fs_cap.clone()],
                parameters: params,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            CsiStatusCode::PermissionDenied,
            "keyless controller must fail closed for {name}"
        );
    }

    // 2. Controller WITH 0600 key bundle formats new CowFS volumes encrypted with persisted
    //    `VolumeEncryptionMeta` in SQLite and propagates `os.csi/encryption_mode=encrypted`.
    let key_bundle = write_test_key_bundle(&root);
    let mut ctrl_cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
    ctrl_cfg.key_bundle_path = Some(key_bundle.clone());
    let ctrl = Arc::new(OsCsiController::new(Arc::clone(&cluster), ctrl_cfg));
    let enc_vol = ctrl
        .create_volume(CreateVolumeRequest {
            name: "real-enc".into(),
            volume_capabilities: vec![fs_cap.clone()],
            parameters: enc_params,
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    assert_eq!(
        enc_vol.volume_context.get("os.csi/encryption_mode").map(String::as_str),
        Some("encrypted")
    );
    let wrap_path = enc_vol
        .volume_context
        .get("os.csi/dek_wrap_path")
        .expect("encrypted CSI volume exposes 0600 dek_wrap_path");
    assert_eq!(
        std::fs::metadata(wrap_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    {
        let hs = os_cowfs::native_sqlite::NativeSqliteHeadStore::open(&store_dir).unwrap();
        let head = vfs::now_or_never(cowtree::HeadStore::read_head(
            &hs,
            &cowtree::VolumeId(enc_vol.volume_id.clone()),
        ))
        .unwrap()
        .unwrap();
        assert_eq!(
            head.encryption.as_ref().map(|m| m.mode),
            Some(cowtree::VolumeEncryptionMode::Encrypted),
            "NativeSqliteHeadStore must return persisted Encrypted meta"
        );
    }

    // 3. Explicit `os.csi/encryption_mode=encrypted` on `NodeStageVolume` with DEFAULT global
    //    flags (`strict_encryption_policy == false`) MUST reject a plaintext unannotated SQLite
    //    volume (`encryption: None`) BEFORE staging or publishing!
    let plain_vid = "vol-legacy-plaintext";
    {
        let hs = os_cowfs::native_sqlite::NativeSqliteHeadStore::open(&store_dir).unwrap();
        let ps = os_cowfs::native_sqlite::NativePackStore::open(&store_dir).unwrap();
        vfs::now_or_never(os_cowfs::CowFs::format_volume(
            &hs,
            &ps,
            cowtree::VolumeId(plain_vid.into()),
            0,
            0,
            0o755,
            abi::fs::Timespec { sec: 100, nsec: 0 },
        ))
        .unwrap()
        .unwrap();
    }
    let plain_rec = CsiVolumeRecord {
        state: VolumeState::Ready,
        spec_hash: None,
        topology_node: None,
        volume_id: plain_vid.into(),
        name: "legacy-plain".into(),
        name_hash: sha256_hex("legacy-plain"),
        kind: CsiVolumeKind::Cowfs,
        capacity_bytes: 4 * 1024 * 1024,
        block_size: 4096,
        source_snapshot_id: None,
        source_volume_id: None,
        encryption_mode: None,
        dek_wrap_path: None,
        created_at: 100,
    };
    cluster
        .rpc(
            &grant,
            ClusterCall::Txn {
                compare: vec![],
                success: vec![TxnOp::Put {
                    key: csi_volume_key("u0", plain_vid).unwrap(),
                    value_b64: encode_record(&plain_rec).unwrap(),
                    lease_id: 0,
                    prev_kv: false,
                }],
                failure: vec![],
            },
            100,
        )
        .await
        .unwrap();
    let mut plain_pub_ctx = ctrl
        .controller_publish_volume(ControllerPublishVolumeRequest {
            volume_id: plain_vid.into(),
            node_id: "node-default".into(),
            volume_capability: Some(fs_cap.clone()),
            ..Default::default()
        })
        .await
        .unwrap()
        .publish_context;
    plain_pub_ctx.insert("os.csi/encryption_mode".into(), "encrypted".into());

    // Default node config: `strict_encryption_policy == false`!
    let mut node_cfg = CsiNodeConfig::new(
        "node-default",
        "u0",
        grant.clone(),
        root.join("node"),
        store_dir.clone(),
    );
    assert!(!node_cfg.strict_encryption_policy);
    node_cfg.stage_mode = StageMode::HostSubvol;
    node_cfg.key_bundle_path = Some(key_bundle);
    let node = Arc::new(OsCsiNode::new(Arc::clone(&cluster), node_cfg));
    let stage_plain = root.join("stage-plain");
    let err = node
        .node_stage_volume(NodeStageVolumeRequest {
            volume_id: plain_vid.into(),
            publish_context: plain_pub_ctx,
            staging_target_path: stage_plain.to_str().unwrap().into(),
            volume_capability: Some(fs_cap),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(
        err.code,
        CsiStatusCode::PermissionDenied,
        "explicit os.csi/encryption_mode=encrypted MUST reject plaintext even when strict_encryption_policy=false"
    );
    assert!(
        !stage_plain.exists(),
        "staging dir must not be created when encryption policy check rejects the volume"
    );

    // 4. Explicit `os.csi/encryption_mode=public_unencrypted` succeeds without key bundle,
    //    refuses RW publish, and persists `PublicUnencrypted` in SQLite.
    let mut pub_params = BTreeMap::new();
    pub_params.insert("os.csi/encryption_mode".into(), "public_unencrypted".into());
    let ro_cap = VolumeCapability {
        access_type: AccessType::Mount {
            fs_type: "cowfs".into(),
            mount_flags: vec!["public_unencrypted".into()],
        },
        access_mode: AccessMode::MultiNodeReaderOnly,
    };
    let pub_vol = keyless_ctrl
        .create_volume(CreateVolumeRequest {
            name: "pub-sysroot".into(),
            volume_capabilities: vec![ro_cap],
            parameters: pub_params,
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    assert_eq!(
        pub_vol.volume_context.get("os.csi/encryption_mode").map(String::as_str),
        Some("public_unencrypted")
    );
    let rw_pub_err = keyless_ctrl
        .controller_publish_volume(ControllerPublishVolumeRequest {
            volume_id: pub_vol.volume_id,
            node_id: "node-default".into(),
            volume_capability: Some(VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter)),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(rw_pub_err.code, CsiStatusCode::PermissionDenied);

    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn h5_encrypted_csi_clone_mints_fresh_lineage_and_dek_while_reading_inherited_files() {
    use cowtree::{HeadStore, VolumeId, WriterMode, inspect_outer_envelope_verified};
    use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
    use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode};
    use std::rc::Rc;
    use vfs::{Cred, Filesystem, OpenOptions, WriteAt};

    let root = unique_test_dir("wave-e-h5-clone");
    let store_dir = root.join("store");
    std::fs::create_dir_all(&store_dir).unwrap();
    let cluster = Arc::new(MemoryClusterStore::new("default"));
    let grant = csi_grant("u0");
    let key_bundle = write_test_key_bundle(&root);
    let mut ctrl_cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
    ctrl_cfg.key_bundle_path = Some(key_bundle.clone());
    let ctrl = Arc::new(OsCsiController::new(Arc::clone(&cluster), ctrl_cfg));
    let fs_cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);

    // 1. Provision encrypted parent volume and write an inherited file.
    let parent = ctrl
        .create_volume(CreateVolumeRequest {
            name: "enc-parent".into(),
            volume_capabilities: vec![fs_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    let parent_wrap = PathBuf::from(parent.volume_context.get("os.csi/dek_wrap_path").unwrap());
    let parent_ctx = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
        &key_bundle,
        &parent_wrap,
        None,
        false,
    )
    .unwrap();
    let (parent_lin, parent_ep) = parent_ctx.active_write.unwrap();
    let parent_dek_bytes = parent_ctx
        .keyring
        .as_ref()
        .unwrap()
        .get(&parent_lin, parent_ep)
        .unwrap()
        .as_bytes()
        .to_vec();

    let clock: os_cowfs::CowFsClock = Rc::new(|| abi::fs::Timespec { sec: 200, nsec: 0 });
    {
        let hs = Rc::new(NativeSqliteHeadStore::open(&store_dir).unwrap());
        let ps = Rc::new(NativePackStore::open(&store_dir).unwrap());
        let pfs = vfs::now_or_never(CowFs::open(
            hs,
            ps,
            VolumeId(parent.volume_id.clone()),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(Rc::clone(&clock)).with_crypto(parent_ctx.clone()),
        ))
        .unwrap()
        .unwrap();
        let mut wo = OpenOptions::new();
        wo.write(true).create(true);
        let (_, fh) = vfs::now_or_never(pfs.create(&Cred::root(), &pfs.root(), "inherited.txt", 0o600, &wo))
            .unwrap()
            .unwrap();
        vfs::now_or_never(pfs.write_at(&fh, b"secret-from-parent", WriteAt::Offset(0)))
            .unwrap()
            .unwrap();
        vfs::now_or_never(pfs.release(&fh)).unwrap().unwrap();
        vfs::now_or_never(pfs.commit_tx_group()).unwrap().unwrap();
        vfs::now_or_never(pfs.close_clean()).unwrap().unwrap();
    }

    // Also snapshot parent before cloning so we verify snapshot clone isolation too.
    let snap = ctrl
        .create_snapshot(CreateSnapshotRequest {
            source_volume_id: parent.volume_id.clone(),
            name: "parent-snap".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .snapshot;

    // 2. Clone from live volume AND clone from snapshot.
    for (clone_name, source) in [
        (
            "enc-child-vol",
            VolumeContentSource::Volume {
                volume_id: parent.volume_id.clone(),
            },
        ),
        (
            "enc-child-snap",
            VolumeContentSource::Snapshot {
                snapshot_id: snap.snapshot_id.clone(),
            },
        ),
    ] {
        let child = ctrl
            .create_volume(CreateVolumeRequest {
                name: clone_name.into(),
                volume_capabilities: vec![fs_cap.clone()],
                volume_content_source: Some(source),
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;
        assert_eq!(
            child.volume_context.get("os.csi/encryption_mode").map(String::as_str),
            Some("encrypted")
        );
        let child_wrap = PathBuf::from(child.volume_context.get("os.csi/dek_wrap_path").unwrap());
        assert_ne!(child_wrap, parent_wrap, "{clone_name} must have its own wrap file");
        assert_eq!(std::fs::metadata(&child_wrap).unwrap().permissions().mode() & 0o777, 0o600);

        let hs = Rc::new(NativeSqliteHeadStore::open(&store_dir).unwrap());
        let ps = Rc::new(NativePackStore::open(&store_dir).unwrap());
        let child_head = vfs::now_or_never(hs.read_head(&VolumeId(child.volume_id.clone())))
            .unwrap()
            .unwrap();
        let child_meta = child_head.encryption.as_ref().expect("child encryption meta");
        assert_eq!(child_meta.mode, cowtree::VolumeEncryptionMode::Encrypted);
        assert_ne!(child_meta.origin_lineage_id, parent_lin);
        assert_eq!(child_meta.ancestor_lineages, vec![parent_lin]);
        assert_eq!(child_meta.key_epoch, 2);
        assert_eq!(child_meta.min_write_epoch, 2);
        assert!(!child_meta.rekey_required, "{clone_name} must clear rekey_required");

        let child_ctx = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
            &key_bundle,
            &child_wrap,
            None,
            false,
        )
        .unwrap();
        assert_eq!(child_ctx.active_write, Some((child_meta.origin_lineage_id, 2)));
        let child_dek_bytes = child_ctx
            .keyring
            .as_ref()
            .unwrap()
            .get(&child_meta.origin_lineage_id, 2)
            .unwrap()
            .as_bytes()
            .to_vec();
        assert_ne!(child_dek_bytes, parent_dek_bytes, "{clone_name} must get a fresh DEK");

        // Open cloned child RW: inherited reads work immediately, and new writes use child lineage + DEK!
        let cfs = vfs::now_or_never(CowFs::open(
            Rc::clone(&hs),
            Rc::clone(&ps),
            VolumeId(child.volume_id.clone()),
            CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
            CowFsConfig::local_native(Rc::clone(&clock)).with_crypto(child_ctx.clone()),
        ))
        .unwrap()
        .unwrap();
        let mut ro = OpenOptions::new();
        ro.read(true);
        let inh_node = vfs::now_or_never(cfs.lookup(&Cred::root(), &cfs.root(), "inherited.txt"))
            .unwrap()
            .unwrap();
        let inh_fh = vfs::now_or_never(cfs.open(&Cred::root(), &inh_node.handle, &ro))
            .unwrap()
            .unwrap();
        let mut buf = vec![0u8; 64];
        let n = vfs::now_or_never(cfs.read_at(&inh_fh, &mut buf, 0)).unwrap().unwrap();
        assert_eq!(&buf[..n], b"secret-from-parent");
        vfs::now_or_never(cfs.release(&inh_fh)).unwrap().unwrap();

        let mut wo = OpenOptions::new();
        wo.write(true).create(true);
        let (_, cfh) = vfs::now_or_never(cfs.create(&Cred::root(), &cfs.root(), "child.txt", 0o600, &wo))
            .unwrap()
            .unwrap();
        vfs::now_or_never(cfs.write_at(&cfh, b"child-private-data", WriteAt::Offset(0)))
            .unwrap()
            .unwrap();
        vfs::now_or_never(cfs.release(&cfh)).unwrap().unwrap();
        let new_child_head = vfs::now_or_never(cfs.commit_tx_group()).unwrap().unwrap();
        let raw_child_root = vfs::now_or_never(hs.get_node(&new_child_head.root)).unwrap().unwrap();
        let env = inspect_outer_envelope_verified(&new_child_head.root, &raw_child_root).unwrap();
        assert_eq!(env.origin_lineage_id, child_meta.origin_lineage_id);
        assert_eq!(env.key_epoch, 2);
        // Parent's keyring MUST NOT contain the child's DEK or decrypt child's new root!
        assert!(
            parent_ctx
                .keyring
                .as_ref()
                .unwrap()
                .get(&child_meta.origin_lineage_id, 2)
                .is_none()
        );
        vfs::now_or_never(cfs.close_clean()).unwrap().unwrap();
    }

    // 3. Deleting parent cleans up parent's wrap without disturbing cloned child's wrap or readability.
    ctrl.delete_volume(DeleteVolumeRequest {
        volume_id: parent.volume_id.clone(),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(!parent_wrap.exists(), "parent wrap must be removed on DeleteVolume");
    let child_vols = ctrl
        .list_volumes(ListVolumesRequest::default())
        .await
        .unwrap()
        .entries;
    assert_eq!(child_vols.len(), 2);
    for entry in child_vols {
        let cw = PathBuf::from(entry.volume.volume_context.get("os.csi/dek_wrap_path").unwrap());
        assert!(cw.exists(), "child wrap {} must survive parent deletion", cw.display());
        let cctx = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(&key_bundle, &cw, None, true)
            .unwrap();
        let hs = Rc::new(NativeSqliteHeadStore::open(&store_dir).unwrap());
        let ps = Rc::new(NativePackStore::open(&store_dir).unwrap());
        let rfs = vfs::now_or_never(CowFs::open(
            hs,
            ps,
            VolumeId(entry.volume.volume_id),
            CowFsOpenMode::ReadOnly,
            CowFsConfig::local_native(Rc::clone(&clock)).with_crypto(cctx),
        ))
        .unwrap()
        .unwrap();
        let mut ro = OpenOptions::new();
        ro.read(true);
        for (fname, expected) in [
            ("inherited.txt", b"secret-from-parent".as_slice()),
            ("child.txt", b"child-private-data".as_slice()),
        ] {
            let node = vfs::now_or_never(rfs.lookup(&Cred::root(), &rfs.root(), fname))
                .unwrap()
                .unwrap();
            let fh = vfs::now_or_never(rfs.open(&Cred::root(), &node.handle, &ro))
                .unwrap()
                .unwrap();
            let mut buf = vec![0u8; 64];
            let n = vfs::now_or_never(rfs.read_at(&fh, &mut buf, 0)).unwrap().unwrap();
            assert_eq!(&buf[..n], expected);
            vfs::now_or_never(rfs.release(&fh)).unwrap().unwrap();
        }
        vfs::now_or_never(rfs.close_clean()).unwrap().unwrap();
    }

    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn new_high_2_csi_encrypted_wrap_crash_recovery_and_delete_recreate() {
    use cowtree::{ForkRequest, HeadStore, VolumeId};
    use os_cluster_state::fencing::encode_record;
    use os_cluster_state::{ClusterCall, ClusterStore, TxnOp};
    use os_cowfs::native_sqlite::NativeSqliteHeadStore;
    use os_csi::fencing::{
        CsiVolumeKind, CsiVolumeRecord, VolumeState, csi_volume_key, csi_volume_name_key,
        sha256_hex,
    };

    let root = unique_test_dir("wave-e-nh2");
    let store_dir = root.join("store");
    std::fs::create_dir_all(&store_dir).unwrap();
    let cluster = Arc::new(MemoryClusterStore::new("default"));
    let grant = csi_grant("u0");
    let key_bundle = write_test_key_bundle(&root);
    let mut ctrl_cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
    ctrl_cfg.key_bundle_path = Some(key_bundle.clone());
    let ctrl = Arc::new(OsCsiController::new(Arc::clone(&cluster), ctrl_cfg));
    let fs_cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);

    // 1. Crash-recovery retry: pre-populate deterministic wrap file with NO backing SQLite head
    //    (simulating crash right between `write_private_file_0600_exclusive` and `format_volume`).
    let vol_name = "crash-retry-vol";
    let expected_vid = format!("vol-{}", &sha256_hex(&format!("u0/{vol_name}"))[..32]);
    let wrap_dir = store_dir.join("key-wraps");
    std::fs::create_dir_all(&wrap_dir).unwrap();
    let orphan_wrap = wrap_dir.join(format!("{}.update.json", sha256_hex(&expected_vid)));
    std::fs::write(&orphan_wrap, b"orphaned-uncommitted-wrap").unwrap();
    std::fs::set_permissions(&orphan_wrap, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Also seed a `Provisioning` catalog reservation just like a real mid-CreateVolume crash.
    let prov_rec = CsiVolumeRecord {
        volume_id: expected_vid.clone(),
        name: vol_name.into(),
        name_hash: sha256_hex(vol_name),
        kind: CsiVolumeKind::Cowfs,
        capacity_bytes: os_csi::controller::DEFAULT_VOLUME_CAPACITY_BYTES,
        block_size: os_csi::controller::DEFAULT_BLOCK_SIZE,
        source_snapshot_id: None,
        source_volume_id: None,
        encryption_mode: Some(cowtree::VolumeEncryptionMode::Encrypted),
        dek_wrap_path: Some(orphan_wrap.to_string_lossy().into_owned()),
        created_at: 100,
        state: VolumeState::Provisioning,
        spec_hash: None,
        topology_node: None,
    };
    cluster
        .rpc(
            &grant,
            ClusterCall::Txn {
                compare: vec![],
                success: vec![
                    TxnOp::Put {
                        key: csi_volume_name_key("u0", &prov_rec.name_hash).unwrap(),
                        value_b64: encode_record(&expected_vid).unwrap(),
                        lease_id: 0,
                        prev_kv: false,
                    },
                    TxnOp::Put {
                        key: csi_volume_key("u0", &expected_vid).unwrap(),
                        value_b64: encode_record(&prov_rec).unwrap(),
                        lease_id: 0,
                        prev_kv: false,
                    },
                ],
                failure: vec![],
            },
            100,
        )
        .await
        .unwrap();

    let recovered = ctrl
        .create_volume(CreateVolumeRequest {
            name: vol_name.into(),
            volume_capabilities: vec![fs_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    assert_eq!(recovered.volume_id, expected_vid);
    let recovered_bytes = std::fs::read(&orphan_wrap).unwrap();
    assert_ne!(recovered_bytes, b"orphaned-uncommitted-wrap");
    let ctx1 = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
        &key_bundle,
        &orphan_wrap,
        None,
        false,
    )
    .unwrap();
    let (lin1, _) = ctx1.active_write.unwrap();

    // 2. Retry when backing head ALREADY exists (`Provisioning` lost catalog commit) MUST NOT
    //    overwrite the live volume's wrap file!
    cluster
        .rpc(
            &grant,
            ClusterCall::Txn {
                compare: vec![],
                success: vec![TxnOp::Put {
                    key: csi_volume_key("u0", &expected_vid).unwrap(),
                    value_b64: encode_record(&prov_rec).unwrap(),
                    lease_id: 0,
                    prev_kv: false,
                }],
                failure: vec![],
            },
            101,
        )
        .await
        .unwrap();
    let resumed = ctrl
        .create_volume(CreateVolumeRequest {
            name: vol_name.into(),
            volume_capabilities: vec![fs_cap.clone()],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    assert_eq!(resumed.volume_id, expected_vid);
    assert_eq!(
        std::fs::read(&orphan_wrap).unwrap(),
        recovered_bytes,
        "live volume wrap must NEVER be overwritten on retry"
    );

    // 3. Interrupted clone recovery: fork head exists with `rekey_required = true` and stale wrap.
    let clone_name = "crash-clone";
    let clone_vid = format!("vol-{}", &sha256_hex(&format!("u0/{clone_name}"))[..32]);
    let clone_wrap = wrap_dir.join(format!("{}.update.json", sha256_hex(&clone_vid)));
    {
        let hs = NativeSqliteHeadStore::open(&store_dir).unwrap();
        let src_head = vfs::now_or_never(hs.read_head(&VolumeId(expected_vid.clone())))
            .unwrap()
            .unwrap();
        let forked = vfs::now_or_never(hs.fork_volume(&ForkRequest {
            source_volume: VolumeId(expected_vid.clone()),
            source_snapshot: None,
            source_root: src_head.root,
            new_volume: VolumeId(clone_vid.clone()),
            ephemeral_if_unmodified: false,
            created_at: abi::fs::Timespec { sec: 102, nsec: 0 },
        }))
        .unwrap()
        .unwrap();
        assert!(forked.encryption.unwrap().rekey_required);
    }
    std::fs::write(&clone_wrap, b"partial-stale-clone-wrap").unwrap();
    let clone_prov = CsiVolumeRecord {
        volume_id: clone_vid.clone(),
        name: clone_name.into(),
        name_hash: sha256_hex(clone_name),
        kind: CsiVolumeKind::Cowfs,
        capacity_bytes: os_csi::controller::DEFAULT_VOLUME_CAPACITY_BYTES,
        block_size: os_csi::controller::DEFAULT_BLOCK_SIZE,
        source_snapshot_id: None,
        source_volume_id: Some(expected_vid.clone()),
        encryption_mode: Some(cowtree::VolumeEncryptionMode::Encrypted),
        dek_wrap_path: Some(clone_wrap.to_string_lossy().into_owned()),
        created_at: 102,
        state: VolumeState::Provisioning,
        spec_hash: None,
        topology_node: None,
    };
    cluster
        .rpc(
            &grant,
            ClusterCall::Txn {
                compare: vec![],
                success: vec![
                    TxnOp::Put {
                        key: csi_volume_name_key("u0", &clone_prov.name_hash).unwrap(),
                        value_b64: encode_record(&clone_vid).unwrap(),
                        lease_id: 0,
                        prev_kv: false,
                    },
                    TxnOp::Put {
                        key: csi_volume_key("u0", &clone_vid).unwrap(),
                        value_b64: encode_record(&clone_prov).unwrap(),
                        lease_id: 0,
                        prev_kv: false,
                    },
                ],
                failure: vec![],
            },
            102,
        )
        .await
        .unwrap();
    ctrl.create_volume(CreateVolumeRequest {
        name: clone_name.into(),
        volume_capabilities: vec![fs_cap.clone()],
        volume_content_source: Some(VolumeContentSource::Volume {
            volume_id: expected_vid.clone(),
        }),
        ..Default::default()
    })
    .await
    .unwrap();
    let clone_head = {
        let hs = NativeSqliteHeadStore::open(&store_dir).unwrap();
        vfs::now_or_never(hs.read_head(&VolumeId(clone_vid.clone())))
            .unwrap()
            .unwrap()
    };
    assert!(!clone_head.encryption.as_ref().unwrap().rekey_required);
    assert_eq!(clone_head.encryption.as_ref().unwrap().key_epoch, 2);

    // 4. DeleteVolume removes `.update.json`, allowing clean same-name recreation with fresh lineage!
    ctrl.delete_volume(DeleteVolumeRequest {
        volume_id: expected_vid.clone(),
        ..Default::default()
    })
    .await
    .unwrap();
    assert!(!orphan_wrap.exists(), "DeleteVolume must remove .update.json sidecar");

    let recreated = ctrl
        .create_volume(CreateVolumeRequest {
            name: vol_name.into(),
            volume_capabilities: vec![fs_cap],
            ..Default::default()
        })
        .await
        .unwrap()
        .volume;
    assert_eq!(recreated.volume_id, expected_vid);
    assert!(orphan_wrap.exists());
    let ctx2 = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
        &key_bundle,
        &orphan_wrap,
        None,
        false,
    )
    .unwrap();
    let (lin2, _) = ctx2.active_write.unwrap();
    assert_ne!(lin1, lin2, "same-name recreate must mint a fresh lineage + DEK");

    std::fs::remove_dir_all(root).unwrap();
}
