//! Conformance suite `KB-01`: pure-Rust `os-task-sdk` codec, guest path confinement,
//! `TaskSubmitter` (including Map-Reduce fan-out/fan-in), and `KubeletEngine` fencing/reclaim/cleanup
//! against `MemoryClusterStore`.
use abi::auth_v2::RemoteScope;
use os_cluster_state::NodeMetaRecord;
use os_cluster_state::fencing::FencedPublishFailure;
use os_cluster_state::memory::MemoryClusterStore;
use os_cluster_state::{BoxFuture, ClusterGrant, ClusterStore};
use os_task_sdk::agent::{
    ArtifactStager, AttemptExecutionReport, KubeletConfig, KubeletEngine, SandboxRunOutcome,
    SandboxRunRequest, SandboxRunner, StagedArtifact,
};
use os_task_sdk::client::TaskSubmitter;
use os_task_sdk::guest::TaskEnv;
use os_task_sdk::{MapReduceSpec, MapShardSpec, TaskSpec, matches_node};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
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
    match Pin::as_mut(&mut fut).poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("MemoryClusterStore future unexpectedly returned Pending"),
    }
}

#[derive(Clone)]
struct SharedMemStore(Arc<MemoryClusterStore>);

impl ClusterStore for SharedMemStore {
    fn rpc<'a>(
        &'a self,
        grant: &'a ClusterGrant,
        call: os_cluster_state::ClusterCall,
        now_secs: u64,
    ) -> BoxFuture<'a, Result<os_cluster_state::ClusterReply, os_cluster_state::ClusterError>> {
        self.0.rpc(grant, call, now_secs)
    }

    fn poll_watch<'a>(
        &'a self,
        grant: &'a ClusterGrant,
        cursor: &'a mut os_cluster_state::WatchCursor,
        limit: u32,
        now_secs: u64,
    ) -> BoxFuture<'a, Result<os_cluster_state::WatchBatch, os_cluster_state::ClusterError>> {
        self.0.poll_watch(grant, cursor, limit, now_secs)
    }
}

fn admin_grant() -> ClusterGrant {
    ClusterGrant {
        tenant: "u0".into(),
        owner: "admin".into(),
        admin: true,
        scope: RemoteScope::full(),
    }
}

fn node_grant(node_id: &str) -> ClusterGrant {
    ClusterGrant {
        tenant: "u0".into(),
        owner: format!("node:{node_id}"),
        admin: false,
        scope: RemoteScope::node_ceiling(node_id),
    }
}

#[derive(Default)]
struct MockRunner {
    fail_run: bool,
    cleaned: Mutex<Vec<(String, u64)>>,
}

impl SandboxRunner for MockRunner {
    fn run_attempt<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
    ) -> BoxFuture<'a, Result<SandboxRunOutcome, os_cluster_state::ClusterError>> {
        Box::pin(async move {
            if self.fail_run {
                return Err(os_cluster_state::ClusterError::new(abi::Errno::EIO));
            }
            Ok(SandboxRunOutcome {
                exit_code: 0,
                summary: Some(format!("ran {} on {}", req.workload_id, req.node_id)),
                output_handle: Some(format!(
                    "out-{}-{}",
                    req.workload_id, req.attempt_generation
                )),
            })
        })
    }

    fn cleanup_attempt<'a>(
        &'a self,
        workload_id: &'a str,
        attempt_generation: u64,
    ) -> BoxFuture<'a, ()> {
        let wid = workload_id.to_string();
        Box::pin(async move {
            self.cleaned.lock().unwrap().push((wid, attempt_generation));
        })
    }
}

#[derive(Default)]
struct MockStager {
    fail_stage: bool,
    fail_promotion: std::sync::atomic::AtomicBool,
    promoted: Mutex<Vec<String>>,
    cleaned_staged: Mutex<Vec<String>>,
}

impl ArtifactStager for MockStager {
    fn stage_output<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
        outcome: &'a SandboxRunOutcome,
    ) -> BoxFuture<'a, Result<Option<StagedArtifact>, os_cluster_state::ClusterError>> {
        Box::pin(async move {
            if self.fail_stage {
                return Err(os_cluster_state::ClusterError::new(abi::Errno::EIO));
            }
            let Some(_) = outcome.output_handle else {
                return Ok(None);
            };
            let digest = format!(
                "sha256:{:064x}",
                (req.attempt_generation << 8) + req.node_generation
            );
            Ok(Some(StagedArtifact {
                repo: req.spec.output_repo.clone(),
                staging_tag: format!(
                    "staging-{}-{}-{}",
                    req.workload_id, req.attempt_generation, req.node_generation
                ),
                manifest_digest: digest.clone(),
                media_type: os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                output_ref: format!("oci:{}@{digest}", req.spec.output_repo),
            }))
        })
    }

    fn promote_staged<'a>(
        &'a self,
        _req: &'a SandboxRunRequest,
        staged: &'a StagedArtifact,
    ) -> BoxFuture<'a, Result<String, os_cluster_state::ClusterError>> {
        let out_ref = staged.output_ref.clone();
        Box::pin(async move {
            if self
                .fail_promotion
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(os_cluster_state::ClusterError::new(abi::Errno::EIO));
            }
            self.promoted.lock().unwrap().push(out_ref.clone());
            Ok(out_ref)
        })
    }

    fn cleanup_staged<'a>(
        &'a self,
        _req: &'a SandboxRunRequest,
        staged: &'a StagedArtifact,
    ) -> BoxFuture<'a, ()> {
        let tag = staged.staging_tag.clone();
        Box::pin(async move {
            self.cleaned_staged.lock().unwrap().push(tag);
        })
    }
}

#[test]
fn kb01_task_spec_codec_and_guest_confinement() {
    let mut env = BTreeMap::new();
    env.insert("FOO".into(), "bar".into());
    let mut extra_inputs = BTreeMap::new();
    extra_inputs.insert("shard-0".into(), "oci:tasks/out@sha256:aa".into());
    let spec = TaskSpec {
        workload_id: "wl-codec-1".into(),
        image_ref: "oci:tasks/app@sha256:00".into(),
        entrypoint: "/usr/bin/task.wasm".into(),
        args: vec!["--mode".into(), "fast".into()],
        env,
        input_snapshot_ref: Some("oci:tasks/in@sha256:11".into()),
        extra_inputs,
        output_repo: "tasks/results".into(),
        timeout_secs: 60,
        memory_max_bytes: 32 * 1024 * 1024,
        pids_max: 8,
        cpu_max: Some("50000 100000".into()),
        cpu_weight: Some(250),
        io_max: vec!["254:0 rbps=1048576 wbps=524288 riops=100 wiops=50".into()],
        required_host: Some("os-native".into()),
        required_node: None,
        required_caps: vec!["wasix".into()],
        user_labels: BTreeMap::from([("team".into(), "core".into())]),
    };
    let wl = spec.to_workload_record(1000).unwrap();
    let decoded = TaskSpec::from_workload_record(&wl).unwrap();
    assert_eq!(decoded, spec);

    let meta_native = NodeMetaRecord {
        node_id: "node-a".into(),
        host_kind: "os-native".into(),
        labels: BTreeMap::new(),
        capabilities: vec!["wasix".into()],
        capacity: os_cluster_state::NodeCapacity::default(),
        region: None,
        zone: None,
        taints: Vec::new(),
        enrolled_at: 1000,
    };
    let meta_browser = NodeMetaRecord {
        host_kind: "browser".into(),
        ..meta_native.clone()
    };
    assert!(matches_node(&spec, &meta_native));
    assert!(!matches_node(&spec, &meta_browser));

    // Guest confinement rejects `..`, absolute paths, and NUL.
    let tmp = std::env::temp_dir().join(format!("os-task-sdk-kb01-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let in_dir = tmp.join("input");
    let out_dir = tmp.join("output");
    std::fs::create_dir_all(&in_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(in_dir.join("data.json"), br#"{"x":42}"#).unwrap();

    let guest_env = TaskEnv::with_dirs(&in_dir, &out_dir);
    let parsed: serde_json::Value = guest_env.read_input_json("data.json").unwrap();
    assert_eq!(parsed["x"], 42);
    assert_eq!(guest_env.list_inputs("").unwrap(), vec!["data.json"]);
    guest_env
        .write_output_json("nested/res.json", &serde_json::json!({"ok": true}))
        .unwrap();
    guest_env.write_summary("done").unwrap();
    assert!(guest_env.read_input_bytes("../etc/shadow").is_err());
    assert!(guest_env.read_input_bytes("/etc/shadow").is_err());
    assert!(guest_env.write_output_bytes("../escape", b"x").is_err());
    assert!(guest_env.write_output_bytes("/tmp/escape", b"x").is_err());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn kb01_kubelet_engine_failover_reclaim_stale_cleanup_and_map_reduce() {
    let mem = Arc::new(MemoryClusterStore::new("default"));
    let shared = SharedMemStore(Arc::clone(&mem));
    let clock_val = Arc::new(std::sync::atomic::AtomicU64::new(1000));
    let clock = {
        let c = Arc::clone(&clock_val);
        Arc::new(move || c.load(std::sync::atomic::Ordering::SeqCst))
    };
    let submitter = TaskSubmitter::new(shared.clone(), admin_grant(), clock);

    let mut engine_a = KubeletEngine::new(
        shared.clone(),
        node_grant("node-a"),
        KubeletConfig {
            node_id: "node-a".into(),
            host_kind: "os-native".into(),
            instance_id: "inst-a".into(),
            labels: BTreeMap::new(),
            capabilities: vec!["wasix".into()],
            capacity: Default::default(),
            region: None,
            zone: None,
            taints: Vec::new(),
            lease_ttl_secs: 10,
        },
    )
    .unwrap();
    let mut engine_b = KubeletEngine::new(
        shared.clone(),
        node_grant("node-b"),
        KubeletConfig {
            node_id: "node-b".into(),
            host_kind: "browser".into(),
            instance_id: "inst-b".into(),
            labels: BTreeMap::new(),
            capabilities: vec!["wasix".into()],
            capacity: Default::default(),
            region: None,
            zone: None,
            taints: Vec::new(),
            lease_ttl_secs: 60,
        },
    )
    .unwrap();

    let lease_a = block_on(engine_a.register(1000, 1000)).unwrap();
    assert_eq!(lease_a.node_generation, 1);
    let lease_b = block_on(engine_b.register(1000, 1000)).unwrap();
    assert_eq!(lease_b.node_generation, 1);

    // 1. Failover test: Node A claims attempt 1, pauses until its lease expires, Node B reclaims
    //    attempt 2 and publishes, then stale Node A tries to publish and gets NodeFenced + cleanup!
    let failover_spec = TaskSpec {
        workload_id: "wl-failover".into(),
        image_ref: "oci:tasks/work@sha256:00".into(),
        entrypoint: "/usr/bin/work.wasm".into(),
        args: vec![],
        env: BTreeMap::new(),
        input_snapshot_ref: None,
        extra_inputs: BTreeMap::new(),
        output_repo: "tasks/out".into(),
        timeout_secs: 60,
        memory_max_bytes: 32 * 1024 * 1024,
        pids_max: 8,
        cpu_max: None,
        cpu_weight: None,
        io_max: vec![],
        required_host: None,
        required_node: None,
        required_caps: vec!["wasix".into()],
        user_labels: BTreeMap::new(),
    };
    block_on(submitter.submit_task(&failover_spec)).unwrap();

    let claimed_a = block_on(engine_a.try_claim_next(1001, 2000))
        .unwrap()
        .expect("node-a claims attempt 1");
    assert_eq!(claimed_a.attempt.attempt_generation, 1);

    // While Node A's lease is live, Node B cannot reclaim!
    assert!(
        block_on(engine_b.try_claim_next(1005, 6000))
            .unwrap()
            .is_none()
    );

    // Node A's lease expires at t=1011; Node B reclaims attempt 2 and publishes cleanly!
    assert_eq!(mem.expire_due_leases(1011), 1);
    let runner_b = MockRunner::default();
    let stager_b = MockStager::default();
    let rep_b = block_on(engine_b.poll_and_execute_one(&runner_b, &stager_b, 1012, 13_000))
        .unwrap()
        .expect("node-b reclaims and runs attempt 2");
    assert!(matches!(
        rep_b,
        AttemptExecutionReport::Published {
            attempt_generation: 2,
            ..
        }
    ));
    assert_eq!(stager_b.promoted.lock().unwrap().len(), 1);

    // Stale Node A (pretending its monotonic clock was paused during SIGSTOP) tries to commit
    // attempt 1 -> rejected as AlreadyPublished (EEXIST) or NodeFenced (ESTALE) & cleans staged artifact!
    let runner_a = MockRunner::default();
    let stager_a = MockStager::default();
    let rep_a =
        block_on(engine_a.execute_claimed(claimed_a, &runner_a, &stager_a, 1013, 2500)).unwrap();
    assert!(matches!(
        rep_a,
        AttemptExecutionReport::Rejected {
            failure: FencedPublishFailure::AlreadyPublished | FencedPublishFailure::NodeFenced,
            ..
        }
    ));
    assert_eq!(stager_a.cleaned_staged.lock().unwrap().len(), 1);
    assert_eq!(runner_a.cleaned.lock().unwrap().len(), 1);

    // Re-registering Node A rotates node_generation monotonically to 2!
    let lease_a2 = block_on(engine_a.register(1015, 16_000)).unwrap();
    assert_eq!(lease_a2.node_generation, 2);

    // 2. End-to-end 2-shard Map-Reduce split across Node A (os-native) and Node B (browser)!
    let mr = MapReduceSpec {
        job_id: "mr-1".into(),
        map_image_ref: "oci:tasks/mr@sha256:01".into(),
        map_entrypoint: "/usr/bin/map.wasm".into(),
        reduce_image_ref: "oci:tasks/mr@sha256:01".into(),
        reduce_entrypoint: "/usr/bin/reduce.wasm".into(),
        shards: vec![
            MapShardSpec {
                input_snapshot_ref: Some("oci:tasks/in@sha256:aa".into()),
                args: vec!["0".into()],
                env: BTreeMap::new(),
                required_host: Some("os-native".into()),
                required_node: None,
            },
            MapShardSpec {
                input_snapshot_ref: Some("oci:tasks/in@sha256:bb".into()),
                args: vec!["1".into()],
                env: BTreeMap::new(),
                required_host: Some("browser".into()),
                required_node: None,
            },
        ],
        reduce_args: vec![],
        reduce_env: BTreeMap::new(),
        reduce_required_host: Some("os-native".into()),
        reduce_required_node: None,
        output_repo: "tasks/mr-out".into(),
        timeout_secs: 60,
        memory_max_bytes: 32 * 1024 * 1024,
        pids_max: 8,
        cpu_max: None,
        cpu_weight: None,
        io_max: vec![],
    };

    // Drive submitter + both engines interleaved via deterministic single-threaded poll step!
    let engines = Arc::new(Mutex::new(Some((engine_a, engine_b))));
    let runner_mr = Arc::new(MockRunner::default());
    let stager_mr = Arc::new(MockStager::default());
    let mr_res = block_on(submitter.submit_map_reduce(
        &mr,
        || {
            let engs = Arc::clone(&engines);
            let r = Arc::clone(&runner_mr);
            let s = Arc::clone(&stager_mr);
            Box::pin(async move {
                let (mut ea, mut eb) = engs.lock().unwrap().take().unwrap();
                let _ = ea.poll_and_execute_one(&*r, &*s, 1016, 17_000).await;
                let _ = eb.poll_and_execute_one(&*r, &*s, 1016, 17_000).await;
                *engs.lock().unwrap() = Some((ea, eb));
            })
        },
        16,
    ))
    .unwrap();

    assert_eq!(mr_res.map_results.len(), 2);
    assert_eq!(mr_res.map_results[0].node_id(), "node-a");
    assert_eq!(mr_res.map_results[1].node_id(), "node-b");
    assert_eq!(mr_res.reduce_result.node_id(), "node-a");
    assert!(mr_res.reduce_result.succeeded());
    assert!(mr_res.reduce_result.output_ref().is_some());
}

#[test]
fn kb01_live_post_execution_self_fence_aborts_before_staging() {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    let store = SharedMemStore(Arc::new(MemoryClusterStore::new("default")));
    let submitter = TaskSubmitter::new(store.clone(), admin_grant(), Arc::new(|| 2001));
    let mut engine = KubeletEngine::new(
        store.clone(),
        node_grant("node-slow"),
        KubeletConfig {
            node_id: "node-slow".into(),
            host_kind: "os-native".into(),
            instance_id: "inst-slow".into(),
            labels: BTreeMap::new(),
            capabilities: vec!["wasix".into()],
            capacity: Default::default(),
            region: None,
            zone: None,
            taints: Vec::new(),
            lease_ttl_secs: 6,
        },
    )
    .unwrap();
    let lease = block_on(engine.register(2000, 1000)).unwrap();

    let spec = TaskSpec {
        workload_id: "wl-fence-live".into(),
        image_ref: "oci:tasks/demo@sha256:aa".into(),
        entrypoint: "/usr/bin/app.wasm".into(),
        args: vec![],
        env: BTreeMap::new(),
        input_snapshot_ref: None,
        extra_inputs: BTreeMap::new(),
        output_repo: "tasks/out".into(),
        timeout_secs: 60,
        memory_max_bytes: 32 * 1024 * 1024,
        pids_max: 8,
        cpu_max: None,
        cpu_weight: None,
        io_max: vec![],
        required_host: None,
        required_node: Some("node-slow".into()),
        required_caps: vec![],
        user_labels: BTreeMap::new(),
    };
    block_on(submitter.submit_task(&spec)).unwrap();

    // Runner advances the live monotonic clock past self_fence_deadline_ms during execution!
    struct AdvancingClockRunner {
        mono: Arc<AtomicU64>,
        advance_to: u64,
        cleaned: Mutex<Vec<(String, u64)>>,
    }
    impl SandboxRunner for AdvancingClockRunner {
        fn run_attempt<'a>(
            &'a self,
            _req: &'a SandboxRunRequest,
        ) -> BoxFuture<'a, Result<SandboxRunOutcome, os_cluster_state::ClusterError>> {
            Box::pin(async move {
                self.mono.store(self.advance_to, Ordering::SeqCst);
                Ok(SandboxRunOutcome {
                    exit_code: 0,
                    summary: Some("should-never-stage".into()),
                    output_handle: Some("out-stale".into()),
                })
            })
        }
        fn cleanup_attempt<'a>(
            &'a self,
            workload_id: &'a str,
            attempt_generation: u64,
        ) -> BoxFuture<'a, ()> {
            let wid = workload_id.to_string();
            Box::pin(async move {
                self.cleaned.lock().unwrap().push((wid, attempt_generation));
            })
        }
    }

    #[derive(Default)]
    struct CountingStager {
        stage_calls: AtomicUsize,
    }
    impl ArtifactStager for CountingStager {
        fn stage_output<'a>(
            &'a self,
            _req: &'a SandboxRunRequest,
            _outcome: &'a SandboxRunOutcome,
        ) -> BoxFuture<'a, Result<Option<StagedArtifact>, os_cluster_state::ClusterError>> {
            self.stage_calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(None) })
        }
        fn promote_staged<'a>(
            &'a self,
            _req: &'a SandboxRunRequest,
            staged: &'a StagedArtifact,
        ) -> BoxFuture<'a, Result<String, os_cluster_state::ClusterError>> {
            let r = staged.output_ref.clone();
            Box::pin(async move { Ok(r) })
        }
        fn cleanup_staged<'a>(
            &'a self,
            _req: &'a SandboxRunRequest,
            _staged: &'a StagedArtifact,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    let mono = Arc::new(AtomicU64::new(1500));
    let runner = AdvancingClockRunner {
        mono: Arc::clone(&mono),
        advance_to: lease.self_fence_deadline_ms + 500,
        cleaned: Mutex::new(Vec::new()),
    };
    let stager = CountingStager::default();
    let report = block_on(engine.poll_and_execute_one_live(
        &runner,
        &stager,
        || 2002,
        || mono.load(Ordering::SeqCst),
        || Some(lease.self_fence_deadline_ms),
    ))
    .unwrap();
    assert_eq!(
        report,
        Some(AttemptExecutionReport::AbortedBeforePublish {
            workload_id: "wl-fence-live".into(),
            attempt_generation: 1,
            errno: abi::Errno::ESTALE,
        })
    );
    assert_eq!(
        stager.stage_calls.load(Ordering::SeqCst),
        0,
        "self-fenced node must abort BEFORE staging any OCI artifact"
    );
    assert_eq!(
        *runner.cleaned.lock().unwrap(),
        vec![("wl-fence-live".to_string(), 1)]
    );
}

#[derive(Clone)]
struct LostPublishReply {
    inner: SharedMemStore,
    commit: bool,
}

impl ClusterStore for LostPublishReply {
    fn rpc<'a>(
        &'a self,
        grant: &'a ClusterGrant,
        call: os_cluster_state::ClusterCall,
        now: u64,
    ) -> BoxFuture<'a, Result<os_cluster_state::ClusterReply, os_cluster_state::ClusterError>> {
        use os_cluster_state::{ClusterCall, ClusterError, TxnOp};
        Box::pin(async move {
            let publish = matches!(&call, ClusterCall::Txn { success, .. } if success.iter().any(
                |op| matches!(op, TxnOp::Put { key, .. } if key.starts_with("/t/u0/results/"))));
            if publish {
                if self.commit {
                    self.inner.rpc(grant, call, now).await?;
                }
                return Err(ClusterError::new(abi::Errno::EIO));
            }
            self.inner.rpc(grant, call, now).await
        })
    }
    fn poll_watch<'a>(
        &'a self,
        grant: &'a ClusterGrant,
        cursor: &'a mut os_cluster_state::WatchCursor,
        limit: u32,
        now: u64,
    ) -> BoxFuture<'a, Result<os_cluster_state::WatchBatch, os_cluster_state::ClusterError>> {
        self.inner.poll_watch(grant, cursor, limit, now)
    }
}

fn exercise_lost_reply(commit: bool, fail_promotion: bool, referenced: bool) {
    use os_cluster_state::{ClusterCall, ClusterReply, RangeEnd};
    let inner = SharedMemStore(Arc::new(MemoryClusterStore::new("test")));
    let store = LostPublishReply {
        inner: inner.clone(),
        commit,
    };
    let config = KubeletConfig {
        node_id: "node-a".into(),
        instance_id: "i".into(),
        host_kind: "os-native".into(),
        labels: BTreeMap::new(),
        capabilities: vec![],
        capacity: Default::default(),
        region: None,
        zone: None,
        taints: Vec::new(),
        lease_ttl_secs: 60,
    };
    let spec: TaskSpec = serde_json::from_value(serde_json::json!({
        "workload_id":"ambiguous", "image_ref":"oci:tasks/work@sha256:00",
        "entrypoint":"/usr/bin/work.wasm", "output_repo":"tasks/out"
    }))
    .unwrap();
    let submitter = TaskSubmitter::new(inner.clone(), admin_grant(), Arc::new(|| 100));
    let runner = MockRunner::default();
    let stager = MockStager::default();
    stager
        .fail_promotion
        .store(fail_promotion, std::sync::atomic::Ordering::SeqCst);
    let mut engine =
        KubeletEngine::new(store.clone(), node_grant("node-a"), config.clone()).unwrap();
    block_on(engine.register(100, 1000)).unwrap();
    block_on(submitter.submit_task(&spec)).unwrap();
    if referenced {
        let prior = os_cluster_state::ResultRecord {
            workload_id: "prior".into(),
            attempt_generation: 1,
            node_id: "node-a".into(),
            node_generation: 1,
            exit_code: 0,
            output_ref: Some(format!("oci:tasks/out@sha256:{:064x}", 257)),
            summary: None,
            published_at: 100,
        };
        let value = os_cluster_state::fencing::encode_record(&prior).unwrap();
        block_on(inner.rpc(
            &admin_grant(),
            ClusterCall::Txn {
                compare: vec![],
                success: vec![os_cluster_state::TxnOp::Put {
                    key: "/t/u0/results/prior".into(),
                    value_b64: value,
                    lease_id: 0,
                    prev_kv: false,
                }],
                failure: vec![],
            },
            100,
        ))
        .unwrap();
    }
    let result = block_on(engine.poll_and_execute_one(&runner, &stager, 101, 2000));
    let count = |prefix: &str| match block_on(inner.rpc(
        &admin_grant(),
        ClusterCall::Range {
            key: prefix.into(),
            range_end: RangeEnd::Prefix,
            keys_only: true,
            count_only: false,
            revision: 0,
            limit: None,
        },
        101,
    ))
    .unwrap()
    {
        ClusterReply::Range { kvs, .. } => kvs.len(),
        _ => panic!(),
    };
    assert_eq!(runner.cleaned.lock().unwrap().len(), 1);
    assert_eq!(result.is_ok(), commit && !fail_promotion);
    assert_eq!(
        count("/t/u0/results/"),
        usize::from(commit) + usize::from(referenced)
    );
    assert_eq!(
        stager.cleaned_staged.lock().unwrap().len(),
        usize::from(!commit && !referenced)
    );
    assert_eq!(
        count("/t/u0/outbox/promotions/"),
        usize::from(commit && fail_promotion)
    );
    drop(engine);
    if fail_promotion {
        let mut restarted = KubeletEngine::new(store, node_grant("node-a"), config).unwrap();
        block_on(restarted.register(102, 3000)).unwrap();
        assert!(
            block_on(restarted.poll_and_execute_one(&runner, &stager, 103, 4000))
                .unwrap()
                .is_none()
        );
        assert_eq!(count("/t/u0/outbox/promotions/"), 0);
    }
    assert_eq!(stager.promoted.lock().unwrap().len(), usize::from(commit));
}

#[test]
fn ambiguous_publish_committed_preserves_artifact() {
    exercise_lost_reply(true, false, false);
}

#[test]
fn ambiguous_publish_uncommitted_cleans_only_after_reconciliation() {
    exercise_lost_reply(false, false, false);
}

#[test]
fn durable_pending_promotion_retries_after_restart() {
    exercise_lost_reply(true, true, false);
}

#[test]
fn workload_and_node_scans_reach_past_first_page() {
    use os_cluster_state::fencing::{encode_record, node_key, workload_key};
    use os_cluster_state::{ClusterCall, NodeRecord, TxnOp};
    let store = SharedMemStore(Arc::new(MemoryClusterStore::new("default")));
    let submitter = TaskSubmitter::new(store.clone(), admin_grant(), Arc::new(|| 100));
    let mut engine = KubeletEngine::new(
        store.clone(),
        node_grant("z"),
        KubeletConfig {
            node_id: "z".into(),
            instance_id: "i".into(),
            host_kind: "os-native".into(),
            labels: BTreeMap::new(),
            capabilities: vec![],
            capacity: Default::default(),
            region: None,
            zone: None,
            taints: Vec::new(),
            lease_ttl_secs: 60,
        },
    )
    .unwrap();
    block_on(engine.register(99, 0)).unwrap();
    let mut spec: TaskSpec =
        serde_json::from_value(serde_json::json!({"workload_id":"a","entrypoint":"/z.wasm",
        "image_ref":"oci:tasks/work@sha256:00","output_repo":"tasks/out", "required_node":"other"}))
        .unwrap();
    for i in 0..257 {
        let id = format!("a-{i:03}");
        spec.workload_id = id.clone();
        let node = NodeRecord {
            node_id: id.clone(),
            node_generation: 1,
            instance_id: "i".into(),
            lease_id: 1,
            status: "ready".into(),
            heartbeat_at: 100,
        };
        let rows = [
            (node_key("u0", &id).unwrap(), encode_record(&node).unwrap()),
            (
                workload_key("u0", &id).unwrap(),
                encode_record(&spec.to_workload_record(100).unwrap()).unwrap(),
            ),
        ];
        block_on(
            store.rpc(
                &admin_grant(),
                ClusterCall::Txn {
                    compare: vec![],
                    failure: vec![],
                    success: rows
                        .into_iter()
                        .map(|(key, value_b64)| TxnOp::Put {
                            key,
                            value_b64,
                            lease_id: 0,
                            prev_kv: false,
                        })
                        .collect(),
                },
                100,
            ),
        )
        .unwrap();
    }
    spec.workload_id = "z-eligible".into();
    spec.required_node = None;
    block_on(submitter.submit_task(&spec)).unwrap();
    let nodes = block_on(submitter.list_nodes()).unwrap();
    assert_eq!(nodes.len(), 258);
    assert_eq!(nodes.last().unwrap().0.node_id, "z");
    assert_eq!(
        block_on(engine.try_claim_next(101, 1000))
            .unwrap()
            .unwrap()
            .spec
            .workload_id,
        "z-eligible"
    );
}

#[test]
fn uncommitted_shared_artifact_is_retained() {
    exercise_lost_reply(false, false, true);
}

#[test]
fn runner_and_staging_failures_are_reclaimable_under_the_same_live_lease() {
    use os_cluster_state::fencing::{attempt_key, decode_record};
    use os_cluster_state::{ClusterCall, ClusterReply, RangeEnd};
    for fail_run in [true, false] {
        let store = SharedMemStore(Arc::new(MemoryClusterStore::new("default")));
        let submitter = TaskSubmitter::new(store.clone(), admin_grant(), Arc::new(|| 100));
        let mut engine = KubeletEngine::new(
            store.clone(),
            node_grant("a"),
            KubeletConfig {
                node_id: "a".into(),
                host_kind: "os-native".into(),
                instance_id: "inst".into(),
                labels: BTreeMap::new(),
                capabilities: vec![],
                capacity: Default::default(),
                region: None,
                zone: None,
                taints: Vec::new(),
                lease_ttl_secs: 60,
            },
        )
        .unwrap();
        let lease = block_on(engine.register(99, 0)).unwrap();
        let spec = serde_json::from_value(serde_json::json!({"workload_id":"retry","entrypoint":"/job.wasm","image_ref":"oci:tasks/work@sha256:00","output_repo":"tasks/out"})).unwrap();
        block_on(submitter.submit_task(&spec)).unwrap();
        let runner = MockRunner {
            fail_run,
            ..Default::default()
        };
        let stager = MockStager {
            fail_stage: !fail_run,
            ..Default::default()
        };
        let first = block_on(engine.try_claim_next(100, 1000)).unwrap().unwrap();
        let delayed = first.clone();
        assert!(matches!(
            block_on(engine.execute_claimed(first, &runner, &stager, 101, 2000)).unwrap(),
            AttemptExecutionReport::AbortedBeforePublish {
                attempt_generation: 1,
                errno: abi::Errno::EIO,
                ..
            }
        ));
        let key = attempt_key("u0", "retry", 1).unwrap();
        let ClusterReply::Range { kvs, .. } = block_on(store.rpc(
            &admin_grant(),
            ClusterCall::Range {
                key,
                revision: 0,
                range_end: RangeEnd::Exact,
                limit: Some(1),
                keys_only: false,
                count_only: false,
            },
            101,
        ))
        .unwrap() else {
            panic!()
        };
        assert_eq!(
            decode_record::<os_cluster_state::AttemptRecord>(&kvs[0])
                .unwrap()
                .state,
            "aborted"
        );
        let retry = block_on(engine.try_claim_next(102, 3000)).unwrap().unwrap();
        assert_eq!(
            (retry.attempt.attempt_generation, retry.node_lease_id),
            (2, lease.lease_id)
        );
        assert!(matches!(
            block_on(engine.execute_claimed(delayed, &runner, &stager, 102, 3000)).unwrap(),
            AttemptExecutionReport::Rejected { .. }
        ));
        assert!(matches!(
            block_on(engine.execute_claimed(
                retry,
                &MockRunner::default(),
                &MockStager::default(),
                103,
                4000
            ))
            .unwrap(),
            AttemptExecutionReport::Published {
                attempt_generation: 2,
                ..
            }
        ));
    }
}

#[test]
fn failed_promotion_outbox_backs_off_and_does_not_halt_tenant_scheduling() {
    struct AlwaysFailFirstWlStager {
        outbox_calls: Mutex<Vec<String>>,
    }
    impl ArtifactStager for AlwaysFailFirstWlStager {
        fn stage_output<'a>(
            &'a self,
            req: &'a SandboxRunRequest,
            outcome: &'a SandboxRunOutcome,
        ) -> BoxFuture<'a, Result<Option<StagedArtifact>, os_cluster_state::ClusterError>> {
            Box::pin(async move {
                let Some(_) = outcome.output_handle else {
                    return Ok(None);
                };
                let digest = format!("sha256:{:064x}", req.attempt_generation);
                Ok(Some(StagedArtifact {
                    repo: req.spec.output_repo.clone(),
                    staging_tag: format!("staging-{}-{}", req.workload_id, req.attempt_generation),
                    manifest_digest: digest.clone(),
                    media_type: os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                    output_ref: format!("oci:{}@{digest}", req.spec.output_repo),
                }))
            })
        }
        fn promote_staged<'a>(
            &'a self,
            req: &'a SandboxRunRequest,
            staged: &'a StagedArtifact,
        ) -> BoxFuture<'a, Result<String, os_cluster_state::ClusterError>> {
            let wid = req.workload_id.clone();
            let out_ref = staged.output_ref.clone();
            Box::pin(async move {
                if wid == "wl-broken-promo" {
                    return Err(os_cluster_state::ClusterError::new(abi::Errno::EACCES));
                }
                Ok(out_ref)
            })
        }
        fn promote_outbox<'a>(
            &'a self,
            req: &'a SandboxRunRequest,
            staged: &'a StagedArtifact,
            op_id: &'a str,
        ) -> BoxFuture<'a, Result<String, os_cluster_state::ClusterError>> {
            let wid = req.workload_id.clone();
            let op = op_id.to_string();
            let out_ref = staged.output_ref.clone();
            Box::pin(async move {
                self.outbox_calls.lock().unwrap().push(format!("{wid}:{op}"));
                if wid == "wl-broken-promo" {
                    return Err(os_cluster_state::ClusterError::new(abi::Errno::EACCES));
                }
                Ok(out_ref)
            })
        }
        fn cleanup_staged<'a>(
            &'a self,
            _req: &'a SandboxRunRequest,
            _staged: &'a StagedArtifact,
        ) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    let store = SharedMemStore(Arc::new(MemoryClusterStore::new("default")));
    let submitter = TaskSubmitter::new(store.clone(), admin_grant(), Arc::new(|| 100));
    let mut engine = KubeletEngine::new(
        store.clone(),
        node_grant("node-a"),
        KubeletConfig {
            node_id: "node-a".into(),
            host_kind: "os-native".into(),
            instance_id: "inst".into(),
            labels: BTreeMap::new(),
            capabilities: vec![],
            capacity: Default::default(),
            region: None,
            zone: None,
            taints: Vec::new(),
            lease_ttl_secs: 60,
        },
    )
    .unwrap();
    block_on(engine.register(100, 0)).unwrap();

    let broken_spec: TaskSpec = serde_json::from_value(serde_json::json!({
        "workload_id": "wl-broken-promo",
        "entrypoint": "/job.wasm",
        "image_ref": "oci:tasks/work@sha256:00",
        "output_repo": "tasks/out"
    }))
    .unwrap();
    let healthy_spec: TaskSpec = serde_json::from_value(serde_json::json!({
        "workload_id": "wl-healthy",
        "entrypoint": "/job.wasm",
        "image_ref": "oci:tasks/work@sha256:00",
        "output_repo": "tasks/out"
    }))
    .unwrap();
    block_on(submitter.submit_task(&broken_spec)).unwrap();
    let runner = MockRunner::default();
    let stager = AlwaysFailFirstWlStager {
        outbox_calls: Mutex::new(Vec::new()),
    };
    // First workload publishes but fails immediate promotion, leaving an outbox entry.
    assert!(block_on(engine.poll_and_execute_one(&runner, &stager, 101, 1000)).is_err());

    // Submit a second healthy workload: the failed promotion outbox MUST NOT block claiming or
    // completing it!
    block_on(submitter.submit_task(&healthy_spec)).unwrap();
    let report = block_on(engine.poll_and_execute_one(&runner, &stager, 105, 5000))
        .unwrap()
        .expect("healthy workload must be claimed despite broken outbox entry");
    assert!(matches!(
        report,
        AttemptExecutionReport::Published { ref workload_id, .. } if workload_id == "wl-healthy"
    ));
    // Verify the outbox retry used `promote_outbox` with the committed operation_id.
    assert_eq!(stager.outbox_calls.lock().unwrap().len(), 1);
    assert!(stager.outbox_calls.lock().unwrap()[0].starts_with("wl-broken-promo:pub-"));
    // Immediate subsequent sweep respects per-entry backoff (`deferred == 1`, no extra call).
    let summary = block_on(engine.retry_pending_promotions(&stager, 105)).unwrap();
    assert_eq!(summary.deferred, 1);
    assert_eq!(stager.outbox_calls.lock().unwrap().len(), 1);
}

#[test]
fn kubelet_claims_fenced_scheduler_bindings_and_enforces_local_self_fence() {
    use os_cluster_state::scheduler::{
        BindingPhase, ScheduledWorkloadSpec, SchedulerController,
    };
    use os_cluster_state::{NodeCapacity, ResourceRequests};

    let store = SharedMemStore(Arc::new(MemoryClusterStore::new("prod")));
    let mut kubelet = KubeletEngine::new(
        store.clone(),
        node_grant("node-1"),
        KubeletConfig {
            node_id: "node-1".into(),
            host_kind: "os-native".into(),
            instance_id: "inst-1".into(),
            labels: BTreeMap::from([("tier".into(), "app".into())]),
            capabilities: vec!["wasix".into()],
            capacity: NodeCapacity {
                cpu_millicores: 2000,
                memory_bytes: 2 * 1024 * 1024 * 1024,
                ephemeral_bytes: 1024 * 1024 * 1024,
                max_pods: 4,
            },
            region: Some("us-east-1".into()),
            zone: Some("us-east-1a".into()),
            taints: Vec::new(),
            lease_ttl_secs: 20,
        },
    )
    .unwrap();
    let lease = block_on(kubelet.register(1000, 1000)).unwrap();

    let ctrl = SchedulerController::new(store.clone(), admin_grant());
    let spec = ScheduledWorkloadSpec {
        tenant: "u0".into(),
        namespace: "prod".into(),
        workload_id: "svc-pod-1".into(),
        org_id: None,
        project_id: None,
        image_ref: "oci:apps/web@sha256:00".into(),
        labels: BTreeMap::from([("app".into(), "web".into())]),
        requests: ResourceRequests {
            cpu_millicores: 500,
            memory_bytes: 256 * 1024 * 1024,
            ephemeral_bytes: 0,
        },
        node_selector: BTreeMap::from([("tier".into(), "app".into())]),
        tolerations: Vec::new(),
        anti_affinity: Vec::new(),
        topology_spread: Vec::new(),
        ports: vec![8080],
        desired_state: "pending".into(),
        created_at: 1001,
    };
    block_on(ctrl.submit_workload(&spec, 1001)).unwrap();
    let rec = block_on(ctrl.reconcile_once(1001)).unwrap();
    assert_eq!(rec.bound, vec![("prod/svc-pod-1".into(), "node-1".into(), 1)]);

    // Before self-fence deadline: kubelet discovers assigned binding and reports Running + Ready.
    let assigned = block_on(kubelet.list_assigned_bindings(1002, 2000)).unwrap();
    assert_eq!(assigned.len(), 1);
    let b = &assigned[0];
    let updated = block_on(kubelet.report_assigned_binding_status(
        &b.namespace,
        &b.workload_id,
        b.schedule_generation,
        b.lease_epoch,
        BindingPhase::Running,
        true,
        Some("10.64.2.5".into()),
        None,
        1002,
        2000,
    ))
    .unwrap();
    assert!(updated.ready);

    // Past local self-fence deadline: kubelet refuses to list or report status (ESTALE)!
    let past_fence_ms = lease.self_fence_deadline_ms + 1;
    assert!(
        block_on(kubelet.list_assigned_bindings(1015, past_fence_ms))
            .unwrap()
            .is_empty()
    );
    let err = block_on(kubelet.report_assigned_binding_status(
        &b.namespace,
        &b.workload_id,
        b.schedule_generation,
        b.lease_epoch,
        BindingPhase::Succeeded,
        false,
        None,
        None,
        1015,
        past_fence_ms,
    ))
    .unwrap_err();
    assert_eq!(err.errno, abi::Errno::ESTALE);
}
