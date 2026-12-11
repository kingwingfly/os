//! Exhaustive tests for Service Manager v2: unit schema, DAG ordering, cycle detection,
//! `OS_READY_FD` / `NOTIFY_SOCKET` readiness, `Optional` failure handling, restart backoff,
//! `SO_PEERCRED` spoofing refusal, per-user manager attenuation, and strict reverse shutdown.

use abi::Errno;
use abi::auth_v2::RemoteScope;
use os_services::control::{
    ControlRequest, ControlResponse, NotifyMessage, PeerCred, decode_request_frame,
    decode_response_frame, encode_request_frame, encode_response_frame, user_manager_socket,
};
use os_services::graph::{GraphError, UnitGraph, default_boot_graph};
use os_services::manager::{ManagerAction, ServiceManager, UnitState};
use os_services::unit::{
    CapabilityGrant, FailurePolicy, MountNsPolicy, Readiness, RestartPolicy, UNIT_MANIFEST_VERSION,
    UnitKind, UnitSpec,
};
use std::collections::BTreeMap;

fn simple_service(name: &str, after: Vec<&str>, requires: Vec<&str>) -> UnitSpec {
    UnitSpec {
        version: UNIT_MANIFEST_VERSION,
        name: name.into(),
        kind: UnitKind::Service,
        description: String::new(),
        after: after.into_iter().map(String::from).collect(),
        wants: Vec::new(),
        requires: requires.into_iter().map(String::from).collect(),
        wanted_by: Vec::new(),
        failure_policy: FailurePolicy::Required,
        readiness: Readiness::NotifySocket,
        ready_timeout_ms: 5_000,
        stop_timeout_ms: 2_000,
        restart: RestartPolicy::Never,
        exec_start: Some(vec![format!("/usr/bin/{name}")]),
        exec_stop: None,
        cwd: Some("/".into()),
        environment: BTreeMap::new(),
        load_credential_encrypted: Vec::new(),
        mount: None,
        grant: CapabilityGrant::default(),
        enabled: true,
    }
}

fn ready_filesystem_services(mgr: &mut ServiceManager) {
    for (unit, pid, uid) in [("mountd.service", 61, 0), ("exportd.service", 62, 998)] {
        mgr.tick(0);
        assert_eq!(mgr.unit_state(unit), Some(UnitState::Starting));
        mgr.on_spawned(unit, pid, 0).unwrap();
        mgr.on_notify(PeerCred { pid, uid, gid: uid }, b"READY=1\n", 0)
            .unwrap();
    }
}

#[test]
fn unit_spec_json_round_trip_defaults_to_empty_cloud_scope_and_rejects_bad_inputs() {
    let raw = serde_json::to_vec(&serde_json::json!({
        "version": 2,
        "name": "worker.service",
        "kind": "service",
        "exec_start": ["/usr/bin/worker", "--local"],
        "readiness": "notify_socket",
        "restart": { "policy": "on_failure", "max_attempts": 3, "backoff_ms": 250 }
    }))
    .unwrap();
    let spec = UnitSpec::parse_json(&raw).unwrap();
    assert_eq!(spec.version, UNIT_MANIFEST_VERSION);
    assert!(
        spec.grant.cloud_scope.is_empty(),
        "default cloud_scope MUST be empty (100% offline)"
    );
    assert_eq!(spec.failure_policy, FailurePolicy::Required);

    // Reject v1 manifests, mismatched suffix, reserved env vars, and invalid bind mounts.
    for bad in [
        serde_json::json!({
            "version": 1,
            "name": "old.service",
            "kind": "service",
            "exec_start": ["/usr/bin/true"]
        }),
        serde_json::json!({
            "version": 2,
            "name": "wrong.target",
            "kind": "service",
            "exec_start": ["/usr/bin/true"]
        }),
        serde_json::json!({
            "version": 2,
            "name": "spoof-env.service",
            "kind": "service",
            "exec_start": ["/usr/bin/true"],
            "environment": { "NOTIFY_SOCKET": "/tmp/fake.sock" }
        }),
        serde_json::json!({
            "version": 2,
            "name": "bad-bind.service",
            "kind": "service",
            "exec_start": ["/usr/bin/true"],
            "grant": {
                "mount_namespace": "system",
                "bind_mounts": [{ "source": "/srv", "target": "/mnt" }]
            }
        }),
    ] {
        let bytes = serde_json::to_vec(&bad).unwrap();
        assert!(
            UnitSpec::parse_json(&bytes).is_err(),
            "expected validation error for {bad}"
        );
    }
}

#[test]
fn dag_topological_order_cycle_detection_and_reverse_shutdown_order() {
    // Cycle A -> B -> A is rejected explicitly with GraphError::Cycle.
    let a = simple_service("a.service", vec!["b.service"], vec!["b.service"]);
    let b = simple_service("b.service", vec!["a.service"], vec!["a.service"]);
    match UnitGraph::build(vec![a, b]) {
        Err(GraphError::Cycle(nodes)) => assert!(nodes.len() >= 3),
        other => panic!("expected Cycle error, got {other:?}"),
    }

    // Unknown required dependency fails closed.
    let orphan = simple_service("orphan.service", vec![], vec!["missing.service"]);
    assert!(matches!(
        UnitGraph::build(vec![orphan]),
        Err(GraphError::UnknownDependency { .. })
    ));

    // Built-in default boot graph orders local-fs -> user-session -> multi-user -> cloud.mount -> devattach -> cloud-online.
    let graph = default_boot_graph(1000).unwrap();
    let order = graph.start_order();
    let pos = |name: &str| order.iter().position(|u| u == name).unwrap();
    assert!(pos("local-fs.target") < pos("user-session@1000.service"));
    assert!(pos("user-session@1000.service") < pos("multi-user.target"));
    assert!(pos("multi-user.target") < pos("cloud.mount"));
    assert!(pos("cloud.mount") < pos("devattach@snd.service"));
    assert!(pos("devattach@snd.service") < pos("cloud-online.target"));

    // Booting `multi-user.target` does NOT pull in `cloud-online.target` or `cloud.mount`.
    let boot_plan = graph.start_plan_for("multi-user.target").unwrap();
    assert!(boot_plan.contains(&"local-fs.target".to_owned()));
    assert!(boot_plan.contains(&"multi-user.target".to_owned()));
    assert!(boot_plan.contains(&"user-session@1000.service".to_owned()));
    assert!(!boot_plan.contains(&"cloud.mount".to_owned()));
    assert!(!boot_plan.contains(&"cloud-online.target".to_owned()));

    // Reverse shutdown order is exact reverse of start order.
    let rev = graph.shutdown_order();
    let rpos = |name: &str| rev.iter().position(|u| u == name).unwrap();
    assert!(rpos("cloud-online.target") < rpos("devattach@snd.service"));
    assert!(rpos("devattach@snd.service") < rpos("cloud.mount"));
    assert!(rpos("cloud.mount") < rpos("multi-user.target"));
    assert!(rpos("multi-user.target") < rpos("user-session@1000.service"));
    assert!(rpos("user-session@1000.service") < rpos("local-fs.target"));
}

#[test]
fn readiness_gates_dependent_units_and_so_peercred_blocks_notify_spoofing() {
    let mut a = simple_service("a.service", vec![], vec![]);
    a.readiness = Readiness::NotifySocket;
    let mut b = simple_service("b.service", vec!["a.service"], vec!["a.service"]);
    b.readiness = Readiness::PipeFd;

    let graph = UnitGraph::build(vec![a, b]).unwrap();
    let mut mgr = ServiceManager::new_system(graph).unwrap();
    mgr.boot_target("b.service").unwrap();

    // Tick 1: ONLY `a.service` spawns; `b.service` waits for `a.service` READY=1!
    let actions = mgr.tick(100);
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        &actions[0],
        ManagerAction::SpawnService {
            unit,
            use_ready_fd: false,
            notify_socket: Some(_),
            ..
        } if unit == "a.service"
    ));
    mgr.on_spawned("a.service", 200, 100).unwrap();
    assert_eq!(mgr.unit_state("a.service"), Some(UnitState::Starting));
    assert_eq!(mgr.unit_state("b.service"), Some(UnitState::Inactive));

    // SECURITY (S-06): Process X (pid 999) tries to spoof READY=1 for `a.service` (pid 200)!
    let spoof = mgr.on_notify(
        PeerCred {
            pid: 999,
            uid: 0,
            gid: 0,
        },
        b"READY=1\nMAINPID=200\n",
        150,
    );
    assert_eq!(spoof.unwrap_err().errno, Errno::EPERM);
    assert_eq!(mgr.spoofed_notify_count(), 1);
    assert_eq!(
        mgr.unit_state("a.service"),
        Some(UnitState::Starting),
        "spoofed notify MUST NOT mark unit Active"
    );
    assert!(mgr.tick(160).is_empty());

    // Genuine `a.service` (pid 200) sends READY=1 + STATUS=...
    let notified = mgr
        .on_notify(
            PeerCred {
                pid: 200,
                uid: 0,
                gid: 0,
            },
            b"READY=1\nSTATUS=listening on /run/a.sock\n",
            200,
        )
        .unwrap();
    assert_eq!(notified, "a.service");
    assert_eq!(mgr.unit_state("a.service"), Some(UnitState::Active));
    assert_eq!(
        mgr.unit_status("a.service").unwrap().status_text.as_deref(),
        Some("listening on /run/a.sock")
    );

    // Now `b.service` spawns with `OS_READY_FD` (`use_ready_fd = true`).
    let actions = mgr.tick(210);
    assert!(matches!(
        &actions[0],
        ManagerAction::SpawnService {
            unit,
            use_ready_fd: true,
            notify_socket: None,
            ..
        } if unit == "b.service"
    ));
    mgr.on_spawned("b.service", 201, 210).unwrap();

    // Wrong PID cannot complete PipeFd readiness either.
    assert!(!mgr.on_ready_fd("b.service", 999, 220).unwrap());
    assert!(mgr.on_ready_fd("b.service", 201, 220).unwrap());
    assert_eq!(mgr.unit_state("b.service"), Some(UnitState::Active));
}

#[test]
fn optional_cloud_mount_failure_never_blocks_boot_health_or_targets() {
    let graph = default_boot_graph(1000).unwrap();
    let mut mgr = ServiceManager::new_system(graph).unwrap();
    mgr.boot_target("multi-user.target").unwrap();

    // Offline boot MUST wait for `user-session@1000.service` `READY=1` BEFORE activating
    // `multi-user.target` or emitting `MarkBootHealthy` (Finding #10), with zero cloud units.
    let actions = mgr.tick(0);
    assert!(!actions.contains(&ManagerAction::MarkBootHealthy));
    assert!(!mgr.is_boot_healthy());
    assert_eq!(mgr.unit_state("local-fs.target"), Some(UnitState::Active));
    assert_eq!(
        mgr.unit_state("multi-user.target"),
        Some(UnitState::Inactive)
    );
    assert_eq!(mgr.unit_state("cloud.mount"), Some(UnitState::Inactive));
    ready_filesystem_services(&mut mgr);
    mgr.on_spawned("user-session@1000.service", 10, 5).unwrap();
    mgr.on_notify(
        PeerCred {
            pid: 10,
            uid: 1000,
            gid: 1000,
        },
        b"READY=1\n",
        10,
    )
    .unwrap();
    assert_eq!(
        mgr.unit_state("user-session@1000.service"),
        Some(UnitState::Active)
    );
    let actions = mgr.tick(15);
    assert!(actions.contains(&ManagerAction::MarkBootHealthy));
    assert!(mgr.is_boot_healthy());
    assert_eq!(mgr.unit_state("multi-user.target"), Some(UnitState::Active));

    // User triggers `cloud-online.target` while offline: `cloud.mount` fails ENOTCONN (`Optional`).
    let root = PeerCred {
        pid: 1,
        uid: 0,
        gid: 0,
    };
    let (resp, actions) = mgr.handle_control(
        root,
        ControlRequest::Start {
            unit: "cloud-online.target".into(),
        },
        100,
    );
    assert!(matches!(resp, ControlResponse::Ok { .. }));
    assert!(actions.iter().any(|a| matches!(
        a,
        ManagerAction::MountFs { unit, .. } if unit == "cloud.mount"
    )));

    // Mount fails offline -> Optional failure logged, `multi-user.target` stays Active!
    let _ = mgr.on_mount_result("cloud.mount", Err("ENOTCONN: offline".into()), 120);
    assert_eq!(mgr.unit_state("cloud.mount"), Some(UnitState::Failed));
    assert_eq!(mgr.unit_state("multi-user.target"), Some(UnitState::Active));

    // Dependent optional `devattach@*` units are NOT deadlocked by optional `cloud.mount` failure.
    let actions = mgr.tick(130);
    assert!(actions.iter().any(|a| matches!(
        a,
        ManagerAction::SpawnService { unit, .. } if unit == "devattach@snd.service"
    )));
}

#[test]
fn restart_backoff_policy_retries_with_exponential_delay_up_to_limit() {
    let mut svc = simple_service("flaky.service", vec![], vec![]);
    svc.readiness = Readiness::Immediate;
    svc.restart = RestartPolicy::OnFailure {
        max_attempts: 2,
        backoff_ms: 100,
    };
    let graph = UnitGraph::build(vec![svc]).unwrap();
    let mut mgr = ServiceManager::new_system(graph).unwrap();
    mgr.boot_target("flaky.service").unwrap();

    // Initial spawn -> exits non-zero -> Backoff #1 (100ms).
    let actions = mgr.tick(0);
    assert!(matches!(actions[0], ManagerAction::SpawnService { .. }));
    mgr.on_spawned("flaky.service", 50, 0).unwrap();
    let _ = mgr.on_exited(50, 1, 10);
    assert_eq!(mgr.unit_state("flaky.service"), Some(UnitState::Backoff));
    assert!(mgr.tick(109).is_empty());

    // At t=110 (10 + 100): Retry #1 spawns -> crashes -> Backoff #2 (200ms).
    let actions = mgr.tick(110);
    assert!(matches!(actions[0], ManagerAction::SpawnService { .. }));
    mgr.on_spawned("flaky.service", 51, 110).unwrap();
    let _ = mgr.on_exited(51, 2, 120);
    assert_eq!(mgr.unit_state("flaky.service"), Some(UnitState::Backoff));
    assert!(mgr.tick(319).is_empty());

    // At t=320 (120 + 200): Retry #2 spawns -> crashes -> limit reached -> Failed!
    let actions = mgr.tick(320);
    assert!(matches!(actions[0], ManagerAction::SpawnService { .. }));
    mgr.on_spawned("flaky.service", 52, 320).unwrap();
    let _ = mgr.on_exited(52, 3, 330);
    assert_eq!(mgr.unit_state("flaky.service"), Some(UnitState::Failed));
    assert!(mgr.tick(10_000).is_empty());
}

#[test]
fn control_socket_so_peercred_and_per_user_manager_refuse_privilege_escalation() {
    let graph = default_boot_graph(1000).unwrap();
    let mut sys_mgr = ServiceManager::new_system(graph).unwrap();
    let unpriv = PeerCred {
        pid: 42,
        uid: 1000,
        gid: 1000,
    };

    // Unprivileged user may query `List` and `Status` on system control socket...
    let (resp, _) = sys_mgr.handle_control(unpriv, ControlRequest::List, 0);
    assert!(matches!(resp, ControlResponse::Units { .. }));

    // ...but EVERY mutating operation on system control socket is refused with EPERM!
    for req in [
        ControlRequest::Start {
            unit: "cloud.mount".into(),
        },
        ControlRequest::Stop {
            unit: "multi-user.target".into(),
        },
        ControlRequest::Restart {
            unit: "user-session@1000.service".into(),
        },
        ControlRequest::Enable {
            unit: "cloud.mount".into(),
        },
        ControlRequest::Disable {
            unit: "cloud.mount".into(),
        },
        ControlRequest::Poweroff,
        ControlRequest::Reboot,
    ] {
        let (resp, actions) = sys_mgr.handle_control(unpriv, req, 0);
        assert!(
            matches!(
                resp,
                ControlResponse::Error {
                    errno: Errno::EPERM,
                    ..
                }
            ),
            "expected EPERM for unprivileged mutating op, got {resp:?}"
        );
        assert!(actions.is_empty());
    }

    // Per-user service manager (uid 1000) socket path & strict peer/grant boundaries.
    assert_eq!(user_manager_socket(1000), "/run/user/1000/manager.sock");
    let mut user_unit = simple_service("my-daemon.service", vec![], vec![]);
    user_unit.grant.mount_namespace = MountNsPolicy::Session;
    let user_graph = UnitGraph::build(vec![user_unit]).unwrap();
    let mut user_mgr = ServiceManager::new_user(1000, user_graph).unwrap();

    // Another user (uid 1001) is rejected even for read-only `List`.
    let other_user = PeerCred {
        pid: 77,
        uid: 1001,
        gid: 1001,
    };
    let (resp, _) = user_mgr.handle_control(other_user, ControlRequest::List, 0);
    assert!(matches!(
        resp,
        ControlResponse::Error {
            errno: Errno::EPERM,
            ..
        }
    ));

    // Owner (uid 1000) CANNOT poweroff/reboot or register a unit with `grant.user = "root"`.
    let (resp, _) = user_mgr.handle_control(unpriv, ControlRequest::Poweroff, 0);
    assert!(matches!(
        resp,
        ControlResponse::Error {
            errno: Errno::EPERM,
            ..
        }
    ));

    let mut priv_esc = simple_service("evil.service", vec![], vec![]);
    priv_esc.grant.mount_namespace = MountNsPolicy::Isolated;
    priv_esc.grant.user = Some("root".into());
    let (resp, _) = user_mgr.handle_control(
        unpriv,
        ControlRequest::RegisterUnit {
            spec: Box::new(priv_esc),
        },
        0,
    );
    assert!(matches!(
        resp,
        ControlResponse::Error {
            errno: Errno::EPERM,
            ..
        }
    ));

    // Owner CAN register and start a properly scoped user unit with empty `cloud_scope`.
    let mut good = simple_service("helper.service", vec![], vec![]);
    good.grant.mount_namespace = MountNsPolicy::Session;
    good.grant.cloud_scope = RemoteScope::default();
    let (resp, _) = user_mgr.handle_control(
        unpriv,
        ControlRequest::RegisterUnit {
            spec: Box::new(good),
        },
        0,
    );
    assert!(matches!(resp, ControlResponse::Ok { .. }));

    // Framing round-trip sanity.
    let encoded_req = encode_request_frame(&ControlRequest::Start {
        unit: "helper.service".into(),
    })
    .unwrap();
    assert_eq!(
        decode_request_frame(&encoded_req).unwrap(),
        ControlRequest::Start {
            unit: "helper.service".into()
        }
    );
    let encoded_resp = encode_response_frame(&ControlResponse::Ok {
        message: Some("ok".into()),
    })
    .unwrap();
    assert_eq!(
        decode_response_frame(&encoded_resp).unwrap(),
        ControlResponse::Ok {
            message: Some("ok".into())
        }
    );
    assert!(NotifyMessage::parse(b"READY=1\nSTATUS=up\n").unwrap().ready);
}

#[test]
fn ordered_reverse_shutdown_unmounts_cloud_escalates_sigkill_and_closes_root() {
    let graph = default_boot_graph(1000).unwrap();
    let mut mgr = ServiceManager::new_system(graph).unwrap();
    let root = PeerCred {
        pid: 1,
        uid: 0,
        gid: 0,
    };

    // Bring up local boot + cloud-online.target (`cloud.mount` + `devattach@*`).
    mgr.boot_target("multi-user.target").unwrap();
    let _ = mgr.tick(0);
    ready_filesystem_services(&mut mgr);
    mgr.on_spawned("user-session@1000.service", 10, 0).unwrap();
    mgr.on_notify(
        PeerCred {
            pid: 10,
            uid: 1000,
            gid: 1000,
        },
        b"READY=1\n",
        1,
    )
    .unwrap();
    let actions = mgr.tick(2);
    assert!(actions.contains(&ManagerAction::MarkBootHealthy));
    assert_eq!(mgr.unit_state("multi-user.target"), Some(UnitState::Active));

    let (_, _) = mgr.handle_control(
        root,
        ControlRequest::Start {
            unit: "cloud-online.target".into(),
        },
        10,
    );
    mgr.on_mount_result("cloud.mount", Ok(()), 15);
    let actions = mgr.tick(20);
    let mut next_pid = 20u32;
    for action in actions {
        if let ManagerAction::SpawnService { unit, .. } = action {
            mgr.on_spawned(&unit, next_pid, 20).unwrap();
            mgr.on_notify(
                PeerCred {
                    pid: next_pid,
                    uid: 0,
                    gid: 0,
                },
                b"READY=1\n",
                25,
            )
            .unwrap();
            next_pid += 1;
        }
    }
    let _ = mgr.tick(30);
    assert_eq!(
        mgr.unit_state("cloud-online.target"),
        Some(UnitState::Active)
    );

    // Initiate `Poweroff`: MUST stop `cloud-online.target` and `devattach@*` FIRST, BEFORE `cloud.mount`!
    let (resp, actions) = mgr.handle_control(root, ControlRequest::Poweroff, 1000);
    assert!(matches!(resp, ControlResponse::Ok { .. }));
    assert_eq!(
        mgr.unit_state("cloud-online.target"),
        Some(UnitState::Inactive)
    );
    // `devattach@*` receive SIGTERM; `cloud.mount` MUST NOT unmount yet while devattach is stopping!
    let dev_pids: Vec<u32> = actions
        .iter()
        .filter_map(|a| match a {
            ManagerAction::SignalUnit { unit, pid, signal }
                if unit.starts_with("devattach@") && *signal == abi::SIGTERM =>
            {
                Some(*pid)
            }
            _ => None,
        })
        .collect();
    assert_eq!(dev_pids.len(), 3);
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, ManagerAction::UmountFs { .. })),
        "cloud.mount must wait for devattach@* to stop first"
    );

    // All 3 devattach services exit cleanly.
    for pid in dev_pids {
        let _ = mgr.on_exited(pid, 0, 1050);
    }

    // Next tick: `cloud.mount` unmounts AND `user-session@1000.service` receives SIGTERM!
    // Acknowledge the filesystem services in the shutdown order selected by the graph.
    let mut actions = Vec::new();
    for (unit, pid) in [("exportd.service", 62), ("mountd.service", 61)] {
        actions.extend(mgr.tick(1075));
        assert_eq!(mgr.unit_state(unit), Some(UnitState::Stopping));
        mgr.on_exited(pid, 0, 1075);
    }
    actions.extend(mgr.tick(1100));
    assert!(actions.iter().any(|a| matches!(
        a,
        ManagerAction::UmountFs { unit, target } if unit == "cloud.mount" && target == "/mnt/cloud"
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        ManagerAction::SignalUnit { unit, pid: 10, signal }
            if unit == "user-session@1000.service" && *signal == abi::SIGTERM
    )));
    assert!(!mgr.is_shutdown_complete());

    // Simulate `user-session@1000.service` ignoring SIGTERM past `stop_timeout_ms` (3000ms) -> SIGKILL!
    let actions = mgr.tick(1100 + 3000);
    assert!(actions.iter().any(|a| matches!(
        a,
        ManagerAction::SignalUnit { unit, pid: 10, signal }
            if unit == "user-session@1000.service" && *signal == abi::SIGKILL
    )));
    let _ = mgr.on_exited(10, 137, 4200);

    // Final tick tears down `multi-user.target` & `local-fs.target` and emits `CloseCleanRoot`!
    let actions = mgr.tick(4300);
    assert!(actions.contains(&ManagerAction::CloseCleanRoot { reboot: false }));
    assert!(mgr.is_shutdown_complete());
}

#[test]
fn template_authorization_and_shutdown_restart_guards_prevent_desync_or_escalation() {
    // 1. Per-user manager MUST reject a graph containing a template with `grant.user` elevation.
    let mut bad_tmpl = simple_service("elevate@.service", vec![], vec![]);
    bad_tmpl.grant.mount_namespace = MountNsPolicy::Session;
    bad_tmpl.grant.user = Some("%i".into());
    let bad_graph = UnitGraph::build(vec![bad_tmpl]).unwrap();
    assert_eq!(
        ServiceManager::new_user(1000, bad_graph)
            .err()
            .unwrap()
            .errno,
        Errno::EPERM
    );

    // 2. Dynamic registration of a forbidden template on a per-user manager fails EPERM without
    // mutating graph or desyncing runtime state; subsequent ticks never panic.
    let mut ok_tmpl = simple_service("worker@.service", vec![], vec![]);
    ok_tmpl.grant.mount_namespace = MountNsPolicy::Session;
    let mut user_mgr =
        ServiceManager::new_user(1000, UnitGraph::build(vec![ok_tmpl]).unwrap()).unwrap();
    let owner = PeerCred {
        pid: 88,
        uid: 1000,
        gid: 1000,
    };
    let mut sys_tmpl = simple_service("escape@.service", vec![], vec![]);
    sys_tmpl.grant.mount_namespace = MountNsPolicy::System;
    let (resp, _) = user_mgr.handle_control(
        owner,
        ControlRequest::RegisterUnit {
            spec: Box::new(sys_tmpl),
        },
        0,
    );
    assert!(matches!(
        resp,
        ControlResponse::Error {
            errno: Errno::EPERM,
            ..
        }
    ));
    // Starting an allowed template instance works cleanly and stays in sync with `tick()`.
    let (resp, actions) = user_mgr.handle_control(
        owner,
        ControlRequest::Start {
            unit: "worker@alpha.service".into(),
        },
        10,
    );
    assert!(matches!(resp, ControlResponse::Ok { .. }));
    assert_eq!(actions.len(), 1);
    assert!(user_mgr.graph().unit("worker@alpha.service").is_some());
    assert_eq!(
        user_mgr.unit_state("worker@alpha.service"),
        Some(UnitState::Starting)
    );
    let _ = user_mgr.tick(20);

    // 3. `ControlRequest::Restart` during active shutdown returns `EBUSY` (matching `Start`).
    let graph = default_boot_graph(1000).unwrap();
    let mut sys_mgr = ServiceManager::new_system(graph).unwrap();
    let root = PeerCred {
        pid: 1,
        uid: 0,
        gid: 0,
    };
    sys_mgr.boot_target("multi-user.target").unwrap();
    let _ = sys_mgr.tick(0);
    sys_mgr
        .on_spawned("user-session@1000.service", 10, 0)
        .unwrap();
    let (resp, _) = sys_mgr.handle_control(root, ControlRequest::Poweroff, 100);
    assert!(matches!(resp, ControlResponse::Ok { .. }));
    let (resp, actions) = sys_mgr.handle_control(
        root,
        ControlRequest::Restart {
            unit: "user-session@1000.service".into(),
        },
        110,
    );
    assert!(matches!(
        resp,
        ControlResponse::Error {
            errno: Errno::EBUSY,
            ..
        }
    ));
    assert!(actions.is_empty());
}

#[test]
fn phase5_encrypted_credentials_boot_complete_and_soft_reboot_integration() {
    use os_services::creds::{
        CRED_TMPFS_MOUNT_FLAGS, CRED_TMPFS_REMOUNT_RO_FLAGS, CredFsOps, CredStat,
        HOST_CRED_KEY_PATH, RUN_CREDENTIALS_DIR, prepare_unit_credentials_with,
        teardown_all_credentials_with,
    };
    use os_services::manager::ShutdownMode;
    use pqc_auth::creds::{CredKeyScope, CredSealOptions, HostCredKeypair, seal_cred_v1};
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Real-directory-backed `CredFsOps` adapter rooted at a host temp directory, simulating
    /// `tmpfs` mount/remount-RO/umount while reading and writing real files on disk.
    struct TempDirCredFs {
        root: PathBuf,
        ro_mounts: BTreeMap<String, bool>,
        recorded_modes: BTreeMap<String, u16>,
        recorded_owners: BTreeMap<String, (u32, u32)>,
        mount_flags: Vec<(String, u64)>,
    }

    impl TempDirCredFs {
        fn new(label: &str) -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::temp_dir().join(format!("os-services-p5-{label}-{stamp}"));
            fs::create_dir_all(&root).unwrap();
            let mut this = Self {
                root,
                ro_mounts: BTreeMap::new(),
                recorded_modes: BTreeMap::new(),
                recorded_owners: BTreeMap::new(),
                mount_flags: Vec::new(),
            };
            for dir in [
                "/run",
                "/.extra/credentials",
                "/var/lib/os/credstore",
                "/var/lib/credstore.encrypted",
            ] {
                fs::create_dir_all(this.host_path(dir)).unwrap();
                this.recorded_modes.insert(dir.to_owned(), 0o755);
                this.recorded_owners.insert(dir.to_owned(), (0, 0));
            }
            for ancestor in ["/.extra", "/var", "/var/lib", "/var/lib/os"] {
                this.recorded_modes.insert(ancestor.to_owned(), 0o755);
                this.recorded_owners.insert(ancestor.to_owned(), (0, 0));
            }
            this.recorded_modes
                .insert("/var/lib/os/credstore".to_owned(), 0o700);
            this
        }

        fn host_path(&self, vpath: &str) -> PathBuf {
            self.root.join(vpath.trim_start_matches('/'))
        }

        fn write_seed_file(&mut self, vpath: &str, mode: u16, uid: u32, data: &[u8]) {
            let hp = self.host_path(vpath);
            if let Some(parent) = hp.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&hp, data).unwrap();
            self.recorded_modes.insert(vpath.to_owned(), mode);
            self.recorded_owners.insert(vpath.to_owned(), (uid, 0));
        }

        fn is_ro(&self, vpath: &str) -> bool {
            self.ro_mounts.iter().any(|(tgt, &ro)| {
                ro && (vpath == tgt || vpath.starts_with(&format!("{tgt}/")))
            })
        }
    }

    impl Drop for TempDirCredFs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    impl CredFsOps for TempDirCredFs {
        fn lstat(&self, path: &str) -> io::Result<Option<CredStat>> {
            let hp = self.host_path(path);
            let meta = match fs::symlink_metadata(&hp) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            let ftype = if meta.file_type().is_symlink() {
                abi::S_IFLNK
            } else if meta.is_dir() {
                abi::S_IFDIR
            } else {
                abi::S_IFREG
            };
            let mode = self
                .recorded_modes
                .get(path)
                .copied()
                .unwrap_or(if meta.is_dir() { 0o755 } else { 0o600 });
            let (uid, gid) = self.recorded_owners.get(path).copied().unwrap_or((0, 0));
            Ok(Some(CredStat {
                mode: ftype | u32::from(mode),
                uid,
                gid,
                size: meta.len(),
            }))
        }

        fn read_file_bounded(&self, path: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
            let bytes = fs::read(self.host_path(path))?;
            if bytes.len() > max_bytes {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "EFBIG"));
            }
            Ok(bytes)
        }

        fn read_dir_names(&self, path: &str) -> io::Result<Option<Vec<String>>> {
            let hp = self.host_path(path);
            let it = match fs::read_dir(&hp) {
                Ok(it) => it,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
            let mut names = Vec::new();
            for e in it {
                names.push(e?.file_name().to_string_lossy().into_owned());
            }
            names.sort();
            Ok(Some(names))
        }

        fn mkdir(&mut self, path: &str, mode: u16) -> io::Result<()> {
            if self.is_ro(path) {
                return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "EROFS"));
            }
            fs::create_dir(self.host_path(path))?;
            self.recorded_modes.insert(path.to_owned(), mode);
            self.recorded_owners.insert(path.to_owned(), (0, 0));
            Ok(())
        }

        fn remove_dir(&mut self, path: &str) -> io::Result<()> {
            fs::remove_dir(self.host_path(path))?;
            self.recorded_modes.remove(path);
            self.recorded_owners.remove(path);
            Ok(())
        }

        fn write_new_file(&mut self, path: &str, mode: u16, data: &[u8]) -> io::Result<()> {
            if self.is_ro(path) {
                return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "EROFS"));
            }
            let hp = self.host_path(path);
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&hp)?;
            io::Write::write_all(&mut file, data)?;
            self.recorded_modes.insert(path.to_owned(), mode);
            self.recorded_owners.insert(path.to_owned(), (0, 0));
            Ok(())
        }

        fn chown(&mut self, path: &str, uid: u32, gid: u32) -> io::Result<()> {
            if self.is_ro(path) {
                return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "EROFS"));
            }
            self.recorded_owners.insert(path.to_owned(), (uid, gid));
            Ok(())
        }

        fn chmod(&mut self, path: &str, mode: u16) -> io::Result<()> {
            if self.is_ro(path) {
                return Err(io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "EROFS"));
            }
            self.recorded_modes.insert(path.to_owned(), mode);
            Ok(())
        }

        fn mount(
            &mut self,
            _source: Option<&str>,
            target: &str,
            _fstype: Option<&str>,
            flags: u64,
            _data: Option<&str>,
        ) -> io::Result<()> {
            self.mount_flags.push((target.to_owned(), flags));
            let is_ro = (flags & abi::mount_flags::MS_RDONLY) != 0;
            self.ro_mounts.insert(target.to_owned(), is_ro);
            Ok(())
        }

        fn umount2(&mut self, target: &str, _flags: u32) -> io::Result<()> {
            if self.ro_mounts.remove(target).is_none() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "EINVAL"));
            }
            // Simulate tmpfs unmount vanishing all in-RAM files under `target`.
            let hp = self.host_path(target);
            if Path::new(&hp).is_dir() {
                for entry in fs::read_dir(&hp)? {
                    let p = entry?.path();
                    if p.is_file() {
                        let _ = fs::remove_file(p);
                    }
                }
            }
            Ok(())
        }
    }

    // 1. Register a service unit with `LoadCredentialEncrypted=` and bring system to `boot-complete.target`.
    let mut graph = default_boot_graph(1000).unwrap();
    let mut secret_svc = simple_service(
        "secret-api.service",
        vec!["local-fs.target"],
        vec!["local-fs.target"],
    );
    secret_svc.wanted_by = vec!["multi-user.target".into()];
    secret_svc.load_credential_encrypted = vec![("api-token".into(), None)];
    secret_svc.exec_stop = Some(vec!["/usr/bin/secret-api".into(), "--drain".into()]);
    graph.register_unit(secret_svc).unwrap();

    let mut mgr = ServiceManager::new_system(graph).unwrap();
    mgr.boot_target("multi-user.target").unwrap();
    let actions = mgr.tick(0);
    let spawn_spec = actions
        .iter()
        .find_map(|a| match a {
            ManagerAction::SpawnService { unit, spec, .. } if unit == "secret-api.service" => {
                Some(spec.clone())
            }
            _ => None,
        })
        .expect("secret-api.service spawned");

    // 2. Prepare PQC-sealed credential into isolated 0400 RO tmpfs on real temp dir.
    let mut cred_fs = TempDirCredFs::new("integration");
    let kp = HostCredKeypair::from_seed(&[0x77; 64], CredKeyScope::Host, 1_000);
    let key_json = kp.to_json_file().unwrap();
    cred_fs.write_seed_file(HOST_CRED_KEY_PATH, 0o600, 0, key_json.as_bytes());
    let blob = seal_cred_v1(
        kp.encapsulation_key(),
        b"p5-live-secret-token",
        &CredSealOptions {
            scope: CredKeyScope::Host,
            unit_name: Some("secret-api.service"),
            cred_name: Some("api-token"),
            created_unix_s: 1_000,
            not_after_unix_s: Some(5_000),
        },
    )
    .unwrap();
    cred_fs.write_seed_file(
        "/.extra/credentials/secret-api.service.api-token.cred",
        0o400,
        0,
        &blob,
    );

    let cred_dir = prepare_unit_credentials_with(
        &mut cred_fs,
        "secret-api.service",
        &spawn_spec.load_credential_encrypted,
        0,
        0,
        2_000,
    )
    .unwrap()
    .unwrap();
    assert_eq!(cred_dir, format!("{RUN_CREDENTIALS_DIR}/secret-api.service"));
    assert_eq!(
        cred_fs.mount_flags,
        vec![
            (cred_dir.clone(), CRED_TMPFS_MOUNT_FLAGS),
            (cred_dir.clone(), CRED_TMPFS_REMOUNT_RO_FLAGS),
        ]
    );
    assert_eq!(
        cred_fs
            .read_file_bounded("/run/credentials/secret-api.service/api-token", 1024)
            .unwrap(),
        b"p5-live-secret-token"
    );
    assert_eq!(
        cred_fs
            .lstat("/run/credentials/secret-api.service/api-token")
            .unwrap()
            .unwrap()
            .perm_bits(),
        0o400
    );

    // Complete boot to `boot-complete.target` + `MarkBootHealthy`.
    ready_filesystem_services(&mut mgr);
    mgr.on_spawned("user-session@1000.service", 10, 5).unwrap();
    mgr.on_notify(
        PeerCred {
            pid: 10,
            uid: 1000,
            gid: 1000,
        },
        b"READY=1\n",
        6,
    )
    .unwrap();
    mgr.on_spawned("secret-api.service", 80, 5).unwrap();
    mgr.on_notify(
        PeerCred {
            pid: 80,
            uid: 0,
            gid: 0,
        },
        b"READY=1\n",
        6,
    )
    .unwrap();
    let boot_actions = mgr.tick(10);
    assert!(boot_actions.contains(&ManagerAction::MarkBootHealthy));
    assert_eq!(mgr.unit_state("boot-complete.target"), Some(UnitState::Active));

    // 3. Issue `ControlRequest::SoftReboot` via framed JSON -> reverse stop -> ExecuteSoftReboot -> teardown creds!
    let frame = encode_request_frame(&ControlRequest::SoftReboot).unwrap();
    assert_eq!(frame, b"{\"op\":\"soft_reboot\"}\n");
    let decoded = decode_request_frame(&frame).unwrap();
    let root = PeerCred {
        pid: 1,
        uid: 0,
        gid: 0,
    };
    let (resp, sd_actions) = mgr.handle_control(root, decoded, 1_000);
    assert!(matches!(resp, ControlResponse::Ok { .. }));
    assert_eq!(mgr.shutdown_mode(), ShutdownMode::SoftReboot);
    assert!(sd_actions.iter().any(|a| matches!(
        a,
        ManagerAction::ExecStop { unit, pid: 80, .. } if unit == "secret-api.service"
    )));

    // Drain all Stage 2 services in reverse order.
    let _ = mgr.on_exited(80, 0, 1_010);
    for (unit, pid) in [
        ("exportd.service", 62),
        ("mountd.service", 61),
        ("user-session@1000.service", 10),
    ] {
        let _ = mgr.tick(1_020);
        assert_eq!(mgr.unit_state(unit), Some(UnitState::Stopping));
        let _ = mgr.on_exited(pid, 0, 1_030);
    }
    let final_actions = mgr.tick(1_050);
    assert!(final_actions.contains(&ManagerAction::ExecuteSoftReboot));

    // Teardown all credentials before BOOT_IOC_SOFT_REBOOT_EXEC leaves zero files/mounts behind.
    let torn_down = teardown_all_credentials_with(&mut cred_fs).unwrap();
    assert_eq!(torn_down, 1);
    assert!(cred_fs.lstat(&cred_dir).unwrap().is_none());
    assert!(cred_fs.ro_mounts.is_empty());
}
