//! Opt-in userspace `kubelet` service daemon (`/usr/bin/kubelet`, Phase 9.1b #84).
//!
//! Runs under PID 1 (`kubelet.service`, `enabled: false` by default). Speaks the strictly typed
//! `abi::kubelet_ctl` protocol over `/run/kubelet/host.sock` (`0600`, `SO_PEERCRED.uid == 0`),
//! reads optional `/etc/kubelet/config.json` & `/etc/kubelet/bootstrap-token`, notifies readiness
//! over `NOTIFY_SOCKET`, and cleanly drains/stops the host kubelet agent on `SIGTERM`/`SIGINT`.
//!
//! WASM32-WASIP1 SAFETY:
//! - NEVER calls `std::process::id()`.
//! - Sets `SA_RESTART` (`0x1000_0000`) on caught signals (`SIGTERM`, `SIGINT`, `SIGHUP`).

#[cfg(any(target_os = "wasi", test))]
mod runtime {
    use abi::Errno;
    use abi::kubelet_ctl::{
        KUBELET_CTL_VERSION, KUBELET_HOST_SOCK, KubeletHostReply, KubeletHostRequest, KubeletStatus,
    };
    #[cfg(target_os = "wasi")]
    use abi::kubelet_ctl::{decode_payload, encode_frame, read_frame, write_frame};
    #[cfg(target_os = "wasi")]
    use abi::socket::{MSG_DONTWAIT, MSG_NOSIGNAL};
    #[cfg(target_os = "wasi")]
    use os_posix::socket::{UnixDatagram, UnixStream};
    use serde::Deserialize;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    #[cfg(target_os = "wasi")]
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    #[cfg(target_os = "wasi")]
    const SA_RESTART: u32 = 0x1000_0000;
    #[cfg(target_os = "wasi")]
    const CONFIG_PATH: &str = "/etc/kubelet/config.json";
    #[cfg(target_os = "wasi")]
    const BOOTSTRAP_PATH: &str = "/etc/kubelet/bootstrap-token";

    #[cfg(target_os = "wasi")]
    static STOP: AtomicU32 = AtomicU32::new(0);

    #[cfg(target_os = "wasi")]
    #[unsafe(no_mangle)]
    pub extern "C" fn __os_kubelet_signal(signal: u32) {
        if matches!(signal, 1 | 2 | 15) {
            let _ = STOP.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
        }
    }

    #[cfg(target_os = "wasi")]
    #[link(wasm_import_module = "wasix_32v1")]
    unsafe extern "C" {
        fn callback_signal(name: *const u8, len: usize);
    }

    #[cfg(target_os = "wasi")]
    #[link(wasm_import_module = "os")]
    unsafe extern "C" {
        fn sigaction(signal: u32, kind: u32, mask: u32, flags: u32) -> i32;
    }

    #[derive(Clone, Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct KubeletFileConfig {
        #[serde(default)]
        control_plane_url: Option<String>,
        #[serde(default)]
        cluster: Option<String>,
        #[serde(default)]
        node_id: Option<String>,
        #[serde(default)]
        lease_ttl_secs: Option<u64>,
        #[serde(default)]
        labels: BTreeMap<String, String>,
        #[serde(default)]
        bootstrap_token: Option<String>,
    }

    #[cfg(target_os = "wasi")]
    fn install_signals() -> Result<(), String> {
        let name = b"__os_kubelet_signal";
        // SAFETY: valid exported callback symbol and scalar signal numbers with SA_RESTART.
        unsafe {
            callback_signal(name.as_ptr(), name.len());
            let _ = sigaction(13, 1, 0, 0); // SIGPIPE -> SIG_IGN
            for sig in [1, 2, 15] {
                if sigaction(sig, 2, 0, SA_RESTART) < 0 {
                    return Err(format!("sigaction({sig}) failed"));
                }
            }
        }
        Ok(())
    }

    #[cfg(target_os = "wasi")]
    fn notify_systemd(payload: &str) {
        let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
            return;
        };
        if sock_path.is_empty() {
            return;
        }
        if let Ok(sock) = UnixDatagram::unbound() {
            let _ = sock.send_to(payload.as_bytes(), &sock_path);
        }
    }

    fn retry_io(
        deadline: Instant,
        stopping: &impl Fn() -> bool,
        mut op: impl FnMut() -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        loop {
            if stopping() {
                return Err(Errno::ECANCELED);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Errno::ETIMEDOUT);
            }
            match op() {
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => {
                    std::thread::sleep((deadline - now).min(Duration::from_millis(5)))
                }
                result => return result,
            }
        }
    }

    #[cfg(target_os = "wasi")]
    fn host_rpc(
        req: &KubeletHostRequest,
        deadline: Instant,
        stopping: impl Fn() -> bool,
    ) -> Result<KubeletHostReply, String> {
        if stopping() {
            return Err("kubelet stopping".into());
        }
        let stream = UnixStream::connect(KUBELET_HOST_SOCK)
            .map_err(|e| format!("connect {KUBELET_HOST_SOCK}: {}", e.text()))?;
        let peer = stream
            .peer_cred()
            .map_err(|e| format!("peer_cred: {}", e.text()))?;
        if peer.uid != 0 {
            return Err("kubelet host socket peer is not uid 0".into());
        }
        let frame = encode_frame(req).map_err(|e| e.to_string())?;
        write_frame(&frame, |bytes| {
            retry_io(deadline, &stopping, || {
                stream.send(bytes, MSG_NOSIGNAL | MSG_DONTWAIT)
            })
        })
        .map_err(|e| format!("send: {e}"))?;
        let reply =
            read_frame(|buf| retry_io(deadline, &stopping, || stream.recv(buf, MSG_DONTWAIT)))
                .map_err(|e| format!("recv: {e}"))?;
        decode_payload(&reply).map_err(|e| format!("decode reply: {e}"))
    }

    fn load_config(path: &Path) -> Result<KubeletFileConfig, String> {
        match fs::read(path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(KubeletFileConfig::default()),
            Err(e) => Err(format!("read {}: {e}", path.display())),
        }
    }

    fn read_bootstrap_token(
        cfg: &KubeletFileConfig,
        path: &Path,
    ) -> Result<Option<(String, bool)>, String> {
        match fs::read_to_string(path) {
            Ok(raw) if !raw.trim().is_empty() => return Ok(Some((raw.trim().to_owned(), true))),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        }
        Ok(cfg
            .bootstrap_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| (s.to_owned(), false)))
    }

    fn wait_for_host_socket(
        stopping: impl Fn() -> bool,
        mut hello: impl FnMut(Instant) -> Result<KubeletHostReply, String>,
    ) -> Result<bool, String> {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut last_error = String::new();
        while !stopping() {
            if Instant::now() >= deadline {
                return Err(format!("waiting for {KUBELET_HOST_SOCK}: {last_error}"));
            }
            match hello(deadline) {
                Ok(KubeletHostReply::Welcome {
                    version: KUBELET_CTL_VERSION,
                    ..
                }) => return Ok(!stopping()),
                Ok(KubeletHostReply::Error { message, .. }) => return Err(message),
                Ok(other) => return Err(format!("unexpected hello reply: {other:?}")),
                Err(e) => last_error = e,
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(false)
    }

    fn reconcile(
        config: impl FnOnce() -> Result<KubeletFileConfig, String>,
        token_path: &Path,
        may_start: bool,
        mut rpc: impl FnMut(&KubeletHostRequest) -> Result<KubeletHostReply, String>,
    ) -> Result<KubeletStatus, String> {
        let mut status = match rpc(&KubeletHostRequest::Status {})? {
            KubeletHostReply::Status { status } => status,
            KubeletHostReply::Error { message, .. } => return Err(message),
            other => return Err(format!("unexpected status reply: {other:?}")),
        };
        // Once running, observe host transitions. A stopped or revoked host may
        // require operator action, even if it still has enrollment credentials.
        if !may_start {
            return Ok(status);
        }
        let cfg = config()?;
        if status.running
            || status.last_error.is_some()
            || !matches!(status.state.as_str(), "stopped" | "enrolled")
        {
            return Ok(status);
        }
        if !status.enrolled
            && let Some((token, from_file)) = read_bootstrap_token(&cfg, token_path)?
        {
            match rpc(&KubeletHostRequest::Enroll {
                bootstrap_token: token,
                node_id: cfg.node_id.clone(),
                cluster: cfg.cluster.clone(),
                control_plane_url: cfg.control_plane_url.clone(),
                labels: cfg.labels.clone(),
            })? {
                KubeletHostReply::Enrolled {
                    node_id,
                    cluster,
                    tenant,
                    enrollment_id,
                    instance_id,
                } => {
                    status.enrolled = true;
                    status.state = "enrolled".into();
                    status.node_id = Some(node_id);
                    status.cluster = Some(cluster);
                    status.tenant = Some(tenant);
                    status.enrollment_id = Some(enrollment_id);
                    status.instance_id = Some(instance_id);
                    if from_file {
                        fs::remove_file(token_path)
                            .map_err(|e| format!("remove bootstrap token: {e}"))?;
                    }
                }
                KubeletHostReply::Error { message, .. } => return Err(message),
                other => return Err(format!("unexpected enroll reply: {other:?}")),
            }
        }
        if status.enrolled && !status.running {
            match rpc(&KubeletHostRequest::Start {
                control_plane_url: cfg.control_plane_url.clone(),
                cluster: cfg.cluster.clone(),
                node_id: cfg.node_id.clone(),
                labels: cfg.labels.clone(),
                lease_ttl_secs: cfg.lease_ttl_secs,
            })? {
                KubeletHostReply::Started { status: st } if st.state == "running" && st.running => {
                    status = st
                }
                KubeletHostReply::Started { status: st } => {
                    return Err(format!(
                        "host did not start kubelet ({}): {}",
                        st.state,
                        st.last_error.as_deref().unwrap_or("not running")
                    ));
                }
                KubeletHostReply::Error { message, .. } => return Err(message),
                other => return Err(format!("unexpected start reply: {other:?}")),
            }
        }
        Ok(status)
    }

    // A host-provided status or error is one bounded notify assignment.
    fn status_line(text: &str) -> String {
        let mut line = String::new();
        for ch in text.chars() {
            if line.len() + ch.len_utf8() > 256 {
                break;
            }
            line.push(if ch.is_control() { ' ' } else { ch });
        }
        format!("STATUS={line}\n")
    }

    fn supervise(
        stopping: impl Fn() -> bool,
        mut sync: impl FnMut(bool) -> Result<KubeletStatus, String>,
        mut notify: impl FnMut(&str),
        mut wait: impl FnMut(),
    ) -> Result<bool, String> {
        let mut ready = false;
        let mut may_start = true;
        let mut last_line = String::new();
        while !stopping() {
            let result = sync(may_start);
            if stopping() {
                break;
            }
            let (text, healthy) = match result {
                Ok(st) => {
                    let awaiting = may_start
                        && st.state == "stopped"
                        && !st.enrolled
                        && !st.running
                        && st.last_error.is_none();
                    may_start = awaiting;
                    let active = st.running && st.state == "running";
                    let state = if awaiting {
                        "ready (awaiting enrollment)"
                    } else if active {
                        "active"
                    } else if !st.running && st.state == "running" {
                        "stopped (host reported running=false)"
                    } else {
                        &st.state
                    };
                    let mut text = format!(
                        "kubelet {state} (node={}, cluster={}, generation={}, running={})",
                        st.node_id.as_deref().unwrap_or("unknown"),
                        st.cluster.as_deref().unwrap_or("unknown"),
                        st.node_generation,
                        st.running
                    );
                    if let Some(err) = &st.last_error {
                        text.push_str(&format!(": {err}"));
                    }
                    (text, (active && st.last_error.is_none()) || awaiting)
                }
                Err(e) => (format!("kubelet sync failed: {e}"), false),
            };
            let line = status_line(&text);
            if !ready {
                if !healthy {
                    notify(&line);
                    return Err(text);
                }
                notify(&format!("READY=1\n{line}"));
                ready = true;
            } else if line != last_line {
                notify(&line);
            }
            last_line = line;
            wait();
        }
        Ok(ready)
    }

    #[cfg(target_os = "wasi")]
    pub fn run() -> Result<(), String> {
        os_posix::init_preopens().map_err(|e| e.to_string())?;
        install_signals()?;
        let stopping = || STOP.load(Ordering::SeqCst) != 0;
        let welcome = wait_for_host_socket(stopping, |deadline| {
            host_rpc(
                &KubeletHostRequest::Hello {
                    versions: vec![KUBELET_CTL_VERSION],
                },
                deadline,
                stopping,
            )
        });
        if stopping() {
            return Ok(());
        }
        match welcome {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(e) => {
                notify_systemd(&status_line(&e));
                return Err(e);
            }
        }
        let was_ready = supervise(
            stopping,
            |may_start| {
                reconcile(
                    || load_config(Path::new(CONFIG_PATH)),
                    Path::new(BOOTSTRAP_PATH),
                    may_start,
                    |req| host_rpc(req, Instant::now() + Duration::from_secs(20), stopping),
                )
            },
            |payload| {
                if !stopping() {
                    notify_systemd(payload);
                }
            },
            || std::thread::sleep(Duration::from_millis(250)),
        )?;

        if was_ready {
            // STOP initiated these final two requests. Give each its own short grace period.
            for req in [KubeletHostRequest::Drain {}, KubeletHostRequest::Stop {}] {
                let _ = host_rpc(&req, Instant::now() + Duration::from_millis(500), || false);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::cell::Cell;

        #[test]
        fn only_missing_config_defaults() {
            let dir = std::env::temp_dir().join(format!(
                "kubelet-config-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join("config.json");
            let _ = fs::remove_file(&path);
            assert!(load_config(&path).unwrap().node_id.is_none());
            assert!(load_config(&dir).is_err());
            fs::write(&path, br#"{"labels":false}"#).unwrap();
            assert!(load_config(&path).is_err());
            fs::remove_dir_all(dir).unwrap();
        }

        #[test]
        fn cancellation_and_deadline_end_socket_retries() {
            let stop = Cell::new(false);
            assert_eq!(
                wait_for_host_socket(
                    || stop.get(),
                    |_| {
                        stop.set(true);
                        Ok(KubeletHostReply::Welcome {
                            version: KUBELET_CTL_VERSION,
                            host_kind: "test".into(),
                        })
                    }
                ),
                Ok(false)
            );
            assert_eq!(
                retry_io(Instant::now(), &|| false, || unreachable!()),
                Err(Errno::ETIMEDOUT)
            );
            assert_eq!(
                retry_io(
                    Instant::now() + Duration::from_millis(1),
                    &|| false,
                    || Err(Errno::EAGAIN)
                ),
                Err(Errno::ETIMEDOUT)
            );
            stop.set(false);
            assert_eq!(
                retry_io(
                    Instant::now() + Duration::from_secs(10),
                    &|| stop.get(),
                    || {
                        stop.set(true);
                        Err(Errno::EAGAIN)
                    }
                ),
                Err(Errno::ECANCELED)
            );
            assert_eq!(
                supervise(
                    || stop.get(),
                    |_| unreachable!(),
                    |_| unreachable!(),
                    || unreachable!()
                ),
                Ok(false)
            );
        }

        #[test]
        fn failed_or_interrupted_initial_sync_never_emits_ready() {
            let mut messages = Vec::new();
            assert!(
                supervise(
                    || false,
                    |_| Err("bad start\nREADY=1".into()),
                    |s| messages.push(s.to_owned()),
                    || unreachable!()
                )
                .is_err()
            );
            assert_eq!(
                messages,
                ["STATUS=kubelet sync failed: bad start READY=1\n"]
            );
            let stop = Cell::new(false);
            assert_eq!(
                supervise(
                    || stop.get(),
                    |_| {
                        stop.set(true);
                        Ok(KubeletStatus::default())
                    },
                    |_| unreachable!(),
                    || unreachable!()
                ),
                Ok(false)
            );
        }

        #[test]
        fn observes_node_changes_and_never_bootstraps_a_revoked_node() {
            let cfg = KubeletFileConfig {
                bootstrap_token: Some("token".into()),
                ..Default::default()
            };
            let step = Cell::new(0);
            let mut messages = Vec::new();
            let run = supervise(
                || step.get() == 4,
                |may_start| {
                    assert_eq!(may_start, step.get() == 0);
                    reconcile(
                        || {
                            assert!(may_start);
                            Ok(cfg.clone())
                        },
                        Path::new("unused"),
                        may_start,
                        |req| {
                            assert_eq!(req, &KubeletHostRequest::Status {});
                            let status = KubeletStatus {
                                state: if step.get() == 3 {
                                    "revoked"
                                } else {
                                    "running"
                                }
                                .into(),
                                enrolled: true,
                                running: step.get() < 2,
                                node_generation: step.get(),
                                ..Default::default()
                            };
                            Ok(KubeletHostReply::Status { status })
                        },
                    )
                },
                |s| messages.push(s.to_owned()),
                || step.set(step.get() + 1),
            );
            assert_eq!(run, Ok(true));
            assert!(messages[0].starts_with("READY=1\n"));
            assert!(messages[1].contains("generation=1"));
            assert!(messages[2].contains("stopped"));
            assert!(messages[3].contains("revoked"));
            let revoked = KubeletStatus {
                state: "revoked".into(),
                ..Default::default()
            };
            assert_eq!(
                reconcile(
                    || Ok(cfg.clone()),
                    Path::new("unused"),
                    true,
                    |req| {
                        assert_eq!(req, &KubeletHostRequest::Status {});
                        Ok(KubeletHostReply::Status {
                            status: revoked.clone(),
                        })
                    }
                )
                .unwrap(),
                revoked
            );
        }
    }
}

fn main() {
    #[cfg(target_os = "wasi")]
    let result = runtime::run();
    #[cfg(not(target_os = "wasi"))]
    let result: Result<(), String> = Err("kubelet service requires the OS WASI runtime".into());
    if let Err(err) = result {
        eprintln!("kubelet: {err}");
        std::process::exit(1);
    }
}
