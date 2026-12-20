//! CLI entrypoint for `os-native`: `run`, `attach`, `exec`, `token`, `inspect`, `kubelet`, and
//! `varlink-call`.

use os_native::attach_cli::{
    SeatConnectOptions, run_attach_cli_with_options, run_exec_cli_with_options,
    send_control_request,
};
use os_native::cluster_http::{HttpClusterClient, NativeServiceAuthClient, NodeEnrollment};
use os_native::kubelet::{
    NativeKubeletRunOptions, enroll_native_node_with_tls, enrollment_path, run_native_kubelet_loop,
};
use os_native::tls::parse_cli_tls_config;
use os_native::tpm_ctl::resolve_tpm2_device_spec;
use os_native::varlink_bridge::{
    DEFAULT_MAX_VARLINK_CONNECTIONS, DEFAULT_VARLINK_IO_TIMEOUT, NativeVarlinkTlsServer,
    NativeVarlinkTlsServerConfig, VarlinkBridgeTarget, VarlinkIamConfig, execute_varlink_call,
    load_os_strict_server_config_from_files, parse_varlink_call_cli_args,
};
use os_native::{
    ControlReply, ControlRequest, NativeBootConfig, NativeOsHost, NativeRootSpec, NativeWriterMode,
    SeatServerConfig, SeatServerHandle,
};
#[allow(unused_imports)]
use os_net_policy::NetScopeExt;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn usage() -> &'static str {
    "os-native — Standalone headless native OS host (Contract v2 / HostAdapter v2)\n\n\
     USAGE:\n\
       os-native run --bundle <DIR> --state <DIR> [--disk-image <RAW_GPT_IMG>] [--luks-key-file <FILE>] [--trust <EXTERNAL_FILE> | --allow-unsigned-dev] [--tpm2-device <auto|/dev/tpmrm0|swtpm:...|sim|sim:FILE>] [--varlink-tls-listen <ADDR> --varlink-tls-cert <PEM> --varlink-tls-key <PEM> --varlink-iam-config <JSON>] [--net-policy <JSON|FILE>] [--net-allow-loopback-test <ADDR,...>] [--tls-profile <os-strict|third-party>] [--ca-cert <PATH>] [OPTIONS]\n\
       os-native attach --target <unix://...|tcp://...|ws://...> (--token <TOK> | --token-file <FILE>) [--host-key-pin <96-HEX>] [--known-hosts <FILE>] [--seat <N>] [--spawn]\n\
       os-native exec --target <...> (--token <TOK> | --token-file <FILE>) [--host-key-pin <96-HEX>] [--known-hosts <FILE>] [--cwd <DIR>] -- <CMD> [ARGS...]\n\
       os-native token create --state <DIR> [--uid <N>] [--label <STR>] [--seats <0,1>] [--no-exec] [--ttl <SECS>] [--json]\n\
       os-native token list --state <DIR> [--json]\n\
       os-native token revoke --state <DIR> <ID_OR_PREFIX> [--json]\n\
       os-native inspect --state <DIR> [--json]\n\
       os-native kubelet enroll --state <DIR> --url <URL> (--bootstrap-token <TOK> | --bootstrap-token-file <FILE>) [--tls-profile <os-strict|third-party>] [--ca-cert <PATH>] [--json]\n\
       os-native kubelet run --state <DIR> [--trust <EXTERNAL_FILE> | --allow-unsigned-dev] [--lease-ttl <SECS>] [--label <K=V>]... [--ready-file <PATH>] [--tls-profile <os-strict|third-party>] [--ca-cert <PATH>]\n\
       os-native kubelet submit --url <URL> --token <TOK> --instance <ID> --tenant <TENANT> [--cluster <NAME>] --spec <FILE> [--wait] [--tls-profile <os-strict|third-party>] [--ca-cert <PATH>] [--json]\n\
       os-native kubelet cancel --url <URL> --token <TOK> --instance <ID> --tenant <TENANT> [--cluster <NAME>] <WORKLOAD_ID> [--tls-profile <os-strict|third-party>] [--ca-cert <PATH>] [--json]\n\
       os-native kubelet status --state <DIR> [--tls-profile <os-strict|third-party>] [--ca-cert <PATH>] [--json]\n\
       os-native kubelet revoke-node --url <URL> --cookie <COOKIE> --instance <ID> --host-proof <HEX> --node <NODE_ID> [--enrollment <ID>] [--tls-profile <os-strict|third-party>] [--ca-cert <PATH>] [--json]\n\
       os-native varlink-call --addr <host:port> --ca-cert <pem> [--server-name <name>] --bearer-jwt <jwt> --org-id <org:slug> [--target-host <host>] <INTERFACE.METHOD> [PARAMETERS_JSON]\n"
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn read_token_arg(token: Option<String>, token_file: Option<PathBuf>) -> Result<String, String> {
    if let Some(t) = token {
        return Ok(t.trim().to_string());
    }
    if let Some(p) = token_file {
        let s = std::fs::read_to_string(&p)
            .map_err(|e| format!("read token file {}: {e}", p.display()))?;
        return Ok(s.trim().to_string());
    }
    if let Ok(env_t) = std::env::var("OS_NATIVE_TOKEN")
        && !env_t.trim().is_empty()
    {
        return Ok(env_t.trim().to_string());
    }
    Err("authentication token required (--token, --token-file, or OS_NATIVE_TOKEN)".into())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{}", usage());
        return;
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("os-native: failed to build tokio runtime: {e}");
            std::process::exit(1);
        }
    };

    let code = rt.block_on(async_main(args));
    std::process::exit(code);
}

async fn async_main(args: Vec<String>) -> i32 {
    let cmd = args[0].as_str();
    let rest = &args[1..];
    let res = match cmd {
        "run" => cmd_run(rest).await,
        "attach" => cmd_attach(rest).await,
        "exec" => cmd_exec(rest).await,
        "token" => cmd_token(rest).await,
        "inspect" => cmd_inspect(rest).await,
        "kubelet" => cmd_kubelet(rest).await,
        "varlink-call" => cmd_varlink_call(rest).await,
        other => Err(format!("unknown subcommand '{other}'\n\n{}", usage())),
    };
    match res {
        Ok(code) => code,
        Err(e) => {
            eprintln!("os-native: {e}");
            1
        }
    }
}

async fn cmd_run(args: &[String]) -> Result<i32, String> {
    let mut bundle_dir: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut disk_image: Option<PathBuf> = None;
    let mut luks_key_files: Vec<PathBuf> = Vec::new();
    let mut boot_entry: Option<String> = None;
    let mut trust_path: Option<PathBuf> = None;
    let mut allow_unsigned_dev = false;
    let mut listen: Option<SocketAddr> = None;
    let mut unix_seat: Option<PathBuf> = None;
    let mut no_unix_seat = false;
    let mut default_user = "root".to_string();
    let mut ephemeral = false;
    let mut volume_uuid: Option<String> = None;
    let mut writer_mode = None;
    let mut recovery = false;
    let mut volatile = false;
    let mut spawn_console_shell = true;
    let mut boot_timeout_secs = 30u64;
    let mut bootstrap_token_file: Option<PathBuf> =
        std::env::var_os("OS_NATIVE_BOOTSTRAP_TOKEN_FILE").map(PathBuf::from);
    let mut ready_file: Option<PathBuf> = None;
    let mut net_policy: Option<abi::net_ctl::NetScope> = None;
    let mut loopback_allowlist = os_net_policy::egress::LoopbackTestAllowlist::new();
    let mut overlay_url: Option<String> = None;
    let mut overlay_token: Option<String> = None;
    let mut overlay_token_file: Option<PathBuf> = None;
    let mut overlay_instance: Option<String> = None;
    let mut overlay_network = "default".to_string();
    let mut overlay_cluster = "default".to_string();
    let mut overlay_tenant = "u0".to_string();
    let mut cni_state_dir: Option<PathBuf> = None;
    let mut cni_container_id: Option<String> = None;
    let mut tls_profile: Option<String> = None;
    let mut ca_cert: Option<PathBuf> = None;
    let mut tpm2_device_flag: Option<String> = None;
    let mut varlink_tls_listen: Option<SocketAddr> = None;
    let mut varlink_tls_cert: Option<PathBuf> = None;
    let mut varlink_tls_key: Option<PathBuf> = None;
    let mut varlink_iam_config_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => bundle_dir = Some(PathBuf::from(next_arg(args, &mut i, "--bundle")?)),
            "--state" => state_dir = Some(PathBuf::from(next_arg(args, &mut i, "--state")?)),
            "--disk-image" => {
                disk_image = Some(PathBuf::from(next_arg(args, &mut i, "--disk-image")?));
            }
            "--luks-key-file" => {
                luks_key_files.push(PathBuf::from(next_arg(args, &mut i, "--luks-key-file")?));
            }
            "--boot-entry" => {
                boot_entry = Some(next_arg(args, &mut i, "--boot-entry")?);
            }
            "--trust" => trust_path = Some(PathBuf::from(next_arg(args, &mut i, "--trust")?)),
            "--allow-unsigned-dev" => allow_unsigned_dev = true,
            "--listen" => {
                let s = next_arg(args, &mut i, "--listen")?;
                listen = Some(
                    s.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --listen '{s}': {e}"))?,
                );
            }
            "--unix" => unix_seat = Some(PathBuf::from(next_arg(args, &mut i, "--unix")?)),
            "--no-unix" => no_unix_seat = true,
            "--user" => default_user = next_arg(args, &mut i, "--user")?,
            "--root" => {
                let v = next_arg(args, &mut i, "--root")?;
                match v.as_str() {
                    "cowfs" => ephemeral = false,
                    "ephemeral" => ephemeral = true,
                    _ => return Err(format!("invalid --root '{v}' (expected cowfs|ephemeral)")),
                }
            }
            "--volume" => volume_uuid = Some(next_arg(args, &mut i, "--volume")?),
            "--writer-mode" => {
                let v = next_arg(args, &mut i, "--writer-mode")?;
                writer_mode = Some(match v.as_str() {
                    "fork-on-busy" | "fork_on_busy" => NativeWriterMode::ForkOnBusy,
                    "exclusive" => NativeWriterMode::Exclusive,
                    _ => {
                        return Err(format!(
                            "invalid --writer-mode '{v}' (expected fork-on-busy|exclusive)"
                        ));
                    }
                });
            }
            "--recovery" => recovery = true,
            "--volatile" => volatile = true,
            "--no-console-shell" => spawn_console_shell = false,
            "--boot-timeout" => {
                let v = next_arg(args, &mut i, "--boot-timeout")?;
                boot_timeout_secs = v
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --boot-timeout '{v}'"))?;
            }
            "--bootstrap-token-file" => {
                bootstrap_token_file = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--bootstrap-token-file",
                )?));
            }
            "--ready-file" => {
                ready_file = Some(PathBuf::from(next_arg(args, &mut i, "--ready-file")?));
            }
            "--net-policy" => {
                let raw = next_arg(args, &mut i, "--net-policy")?;
                let json_str = if std::path::Path::new(&raw).is_file() {
                    std::fs::read_to_string(&raw)
                        .map_err(|e| format!("read --net-policy {raw}: {e}"))?
                } else {
                    raw
                };
                let parsed: abi::net_ctl::NetScope = serde_json::from_str(&json_str)
                    .map_err(|e| format!("invalid --net-policy JSON: {e}"))?;
                parsed
                    .validate()
                    .map_err(|e| format!("invalid --net-policy: {e}"))?;
                net_policy = Some(parsed);
            }
            "--net-allow-loopback-test" => {
                let raw = next_arg(args, &mut i, "--net-allow-loopback-test")?;
                loopback_allowlist = os_net_policy::egress::LoopbackTestAllowlist::parse_csv(&raw)
                    .map_err(|e| format!("invalid --net-allow-loopback-test: {e}"))?;
            }
            "--overlay-url" => {
                overlay_url = Some(next_arg(args, &mut i, "--overlay-url")?);
            }
            "--overlay-token" => {
                overlay_token = Some(next_arg(args, &mut i, "--overlay-token")?);
            }
            "--overlay-token-file" => {
                overlay_token_file = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--overlay-token-file",
                )?));
            }
            "--overlay-instance" => {
                overlay_instance = Some(next_arg(args, &mut i, "--overlay-instance")?);
            }
            "--overlay-network" => {
                overlay_network = next_arg(args, &mut i, "--overlay-network")?;
            }
            "--overlay-cluster" => {
                overlay_cluster = next_arg(args, &mut i, "--overlay-cluster")?;
            }
            "--overlay-tenant" => {
                overlay_tenant = next_arg(args, &mut i, "--overlay-tenant")?;
            }
            "--cni-state" => {
                cni_state_dir = Some(PathBuf::from(next_arg(args, &mut i, "--cni-state")?));
            }
            "--cni-container-id" => {
                cni_container_id = Some(next_arg(args, &mut i, "--cni-container-id")?);
            }
            "--tls-profile" => {
                tls_profile = Some(next_arg(args, &mut i, "--tls-profile")?);
            }
            "--ca-cert" => {
                ca_cert = Some(PathBuf::from(next_arg(args, &mut i, "--ca-cert")?));
            }
            "--tpm2-device" => {
                tpm2_device_flag = Some(next_arg(args, &mut i, "--tpm2-device")?);
            }
            "--varlink-tls-listen" => {
                let s = next_arg(args, &mut i, "--varlink-tls-listen")?;
                varlink_tls_listen = Some(
                    s.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --varlink-tls-listen '{s}': {e}"))?,
                );
            }
            "--varlink-tls-cert" => {
                varlink_tls_cert = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--varlink-tls-cert",
                )?));
            }
            "--varlink-tls-key" => {
                varlink_tls_key = Some(PathBuf::from(next_arg(args, &mut i, "--varlink-tls-key")?));
            }
            "--varlink-iam-config" => {
                varlink_iam_config_path = Some(PathBuf::from(next_arg(
                    args,
                    &mut i,
                    "--varlink-iam-config",
                )?));
            }
            other => return Err(format!("unknown flag for run: {other}")),
        }
        i += 1;
    }

    let bundle_dir = bundle_dir.ok_or("missing required --bundle <DIR>")?;
    let state_dir = state_dir.ok_or("missing required --state <DIR>")?;

    // Validate & preload optional Remote Varlink over `os_strict` TLS 1.3 config fail-closed
    // before booting the OS.
    let varlink_tls_setup = match (
        varlink_tls_listen,
        varlink_tls_cert,
        varlink_tls_key,
        varlink_iam_config_path,
    ) {
        (None, None, None, None) => None,
        (Some(listen_addr), Some(cert_path), Some(key_path), Some(iam_path)) => {
            let server_tls = load_os_strict_server_config_from_files(&cert_path, &key_path)?;
            let iam_cfg = Arc::new(VarlinkIamConfig::load_from_path(&iam_path)?);
            Some((listen_addr, server_tls, iam_cfg))
        }
        (Some(_), _, _, _) => {
            return Err(
                "--varlink-tls-listen requires --varlink-tls-cert, --varlink-tls-key, and --varlink-iam-config"
                    .into(),
            );
        }
        (None, _, _, _) => {
            return Err(
                "--varlink-tls-cert, --varlink-tls-key, and --varlink-iam-config require --varlink-tls-listen"
                    .into(),
            );
        }
    };

    let mut boot_cfg = NativeBootConfig::new(bundle_dir, state_dir.clone());
    boot_cfg.disk_image = disk_image;
    boot_cfg.boot_entry = boot_entry;
    for key_path in luks_key_files {
        let meta = std::fs::symlink_metadata(&key_path)
            .map_err(|e| format!("stat --luks-key-file {}: {e}", key_path.display()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "--luks-key-file {} must be a regular file",
                key_path.display()
            ));
        }
        if meta.len() == 0 || meta.len() > 64 * 1024 {
            return Err(format!(
                "--luks-key-file {} size must be 1..=65536 bytes",
                key_path.display()
            ));
        }
        let raw = std::fs::read(&key_path)
            .map_err(|e| format!("read --luks-key-file {}: {e}", key_path.display()))?;
        boot_cfg = boot_cfg.with_luks_passphrase(raw);
    }
    boot_cfg.tpm2_device = resolve_tpm2_device_spec(tpm2_device_flag.as_deref());
    boot_cfg.trust_path = trust_path;
    boot_cfg.allow_unsigned_dev = allow_unsigned_dev;
    boot_cfg.default_user = default_user;
    boot_cfg.recovery = recovery;
    boot_cfg.volatile = volatile;
    boot_cfg.spawn_console_shell = spawn_console_shell;
    boot_cfg.boot_timeout = Duration::from_secs(boot_timeout_secs);
    let tls_config = parse_cli_tls_config(tls_profile.as_deref(), ca_cert.as_deref())?;
    let resolved_overlay_token = if overlay_token.is_some() || overlay_token_file.is_some() {
        Some(read_token_arg(overlay_token, overlay_token_file)?)
    } else {
        None
    };
    let cluster_dns: Option<Arc<dyn os_native::ClusterDnsResolver>> = match (
        overlay_url.as_ref(),
        resolved_overlay_token.as_ref(),
    ) {
        (Some(url), Some(tok)) if !overlay_tenant.is_empty() => {
            let mut client = HttpClusterClient::new(
                url.clone(),
                if overlay_cluster.is_empty() {
                    "default".to_string()
                } else {
                    overlay_cluster.clone()
                },
                tok.clone(),
                overlay_instance
                    .clone()
                    .unwrap_or_else(|| "os-native".to_string()),
            );
            if let Some(ref cfg) = tls_config {
                client = client.with_tls_config(Arc::clone(cfg));
            }
            let grant = os_cluster_state::ClusterGrant {
                tenant: overlay_tenant.clone(),
                owner: "os-native-netd".into(),
                admin: false,
                scope: abi::auth_v2::RemoteScope::full(),
            };
            let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(1_700_000_000)
            });
            Some(Arc::new(os_native::ClusterStateDnsResolver::new(
                Arc::new(client),
                grant,
                clock,
            )))
        }
        _ => None,
    };
    boot_cfg.netd = os_native::NativeNetdConfig {
        policy: net_policy,
        loopback_test_allowlist: loopback_allowlist,
        tls_config: tls_config.clone(),
        cluster_dns,
    };
    let cni_attachment = match (&cni_state_dir, &cni_container_id) {
        (Some(dir), Some(cid)) => os_native::NativeCniAttachment::load_nofollow(dir, cid)
            .map_err(|e| format!("failed to load CNI attachment for '{cid}': {e:?}"))?,
        _ => None,
    };
    boot_cfg.overlay = os_native::NativeOverlayConfig {
        overlay_url,
        token: resolved_overlay_token,
        instance_id: overlay_instance,
        tenant: overlay_tenant,
        cluster: overlay_cluster,
        network: overlay_network,
        cni_state_dir,
        cni_attachment,
        tls_config,
        ..os_native::NativeOverlayConfig::default()
    };
    boot_cfg.writer_mode_override = writer_mode;
    boot_cfg.root = if ephemeral {
        NativeRootSpec::Ephemeral
    } else {
        NativeRootSpec::CowFs {
            volume_uuid,
            writer_mode: writer_mode.unwrap_or_default(),
        }
    };

    let host = tokio::task::spawn_blocking(move || NativeOsHost::boot(boot_cfg))
        .await
        .map_err(|e| format!("boot join error: {e}"))??;
    let host = Arc::new(host);

    let mut seat_cfg = SeatServerConfig::default_for(state_dir.clone());
    seat_cfg.unix_seat_path = if no_unix_seat {
        None
    } else {
        Some(unix_seat.unwrap_or_else(|| state_dir.join("seat.sock")))
    };
    seat_cfg.tcp_listen = listen;
    let server = match SeatServerHandle::start(Arc::clone(&host), seat_cfg).await {
        Ok(s) => s,
        Err(e) => {
            let _ = host.shutdown().await;
            return Err(e);
        }
    };

    let varlink_server = if let Some((v_addr, v_tls, v_iam)) = varlink_tls_setup {
        let v_cfg = NativeVarlinkTlsServerConfig {
            listen_addr: v_addr,
            tls_server_config: v_tls,
            iam_config: v_iam,
            target: VarlinkBridgeTarget::GuestKernel {
                kernel: host.kernel.clone(),
                service_meta: os_varlink::ServiceMeta::default(),
            },
            max_connections: DEFAULT_MAX_VARLINK_CONNECTIONS,
            io_timeout: DEFAULT_VARLINK_IO_TIMEOUT,
            now_sec_override: None,
        };
        match NativeVarlinkTlsServer::start(v_cfg).await {
            Ok(srv) => Some(srv),
            Err(e) => {
                server.stop();
                let _ = host.shutdown().await;
                return Err(e);
            }
        }
    } else {
        None
    };

    if let Some(ref tok_path) = bootstrap_token_file
        && let Err(error) = write_bootstrap_token(&server.tokens, tok_path)
    {
        if let Some(v_srv) = varlink_server {
            v_srv.shutdown().await;
        }
        server.stop();
        return match host.shutdown().await {
            Ok(true) => Err(error),
            status => Err(format!("{error}; shutdown: {status:?}")),
        };
    }

    let info = host.inspect().await;
    if let Some(ref rf) = ready_file {
        let _ = std::fs::write(rf, serde_json::to_vec_pretty(&info).unwrap_or_default());
    }
    eprintln!(
        "os-native: ready instance={} release={} root={:?} boot_healthy={} ctl={} tcp={:?} varlink_tls={:?} host_key_id={}",
        info.instance_id,
        info.release_id,
        info.root_volume,
        info.boot_healthy,
        server.ctl_sock_path.display(),
        server.tcp_addr,
        varlink_server.as_ref().map(|v| v.local_addr()),
        server.host_key_id_hex()
    );

    // Wait for SIGINT or SIGTERM and perform a clean OS shutdown + CowFs flush.
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("signal handler: {e}"))?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = sigterm.recv() => {}
    }

    eprintln!("os-native: shutting down cleanly...");
    if let Some(v_srv) = varlink_server {
        v_srv.shutdown().await;
    }
    server.stop();
    match host.shutdown().await {
        Ok(clean) => {
            eprintln!("os-native: shutdown complete (clean={clean})");
            Ok(0)
        }
        Err(e) => Err(format!("clean shutdown failed: {e}")),
    }
}

async fn cmd_attach(args: &[String]) -> Result<i32, String> {
    let mut target: Option<String> = None;
    let mut token: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut host_key_pin: Option<String> = None;
    let mut known_hosts_path: Option<PathBuf> = None;
    let mut seat: Option<u32> = None;
    let mut spawn = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => target = Some(next_arg(args, &mut i, "--target")?),
            "--token" => token = Some(next_arg(args, &mut i, "--token")?),
            "--token-file" => {
                token_file = Some(PathBuf::from(next_arg(args, &mut i, "--token-file")?));
            }
            "--host-key-pin" => {
                host_key_pin = Some(next_arg(args, &mut i, "--host-key-pin")?);
            }
            "--known-hosts" => {
                known_hosts_path = Some(PathBuf::from(next_arg(args, &mut i, "--known-hosts")?));
            }
            "--seat" => {
                let s = next_arg(args, &mut i, "--seat")?;
                seat = Some(
                    s.parse::<u32>()
                        .map_err(|_| format!("invalid --seat '{s}'"))?,
                );
            }
            "--spawn" => spawn = true,
            other => return Err(format!("unknown flag for attach: {other}")),
        }
        i += 1;
    }

    let target = target.ok_or("missing required --target <unix://...|tcp://...|ws://...>")?;
    let token = read_token_arg(token, token_file)?;
    let opts = SeatConnectOptions {
        host_key_pin,
        known_hosts_path,
        client_identity: None,
    };
    run_attach_cli_with_options(&target, &token, seat, spawn, opts).await
}

async fn cmd_exec(args: &[String]) -> Result<i32, String> {
    let mut target: Option<String> = None;
    let mut token: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut host_key_pin: Option<String> = None;
    let mut known_hosts_path: Option<PathBuf> = None;
    let mut cwd: Option<String> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut argv: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                argv.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--target" => target = Some(next_arg(args, &mut i, "--target")?),
            "--token" => token = Some(next_arg(args, &mut i, "--token")?),
            "--token-file" => {
                token_file = Some(PathBuf::from(next_arg(args, &mut i, "--token-file")?));
            }
            "--host-key-pin" => {
                host_key_pin = Some(next_arg(args, &mut i, "--host-key-pin")?);
            }
            "--known-hosts" => {
                known_hosts_path = Some(PathBuf::from(next_arg(args, &mut i, "--known-hosts")?));
            }
            "--cwd" => cwd = Some(next_arg(args, &mut i, "--cwd")?),
            "--timeout-ms" => {
                let v = next_arg(args, &mut i, "--timeout-ms")?;
                timeout_ms = Some(
                    v.parse::<u64>()
                        .map_err(|_| format!("invalid --timeout-ms '{v}'"))?,
                );
            }
            other if !other.starts_with('-') => {
                argv.extend_from_slice(&args[i..]);
                break;
            }
            other => return Err(format!("unknown flag for exec: {other}")),
        }
        i += 1;
    }

    let target = target.ok_or("missing required --target")?;
    let token = read_token_arg(token, token_file)?;
    if argv.is_empty() {
        return Err("missing command after --".into());
    }
    let opts = SeatConnectOptions {
        host_key_pin,
        known_hosts_path,
        client_identity: None,
    };
    run_exec_cli_with_options(&target, &token, argv, cwd, timeout_ms, opts).await
}

async fn cmd_token(args: &[String]) -> Result<i32, String> {
    let sub = args
        .first()
        .map(String::as_str)
        .ok_or("expected subcommand: token create | list | revoke")?;
    let rest = &args[1..];
    match sub {
        "create" => {
            let mut state_dir: Option<PathBuf> = None;
            let mut uid = 1000u32;
            let mut label = "remote".to_string();
            let mut allowed_seats = Vec::new();
            let mut can_exec = true;
            let mut ttl_secs: Option<u64> = None;
            let mut as_json = false;

            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state" => {
                        state_dir = Some(PathBuf::from(next_arg(rest, &mut i, "--state")?));
                    }
                    "--uid" => {
                        let v = next_arg(rest, &mut i, "--uid")?;
                        uid = v
                            .parse::<u32>()
                            .map_err(|_| format!("invalid --uid '{v}'"))?;
                    }
                    "--label" => label = next_arg(rest, &mut i, "--label")?,
                    "--seats" => {
                        let v = next_arg(rest, &mut i, "--seats")?;
                        for part in v.split(',').filter(|s| !s.is_empty()) {
                            allowed_seats.push(
                                part.parse::<u32>()
                                    .map_err(|_| format!("invalid seat number '{part}'"))?,
                            );
                        }
                    }
                    "--no-exec" => can_exec = false,
                    "--ttl" => {
                        let v = next_arg(rest, &mut i, "--ttl")?;
                        ttl_secs = Some(
                            v.parse::<u64>()
                                .map_err(|_| format!("invalid --ttl '{v}'"))?,
                        );
                    }
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for token create: {other}")),
                }
                i += 1;
            }
            let state_dir = state_dir.ok_or("missing required --state <DIR>")?;
            let reply = send_control_request(
                &state_dir,
                ControlRequest::CreateToken {
                    uid,
                    label,
                    allowed_seats,
                    can_exec,
                    ttl_secs,
                },
            )
            .await?;
            match reply {
                ControlReply::TokenCreated { record, token } => {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "id": record.id,
                                "token": token,
                                "uid": record.uid,
                                "allowed_seats": record.allowed_seats,
                                "can_exec": record.can_exec,
                                "expires_at": record.expires_at,
                            }))
                            .unwrap()
                        );
                    } else {
                        println!("id={}\ntoken={}", record.id, token);
                    }
                    Ok(0)
                }
                ControlReply::Error { message } => Err(message),
                other => Err(format!("unexpected control reply: {other:?}")),
            }
        }
        "list" => {
            let mut state_dir: Option<PathBuf> = None;
            let mut as_json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state" => {
                        state_dir = Some(PathBuf::from(next_arg(rest, &mut i, "--state")?));
                    }
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for token list: {other}")),
                }
                i += 1;
            }
            let state_dir = state_dir.ok_or("missing required --state <DIR>")?;
            let reply = send_control_request(&state_dir, ControlRequest::ListTokens).await?;
            match reply {
                ControlReply::Tokens { tokens } => {
                    if as_json {
                        println!("{}", serde_json::to_string_pretty(&tokens).unwrap());
                    } else {
                        for t in tokens {
                            println!(
                                "{} uid={} label={} seats={:?} exec={} revoked={} expires_at={:?}",
                                t.id,
                                t.uid,
                                t.label,
                                t.allowed_seats,
                                t.can_exec,
                                t.revoked,
                                t.expires_at
                            );
                        }
                    }
                    Ok(0)
                }
                ControlReply::Error { message } => Err(message),
                other => Err(format!("unexpected control reply: {other:?}")),
            }
        }
        "revoke" => {
            let mut state_dir: Option<PathBuf> = None;
            let mut id: Option<String> = None;
            let mut as_json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state" => {
                        state_dir = Some(PathBuf::from(next_arg(rest, &mut i, "--state")?));
                    }
                    "--json" => as_json = true,
                    other if !other.starts_with('-') && id.is_none() => {
                        id = Some(other.to_string())
                    }
                    other => return Err(format!("unknown arg for token revoke: {other}")),
                }
                i += 1;
            }
            let state_dir = state_dir.ok_or("missing required --state <DIR>")?;
            let id_or_prefix = id.ok_or("missing token id/prefix")?;
            let reply =
                send_control_request(&state_dir, ControlRequest::RevokeToken { id_or_prefix })
                    .await?;
            match reply {
                ControlReply::Revoked {
                    token_ids,
                    disconnected_clients,
                } => {
                    if as_json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "token_ids": token_ids,
                                "disconnected_clients": disconnected_clients,
                            }))
                            .unwrap()
                        );
                    } else {
                        println!(
                            "revoked={:?} disconnected_clients={}",
                            token_ids, disconnected_clients
                        );
                    }
                    Ok(0)
                }
                ControlReply::Error { message } => Err(message),
                other => Err(format!("unexpected control reply: {other:?}")),
            }
        }
        other => Err(format!("unknown token subcommand '{other}'")),
    }
}

async fn cmd_inspect(args: &[String]) -> Result<i32, String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut as_json = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => state_dir = Some(PathBuf::from(next_arg(args, &mut i, "--state")?)),
            "--json" => as_json = true,
            other => return Err(format!("unknown flag for inspect: {other}")),
        }
        i += 1;
    }
    let state_dir = state_dir.ok_or("missing required --state <DIR>")?;
    let reply = send_control_request(&state_dir, ControlRequest::Inspect).await?;
    match reply {
        ControlReply::Inspect(info) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&info).unwrap());
            } else {
                println!(
                    "instance={} release={} stage={} boot_healthy={} root={:?} epoch={} entry={:?} wasm_path={:?} release_seq={:?} wasm_sha384={:?} fallback={:?} pids={:?} ptys={:?}",
                    info.instance_id,
                    info.release_id,
                    info.stage,
                    info.boot_healthy,
                    info.root_volume,
                    info.root_epoch,
                    info.boot_entry_id,
                    info.kernel_wasm_path,
                    info.kernel_release_seq,
                    info.kernel_wasm_sha384,
                    info.boot_fallback_used,
                    info.pids,
                    info.pty_numbers
                );
            }
            Ok(0)
        }
        ControlReply::Error { message } => Err(message),
        other => Err(format!("unexpected control reply: {other:?}")),
    }
}

async fn cmd_kubelet(args: &[String]) -> Result<i32, String> {
    let sub = args.first().map(String::as_str).ok_or(
        "expected subcommand: kubelet enroll | run | submit | cancel | status | revoke-node",
    )?;
    let rest = &args[1..];
    match sub {
        "enroll" => {
            let mut state_dir: Option<PathBuf> = None;
            let mut url: Option<String> = None;
            let mut bootstrap_token: Option<String> = None;
            let mut bootstrap_file: Option<PathBuf> = None;
            let mut tls_profile: Option<String> = None;
            let mut ca_cert: Option<PathBuf> = None;
            let mut as_json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state" => {
                        state_dir = Some(PathBuf::from(next_arg(rest, &mut i, "--state")?));
                    }
                    "--url" => url = Some(next_arg(rest, &mut i, "--url")?),
                    "--bootstrap-token" => {
                        bootstrap_token = Some(next_arg(rest, &mut i, "--bootstrap-token")?);
                    }
                    "--bootstrap-token-file" => {
                        bootstrap_file = Some(PathBuf::from(next_arg(
                            rest,
                            &mut i,
                            "--bootstrap-token-file",
                        )?));
                    }
                    "--tls-profile" => {
                        tls_profile = Some(next_arg(rest, &mut i, "--tls-profile")?);
                    }
                    "--ca-cert" => {
                        ca_cert = Some(PathBuf::from(next_arg(rest, &mut i, "--ca-cert")?));
                    }
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for kubelet enroll: {other}")),
                }
                i += 1;
            }
            let state_dir = state_dir.ok_or("missing required --state <DIR>")?;
            let url = url.ok_or("missing required --url <URL>")?;
            let tls_config = parse_cli_tls_config(tls_profile.as_deref(), ca_cert.as_deref())?;
            let token = if let Some(t) = bootstrap_token {
                t
            } else if let Some(p) = bootstrap_file {
                std::fs::read_to_string(&p)
                    .map_err(|e| format!("read {}: {e}", p.display()))?
                    .trim()
                    .to_string()
            } else {
                return Err("missing --bootstrap-token or --bootstrap-token-file".into());
            };
            let en = enroll_native_node_with_tls(&state_dir, &url, &token, tls_config).await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "node_id": en.node_id,
                        "cluster": en.cluster,
                        "tenant": en.tenant,
                        "enrollment_id": en.enrollment_id,
                        "instance_id": en.instance_id,
                        "ns": en.ns,
                        "expires": en.expires,
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "enrolled node={} cluster={} enrollment_id={} instance_id={}",
                    en.node_id, en.cluster, en.enrollment_id, en.instance_id
                );
            }
            Ok(0)
        }
        "run" => {
            let mut state_dir: Option<PathBuf> = None;
            let mut trust_path: Option<PathBuf> = None;
            let mut allow_unsigned_dev = false;
            let mut lease_ttl_secs = 15u64;
            let mut labels: BTreeMap<String, String> = BTreeMap::new();
            let mut cpu_millicores: Option<u64> = None;
            let mut memory_mib: Option<u64> = None;
            let mut ephemeral_mib: Option<u64> = None;
            let mut max_pods: Option<u32> = None;
            let mut region: Option<String> = None;
            let mut zone: Option<String> = None;
            let mut ready_file: Option<PathBuf> = None;
            let mut url_override: Option<String> = None;
            let mut tls_profile: Option<String> = None;
            let mut ca_cert: Option<PathBuf> = None;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state" => {
                        state_dir = Some(PathBuf::from(next_arg(rest, &mut i, "--state")?));
                    }
                    "--trust" => {
                        trust_path = Some(PathBuf::from(next_arg(rest, &mut i, "--trust")?));
                    }
                    "--allow-unsigned-dev" => allow_unsigned_dev = true,
                    "--url" => url_override = Some(next_arg(rest, &mut i, "--url")?),
                    "--lease-ttl" => {
                        let v = next_arg(rest, &mut i, "--lease-ttl")?;
                        lease_ttl_secs = v
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --lease-ttl '{v}'"))?;
                    }
                    "--label" => {
                        let kv = next_arg(rest, &mut i, "--label")?;
                        let (k, v) = kv
                            .split_once('=')
                            .ok_or_else(|| format!("invalid --label '{kv}' (expected K=V)"))?;
                        labels.insert(k.to_string(), v.to_string());
                    }
                    "--cpu-millicores" => {
                        let v = next_arg(rest, &mut i, "--cpu-millicores")?;
                        cpu_millicores = Some(
                            v.parse::<u64>()
                                .map_err(|_| format!("invalid --cpu-millicores '{v}'"))?,
                        );
                    }
                    "--memory-mib" => {
                        let v = next_arg(rest, &mut i, "--memory-mib")?;
                        memory_mib = Some(
                            v.parse::<u64>()
                                .map_err(|_| format!("invalid --memory-mib '{v}'"))?,
                        );
                    }
                    "--ephemeral-mib" => {
                        let v = next_arg(rest, &mut i, "--ephemeral-mib")?;
                        ephemeral_mib = Some(
                            v.parse::<u64>()
                                .map_err(|_| format!("invalid --ephemeral-mib '{v}'"))?,
                        );
                    }
                    "--max-pods" => {
                        let v = next_arg(rest, &mut i, "--max-pods")?;
                        max_pods = Some(
                            v.parse::<u32>()
                                .map_err(|_| format!("invalid --max-pods '{v}'"))?,
                        );
                    }
                    "--region" => region = Some(next_arg(rest, &mut i, "--region")?),
                    "--zone" => zone = Some(next_arg(rest, &mut i, "--zone")?),
                    "--ready-file" => {
                        ready_file = Some(PathBuf::from(next_arg(rest, &mut i, "--ready-file")?));
                    }
                    "--tls-profile" => {
                        tls_profile = Some(next_arg(rest, &mut i, "--tls-profile")?);
                    }
                    "--ca-cert" => {
                        ca_cert = Some(PathBuf::from(next_arg(rest, &mut i, "--ca-cert")?));
                    }
                    other => return Err(format!("unknown flag for kubelet run: {other}")),
                }
                i += 1;
            }
            let state_dir = state_dir.ok_or("missing required --state <DIR>")?;
            let tls_config = parse_cli_tls_config(tls_profile.as_deref(), ca_cert.as_deref())?;
            let mut enroll = NodeEnrollment::load(&enrollment_path(&state_dir))?;
            if let Some(u) = url_override {
                enroll.set_endpoint(&u)?;
            }
            let mut opts = NativeKubeletRunOptions::new(state_dir);
            opts.trust_path = trust_path;
            opts.allow_unsigned_dev = allow_unsigned_dev;
            opts.lease_ttl_secs = lease_ttl_secs;
            opts.labels = labels;
            if let Some(c) = cpu_millicores {
                opts.capacity.cpu_millicores = c;
            }
            if let Some(m) = memory_mib {
                opts.capacity.memory_bytes = m.saturating_mul(1024 * 1024);
            }
            if let Some(e) = ephemeral_mib {
                opts.capacity.ephemeral_bytes = e.saturating_mul(1024 * 1024);
            }
            if let Some(p) = max_pods {
                opts.capacity.max_pods = p;
            }
            opts.region = region;
            opts.zone = zone;
            opts.ready_file = ready_file;
            opts.tls_config = tls_config;

            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let stop_tx_sig = stop_tx.clone();
            tokio::spawn(async move {
                let mut sigterm =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                }
                let _ = stop_tx_sig.send(true);
            });

            run_native_kubelet_loop(enroll, opts, stop_rx).await?;
            Ok(0)
        }
        "status" => {
            let mut state_dir: Option<PathBuf> = None;
            let mut tls_profile: Option<String> = None;
            let mut ca_cert: Option<PathBuf> = None;
            let mut as_json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--state" => {
                        state_dir = Some(PathBuf::from(next_arg(rest, &mut i, "--state")?));
                    }
                    "--tls-profile" => {
                        tls_profile = Some(next_arg(rest, &mut i, "--tls-profile")?);
                    }
                    "--ca-cert" => {
                        ca_cert = Some(PathBuf::from(next_arg(rest, &mut i, "--ca-cert")?));
                    }
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for kubelet status: {other}")),
                }
                i += 1;
            }
            let state_dir = state_dir.ok_or("missing required --state <DIR>")?;
            let tls_config = parse_cli_tls_config(tls_profile.as_deref(), ca_cert.as_deref())?;
            let path = enrollment_path(&state_dir);
            if !path.exists() {
                if as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "enrolled": false
                        }))
                        .unwrap()
                    );
                } else {
                    println!("enrolled=false");
                }
                return Ok(0);
            }
            let en = NodeEnrollment::load(&path)?;
            let mut client = HttpClusterClient::from_enrollment(&en)?;
            if let Some(cfg) = tls_config {
                client = client.with_tls_config(cfg);
            }
            let grant = os_cluster_state::ClusterGrant {
                tenant: en.tenant.clone(),
                owner: format!("node:{}", en.node_id),
                admin: false,
                scope: en.scope.clone(),
            };
            let clock = Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(1_700_000_000)
            });
            let sub = os_task_sdk::client::TaskSubmitter::new(client, grant, clock);
            let nodes = sub.list_nodes().await.unwrap_or_default();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "enrolled": true,
                        "node_id": en.node_id,
                        "cluster": en.cluster,
                        "tenant": en.tenant,
                        "enrollment_id": en.enrollment_id,
                        "nodes": nodes,
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "enrolled=true node={} cluster={} tenant={} live_nodes={}",
                    en.node_id,
                    en.cluster,
                    en.tenant,
                    nodes.len()
                );
            }
            Ok(0)
        }
        "submit" => {
            let mut url: Option<String> = None;
            let mut token: Option<String> = None;
            let mut instance_id: Option<String> = None;
            let mut tenant: Option<String> = None;
            let mut cluster = "default".to_string();
            let mut spec_file: Option<PathBuf> = None;
            let mut tls_profile: Option<String> = None;
            let mut ca_cert: Option<PathBuf> = None;
            let mut wait = false;
            let mut as_json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--url" => url = Some(next_arg(rest, &mut i, "--url")?),
                    "--token" => token = Some(next_arg(rest, &mut i, "--token")?),
                    "--instance" => instance_id = Some(next_arg(rest, &mut i, "--instance")?),
                    "--tenant" => tenant = Some(next_arg(rest, &mut i, "--tenant")?),
                    "--cluster" => cluster = next_arg(rest, &mut i, "--cluster")?,
                    "--spec" => spec_file = Some(PathBuf::from(next_arg(rest, &mut i, "--spec")?)),
                    "--tls-profile" => {
                        tls_profile = Some(next_arg(rest, &mut i, "--tls-profile")?);
                    }
                    "--ca-cert" => {
                        ca_cert = Some(PathBuf::from(next_arg(rest, &mut i, "--ca-cert")?));
                    }
                    "--wait" => wait = true,
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for kubelet submit: {other}")),
                }
                i += 1;
            }
            let url = url.ok_or("missing --url")?;
            let token = token.ok_or("missing --token")?;
            let instance_id = instance_id.ok_or("missing --instance")?;
            let tenant = tenant.ok_or("missing --tenant")?;
            let spec_file = spec_file.ok_or("missing --spec")?;
            let tls_config = parse_cli_tls_config(tls_profile.as_deref(), ca_cert.as_deref())?;
            let raw = std::fs::read(&spec_file)
                .map_err(|e| format!("read {}: {e}", spec_file.display()))?;
            let spec: os_task_sdk::TaskSpec =
                serde_json::from_slice(&raw).map_err(|e| format!("parse TaskSpec: {e}"))?;
            let mut client = HttpClusterClient::new(url, cluster, token, instance_id);
            if let Some(cfg) = tls_config {
                client = client.with_tls_config(cfg);
            }
            let grant = os_cluster_state::ClusterGrant {
                tenant,
                owner: "cli".into(),
                admin: true,
                scope: abi::auth_v2::RemoteScope::full(),
            };
            let clock = Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(1_700_000_000)
            });
            let submitter = os_task_sdk::client::TaskSubmitter::new(client, grant, clock);
            let rev = submitter
                .submit_task(&spec)
                .await
                .map_err(|e| format!("submit_task: {e}"))?;
            if wait {
                let res = submitter
                    .wait_task(
                        &spec.workload_id,
                        || Box::pin(tokio::time::sleep(Duration::from_millis(200))),
                        (spec.timeout_secs.max(10) * 5) as usize,
                    )
                    .await
                    .map_err(|e| format!("wait_task: {e}"))?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                } else {
                    println!(
                        "workload={} exit={} node={} out={:?}",
                        res.record.workload_id,
                        res.record.exit_code,
                        res.record.node_id,
                        res.record.output_ref
                    );
                }
            } else if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "workload_id": spec.workload_id,
                        "workload": rev,
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "submitted workload={} state={}",
                    spec.workload_id, rev.desired_state
                );
            }
            Ok(0)
        }
        "cancel" => {
            let mut url: Option<String> = None;
            let mut token: Option<String> = None;
            let mut instance_id: Option<String> = None;
            let mut tenant: Option<String> = None;
            let mut cluster = "default".to_string();
            let mut wid: Option<String> = None;
            let mut tls_profile: Option<String> = None;
            let mut ca_cert: Option<PathBuf> = None;
            let mut as_json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--url" => url = Some(next_arg(rest, &mut i, "--url")?),
                    "--token" => token = Some(next_arg(rest, &mut i, "--token")?),
                    "--instance" => instance_id = Some(next_arg(rest, &mut i, "--instance")?),
                    "--tenant" => tenant = Some(next_arg(rest, &mut i, "--tenant")?),
                    "--cluster" => cluster = next_arg(rest, &mut i, "--cluster")?,
                    "--tls-profile" => {
                        tls_profile = Some(next_arg(rest, &mut i, "--tls-profile")?);
                    }
                    "--ca-cert" => {
                        ca_cert = Some(PathBuf::from(next_arg(rest, &mut i, "--ca-cert")?));
                    }
                    "--json" => as_json = true,
                    other if !other.starts_with('-') && wid.is_none() => {
                        wid = Some(other.to_string());
                    }
                    other => return Err(format!("unknown arg for kubelet cancel: {other}")),
                }
                i += 1;
            }
            let url = url.ok_or("missing --url")?;
            let token = token.ok_or("missing --token")?;
            let instance_id = instance_id.ok_or("missing --instance")?;
            let tenant = tenant.ok_or("missing --tenant")?;
            let wid = wid.ok_or("missing <WORKLOAD_ID>")?;
            let tls_config = parse_cli_tls_config(tls_profile.as_deref(), ca_cert.as_deref())?;
            let mut client = HttpClusterClient::new(url, cluster, token, instance_id);
            if let Some(cfg) = tls_config {
                client = client.with_tls_config(cfg);
            }
            let grant = os_cluster_state::ClusterGrant {
                tenant,
                owner: "cli".into(),
                admin: true,
                scope: abi::auth_v2::RemoteScope::full(),
            };
            let clock = Arc::new(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(1_700_000_000)
            });
            let submitter = os_task_sdk::client::TaskSubmitter::new(client, grant, clock);
            submitter
                .cancel_task(&wid, "canceled via os-native kubelet cancel")
                .await
                .map_err(|e| format!("cancel_task: {e}"))?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "workload_id": wid,
                        "canceled": true,
                    }))
                    .unwrap()
                );
            } else {
                println!("canceled workload={wid}");
            }
            Ok(0)
        }
        "revoke-node" => {
            let mut url: Option<String> = None;
            let mut cookie: Option<String> = None;
            let mut instance_id: Option<String> = None;
            let mut host_proof: Option<String> = None;
            let mut node_id: Option<String> = None;
            let mut enrollment_id: Option<String> = None;
            let mut tls_profile: Option<String> = None;
            let mut ca_cert: Option<PathBuf> = None;
            let mut as_json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--url" => url = Some(next_arg(rest, &mut i, "--url")?),
                    "--cookie" => cookie = Some(next_arg(rest, &mut i, "--cookie")?),
                    "--instance" => instance_id = Some(next_arg(rest, &mut i, "--instance")?),
                    "--host-proof" => host_proof = Some(next_arg(rest, &mut i, "--host-proof")?),
                    "--node" => node_id = Some(next_arg(rest, &mut i, "--node")?),
                    "--enrollment" => {
                        enrollment_id = Some(next_arg(rest, &mut i, "--enrollment")?);
                    }
                    "--tls-profile" => {
                        tls_profile = Some(next_arg(rest, &mut i, "--tls-profile")?);
                    }
                    "--ca-cert" => {
                        ca_cert = Some(PathBuf::from(next_arg(rest, &mut i, "--ca-cert")?));
                    }
                    "--json" => as_json = true,
                    other => return Err(format!("unknown flag for kubelet revoke-node: {other}")),
                }
                i += 1;
            }
            let url = url.ok_or("missing --url")?;
            let cookie = cookie.ok_or("missing --cookie")?;
            let instance_id = instance_id.ok_or("missing --instance")?;
            let host_proof = host_proof.ok_or("missing --host-proof")?;
            let node_id = node_id.ok_or("missing --node")?;
            let tls_config = parse_cli_tls_config(tls_profile.as_deref(), ca_cert.as_deref())?;
            let mut auth_client = NativeServiceAuthClient::new(url);
            if let Some(cfg) = tls_config {
                auth_client = auth_client.with_tls_config(cfg);
            }
            let revoked = auth_client
                .revoke_node(&cookie, &instance_id, &host_proof, &node_id, enrollment_id)
                .await?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "node_id": node_id,
                        "revoked": revoked,
                    }))
                    .unwrap()
                );
            } else {
                println!("revoked node={node_id} count={revoked}");
            }
            Ok(0)
        }
        other => Err(format!("unknown kubelet subcommand '{other}'")),
    }
}

async fn cmd_varlink_call(args: &[String]) -> Result<i32, String> {
    let opts = parse_varlink_call_cli_args(args)?;
    let result = execute_varlink_call(&opts).await?;
    match result.response {
        os_varlink::VarlinkResponse::Reply(reply) => {
            let rendered = if opts.compact_json {
                serde_json::to_string(&reply.parameters)
            } else {
                serde_json::to_string_pretty(&reply.parameters)
            }
            .map_err(|e| format!("format Varlink reply JSON: {e}"))?;
            println!("{rendered}");
            Ok(0)
        }
        os_varlink::VarlinkResponse::Error(err) => {
            let params_json =
                serde_json::to_string(&err.parameters).unwrap_or_else(|_| "{}".to_owned());
            Err(format!("varlink error {}: {params_json}", err.error))
        }
    }
}

fn write_bootstrap_token(
    store: &os_native::TokenStore,
    path: &std::path::Path,
) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("create bootstrap token {}: {e}", path.display()))?;
    publish_bootstrap_token(store, |secret| {
        writeln!(file, "{secret}")?;
        file.sync_all()
    })
}

fn publish_bootstrap_token(
    store: &os_native::TokenStore,
    persist: impl FnOnce(&str) -> std::io::Result<()>,
) -> Result<(), String> {
    let (record, secret) = store.create_token(0, "bootstrap".into(), Vec::new(), true, None)?;
    if let Err(write_error) = persist(&secret) {
        store
            .revoke_token(&record.id)
            .map_err(|e| format!("write bootstrap token: {write_error}; revoke: {e}"))?;
        return Err(format!("write bootstrap token: {write_error}"));
    }
    Ok(())
}

#[test]
fn bootstrap_token_exclusive_creation_and_revocation() {
    let dir = std::env::temp_dir().join(os_native::dev_backend::new_uuid_v4());
    std::fs::create_dir(&dir).unwrap();
    let store = os_native::TokenStore::new(&dir);
    let file = dir.join("file");
    std::fs::write(&file, b"untouched").unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&file, &link).unwrap();
    for p in [&file, &link] {
        assert!(write_bootstrap_token(&store, p).is_err());
    }
    assert_eq!(std::fs::read(file).unwrap(), b"untouched");
    assert!(store.list_tokens().unwrap().is_empty());
    let mut token = String::new();
    assert!(
        publish_bootstrap_token(&store, |secret| {
            token = secret.to_owned();
            Err(std::io::Error::other("disk full"))
        })
        .is_err()
    );
    assert!(store.list_tokens().unwrap()[0].revoked);
    assert!(store.authenticate(&token).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_varlink_tls_flags_fail_closed_when_incomplete() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = std::env::temp_dir().join(os_native::dev_backend::new_uuid_v4());
    let args: Vec<String> = vec![
        "--bundle".into(),
        dir.display().to_string(),
        "--state".into(),
        dir.display().to_string(),
        "--varlink-tls-listen".into(),
        "127.0.0.1:0".into(),
    ];
    let err = rt.block_on(cmd_run(&args)).unwrap_err();
    assert!(err.contains("--varlink-tls-cert"));

    let args2: Vec<String> = vec![
        "--bundle".into(),
        dir.display().to_string(),
        "--state".into(),
        dir.display().to_string(),
        "--varlink-iam-config".into(),
        "/nonexistent/iam.json".into(),
    ];
    let err2 = rt.block_on(cmd_run(&args2)).unwrap_err();
    assert!(err2.contains("--varlink-tls-listen"));

    assert_eq!(resolve_tpm2_device_spec(Some("sim")), "sim");
    assert_eq!(
        resolve_tpm2_device_spec(Some("swtpm:127.0.0.1:2321")),
        "swtpm:127.0.0.1:2321"
    );
}

#[test]
fn cli_varlink_call_subcommand_parses_and_rejects_incomplete_flags() {
    assert!(usage().contains("os-native varlink-call"));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let missing_addr: Vec<String> = vec!["io.systemd.Boot.GetStatus".into()];
    let err1 = rt.block_on(cmd_varlink_call(&missing_addr)).unwrap_err();
    assert!(err1.contains("--addr"));

    let missing_jwt: Vec<String> = vec![
        "--addr".into(),
        "127.0.0.1:8443".into(),
        "--ca-cert".into(),
        "/nonexistent/ca.pem".into(),
        "--org-id".into(),
        "org:acme".into(),
        "io.systemd.Boot.GetStatus".into(),
    ];
    let err2 = rt.block_on(cmd_varlink_call(&missing_jwt)).unwrap_err();
    assert!(err2.contains("--bearer-jwt"));

    let bad_method: Vec<String> = vec![
        "--addr".into(),
        "127.0.0.1:8443".into(),
        "--ca-cert".into(),
        "/nonexistent/ca.pem".into(),
        "--bearer-jwt".into(),
        "a.b.c".into(),
        "--org-id".into(),
        "org:acme".into(),
        "NotQualified".into(),
    ];
    let err3 = rt.block_on(cmd_varlink_call(&bad_method)).unwrap_err();
    assert!(err3.contains("INTERFACE.METHOD"));
}
