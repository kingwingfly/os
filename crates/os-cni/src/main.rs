//! Standalone CNI v1.0.0 plugin binary (`os-cni`).
//!
//! Invoked per CNI specification with `CNI_COMMAND=VERSION|ADD|CHECK|DEL`, `CNI_CONTAINERID`,
//! `CNI_NETNS`, `CNI_IFNAME`, `CNI_ARGS`, and JSON network config on stdin.

use abi::auth_v2::RemoteScope;
use os_cluster_state::ClusterGrant;
use os_cni::OsCniPlugin;
use os_cni::http::HttpClusterStore;
use os_cni::keepalive::CniLeaseKeeper;
use os_cni::netns::{LinuxTunNetnsDriver, NetnsDriver, UserspaceNetnsDriver};
use os_cni::spec::{
    CNI_ERR_INVALID_CONFIG, CNI_ERR_IO_FAILURE, CNI_STDIN_MAX_BYTES, CniCommand, CniEnv, CniError,
    CniNetConfig, CniVersionResult, DriverMode, TOKEN_FILE_MAX_BYTES, read_file_nofollow,
    validate_no_symlinks_on_existing_path, validate_path_no_traversal,
};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn emit_error_and_exit(err: &CniError) -> ! {
    match serde_json::to_string(err) {
        Ok(json) => println!("{json}"),
        Err(_) => {
            println!("{{\"cniVersion\":\"1.0.0\",\"code\":100,\"msg\":\"serialization error\"}}")
        }
    }
    std::process::exit(1);
}

fn read_bounded_stdin() -> Result<Vec<u8>, CniError> {
    let mut buf = Vec::new();
    std::io::stdin()
        .take((CNI_STDIN_MAX_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CniError::new(CNI_ERR_IO_FAILURE, "failed to read stdin", e.to_string()))?;
    if buf.len() > CNI_STDIN_MAX_BYTES {
        return Err(CniError::new(
            CNI_ERR_INVALID_CONFIG,
            "stdin config too large",
            format!("exceeded {CNI_STDIN_MAX_BYTES} bytes"),
        ));
    }
    Ok(buf)
}

fn run_keepalive(args: &[String]) {
    let mut state_dir = PathBuf::from("/var/lib/os-cni");
    let mut endpoint_url: Option<String> = None;
    let mut cluster = "default".to_string();
    let mut tenant = "u0".to_string();
    let mut node_id = "node-0".to_string();
    let mut token: Option<String> = None;
    let mut token_file: Option<String> = None;
    let mut instance_id: Option<String> = None;
    let mut driver_mode = DriverMode::Auto;
    let mut interval_secs: u64 = 15;
    let mut allow_insecure_http = false;

    let mut i = 0;
    while i < args.len() {
        let next = |idx: &mut usize, flag: &str| -> String {
            *idx += 1;
            args.get(*idx).cloned().unwrap_or_else(|| {
                emit_error_and_exit(&CniError::new(
                    CNI_ERR_INVALID_CONFIG,
                    "missing flag value",
                    flag,
                ))
            })
        };
        match args[i].as_str() {
            "--state-dir" => state_dir = PathBuf::from(next(&mut i, "--state-dir")),
            "--endpoint-url" => endpoint_url = Some(next(&mut i, "--endpoint-url")),
            "--cluster" => cluster = next(&mut i, "--cluster"),
            "--tenant" => tenant = next(&mut i, "--tenant"),
            "--node-id" => node_id = next(&mut i, "--node-id"),
            "--token" => token = Some(next(&mut i, "--token")),
            "--token-file" => token_file = Some(next(&mut i, "--token-file")),
            "--instance-id" => instance_id = Some(next(&mut i, "--instance-id")),
            "--driver" => {
                driver_mode = match next(&mut i, "--driver").as_str() {
                    "userspace" => DriverMode::Userspace,
                    "linux" => DriverMode::Linux,
                    "auto" => DriverMode::Auto,
                    other => emit_error_and_exit(&CniError::new(
                        CNI_ERR_INVALID_CONFIG,
                        "invalid --driver",
                        other,
                    )),
                };
            }
            "--interval-secs" => {
                interval_secs = next(&mut i, "--interval-secs")
                    .parse::<u64>()
                    .unwrap_or(15)
                    .clamp(1, 300);
            }
            "--allow-insecure-http" => allow_insecure_http = true,
            other => emit_error_and_exit(&CniError::new(
                CNI_ERR_INVALID_CONFIG,
                "unknown keepalive flag",
                other,
            )),
        }
        i += 1;
    }

    if let Err(e) = validate_path_no_traversal(&state_dir, "stateDir") {
        emit_error_and_exit(&e);
    }
    let endpoint_url = match endpoint_url {
        Some(u) if !u.trim().is_empty() => u,
        _ => emit_error_and_exit(&CniError::new(
            CNI_ERR_INVALID_CONFIG,
            "missing --endpoint-url",
            "os-cni keepalive requires --endpoint-url",
        )),
    };
    let resolved_token = if let Some(t) = token.filter(|s| !s.trim().is_empty()) {
        Some(t.trim().to_string())
    } else if let Some(tf) = token_file {
        let p = Path::new(&tf);
        if let Err(e) = validate_path_no_traversal(p, "tokenFile")
            .and_then(|_| validate_no_symlinks_on_existing_path(p, "tokenFile"))
        {
            emit_error_and_exit(&e);
        }
        let raw = match read_file_nofollow(p, TOKEN_FILE_MAX_BYTES, "tokenFile") {
            Ok(b) => b,
            Err(e) => emit_error_and_exit(&e),
        };
        let s = match String::from_utf8(raw) {
            Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => emit_error_and_exit(&CniError::new(
                CNI_ERR_INVALID_CONFIG,
                "invalid --token-file",
                "must be non-empty UTF-8",
            )),
        };
        Some(s)
    } else {
        None
    };

    let store = Arc::new(
        HttpClusterStore::new(
            endpoint_url,
            cluster,
            tenant.clone(),
            resolved_token,
            instance_id,
        )
        .with_allow_insecure_http(allow_insecure_http),
    );
    let grant = ClusterGrant {
        tenant: tenant.clone(),
        owner: format!("cni:{node_id}"),
        admin: false,
        scope: RemoteScope::node_ceiling(&node_id),
    };
    let driver: Arc<dyn NetnsDriver> = match driver_mode {
        DriverMode::Userspace => Arc::new(UserspaceNetnsDriver),
        DriverMode::Auto | DriverMode::Linux => Arc::new(LinuxTunNetnsDriver { mode: driver_mode }),
    };
    let mut keeper = CniLeaseKeeper::new(store, grant, state_dir, tenant, node_id, driver);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Err(e) = rt.block_on(keeper.run_until(
        Duration::from_secs(interval_secs),
        std::future::pending::<()>(),
    )) {
        emit_error_and_exit(&e);
    }
}

fn main() {
    let cli_args: Vec<String> = std::env::args().collect();
    if cli_args.get(1).map(String::as_str) == Some("keepalive") {
        run_keepalive(&cli_args[2..]);
        return;
    }

    let env = CniEnv::from_process_env();
    let cmd = match env.validate() {
        Ok(c) => c,
        Err(e) => emit_error_and_exit(&e),
    };
    if cmd == CniCommand::Version {
        let out = serde_json::to_string(&CniVersionResult::default()).unwrap();
        println!("{out}");
        return;
    }

    let stdin_bytes = match read_bounded_stdin() {
        Ok(b) => b,
        Err(e) => emit_error_and_exit(&e),
    };
    let cfg = match CniNetConfig::parse_json(&stdin_bytes) {
        Ok(c) => c,
        Err(e) => emit_error_and_exit(&e),
    };

    let endpoint_url = match cfg.endpoint_url.clone() {
        Some(u) if !u.trim().is_empty() => u,
        _ => emit_error_and_exit(&CniError::new(
            CNI_ERR_INVALID_CONFIG,
            "missing endpointUrl",
            "os-cni CLI requires endpointUrl pointing at the ClusterState /api/cluster/rpc endpoint",
        )),
    };
    let token = match cfg.resolve_token() {
        Ok(t) => t,
        Err(e) => emit_error_and_exit(&e),
    };

    let store = Arc::new(
        HttpClusterStore::new(
            endpoint_url,
            cfg.cluster.clone(),
            cfg.tenant.clone(),
            token,
            cfg.instance_id.clone(),
        )
        .with_allow_insecure_http(cfg.allow_insecure_http),
    );
    let grant = ClusterGrant {
        tenant: cfg.tenant.clone(),
        owner: format!("cni:{}", cfg.node_id),
        admin: false,
        scope: RemoteScope::node_ceiling(&cfg.node_id),
    };
    let plugin = OsCniPlugin::new(store, grant);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    match rt.block_on(plugin.execute(&env, &stdin_bytes)) {
        Ok(Some(out)) => println!("{out}"),
        Ok(None) => {}
        Err(e) => emit_error_and_exit(&e),
    }
}
