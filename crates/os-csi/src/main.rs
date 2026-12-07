//! Standalone `os-csi` daemon CLI (`--endpoint unix://... --mode controller|node|all --node-id ... --state ...`).

use abi::auth_v2::RemoteScope;
use os_cluster_state::ClusterGrant;
mod http;
use http::HttpClusterStore;
use os_csi::controller::{CsiControllerConfig, OsCsiController};
use os_csi::grpc_unix::{CsiGrpcServerHandle, CsiServiceRouter};
use os_csi::node::{CsiNodeConfig, OsCsiNode, StageMode};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

struct CliArgs {
    endpoint: String,
    mode: String,
    node_id: String,
    state_dir: PathBuf,
    store_dir: PathBuf,
    store_is_node_local: bool,
    tenant: String,
    stage_mode: StageMode,
    fuse_allow_other: bool,
    allow_insecure_http: bool,
    key_bundle_path: Option<PathBuf>,
    strict_encryption: bool,
    cluster_endpoint: String,
    cluster: String,
    token: String,
    instance_id: String,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut endpoint = String::from("unix:///run/os-csi/csi.sock");
    let mut mode = String::from("all");
    let mut node_id = String::from("node-0");
    let mut state_dir = PathBuf::from("/var/lib/os-csi");
    let mut tenant = std::env::var("OS_CSI_TENANT").unwrap_or_else(|_| "u0".into());
    let mut store_dir = std::env::var_os("OS_CSI_STORE_DIR").map(PathBuf::from);
    let mut cluster_endpoint = std::env::var("OS_CSI_CLUSTER_ENDPOINT").ok();
    let mut cluster = std::env::var("OS_CSI_CLUSTER").unwrap_or_else(|_| "default".into());
    let mut token = std::env::var("OS_CSI_TOKEN").ok();
    let mut token_file = std::env::var("OS_CSI_TOKEN_FILE").ok();
    let mut instance_id = std::env::var("OS_CSI_INSTANCE_ID").ok();
    let mut stage_mode = StageMode::Auto;
    let mut fuse_allow_other = false;
    let mut allow_insecure_http = false;
    let mut key_bundle_path = std::env::var_os("OS_CSI_KEY_BUNDLE").map(PathBuf::from);
    let mut strict_encryption = std::env::var("OS_CSI_STRICT_ENCRYPTION")
        .is_ok_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--store-dir" => {
                store_dir = Some(PathBuf::from(
                    args.next()
                        .ok_or("missing shared backing store directory")?,
                ))
            }
            "--cluster-endpoint" => {
                cluster_endpoint = Some(args.next().ok_or("missing cluster endpoint")?)
            }
            "--cluster" => cluster = args.next().ok_or("missing cluster name")?,
            "--token" | "--process-token" | "--bearer-token" => {
                token = Some(args.next().ok_or("missing token")?)
            }
            "--token-file" => token_file = Some(args.next().ok_or("missing token file")?),
            "--instance-id" => instance_id = Some(args.next().ok_or("missing instance id")?),
            "--endpoint" => endpoint = args.next().ok_or("missing --endpoint value")?,
            "--mode" => mode = args.next().ok_or("missing --mode value")?,
            "--node-id" => node_id = args.next().ok_or("missing --node-id value")?,
            "--state" => state_dir = PathBuf::from(args.next().ok_or("missing --state value")?),
            "--tenant" => tenant = args.next().ok_or("missing --tenant value")?,
            "--stage-mode" => {
                let raw = args.next().ok_or("missing --stage-mode value")?;
                stage_mode =
                    StageMode::parse(&raw).ok_or_else(|| format!("invalid --stage-mode: {raw}"))?;
            }
            "--fuse-allow-other" => fuse_allow_other = true,
            "--allow-insecure-http" => allow_insecure_http = true,
            "--key-bundle" => {
                key_bundle_path = Some(PathBuf::from(
                    args.next().ok_or("missing --key-bundle path")?,
                ))
            }
            "--strict-encryption" => strict_encryption = true,
            "--help" | "-h" => {
                println!(
                    "os-csi --endpoint unix://<path> --mode controller|node|all --node-id <id> --state <dir> --cluster-endpoint http://127.0.0.1:<port> --cluster <name> (--token <token> | --token-file <path>) --instance-id <id> [--store-dir <shared backing dir>] [--tenant u0] [--stage-mode auto|fuse|host-subvol] [--fuse-allow-other] [--allow-insecure-http]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if !matches!(mode.as_str(), "controller" | "node" | "all") {
        return Err(format!(
            "invalid --mode '{mode}' (expected controller|node|all)"
        ));
    }
    let token = match (token, token_file) {
        (Some(t), None) => t,
        (None, Some(path)) => {
            let mut s = String::new();
            std::fs::File::open(path)
                .and_then(|f| f.take(16385).read_to_string(&mut s))
                .map_err(|e| format!("read cluster token: {e}"))?;
            if s.len() > 16384 {
                return Err("token file exceeds size limit".into());
            }
            s.trim_end_matches(['\r', '\n']).to_string()
        }
        _ => return Err("configure one cluster token or token file".into()),
    };
    let cluster_endpoint = cluster_endpoint.ok_or("missing --cluster-endpoint")?;
    let instance_id = instance_id.ok_or("missing --instance-id")?;
    if os_cluster_state::http_url::validate_http_endpoint(&cluster_endpoint, allow_insecure_http)
        .is_err()
        || !os_cluster_state::valid_cluster_name(&cluster)
        || !os_cluster_state::valid_tenant_name(&tenant)
        || token.trim().is_empty()
        || instance_id.trim().is_empty()
    {
        return Err("invalid cluster endpoint, identity or credentials".into());
    }
    let store_is_node_local = store_dir.is_none();
    let store_dir = store_dir.unwrap_or_else(|| state_dir.join("store"));
    Ok(CliArgs {
        store_dir,
        store_is_node_local,
        cluster_endpoint,
        cluster,
        token,
        instance_id,
        endpoint,
        mode,
        node_id,
        state_dir,
        tenant,
        stage_mode,
        fuse_allow_other,
        allow_insecure_http,
        key_bundle_path,
        strict_encryption,
    })
}

fn main() {
    let cli = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("os-csi: {e}");
            std::process::exit(2);
        }
    };
    let sock_str = cli
        .endpoint
        .strip_prefix("unix://")
        .unwrap_or(&cli.endpoint);
    if sock_str.is_empty()
        || sock_str.contains('\0')
        || std::path::Path::new(sock_str)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        eprintln!("os-csi: invalid socket endpoint path: {}", cli.endpoint);
        std::process::exit(2);
    }
    let sock_path = PathBuf::from(sock_str);
    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        eprintln!("os-csi: create socket parent {}: {e}", parent.display());
        std::process::exit(1);
    }

    let store_dir = cli.store_dir;
    let node_state = cli.state_dir.join("node");
    let grant = ClusterGrant {
        tenant: cli.tenant.clone(),
        owner: format!("csi:{}", cli.node_id),
        admin: false,
        scope: RemoteScope {
            cluster_read: true,
            cluster_write: true,
            cluster_watch: true,
            cluster_lease: true,
            ..RemoteScope::default()
        },
    };

    let cluster = Arc::new(
        HttpClusterStore::new(
            cli.cluster_endpoint,
            cli.cluster,
            cli.tenant.clone(),
            cli.token,
            cli.instance_id,
        )
        .with_allow_insecure_http(cli.allow_insecure_http),
    );
    let mut ctrl_cfg =
        CsiControllerConfig::new(cli.tenant.clone(), grant.clone(), store_dir.clone());
    if cli.store_is_node_local {
        ctrl_cfg.local_node_topology = Some(cli.node_id.clone());
    }
    if let Some(ref kp) = cli.key_bundle_path {
        if let Err(e) = os_csi::volume_crypto::NativeVolumeKeyBundle::load_from_file_0600(kp) {
            eprintln!(
                "os-csi: invalid or insecure (expected 0600) --key-bundle {}: {e:?}",
                kp.display()
            );
            std::process::exit(2);
        }
        ctrl_cfg.key_bundle_path = Some(kp.clone());
    }
    let ctrl = Arc::new(OsCsiController::new(Arc::clone(&cluster), ctrl_cfg));
    let mut node_cfg = CsiNodeConfig::new(
        cli.node_id.clone(),
        cli.tenant.clone(),
        grant,
        node_state,
        store_dir,
    );
    node_cfg.key_bundle_path = cli.key_bundle_path.clone();
    node_cfg.strict_encryption_policy = cli.strict_encryption;
    node_cfg.stage_mode = cli.stage_mode;
    node_cfg.fuse_allow_other = cli.fuse_allow_other;
    let node = Arc::new(OsCsiNode::new(Arc::clone(&cluster), node_cfg));

    let router = match cli.mode.as_str() {
        "controller" => CsiServiceRouter::new(ctrl.clone(), Some(ctrl), None),
        "node" => CsiServiceRouter::new(node.clone(), None, Some(node)),
        _ => CsiServiceRouter::new(ctrl.clone(), Some(ctrl), Some(node)),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current_thread runtime");
    rt.block_on(async move {
        let mut server = match CsiGrpcServerHandle::bind_and_spawn(sock_path.clone(), router) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("os-csi: bind {}: {e}", sock_path.display());
                std::process::exit(1);
            }
        };
        eprintln!(
            "os-csi listening on unix://{} (mode={}, node={})",
            sock_path.display(),
            cli.mode,
            cli.node_id
        );
        let _ = tokio::signal::ctrl_c().await;
        server.shutdown().await;
    });
}
