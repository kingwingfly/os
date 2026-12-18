mod build;
#[cfg(target_os = "linux")]
pub mod cdp;
mod conformance;
mod container;
mod deploy;
mod dev;
#[cfg(target_os = "linux")]
mod e2e;
mod oci;
mod package;
mod paths;
mod shell;
mod signing;
mod tls;
mod worker;

use clap::{Args, Parser, Subcommand, ValueEnum};
use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, ColdRootDelegationV4, DELEGATION_VERSION,
    ML_DSA_87_PUBLIC_KEY_LEN, OFFICIAL_PUBLISHER, RotationSignatures,
    SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN, Trust, TrustRotationRecord, b64url_decode_exact,
    b64url_encode, key_id_hex, mldsa87_public_key_from_seed, parse_trust_rotations, sha384_hex,
    sign_cold_root_delegation_v4, sign_trust_rotation, slh_dsa_public_key_from_secret, unhex,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
#[command(
    name = "cargo xtask",
    about = "Unified build, dev, deploy, packaging, signing, and verification CLI for OS",
    long_about = "Unified build, dev, deploy, packaging, signing, and verification CLI for OS.\nAll build/worker/cf/dev/cache outputs resolve under `<TARGET_DIR>/os/`."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Build OS WASI/WASM binaries, dash shell, web bundles, and optionally the Cloudflare Worker
    Build(BuildCmd),
    /// One-command local dev runtime (secrets, dev signing keys, build, cf dev + Podman)
    Dev(DevCmd),
    /// Guided or strict offline-key deployment to Cloudflare Workers (`cf deploy`)
    Deploy(DeployCmd),
    /// Remove `<TARGET_DIR>/os/` build outputs (or full Cargo target directory with `--all`)
    Clean(CleanCmd),
    /// Print resolved `<TARGET_DIR>/os/*` output paths
    Paths(PathsCmd),
    /// Run ABI, browser isolation/size, and target-dir isolation verification gates
    Check(CheckCmd),
    /// Run Node.js unit/integration test suites against `<TARGET_DIR>/os/`
    TestJs(TestJsCmd),
    /// Run Chromium CDP browser E2E suites
    #[command(disable_help_flag = true)]
    E2e(PassThroughArgs),
    /// Run Linux vs OS conformance harness
    #[command(disable_help_flag = true)]
    Conformance(PassThroughArgs),
    /// Assemble offline `FROM scratch` OCI container build context for `os-native`
    #[command(disable_help_flag = true)]
    Container(PassThroughArgs),
    /// Host-native OCI Distribution v1.1 CLI
    #[command(disable_help_flag = true)]
    Oci(PassThroughArgs),
    /// Package a directory tree into a verified `os.image`
    Image(ImageCmd),
    /// Assemble a release bundle from verified build assets
    Boot(BootCmd),
    /// Stage verified offline recovery media
    RecoveryMedia(RecoveryMediaCmd),
    /// Verify a release bundle against an external public trust anchor or unsigned dev mode
    Verify(VerifyCmd),
    /// Generate Pure-PQC signing keys (`ml-dsa-87` / `slh-dsa-sha2-256s` or full dual keyset)
    Keygen(KeygenCmd),
    /// Dual-sign a release bundle (`ML-DSA-87` + `SLH-DSA-SHA2-256s`)
    Sign(SignCmd),
    /// Issue a cold-root delegation certificate
    Delegate(DelegateCmd),
    /// Sign a dual-signature trust anchor rotation
    Rotate(RotateCmd),
}

#[derive(Args)]
struct PassThroughArgs {
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

#[derive(Args)]
struct BuildCmd {
    /// Override dist output directory (default: `<TARGET_DIR>/os/dist`)
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Optional content branding/assets JSON file
    #[arg(long)]
    content: Option<PathBuf>,
    /// Fast web-only rebuild reusing verified prebuilt native artifacts
    #[arg(long)]
    web_only: bool,
    /// Also build the Cloudflare Worker into `<TARGET_DIR>/os/worker/`
    #[arg(long)]
    worker: bool,
    /// Build ONLY the Cloudflare Worker into `<TARGET_DIR>/os/worker/`
    #[arg(long)]
    worker_only: bool,
    /// Skip staging `<TARGET_DIR>/os/cf/workspace/` (used by `wrangler.config.ts` custom build)
    #[arg(long, alias = "no-wrangler-config")]
    no_cf_workspace: bool,
    /// Parallel Cargo job cap forwarded to inner `cargo build` invocations
    #[arg(short = 'j', long)]
    jobs: Option<usize>,
}

#[derive(Args)]
struct DevCmd {
    /// Local bind IP address
    #[arg(long, default_value = "127.0.0.1")]
    ip: String,
    /// Local Worker HTTP port
    #[arg(long, default_value_t = 8787)]
    port: u16,
    /// Expose local dev server via `cloudflared` quick tunnel
    #[arg(long)]
    tunnel: bool,
    /// Expose local dev server via an existing named `cloudflared` tunnel
    #[arg(long)]
    tunnel_name: Option<String>,
    /// Skip building assets and Worker before starting `cf dev`
    #[arg(long)]
    no_build: bool,
    /// Run a fast `--web-only` rebuild before starting `cf dev`
    #[arg(long)]
    web_only: bool,
    /// Clean `<TARGET_DIR>/os/dist` before rebuilding
    #[arg(long)]
    clean: bool,
    /// Override dev dual-PQC signing key directory (default: `<TARGET_DIR>/os/dev/dev-signing-keys`)
    #[arg(long)]
    key_dir: Option<PathBuf>,
    /// Optional content branding/assets JSON file
    #[arg(long)]
    content: Option<PathBuf>,
    /// Parallel Cargo job cap forwarded to inner builds
    #[arg(short = 'j', long)]
    jobs: Option<usize>,
    /// Local container engine mode (`auto`, `on`, or `off`)
    #[arg(long, default_value = "auto")]
    containers: String,
}

#[derive(Args)]
struct DeployCmd {
    /// Cloudflare config evaluation mode (`cf deploy --mode <MODE>`)
    #[arg(long, alias = "env")]
    mode: Option<String>,
    /// Override Cloudflare Worker name
    #[arg(long)]
    name: Option<String>,
    /// Production signing key directory strictly outside the repository
    #[arg(long)]
    key_dir: Option<PathBuf>,
    /// Strict airgapped mode: zero private signing keys on this host
    #[arg(long)]
    offline_keys: bool,
    /// Pre-signed boot bundle directory (required with `--offline-keys`)
    #[arg(long)]
    signed_bundle: Option<PathBuf>,
    /// External public `trust.json` (required with `--offline-keys`)
    #[arg(long)]
    trust: Option<PathBuf>,
    /// Independently supplied 96-hex SHA-384 trust pin (required with `--offline-keys`)
    #[arg(long)]
    expected_trust_sha384: Option<String>,
    /// Explicit monotonic release sequence number
    #[arg(long)]
    release_seq: Option<u64>,
    /// Cloud registration mode (`closed`, `invite`, or `open`)
    #[arg(long, default_value = "closed")]
    registration: String,
    /// Reuse verified `<TARGET_DIR>/os/{dist,worker}` without rebuilding
    #[arg(long)]
    skip_build: bool,
    /// Optional content branding/assets JSON file
    #[arg(long)]
    content: Option<PathBuf>,
    /// Build, sign, verify, and run `cf deploy --dry-run` without mutating Cloudflare
    #[arg(long)]
    dry_run: bool,
    /// Parallel Cargo job cap forwarded to inner builds
    #[arg(short = 'j', long)]
    jobs: Option<usize>,
    /// Override container engine CLI binary (`WRANGLER_DOCKER_BIN`) for container builds/pushes
    #[arg(long)]
    docker_bin: Option<PathBuf>,
    /// Extra arguments passed directly to `cf deploy`
    #[arg(last = true)]
    cf_args: Vec<String>,
}

#[derive(Args)]
struct CleanCmd {
    /// Also run `cargo clean` to remove the entire Cargo target directory
    #[arg(long)]
    all: bool,
}

#[derive(Args)]
struct PathsCmd {
    /// Emit machine-readable JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct CheckCmd {
    /// Require built dist WASM assets when running browser size gate
    #[arg(long)]
    require_dist: bool,
    /// Skip `scripts/conformance/check-abi.mjs`
    #[arg(long)]
    skip_abi: bool,
    /// Skip `scripts/conformance/check-browser.mjs`
    #[arg(long)]
    skip_browser: bool,
    /// Skip `tests/target-dir-isolation.test.mjs`
    #[arg(long)]
    skip_isolation: bool,
    /// Skip the Chromium drop integration portion of `check-browser.mjs` (runs isolation + WASM size checks only)
    #[arg(long)]
    no_chromium: bool,
}

#[derive(Args)]
struct TestJsCmd {
    /// Specific test files to run (defaults to `tests/*.test.mjs`)
    files: Vec<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum ImageKindArg {
    Initramfs,
    #[value(name = "root-template", alias = "roottemplate")]
    RootTemplate,
    Base,
    Sysext,
    Confext,
    Workload,
}

impl From<ImageKindArg> for os_image::Kind {
    fn from(kind: ImageKindArg) -> Self {
        match kind {
            ImageKindArg::Initramfs => Self::Initramfs,
            ImageKindArg::RootTemplate => Self::RootTemplate,
            ImageKindArg::Base => Self::Base,
            ImageKindArg::Sysext => Self::Sysext,
            ImageKindArg::Confext => Self::Confext,
            ImageKindArg::Workload => Self::Workload,
        }
    }
}

#[derive(Args)]
struct ImageCmd {
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    kind: ImageKindArg,
    #[arg(long)]
    out: PathBuf,
    #[arg(long, default_value = "local")]
    name: String,
    #[arg(long, default_value = "1")]
    revision: String,
}

#[derive(Args)]
struct BootCmd {
    /// Verified build assets directory (default: `<TARGET_DIR>/os/dist`)
    #[arg(long)]
    assets: Option<PathBuf>,
    #[arg(long)]
    out: PathBuf,
    #[arg(long, default_value = "local")]
    name: String,
    #[arg(long)]
    release_seq: Option<u64>,
    #[arg(long)]
    recovery: bool,
    #[arg(long)]
    sysext: Vec<PathBuf>,
    #[arg(long)]
    confext: Vec<PathBuf>,
}

#[derive(Args)]
struct RecoveryMediaCmd {
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    trust: PathBuf,
    #[arg(long)]
    out: PathBuf,
    #[arg(long)]
    expected_trust_sha384: Option<String>,
    #[arg(long)]
    now: Option<u64>,
}

#[derive(Args)]
struct VerifyCmd {
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    trust: Option<PathBuf>,
    #[arg(long)]
    expected_trust_sha384: Option<String>,
    #[arg(long)]
    now: Option<u64>,
    #[arg(long)]
    unsigned_development: bool,
}

#[derive(Args)]
struct KeygenCmd {
    /// Algorithm (`ml-dsa-87` or `slh-dsa-sha2-256s`); omit when using `--bundle-dir`
    #[arg(long)]
    alg: Option<String>,
    /// Output private key path (`0600`); omit when using `--bundle-dir`
    #[arg(long)]
    out: Option<PathBuf>,
    /// Generate a complete 4-key root+release dual-PQC keyset + `trust.json` inside DIR
    #[arg(long)]
    bundle_dir: Option<PathBuf>,
}

#[derive(Args)]
struct SignCmd {
    #[arg(long)]
    bundle: PathBuf,
    #[arg(long)]
    key_file: PathBuf,
    #[arg(long)]
    slh_key_file: PathBuf,
    #[arg(long)]
    trust_in: Option<PathBuf>,
    #[arg(long)]
    root_mldsa_key_file: Option<PathBuf>,
    #[arg(long)]
    root_slh_key_file: Option<PathBuf>,
    #[arg(long)]
    min_release_seq: Option<u64>,
    #[arg(long)]
    now: Option<u64>,
}

#[derive(Args)]
struct DelegateCmd {
    #[arg(long)]
    delegation_id: String,
    #[arg(long)]
    publisher_key_id: String,
    #[arg(long, default_value_t = 1)]
    key_epoch: u32,
    #[arg(long, default_value = "official_public")]
    scope: String,
    #[arg(long, default_value = OFFICIAL_PUBLISHER)]
    publisher: String,
    #[arg(long)]
    delegate_mldsa_key_file: Option<PathBuf>,
    #[arg(long)]
    delegate_slh_key_file: Option<PathBuf>,
    #[arg(long)]
    delegate_mldsa_pk_b64: Option<String>,
    #[arg(long)]
    delegate_slh_pk_b64: Option<String>,
    #[arg(long)]
    root_mldsa_key_file: PathBuf,
    #[arg(long)]
    root_slh_key_file: PathBuf,
    #[arg(long)]
    not_before: u64,
    #[arg(long)]
    expires_at: u64,
    #[arg(long)]
    revocation_seq: u64,
    #[arg(long)]
    trust: Option<PathBuf>,
    #[arg(long)]
    now: Option<u64>,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Args)]
struct RotateCmd {
    #[arg(long)]
    current_trust: PathBuf,
    #[arg(long)]
    next_trust: PathBuf,
    #[arg(long)]
    root_mldsa_key_file: PathBuf,
    #[arg(long)]
    root_slh_key_file: PathBuf,
    #[arg(long)]
    bundle: Option<PathBuf>,
    #[arg(long)]
    out_payload: Option<PathBuf>,
    #[arg(long)]
    out_sig: Option<PathBuf>,
}

fn run_clean(cmd: CleanCmd) -> Result<()> {
    let os_root = paths::os_root()?;
    if os_root.exists() {
        fs::remove_dir_all(&os_root)?;
        println!("Removed {}", os_root.display());
    } else {
        println!("Already clean: {}", os_root.display());
    }
    if cmd.all {
        let status = Command::new(paths::cargo_bin())
            .current_dir(paths::workspace_root())
            .arg("clean")
            .status()?;
        if !status.success() {
            return Err(format!("cargo clean failed with {status}").into());
        }
    }
    Ok(())
}

fn run_check(cmd: CheckCmd) -> Result<()> {
    let root = paths::workspace_root();
    if !cmd.skip_abi {
        let status = Command::new("node")
            .current_dir(root)
            .arg(root.join("scripts/conformance/check-abi.mjs"))
            .status()?;
        if !status.success() {
            return Err(format!("check-abi.mjs failed with {status}").into());
        }
    }
    if !cmd.skip_browser {
        if cmd.no_chromium {
            let require_flag = if cmd.require_dist { "true" } else { "false" };
            let status = Command::new("node")
                .current_dir(root)
                .args([
                    "--input-type=module",
                    "-e",
                    &format!(
                        "import {{ checkPqcDependencyIsolation, checkWasmAssetSizes }} from './scripts/conformance/check-browser.mjs'; await checkPqcDependencyIsolation(); await checkWasmAssetSizes({{ requireDist: {require_flag} }});"
                    ),
                ])
                .status()?;
            if !status.success() {
                return Err(format!("check-browser.mjs static gates failed with {status}").into());
            }
        } else {
            let mut browser = Command::new("node");
            browser
                .current_dir(root)
                .arg(root.join("scripts/conformance/check-browser.mjs"));
            if cmd.require_dist {
                browser.arg("--require-dist");
            }
            let status = browser.status()?;
            if !status.success() {
                return Err(format!("check-browser.mjs failed with {status}").into());
            }
        }
    }
    if !cmd.skip_isolation {
        let status = Command::new("node")
            .current_dir(root)
            .args(["--test", "tests/target-dir-isolation.test.mjs"])
            .status()?;
        if !status.success() {
            return Err(format!("target-dir-isolation.test.mjs failed with {status}").into());
        }
    }
    Ok(())
}

fn run_test_js(cmd: TestJsCmd) -> Result<()> {
    let root = paths::workspace_root();
    let files: Vec<PathBuf> = if cmd.files.is_empty() {
        let mut all = Vec::new();
        for entry in fs::read_dir(root.join("tests"))? {
            let path = entry?.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".test.mjs"))
            {
                all.push(path);
            }
        }
        all.sort();
        all
    } else {
        cmd.files
    };
    let status = Command::new("node")
        .current_dir(root)
        .arg("--test")
        .args(&files)
        .status()?;
    if !status.success() {
        return Err(format!("node --test failed with {status}").into());
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("xtask: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Build(cmd) => build::run(build::BuildOptions {
            out_dir: cmd.out_dir,
            content: cmd.content,
            web_only: cmd.web_only,
            worker: cmd.worker,
            worker_only: cmd.worker_only,
            no_cf_workspace: cmd.no_cf_workspace,
            jobs: cmd.jobs,
        }),
        Commands::Dev(cmd) => dev::run(dev::DevOptions {
            ip: cmd.ip,
            port: cmd.port,
            tunnel: cmd.tunnel,
            tunnel_name: cmd.tunnel_name,
            no_build: cmd.no_build,
            web_only: cmd.web_only,
            clean: cmd.clean,
            key_dir: cmd.key_dir,
            content: cmd.content,
            jobs: cmd.jobs,
            containers: cmd.containers,
        }),
        Commands::Deploy(cmd) => deploy::run(deploy::DeployOptions {
            mode: cmd.mode,
            name: cmd.name,
            key_dir: cmd.key_dir,
            offline_keys: cmd.offline_keys,
            signed_bundle: cmd.signed_bundle,
            trust: cmd.trust,
            expected_trust_sha384: cmd.expected_trust_sha384,
            release_seq: cmd.release_seq,
            registration: cmd.registration,
            skip_build: cmd.skip_build,
            content: cmd.content,
            dry_run: cmd.dry_run,
            jobs: cmd.jobs,
            docker_bin: cmd.docker_bin,
            cf_args: cmd.cf_args,
        }),
        Commands::Clean(cmd) => run_clean(cmd),
        Commands::Paths(cmd) => paths::print_paths(cmd.json),
        Commands::Check(cmd) => run_check(cmd),
        Commands::TestJs(cmd) => run_test_js(cmd),
        Commands::E2e(cmd) => {
            #[cfg(target_os = "linux")]
            return e2e::run(cmd.args);
            #[cfg(not(target_os = "linux"))]
            {
                let _ = cmd;
                Err("xtask e2e requires Linux Chromium".into())
            }
        }
        Commands::Conformance(cmd) => conformance::run(cmd.args),
        Commands::Container(cmd) => container::run(cmd.args),
        Commands::Oci(cmd) => oci::run(cmd.args),
        Commands::Image(cmd) => {
            let image = package::tree(&cmd.root, cmd.kind.into(), &cmd.name, &cmd.revision, &cmd.out)?;
            println!("{image}");
            Ok(())
        }
        Commands::Boot(cmd) => {
            if let Some(seq) = cmd.release_seq
                && seq > 9_007_199_254_740_991
            {
                return Err(format!("--release-seq out of JS safe integer range: {seq}").into());
            }
            let assets = match cmd.assets {
                Some(p) => p,
                None => paths::dist_dir()?,
            };
            let id = package::boot_with_options(
                &assets,
                &cmd.out,
                &cmd.name,
                &cmd.sysext,
                &cmd.confext,
                cmd.release_seq,
                cmd.recovery,
            )?;
            println!("{id}");
            Ok(())
        }
        Commands::RecoveryMedia(cmd) => {
            let (id, trust_sha384) = package::stage_recovery_media(
                &cmd.bundle,
                &cmd.trust,
                &cmd.out,
                cmd.expected_trust_sha384.as_deref(),
                cmd.now,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "format": "os.recovery-media",
                    "version": os_image::RELEASE_VERSION,
                    "release_id": id,
                    "OS_IMAGE_TRUST_SHA384": trust_sha384,
                }))?
            );
            Ok(())
        }
        Commands::Verify(cmd) => {
            if cmd.trust.is_some() == cmd.unsigned_development {
                return Err("choose --trust or explicit --unsigned-development".into());
            }
            let trust: Option<Trust> = cmd
                .trust
                .as_deref()
                .map(|path| -> Result<Trust> {
                    let raw = fs::read(path)?;
                    if let Some(pin) = cmd.expected_trust_sha384.as_deref() {
                        unhex::<48>(pin)?;
                        let actual = sha384_hex(&raw);
                        if actual.as_bytes() != pin.as_bytes() {
                            return Err(format!(
                                "OS_IMAGE_TRUST_SHA384 mismatch: expected {pin}, got {actual}"
                            )
                            .into());
                        }
                    }
                    Ok(Trust::parse(&raw)?)
                })
                .transpose()?;
            let id = package::verify_at(&cmd.bundle, trust.as_ref(), cmd.now)?;
            println!(
                "verified {id} ({})",
                if trust.is_some() {
                    "dual-signed"
                } else {
                    "unsigned development; not approved for shared activation"
                }
            );
            Ok(())
        }
        Commands::Keygen(cmd) => {
            if let Some(dir) = cmd.bundle_dir {
                let ks = signing::ensure_dual_keyset(&dir)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "dir": dir,
                        "root_mldsa": ks.root_mldsa,
                        "root_slh": ks.root_slh,
                        "release_mldsa": ks.release_mldsa,
                        "release_slh": ks.release_slh,
                        "trust_json": ks.trust_json,
                        "OS_IMAGE_TRUST_SHA384": ks.trust_sha384,
                        "newly_generated": ks.newly_generated,
                    }))?
                );
                return Ok(());
            }
            let alg = cmd.alg.ok_or("missing --alg (or pass --bundle-dir DIR)")?;
            let out = cmd.out.ok_or("missing --out (or pass --bundle-dir DIR)")?;
            let (pk, kid) = signing::generate_key_file(&alg, &out)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "alg": alg,
                    "key": kid,
                    "public_key": b64url_encode(&pk),
                }))?
            );
            Ok(())
        }
        Commands::Sign(cmd) => {
            let outcome = signing::sign_bundle(
                &cmd.bundle,
                &cmd.key_file,
                &cmd.slh_key_file,
                cmd.trust_in.as_deref(),
                cmd.root_mldsa_key_file.as_deref(),
                cmd.root_slh_key_file.as_deref(),
                cmd.min_release_seq,
                cmd.now,
            )?;
            println!(
                "signed {} (dual-sig); publisher.json contains public key material only; OS_IMAGE_TRUST_SHA384={}",
                outcome.release_id, outcome.trust_sha384
            );
            Ok(())
        }
        Commands::Delegate(cmd) => {
            if cmd.scope != "official_public" {
                return Err(format!(
                    "cold-root delegation is strictly restricted to scope 'official_public' (got '{}')",
                    cmd.scope
                )
                .into());
            }
            if cmd.publisher != OFFICIAL_PUBLISHER {
                return Err(format!(
                    "cold-root delegation is strictly restricted to publisher 'root' (got '{}')",
                    cmd.publisher
                )
                .into());
            }
            let (del_ml_pk, del_slh_pk) = match (
                cmd.delegate_mldsa_pk_b64.as_deref(),
                cmd.delegate_slh_pk_b64.as_deref(),
                cmd.delegate_mldsa_key_file.as_deref(),
                cmd.delegate_slh_key_file.as_deref(),
            ) {
                (Some(ml_b64), Some(slh_b64), None, None) => (
                    b64url_decode_exact(ml_b64, ML_DSA_87_PUBLIC_KEY_LEN)?,
                    b64url_decode_exact(slh_b64, SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN)?,
                ),
                (None, None, Some(ml_file), Some(slh_file)) => {
                    let mut ml_seed = signing::load_mldsa87_seed(ml_file)?;
                    let ml_pk = mldsa87_public_key_from_seed(&ml_seed);
                    ml_seed.fill(0);
                    let mut slh_sk = signing::load_slh_dsa_sk(slh_file)?;
                    let slh_pk = slh_dsa_public_key_from_secret(&slh_sk);
                    slh_sk.fill(0);
                    (ml_pk, slh_pk?)
                }
                _ => {
                    return Err(
                        "specify either (--delegate-mldsa-pk-b64 and --delegate-slh-pk-b64) OR (--delegate-mldsa-key-file and --delegate-slh-key-file)"
                            .into(),
                    );
                }
            };
            let dsa_kid_hex = key_id_hex(ALG_ML_DSA_87, &del_ml_pk);
            let slh_kid_hex = key_id_hex(ALG_SLH_DSA_SHA2_256S, &del_slh_pk);
            let delegation = ColdRootDelegationV4 {
                version: DELEGATION_VERSION,
                delegation_id: cmd.delegation_id.clone(),
                scope: cmd.scope.clone(),
                publisher: cmd.publisher.clone(),
                publisher_key_id: cmd.publisher_key_id.clone(),
                key_epoch: cmd.key_epoch,
                ml_dsa_87_pk_b64: b64url_encode(&del_ml_pk),
                dsa_kid_hex: dsa_kid_hex.clone(),
                slh_dsa_sha2_256s_pk_b64: b64url_encode(&del_slh_pk),
                slh_kid_hex: slh_kid_hex.clone(),
                not_before: cmd.not_before,
                expires_at: cmd.expires_at,
                revocation_seq: cmd.revocation_seq,
            };
            let mut root_mldsa_seed = signing::load_mldsa87_seed(&cmd.root_mldsa_key_file)?;
            let mut root_slh_sk = match signing::load_slh_dsa_sk(&cmd.root_slh_key_file) {
                Ok(sk) => sk,
                Err(e) => {
                    root_mldsa_seed.fill(0);
                    return Err(e);
                }
            };
            let signed_res =
                sign_cold_root_delegation_v4(delegation, &root_mldsa_seed, &root_slh_sk);
            root_mldsa_seed.fill(0);
            root_slh_sk.fill(0);
            let signed = signed_res?;
            if let Some(trust_path) = cmd.trust.as_deref() {
                let trust = Trust::parse(&fs::read(trust_path)?)?;
                let check_now = cmd.now.unwrap_or(cmd.not_before);
                signed.verify_cold_root_delegation_v4(&trust, check_now)?;
            }
            let out_bytes = serde_json::to_vec_pretty(&signed)?;
            package::replace(&cmd.out, &out_bytes)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "delegation_id": cmd.delegation_id,
                    "scope": cmd.scope,
                    "publisher": cmd.publisher,
                    "publisher_key_id": cmd.publisher_key_id,
                    "key_epoch": cmd.key_epoch,
                    "dsa_kid_hex": dsa_kid_hex,
                    "slh_kid_hex": slh_kid_hex,
                    "not_before": cmd.not_before,
                    "expires_at": cmd.expires_at,
                    "revocation_seq": cmd.revocation_seq,
                }))?
            );
            Ok(())
        }
        Commands::Rotate(cmd) => {
            if cmd.out_payload.is_some() != cmd.out_sig.is_some() {
                return Err("specify both --out-payload and --out-sig together".into());
            }
            if cmd.bundle.is_none() && cmd.out_payload.is_none() {
                return Err(
                    "specify --bundle DIR and/or both --out-payload FILE and --out-sig FILE".into(),
                );
            }
            let raw_current = fs::read(&cmd.current_trust)?;
            let raw_next = fs::read(&cmd.next_trust)?;
            let mut root_mldsa_seed = signing::load_mldsa87_seed(&cmd.root_mldsa_key_file)?;
            let mut root_slh_sk = signing::load_slh_dsa_sk(&cmd.root_slh_key_file)?;
            let res = sign_trust_rotation(&raw_current, &raw_next, &root_mldsa_seed, &root_slh_sk);
            root_mldsa_seed.fill(0);
            root_slh_sk.fill(0);
            let (rot_payload, rot_sig) = res?;
            let (_, verified_next) = Trust::verify_rotation(&raw_current, &rot_payload, &rot_sig)?;
            let bundle_update = if let Some(bundle_dir) = cmd.bundle.as_deref() {
                let rotations_path = Path::new(bundle_dir).join("trust-rotations.json");
                let sig_obj: RotationSignatures = os_image::parse(&rot_sig)?;
                let record = TrustRotationRecord {
                    payload_b64: b64url_encode(&rot_payload),
                    signature: sig_obj,
                };
                let mut records = if rotations_path.exists() {
                    let meta = fs::symlink_metadata(&rotations_path)?;
                    if !meta.file_type().is_file() {
                        return Err("trust-rotations.json must be a regular file".into());
                    }
                    if meta.len() > os_image::MANIFEST_MAX as u64 {
                        return Err(format!(
                            "existing trust-rotations.json ({} bytes) exceeds MANIFEST_MAX ({} bytes)",
                            meta.len(),
                            os_image::MANIFEST_MAX
                        )
                        .into());
                    }
                    parse_trust_rotations(&fs::read(&rotations_path)?)?
                } else {
                    Vec::new()
                };
                if let Some(last) = records.last() {
                    if *last != record {
                        let (_, _, last_next_raw) = last.validate_and_decode()?;
                        if last_next_raw != raw_current {
                            return Err(
                                "existing trust-rotations.json head does not match --current-trust"
                                    .into(),
                            );
                        }
                        records.push(record);
                    }
                } else {
                    records.push(record);
                }
                let rotations_bytes =
                    signing::check_rotation_bundle_size(&records, &verified_next, &raw_next)?;
                Some((rotations_path, rotations_bytes))
            } else {
                None
            };
            if let (Some(payload_path), Some(sig_path)) =
                (cmd.out_payload.as_deref(), cmd.out_sig.as_deref())
            {
                package::replace(payload_path, &rot_payload)?;
                package::replace(sig_path, &rot_sig)?;
            }
            if let Some((rotations_path, rotations_bytes)) = bundle_update {
                package::replace(&rotations_path, &rotations_bytes)?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "epoch": verified_next.epoch,
                    "min_release_seq": verified_next.min_release_seq,
                    "min_delegation_revocation_seq": verified_next.min_delegation_revocation_seq,
                    "next_trust_sha384": sha384_hex(&raw_next),
                }))?
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::signing::check_rotation_bundle_size;
    use os_image::{
        ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, Detached, MANIFEST_MAX, ML_DSA_87_SIGNATURE_LEN,
        ROTATION_VERSION, RotationSignatures, SIGNATURE_VERSION, SLH_DSA_SHA2_256S_SIGNATURE_LEN,
        Trust, TrustRotation, TrustRotationRecord, b64url_encode, digest,
        mldsa87_public_key_from_seed,
    };

    fn synthetic_record(next_raw: &[u8], epoch: u64) -> TrustRotationRecord {
        let payload = serde_json::to_vec(&TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch,
            previous_trust_sha384: digest(b"prev-trust"),
            trust_b64: b64url_encode(next_raw),
            min_delegation_revocation_seq: None,
            revoked_delegations: Vec::new(),
        })
        .unwrap();
        TrustRotationRecord {
            payload_b64: b64url_encode(&payload),
            signature: RotationSignatures {
                format: "os.rotation-signatures".into(),
                version: ROTATION_VERSION,
                mldsa: Detached {
                    format: "os.signature".into(),
                    version: SIGNATURE_VERSION,
                    alg: ALG_ML_DSA_87.into(),
                    key: digest(b"root-ml"),
                    signature: b64url_encode(&vec![0x11u8; ML_DSA_87_SIGNATURE_LEN]),
                },
                slh: Detached {
                    format: "os.signature".into(),
                    version: SIGNATURE_VERSION,
                    alg: ALG_SLH_DSA_SHA2_256S.into(),
                    key: digest(b"root-slh"),
                    signature: b64url_encode(&vec![0x22u8; SLH_DSA_SHA2_256S_SIGNATURE_LEN]),
                },
            },
        }
    }

    #[test]
    fn check_rotation_bundle_size_rejects_oversized_history_and_entries_envelope() {
        let mut trust = Trust {
            epoch: 2,
            ..Trust::default()
        };
        for i in 0u8..16 {
            let pk = mldsa87_public_key_from_seed(&[i.wrapping_add(1); 32]);
            trust.add_release_key(&pk).unwrap();
        }
        let raw_next = serde_json::to_vec(&trust).unwrap();
        let rec = synthetic_record(&raw_next, 2);

        assert!(check_rotation_bundle_size(std::slice::from_ref(&rec), &trust, &raw_next).is_ok());

        let single_len = serde_json::to_vec(std::slice::from_ref(&rec))
            .unwrap()
            .len();
        let mut records: Vec<TrustRotationRecord> = (0..(MANIFEST_MAX / single_len) - 1)
            .map(|_| rec.clone())
            .collect();
        while serde_json::to_vec(&records).unwrap().len() + single_len <= MANIFEST_MAX {
            records.push(rec.clone());
        }
        let standalone_len = serde_json::to_vec(&records).unwrap().len();
        assert!(
            standalone_len <= MANIFEST_MAX,
            "standalone len {standalone_len} should be <= {MANIFEST_MAX}"
        );
        let combined_msg = check_rotation_bundle_size(&records, &trust, &raw_next)
            .unwrap_err()
            .to_string();
        assert!(
            combined_msg.contains("/boot/entries"),
            "expected /boot/entries envelope cap error, got: {combined_msg}"
        );

        records.push(rec);
        let standalone_msg = check_rotation_bundle_size(&records, &trust, &raw_next)
            .unwrap_err()
            .to_string();
        assert!(
            standalone_msg.contains("trust-rotations.json"),
            "expected trust-rotations.json cap error, got: {standalone_msg}"
        );
    }
}
