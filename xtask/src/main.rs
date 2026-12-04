mod build;
#[cfg(target_os = "linux")]
pub mod cdp;
mod conformance;
mod container;
#[cfg(target_os = "linux")]
mod e2e;
mod oci;
mod package;
use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, Image, Kind, ML_DSA_87_SEED_LEN, Release,
    RotationSignatures, SIGNING_DOMAIN_IMAGE_V3, SIGNING_DOMAIN_KERNEL_V3,
    SIGNING_DOMAIN_RELEASE_V3, SLH_DSA_SHA2_256S_SECRET_KEY_LEN, Trust, TrustKeyEntry,
    TrustRotationRecord, b64url_encode, key_id_hex, mldsa87_public_key_from_seed,
    parse_trust_rotations, sha384_hex, sign_mldsa87, sign_trust_rotation, slh_dsa_keygen,
    slh_dsa_public_key_from_secret, unhex,
};
use slh_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HELP: &str = "cargo xtask conformance --target linux|os [--out DIR] | --check [--recorded] [--out DIR] | --report [--out DIR]\n\
cargo xtask build [build.mjs options]\n\
cargo xtask e2e [--url URL | --dist DIR] [--filter PAT] [--jobs N] [--headless-shell] [--screenshot-dir DIR]\n\
cargo xtask container --bundle BUNDLE --out STAGE_DIR (--trust EXTERNAL_TRUST_JSON | --unsigned-development) [--bin BIN] [--tag TAG] [--build]\n\
cargo xtask oci <push-snapshot|pull-snapshot|import-tar|export-tar|push-tar|sign|verify|mirror> ...\n\
cargo xtask image --root TREE --kind initramfs|root-template|base|sysext|confext|workload --out PACKAGE [--name NAME] [--revision REV]\n\
cargo xtask boot --assets DIST --out BUNDLE [--name NAME] [--release-seq N] [--sysext PACKAGE] [--confext PACKAGE]\n\
cargo xtask verify --bundle BUNDLE --trust PUBLIC_TRUST_JSON\n\
cargo xtask verify --bundle BUNDLE --unsigned-development\n\
cargo xtask keygen --alg ml-dsa-87|slh-dsa-sha2-256s --out PRIVATE_KEY_FILE\n\
cargo xtask sign --bundle BUNDLE --key-file RELEASE_MLDSA_SEED (--trust-in PUBLIC_TRUST_JSON | --root-mldsa-key-file FILE --root-slh-key-file FILE) [--min-release-seq N]\n\
cargo xtask rotate --current-trust FILE --next-trust FILE --root-mldsa-key-file FILE --root-slh-key-file FILE [--bundle BUNDLE] [--out-payload FILE --out-sig FILE]\n\
Signing is explicit and pure-PQC (CNSA 2.0): ML-DSA-87 (32-byte seed) + SLH-DSA-SHA2-256s (128-byte raw secret key).\n\
Build/assembly do not deploy, create keys, or modify production data.";

fn ensure_rotatable_trust(trust: &Trust) -> Result<()> {
    let has_mldsa = trust
        .root_mldsa_keys
        .keys()
        .any(|k| !trust.revoked.contains(k));
    if !has_mldsa {
        return Err(
            "trust anchor must include at least one non-revoked root_mldsa_keys entry (pass --root-mldsa-key-file or a rotatable --trust-in)"
                .into(),
        );
    }
    let has_slh = trust
        .root_slh_keys
        .keys()
        .any(|k| !trust.revoked.contains(k));
    if !has_slh {
        return Err(
            "trust anchor must include at least one non-revoked root_slh_keys entry (pass --root-slh-key-file or a rotatable --trust-in)"
                .into(),
        );
    }
    Ok(())
}

struct OsUrandomRng(fs::File);

impl OsUrandomRng {
    fn open() -> Result<Self> {
        Ok(Self(fs::File::open("/dev/urandom")?))
    }
}

impl TryRng for OsUrandomRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        self.0
            .read_exact(dst)
            .expect("failed to read cryptographic randomness from /dev/urandom");
        Ok(())
    }
}

impl TryCryptoRng for OsUrandomRng {}

fn load_mldsa87_seed(path: &Path) -> Result<[u8; ML_DSA_87_SEED_LEN]> {
    let mut bytes = fs::read(path)?;
    let seed: [u8; ML_DSA_87_SEED_LEN] = if bytes.len() == ML_DSA_87_SEED_LEN {
        bytes.as_slice().try_into()?
    } else {
        unhex(std::str::from_utf8(&bytes)?.trim())?
    };
    bytes.fill(0);
    Ok(seed)
}

fn load_slh_dsa_sk(path: &Path) -> Result<[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN]> {
    let mut bytes = fs::read(path)?;
    let sk: [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN] =
        if bytes.len() == SLH_DSA_SHA2_256S_SECRET_KEY_LEN {
            bytes.as_slice().try_into()?
        } else {
            unhex(std::str::from_utf8(&bytes)?.trim())?
        };
    bytes.fill(0);
    Ok(sk)
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("xtask: {error}");
        std::process::exit(1);
    }
}
fn run() -> Result<()> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        println!("{HELP}");
        return Ok(());
    };
    if matches!(command.as_str(), "help" | "--help" | "-h") {
        println!("{HELP}");
        return Ok(());
    }
    if command == "conformance" {
        return conformance::run(args.collect());
    }
    if command == "build" {
        return build::run(args.collect());
    }
    if command == "e2e" {
        #[cfg(target_os = "linux")]
        return e2e::run(args.collect());
        #[cfg(not(target_os = "linux"))]
        return Err("xtask e2e requires Linux Chromium".into());
    }
    if command == "container" {
        return container::run(args.collect());
    }
    if command == "oci" {
        return oci::run(args.collect());
    }
    let mut options: BTreeMap<String, Vec<String>> = BTreeMap::new();
    while let Some(key) = args.next() {
        if key == "--unsigned-development" {
            options.entry(key).or_default().push("true".into());
            continue;
        }
        if !key.starts_with("--") {
            return Err(format!("unexpected argument {key}").into());
        }
        options.entry(key.clone()).or_default().push(
            args.next()
                .ok_or_else(|| format!("missing value for {key}"))?,
        );
    }
    let allowed: &[&str] = match command.as_str() {
        "image" => &["--root", "--kind", "--out", "--name", "--revision"],
        "boot" => &[
            "--assets",
            "--out",
            "--name",
            "--release-seq",
            "--sysext",
            "--confext",
        ],
        "verify" => &["--bundle", "--trust", "--unsigned-development"],
        "keygen" => &["--alg", "--out"],
        "sign" => &[
            "--bundle",
            "--key-file",
            "--trust-in",
            "--root-mldsa-key-file",
            "--root-slh-key-file",
            "--min-release-seq",
        ],
        "rotate" => &[
            "--current-trust",
            "--next-trust",
            "--root-mldsa-key-file",
            "--root-slh-key-file",
            "--bundle",
            "--out-payload",
            "--out-sig",
        ],
        _ => return Err(format!("unknown command {command}\n{HELP}").into()),
    };
    for (key, values) in &options {
        if !allowed.contains(&key.as_str())
            || (values.len() != 1 && !matches!(key.as_str(), "--sysext" | "--confext"))
        {
            return Err(format!("unknown/duplicate option {key}").into());
        }
    }
    let get = |key: &str| options.get(key).and_then(|v| v.first()).map(String::as_str);
    let required = |key: &str| get(key).ok_or_else(|| format!("missing {key}"));
    match command.as_str() {
        "image" => {
            let kind = match required("--kind")? {
                "initramfs" => Kind::Initramfs,
                "root-template" | "roottemplate" => Kind::RootTemplate,
                "base" => Kind::Base,
                "sysext" => Kind::Sysext,
                "confext" => Kind::Confext,
                "workload" => Kind::Workload,
                _ => return Err("invalid image kind".into()),
            };
            let image = package::tree(
                Path::new(required("--root")?),
                kind,
                get("--name").unwrap_or("local"),
                get("--revision").unwrap_or("1"),
                Path::new(required("--out")?),
            )?;
            println!("{image}");
        }
        "boot" => {
            let paths = |key: &str| {
                options
                    .get(key)
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect::<Vec<_>>()
            };
            let release_seq = get("--release-seq")
                .map(|raw| -> Result<u64> {
                    let seq: u64 = raw
                        .parse()
                        .map_err(|_| format!("invalid --release-seq value: {raw}"))?;
                    if seq > 9_007_199_254_740_991 {
                        return Err(
                            format!("--release-seq out of JS safe integer range: {seq}").into(),
                        );
                    }
                    Ok(seq)
                })
                .transpose()?;
            let id = package::boot(
                Path::new(required("--assets")?),
                Path::new(required("--out")?),
                get("--name").unwrap_or("local"),
                &paths("--sysext"),
                &paths("--confext"),
                release_seq,
            )?;
            println!("{id}");
        }
        "verify" => {
            if get("--trust").is_some() == get("--unsigned-development").is_some() {
                return Err("choose --trust or explicit --unsigned-development".into());
            }
            let trust: Option<Trust> = get("--trust")
                .map(|path| {
                    fs::read(path)
                        .map_err(Box::<dyn std::error::Error>::from)
                        .and_then(|b| Ok(Trust::parse(&b)?))
                })
                .transpose()?;
            let id = package::verify(Path::new(required("--bundle")?), trust.as_ref())?;
            println!(
                "verified {id} ({})",
                if trust.is_some() {
                    "signed"
                } else {
                    "unsigned development; not approved for shared activation"
                }
            );
        }
        "keygen" => {
            let alg = required("--alg")?;
            let out = Path::new(required("--out")?);
            let mut rng = OsUrandomRng::open()?;
            let (pk, kid) = match alg {
                ALG_ML_DSA_87 => {
                    let mut seed = [0u8; ML_DSA_87_SEED_LEN];
                    rng.try_fill_bytes(&mut seed).unwrap();
                    write_secret_file(out, &seed)?;
                    let pk = mldsa87_public_key_from_seed(&seed);
                    seed.fill(0);
                    let kid = key_id_hex(ALG_ML_DSA_87, &pk);
                    (pk, kid)
                }
                ALG_SLH_DSA_SHA2_256S => {
                    let mut sk = slh_dsa_keygen(&mut rng);
                    write_secret_file(out, &sk)?;
                    let pk = slh_dsa_public_key_from_secret(&sk)?;
                    sk.fill(0);
                    let kid = key_id_hex(ALG_SLH_DSA_SHA2_256S, &pk);
                    (pk, kid)
                }
                other => {
                    return Err(format!(
                        "unsupported --alg {other} (expected {ALG_ML_DSA_87} or {ALG_SLH_DSA_SHA2_256S})"
                    )
                    .into());
                }
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "alg": alg,
                    "key": kid,
                    "public_key": b64url_encode(&pk),
                }))?
            );
        }
        "sign" => {
            let bundle = Path::new(required("--bundle")?);
            let id = package::verify(bundle, None)?;
            let mut release_seed = load_mldsa87_seed(Path::new(required("--key-file")?))?;
            let release_pk = mldsa87_public_key_from_seed(&release_seed);
            let release_bytes = fs::read(bundle.join("release.json"))?;
            let release = Release::parse(&release_bytes)?;
            let (rel_kid, rel_entry) = TrustKeyEntry::new(ALG_ML_DSA_87, &release_pk)?;

            let requested_min_seq = get("--min-release-seq")
                .map(|raw| raw.parse::<u64>())
                .transpose()?;
            let (trust, trust_bytes) = if let Some(trust_in_path) = get("--trust-in") {
                let orig_bytes = fs::read(trust_in_path)?;
                let orig_trust = Trust::parse(&orig_bytes)?;
                let mut trust = orig_trust.clone();
                if let Some(seq) = requested_min_seq {
                    if seq < trust.min_release_seq {
                        release_seed.fill(0);
                        return Err(format!(
                            "--min-release-seq {seq} cannot decrease --trust-in floor {}",
                            trust.min_release_seq
                        )
                        .into());
                    }
                    trust.min_release_seq = seq;
                }
                if trust.revoked.contains(&rel_kid) {
                    release_seed.fill(0);
                    return Err("release signing key is revoked in --trust-in".into());
                }
                trust.release_keys.insert(rel_kid, rel_entry);
                if let Some(root_mldsa_path) = get("--root-mldsa-key-file") {
                    let mut root_seed = load_mldsa87_seed(Path::new(root_mldsa_path))?;
                    let root_pk = mldsa87_public_key_from_seed(&root_seed);
                    root_seed.fill(0);
                    let (kid, entry) = TrustKeyEntry::new(ALG_ML_DSA_87, &root_pk)?;
                    trust.root_mldsa_keys.insert(kid, entry);
                }
                if let Some(root_slh_path) = get("--root-slh-key-file") {
                    let mut root_sk = load_slh_dsa_sk(Path::new(root_slh_path))?;
                    let root_pk = slh_dsa_public_key_from_secret(&root_sk)?;
                    root_sk.fill(0);
                    let (kid, entry) = TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, &root_pk)?;
                    trust.root_slh_keys.insert(kid, entry);
                }
                if let Err(err) = ensure_rotatable_trust(&trust) {
                    release_seed.fill(0);
                    return Err(err);
                }
                let bytes = if trust == orig_trust {
                    orig_bytes
                } else {
                    serde_json::to_vec(&trust)?
                };
                (trust, bytes)
            } else {
                let Some(root_mldsa_path) = get("--root-mldsa-key-file") else {
                    release_seed.fill(0);
                    return Err(
                        "creating a fresh rotatable trust anchor requires --root-mldsa-key-file and --root-slh-key-file (or pass --trust-in PUBLIC_TRUST_JSON)"
                            .into(),
                    );
                };
                let Some(root_slh_path) = get("--root-slh-key-file") else {
                    release_seed.fill(0);
                    return Err(
                        "creating a fresh rotatable trust anchor requires --root-mldsa-key-file and --root-slh-key-file (or pass --trust-in PUBLIC_TRUST_JSON)"
                            .into(),
                    );
                };
                let mut trust = Trust {
                    min_release_seq: requested_min_seq.unwrap_or(0),
                    ..Trust::default()
                };
                trust.release_keys.insert(rel_kid, rel_entry);
                let mut root_seed = load_mldsa87_seed(Path::new(root_mldsa_path))?;
                let root_pk = mldsa87_public_key_from_seed(&root_seed);
                root_seed.fill(0);
                let (kid, entry) = TrustKeyEntry::new(ALG_ML_DSA_87, &root_pk)?;
                trust.root_mldsa_keys.insert(kid, entry);
                let mut root_sk = load_slh_dsa_sk(Path::new(root_slh_path))?;
                let root_pk = slh_dsa_public_key_from_secret(&root_sk)?;
                root_sk.fill(0);
                let (kid, entry) = TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, &root_pk)?;
                trust.root_slh_keys.insert(kid, entry);
                if let Err(err) = ensure_rotatable_trust(&trust) {
                    release_seed.fill(0);
                    return Err(err);
                }
                let bytes = serde_json::to_vec(&trust)?;
                (trust, bytes)
            };

            if let Err(err) = trust.check_release_seq(&release) {
                release_seed.fill(0);
                return Err(err.into());
            }

            let sign_fn = |domain: &str, data: &[u8]| -> Result<Vec<u8>> {
                Ok(serde_json::to_vec(&sign_mldsa87(
                    domain,
                    data,
                    &release_seed,
                )?)?)
            };
            for image in release.images() {
                let data = fs::read(bundle.join(format!("images/{image}.json")))?;
                Image::parse(&data)?;
                package::replace(
                    &bundle.join(format!("images/{image}.sig")),
                    &sign_fn(SIGNING_DOMAIN_IMAGE_V3, &data)?,
                )?;
            }
            package::replace(
                &bundle.join(format!("releases/{id}/signature.json")),
                &sign_fn(SIGNING_DOMAIN_RELEASE_V3, &release_bytes)?,
            )?;
            let kernel_bytes = fs::read(bundle.join(format!("releases/{id}/kernel.json")))?;
            package::replace(
                &bundle.join(format!("releases/{id}/kernel.sig")),
                &sign_fn(SIGNING_DOMAIN_KERNEL_V3, &kernel_bytes)?,
            )?;
            release_seed.fill(0);

            let trust_sha384 = sha384_hex(&trust_bytes);
            package::replace(&bundle.join("publisher.json"), &trust_bytes)?;
            package::verify(bundle, Some(&trust))?;
            println!(
                "signed {id}; publisher.json contains public key material only; OS_IMAGE_TRUST_SHA384={trust_sha384}"
            );
        }
        "rotate" => {
            let out_payload = get("--out-payload");
            let out_sig = get("--out-sig");
            let out_bundle = get("--bundle");
            if out_payload.is_some() != out_sig.is_some() {
                return Err("specify both --out-payload and --out-sig together".into());
            }
            if out_bundle.is_none() && out_payload.is_none() {
                return Err(
                    "specify --bundle DIR and/or both --out-payload FILE and --out-sig FILE".into(),
                );
            }
            let raw_current = fs::read(required("--current-trust")?)?;
            let raw_next = fs::read(required("--next-trust")?)?;
            let mut root_mldsa_seed =
                load_mldsa87_seed(Path::new(required("--root-mldsa-key-file")?))?;
            let mut root_slh_sk = load_slh_dsa_sk(Path::new(required("--root-slh-key-file")?))?;
            let res = sign_trust_rotation(
                &raw_current,
                &raw_next,
                &root_mldsa_seed,
                &root_slh_sk,
            );
            root_mldsa_seed.fill(0);
            root_slh_sk.fill(0);
            let (rot_payload, rot_sig) = res?;
            let (_, verified_next) = Trust::verify_rotation(&raw_current, &rot_payload, &rot_sig)?;
            if let (Some(payload_path), Some(sig_path)) = (out_payload, out_sig) {
                package::replace(Path::new(payload_path), &rot_payload)?;
                package::replace(Path::new(sig_path), &rot_sig)?;
            }
            if let Some(bundle_dir) = out_bundle {
                let rotations_path = Path::new(bundle_dir).join("trust-rotations.json");
                let sig_obj: RotationSignatures = os_image::parse(&rot_sig)?;
                let record = TrustRotationRecord {
                    payload_b64: b64url_encode(&rot_payload),
                    signature: sig_obj,
                };
                let mut records = if rotations_path.exists() {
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
                package::replace(&rotations_path, &serde_json::to_vec(&records)?)?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "epoch": verified_next.epoch,
                    "min_release_seq": verified_next.min_release_seq,
                    "next_trust_sha384": sha384_hex(&raw_next),
                }))?
            );
        }
        _ => unreachable!(),
    }
    Ok(())
}
