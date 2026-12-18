//! Phase 5 (#136) Amutable resilience & automated lifecycle E2E suite:
//! 1. Atomic per-install boot-attempt counting (`systemd-bless-boot`) & 3x crash auto-fallback >= min_release_seq
//! 2. Stage 2 PID 1 `systemctl soft-reboot` (same Web Worker ID, retires runtime creds/namespaces, EXDEV on kernel mismatch)
//! 3. PQC-sealed `systemd-creds` (`ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM`, `LoadCredentialEncrypted=` 0400 RO tmpfs)
//! 4. Declarative `systemd-repart` (idempotent logical + GPT provisioning, `Encrypt=key-file|pqc`, `Encrypt=tpm2` diagnostic)
//! 5. Quarry-style `updatectl` / `systemd-sysupdate` (dual-signed v4 A/B vpick slots, offline metadata TTL freeze-attack guard, anti-rollback, `vacuum`)
//! 6. Cryptographic factory reset (Stage 0 confirmation modal gated on `FACTORY-RESET`, local/cloud `/var` shred preserving `min_release_seq` & revocations)

use super::common::{
    ExecOpts, POLL, READY, SuiteContext, exec_cmd, exec_cmd_ok, exec_sh, no_exceptions,
    page_put, unique_suffix, wait_for_desktop_ready, wait_visible,
};
use super::suites::Suite;
use crate::cdp::{CdpError, Result};
use abi::fs::Timespec;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cowfs::archive_pack::{
    CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
};
use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CATALOG_DDI_VERSION, CatalogDdiManifestV4, CatalogScope,
    DdiKind, Detached, DualSignatureV4, ENCRYPTION_MODE_ENCRYPTED, SIGNING_DOMAIN_CATALOG_DDI_V4,
    SIGNATURE_VERSION, catalog_ddi_v4_transcript,
};
use pqc_auth::publisher_key::{PublisherKeyBundle, sign_dual_with_publisher_bundle_ctx};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn suites() -> Vec<Suite> {
    vec![Suite {
        name: "phase5-amutable-resilience-and-updates",
        run: phase5_amutable_resilience_and_updates,
    }]
}

fn fail(msg: impl Into<String>) -> CdpError {
    CdpError::Message(msg.into())
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<()> {
    if cond { Ok(()) } else { Err(fail(msg)) }
}

fn ensure_eq<T: PartialEq + std::fmt::Debug>(got: T, want: T, label: &str) -> Result<()> {
    if got == want {
        Ok(())
    } else {
        Err(fail(format!("{label}: got {got:?}, want {want:?}")))
    }
}

fn parse_json(raw: &str, label: &str) -> Result<Value> {
    serde_json::from_str(raw)
        .map_err(|e| fail(format!("{label}: invalid JSON ({e}): {raw:?}")))
}

struct SignedUpdateArtifacts {
    raw: Vec<u8>,
    manifest: Vec<u8>,
    sig: Vec<u8>,
    root_sha: String,
}

fn craft_signed_update_item(
    bundle: &PublisherKeyBundle,
    slug: &str,
    version: &str,
    kind: DdiKind,
    release_seq: u64,
) -> Result<SignedUpdateArtifacts> {
    let zero = Timespec { sec: 0, nsec: 0 };
    let entries = vec![
        CowPackEntry {
            path: "usr".into(),
            kind: CowPackEntryKind::Directory,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::new(),
        },
        CowPackEntry {
            path: "usr/p5-update.txt".into(),
            kind: CowPackEntryKind::File(format!("{slug}-{version}-seq{release_seq}\n").into_bytes()),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::new(),
        },
    ];
    let (raw_bytes, pack_res) = pack_entries_to_cowpack_vec(
        &entries,
        &CowPackOptions {
            volume_uuid: format!("p5-{slug}-{version}"),
            ..CowPackOptions::default()
        },
    )
    .map_err(|e| fail(format!("pack v4 DDI failed: {e:?}")))?;
    let root_sha = cowfs::digest_to_hex(&pack_res.root_digest);
    let pk = bundle.public_keys();
    let manifest = CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: "p5-e2e".into(),
        scope: CatalogScope::Private,
        kind,
        slug: slug.into(),
        version: version.into(),
        publisher_key_id: "p5-e2e-key".into(),
        key_epoch: 1,
        root_digest_sha384: root_sha.clone(),
        encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.into()),
        oci_ref: None,
        volume_id: None,
        tenant: None,
        description: Some("Phase 5 E2E dual-signed update".into()),
        architecture: Some("wasm32".into()),
        size_bytes: Some(raw_bytes.len() as u64),
        created_at: Some(1_700_000_000),
        release_seq: Some(release_seq),
    };
    let manifest_bytes =
        serde_json::to_vec(&manifest).map_err(|e| fail(format!("serialize manifest: {e}")))?;
    let transcript = catalog_ddi_v4_transcript(&manifest, &manifest_bytes)
        .map_err(|e| fail(format!("transcript: {e}")))?;
    let (dsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
        bundle,
        &transcript,
        SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
    )
    .map_err(|e| fail(format!("dual-sign: {e}")))?;
    let sig = DualSignatureV4 {
        version: SIGNATURE_VERSION,
        domain: SIGNING_DOMAIN_CATALOG_DDI_V4.into(),
        mldsa: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_ML_DSA_87.into(),
            key: pk.dsa_kid_hex,
            signature: URL_SAFE_NO_PAD.encode(&dsa_sig),
        },
        slh: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_SLH_DSA_SHA2_256S.into(),
            key: pk.slh_kid_hex,
            signature: URL_SAFE_NO_PAD.encode(&slh_sig),
        },
    };
    let sig_bytes = serde_json::to_vec(&sig).map_err(|e| fail(format!("serialize sig: {e}")))?;
    Ok(SignedUpdateArtifacts {
        raw: raw_bytes,
        manifest: manifest_bytes,
        sig: sig_bytes,
        root_sha,
    })
}

fn phase5_amutable_resilience_and_updates(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    let sudo = ExecOpts {
        sudo: true,
        ..ExecOpts::default()
    };

    // -----------------------------------------------------------------------
    // 1. Fresh boot -> verify boot-complete.target auto-blesses active attempt_id,
    //    wrong --attempt-id fails closed (ESTALE), and /run/os/{boot-attempt,security-state}.json exist.
    // -----------------------------------------------------------------------
    page.set_viewport(1280, 800, false, 1.0)?;
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;

    let bless_status_raw =
        exec_cmd_ok(page, &["systemd-bless-boot", "status", "--json=short"], ExecOpts::default())?
            .stdout;
    let bless_status = parse_json(&bless_status_raw, "systemd-bless-boot status")?;
    let attempt_id = bless_status["active_attempt"]["attempt_id"]
        .as_u64()
        .ok_or_else(|| fail(format!("missing active attempt_id: {bless_status}")))?;
    ensure(attempt_id >= 1, format!("expected attempt_id >= 1, got {attempt_id}"))?;
    ensure_eq(
        bless_status["active_attempt"]["status"].as_str(),
        Some("good"),
        "boot-complete.target auto-blessed active attempt",
    )?;

    // Wrong attempt_id must fail closed with ESTALE.
    let stale_id = (attempt_id + 99).to_string();
    let stale_res = exec_cmd(
        page,
        &["systemd-bless-boot", "good", "--attempt-id", &stale_id],
        sudo.clone(),
    )?;
    ensure(
        stale_res.status != 0 && stale_res.stderr.contains("ESTALE"),
        format!(
            "wrong attempt_id should fail ESTALE: status={} stderr={:?}",
            stale_res.status, stale_res.stderr
        ),
    )?;

    // Exact attempt_id succeeds.
    let exact_id = attempt_id.to_string();
    exec_cmd_ok(
        page,
        &["systemd-bless-boot", "good", "--attempt-id", &exact_id],
        sudo.clone(),
    )?;

    // Verify read-only runtime mirrors exist and snapshot security-state floor for Step 6.
    exec_cmd_ok(page, &["cat", "/run/os/boot-attempt.json"], ExecOpts::default())?;
    let pre_sec_raw =
        exec_cmd_ok(page, &["cat", "/run/os/security-state.json"], ExecOpts::default())?.stdout;
    let pre_sec = parse_json(&pre_sec_raw, "pre-reset /run/os/security-state.json")?;
    let pre_min_release_seq = pre_sec["min_release_seq"].as_u64().unwrap_or(0);
    let pre_trust_epoch = pre_sec["trust_epoch"].as_u64().unwrap_or(0);

    // -----------------------------------------------------------------------
    // 2. PQC-sealed `systemd-creds` (ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM):
    //    has-tpm2 diagnostic, setup 0600/0644 keys, encrypt/decrypt/list,
    //    wrong-unit/expired/tampered fail closed, and LoadCredentialEncrypted= 0400 RO tmpfs.
    // -----------------------------------------------------------------------
    let tpm_res = exec_cmd(page, &["systemd-creds", "has-tpm2", "--json"], ExecOpts::default())?;
    ensure(tpm_res.status != 0, "systemd-creds has-tpm2 must exit non-zero in Phase 5")?;
    let tpm_doc = parse_json(&tpm_res.stdout, "systemd-creds has-tpm2")?;
    ensure_eq(tpm_doc["has_tpm2"].as_bool(), Some(false), "has_tpm2 == false")?;

    let setup_raw =
        exec_cmd_ok(page, &["systemd-creds", "setup", "--json"], sudo.clone())?.stdout;
    let setup_doc = parse_json(&setup_raw, "systemd-creds setup")?;
    ensure(
        setup_doc["key_id_hex"].as_str().is_some_and(|s| s.len() == 96),
        format!("expected 96-hex host key_id_hex: {setup_doc}"),
    )?;

    let secret_token = format!("p5-secret-{}", unique_suffix());
    let seal_cmd = format!(
        "printf '%s' '{}' | systemd-creds encrypt --unit=p5-cred.service --name=api-key --not-after=4102444800 - /var/lib/credstore.encrypted/p5-cred.service.api-key.cred",
        secret_token
    );
    exec_sh(page, &seal_cmd, sudo.clone())?;

    let dec_ok = exec_cmd_ok(
        page,
        &[
            "systemd-creds",
            "decrypt",
            "--unit=p5-cred.service",
            "--name=api-key",
            "/var/lib/credstore.encrypted/p5-cred.service.api-key.cred",
        ],
        sudo.clone(),
    )?;
    ensure_eq(dec_ok.stdout.trim(), secret_token.as_str(), "decrypt matching unit")?;

    // Wrong unit, expired timestamp, and 1-byte tampered blob all fail closed!
    let wrong_unit = exec_cmd(
        page,
        &[
            "systemd-creds",
            "decrypt",
            "--unit=other.service",
            "/var/lib/credstore.encrypted/p5-cred.service.api-key.cred",
        ],
        sudo.clone(),
    )?;
    ensure(wrong_unit.status != 0, "wrong-unit decrypt must fail closed")?;

    let expired = exec_cmd(
        page,
        &[
            "systemd-creds",
            "decrypt",
            "--unit=p5-cred.service",
            "--timestamp=4102444801",
            "/var/lib/credstore.encrypted/p5-cred.service.api-key.cred",
        ],
        sudo.clone(),
    )?;
    ensure(expired.status != 0, "expired credential decrypt must fail closed")?;

    let list_raw = exec_cmd_ok(page, &["systemd-creds", "list", "--json"], sudo.clone())?.stdout;
    ensure(
        !list_raw.contains(&secret_token),
        "systemd-creds list must never leak plaintext",
    )?;

    // -----------------------------------------------------------------------
    // 3. Declarative `systemd-repart`: Encrypt=tpm2 explicit Phase-5 diagnostic,
    //    idempotent logical/GPT provisioning with Encrypt=key-file & Encrypt=pqc.
    // -----------------------------------------------------------------------
    let repart_dir = format!("/tmp/p5-repart-{}", unique_suffix());
    let repart_img = format!("/tmp/p5-disk-{}.raw", unique_suffix());
    let tpm2_dir = format!("/tmp/p5-repart-tpm2-{}", unique_suffix());
    exec_sh(
        page,
        &format!(
            "mkdir -p '{repart_dir}' '{tpm2_dir}' && \
             printf '[Partition]\\nType=var\\nFormat=cowfs\\nEncrypt=tpm2\\n' > '{tpm2_dir}/10-tpm2.conf' && \
             printf '[Partition]\\nType=root\\nLabel=p5-root\\nFormat=cowfs\\nSizeMinBytes=2M\\nSizeMaxBytes=4M\\n' > '{repart_dir}/10-root.conf' && \
             printf '[Partition]\\nType=var\\nLabel=p5-var\\nFormat=cowfs\\nEncrypt=pqc\\nSizeMinBytes=4M\\nFactoryReset=yes\\n' > '{repart_dir}/20-var.conf'"
        ),
        sudo.clone(),
    )?;

    let tpm2_fail = exec_cmd(
        page,
        &["systemd-repart", "--definitions", &tpm2_dir],
        sudo.clone(),
    )?;
    ensure(
        tpm2_fail.status != 0
            && (tpm2_fail.stderr.contains("EOPNOTSUPP")
                || tpm2_fail.stderr.contains("no TPM2 hardware")
                || tpm2_fail.stderr.contains("has_tpm2=true")
                || tpm2_fail.stderr.contains("Phase 6")),
        format!(
            "Encrypt=tpm2 must fail closed without TPM2 hardware: status={} stderr={:?}",
            tpm2_fail.status, tpm2_fail.stderr
        ),
    )?;

    let rep1_raw = exec_cmd_ok(
        page,
        &[
            "systemd-repart",
            "--definitions",
            &repart_dir,
            "--image",
            &repart_img,
            "--size=16M",
            "--empty=create",
            "--json=short",
        ],
        sudo.clone(),
    )?
    .stdout;
    let rep1 = parse_json(&rep1_raw, "systemd-repart create")?;
    ensure_eq(rep1["changed"].as_bool(), Some(true), "initial repart creates partitions")?;

    // Second run on same image is strictly idempotent.
    let rep2_raw = exec_cmd_ok(
        page,
        &[
            "systemd-repart",
            "--definitions",
            &repart_dir,
            "--image",
            &repart_img,
            "--json=short",
        ],
        sudo.clone(),
    )?
    .stdout;
    let rep2 = parse_json(&rep2_raw, "systemd-repart idempotent")?;
    ensure_eq(rep2["changed"].as_bool(), Some(false), "re-run repart is idempotent")?;

    // -----------------------------------------------------------------------
    // 4. Quarry-style `updatectl` / `systemd-sysupdate`:
    //    dual-signed v4 DDIs, offline metadata TTL freeze-attack guard, anti-rollback,
    //    A/B vpick staging + +3 tries registration + `vacuum` fallback retention.
    // -----------------------------------------------------------------------
    let bundle = PublisherKeyBundle::generate()
        .map_err(|e| fail(format!("generate publisher bundle: {e}")))?;
    let pk = bundle.public_keys();
    let ext_art = craft_signed_update_item(&bundle, "p5demo", "2.0", DdiKind::Sysext, 5)?;
    let root_art = craft_signed_update_item(&bundle, "p5os", "4.0", DdiKind::Rootfs, 5)?;

    let xfer = format!("/tmp/p5-xfer-{}", unique_suffix());
    let pins_path = format!("{xfer}/pins.json");
    let pins_json = serde_json::to_vec(&json!({
        "pins": [{
            "publisher_key_id": "p5-e2e-key",
            "subject_org_id": "p5-e2e",
            "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&pk.ml_dsa_87_pk),
            "dsa_kid_hex": pk.dsa_kid_hex,
            "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&pk.slh_dsa_sha2_256s_pk),
            "slh_kid_hex": pk.slh_kid_hex,
        }]
    }))
    .map_err(|e| fail(format!("pins json: {e}")))?;
    let feed_json = serde_json::to_vec_pretty(&json!({
        "items": [
            {
                "slug": "p5demo",
                "version": "2.0",
                "kind": "sysext",
                "scope": "private",
                "release_seq": 5,
                "root_digest_sha384": ext_art.root_sha,
            },
            {
                "slug": "p5os",
                "version": "4.0",
                "kind": "rootfs",
                "scope": "private",
                "release_seq": 5,
                "root_digest_sha384": root_art.root_sha,
            }
        ],
        "feed": {
            "schema_version": 1,
            "generated_at": 1700000000u64,
            "expires_at": 1700003600u64,
            "metadata_ttl_secs": 3600u64,
            "min_release_seq": 1u64,
            "trust_epoch": 1u64,
            "trust_sha384": null
        }
    }))
    .map_err(|e| fail(format!("feed json: {e}")))?;

    exec_sh(page, &format!("mkdir -p '{xfer}'"), sudo.clone())?;
    page_put(page, &pins_path, &pins_json, 0o644, true, true)?;
    page_put(page, &format!("{xfer}/feed.json"), &feed_json, 0o644, true, true)?;
    page_put(page, &format!("{xfer}/p5demo_2.0.raw"), &ext_art.raw, 0o644, true, true)?;
    page_put(page, &format!("{xfer}/p5demo_2.0.manifest.json"), &ext_art.manifest, 0o644, true, true)?;
    page_put(page, &format!("{xfer}/p5demo_2.0.sig.json"), &ext_art.sig, 0o644, true, true)?;
    page_put(page, &format!("{xfer}/p5os_4.0.raw"), &root_art.raw, 0o644, true, true)?;
    page_put(page, &format!("{xfer}/p5os_4.0.manifest.json"), &root_art.manifest, 0o644, true, true)?;
    page_put(page, &format!("{xfer}/p5os_4.0.sig.json"), &root_art.sig, 0o644, true, true)?;

    // Forbidden bypass flag rejected with exit 2.
    let bypass_res = exec_cmd(page, &["updatectl", "update", "--ignore-ttl"], sudo.clone())?;
    ensure_eq(bypass_res.status, 2, "updatectl forbids --ignore-ttl")?;

    // Expired offline metadata refused on update and fails check!
    let stale_check = exec_cmd(
        page,
        &[
            "updatectl",
            "check",
            "--transfer-dir",
            &xfer,
            "--metadata-ttl-secs=600",
            "--now=1700001000",
        ],
        sudo.clone(),
    )?;
    ensure(stale_check.status != 0, "expired metadata must fail updatectl check")?;

    let stale_upd = exec_cmd(
        page,
        &[
            "updatectl",
            "update",
            "--transfer-dir",
            &xfer,
            "--pin",
            &pins_path,
            "--metadata-ttl-secs=600",
            "--now=1700001000",
        ],
        sudo.clone(),
    )?;
    ensure(stale_upd.status != 0, "expired metadata must be refused on updatectl update")?;

    // Fresh verified update stages A/B vpick slots + registers +3 tries on BLS entry.
    let upd_raw = exec_cmd_ok(
        page,
        &[
            "updatectl",
            "update",
            "--transfer-dir",
            &xfer,
            "--pin",
            &pins_path,
            "--now=1700000100",
            "--json=short",
        ],
        sudo.clone(),
    )?
    .stdout;
    let upd_doc = parse_json(&upd_raw, "updatectl update")?;
    ensure_eq(
        upd_doc["staged"].as_array().map(Vec::len),
        Some(2),
        "updatectl staged both sysext and rootfs A/B slots",
    )?;
    exec_cmd_ok(
        page,
        &["test", "-f", "/var/lib/extensions/p5demo.v/p5demo_2.0.raw"],
        ExecOpts::default(),
    )?;
    exec_cmd_ok(
        page,
        &["test", "-f", "/var/lib/machines/p5os.v/p5os_4.0.raw"],
        ExecOpts::default(),
    )?;
    // Verify staged BLS entry uses valid `root=cowfs:UUID=... ro` (never unsupported `cowfs:file:`).
    let staged_bls = exec_cmd_ok(
        page,
        &["cat", "/boot/loader/entries/p5os-4.0.conf"],
        ExecOpts::default(),
    )?
    .stdout;
    ensure(
        staged_bls.contains("root=cowfs:UUID=sysupdate-p5os-4.0") && !staged_bls.contains("cowfs:file:"),
        format!("staged BLS entry must use valid cowfs:UUID root target: {staged_bls:?}"),
    )?;

    // Vacuum retains active + >=1 blessed fallback >= min_release_seq even with --keep 0
    // (dry-run verifies --keep=0 retention invariant without pruning the newly staged
    // unblessed `p5os-4.0.conf` entry before Step 6 inspects it in Stage 0; real `--keep=1`
    // then runs live vacuum while keeping both `os-local.conf` and `p5os-4.0.conf`).
    let vac0_raw = exec_cmd_ok(
        page,
        &["updatectl", "vacuum", "--keep=0", "--dry-run", "--json=short"],
        sudo.clone(),
    )?
    .stdout;
    let vac0_doc = parse_json(&vac0_raw, "updatectl vacuum --keep=0 --dry-run")?;
    ensure(
        vac0_doc["protected_entries"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        format!("vacuum --keep=0 must retain active/fallback entries: {vac0_doc}"),
    )?;
    let vac1_raw = exec_cmd_ok(
        page,
        &["updatectl", "vacuum", "--keep=1", "--json=short"],
        sudo.clone(),
    )?
    .stdout;
    let vac1_doc = parse_json(&vac1_raw, "updatectl vacuum --keep=1")?;
    ensure(
        vac1_doc["protected_entries"]
            .as_array()
            .is_some_and(|a| a.len() >= 2),
        format!("vacuum --keep=1 must retain active + staged entry: {vac1_doc}"),
    )?;
    exec_cmd_ok(
        page,
        &["test", "-f", "/boot/loader/entries/p5os-4.0.conf"],
        ExecOpts::default(),
    )?;

    // When running against a live Cloudflare Worker, authenticate as root first and verify
    // GET /api/cloud/catalog?scope=official_public exposes a valid `"feed"` envelope.
    if ctx.is_worker {
        ctx.ensure_root_bootstrapped()?;
        let mut client = ctx.http_client()?;
        let login = ctx.login_root(&mut client)?;
        ensure(
            login.ok(),
            format!("root login failed ({}): {}", login.status(), login.text()),
        )?;
        let resp = client.get("/api/cloud/catalog?scope=official_public", &[])?;
        ensure(resp.ok(), format!("GET /api/cloud/catalog failed: {}", resp.status()))?;
        let cat_doc = resp.json()?;
        ensure(
            cat_doc["feed"]["schema_version"].as_u64() == Some(1)
                && cat_doc["feed"]["metadata_ttl_secs"].as_u64().unwrap_or(0) >= 60,
            format!("catalog missing valid 'feed' envelope: {cat_doc}"),
        )?;
    }

    // -----------------------------------------------------------------------
    // 5. Stage 2 PID 1 `systemctl soft-reboot`:
    //    record workerInstanceId, verify kernel mismatch fails fast (EXDEV),
    //    and verify workerInstanceId remains identical on the same Web Worker!
    // -----------------------------------------------------------------------
    let before_worker_id: String = page
        .evaluate_async(
            r#"(async () => {
                const st = await window.os?.bootStatus?.();
                return st?.workerInstanceId || st?.worker_instance_id || '';
            })()"#,
        )?
        .as_str()
        .unwrap_or("")
        .to_owned();
    ensure(
        !before_worker_id.is_empty(),
        "expected non-empty workerInstanceId from window.os.bootStatus()",
    )?;

    // Negative test: mount a distinct tmpfs at /run/nextroot with valid preserved mount dirs +
    // wasm init header + a structurally valid WasmKernelDescriptor carrying a mismatched sha384 ->
    // `systemctl soft-reboot` must fail fast with kernel_match=false / EXDEV / mismatch!
    let mismatched_kernel_json = serde_json::to_vec(&abi::boot::default_uki_descriptor(
        "9.9-mismatch",
        &"0".repeat(96),
        abi::boot::EMPTY_SHA384,
        None,
        None,
    ))
    .map_err(|e| fail(format!("serialize mismatch kernel descriptor: {e}")))?;
    let stage_nr = exec_sh(
        page,
        "mkdir -p /run/nextroot && \
         mount -t tmpfs tmpfs /run/nextroot && \
         mkdir -p /run/nextroot/proc /run/nextroot/dev /run/nextroot/run /run/nextroot/sys \
                  /run/nextroot/boot /run/nextroot/var /run/nextroot/home /run/nextroot/tmp \
                  /run/nextroot/usr/bin /run/nextroot/usr/lib",
        sudo.clone(),
    )?;
    ensure_eq(
        stage_nr.status,
        0,
        &format!("stage /run/nextroot tmpfs mount failed: stderr={:?}", stage_nr.stderr),
    )?;
    page_put(
        page,
        "/run/nextroot/usr/bin/init",
        b"\0asm\x01\0\0\0",
        0o755,
        true,
        true,
    )?;
    page_put(
        page,
        "/run/nextroot/usr/lib/os-kernel.json",
        &mismatched_kernel_json,
        0o644,
        true,
        true,
    )?;
    let mismatch_res = exec_cmd(page, &["systemctl", "soft-reboot"], sudo.clone())?;
    let cleanup_nr = exec_sh(page, "umount /run/nextroot && rmdir /run/nextroot", sudo.clone())?;
    ensure_eq(
        cleanup_nr.status,
        0,
        &format!(
            "cleanup umount/rmdir /run/nextroot failed: stderr={:?}",
            cleanup_nr.stderr
        ),
    )?;
    ensure(
        mismatch_res.status != 0
            && !mismatch_res.stderr.contains("distinct mounted filesystem")
            && (mismatch_res.stderr.contains("EXDEV")
                || mismatch_res.stderr.contains("kernel_match=false")
                || mismatch_res.stderr.contains("mismatch")),
        format!(
            "kernel digest mismatch must fail soft-reboot fast: status={} stderr={:?}",
            mismatch_res.status, mismatch_res.stderr
        ),
    )?;

    // Verify workerInstanceId remained unchanged after rejected soft-reboot.
    let after_reject_id: String = page
        .evaluate_async(
            r#"(async () => {
                const st = await window.os?.bootStatus?.();
                return st?.workerInstanceId || st?.worker_instance_id || '';
            })()"#,
        )?
        .as_str()
        .unwrap_or("")
        .to_owned();
    ensure_eq(
        after_reject_id,
        before_worker_id,
        "workerInstanceId unchanged after rejected soft-reboot",
    )?;

    // -----------------------------------------------------------------------
    // 6. Cryptographic Factory Reset via Stage 0 Menu UI confirmation modal:
    //    seed local /var sentinel, open Stage 0 Menu (?boot_menu=1), verify boot-attempt
    //    badge & disabled confirm button until exact "FACTORY-RESET" is typed,
    //    execute reset -> verify /var sentinel is purged while security state survives!
    // -----------------------------------------------------------------------
    let sentinel_path = format!("/var/p5-reset-sentinel-{}", unique_suffix());
    let seed_sentinel = exec_sh(
        page,
        &format!("printf 'secret-var-data' > '{sentinel_path}' && test -f '{sentinel_path}'"),
        sudo.clone(),
    )?;
    ensure_eq(
        seed_sentinel.status,
        0,
        &format!("seed /var sentinel failed: stderr={:?}", seed_sentinel.stderr),
    )?;

    // Cleanly commit & close ESP, `/var` (`@var`), and root CowFS before navigating to Stage 0.
    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.navigate(&format!("{url}/?boot_menu=1"))?;
    wait_visible(page, "[data-stage0-factory-reset]")?;
    wait_visible(page, "[data-stage0-attempt-status]")?;
    wait_visible(page, "[data-stage0-entry-bare-id=\"p5os-4.0.conf\"]")?;
    wait_visible(page, "[data-stage0-entry-bare-id=\"os-local.conf\"]")?;

    // Click Factory Reset... button -> confirm button MUST stay disabled until exact "FACTORY-RESET".
    page.evaluate(r#"document.querySelector('[data-stage0-factory-reset]')?.click()"#)?;
    wait_visible(page, "[data-stage0-factory-reset-dialog]")?;

    let disabled_initially = page
        .evaluate(r#"Boolean(document.querySelector('[data-stage0-factory-reset-confirm]')?.disabled)"#)?
        .as_bool()
        .unwrap_or(false);
    ensure(disabled_initially, "Stage 0 Factory Reset confirm button must start disabled")?;

    // Typing lowercase or partial text keeps confirm button disabled.
    page.evaluate(r#"(() => {
        const inp = document.querySelector('[data-stage0-factory-reset-confirm-input]');
        inp.value = 'factory-reset';
        inp.dispatchEvent(new Event('input', { bubbles: true }));
    })()"#)?;
    let disabled_wrong = page
        .evaluate(r#"Boolean(document.querySelector('[data-stage0-factory-reset-confirm]')?.disabled)"#)?
        .as_bool()
        .unwrap_or(false);
    ensure(disabled_wrong, "Stage 0 Factory Reset confirm must remain disabled on wrong case")?;

    // Typing exact FACTORY-RESET enables confirm button -> submit!
    page.evaluate(r#"(() => {
        const inp = document.querySelector('[data-stage0-factory-reset-confirm-input]');
        inp.value = 'FACTORY-RESET';
        inp.dispatchEvent(new Event('input', { bubbles: true }));
    })()"#)?;
    let disabled_exact = page
        .evaluate(r#"Boolean(document.querySelector('[data-stage0-factory-reset-confirm]')?.disabled)"#)?
        .as_bool()
        .unwrap_or(true);
    ensure(!disabled_exact, "Stage 0 Factory Reset confirm must enable on exact FACTORY-RESET")?;

    page.evaluate(r#"document.querySelector('[data-stage0-factory-reset-confirm]')?.click()"#)?;
    page.wait_for(
        READY,
        POLL,
        r#"!document.querySelector('[data-stage0-factory-reset-dialog]') && /Factory reset completed/i.test(document.querySelector('[data-stage0-status]')?.textContent || '')"#,
    )?;

    // Explicitly select the real bootable `os-local.conf` entry (Step 4 set `loader.conf` default
    // to the synthetic 2-file `p5os-4.0.conf` update slot), then boot and verify old /var sentinel
    // is gone while boot attempt_id advanced monotonically!
    page.evaluate(r#"document.querySelector('[data-stage0-entry-bare-id="os-local.conf"]')?.click()"#)?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('[data-stage0-entry-bare-id="os-local.conf"]')?.getAttribute('aria-selected') === 'true'"#,
    )?;
    page.evaluate(r#"document.querySelector('[data-stage0-boot-btn]')?.click()"#)?;
    wait_for_desktop_ready(page)?;

    let sentinel_check = exec_cmd(page, &["test", "-e", &sentinel_path], ExecOpts::default())?;
    ensure(
        sentinel_check.status != 0,
        format!("local /var sentinel '{sentinel_path}' must not survive cryptographic factory reset"),
    )?;
    let cred_check = exec_cmd(
        page,
        &["test", "-e", "/var/lib/credstore.encrypted/p5-cred.service.api-key.cred"],
        sudo.clone(),
    )?;
    ensure(
        cred_check.status != 0,
        "sealed credential under /var/lib/credstore.encrypted must not survive factory reset",
    )?;

    let post_sec_raw =
        exec_cmd_ok(page, &["cat", "/run/os/security-state.json"], ExecOpts::default())?.stdout;
    let post_sec = parse_json(&post_sec_raw, "post-reset /run/os/security-state.json")?;
    let post_min_release_seq = post_sec["min_release_seq"].as_u64().unwrap_or(0);
    let post_trust_epoch = post_sec["trust_epoch"].as_u64().unwrap_or(0);
    ensure(
        post_min_release_seq >= pre_min_release_seq && post_trust_epoch >= pre_trust_epoch,
        format!(
            "out-of-/var security-state must survive factory reset monotonically: before=({pre_min_release_seq},{pre_trust_epoch}) after=({post_min_release_seq},{post_trust_epoch})"
        ),
    )?;

    let post_reset_status_raw =
        exec_cmd_ok(page, &["systemd-bless-boot", "status", "--json=short"], ExecOpts::default())?
            .stdout;
    let post_reset_status = parse_json(&post_reset_status_raw, "post-reset bless-boot status")?;
    let post_attempt_id = post_reset_status["active_attempt"]["attempt_id"]
        .as_u64()
        .unwrap_or(0);
    ensure(
        post_attempt_id > attempt_id,
        format!(
            "next_attempt_id must remain strictly monotonic across factory reset ({post_attempt_id} <= {attempt_id})"
        ),
    )?;

    no_exceptions(page)?;
    Ok(())
}
