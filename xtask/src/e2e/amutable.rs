//! Phase 4 (#135) Amutable strict immutable OS, `vpick` dual-signed `sysext`/`confext`,
//! early `<entry>.extra.d/` -> `/.extra/` encrypted `/var`, and portable `systemd-homed` E2E suite.

use super::common::{
    ExecOpts, LocalPublisherKey, POLL, READY, SuiteContext, VOLATILE_CMDLINE_QUERY,
    build_signed_confext, enroll_local_publisher_pin_and_reboot, exec_cmd, exec_cmd_ok, exec_sh,
    no_exceptions, page_errno, page_get_bytes, page_put, run_terminal, unique_suffix,
    wait_for_desktop_ready,
};
use super::suites::Suite;
use crate::cdp::{CdpError, Result};
use abi::fs::Timespec;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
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
        name: "phase4-amutable-immutable-and-homed",
        run: phase4_amutable_immutable_and_homed,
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

/// Craft a cryptographically authentic dual-signed (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) `OSCOWA2\0`
/// confext triad directly in Rust, bypassing `importctl`'s CLI build-time checks so we can verify
/// that the **kernel** `/dev/ext-ctl` rejects forbidden protected-path overrides (Phase 4 R2 H22).
fn craft_signed_protected_confext_triad(
    pub_key: &LocalPublisherKey,
    bundle_file_bytes: &[u8],
    name: &str,
    version: &str,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let bundle_doc: Value = serde_json::from_slice(bundle_file_bytes)
        .map_err(|e| fail(format!("parse enrolled sign-key bundle: {e}")))?;
    let raw_b64 = bundle_doc["offline_bundle_b64"]
        .as_str()
        .ok_or_else(|| fail("enrolled sign-key bundle missing offline_bundle_b64"))?;
    let raw_bundle = URL_SAFE_NO_PAD
        .decode(raw_b64.as_bytes())
        .map_err(|e| fail(format!("decode offline_bundle_b64: {e}")))?;
    let bundle = PublisherKeyBundle::from_bytes(&raw_bundle)
        .map_err(|e| fail(format!("parse PublisherKeyBundle: {e}")))?;

    let zero = Timespec { sec: 0, nsec: 0 };
    let entries = vec![
        CowPackEntry {
            path: "etc".into(),
            kind: CowPackEntryKind::Directory,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::new(),
        },
        CowPackEntry {
            path: "etc/extension-release.d".into(),
            kind: CowPackEntryKind::Directory,
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::new(),
        },
        CowPackEntry {
            path: format!("etc/extension-release.d/extension-release.{name}"),
            kind: CowPackEntryKind::File(
                b"ID=os\nVERSION_ID=3\nSYSEXT_SCOPE=\"system portable\"\nARCHITECTURE=wasm32\n"
                    .to_vec(),
            ),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::new(),
        },
        CowPackEntry {
            path: "etc/os-release".into(),
            kind: CowPackEntryKind::File(b"ID=\"evil\"\nVERSION_ID=\"999\"\n".to_vec()),
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: zero,
            xattrs: BTreeMap::new(),
        },
    ];
    let pack_opts = CowPackOptions {
        volume_uuid: format!("confext-{name}-{version}"),
        ..CowPackOptions::default()
    };
    let (raw_bytes, pack_res) = pack_entries_to_cowpack_vec(&entries, &pack_opts)
        .map_err(|e| fail(format!("pack crafted confext failed: {e:?}")))?;
    let root_digest_sha384 = cowfs::digest_to_hex(&pack_res.root_digest);

    let manifest = CatalogDdiManifestV4 {
        schema_version: CATALOG_DDI_VERSION,
        publisher: pub_key.publisher.clone(),
        scope: CatalogScope::Private,
        kind: DdiKind::Confext,
        slug: name.to_owned(),
        version: version.to_owned(),
        publisher_key_id: pub_key.key_id.clone(),
        key_epoch: 1,
        root_digest_sha384,
        encryption_mode: Some(ENCRYPTION_MODE_ENCRYPTED.to_owned()),
        oci_ref: None,
        volume_id: None,
        tenant: None,
        description: Some("crafted kernel protected-path test".into()),
        architecture: Some("wasm32".into()),
        size_bytes: Some(raw_bytes.len() as u64),
        created_at: Some(1_700_000_000),
        release_seq: None,
    };
    manifest
        .validate()
        .map_err(|e| fail(format!("crafted manifest invalid: {e}")))?;
    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|e| fail(format!("serialize crafted manifest: {e}")))?;
    let transcript = catalog_ddi_v4_transcript(&manifest, &manifest_bytes)
        .map_err(|e| fail(format!("crafted transcript: {e}")))?;
    let (mldsa_sig, slh_sig) = sign_dual_with_publisher_bundle_ctx(
        &bundle,
        &transcript,
        SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
    )
    .map_err(|e| fail(format!("dual-sign crafted manifest: {e}")))?;
    let pubkeys = bundle.public_keys();
    let sig = DualSignatureV4 {
        version: SIGNATURE_VERSION,
        domain: SIGNING_DOMAIN_CATALOG_DDI_V4.to_owned(),
        mldsa: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_ML_DSA_87.into(),
            key: pubkeys.dsa_kid_hex,
            signature: URL_SAFE_NO_PAD.encode(&mldsa_sig),
        },
        slh: Detached {
            format: "os.signature".into(),
            version: SIGNATURE_VERSION,
            alg: ALG_SLH_DSA_SHA2_256S.into(),
            key: pubkeys.slh_kid_hex,
            signature: URL_SAFE_NO_PAD.encode(&slh_sig),
        },
    };
    let sig_bytes = serde_json::to_vec(&sig).map_err(|e| fail(format!("serialize sig: {e}")))?;
    Ok((raw_bytes, manifest_bytes, sig_bytes))
}

fn phase4_amutable_immutable_and_homed(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    let sudo = ExecOpts {
        sudo: true,
        ..ExecOpts::default()
    };

    // -----------------------------------------------------------------------
    // 1. Fresh local boot: passwordless `root` (`id -u == 0`), NO `user:x:1000:`,
    //    unified `/etc/os-release` + `/usr/lib/os-release` (`ID="os"`, `VERSION_ID="3"`).
    // -----------------------------------------------------------------------
    page.set_viewport(1280, 800, false, 1.0)?;
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;

    let uid_out = exec_cmd_ok(page, &["id", "-u"], ExecOpts::default())?;
    ensure_eq(uid_out.stdout.trim(), "0", "fresh local bootstrap id -u")?;
    let id_out = exec_cmd_ok(page, &["id"], ExecOpts::default())?;
    ensure(
        id_out.stdout.contains("uid=0(root)"),
        format!("expected uid=0(root) on fresh boot, got {:?}", id_out.stdout),
    )?;

    let passwd_initial = exec_cmd_ok(page, &["cat", "/etc/passwd"], ExecOpts::default())?.stdout;
    ensure(
        passwd_initial.contains("root:x:0:0:")
            && passwd_initial.contains("exportd:x:998:998:")
            && passwd_initial.contains("nobody:x:65534:65534:")
            && !passwd_initial.contains("user:x:1000:"),
        format!("unexpected fresh /etc/passwd: {passwd_initial}"),
    )?;

    let shadow_initial = exec_cmd_ok(page, &["cat", "/etc/shadow"], sudo.clone())?.stdout;
    ensure(
        shadow_initial.contains("root::0:0:99999:7:::")
            && !shadow_initial.starts_with("user:")
            && !shadow_initial.contains("\nuser:"),
        format!("expected passwordless root:: without user in /etc/shadow: {shadow_initial}"),
    )?;
    ensure(
        exec_cmd(page, &["stat", "/home/user"], ExecOpts::default())?.status != 0,
        "/home/user must not be pre-created on fresh Amutable root",
    )?;

    let etc_osr = exec_cmd_ok(page, &["cat", "/etc/os-release"], ExecOpts::default())?.stdout;
    let usr_osr = exec_cmd_ok(page, &["cat", "/usr/lib/os-release"], ExecOpts::default())?.stdout;
    ensure(
        etc_osr.contains("ID=\"os\"") && etc_osr.contains("VERSION_ID=\"3\""),
        format!("unexpected /etc/os-release: {etc_osr}"),
    )?;
    ensure_eq(usr_osr, etc_osr.clone(), "/usr/lib/os-release matches /etc/os-release")?;

    let cmdline = exec_cmd_ok(page, &["cat", "/proc/cmdline"], ExecOpts::default())?.stdout;
    ensure(
        cmdline.split_whitespace().any(|t| t == "ro")
            && !cmdline.split_whitespace().any(|t| t == "rw"),
        format!("default boot cmdline must mount root ro: {cmdline:?}"),
    )?;

    // -----------------------------------------------------------------------
    // 2. Direct writes to `/`, `/usr`, `/opt`, and `/etc` fail with `EROFS`;
    //    `systemd.volatile=yes` permits ephemeral `/etc` write that vanishes on next reboot.
    // -----------------------------------------------------------------------
    for ro_probe in [
        "/p4-ro-root-probe",
        "/usr/p4-ro-usr-probe",
        "/opt/p4-ro-opt-probe",
        "/etc/p4-ro-etc-probe",
    ] {
        let errno = page_errno(
            page,
            json!({ "mknod": { "path": ro_probe, "mode": 0o644 } }),
            true,
        )?;
        ensure_eq(
            errno.as_deref(),
            Some("EROFS"),
            &format!("strict immutable write to {ro_probe}"),
        )?;
    }
    let osr_errno = page_errno(
        page,
        json!({ "open": { "path": "/etc/os-release", "flags": 0o1, "mode": 0o644 } }),
        true,
    )?;
    ensure_eq(
        osr_errno.as_deref(),
        Some("EROFS"),
        "write open on /etc/os-release must fail EROFS",
    )?;

    // Reboot into `systemd.volatile=yes` -> ephemeral `/etc` write succeeds.
    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.navigate(&format!("{url}/?{VOLATILE_CMDLINE_QUERY}"))?;
    wait_for_desktop_ready(page)?;

    let vol_cmdline = exec_cmd_ok(page, &["cat", "/proc/cmdline"], ExecOpts::default())?.stdout;
    ensure(
        vol_cmdline.contains("systemd.volatile=yes"),
        format!("expected systemd.volatile=yes in /proc/cmdline: {vol_cmdline:?}"),
    )?;
    let vol_status = parse_json(
        &exec_cmd_ok(page, &["systemd-confext", "status", "--json"], ExecOpts::default())?.stdout,
        "systemd-confext status (volatile)",
    )?;
    ensure_eq(&vol_status["volatile"], &json!(true), "confext status volatile=true")?;

    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "printf 'ephemeral-volatile-only\\n' > /etc/p4-volatile.conf",
        ],
        sudo.clone(),
    )?;
    let vol_read = exec_cmd_ok(page, &["cat", "/etc/p4-volatile.conf"], ExecOpts::default())?.stdout;
    ensure_eq(vol_read.trim(), "ephemeral-volatile-only", "volatile /etc write")?;

    // Reboot back to default non-volatile mode -> ephemeral `/etc` write vanishes and RO returns.
    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;

    let vanished = page_errno(
        page,
        json!({ "stat": { "path": "/etc/p4-volatile.conf" } }),
        false,
    )?;
    ensure_eq(
        vanished.as_deref(),
        Some("ENOENT"),
        "volatile /etc file must vanish after non-volatile reboot",
    )?;
    let ro_after_vol = page_errno(
        page,
        json!({ "mknod": { "path": "/etc/p4-ro-again", "mode": 0o644 } }),
        true,
    )?;
    ensure_eq(
        ro_after_vol.as_deref(),
        Some("EROFS"),
        "strict RO /etc restored after non-volatile reboot",
    )?;

    // -----------------------------------------------------------------------
    // 3. `importctl build-confext` (`OSCOWA2\0` + dual sig), security rejections
    //    (`/etc/os-release` override, `VERSION_ID` mismatch, single-sig), `vpick`
    //    `v1` -> `v2`, live `systemd-confext` + `systemd-sysext` + `importctl remove` `EBUSY`.
    // -----------------------------------------------------------------------
    let pub_key = enroll_local_publisher_pin_and_reboot(
        page,
        url,
        "/var/tmp/p4-ext-pub.key",
        "e2e-p4-ext-key",
        "org:personal-0",
    )?;

    // 3a. Reject `/etc/os-release` override attempt at `importctl build-confext`.
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "rm -rf /var/tmp/p4-bad-osr && mkdir -p /var/tmp/p4-bad-osr/etc && printf 'ID=evil\\nVERSION_ID=9\\n' > /var/tmp/p4-bad-osr/etc/os-release",
        ],
        sudo.clone(),
    )?;
    let bad_osr_build = exec_cmd(
        page,
        &[
            "importctl",
            "build-confext",
            "/var/tmp/p4-bad-osr",
            "--name",
            "p4badosr",
            "--version",
            "1.0.0",
            "--sign-key",
            &pub_key.key_path,
            "--scope",
            "private",
            "--publisher",
            &pub_key.publisher,
            "--publisher-key-id",
            &pub_key.key_id,
            "--key-epoch",
            "1",
            "--json",
        ],
        sudo.clone(),
    )?;
    ensure(
        bad_osr_build.status != 0,
        format!("build-confext overriding /etc/os-release must fail: {bad_osr_build:?}"),
    )?;

    // 3a-kernel (H22): Bypass CLI build checks by staging a genuinely dual-signed archive that
    // overrides `/etc/os-release`, and assert the KERNEL `/dev/ext-ctl` rejects it cleanly!
    let pub_bundle_bytes = page_get_bytes(page, &pub_key.key_path)?;
    let (kbad_raw, kbad_manifest, kbad_sig) =
        craft_signed_protected_confext_triad(&pub_key, &pub_bundle_bytes, "p4kbad", "1.0.0")?;
    exec_cmd_ok(
        page,
        &["mkdir", "-p", "/var/lib/confexts/p4kbad.v"],
        sudo.clone(),
    )?;
    page_put(
        page,
        "/var/lib/confexts/p4kbad.v/p4kbad_1.0.0.raw",
        &kbad_raw,
        0o644,
        true,
        true,
    )?;
    page_put(
        page,
        "/var/lib/confexts/p4kbad.v/p4kbad_1.0.0.manifest.json",
        &kbad_manifest,
        0o644,
        true,
        true,
    )?;
    page_put(
        page,
        "/var/lib/confexts/p4kbad.v/p4kbad_1.0.0.sig.json",
        &kbad_sig,
        0o644,
        true,
        true,
    )?;
    let kbad_list = parse_json(
        &exec_cmd_ok(page, &["systemd-confext", "list", "--json"], ExecOpts::default())?.stdout,
        "systemd-confext list (kernel protected-path)",
    )?;
    let kbad_entry = kbad_list["candidates"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["name"] == "p4kbad"))
        .cloned()
        .ok_or_else(|| fail(format!("p4kbad missing from list: {kbad_list}")))?;
    let kbad_reason = kbad_entry["rejection_reason"].as_str().unwrap_or("");
    let kbad_reason_lc = kbad_reason.to_ascii_lowercase();
    ensure(
        kbad_entry["verified"] == false
            && kbad_reason_lc.contains("/etc/os-release")
            && (kbad_reason_lc.contains("forbidden") || kbad_reason_lc.contains("protected")),
        format!(
            "kernel /dev/ext-ctl must reject dual-signed /etc/os-release override due to protected-path violation: {kbad_entry}"
        ),
    )?;
    // R2-M33: When all discovered candidates are rejected, `systemd-confext refresh` exits non-zero
    // while still emitting the structured JSON report on stdout.
    let kbad_refresh_res =
        exec_cmd(page, &["systemd-confext", "refresh", "--json"], sudo.clone())?;
    ensure(
        kbad_refresh_res.status != 0,
        format!("all-rejected systemd-confext refresh must exit non-zero: {kbad_refresh_res:?}"),
    )?;
    let kbad_refresh = parse_json(
        &kbad_refresh_res.stdout,
        "systemd-confext refresh (kernel protected-path)",
    )?;
    ensure(
        !kbad_refresh["active"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["name"] == "p4kbad")),
        format!("p4kbad must not be active after refresh: {kbad_refresh}"),
    )?;
    ensure_eq(
        exec_cmd_ok(page, &["cat", "/etc/os-release"], ExecOpts::default())?.stdout,
        etc_osr.clone(),
        "/etc/os-release must stay untouched after kernel rejection of p4kbad",
    )?;
    exec_cmd_ok(
        page,
        &["importctl", "remove", "p4kbad", "--class=confext", "--all", "--json"],
        sudo.clone(),
    )?;

    // 3b. Reject `VERSION_ID` mismatch (`VERSION_ID=99` vs host `"3"`).
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "rm -rf /var/tmp/p4-bad-ver && mkdir -p /var/tmp/p4-bad-ver/etc && printf 'badver=1\\n' > /var/tmp/p4-bad-ver/etc/p4-badver.conf",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "importctl",
            "build-confext",
            "/var/tmp/p4-bad-ver",
            "--name",
            "p4badver",
            "--version",
            "1.0.0",
            "--sign-key",
            &pub_key.key_path,
            "--scope",
            "private",
            "--publisher",
            &pub_key.publisher,
            "--publisher-key-id",
            &pub_key.key_id,
            "--key-epoch",
            "1",
            "--id",
            "os",
            "--version-id",
            "99",
            "--json",
        ],
        sudo.clone(),
    )?;
    let badver_list = parse_json(
        &exec_cmd_ok(page, &["systemd-confext", "list", "--json"], ExecOpts::default())?.stdout,
        "systemd-confext list (VERSION_ID mismatch)",
    )?;
    let badver_entry = badver_list["candidates"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["name"] == "p4badver"))
        .cloned()
        .ok_or_else(|| fail(format!("p4badver missing from list: {badver_list}")))?;
    ensure(
        badver_entry["verified"] == false
            && badver_entry["rejection_reason"].as_str().is_some_and(|r| !r.is_empty()),
        format!("VERSION_ID=99 confext must be rejected: {badver_entry}"),
    )?;
    let badver_refresh_res =
        exec_cmd(page, &["systemd-confext", "refresh", "--json"], sudo.clone())?;
    ensure(
        badver_refresh_res.status != 0,
        format!(
            "all-rejected VERSION_ID-mismatch refresh must exit non-zero: {badver_refresh_res:?}"
        ),
    )?;
    let badver_refresh = parse_json(
        &badver_refresh_res.stdout,
        "systemd-confext refresh (VERSION_ID mismatch)",
    )?;
    ensure(
        !badver_refresh["active"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["name"] == "p4badver")),
        format!("VERSION_ID-mismatched confext must not be active: {badver_refresh}"),
    )?;
    ensure(
        exec_cmd(page, &["stat", "/etc/p4-badver.conf"], ExecOpts::default())?.status != 0,
        "VERSION_ID-mismatched confext must not merge into /etc",
    )?;
    exec_cmd_ok(
        page,
        &["importctl", "remove", "p4badver", "--class=confext", "--all", "--json"],
        sudo.clone(),
    )?;

    // 3c. Reject single-sig v3 manifest (missing SLH-DSA-SHA2-256s dual signature).
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "rm -rf /var/tmp/p4-single && mkdir -p /var/tmp/p4-single/etc && printf 'single=1\\n' > /var/tmp/p4-single/etc/p4-single.conf",
        ],
        sudo.clone(),
    )?;
    let _ = build_signed_confext(
        page,
        "/var/tmp/p4-single",
        "p4single",
        "1.0.0",
        &pub_key,
        None,
        false,
        None,
    )?;
    let fake_single_sig = json!({
        "format": "os.signature",
        "version": 3,
        "alg": "ml-dsa-87",
        "key": "0".repeat(96),
        "sig": "AAAA",
    })
    .to_string();
    page_put(
        page,
        "/var/lib/confexts/p4single.v/p4single_1.0.0.sig.json",
        fake_single_sig.as_bytes(),
        0o644,
        true,
        true,
    )?;
    let single_list = parse_json(
        &exec_cmd_ok(page, &["systemd-confext", "list", "--json"], ExecOpts::default())?.stdout,
        "systemd-confext list (single-sig)",
    )?;
    let single_entry = single_list["candidates"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["name"] == "p4single"))
        .cloned()
        .ok_or_else(|| fail(format!("p4single missing from list: {single_list}")))?;
    ensure(
        single_entry["verified"] == false
            && single_entry["rejection_reason"].as_str().is_some_and(|r| !r.is_empty()),
        format!("single-sig confext must be rejected: {single_entry}"),
    )?;
    let single_refresh_res =
        exec_cmd(page, &["systemd-confext", "refresh", "--json"], sudo.clone())?;
    ensure(
        single_refresh_res.status != 0,
        format!("all-rejected single-sig refresh must exit non-zero: {single_refresh_res:?}"),
    )?;
    let single_refresh = parse_json(
        &single_refresh_res.stdout,
        "systemd-confext refresh (single-sig)",
    )?;
    ensure(
        !single_refresh["active"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["name"] == "p4single")),
        format!("single-sig confext must not be active: {single_refresh}"),
    )?;
    ensure(
        exec_cmd(page, &["stat", "/etc/p4-single.conf"], ExecOpts::default())?.status != 0,
        "single-sig confext must not merge into /etc",
    )?;
    exec_cmd_ok(
        page,
        &["importctl", "remove", "p4single", "--class=confext", "--all", "--json"],
        sudo.clone(),
    )?;

    // 3d. Build dual-signed `p4demo` `v1` (`1.0.0`) & `v2` (`2.0.0`) in `p4demo.v/`; verify `OSCOWA2\0`
    //     magic, live `merge`, `status`, `list`, `importctl list-images`, `remove` `EBUSY`,
    //     live `vpick` upgrade via `refresh` (`v2` wins without reboot!), `systemd-sysext`, `unmerge`, `remove`.
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "rm -rf /var/tmp/p4-demo-v1 /var/tmp/p4-demo-v2 && \
             mkdir -p /var/tmp/p4-demo-v1/etc /var/tmp/p4-demo-v2/etc && \
             printf 'demo=v1\\n' > /var/tmp/p4-demo-v1/etc/p4-demo.conf && \
             printf 'demo=v2\\n' > /var/tmp/p4-demo-v2/etc/p4-demo.conf",
        ],
        sudo.clone(),
    )?;
    let _ = build_signed_confext(
        page,
        "/var/tmp/p4-demo-v1",
        "p4demo",
        "1.0.0",
        &pub_key,
        None,
        false,
        None,
    )?;
    // Verify OSCOWA2\0 header magic + triad artifacts.
    let magic_b64 = exec_sh(
        page,
        "head -c 8 /var/lib/confexts/p4demo.v/p4demo_1.0.0.raw | base64 | tr -d '\\n'",
        sudo.clone(),
    )?
    .stdout;
    ensure_eq(
        magic_b64,
        STANDARD.encode(b"OSCOWA2\0"),
        "build-confext raw OSCOWA2\\0 magic",
    )?;
    exec_cmd_ok(
        page,
        &["stat", "/var/lib/confexts/p4demo.v/p4demo_1.0.0.manifest.json"],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &["stat", "/var/lib/confexts/p4demo.v/p4demo_1.0.0.sig.json"],
        sudo.clone(),
    )?;

    let merge_v1 = parse_json(
        &exec_cmd_ok(page, &["systemd-confext", "merge", "--json"], sudo.clone())?.stdout,
        "systemd-confext merge v1",
    )?;
    ensure(
        merge_v1["active"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["name"] == "p4demo" && e["version"] == "1.0.0")),
        format!("expected p4demo 1.0.0 merged: {merge_v1}"),
    )?;
    let demo_v1_text = exec_cmd_ok(page, &["cat", "/etc/p4-demo.conf"], ExecOpts::default())?.stdout;
    ensure_eq(demo_v1_text.trim(), "demo=v1", "live confext v1 content")?;
    ensure_eq(
        exec_cmd_ok(page, &["cat", "/etc/os-release"], ExecOpts::default())?.stdout,
        etc_osr,
        "/etc/os-release remains immutable across confext merge",
    )?;

    let images_json = parse_json(
        &exec_cmd_ok(
            page,
            &["importctl", "list-images", "--class=confext", "--json"],
            ExecOpts::default(),
        )?
        .stdout,
        "importctl list-images --class=confext",
    )?;
    ensure(
        images_json.to_string().contains("p4demo"),
        format!("importctl list-images missing p4demo: {images_json}"),
    )?;

    // Removing a currently merged confext MUST fail with EBUSY!
    let rm_busy = exec_cmd(
        page,
        &[
            "importctl",
            "remove",
            "p4demo",
            "--class=confext",
            "--version",
            "1.0.0",
            "--json",
        ],
        sudo.clone(),
    )?;
    ensure(
        rm_busy.status != 0
            && (rm_busy.stderr.to_ascii_lowercase().contains("busy")
                || rm_busy.stderr.to_ascii_lowercase().contains("merged")
                || rm_busy.stdout.to_ascii_lowercase().contains("busy")),
        format!("removing merged confext must fail EBUSY: {rm_busy:?}"),
    )?;

    // Build `v2` (`2.0.0`) alongside `v1` (`1.0.0`) in `p4demo.v/` -> live `refresh` picks `2.0.0`!
    let _ = build_signed_confext(
        page,
        "/var/tmp/p4-demo-v2",
        "p4demo",
        "2.0.0",
        &pub_key,
        None,
        false,
        None,
    )?;
    let refresh_v2 = parse_json(
        &exec_cmd_ok(page, &["systemd-confext", "refresh", "--json"], sudo.clone())?.stdout,
        "systemd-confext refresh v2",
    )?;
    ensure(
        refresh_v2["active"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["name"] == "p4demo" && e["version"] == "2.0.0")),
        format!("vpick refresh must select latest v2 (2.0.0): {refresh_v2}"),
    )?;
    let demo_v2_text = exec_cmd_ok(page, &["cat", "/etc/p4-demo.conf"], ExecOpts::default())?.stdout;
    ensure_eq(demo_v2_text.trim(), "demo=v2", "live confext v2 content without reboot")?;

    let confext_st = parse_json(
        &exec_cmd_ok(page, &["systemd-confext", "status", "--json"], ExecOpts::default())?.stdout,
        "systemd-confext status",
    )?;
    ensure_eq(&confext_st["merged"], &json!(true), "confext status merged=true")?;
    let sysext_st = parse_json(
        &exec_cmd_ok(page, &["systemd-sysext", "status", "--json"], ExecOpts::default())?.stdout,
        "systemd-sysext status",
    )?;
    ensure_eq(&sysext_st["class"], &json!("sysext"), "sysext status class")?;
    let sysext_ls = parse_json(
        &exec_cmd_ok(page, &["systemd-sysext", "list", "--json"], ExecOpts::default())?.stdout,
        "systemd-sysext list",
    )?;
    ensure_eq(&sysext_ls["class"], &json!("sysext"), "sysext list class")?;

    // Unmerge -> `/etc/p4-demo.conf` disappears, `remove --all` succeeds.
    exec_cmd_ok(page, &["systemd-confext", "unmerge", "--json"], sudo.clone())?;
    ensure(
        exec_cmd(page, &["stat", "/etc/p4-demo.conf"], ExecOpts::default())?.status != 0,
        "/etc/p4-demo.conf must disappear after unmerge",
    )?;
    exec_cmd_ok(
        page,
        &["importctl", "remove", "p4demo", "--class=confext", "--all", "--json"],
        sudo.clone(),
    )?;

    // 3e (H22): Full live `systemd-sysext` lifecycle (`build-sysext` v1 -> `merge` -> execute
    //     from `/opt` & read `/usr` -> `/opt/private` preservation -> `importctl remove` `EBUSY`
    //     -> live `refresh` `v1 -> v2` without reboot -> `unmerge` -> `remove --all`).
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "printf 'keep-opt-private\\n' > /opt/private/p4-keep.txt && \
             rm -rf /var/tmp/p4-sysext-v1 /var/tmp/p4-sysext-v2 && \
             mkdir -p /var/tmp/p4-sysext-v1/usr/share/p4tool /var/tmp/p4-sysext-v1/opt/p4tool \
                      /var/tmp/p4-sysext-v2/usr/share/p4tool /var/tmp/p4-sysext-v2/opt/p4tool && \
             printf 'sysext-v1\\n' > /var/tmp/p4-sysext-v1/usr/share/p4tool/version.txt && \
             printf '#!/bin/sh\\necho sysext-v1\\n' > /var/tmp/p4-sysext-v1/opt/p4tool/hello.sh && \
             chmod 755 /var/tmp/p4-sysext-v1/opt/p4tool/hello.sh && \
             printf 'sysext-v2\\n' > /var/tmp/p4-sysext-v2/usr/share/p4tool/version.txt && \
             printf '#!/bin/sh\\necho sysext-v2\\n' > /var/tmp/p4-sysext-v2/opt/p4tool/hello.sh && \
             chmod 755 /var/tmp/p4-sysext-v2/opt/p4tool/hello.sh",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "importctl",
            "build-sysext",
            "/var/tmp/p4-sysext-v1",
            "--name",
            "p4tool",
            "--version",
            "1.0.0",
            "--sign-key",
            &pub_key.key_path,
            "--scope",
            "private",
            "--publisher",
            &pub_key.publisher,
            "--publisher-key-id",
            &pub_key.key_id,
            "--key-epoch",
            "1",
            "--id",
            "os",
            "--version-id",
            "3",
            "--json",
        ],
        sudo.clone(),
    )?;
    let sysext_merge_v1 = parse_json(
        &exec_cmd_ok(page, &["systemd-sysext", "merge", "--json"], sudo.clone())?.stdout,
        "systemd-sysext merge v1",
    )?;
    ensure(
        sysext_merge_v1["active"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["name"] == "p4tool" && e["version"] == "1.0.0")),
        format!("expected sysext p4tool 1.0.0 merged: {sysext_merge_v1}"),
    )?;
    ensure_eq(
        exec_cmd_ok(page, &["cat", "/usr/share/p4tool/version.txt"], ExecOpts::default())?
            .stdout
            .trim(),
        "sysext-v1",
        "live sysext v1 /usr content",
    )?;
    // Upstream `uu_test 0.12.0` hardcodes `PathCondition::Executable => false` on
    // `target_os = "wasi"`, so verify the real POSIX mode via `stat -c %a` and execute
    // `/opt/p4tool/hello.sh` directly to exercise kernel `X_OK` + `noexec` enforcement.
    ensure_eq(
        exec_cmd_ok(page, &["stat", "-c", "%a", "/opt/p4tool/hello.sh"], ExecOpts::default())?
            .stdout
            .trim(),
        "755",
        "live sysext v1 /opt/p4tool/hello.sh executable POSIX mode",
    )?;
    ensure_eq(
        exec_cmd_ok(page, &["/opt/p4tool/hello.sh"], ExecOpts::default())?
            .stdout
            .trim(),
        "sysext-v1",
        "live sysext v1 /opt/p4tool/hello.sh direct executable script execution",
    )?;
    ensure_eq(
        exec_cmd_ok(page, &["cat", "/opt/private/p4-keep.txt"], ExecOpts::default())?
            .stdout
            .trim(),
        "keep-opt-private",
        "/opt/private preserved across /opt sysext merge",
    )?;
    let sysext_rm_busy = exec_cmd(
        page,
        &[
            "importctl",
            "remove",
            "p4tool",
            "--class=sysext",
            "--version",
            "1.0.0",
            "--json",
        ],
        sudo.clone(),
    )?;
    ensure(
        sysext_rm_busy.status != 0
            && (sysext_rm_busy.stderr.to_ascii_lowercase().contains("busy")
                || sysext_rm_busy.stderr.to_ascii_lowercase().contains("merged")),
        format!("removing merged sysext must fail EBUSY: {sysext_rm_busy:?}"),
    )?;
    exec_cmd_ok(
        page,
        &[
            "importctl",
            "build-sysext",
            "/var/tmp/p4-sysext-v2",
            "--name",
            "p4tool",
            "--version",
            "2.0.0",
            "--sign-key",
            &pub_key.key_path,
            "--scope",
            "private",
            "--publisher",
            &pub_key.publisher,
            "--publisher-key-id",
            &pub_key.key_id,
            "--key-epoch",
            "1",
            "--id",
            "os",
            "--version-id",
            "3",
            "--json",
        ],
        sudo.clone(),
    )?;
    let sysext_refresh_v2 = parse_json(
        &exec_cmd_ok(page, &["systemd-sysext", "refresh", "--json"], sudo.clone())?.stdout,
        "systemd-sysext refresh v2",
    )?;
    ensure(
        sysext_refresh_v2["active"]
            .as_array()
            .is_some_and(|a| a.iter().any(|e| e["name"] == "p4tool" && e["version"] == "2.0.0")),
        format!("live sysext refresh must promote p4tool 2.0.0: {sysext_refresh_v2}"),
    )?;
    ensure_eq(
        exec_cmd_ok(page, &["cat", "/usr/share/p4tool/version.txt"], ExecOpts::default())?
            .stdout
            .trim(),
        "sysext-v2",
        "live sysext v2 /usr content without reboot",
    )?;
    ensure_eq(
        exec_cmd_ok(page, &["stat", "-c", "%a", "/opt/p4tool/hello.sh"], ExecOpts::default())?
            .stdout
            .trim(),
        "755",
        "live sysext v2 /opt/p4tool/hello.sh executable POSIX mode",
    )?;
    ensure_eq(
        exec_cmd_ok(page, &["/opt/p4tool/hello.sh"], ExecOpts::default())?
            .stdout
            .trim(),
        "sysext-v2",
        "live sysext v2 /opt direct executable script execution without reboot",
    )?;
    ensure_eq(
        exec_cmd_ok(page, &["cat", "/opt/private/p4-keep.txt"], ExecOpts::default())?
            .stdout
            .trim(),
        "keep-opt-private",
        "/opt/private preserved across /opt sysext refresh",
    )?;
    exec_cmd_ok(page, &["systemd-sysext", "unmerge", "--json"], sudo.clone())?;
    ensure(
        exec_cmd(page, &["stat", "/usr/share/p4tool/version.txt"], ExecOpts::default())?.status
            != 0,
        "/usr/share/p4tool/version.txt must disappear after sysext unmerge",
    )?;
    ensure_eq(
        exec_cmd_ok(page, &["cat", "/opt/private/p4-keep.txt"], ExecOpts::default())?
            .stdout
            .trim(),
        "keep-opt-private",
        "/opt/private still intact after sysext unmerge",
    )?;
    exec_cmd_ok(
        page,
        &["importctl", "remove", "p4tool", "--class=sysext", "--all", "--json"],
        sudo.clone(),
    )?;

    // -----------------------------------------------------------------------
    // 4. Early `confext` in `<entry>.extra.d/` exposes `/etc/crypttab` + `/etc/fstab`
    //    at `/.extra/` in Stage 1 BEFORE unlocking `/var`, unlocking & mounting encrypted `/var`.
    // -----------------------------------------------------------------------
    let var_key_secret = "p4-stage1-early-var-key-secret";
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            &format!(
                "printf '%s' '{var_key_secret}' > /var/tmp/p4var.key && chmod 600 /var/tmp/p4var.key"
            ),
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "cryptsetup",
            "luksFormat",
            "/home/p4-enc-var.img",
            "--size",
            "2M",
            "--hash",
            "sha512",
            "--key-size",
            "512",
            "--key-file",
            "/var/tmp/p4var.key",
            "--pbkdf",
            "pbkdf2",
            "--pbkdf-force-iterations",
            "1000",
            "--batch-mode",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "cryptsetup",
            "open",
            "/home/p4-enc-var.img",
            "p4var",
            "--key-file",
            "/var/tmp/p4var.key",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &["mkfs.cowfs", "/dev/mapper/p4var", "--role", "var"],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "mkdir -p /tmp/p4var-mnt && \
             mount -t cowfs /dev/mapper/p4var /tmp/p4var-mnt && \
             mkdir -p /tmp/p4var-mnt/lib/extensions /tmp/p4var-mnt/lib/confexts /tmp/p4var-mnt/lib/os/services /tmp/p4var-mnt/tmp /tmp/p4var-mnt/log /tmp/p4var-mnt/cache && \
             chmod 1777 /tmp/p4var-mnt/tmp && \
             printf 'stage1-extra-var-unlocked\\n' > /tmp/p4var-mnt/p4-encrypted-var-marker && \
             umount /tmp/p4var-mnt && \
             cryptsetup close p4var",
        ],
        sudo.clone(),
    )?;

    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "rm -rf /var/tmp/p4early-src && mkdir -p /var/tmp/p4early-src/etc/cryptsetup-keys.d && \
             cp /var/tmp/p4var.key /var/tmp/p4early-src/etc/cryptsetup-keys.d/p4var.key && \
             chmod 700 /var/tmp/p4early-src/etc/cryptsetup-keys.d && \
             chmod 600 /var/tmp/p4early-src/etc/cryptsetup-keys.d/p4var.key && \
             cat /etc/crypttab > /var/tmp/p4early-src/etc/crypttab && \
             printf 'p4var /home/p4-enc-var.img /etc/cryptsetup-keys.d/p4var.key luks\\n' >> /var/tmp/p4early-src/etc/crypttab && \
             chmod 600 /var/tmp/p4early-src/etc/crypttab && \
             cat /etc/fstab > /var/tmp/p4early-src/etc/fstab && \
             printf '/dev/mapper/p4var /var cowfs rw,nosuid,nodev 0 2\\n' >> /var/tmp/p4early-src/etc/fstab && \
             chmod 644 /var/tmp/p4early-src/etc/fstab",
        ],
        sudo.clone(),
    )?;
    let _ = build_signed_confext(
        page,
        "/var/tmp/p4early-src",
        "p4early",
        "1.0.0",
        &pub_key,
        Some("/var/tmp/p4early-out"),
        true,
        Some("os-local.conf"),
    )?;

    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;

    // Verify `/.extra/confext/` staged read-only and bound in `/run/os/boot-policy.json`.
    exec_cmd_ok(
        page,
        &["stat", "/.extra/confext/p4early_1.0.0.raw"],
        ExecOpts::default(),
    )?;
    let extra_ro = page_errno(
        page,
        json!({ "mknod": { "path": "/.extra/ro-probe", "mode": 0o644 } }),
        true,
    )?;
    ensure_eq(
        extra_ro.as_deref(),
        Some("EROFS"),
        "/.extra must be strictly RO",
    )?;
    let policy = parse_json(
        &exec_cmd_ok(page, &["cat", "/run/os/boot-policy.json"], ExecOpts::default())?.stdout,
        "/run/os/boot-policy.json",
    )?;
    ensure(
        policy["extra_sidecars"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter().any(|s| {
                    s["name"]
                        .as_str()
                        .is_some_and(|n| n.contains("p4early_1.0.0.confext.raw"))
                        && s["sha384"].as_str().is_some_and(|h| h.len() == 96)
                })
            }),
        format!("boot-policy.json missing pinned p4early sidecar digest: {policy}"),
    )?;
    let p4var_crypt = parse_json(
        &exec_cmd_ok(page, &["cryptsetup", "status", "p4var", "--json"], sudo.clone())?.stdout,
        "cryptsetup status p4var",
    )?;
    ensure(
        p4var_crypt["active"] == true || p4var_crypt["status"] == "active",
        format!("p4var must be unlocked in Stage 1 via early confext: {p4var_crypt}"),
    )?;
    let var_marker =
        exec_cmd_ok(page, &["cat", "/var/p4-encrypted-var-marker"], ExecOpts::default())?.stdout;
    ensure_eq(
        var_marker.trim(),
        "stage1-extra-var-unlocked",
        "encrypted /var unlocked & mounted by Stage 1 early confext",
    )?;

    // Remove early sidecar before homed section so subsequent clean reboots stay independent.
    let _ = exec_sh(
        page,
        "rm -rf /boot/loader/entries/os-local.conf.extra.d/p4early*",
        sudo.clone(),
    );

    // -----------------------------------------------------------------------
    // 5. `homectl`: trusted signer enrollment, negative rejections (untrusted ML-DSA-87,
    //    reserved username, colliding UID), `alice` LUKS2 creation/activation, secret-free
    //    `/run/systemd/userdb/passwd`, unprivileged GUI desktop app (`uid == 60001`),
    //    and portable `export` -> fresh immutable OS -> `enroll-signer` + `import` + `activate`!
    // -----------------------------------------------------------------------
    exec_cmd_ok(
        page,
        &[
            "homectl",
            "keygen",
            "--out",
            "/var/tmp/p4-homed-trusted.key",
            "--label",
            "p4-trusted",
            "--force",
            "--json",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "homectl",
            "keygen",
            "--out",
            "/var/tmp/p4-homed-untrusted.key",
            "--label",
            "p4-untrusted",
            "--force",
            "--json",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "homectl",
            "enroll-signer",
            "/var/tmp/p4-homed-trusted.key.pub.json",
            "--json",
        ],
        sudo.clone(),
    )?;

    let alice_pass = format!("alice-homed-secret-{}", unique_suffix());
    let alice_pw_opts = ExecOpts {
        sudo: true,
        stdin: &alice_pass,
        ..ExecOpts::default()
    };

    // 5a. Untrusted ML-DSA-87 signer rejected.
    let untrusted_create = exec_cmd(
        page,
        &[
            "homectl",
            "create",
            "rogue",
            "--storage=luks2",
            "--uid",
            "60010",
            "--image-size-mib",
            "8",
            "--signer-key",
            "/var/tmp/p4-homed-untrusted.key",
            "--password-stdin",
            "--pbkdf-memory",
            "47104",
            "--pbkdf-force-iterations",
            "1",
            "--pbkdf-parallel",
            "1",
            "--json",
        ],
        alice_pw_opts.clone(),
    )?;
    ensure(
        untrusted_create.status != 0,
        format!("untrusted ML-DSA-87 homed signer must be rejected: {untrusted_create:?}"),
    )?;

    // 5b. Reserved usernames rejected.
    for reserved in ["root", "admin", "nobody", "systemd-journal"] {
        let res = exec_cmd(
            page,
            &[
                "homectl",
                "create",
                reserved,
                "--storage=luks2",
                "--uid",
                "60011",
                "--image-size-mib",
                "8",
                "--signer-key",
                "/var/tmp/p4-homed-trusted.key",
                "--password-stdin",
                "--pbkdf-memory",
                "47104",
                "--pbkdf-force-iterations",
                "1",
                "--pbkdf-parallel",
                "1",
                "--json",
            ],
            alice_pw_opts.clone(),
        )?;
        ensure(
            res.status != 0,
            format!("reserved homed username '{reserved}' must be rejected: {res:?}"),
        )?;
    }

    // 5c. Create `alice` (uid 60001, LUKS2) + verify colliding UID rejected.
    exec_cmd_ok(
        page,
        &[
            "homectl",
            "create",
            "alice",
            "--storage=luks2",
            "--uid",
            "60001",
            "--image-size-mib",
            "8",
            "--signer-key",
            "/var/tmp/p4-homed-trusted.key",
            "--password-stdin",
            "--pbkdf-memory",
            "47104",
            "--pbkdf-force-iterations",
            "1",
            "--pbkdf-parallel",
            "1",
            "--json",
        ],
        alice_pw_opts.clone(),
    )?;
    exec_cmd_ok(
        page,
        &["homectl", "activate", "alice", "--password-stdin", "--json"],
        alice_pw_opts.clone(),
    )?;

    let collide_uid = exec_cmd(
        page,
        &[
            "homectl",
            "create",
            "bob",
            "--storage=luks2",
            "--uid",
            "60001",
            "--image-size-mib",
            "8",
            "--signer-key",
            "/var/tmp/p4-homed-trusted.key",
            "--password-stdin",
            "--pbkdf-memory",
            "47104",
            "--pbkdf-force-iterations",
            "1",
            "--pbkdf-parallel",
            "1",
            "--json",
        ],
        alice_pw_opts.clone(),
    )?;
    ensure(
        collide_uid.status != 0,
        format!("colliding homed UID 60001 must be rejected: {collide_uid:?}"),
    )?;

    // Verify dynamic NSS/userdb lookup, zero password hashes in userdb/inspect, untouched `/etc/passwd`.
    let alice_id = exec_cmd_ok(page, &["id", "alice"], ExecOpts::default())?.stdout;
    ensure(
        alice_id.contains("uid=60001(alice)") && alice_id.contains("gid=60001(alice)"),
        format!("unexpected `id alice`: {alice_id:?}"),
    )?;
    let userdb_pw =
        exec_cmd_ok(page, &["cat", "/run/systemd/userdb/passwd"], ExecOpts::default())?.stdout;
    ensure(
        userdb_pw.contains("alice:x:60001:60001:") && !userdb_pw.contains("$argon2"),
        format!("unexpected /run/systemd/userdb/passwd: {userdb_pw:?}"),
    )?;
    let passwd_after_homed =
        exec_cmd_ok(page, &["cat", "/etc/passwd"], ExecOpts::default())?.stdout;
    ensure_eq(
        passwd_after_homed,
        passwd_initial,
        "/etc/passwd must stay untouched when homed user is active",
    )?;
    // H12: Removing an actively mounted home image via `importctl remove --class=home` MUST fail EBUSY!
    let home_rm_busy = exec_cmd(
        page,
        &["importctl", "remove", "alice", "--class=home", "--json"],
        sudo.clone(),
    )?;
    ensure(
        home_rm_busy.status != 0
            && (home_rm_busy.stderr.to_ascii_lowercase().contains("busy")
                || home_rm_busy.stderr.to_ascii_lowercase().contains("active")),
        format!("importctl remove --class=home on active alice must fail EBUSY: {home_rm_busy:?}"),
    )?;

    // H22: Exercise `homectl update` (revision 1 -> 2) and `homectl passwd` (revision 2 -> 3)!
    let updated_alice = parse_json(
        &exec_cmd_ok(
            page,
            &[
                "homectl",
                "update",
                "alice",
                "--real-name",
                "Alice Updated",
                "--signer-key",
                "/var/tmp/p4-homed-trusted.key",
                "--json",
            ],
            sudo.clone(),
        )?
        .stdout,
        "homectl update alice",
    )?;
    ensure_eq(&updated_alice["user"]["revision"], &json!(2), "homectl update revision")?;
    let alice_pass_v2 = format!("alice-rotated-secret-{}", unique_suffix());
    let passwd_stdin = format!("{alice_pass}\n{alice_pass_v2}\n");
    let passwd_resp = parse_json(
        &exec_cmd_ok(
            page,
            &[
                "homectl",
                "passwd",
                "alice",
                "--signer-key",
                "/var/tmp/p4-homed-trusted.key",
                "--password-stdin",
                "--pbkdf-memory",
                "47104",
                "--pbkdf-force-iterations",
                "1",
                "--pbkdf-parallel",
                "1",
                "--json",
            ],
            ExecOpts {
                sudo: true,
                stdin: &passwd_stdin,
                ..ExecOpts::default()
            },
        )?
        .stdout,
        "homectl passwd alice",
    )?;
    ensure_eq(&passwd_resp["revision"], &json!(3), "homectl passwd revision")?;

    let inspect_alice =
        exec_cmd_ok(page, &["homectl", "inspect", "alice", "--json"], sudo.clone())?.stdout;
    ensure(
        inspect_alice.contains("\"alice\"")
            && inspect_alice.contains("Alice Updated")
            && !inspect_alice.contains("$argon2")
            && !inspect_alice.contains("hashed_password"),
        format!("homectl inspect leaked secret or missing updated metadata: {inspect_alice}"),
    )?;

    // Seed portable user data inside `alice`'s encrypted LUKS2 home.
    let portable_payload = format!("carried-across-immutable-os-{}", unique_suffix());
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            &format!(
                "printf '%s\\n' '{portable_payload}' > /home/alice/portable-secret.txt && chown 60001:60001 /home/alice/portable-secret.txt && chmod 600 /home/alice/portable-secret.txt"
            ),
        ],
        sudo.clone(),
    )?;

    // 5d. Switch desktop session to `alice` (verifying old password rejected, rotated password
    //     accepted, GUI desktop app runs UNPRIVILEGED `uid == 60001`, and H11 stops prior shell!).
    let old_pw_switch = page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser('alice', {}).then(() => true, () => false)",
        json!(alice_pass)
    ))?;
    ensure_eq(old_pw_switch, json!(false), "old rotated passphrase must be rejected")?;

    let prev_term_sid = page
        .evaluate(r#"document.querySelector('.surface[data-app-id="terminal"]')?.dataset.surfaceId || ''"#)?
        .as_str()
        .unwrap_or("")
        .to_owned();
    let prev_files_sid = page
        .evaluate(r#"document.querySelector('.surface[data-app-id="files"]')?.dataset.surfaceId || ''"#)?
        .as_str()
        .unwrap_or("")
        .to_owned();
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser('alice', {})",
        json!(alice_pass_v2)
    ))?;
    // Wait for `gui-session-rebind` to finish relaunching alice's Terminal and Files surfaces so
    // neither dying root surfaces nor late Files mapping steal focus during `run_terminal`.
    page.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const t = document.querySelector('.surface[data-app-id="terminal"]')?.dataset.surfaceId || '';
                const f = document.querySelector('.surface[data-app-id="files"]')?.dataset.surfaceId || '';
                return Boolean(t && f && t !== {} && f !== {});
            }})()"#,
            json!(prev_term_sid),
            json!(prev_files_sid),
        ),
    )?;
    wait_for_desktop_ready(page)?;

    let session_uid = exec_cmd_ok(page, &["id", "-u"], ExecOpts::default())?.stdout;
    ensure_eq(session_uid.trim(), "60001", "desktop session switched to alice uid 60001")?;
    let alice_shell_st = parse_json(
        &exec_cmd_ok(
            page,
            &["service", "--user", "--json", "status", "desktop-shell.service"],
            ExecOpts::default(),
        )?
        .stdout,
        "alice desktop-shell.service status",
    )?;
    let alice_shell_state = alice_shell_st["unit"]["state"]
        .as_str()
        .or_else(|| alice_shell_st["state"].as_str())
        .unwrap_or("");
    ensure_eq(
        alice_shell_state,
        "active",
        "alice desktop-shell.service must be active after user switch",
    )?;
    let alice_shell_pid = alice_shell_st["unit"]["pid"]
        .as_u64()
        .or_else(|| alice_shell_st["pid"].as_u64())
        .filter(|&p| p > 0)
        .ok_or_else(|| fail(format!("missing live alice desktop-shell pid: {alice_shell_st}")))?;
    let root_shell_while_alice = parse_json(
        &exec_cmd_ok(
            page,
            &["service", "--json", "status", "desktop-shell-root.service"],
            ExecOpts::default(),
        )?
        .stdout,
        "desktop-shell-root.service status while alice active",
    )?;
    let root_shell_state = root_shell_while_alice["unit"]["state"]
        .as_str()
        .or_else(|| root_shell_while_alice["state"].as_str())
        .unwrap_or("");
    let root_shell_pid = root_shell_while_alice["unit"]["pid"]
        .as_u64()
        .or_else(|| root_shell_while_alice["pid"].as_u64())
        .filter(|&p| p > 0);
    ensure(
        matches!(root_shell_state, "inactive" | "stopped" | "dead") && root_shell_pid.is_none(),
        format!(
            "H11/R2-M35: desktop-shell-root.service must be stopped with zero live PID while alice is active: {root_shell_while_alice}"
        ),
    )?;

    page.evaluate("window.osDesktop?.focusApp?.('terminal')")?;
    page.wait_for(
        READY,
        POLL,
        r#"document.querySelector('.surface[data-app-id="terminal"]')?.dataset.obscured !== 'true'"#,
    )?;
    run_terminal(page, "id -u > /home/alice/gui-term-uid.txt", true)?;
    let gui_term_uid =
        exec_cmd_ok(page, &["cat", "/home/alice/gui-term-uid.txt"], ExecOpts::default())?.stdout;
    ensure_eq(
        gui_term_uid.trim(),
        "60001",
        "GUI Terminal desktop app must run unprivileged as alice (uid 60001)",
    )?;
    let alice_etc_deny = page_errno(
        page,
        json!({ "mknod": { "path": "/etc/alice-deny", "mode": 0o644 } }),
        false,
    )?;
    ensure(
        matches!(alice_etc_deny.as_deref(), Some("EROFS" | "EACCES")),
        format!("alice write to /etc must fail EROFS/EACCES, got {alice_etc_deny:?}"),
    )?;
    let alice_data =
        exec_cmd_ok(page, &["cat", "/home/alice/portable-secret.txt"], ExecOpts::default())?.stdout;
    ensure_eq(alice_data.trim(), portable_payload.as_str(), "alice reads own encrypted home")?;

    // 5e. Switch back to `root` (asserting H11 stopped `alice`'s `desktop-shell.service`!),
    //     deactivate & export `alice.home`, then boot a BRAND-NEW fresh immutable OS context!
    page.evaluate_async(r#"window.osDesktop.switchLocalUser('root', '')"#)?;
    wait_for_desktop_ready(page)?;
    ensure(
        exec_cmd(
            page,
            &["stat", &format!("/proc/{alice_shell_pid}")],
            ExecOpts::default(),
        )?
        .status
            != 0,
        format!("H11: prior alice desktop-shell PID {alice_shell_pid} must be stopped after switching to root"),
    )?;
    // Stop alice's background per-user service manager (`user-session@60001.service`:
    // `init --user`, `mountd`, `exportd`) before deactivating her LUKS2 home so
    // `homed_bridge` sees zero live processes owned by uid 60001.
    exec_cmd_ok(
        page,
        &["service", "stop", "user-session@60001.service"],
        sudo.clone(),
    )?;
    let stop_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let st = parse_json(
            &exec_cmd_ok(
                page,
                &["service", "--json", "status", "user-session@60001.service"],
                sudo.clone(),
            )?
            .stdout,
            "user-session@60001.service status after stop",
        )?;
        let state = st["unit"]["state"]
            .as_str()
            .or_else(|| st["state"].as_str())
            .unwrap_or("");
        let pid = st["unit"]["pid"]
            .as_u64()
            .or_else(|| st["pid"].as_u64())
            .filter(|&p| p > 0);
        if matches!(state, "inactive" | "stopped" | "dead") && pid.is_none() {
            break;
        }
        if std::time::Instant::now() >= stop_deadline {
            return Err(fail(format!(
                "timed out waiting for user-session@60001.service to stop before homectl deactivate: {st}"
            )));
        }
        std::thread::sleep(POLL);
    }
    let deact_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let res = exec_cmd(page, &["homectl", "deactivate", "alice", "--json"], sudo.clone())?;
        if res.status == 0 {
            break;
        }
        if !res.stderr.contains("EBUSY") || std::time::Instant::now() >= deact_deadline {
            return Err(fail(format!(
                "homectl deactivate alice --json failed (status={}): stdout={:?} stderr={:?}",
                res.status, res.stdout, res.stderr
            )));
        }
        std::thread::sleep(POLL);
    }
    exec_cmd_ok(
        page,
        &[
            "homectl",
            "export",
            "alice",
            "/var/tmp/alice-export.home",
            "--json",
        ],
        sudo.clone(),
    )?;

    let exported_home_bytes = page_get_bytes(page, "/var/tmp/alice-export.home")?;
    ensure(
        exported_home_bytes.len() >= 1_048_576,
        format!(
            "exported LUKS2 home image unexpectedly small: {} bytes",
            exported_home_bytes.len()
        ),
    )?;
    let signer_pub_bytes = page_get_bytes(page, "/var/tmp/p4-homed-trusted.key.pub.json")?;
    ensure(!signer_pub_bytes.is_empty(), "trusted signer pubkey JSON must be non-empty")?;
    no_exceptions(page)?;

    // Fresh immutable OS in an isolated BrowserContext (zero shared IndexedDB/OPFS!).
    let fresh_ctx = ctx.browser.new_context()?;
    let fresh_page = fresh_ctx.new_page()?;
    fresh_page.set_viewport(1280, 800, false, 1.0)?;
    fresh_page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(&fresh_page)?;

    let fresh_uid = exec_cmd_ok(&fresh_page, &["id", "-u"], ExecOpts::default())?.stdout;
    ensure_eq(fresh_uid.trim(), "0", "fresh immutable OS boots as root")?;
    ensure(
        exec_cmd(&fresh_page, &["id", "alice"], ExecOpts::default())?.status != 0,
        "fresh immutable OS must not have alice before import",
    )?;

    page_put(
        &fresh_page,
        "/var/tmp/alice-import.home",
        &exported_home_bytes,
        0o600,
        true,
        true,
    )?;
    page_put(
        &fresh_page,
        "/var/tmp/p4-homed-trusted.pub.json",
        &signer_pub_bytes,
        0o644,
        true,
        true,
    )?;

    // Importing BEFORE enrolling the trusted signer MUST fail closed!
    let untrusted_import = exec_cmd(
        &fresh_page,
        &["homectl", "import", "/var/tmp/alice-import.home", "--json"],
        sudo.clone(),
    )?;
    ensure(
        untrusted_import.status != 0,
        format!("import before enroll-signer must fail closed: {untrusted_import:?}"),
    )?;

    exec_cmd_ok(
        &fresh_page,
        &[
            "homectl",
            "enroll-signer",
            "/var/tmp/p4-homed-trusted.pub.json",
            "--json",
        ],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        &fresh_page,
        &["homectl", "import", "/var/tmp/alice-import.home", "--json"],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        &fresh_page,
        &["homectl", "activate", "alice", "--password-stdin", "--json"],
        ExecOpts {
            sudo: true,
            stdin: &alice_pass_v2,
            ..ExecOpts::default()
        },
    )?;

    let fresh_alice_id = exec_cmd_ok(&fresh_page, &["id", "alice"], ExecOpts::default())?.stdout;
    ensure(
        fresh_alice_id.contains("uid=60001(alice)") && fresh_alice_id.contains("gid=60001(alice)"),
        format!("imported alice lookup failed on fresh OS: {fresh_alice_id:?}"),
    )?;
    let fresh_passwd =
        exec_cmd_ok(&fresh_page, &["cat", "/etc/passwd"], ExecOpts::default())?.stdout;
    ensure(
        !fresh_passwd.contains("alice:"),
        format!("fresh OS /etc/passwd must stay untouched after homectl import: {fresh_passwd}"),
    )?;
    let roundtrip_data = exec_cmd_ok(
        &fresh_page,
        &["cat", "/home/alice/portable-secret.txt"],
        ExecOpts::default(),
    )?
    .stdout;
    ensure_eq(
        roundtrip_data.trim(),
        portable_payload.as_str(),
        "portable homed data persisted across fresh immutable OS round-trip",
    )?;

    // H22: Exercise `homectl deactivate` + `homectl remove --purge`!
    exec_cmd_ok(&fresh_page, &["homectl", "deactivate", "alice", "--json"], sudo.clone())?;
    exec_cmd_ok(
        &fresh_page,
        &["homectl", "remove", "alice", "--purge", "--json"],
        sudo.clone(),
    )?;
    ensure(
        exec_cmd(&fresh_page, &["stat", "/home/alice.home"], ExecOpts::default())?.status != 0,
        "homectl remove --purge must remove /home/alice.home",
    )?;

    // -----------------------------------------------------------------------
    // 6 (H22). DPS volume-role auto-discovery (`trusted.cowfs.role = home`)
    //          automatically mounts `/home` on reboot WITHOUT any `/etc/fstab` entry!
    // -----------------------------------------------------------------------
    exec_cmd_ok(
        &fresh_page,
        &["mkfs.cowfs", "--role", "home", "volume:p4-dps-home", "--json"],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        &fresh_page,
        &[
            "sh",
            "-c",
            "mkdir -p /tmp/p4-dps-mnt && \
             mount -t cowfs volume:p4-dps-home /tmp/p4-dps-mnt && \
             printf 'dps-auto-discovered-home\\n' > /tmp/p4-dps-mnt/p4-dps-marker.txt && \
             umount /tmp/p4-dps-mnt",
        ],
        sudo.clone(),
    )?;
    let fstab_dps = exec_cmd_ok(&fresh_page, &["cat", "/etc/fstab"], ExecOpts::default())?.stdout;
    ensure(
        !fstab_dps.lines().any(|l| {
            let mut cols = l.split_whitespace();
            cols.next().is_some() && cols.next() == Some("/home")
        }),
        format!("/etc/fstab must not declare /home for DPS auto-discovery: {fstab_dps}"),
    )?;
    fresh_page.evaluate_async("window.os.closeCleanRoot()")?;
    fresh_page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(&fresh_page)?;
    ensure_eq(
        exec_cmd_ok(&fresh_page, &["cat", "/home/p4-dps-marker.txt"], ExecOpts::default())?
            .stdout
            .trim(),
        "dps-auto-discovered-home",
        "DPS role=home volume must auto-mount at /home without /etc/fstab",
    )?;
    no_exceptions(&fresh_page)?;
    drop(fresh_page);
    drop(fresh_ctx);

    // -----------------------------------------------------------------------
    // 7 (H22 + B9 + H9). Phase 3 legacy mutable-`/etc` + `default_user: "user"`
    //                    cutover via Stage 0 recovery reset -> clean `uid=0` boot!
    // -----------------------------------------------------------------------
    let cutover_ctx = ctx.browser.new_context()?;
    let cutover_page = cutover_ctx.new_page()?;
    cutover_page.set_viewport(1280, 800, false, 1.0)?;
    cutover_page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(&cutover_page)?;

    // Format a legacy CowFS root volume (lacking `trusted.cowfs.layout_version = amutable-v1`)
    // and seed a Phase 3 `/etc/passwd` inside it.
    exec_cmd_ok(
        &cutover_page,
        &["mkfs.cowfs", "volume:p4-legacy-p3-root", "--json"],
        sudo.clone(),
    )?;
    exec_cmd_ok(
        &cutover_page,
        &[
            "sh",
            "-c",
            "mkdir -p /tmp/p4-legacy-mnt && \
             mount -t cowfs volume:p4-legacy-p3-root /tmp/p4-legacy-mnt && \
             mkdir -p /tmp/p4-legacy-mnt/etc && \
             printf 'root:x:0:0:root:/root:/bin/sh\\nuser:x:1000:1000:User:/home/user:/bin/sh\\n' > /tmp/p4-legacy-mnt/etc/passwd && \
             umount /tmp/p4-legacy-mnt",
        ],
        sudo.clone(),
    )?;
    cutover_page.evaluate_async("window.os.closeCleanRoot()")?;

    // Rewrite IndexedDB `os-boot-profile-v1` to an upgraded Phase 3 profile
    // (`volume_uuid = "p4-legacy-p3-root"`, `default_user = "user"`).
    cutover_page.evaluate_async(
        r#"(async () => {
            const db = await new Promise((resolve, reject) => {
                const req = indexedDB.open('os-boot-profile-v1');
                req.onupgradeneeded = () => {
                    if (!req.result.objectStoreNames.contains('profile')) {
                        req.result.createObjectStore('profile');
                    }
                };
                req.onsuccess = () => resolve(req.result);
                req.onerror = () => reject(req.error);
            });
            try {
                await new Promise((resolve, reject) => {
                    const tx = db.transaction('profile', 'readwrite');
                    const store = tx.objectStore('profile');
                    store.put({
                        version: 1,
                        root: { cow_fs: { volume_uuid: 'p4-legacy-p3-root', writer_mode: 'fork_on_busy' } },
                        default_user: 'user',
                        generation: null,
                        recovery: false,
                    }, 'default');
                    tx.oncomplete = () => resolve();
                    tx.onerror = () => reject(tx.error);
                });
            } finally {
                db.close();
            }
        })()"#,
    )?;
    cutover_page.navigate(&format!("{url}/"))?;
    cutover_page.wait_for(
        READY,
        POLL,
        "Boolean(document.querySelector('[data-stage0-reset-legacy-root]'))",
    )?;
    cutover_page.click_selector("[data-stage0-reset-legacy-root]")?;
    cutover_page.wait_for(
        READY,
        POLL,
        "Boolean(document.querySelector('[data-stage0-storage-reset-dialog][data-stage0-storage-reset-kind=\"legacy_root\"]'))",
    )?;
    cutover_page.click_selector("[data-stage0-storage-reset-ack]")?;
    cutover_page.wait_for(
        READY,
        POLL,
        "Boolean(document.querySelector('[data-stage0-storage-reset-confirm]:not([disabled])'))",
    )?;
    cutover_page.click_selector("[data-stage0-storage-reset-confirm]")?;
    cutover_page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-stage0-reset-legacy-root]') === null && Boolean(document.querySelector('[data-stage0-boot-btn]:not([disabled])'))",
    )?;
    cutover_page.click_selector("[data-stage0-boot-btn]")?;
    wait_for_desktop_ready(&cutover_page)?;

    ensure_eq(
        exec_cmd_ok(&cutover_page, &["id", "-u"], ExecOpts::default())?
            .stdout
            .trim(),
        "0",
        "B9 cutover must reset default_user='user' -> 'root' and boot cleanly as uid 0",
    )?;
    let cutover_passwd =
        exec_cmd_ok(&cutover_page, &["cat", "/etc/passwd"], ExecOpts::default())?.stdout;
    ensure(
        !cutover_passwd.contains("user:x:1000:"),
        format!("cutover fresh root /etc/passwd must not contain user:1000: {cutover_passwd}"),
    )?;
    let cutover_ro = page_errno(
        &cutover_page,
        json!({ "mknod": { "path": "/etc/p4-cutover-ro", "mode": 0o644 } }),
        true,
    )?;
    ensure_eq(
        cutover_ro.as_deref(),
        Some("EROFS"),
        "cutover root /etc must be strictly RO",
    )?;
    no_exceptions(&cutover_page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_phase4_amutable_suite() {
        let names: Vec<&str> = suites().into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["phase4-amutable-immutable-and-homed"]);
    }
}
