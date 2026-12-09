//! Phase 4 (#135) Amutable strict immutable OS, `vpick` dual-signed `sysext`/`confext`,
//! early `<entry>.extra.d/` -> `/.extra/` encrypted `/var`, and portable `systemd-homed` E2E suite.

use super::common::{
    ExecOpts, SuiteContext, VOLATILE_CMDLINE_QUERY, build_signed_confext,
    enroll_local_publisher_pin, exec_cmd, exec_cmd_ok, exec_sh, no_exceptions, page_errno,
    page_get_bytes, page_put, run_terminal, unique_suffix, wait_for_desktop_ready,
};
use super::suites::Suite;
use crate::cdp::{CdpError, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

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
    let pub_key = enroll_local_publisher_pin(
        page,
        "/var/tmp/p4-ext-pub.key",
        "e2e-p4-ext-key",
        "local-admin",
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
    let _ = exec_cmd(page, &["systemd-confext", "refresh", "--json"], sudo.clone());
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
    let _ = exec_cmd(page, &["systemd-confext", "refresh", "--json"], sudo.clone());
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
             sync && \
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
            "2",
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
                "2",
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
            "2",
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
            "2",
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
    let inspect_alice =
        exec_cmd_ok(page, &["homectl", "inspect", "alice", "--json"], sudo.clone())?.stdout;
    ensure(
        inspect_alice.contains("\"alice\"")
            && !inspect_alice.contains("$argon2")
            && !inspect_alice.contains("hashed_password"),
        format!("homectl inspect leaked secret or missing user: {inspect_alice}"),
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

    // 5d. Switch desktop session to `alice` and verify GUI desktop app runs UNPRIVILEGED (`uid == 60001`).
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser('alice', {})",
        json!(alice_pass)
    ))?;
    wait_for_desktop_ready(page)?;

    let session_uid = exec_cmd_ok(page, &["id", "-u"], ExecOpts::default())?.stdout;
    ensure_eq(session_uid.trim(), "60001", "desktop session switched to alice uid 60001")?;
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

    // 5e. Switch back to `root`, deactivate & export `alice.home`, then boot a BRAND-NEW fresh
    //     immutable OS context and complete the portable `enroll-signer` + `import` + `activate` round-trip!
    page.evaluate_async(r#"window.osDesktop.switchLocalUser('root', '')"#)?;
    wait_for_desktop_ready(page)?;
    exec_cmd_ok(page, &["homectl", "deactivate", "alice", "--json"], sudo.clone())?;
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
        alice_pw_opts,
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
    no_exceptions(&fresh_page)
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
