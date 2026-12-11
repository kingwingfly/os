//! Phase 6 (#137) Live Browser Wrangler E2E Suite:
//! Varlink IPC Control Plane, OpenAPI 3.1 Introspection, Local `SO_PEERCRED` & Remote Cloud IAM
//! Authorization Matrix, Honest Browser `SoftwareVault` TPM2 Boundary, and Remote Varlink over
//! `pqc-tunnel` E2EE Stream.
//!
//! Covers:
//! 1. Local `varlinkd.service` readiness, all 8 `/run/systemd/io.systemd.*` Unix sockets,
//!    `varlinkctl validate-idl --builtin`, `info`, `list-interfaces`, `list-methods`, `introspect`,
//!    `introspect --openapi`, `openapi --builtin`, and live local `varlinkctl call` replies.
//! 2. Per-method & per-target `SO_PEERCRED` authorization matrix (unprivileged `homed` user
//!    allowed on read-only + self-target `Home.Inspect`, denied `PermissionDenied` on privileged
//!    mutations and cross-user `Home.Inspect`).
//! 3. Honest browser `SoftwareVault` TPM2 hardware boundary (`systemd-creds has-tpm2`,
//!    `io.systemd.Credentials.HasTpm2`, `systemd-cryptenroll --tpm2-device=list`,
//!    `systemd-repart` `Encrypt=tpm2` fail-closed diagnostic, and `window.os.vaultStatus()`).
//! 4. Live Wrangler `GET /api/varlink/openapi`, `POST /api/varlink/authorize`, and browser
//!    `window.os.varlink.callRemotePqcTunnel(...)` over real `dist/pqc_tunnel_bg.wasm` Stream E2EE
//!    with real RFC 9964 `ML-DSA-87` Service Account JWTs (owner vs viewer RBAC).

use super::common::{
    ExecOpts, ExecResult, POLL, READY, SuiteContext, api_register_user, exec_cmd, exec_cmd_ok,
    exec_sh, no_exceptions, page_call, provision_homed_user, unique_suffix, wait_for_desktop_ready,
};
use super::suites::Suite;
use crate::cdp::{
    CdpError, HttpClient, Page, Result, generate_ml_dsa_87_sa_keypair, sign_ml_dsa_87_jwt_from_jwk,
};
use serde_json::{Value, json};
use std::fmt;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SYSTEMD_VARLINK_INTERFACES: &[&str] = &[
    "io.systemd.Manager",
    "io.systemd.Boot",
    "io.systemd.SysUpdate",
    "io.systemd.Sysext",
    "io.systemd.Confext",
    "io.systemd.Home",
    "io.systemd.Credentials",
    "io.systemd.Repart",
];

const EXPECTED_OPENAPI_PATHS: &[&str] = &[
    "/v1/io.systemd.Manager/ListUnits",
    "/v1/io.systemd.Boot/GetStatus",
    "/v1/io.systemd.Boot/FactoryReset",
    "/v1/io.systemd.SysUpdate/List",
    "/v1/io.systemd.Sysext/Status",
    "/v1/io.systemd.Confext/Status",
    "/v1/io.systemd.Home/List",
    "/v1/io.systemd.Home/Inspect",
    "/v1/io.systemd.Credentials/HasTpm2",
    "/v1/io.systemd.Repart/List",
];

const S_IFMT: u64 = 0o170000;
const S_IFSOCK: u64 = 0o140000;
const MODE_PERMS: u64 = 0o777;

pub fn suites() -> Vec<Suite> {
    vec![Suite {
        name: "phase6-varlink-and-tpm2-boundary",
        run: phase6_varlink_and_tpm2_boundary,
    }]
}

fn fail(msg: impl Into<String>) -> CdpError {
    CdpError::Message(msg.into())
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<()> {
    if cond { Ok(()) } else { Err(fail(msg)) }
}

fn ensure_eq<T, U>(got: T, want: U, label: &str) -> Result<()>
where
    T: PartialEq<U> + fmt::Debug,
    U: fmt::Debug,
{
    if got == want {
        Ok(())
    } else {
        Err(fail(format!("{label}: got {got:?}, want {want:?}")))
    }
}

fn parse_json(raw: &str, label: &str) -> Result<Value> {
    serde_json::from_str(raw.trim())
        .map_err(|e| fail(format!("{label}: invalid JSON ({e}): {raw:?}")))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn poll_until<T>(
    timeout: Duration,
    interval: Duration,
    label: &str,
    mut check: impl FnMut() -> Result<Option<T>>,
) -> Result<T> {
    let deadline = Instant::now() + timeout;
    let mut last_err: Option<String> = None;
    loop {
        match check() {
            Ok(Some(val)) => return Ok(val),
            Ok(None) => {}
            Err(err) => last_err = Some(err.to_string()),
        }
        if Instant::now() >= deadline {
            return Err(fail(match last_err {
                Some(err) => format!("timed out waiting for {label}: last error: {err}"),
                None => format!("timed out waiting for {label}"),
            }));
        }
        thread::sleep(interval);
    }
}

fn api_json(
    client: &mut HttpClient,
    method: &str,
    path: &str,
    body: Option<&Value>,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, Value, String)> {
    let body_bytes = match body {
        Some(v) => Some(
            serde_json::to_vec(v)
                .map_err(|e| fail(format!("serialize JSON for {method} {path}: {e}")))?,
        ),
        None => None,
    };
    let mut headers: Vec<(&str, &str)> = extra_headers.to_vec();
    if body_bytes.is_some()
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
    {
        headers.push(("Content-Type", "application/json"));
    }
    let resp = client.request(method, path, &headers, body_bytes.as_deref())?;
    let status = resp.status();
    let text = resp.text();
    let parsed = serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
    Ok((status, parsed, text))
}

fn exec_as_user(page: &Page<'_>, user: &str, script: &str, sudo: ExecOpts<'_>) -> Result<ExecResult> {
    exec_cmd(page, &["su", "-c", script, user], sudo)
}

fn assert_openapi_3_1_doc(doc: &Value, required_paths: &[&str], label: &str) -> Result<()> {
    ensure_eq(
        doc["openapi"].as_str(),
        Some("3.1.0"),
        &format!("{label} openapi version"),
    )?;
    let paths = doc["paths"]
        .as_object()
        .ok_or_else(|| fail(format!("{label}: missing paths object: {doc}")))?;
    for path in required_paths {
        ensure(
            paths.contains_key(*path),
            format!("{label}: missing OpenAPI path '{path}'"),
        )?;
    }
    ensure_eq(
        doc["components"]["securitySchemes"]["BearerAuth"]["scheme"].as_str(),
        Some("bearer"),
        &format!("{label} BearerAuth security scheme"),
    )?;
    Ok(())
}

fn assert_permission_denied_cli(res: &ExecResult, label: &str) -> Result<()> {
    let combined = format!("{}\n{}", res.stdout, res.stderr);
    ensure(
        res.status != 0 && combined.contains("org.varlink.service.PermissionDenied"),
        format!(
            "{label}: expected non-zero PermissionDenied, got status={} stdout={:?} stderr={:?}",
            res.status, res.stdout, res.stderr
        ),
    )
}

fn wait_for_varlinkd_ready(page: &Page<'_>) -> Result<()> {
    poll_until(READY, POLL, "varlinkd.service active", || {
        let res = exec_cmd(
            page,
            &["service", "--json", "status", "varlinkd.service"],
            ExecOpts::default(),
        )?;
        if res.status != 0 {
            return Ok(None);
        }
        let doc = parse_json(&res.stdout, "service --json status varlinkd.service")?;
        let state = doc["unit"]["state"]
            .as_str()
            .or_else(|| doc["state"].as_str())
            .unwrap_or("");
        let pid = doc["unit"]["pid"]
            .as_u64()
            .or_else(|| doc["pid"].as_u64())
            .unwrap_or(0);
        if state == "active" && pid > 0 {
            Ok(Some(()))
        } else {
            Ok(None)
        }
    })?;

    // Verify all 8 /run/systemd/io.systemd.* Unix domain sockets exist with S_IFSOCK, 0666, uid 0.
    poll_until(READY, POLL, "all 8 /run/systemd/io.systemd.* sockets", || {
        for iface in SYSTEMD_VARLINK_INTERFACES {
            let sock_path = format!("/run/systemd/{iface}");
            let st = match page_call(page, json!({ "stat": { "path": sock_path } }), false) {
                Ok(v) => v,
                Err(_) => return Ok(None),
            };
            let mode = st["mode"].as_u64().unwrap_or(0);
            if (mode & S_IFMT) != S_IFSOCK {
                return Err(fail(format!(
                    "{sock_path} is not a Unix socket (mode={mode:#o})"
                )));
            }
            if (mode & MODE_PERMS) != 0o666 {
                return Err(fail(format!(
                    "{sock_path} expected mode 0666, got {:#o}",
                    mode & MODE_PERMS
                )));
            }
            if st["uid"].as_u64() != Some(0) {
                return Err(fail(format!(
                    "{sock_path} expected uid 0, got {:?}",
                    st["uid"]
                )));
            }
        }
        Ok(Some(()))
    })
}

fn phase6_varlink_and_tpm2_boundary(ctx: &SuiteContext<'_>) -> Result<()> {
    let (page, url) = (ctx.page, ctx.base_url);
    let sudo = ExecOpts {
        sudo: true,
        ..ExecOpts::default()
    };
    let suffix = unique_suffix();

    // -----------------------------------------------------------------------
    // 1. Local Varlink Daemon (`varlinkd`) & IDL / OpenAPI 3.1 Introspection
    // -----------------------------------------------------------------------
    page.set_viewport(1280, 800, false, 1.0)?;
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;
    wait_for_varlinkd_ready(page)?;

    // Validate all built-in `.varlink` IDLs cleanly.
    exec_cmd_ok(
        page,
        &["varlinkctl", "validate-idl", "--builtin"],
        ExecOpts::default(),
    )?;

    // Introspect `/run/systemd/io.systemd.Boot` across info, list-interfaces, list-methods,
    // raw IDL introspect, and OpenAPI 3.1.0 projection.
    let info_raw = exec_cmd_ok(
        page,
        &["varlinkctl", "info", "/run/systemd/io.systemd.Boot", "--json=short"],
        ExecOpts::default(),
    )?
    .stdout;
    let info_doc = parse_json(&info_raw, "varlinkctl info io.systemd.Boot")?;
    let info_ifaces: Vec<&str> = info_doc["interfaces"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    ensure(
        info_ifaces.contains(&"org.varlink.service") && info_ifaces.contains(&"io.systemd.Boot"),
        format!("varlinkctl info missing expected interfaces: {info_doc}"),
    )?;

    let list_ifaces_out = exec_cmd_ok(
        page,
        &["varlinkctl", "list-interfaces", "/run/systemd/io.systemd.Boot"],
        ExecOpts::default(),
    )?
    .stdout;
    ensure(
        list_ifaces_out.contains("org.varlink.service")
            && list_ifaces_out.contains("io.systemd.Boot"),
        format!("varlinkctl list-interfaces missing expected interfaces: {list_ifaces_out:?}"),
    )?;

    let list_methods_out = exec_cmd_ok(
        page,
        &["varlinkctl", "list-methods", "/run/systemd/io.systemd.Boot"],
        ExecOpts::default(),
    )?
    .stdout;
    ensure(
        list_methods_out.contains("GetStatus") && list_methods_out.contains("FactoryReset"),
        format!("varlinkctl list-methods missing Boot methods: {list_methods_out:?}"),
    )?;

    let introspect_idl = exec_cmd_ok(
        page,
        &["varlinkctl", "introspect", "/run/systemd/io.systemd.Boot"],
        ExecOpts::default(),
    )?
    .stdout;
    ensure(
        introspect_idl.contains("interface io.systemd.Boot")
            && introspect_idl.contains("method GetStatus"),
        format!("varlinkctl introspect missing Boot IDL: {introspect_idl:?}"),
    )?;

    let boot_openapi_raw = exec_cmd_ok(
        page,
        &[
            "varlinkctl",
            "introspect",
            "/run/systemd/io.systemd.Boot",
            "--openapi",
        ],
        ExecOpts::default(),
    )?
    .stdout;
    let boot_openapi = parse_json(&boot_openapi_raw, "varlinkctl introspect --openapi")?;
    assert_openapi_3_1_doc(
        &boot_openapi,
        &[
            "/v1/io.systemd.Boot/GetStatus",
            "/v1/io.systemd.Boot/FactoryReset",
        ],
        "varlinkctl introspect --openapi",
    )?;
    ensure_eq(
        boot_openapi["paths"]["/v1/io.systemd.Boot/FactoryReset"]["post"]["x-varlink-authz"]
            ["local"]["rule"]
            .as_str(),
        Some("root_only"),
        "FactoryReset OpenAPI local authz rule",
    )?;
    ensure_eq(
        boot_openapi["paths"]["/v1/io.systemd.Boot/FactoryReset"]["post"]["x-varlink-authz"]
            ["remote"]["permission"]
            .as_str(),
        Some("varlink.boot.factory_reset"),
        "FactoryReset OpenAPI remote authz permission",
    )?;

    let builtin_openapi_raw = exec_cmd_ok(
        page,
        &["varlinkctl", "openapi", "--builtin"],
        ExecOpts::default(),
    )?
    .stdout;
    let builtin_openapi = parse_json(&builtin_openapi_raw, "varlinkctl openapi --builtin")?;
    assert_openapi_3_1_doc(
        &builtin_openapi,
        EXPECTED_OPENAPI_PATHS,
        "varlinkctl openapi --builtin",
    )?;

    // Live local Varlink calls as root across Boot, Manager, Sysext, and Repart.
    let boot_call_raw = exec_cmd_ok(
        page,
        &[
            "varlinkctl",
            "call",
            "/run/systemd/io.systemd.Boot",
            "io.systemd.Boot.GetStatus",
            "{}",
        ],
        sudo.clone(),
    )?
    .stdout;
    let boot_call = parse_json(&boot_call_raw, "varlinkctl call io.systemd.Boot.GetStatus")?;
    let local_attempt_id = boot_call["status"]["active_attempt_id"]
        .as_u64()
        .ok_or_else(|| fail(format!("missing status.active_attempt_id: {boot_call}")))?;
    ensure(
        local_attempt_id >= 1,
        format!("expected active_attempt_id >= 1, got {local_attempt_id}"),
    )?;
    ensure(
        boot_call["status"]["active_entry_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        format!("missing status.active_entry_id: {boot_call}"),
    )?;
    ensure(
        boot_call["status"]["entries"].is_array(),
        format!("missing status.entries array: {boot_call}"),
    )?;

    let units_call_raw = exec_cmd_ok(
        page,
        &[
            "varlinkctl",
            "call",
            "/run/systemd/io.systemd.Manager",
            "io.systemd.Manager.ListUnits",
            "{}",
        ],
        sudo.clone(),
    )?
    .stdout;
    let units_call = parse_json(&units_call_raw, "varlinkctl call io.systemd.Manager.ListUnits")?;
    let has_varlinkd_unit = units_call["units"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|u| u["name"].as_str() == Some("varlinkd.service") && u["state"].as_str() == Some("active"));
    ensure(
        has_varlinkd_unit,
        format!("Manager.ListUnits must include active varlinkd.service: {units_call}"),
    )?;

    let sysext_call_raw = exec_cmd_ok(
        page,
        &[
            "varlinkctl",
            "call",
            "/run/systemd/io.systemd.Sysext",
            "io.systemd.Sysext.Status",
            "{}",
        ],
        sudo.clone(),
    )?
    .stdout;
    let sysext_call = parse_json(&sysext_call_raw, "varlinkctl call io.systemd.Sysext.Status")?;
    ensure(
        sysext_call["status"]["merged"].is_boolean()
            && sysext_call["status"]["hierarchies"].is_array()
            && sysext_call["status"]["active_extensions"].is_array(),
        format!("unexpected Sysext.Status reply: {sysext_call}"),
    )?;

    let repart_call_raw = exec_cmd_ok(
        page,
        &[
            "varlinkctl",
            "call",
            "/run/systemd/io.systemd.Repart",
            "io.systemd.Repart.List",
            "{}",
        ],
        sudo.clone(),
    )?
    .stdout;
    let repart_call = parse_json(&repart_call_raw, "varlinkctl call io.systemd.Repart.List")?;
    ensure(
        repart_call["volumes"].is_array(),
        format!("unexpected Repart.List reply: {repart_call}"),
    )?;

    // -----------------------------------------------------------------------
    // 2. Per-Method & Per-Target `SO_PEERCRED` Authorization Matrix
    // -----------------------------------------------------------------------
    let signer_key = format!("/var/tmp/p6-homed-signer-{suffix}.key");
    let alice_pass = format!("P6Alice-{suffix}-91!");
    let bob_pass = format!("P6Bob-{suffix}-92!");
    provision_homed_user(page, &signer_key, "p6alice", &alice_pass, Some(60001), &[])?;
    provision_homed_user(page, &signer_key, "p6bob", &bob_pass, Some(60002), &[])?;

    // Sanity check: `su -c` runs as unprivileged uid 60001 (never root).
    let alice_uid_res = exec_as_user(page, "p6alice", "id -u", sudo.clone())?;
    ensure_eq(alice_uid_res.status, 0, "su -c 'id -u' p6alice exit status")?;
    ensure_eq(
        alice_uid_res.stdout.trim(),
        "60001",
        "unprivileged caller uid for p6alice",
    )?;

    // Unprivileged ALLOWED: GetInfo, Boot.GetStatus, Credentials.HasTpm2, and self Home.Inspect.
    let unpriv_info_res = exec_as_user(
        page,
        "p6alice",
        "varlinkctl call /run/systemd/io.systemd.Boot org.varlink.service.GetInfo '{}'",
        sudo.clone(),
    )?;
    ensure_eq(
        unpriv_info_res.status,
        0,
        &format!(
            "unprivileged org.varlink.service.GetInfo must succeed: stderr={:?}",
            unpriv_info_res.stderr
        ),
    )?;
    let unpriv_info = parse_json(&unpriv_info_res.stdout, "unpriv org.varlink.service.GetInfo")?;
    ensure(
        unpriv_info["interfaces"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|v| v.as_str() == Some("io.systemd.Boot")),
        format!("unpriv GetInfo missing io.systemd.Boot: {unpriv_info}"),
    )?;

    let unpriv_boot_res = exec_as_user(
        page,
        "p6alice",
        "varlinkctl call /run/systemd/io.systemd.Boot io.systemd.Boot.GetStatus '{}'",
        sudo.clone(),
    )?;
    ensure_eq(
        unpriv_boot_res.status,
        0,
        &format!(
            "unprivileged Boot.GetStatus must succeed: stderr={:?}",
            unpriv_boot_res.stderr
        ),
    )?;
    let unpriv_boot = parse_json(&unpriv_boot_res.stdout, "unpriv io.systemd.Boot.GetStatus")?;
    ensure_eq(
        unpriv_boot["status"]["active_attempt_id"].as_u64(),
        Some(local_attempt_id),
        "unprivileged Boot.GetStatus active_attempt_id",
    )?;

    let unpriv_tpm_res = exec_as_user(
        page,
        "p6alice",
        "varlinkctl call /run/systemd/io.systemd.Credentials io.systemd.Credentials.HasTpm2 '{}'",
        sudo.clone(),
    )?;
    ensure_eq(
        unpriv_tpm_res.status,
        0,
        &format!(
            "unprivileged Credentials.HasTpm2 must succeed: stderr={:?}",
            unpriv_tpm_res.stderr
        ),
    )?;
    let unpriv_tpm = parse_json(
        &unpriv_tpm_res.stdout,
        "unpriv io.systemd.Credentials.HasTpm2",
    )?;
    ensure_eq(
        unpriv_tpm["status"]["has_tpm2"].as_bool(),
        Some(false),
        "unpriv Credentials.HasTpm2 has_tpm2",
    )?;
    ensure_eq(
        unpriv_tpm["status"]["backend"].as_str(),
        Some("software-vault"),
        "unpriv Credentials.HasTpm2 backend",
    )?;

    // Self-target Home.Inspect MUST succeed for p6alice (uid 60001 == target uid 60001).
    let unpriv_home_self = exec_as_user(
        page,
        "p6alice",
        r#"varlinkctl call /run/systemd/io.systemd.Home io.systemd.Home.Inspect '{"user":"p6alice"}'"#,
        sudo.clone(),
    )?;
    ensure_eq(
        unpriv_home_self.status,
        0,
        &format!(
            "unprivileged self Home.Inspect must succeed: stderr={:?}",
            unpriv_home_self.stderr
        ),
    )?;
    let self_record = parse_json(&unpriv_home_self.stdout, "unpriv self Home.Inspect")?;
    ensure_eq(
        self_record["record"]["user"].as_str(),
        Some("p6alice"),
        "unpriv self Home.Inspect user",
    )?;
    ensure_eq(
        self_record["record"]["uid"].as_u64(),
        Some(60001),
        "unpriv self Home.Inspect uid",
    )?;

    // Unprivileged DENIED: privileged/mutating methods & cross-user Home.Inspect!
    let denied_reset = exec_as_user(
        page,
        "p6alice",
        r#"varlinkctl call /run/systemd/io.systemd.Boot io.systemd.Boot.FactoryReset '{"confirm":"FACTORY-RESET"}'"#,
        sudo.clone(),
    )?;
    assert_permission_denied_cli(&denied_reset, "unprivileged Boot.FactoryReset")?;

    let denied_start = exec_as_user(
        page,
        "p6alice",
        r#"varlinkctl call /run/systemd/io.systemd.Manager io.systemd.Manager.StartUnit '{"unit":"varlinkd.service"}'"#,
        sudo.clone(),
    )?;
    assert_permission_denied_cli(&denied_start, "unprivileged Manager.StartUnit")?;

    let denied_grow = exec_as_user(
        page,
        "p6alice",
        r#"varlinkctl call /run/systemd/io.systemd.Repart io.systemd.Repart.Grow '{"volume":"var","target_bytes":67108864}'"#,
        sudo.clone(),
    )?;
    assert_permission_denied_cli(&denied_grow, "unprivileged Repart.Grow")?;

    let denied_other_home = exec_as_user(
        page,
        "p6alice",
        r#"varlinkctl call /run/systemd/io.systemd.Home io.systemd.Home.Inspect '{"user":"p6bob"}'"#,
        sudo.clone(),
    )?;
    assert_permission_denied_cli(&denied_other_home, "unprivileged cross-user Home.Inspect")?;

    // Contrast: root (uid 0) IS allowed to inspect p6bob!
    let root_bob_raw = exec_cmd_ok(
        page,
        &[
            "varlinkctl",
            "call",
            "/run/systemd/io.systemd.Home",
            "io.systemd.Home.Inspect",
            r#"{"user":"p6bob"}"#,
        ],
        sudo.clone(),
    )?
    .stdout;
    let root_bob = parse_json(&root_bob_raw, "root Home.Inspect p6bob")?;
    ensure_eq(
        root_bob["record"]["user"].as_str(),
        Some("p6bob"),
        "root Home.Inspect p6bob user",
    )?;
    ensure_eq(
        root_bob["record"]["uid"].as_u64(),
        Some(60002),
        "root Home.Inspect p6bob uid",
    )?;

    // -----------------------------------------------------------------------
    // 3. Honest Browser `SoftwareVault` TPM2 Hardware Boundary
    // -----------------------------------------------------------------------
    // 3a. `systemd-creds has-tpm2` -> reports `no` and exits non-zero.
    let creds_plain = exec_cmd(page, &["systemd-creds", "has-tpm2"], ExecOpts::default())?;
    ensure(
        creds_plain.status != 0 && creds_plain.stdout.trim_start().starts_with("no"),
        format!(
            "systemd-creds has-tpm2 must exit non-zero and report 'no': status={} stdout={:?} stderr={:?}",
            creds_plain.status, creds_plain.stdout, creds_plain.stderr
        ),
    )?;
    let creds_json_res = exec_cmd(
        page,
        &["systemd-creds", "has-tpm2", "--json"],
        ExecOpts::default(),
    )?;
    ensure(
        creds_json_res.status != 0,
        "systemd-creds has-tpm2 --json must exit non-zero on browser SoftwareVault",
    )?;
    let creds_json = parse_json(&creds_json_res.stdout, "systemd-creds has-tpm2 --json")?;
    ensure_eq(
        creds_json["has_tpm2"].as_bool(),
        Some(false),
        "systemd-creds has-tpm2 --json has_tpm2",
    )?;

    // 3b. `varlinkctl call /run/systemd/io.systemd.Credentials io.systemd.Credentials.HasTpm2 '{}'`
    let varlink_tpm_raw = exec_cmd_ok(
        page,
        &[
            "varlinkctl",
            "call",
            "/run/systemd/io.systemd.Credentials",
            "io.systemd.Credentials.HasTpm2",
            "{}",
        ],
        ExecOpts::default(),
    )?
    .stdout;
    let varlink_tpm = parse_json(&varlink_tpm_raw, "varlinkctl Credentials.HasTpm2")?;
    ensure_eq(
        varlink_tpm["status"]["has_tpm2"].as_bool(),
        Some(false),
        "Credentials.HasTpm2 has_tpm2",
    )?;
    ensure_eq(
        varlink_tpm["status"]["backend"].as_str(),
        Some("software-vault"),
        "Credentials.HasTpm2 backend",
    )?;

    // 3c. `systemd-cryptenroll --tpm2-device=list` -> reports no TPM2 device (SoftwareVault).
    let cryptenroll_list = exec_cmd(
        page,
        &["systemd-cryptenroll", "--tpm2-device=list"],
        ExecOpts::default(),
    )?;
    let cryptenroll_combined = format!("{}\n{}", cryptenroll_list.stdout, cryptenroll_list.stderr);
    let cryptenroll_lower = cryptenroll_combined.to_ascii_lowercase();
    ensure(
        (cryptenroll_list.status == 0 || cryptenroll_list.status == 1)
            && (cryptenroll_lower.contains("no tpm2")
                || cryptenroll_lower.contains("software-vault")
                || cryptenroll_lower.contains("softwarevault"))
            && !cryptenroll_lower.contains("/dev/tpmrm"),
        format!(
            "systemd-cryptenroll --tpm2-device=list must report no TPM2 device (SoftwareVault): status={} stdout={:?} stderr={:?}",
            cryptenroll_list.status, cryptenroll_list.stdout, cryptenroll_list.stderr
        ),
    )?;

    // 3d. `systemd-repart` with temp `Encrypt=tpm2` definition -> fails closed with ENODEV/EOPNOTSUPP.
    let tpm2_dir = format!("/tmp/p6-repart-tpm2-{suffix}");
    let stage_repart = exec_sh(
        page,
        &format!(
            "mkdir -p '{tpm2_dir}' && printf '[Partition]\\nType=var\\nFormat=cowfs\\nEncrypt=tpm2\\n' > '{tpm2_dir}/10-tpm2.conf'"
        ),
        sudo.clone(),
    )?;
    ensure_eq(
        stage_repart.status,
        0,
        &format!("stage repart Encrypt=tpm2 dir failed: {:?}", stage_repart.stderr),
    )?;
    let repart_tpm2_fail = exec_cmd(
        page,
        &["systemd-repart", "--definitions", &tpm2_dir],
        sudo.clone(),
    )?;
    let _ = exec_sh(page, &format!("rm -rf '{tpm2_dir}'"), sudo.clone());
    let repart_err_lower = repart_tpm2_fail.stderr.to_ascii_lowercase();
    ensure(
        repart_tpm2_fail.status != 0
            && (repart_err_lower.contains("enodev")
                || repart_err_lower.contains("eopnotsupp")
                || repart_err_lower.contains("operation not supported")
                || repart_err_lower.contains("no such device")
                || repart_err_lower.contains("has_tpm2=true")
                || repart_err_lower.contains("no tpm2")),
        format!(
            "systemd-repart Encrypt=tpm2 must fail closed on SoftwareVault: status={} stdout={:?} stderr={:?}",
            repart_tpm2_fail.status, repart_tpm2_fail.stdout, repart_tpm2_fail.stderr
        ),
    )?;

    // 3e. `window.os.vaultStatus()` confirms `attestation.has_tpm2 === false` and `backend === "software-vault"`.
    let vault_status = page.evaluate_async("window.os.vaultStatus()")?;
    ensure_eq(
        vault_status["attestation"]["has_tpm2"].as_bool(),
        Some(false),
        "window.os.vaultStatus().attestation.has_tpm2",
    )?;
    ensure_eq(
        vault_status["attestation"]["backend"].as_str(),
        Some("software-vault"),
        "window.os.vaultStatus().attestation.backend",
    )?;

    // 3f. `window.os.varlink.localCall` hits live browser `varlinkd` and reports honest SoftwareVault.
    let local_varlink_tpm = page.evaluate_async(
        r#"window.os.varlink.localCall('io.systemd.Credentials', 'io.systemd.Credentials.HasTpm2', {})"#,
    )?;
    ensure_eq(
        local_varlink_tpm["ok"].as_bool(),
        Some(true),
        &format!("window.os.varlink.localCall Credentials.HasTpm2 ok: {local_varlink_tpm}"),
    )?;
    ensure_eq(
        local_varlink_tpm["parameters"]["status"]["has_tpm2"].as_bool(),
        Some(false),
        "window.os.varlink.localCall Credentials.HasTpm2 has_tpm2",
    )?;
    ensure_eq(
        local_varlink_tpm["parameters"]["status"]["backend"].as_str(),
        Some("software-vault"),
        "window.os.varlink.localCall Credentials.HasTpm2 backend",
    )?;

    // -----------------------------------------------------------------------
    // 4. Browser Remote Varlink over `pqc-tunnel` E2EE + Live Wrangler Cloud IAM RBAC
    // -----------------------------------------------------------------------
    if ctx.is_wrangler {
        let mut anon = ctx.http_client()?;

        // 4a. Verify `GET {url}/api/varlink/openapi` returns valid OpenAPI 3.1.0 JSON.
        let (openapi_st, worker_openapi, openapi_txt) =
            api_json(&mut anon, "GET", "/api/varlink/openapi", None, &[])?;
        ensure_eq(
            openapi_st,
            200,
            &format!("GET /api/varlink/openapi status: {openapi_txt}"),
        )?;
        assert_openapi_3_1_doc(
            &worker_openapi,
            EXPECTED_OPENAPI_PATHS,
            "GET /api/varlink/openapi",
        )?;

        let (boot_oas_st, worker_boot_oas, boot_oas_txt) = api_json(
            &mut anon,
            "GET",
            "/api/varlink/openapi?interface=io.systemd.Boot",
            None,
            &[],
        )?;
        ensure_eq(
            boot_oas_st,
            200,
            &format!("GET /api/varlink/openapi?interface=io.systemd.Boot: {boot_oas_txt}"),
        )?;
        assert_openapi_3_1_doc(
            &worker_boot_oas,
            &["/v1/io.systemd.Boot/GetStatus"],
            "GET /api/varlink/openapi?interface=io.systemd.Boot",
        )?;

        let (missing_oas_st, _, _) = api_json(
            &mut anon,
            "GET",
            "/api/varlink/openapi?interface=io.systemd.DoesNotExist",
            None,
            &[],
        )?;
        ensure_eq(
            missing_oas_st,
            404,
            "GET /api/varlink/openapi unknown interface must return 404",
        )?;

        // Verify browser helper `window.os.varlink.openapi()` also returns OpenAPI 3.1.0.
        let browser_openapi = page.evaluate_async("window.os.varlink.openapi()")?;
        assert_openapi_3_1_doc(
            &browser_openapi,
            EXPECTED_OPENAPI_PATHS,
            "window.os.varlink.openapi()",
        )?;

        // 4b. Register Cloud user + org + owner SA & viewer SA with ML-DSA-87 keys.
        let owner_user = format!("p6u{suffix}");
        let owner_pass = format!("P6Cloud-{suffix}-99!");
        let org_slug = format!("p6org-{suffix}");
        let org_id = format!("org:{org_slug}");
        let mut owner_http = ctx.http_client()?;

        let reg_resp = api_register_user(&mut owner_http, &owner_user, &owner_pass, false)?;
        ensure_eq(
            reg_resp.status(),
            201,
            &format!("register p6 Cloud owner user: {}", reg_resp.text()),
        )?;

        let (org_st, _, org_txt) = api_json(
            &mut owner_http,
            "POST",
            "/api/cloud/orgs",
            Some(&json!({ "slug": org_slug })),
            &[],
        )?;
        ensure_eq(org_st, 201, &format!("create org {org_slug}: {org_txt}"))?;

        let now = now_secs();
        let origin = page
            .evaluate("window.location.origin")?
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(url)
            .to_owned();

        let provision_sa = |client: &mut HttpClient,
                            sa_slug: &str,
                            resource_id: &str,
                            role: &str|
         -> Result<(String, pqc_auth::SaGeneratedKeypair)> {
            let (sa_st, sa_doc, sa_txt) = api_json(
                client,
                "POST",
                &format!("/api/cloud/orgs/{org_slug}/service-accounts"),
                Some(&json!({ "slug": sa_slug, "display_name": format!("Phase 6 {sa_slug}") })),
                &[],
            )?;
            ensure_eq(sa_st, 201, &format!("create SA {sa_slug}: {sa_txt}"))?;
            let sa_email = sa_doc["service_account"]["email"]
                .as_str()
                .ok_or_else(|| fail(format!("missing SA email for {sa_slug}: {sa_doc}")))?
                .to_owned();
            let sa_principal = sa_doc["service_account"]["principal"]
                .as_str()
                .ok_or_else(|| fail(format!("missing SA principal for {sa_slug}: {sa_doc}")))?
                .to_owned();

            let (bind_st, _, bind_txt) = api_json(
                client,
                "POST",
                &format!("/api/cloud/orgs/{org_slug}/iam/bindings"),
                Some(&json!({
                    "resource_id": resource_id,
                    "principal": sa_principal,
                    "role": role,
                })),
                &[],
            )?;
            ensure_eq(
                bind_st,
                201,
                &format!("bind {role} on {resource_id} to {sa_slug}: {bind_txt}"),
            )?;

            let kp = generate_ml_dsa_87_sa_keypair()?;
            let (key_st, _, key_txt) = api_json(
                client,
                "POST",
                &format!("/api/cloud/orgs/{org_slug}/service-accounts/{sa_slug}/keys"),
                Some(&json!({
                    "public_jwk": kp.public_jwk,
                    "kem_public_key_b64": kp.kem_public_key_b64,
                    "label": format!("p6-{sa_slug}-key"),
                    "expires_at": now + 3600,
                })),
                &[],
            )?;
            ensure_eq(
                key_st,
                201,
                &format!("register ML-DSA-87 public key for {sa_slug}: {key_txt}"),
            )?;
            Ok((sa_email, kp))
        };

        let (owner_sa_email, owner_kp) =
            provision_sa(&mut owner_http, "varlink-owner", &org_id, "roles/owner")?;
        let (viewer_sa_email, viewer_kp) = provision_sa(
            &mut owner_http,
            "varlink-viewer",
            &org_id,
            "roles/sysroot.reader",
        )?;

        // Create a narrower child namespace (`ns:<org>:sandbox`) and bind a sandbox SA ONLY to
        // that child resource (zero org-level grant) to verify B1 `resource_id` pinning.
        let sandbox_resource_id = format!("ns:{org_slug}:sandbox");
        let (sandbox_ns_st, _, sandbox_ns_txt) = api_json(
            &mut owner_http,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/namespaces"),
            Some(&json!({ "slug": "sandbox" })),
            &[],
        )?;
        ensure_eq(
            sandbox_ns_st,
            201,
            &format!("create sandbox namespace: {sandbox_ns_txt}"),
        )?;
        let (sandbox_sa_email, sandbox_kp) = provision_sa(
            &mut owner_http,
            "varlink-sandbox",
            &sandbox_resource_id,
            "roles/sysroot.reader",
        )?;

        let mint_sa_jwt = |sa_email: &str,
                           kp: &pqc_auth::SaGeneratedKeypair,
                           jti_tag: &str|
         -> Result<String> {
            sign_ml_dsa_87_jwt_from_jwk(
                &kp.private_jwk,
                &json!({
                    "iss": sa_email,
                    "sub": sa_email,
                    "aud": origin,
                    "org_id": org_id,
                    "iat": now,
                    "exp": now + 300,
                    "jti": format!("p6-{jti_tag}-{suffix}"),
                }),
            )
        };

        // Sanity check `/api/cloud/auth/sa-token` accepts our real ML-DSA-87 SA JWT.
        let exchange_assertion = mint_sa_jwt(&viewer_sa_email, &viewer_kp, "exchange")?;
        let (ex_st, ex_doc, ex_txt) = api_json(
            &mut anon,
            "POST",
            "/api/cloud/auth/sa-token",
            Some(&json!({
                "assertion": exchange_assertion,
                "instance_id": format!("p6-inst-{suffix}"),
            })),
            &[],
        )?;
        ensure_eq(ex_st, 200, &format!("POST /api/cloud/auth/sa-token: {ex_txt}"))?;
        ensure(
            ex_doc["access_token"]
                .as_str()
                .is_some_and(|t| t.starts_with("ossa_")),
            format!("expected ossa_ access token from /api/cloud/auth/sa-token: {ex_doc}"),
        )?;

        // 4c. Direct `POST /api/varlink/authorize` RBAC checks (owner allow, viewer deny, tampered 401).
        let owner_reset_jwt = mint_sa_jwt(&owner_sa_email, &owner_kp, "owner-authz-reset")?;
        let (authz_owner_st, authz_owner_doc, authz_owner_txt) = api_json(
            &mut anon,
            "POST",
            "/api/varlink/authorize",
            Some(&json!({
                "bearer_jwt": owner_reset_jwt,
                "org_id": org_id,
                "method": "io.systemd.Boot.FactoryReset",
                "parameters": { "confirm": "FACTORY-RESET" },
                "host": "browser-local",
            })),
            &[],
        )?;
        ensure_eq(
            authz_owner_st,
            200,
            &format!("owner SA authorize FactoryReset: {authz_owner_txt}"),
        )?;
        ensure_eq(
            authz_owner_doc["allowed"].as_bool(),
            Some(true),
            "owner SA authorize FactoryReset allowed",
        )?;
        ensure_eq(
            authz_owner_doc["permission"].as_str(),
            Some("varlink.boot.factory_reset"),
            "owner SA authorize FactoryReset permission",
        )?;

        let viewer_reset_authz_jwt =
            mint_sa_jwt(&viewer_sa_email, &viewer_kp, "viewer-authz-reset")?;
        let (authz_viewer_st, authz_viewer_doc, authz_viewer_txt) = api_json(
            &mut anon,
            "POST",
            "/api/varlink/authorize",
            Some(&json!({
                "bearer_jwt": viewer_reset_authz_jwt,
                "org_id": org_id,
                "method": "io.systemd.Boot.FactoryReset",
                "parameters": { "confirm": "FACTORY-RESET" },
                "host": "browser-local",
            })),
            &[],
        )?;
        ensure_eq(
            authz_viewer_st,
            403,
            &format!("viewer SA authorize FactoryReset must be 403: {authz_viewer_txt}"),
        )?;
        ensure_eq(
            authz_viewer_doc["allowed"].as_bool(),
            Some(false),
            "viewer SA authorize FactoryReset allowed == false",
        )?;
        ensure_eq(
            authz_viewer_doc["error"].as_str(),
            Some("org.varlink.service.PermissionDenied"),
            "viewer SA authorize FactoryReset error",
        )?;

        let mut tampered_jwt = mint_sa_jwt(&owner_sa_email, &owner_kp, "tampered")?;
        let last_ch = tampered_jwt.pop().unwrap_or('A');
        tampered_jwt.push(if last_ch == 'A' { 'B' } else { 'A' });
        let (tampered_st, tampered_doc, tampered_txt) = api_json(
            &mut anon,
            "POST",
            "/api/varlink/authorize",
            Some(&json!({
                "bearer_jwt": tampered_jwt,
                "org_id": org_id,
                "method": "io.systemd.Boot.GetStatus",
                "parameters": {},
                "host": "browser-local",
            })),
            &[],
        )?;
        ensure_eq(
            tampered_st,
            401,
            &format!("tampered ML-DSA-87 JWT must fail 401: {tampered_txt}"),
        )?;
        ensure_eq(
            tampered_doc["allowed"].as_bool(),
            Some(false),
            "tampered JWT allowed == false",
        )?;

        // Confirm sandbox SA IS authorized by Worker when scoped directly to `ns:<org>:sandbox`
        // (making the browser responder `resourceId`-spoofing denial below non-vacuous) and denied
        // when authorizing against the org-level resource.
        let sandbox_direct_jwt = mint_sa_jwt(&sandbox_sa_email, &sandbox_kp, "sandbox-direct")?;
        let (sandbox_ns_authz_st, sandbox_ns_authz_doc, sandbox_ns_authz_txt) = api_json(
            &mut anon,
            "POST",
            "/api/varlink/authorize",
            Some(&json!({
                "bearer_jwt": sandbox_direct_jwt,
                "org_id": org_id,
                "resource_id": sandbox_resource_id,
                "method": "io.systemd.Boot.GetStatus",
                "parameters": {},
                "host": "browser-local",
            })),
            &[],
        )?;
        ensure_eq(
            sandbox_ns_authz_st,
            200,
            &format!("sandbox SA direct authorize on sandbox resource: {sandbox_ns_authz_txt}"),
        )?;
        ensure_eq(
            sandbox_ns_authz_doc["allowed"].as_bool(),
            Some(true),
            "sandbox SA direct authorize on sandbox resource allowed",
        )?;
        let (sandbox_org_authz_st, sandbox_org_authz_doc, sandbox_org_authz_txt) = api_json(
            &mut anon,
            "POST",
            "/api/varlink/authorize",
            Some(&json!({
                "bearer_jwt": sandbox_direct_jwt,
                "org_id": org_id,
                "method": "io.systemd.Boot.GetStatus",
                "parameters": {},
                "host": "browser-local",
            })),
            &[],
        )?;
        ensure_eq(
            sandbox_org_authz_st,
            403,
            &format!("sandbox SA direct authorize on org resource must be 403: {sandbox_org_authz_txt}"),
        )?;
        ensure_eq(
            sandbox_org_authz_doc["allowed"].as_bool(),
            Some(false),
            "sandbox SA direct authorize on org resource denied",
        )?;

        // 4d. Real end-to-end `window.os.varlink.callRemotePqcTunnel(...)` over lazy-loaded
        //     `dist/pqc_tunnel_bg.wasm` Stream E2EE + live `POST /api/varlink/authorize` + browser `varlinkd`!
        //
        // B1 invariant: BEFORE host-side `configureHost` pins `{ hostOrgId, hostId }`, remote calls
        // MUST fail closed (`PermissionDenied`) even if caller attempts to pass `hostOrgId`/`hostId`!
        let unpinned_jwt = mint_sa_jwt(&owner_sa_email, &owner_kp, "tunnel-unpinned")?;
        let unpinned_reply = page.evaluate_async(&format!(
            r#"window.os.varlink.callRemotePqcTunnel({{
                interfaceName: 'io.systemd.Boot',
                method: 'io.systemd.Boot.GetStatus',
                parameters: {{}},
                bearerJwt: {jwt},
                orgId: {org_id},
                hostOrgId: {org_id},
                targetHost: 'browser-local',
                hostId: 'browser-local',
                authorizeUrl: '/api/varlink/authorize',
            }})"#,
            jwt = json!(unpinned_jwt),
            org_id = json!(org_id),
        ))?;
        ensure_eq(
            unpinned_reply["ok"].as_bool(),
            Some(false),
            &format!("unpinned Varlink host must fail closed: {unpinned_reply}"),
        )?;
        ensure_eq(
            unpinned_reply["error"].as_str(),
            Some("org.varlink.service.PermissionDenied"),
            "unpinned Varlink host error",
        )?;

        // Configure the host's pinned `{ hostOrgId, hostId }` once (separate from remote calls).
        let cfg_res = page.evaluate_async(&format!(
            r#"window.os.varlink.configureHost({{
                hostOrgId: {org_id},
                hostId: 'browser-local',
            }})"#,
            org_id = json!(org_id),
        ))?;
        ensure_eq(
            cfg_res["ok"].as_bool(),
            Some(true),
            &format!("window.os.varlink.configureHost ok: {cfg_res}"),
        )?;
        ensure_eq(
            cfg_res["configured"].as_bool(),
            Some(true),
            "window.os.varlink.configureHost configured",
        )?;
        ensure_eq(
            cfg_res["hostOrgId"].as_str(),
            Some(org_id.as_str()),
            "window.os.varlink.configureHost hostOrgId",
        )?;
        ensure_eq(
            cfg_res["hostId"].as_str(),
            Some("browser-local"),
            "window.os.varlink.configureHost hostId",
        )?;

        let call_remote_tunnel = |iface: &str,
                                  method: &str,
                                  params: Value,
                                  bearer_jwt: &str|
         -> Result<Value> {
            page.evaluate_async(&format!(
                r#"window.os.varlink.callRemotePqcTunnel({{
                    interfaceName: {iface},
                    method: {method},
                    parameters: {params},
                    bearerJwt: {jwt},
                    orgId: {org_id},
                    targetHost: 'browser-local',
                    authorizeUrl: '/api/varlink/authorize',
                }})"#,
                iface = json!(iface),
                method = json!(method),
                params = params,
                jwt = json!(bearer_jwt),
                org_id = json!(org_id),
            ))
        };

        // Authorized Owner SA JWT calling `io.systemd.Boot.GetStatus` -> SUCCEEDS over E2EE stream!
        let owner_boot_jwt = mint_sa_jwt(&owner_sa_email, &owner_kp, "tunnel-owner-boot")?;
        let owner_boot_reply = call_remote_tunnel(
            "io.systemd.Boot",
            "io.systemd.Boot.GetStatus",
            json!({}),
            &owner_boot_jwt,
        )?;
        ensure_eq(
            owner_boot_reply["ok"].as_bool(),
            Some(true),
            &format!("owner remote Boot.GetStatus ok: {owner_boot_reply}"),
        )?;
        ensure(
            owner_boot_reply["error"].is_null(),
            format!("owner remote Boot.GetStatus error must be null: {owner_boot_reply}"),
        )?;
        ensure_eq(
            owner_boot_reply["parameters"]["status"]["active_attempt_id"].as_u64(),
            Some(local_attempt_id),
            "remote Boot.GetStatus must return live browser varlinkd active_attempt_id",
        )?;
        ensure_eq(
            owner_boot_reply["authz"]["allowed"].as_bool(),
            Some(true),
            "owner remote Boot.GetStatus authz.allowed",
        )?;
        ensure_eq(
            owner_boot_reply["authz"]["org_id"].as_str(),
            Some(org_id.as_str()),
            "owner remote Boot.GetStatus authz.org_id",
        )?;
        ensure_eq(
            owner_boot_reply["authz"]["resource_id"].as_str(),
            Some(org_id.as_str()),
            "owner remote Boot.GetStatus authz.resource_id pinned to hostOrgId",
        )?;
        ensure_eq(
            owner_boot_reply["authz"]["host"].as_str(),
            Some("browser-local"),
            "owner remote Boot.GetStatus authz.host pinned to hostId",
        )?;
        ensure_eq(
            owner_boot_reply["tunnel"]["mode"].as_str(),
            Some("stream"),
            "owner remote Boot.GetStatus pqc-tunnel stream mode",
        )?;
        ensure(
            owner_boot_reply["tunnel"]["ciphertextBytes"]["request"]
                .as_u64()
                .is_some_and(|n| n > 0),
            format!("expected positive pqc-tunnel ciphertextBytes.request: {owner_boot_reply}"),
        )?;
        ensure(
            owner_boot_reply["tunnel"]["ciphertextBytes"]["response"]
                .as_u64()
                .is_some_and(|n| n > 0),
            format!("expected positive pqc-tunnel ciphertextBytes.response: {owner_boot_reply}"),
        )?;

        // Authorized Viewer SA JWT calling `io.systemd.Boot.GetStatus` -> SUCCEEDS!
        let viewer_boot_jwt = mint_sa_jwt(&viewer_sa_email, &viewer_kp, "tunnel-viewer-boot")?;
        let viewer_boot_reply = call_remote_tunnel(
            "io.systemd.Boot",
            "io.systemd.Boot.GetStatus",
            json!({}),
            &viewer_boot_jwt,
        )?;
        ensure_eq(
            viewer_boot_reply["ok"].as_bool(),
            Some(true),
            &format!("viewer remote Boot.GetStatus ok: {viewer_boot_reply}"),
        )?;
        ensure_eq(
            viewer_boot_reply["parameters"]["status"]["active_attempt_id"].as_u64(),
            Some(local_attempt_id),
            "viewer remote Boot.GetStatus active_attempt_id",
        )?;
        ensure_eq(
            viewer_boot_reply["authz"]["permission"].as_str(),
            Some("varlink.boot.read"),
            "viewer remote Boot.GetStatus permission",
        )?;

        // Authorized Viewer SA JWT calling `io.systemd.Credentials.HasTpm2` -> SUCCEEDS and reports SoftwareVault!
        let viewer_tpm_jwt = mint_sa_jwt(&viewer_sa_email, &viewer_kp, "tunnel-viewer-tpm")?;
        let viewer_tpm_reply = call_remote_tunnel(
            "io.systemd.Credentials",
            "io.systemd.Credentials.HasTpm2",
            json!({}),
            &viewer_tpm_jwt,
        )?;
        ensure_eq(
            viewer_tpm_reply["ok"].as_bool(),
            Some(true),
            &format!("viewer remote Credentials.HasTpm2 ok: {viewer_tpm_reply}"),
        )?;
        ensure_eq(
            viewer_tpm_reply["parameters"]["status"]["has_tpm2"].as_bool(),
            Some(false),
            "remote Credentials.HasTpm2 has_tpm2 == false",
        )?;
        ensure_eq(
            viewer_tpm_reply["parameters"]["status"]["backend"].as_str(),
            Some("software-vault"),
            "remote Credentials.HasTpm2 backend == software-vault",
        )?;

        // Viewer SA JWT calling `io.systemd.Boot.FactoryReset` -> DENIED (`org.varlink.service.PermissionDenied`)!
        let viewer_reset_jwt = mint_sa_jwt(&viewer_sa_email, &viewer_kp, "tunnel-viewer-reset")?;
        let viewer_reset_reply = call_remote_tunnel(
            "io.systemd.Boot",
            "io.systemd.Boot.FactoryReset",
            json!({ "confirm": "FACTORY-RESET" }),
            &viewer_reset_jwt,
        )?;
        ensure_eq(
            viewer_reset_reply["ok"].as_bool(),
            Some(false),
            &format!("viewer remote FactoryReset must be denied: {viewer_reset_reply}"),
        )?;
        ensure_eq(
            viewer_reset_reply["error"].as_str(),
            Some("org.varlink.service.PermissionDenied"),
            "viewer remote FactoryReset error",
        )?;
        ensure_eq(
            viewer_reset_reply["tunnel"]["mode"].as_str(),
            Some("stream"),
            "viewer remote FactoryReset denial transported over pqc-tunnel stream",
        )?;

        // Viewer SA JWT calling `io.systemd.Manager.StartUnit` -> DENIED (`org.varlink.service.PermissionDenied`)!
        let viewer_start_jwt = mint_sa_jwt(&viewer_sa_email, &viewer_kp, "tunnel-viewer-start")?;
        let viewer_start_reply = call_remote_tunnel(
            "io.systemd.Manager",
            "io.systemd.Manager.StartUnit",
            json!({ "unit": "varlinkd.service" }),
            &viewer_start_jwt,
        )?;
        ensure_eq(
            viewer_start_reply["ok"].as_bool(),
            Some(false),
            &format!("viewer remote Manager.StartUnit must be denied: {viewer_start_reply}"),
        )?;
        ensure_eq(
            viewer_start_reply["error"].as_str(),
            Some("org.varlink.service.PermissionDenied"),
            "viewer remote Manager.StartUnit error",
        )?;

        // B1 cross-org isolation on BrowserVarlinkTunnelResponder: remote call carrying a
        // different `orgId` (even when attempting to spoof `hostOrgId` in RPC args!) MUST fail
        // closed with `org.varlink.service.PermissionDenied` BEFORE authorize/dispatch.
        let cross_org_jwt = mint_sa_jwt(&owner_sa_email, &owner_kp, "tunnel-cross-org")?;
        let other_org_id = format!("org:other-{suffix}");
        let cross_org_reply = page.evaluate_async(&format!(
            r#"window.os.varlink.callRemotePqcTunnel({{
                interfaceName: 'io.systemd.Boot',
                method: 'io.systemd.Boot.GetStatus',
                parameters: {{}},
                bearerJwt: {jwt},
                orgId: {other_org_id},
                hostOrgId: {other_org_id},
                targetHost: 'browser-local',
                authorizeUrl: '/api/varlink/authorize',
            }})"#,
            jwt = json!(cross_org_jwt),
            other_org_id = json!(other_org_id),
        ))?;
        ensure_eq(
            cross_org_reply["ok"].as_bool(),
            Some(false),
            &format!("cross-org remote call must be denied: {cross_org_reply}"),
        )?;
        ensure_eq(
            cross_org_reply["error"].as_str(),
            Some("org.varlink.service.PermissionDenied"),
            "cross-org remote call error",
        )?;
        ensure(
            cross_org_reply["reason"]
                .as_str()
                .is_some_and(|r| r.contains("cross-org")),
            format!("cross-org remote call must fail before authorize: {cross_org_reply}"),
        )?;

        // B1 target_host isolation: remote call carrying a mismatched `targetHost` (even when
        // attempting to spoof `hostId` in RPC args!) MUST fail closed BEFORE authorize/dispatch.
        let wrong_host_jwt = mint_sa_jwt(&owner_sa_email, &owner_kp, "tunnel-wrong-host")?;
        let wrong_host_reply = page.evaluate_async(&format!(
            r#"window.os.varlink.callRemotePqcTunnel({{
                interfaceName: 'io.systemd.Boot',
                method: 'io.systemd.Boot.GetStatus',
                parameters: {{}},
                bearerJwt: {jwt},
                orgId: {org_id},
                targetHost: 'other-host',
                hostId: 'other-host',
                authorizeUrl: '/api/varlink/authorize',
            }})"#,
            jwt = json!(wrong_host_jwt),
            org_id = json!(org_id),
        ))?;
        ensure_eq(
            wrong_host_reply["ok"].as_bool(),
            Some(false),
            &format!("mismatched targetHost remote call must be denied: {wrong_host_reply}"),
        )?;
        ensure_eq(
            wrong_host_reply["error"].as_str(),
            Some("org.varlink.service.PermissionDenied"),
            "mismatched targetHost remote call error",
        )?;
        ensure(
            wrong_host_reply["reason"]
                .as_str()
                .is_some_and(|r| r.contains("target host mismatch")),
            format!("mismatched targetHost must fail before authorize: {wrong_host_reply}"),
        )?;

        // B1 resource_id pinning: a sandbox-only SA attempting to spoof `resourceId` to its
        // child namespace grant (`ns:<org>:sandbox`) MUST be denied because the responder
        // ignores caller `resourceId` and authorizes strictly against pinned `hostOrgId`.
        let sandbox_spoof_jwt = mint_sa_jwt(&sandbox_sa_email, &sandbox_kp, "tunnel-sandbox-spoof")?;
        let sandbox_spoof_reply = page.evaluate_async(&format!(
            r#"window.os.varlink.callRemotePqcTunnel({{
                interfaceName: 'io.systemd.Boot',
                method: 'io.systemd.Boot.GetStatus',
                parameters: {{}},
                bearerJwt: {jwt},
                orgId: {org_id},
                targetHost: 'browser-local',
                resourceId: {sandbox_res},
                authorizeUrl: '/api/varlink/authorize',
            }})"#,
            jwt = json!(sandbox_spoof_jwt),
            org_id = json!(org_id),
            sandbox_res = json!(sandbox_resource_id),
        ))?;
        ensure_eq(
            sandbox_spoof_reply["ok"].as_bool(),
            Some(false),
            &format!("sandbox SA spoofing resourceId must be denied: {sandbox_spoof_reply}"),
        )?;
        ensure_eq(
            sandbox_spoof_reply["error"].as_str(),
            Some("org.varlink.service.PermissionDenied"),
            "sandbox SA spoofing resourceId error",
        )?;

        // Even for an org-level owner SA, passing a spoofed `resourceId` MUST NOT override the
        // host's pinned `hostOrgId` in the authorization decision (`authz.resource_id == org_id`).
        let owner_spoof_res_jwt =
            mint_sa_jwt(&owner_sa_email, &owner_kp, "tunnel-owner-spoof-res")?;
        let owner_spoof_res_reply = page.evaluate_async(&format!(
            r#"window.os.varlink.callRemotePqcTunnel({{
                interfaceName: 'io.systemd.Boot',
                method: 'io.systemd.Boot.GetStatus',
                parameters: {{}},
                bearerJwt: {jwt},
                orgId: {org_id},
                targetHost: 'browser-local',
                resourceId: {sandbox_res},
                authorizeUrl: '/api/varlink/authorize',
            }})"#,
            jwt = json!(owner_spoof_res_jwt),
            org_id = json!(org_id),
            sandbox_res = json!(sandbox_resource_id),
        ))?;
        ensure_eq(
            owner_spoof_res_reply["ok"].as_bool(),
            Some(true),
            &format!("owner SA with ignored spoofed resourceId ok: {owner_spoof_res_reply}"),
        )?;
        ensure_eq(
            owner_spoof_res_reply["authz"]["resource_id"].as_str(),
            Some(org_id.as_str()),
            "spoofed resourceId must not override pinned hostOrgId",
        )?;

        // Clearing the host pin restores fail-closed behavior.
        let cleared_cfg = page.evaluate_async("window.os.varlink.configureHost(null)")?;
        ensure_eq(
            cleared_cfg["configured"].as_bool(),
            Some(false),
            "configureHost(null) clears host binding",
        )?;
        let post_clear_jwt = mint_sa_jwt(&owner_sa_email, &owner_kp, "tunnel-post-clear")?;
        let post_clear_reply = call_remote_tunnel(
            "io.systemd.Boot",
            "io.systemd.Boot.GetStatus",
            json!({}),
            &post_clear_jwt,
        )?;
        ensure_eq(
            post_clear_reply["ok"].as_bool(),
            Some(false),
            &format!("remote call after clearing host pin must fail closed: {post_clear_reply}"),
        )?;
        ensure_eq(
            post_clear_reply["error"].as_str(),
            Some("org.varlink.service.PermissionDenied"),
            "remote call after clearing host pin error",
        )?;
    }

    no_exceptions(page)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_validator_checks_version_paths_and_bearer_auth() {
        let mut paths = serde_json::Map::new();
        for p in EXPECTED_OPENAPI_PATHS {
            paths.insert((*p).to_owned(), json!({ "post": {} }));
        }
        let valid = json!({
            "openapi": "3.1.0",
            "paths": Value::Object(paths),
            "components": {
                "securitySchemes": {
                    "BearerAuth": { "type": "http", "scheme": "bearer" }
                }
            }
        });
        assert_openapi_3_1_doc(&valid, EXPECTED_OPENAPI_PATHS, "valid").unwrap();

        let wrong_ver = json!({
            "openapi": "3.0.3",
            "paths": { "/v1/io.systemd.Boot/GetStatus": {} },
            "components": { "securitySchemes": { "BearerAuth": { "scheme": "bearer" } } }
        });
        assert!(assert_openapi_3_1_doc(&wrong_ver, &["/v1/io.systemd.Boot/GetStatus"], "v30").is_err());

        let missing_path = json!({
            "openapi": "3.1.0",
            "paths": {},
            "components": { "securitySchemes": { "BearerAuth": { "scheme": "bearer" } } }
        });
        assert!(
            assert_openapi_3_1_doc(&missing_path, &["/v1/io.systemd.Boot/GetStatus"], "missing")
                .is_err()
        );
    }

    #[test]
    fn permission_denied_cli_matcher_requires_nonzero_and_error_name() {
        let denied = ExecResult {
            status: 1,
            stdout: String::new(),
            stderr: "varlinkctl: org.varlink.service.PermissionDenied: {\"reason\":\"root only\"}\n"
                .into(),
            raw: Value::Null,
        };
        assert_permission_denied_cli(&denied, "denied").unwrap();

        let ok_res = ExecResult {
            status: 0,
            stdout: "org.varlink.service.PermissionDenied".into(),
            stderr: String::new(),
            raw: Value::Null,
        };
        assert!(assert_permission_denied_cli(&ok_res, "zero exit").is_err());

        let other_err = ExecResult {
            status: 1,
            stdout: String::new(),
            stderr: "varlinkctl: org.varlink.service.InvalidParameter: {}\n".into(),
            raw: Value::Null,
        };
        assert!(assert_permission_denied_cli(&other_err, "wrong error").is_err());
    }
}
