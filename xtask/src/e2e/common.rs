//! Shared E2E suite context, browser UI helpers, Cloud API helpers,
//! and in-process Release v2 fixture builders.
#![allow(dead_code)]

use crate::cdp::{
    Browser, BrowserContext, CdpError, HttpClient, HttpResponse, OpaqueFrame, Page, Result,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, Image, Release, SIGNING_DOMAIN_IMAGE_V4,
    SIGNING_DOMAIN_KERNEL_V4, SIGNING_DOMAIN_RELEASE_V4, SLH_DSA_SHA2_256S_SECRET_KEY_LEN, Trust,
    TrustKeyEntry, key_id_hex, mldsa87_public_key_from_seed, sign_dual_v4, slh_dsa_keygen,
    slh_dsa_public_key_from_secret,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use slh_dsa::signature::rand_core::{Infallible, TryCryptoRng, TryRng};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{
    Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const READY: Duration = Duration::from_secs(60);
pub const POLL: Duration = Duration::from_millis(100);

pub const TERMINAL_IFRAME: &str = r#".surface[data-app-id="terminal"] iframe"#;
pub const FILES_IFRAME: &str = r#".surface[data-app-id="files"] iframe"#;
pub const SETTINGS_IFRAME: &str = r#".surface[data-app-id="settings"] iframe"#;
pub const EDITOR_IFRAME: &str = r#".surface[data-app-id="editor"] iframe"#;
pub const PREVIEW_IFRAME: &str = r#".surface[data-app-id="preview"] iframe"#;
pub const MOUNTS_IFRAME: &str = r#".surface[data-app-id="mounts"] iframe"#;
pub const PRESENT_IFRAME: &str = r#".surface[data-app-id="present"] iframe"#;
pub const SYSMON_IFRAME: &str = r#".surface[data-app-id="sysmon"] iframe"#;
pub const TERMINAL_IDLE: &str = "document.querySelector('#viewport')?.dataset.state === 'idle'";

pub struct SuiteContext<'a> {
    pub browser: &'a Browser,
    pub context: &'a BrowserContext<'a>,
    pub page: &'a Page<'a>,
    pub base_url: &'a str,
    pub dist_dir: &'a Path,
    pub repo_root: &'a Path,
    pub is_wrangler: bool,
}

impl SuiteContext<'_> {
    pub fn http_client(&self) -> Result<HttpClient> {
        let client = HttpClient::new(self.base_url)?
            .with_default_header("Origin", self.base_url)
            .with_default_header("CF-Connecting-IP", format!("e2e-{}", unique_suffix()));
        Ok(client)
    }

    pub fn bootstrap_secret(&self) -> Result<String> {
        bootstrap_secret(self.repo_root)
    }

    pub fn root_password(&self) -> Result<String> {
        root_password_for_url(self.repo_root, self.base_url)
    }

    pub fn login_root(&self, client: &mut HttpClient) -> Result<HttpResponse> {
        let bs = self.bootstrap_secret()?;
        let pw = self.root_password()?;
        api_login_root_in_dir(client, &bs, &pw, Some(self.repo_root))
    }

    pub fn ensure_root_bootstrapped(&self) -> Result<()> {
        let mut client = self.http_client()?;
        if let Ok(status_resp) = client.get("/api/cloud-auth/status", &[])
            && status_resp.ok()
            && let Ok(status_json) = status_resp.json()
            && status_json["root_bootstrapped"].as_bool() == Some(false)
        {
            let bs = self.bootstrap_secret()?;
            let pw = self.root_password()?;
            let boot = api_bootstrap_root_in_dir(&mut client, &bs, &pw, Some(self.repo_root))?;
            if !boot.ok() && boot.status() != 409 {
                return Err(CdpError::Message(format!(
                    "root bootstrap failed ({}): {}",
                    boot.status(),
                    boot.text()
                )));
            }
        }
        Ok(())
    }
}

pub fn wait_visible(page: &Page<'_>, selector: &str) -> Result<()> {
    let predicate = format!(
        r#"(() => {{
        const e = document.querySelector({});
        if (!e?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}})) return false;
        const r = e.getBoundingClientRect();
        return r.width > 0 && r.height > 0;
    }})()"#,
        json!(selector)
    );
    page.wait_for(READY, POLL, &predicate)
}

pub fn no_exceptions(page: &Page<'_>) -> Result<()> {
    let setup_errors = page.setup_errors();
    if !setup_errors.is_empty() {
        return Err(CdpError::Message(format!(
            "CDP target setup errors: {setup_errors:?}"
        )));
    }
    let exceptions = page.exceptions();
    if !exceptions.is_empty() {
        return Err(CdpError::Message(format!(
            "uncaught page exceptions: {exceptions:?}"
        )));
    }
    Ok(())
}

pub fn terminal_frame<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    let frame = page.opaque_frame(TERMINAL_IFRAME, READY)?;
    frame.wait_for(READY, POLL, TERMINAL_IDLE)?;
    Ok(frame)
}

pub fn files_frame<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    let frame = page.opaque_frame(FILES_IFRAME, READY)?;
    frame.wait_for(
        READY,
        POLL,
        "document.querySelector('input.location')?.value.startsWith('/') === true",
    )?;
    Ok(frame)
}

pub fn settings_frame<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    wait_visible(page, r#".surface[data-app-id="settings"]"#)?;
    let frame = page.opaque_frame(SETTINGS_IFRAME, READY)?;
    frame.wait_for(
        READY,
        POLL,
        r#"Boolean(document.querySelector('#settings-app')) && /Local:|Cloud:/.test(document.querySelector('[data-sidebar-status]')?.textContent || '')"#,
    )?;
    Ok(frame)
}

pub fn editor_frame<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    wait_visible(page, r#".surface[data-app-id="editor"]"#)?;
    page.opaque_frame(EDITOR_IFRAME, READY)
}

pub fn preview_frame<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    wait_visible(page, r#".surface[data-app-id="preview"]"#)?;
    page.opaque_frame(PREVIEW_IFRAME, READY)
}

pub fn mounts_frame<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    wait_visible(page, r#".surface[data-app-id="mounts"]"#)?;
    let frame = page.opaque_frame(MOUNTS_IFRAME, READY)?;
    frame.wait_for(
        READY,
        POLL,
        "Boolean(document.querySelector('#mount-manager')) && document.querySelector('[data-connect]')?.disabled === false",
    )?;
    Ok(frame)
}

pub fn present_frame<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    wait_visible(page, r#".surface[data-app-id="present"]"#)?;
    page.opaque_frame(PRESENT_IFRAME, READY)
}

pub fn sysmon_frame<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    wait_visible(page, r#".surface[data-app-id="sysmon"]"#)?;
    let frame = page.opaque_frame(SYSMON_IFRAME, READY)?;
    frame.wait_for(
        READY,
        POLL,
        r#"(() => {
            const app = document.querySelector('#sysmon-app');
            return app?.dataset.ready === '1' && Number(app.dataset.varlinkOnline || '0') > 0;
        })()"#,
    )?;
    Ok(frame)
}

/// Wait for the Desktop GUI shell to finish booting (Terminal ready, plus Files ready on >650px viewports).
pub fn wait_for_desktop_ready(page: &Page<'_>) -> Result<()> {
    terminal_frame(page)?;
    let width = page
        .evaluate("window.innerWidth")?
        .as_f64()
        .unwrap_or(1280.0);
    if width > 650.0 {
        files_frame(page)?;
    }
    Ok(())
}

/// Type and execute a command in the Terminal GUI app.
pub fn run_terminal(page: &Page<'_>, command: &str, wait: bool) -> Result<()> {
    let terminal = terminal_frame(page)?;
    let before = terminal
        .evaluate("Number(document.querySelector('#viewport')?.dataset.promptSeq || '0')")?
        .as_u64()
        .unwrap_or(0);
    let focus_deadline = std::time::Instant::now() + READY;
    loop {
        let _ = terminal.click_selector("#viewport");
        if terminal
            .evaluate("document.hasFocus() && document.activeElement?.id === 'term-input'")?
            .as_bool()
            .unwrap_or(false)
        {
            break;
        }
        if std::time::Instant::now() >= focus_deadline {
            return Err(CdpError::Timeout(
                "timed out focusing #term-input in Terminal".into(),
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
    terminal.evaluate("document.querySelector('#term-input').value = ''")?;
    if !command.is_empty() {
        page.insert_text(command)?;
    }
    page.press_key("Enter", "Enter", 13)?;
    if wait {
        terminal.wait_for(
            READY,
            POLL,
            &format!(
                "{TERMINAL_IDLE} && Number(document.querySelector('#viewport')?.dataset.promptSeq || '0') > {before}"
            ),
        )?;
    }
    Ok(())
}

/// Open a desktop application by `app_id` (e.g. `"terminal"`, `"files"`, `"settings"`, `"mounts"`, `"sysmon"`, `"present"`).
pub fn open_app(page: &Page<'_>, app_id: &str) -> Result<()> {
    let surface_sel = format!(r#".surface[data-app-id="{app_id}"]"#);
    let already_visible = page
        .evaluate(&format!(
            r#"Boolean(document.querySelector({})?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}}))"#,
            json!(surface_sel)
        ))?
        .as_bool()
        .unwrap_or(false);
    if already_visible {
        return Ok(());
    }
    let label = match app_id {
        "terminal" => "Terminal",
        "files" => "Files",
        "mounts" => "Mounts",
        "settings" => "Settings",
        "sysmon" => "System Monitor",
        "present" => "Present",
        "preview" => "Preview",
        "editor" => "Editor",
        "manual" => "Manual",
        other => other,
    };
    let dock_sel = format!(r#"nav.dock button.dock-item[aria-label="{label}"]"#);
    let in_dock = page
        .evaluate(&format!(
            r#"Boolean(document.querySelector({}))"#,
            json!(dock_sel)
        ))?
        .as_bool()
        .unwrap_or(false);
    if in_dock {
        page.click_selector(&dock_sel)?;
    } else {
        page.click_selector(r#"button.dock-launcher[aria-label="Applications"]"#)?;
        wait_visible(page, r#"[role="menu"][aria-label="Applications"]"#)?;
        let item_sel = format!(
            r#"[role="menu"][aria-label="Applications"] [role="menuitem"][aria-label="{label}"]"#
        );
        wait_visible(page, &item_sel)?;
        page.click_selector(&item_sel)?;
    }
    wait_visible(page, &surface_sel)
}

#[derive(Default, Clone, Debug)]
pub struct ExecOpts<'a> {
    pub cwd: Option<&'a str>,
    pub env: Option<&'a [(&'a str, &'a str)]>,
    pub sudo: bool,
    pub stdin: &'a str,
    pub tty: bool,
}

#[derive(Clone, Debug)]
pub struct ExecResult {
    pub status: i64,
    pub stdout: String,
    pub stderr: String,
    pub raw: Value,
}

pub fn exec_cmd(page: &Page<'_>, argv: &[&str], opts: ExecOpts<'_>) -> Result<ExecResult> {
    let env_json: Value = match opts.env {
        Some(pairs) => {
            let mut map = serde_json::Map::new();
            for (k, v) in pairs {
                map.insert((*k).to_owned(), json!(v));
            }
            Value::Object(map)
        }
        None => Value::Null,
    };
    let val = page.evaluate_async(&format!(
        r#"(async () => {{
            let out = '', stderr = '';
            const opts = {{
                sudo: {sudo},
                onOutput(fd, text) {{
                    if (fd === 2) stderr += text;
                    else if (fd === 1) out += text;
                }},
            }};
            if (!{tty} || {stdin}.length > 0) opts.stdin = {stdin};
            const cwd = {cwd};
            if (cwd !== null) opts.cwd = cwd;
            const env = {env};
            if (env !== null) opts.environment = env;
            if ({tty}) opts.tty = true;
            const result = await window.os.exec([{argv}], opts);
            return {{ ...result, stdout: result.stdout || out, stderr }};
        }})()"#,
        argv = json!(argv),
        stdin = json!(opts.stdin),
        sudo = opts.sudo,
        cwd = json!(opts.cwd),
        env = env_json,
        tty = opts.tty,
    ))?;
    let status = val["status"].as_i64().unwrap_or(-1);
    let stdout = val["stdout"].as_str().unwrap_or_default().to_owned();
    let stderr = val["stderr"].as_str().unwrap_or_default().to_owned();
    Ok(ExecResult {
        status,
        stdout,
        stderr,
        raw: val,
    })
}

pub fn exec_cmd_ok(page: &Page<'_>, argv: &[&str], opts: ExecOpts<'_>) -> Result<ExecResult> {
    let res = exec_cmd(page, argv, opts)?;
    if res.status != 0 {
        return Err(CdpError::Message(format!(
            "{argv:?} exited {}: stdout={:?} stderr={:?}",
            res.status, res.stdout, res.stderr
        )));
    }
    Ok(res)
}

pub fn exec_sh(page: &Page<'_>, script: &str, opts: ExecOpts<'_>) -> Result<ExecResult> {
    exec_cmd(page, &["/bin/sh", "-c", script], opts)
}

pub fn page_sys(page: &Page<'_>, calls: Value, sudo: bool) -> Result<Vec<Value>> {
    let body = json!({ "calls": calls, "sudo": sudo }).to_string();
    let results = page.evaluate_async(&format!(
        r#"(async () => {{
            const res = await fetch('/api/sys', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: {body},
            }});
            if (!res.ok) throw new Error('/api/sys: ' + res.status + ' ' + await res.text());
            return (await res.json()).results;
        }})()"#,
        body = json!(body)
    ))?;
    results
        .as_array()
        .cloned()
        .ok_or_else(|| CdpError::Message(format!("unexpected /api/sys response: {results}")))
}

pub fn page_call(page: &Page<'_>, call: Value, sudo: bool) -> Result<Value> {
    let results = page_sys(page, json!([call]), sudo)?;
    let first = results
        .into_iter()
        .next()
        .ok_or_else(|| CdpError::Message("empty /api/sys batch result".into()))?;
    if let Some(ok) = first.get("ok") {
        return Ok(ok.clone());
    }
    Err(CdpError::Message(format!("page_call failed: {first}")))
}

pub fn page_errno(page: &Page<'_>, call: Value, sudo: bool) -> Result<Option<String>> {
    let results = page_sys(page, json!([call]), sudo)?;
    let first = results
        .into_iter()
        .next()
        .ok_or_else(|| CdpError::Message("empty /api/sys batch result".into()))?;
    Ok(first
        .get("err")
        .and_then(|e| e["errno"].as_str())
        .map(str::to_owned))
}

pub fn page_put(
    page: &Page<'_>,
    path: &str,
    data: &[u8],
    mode: u32,
    overwrite: bool,
    sudo: bool,
) -> Result<Value> {
    let b64 = STANDARD.encode(data);
    let res = page.evaluate_async(&format!(
        r#"(async () => {{
            const bin = atob({b64});
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            const flags = 0o1 | 0o100 | ({overwrite} ? 0o1000 : 0o200);
            const openRes = await fetch('/api/sys', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify({{ calls: [{{ open: {{ path: {path}, flags, mode: {mode}, size: bytes.length }} }}], sudo: {sudo} }}),
            }});
            const [opened] = (await openRes.json()).results;
            if (opened.err) return {{ ok: false, errno: opened.err.errno, detail: opened.err.detail }};
            const {{ fd, remote_fd, fd_epoch, remote_fd_epoch, sysroot_id, claim_generation, chunk_size: chunk = 8 * 1024 * 1024 }} = opened.ok;
            const wireFd = remote_fd ?? fd;
            const wireEpoch = remote_fd_epoch ?? fd_epoch;
            const pwHeaders = {{ 'Content-Type': 'application/octet-stream' }};
            if (wireEpoch) pwHeaders['X-Fd-Epoch'] = wireEpoch;
            if (sysroot_id && claim_generation) {{
                pwHeaders['X-OS-Sysroot'] = String(sysroot_id);
                pwHeaders['X-OS-Sysroot-Generation'] = String(claim_generation);
            }}
            const closeHeaders = {{ 'Content-Type': 'application/json' }};
            if (fd_epoch) closeHeaders['X-Fd-Epoch'] = fd_epoch;
            for (let idx = 0; idx * chunk < bytes.length; idx++) {{
                const slice = bytes.subarray(idx * chunk, (idx + 1) * chunk);
                const pw = await fetch(`/api/pwrite?fd=${{wireFd}}&index=${{idx}}`, {{
                    method: 'PUT',
                    headers: pwHeaders,
                    body: slice,
                }});
                if (!pw.ok) {{
                    await fetch('/api/sys', {{
                        method: 'POST',
                        headers: closeHeaders,
                        body: JSON.stringify({{ calls: [{{ close: {{ fd }} }}], sudo: {sudo} }}),
                    }});
                    return {{ ok: false, status: pw.status, detail: await pw.text() }};
                }}
            }}
            const closeRes = await fetch('/api/sys', {{
                method: 'POST',
                headers: closeHeaders,
                body: JSON.stringify({{ calls: [{{ close: {{ fd }} }}], sudo: {sudo} }}),
            }});
            const [closed] = (await closeRes.json()).results;
            if (closed.err) return {{ ok: false, errno: closed.err.errno, detail: closed.err.detail }};
            return {{ ok: true, result: closed.ok }};
        }})()"#,
        b64 = json!(b64),
        path = json!(path),
        mode = mode,
        overwrite = overwrite,
        sudo = sudo,
    ))?;
    if res["ok"] == true {
        Ok(res["result"].clone())
    } else {
        Err(CdpError::Message(format!("page_put({path}) failed: {res}")))
    }
}

pub fn page_get_text(page: &Page<'_>, path: &str) -> Result<Option<String>> {
    let res = page.evaluate_async(&format!(
        r#"(async () => {{
            const r = await fetch('/api/file?path=' + encodeURIComponent({path}));
            if (!r.ok) return null;
            return await r.text();
        }})()"#,
        path = json!(path)
    ))?;
    Ok(res.as_str().map(str::to_owned))
}

pub fn page_get_bytes(page: &Page<'_>, path: &str) -> Result<Vec<u8>> {
    let res = page.evaluate_async(&format!(
        r#"(async () => {{
            const r = await fetch('/api/file?path=' + encodeURIComponent({path}));
            if (!r.ok) return {{ ok: false, status: r.status }};
            const bytes = new Uint8Array(await r.arrayBuffer());
            let bin = '';
            const step = 32768;
            for (let i = 0; i < bytes.length; i += step) {{
                bin += String.fromCharCode(...bytes.subarray(i, Math.min(i + step, bytes.length)));
            }}
            return {{ ok: true, b64: btoa(bin) }};
        }})()"#,
        path = json!(path)
    ))?;
    if res["ok"] != true {
        return Err(CdpError::Message(format!(
            "page_get_bytes({path}) failed: {res}"
        )));
    }
    let b64 = res["b64"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("page_get_bytes({path}) missing b64")))?;
    STANDARD
        .decode(b64)
        .map_err(|e| CdpError::Message(format!("page_get_bytes({path}) base64 decode: {e}")))
}

pub fn page_rmrf(page: &Page<'_>, path: &str, sudo: bool) -> Result<Option<String>> {
    let found = page_sys(page, json!([{"lstat": {"path": path}}]), sudo)?;
    let Some(first) = found.first() else {
        return Ok(None);
    };
    if let Some(err) = first.get("err") {
        let errno = err["errno"].as_str().unwrap_or_default();
        return Ok((errno != "ENOENT").then(|| errno.to_owned()));
    }
    let mode = first["ok"]["mode"].as_u64().unwrap_or(0);
    if (mode & 0o170000) != 0o040000 {
        return page_errno(page, json!({"unlink": {"path": path}}), sudo);
    }
    let listed = page_sys(page, json!([{"getdents": {"path": path}}]), sudo)?;
    if let Some(err) = listed.first().and_then(|v| v.get("err")) {
        return Ok(err["errno"].as_str().map(str::to_owned));
    }
    let mut failure = None;
    let base = path.trim_end_matches('/');
    if let Some(entries) = listed
        .first()
        .and_then(|v| v["ok"].as_array())
    {
        for entry in entries {
            if let Some(name) = entry["name"].as_str() {
                let child = format!("{base}/{name}");
                if failure.is_none() {
                    failure = page_rmrf(page, &child, sudo)?;
                }
            }
        }
    }
    if failure.is_some() {
        Ok(failure)
    } else {
        page_errno(page, json!({"rmdir": {"path": path}}), sudo)
    }
}

pub fn default_cloud_scope() -> Value {
    json!({
        "cloud_fs": true,
        "devices": ["archive", "media", "snd"],
        "containers": true,
        "relay": false,
        "volumes": false,
        "volume_ids": [],
        "volumes_ro": false,
    })
}

pub fn cloud_sign_in(
    page: &Page<'_>,
    username: &str,
    password: &str,
    scope: Option<Value>,
) -> Result<Value> {
    let scope = scope.unwrap_or_else(default_cloud_scope);
    page.evaluate_async(&format!(
        "window.os.cloudSignIn({}, {}, {})",
        json!(username),
        json!(password),
        scope
    ))
}

pub fn cloud_sign_out(page: &Page<'_>) -> Result<Value> {
    page.evaluate_async("window.os.cloudSignOut()")
}

pub fn cloud_status(page: &Page<'_>) -> Result<Value> {
    page.evaluate_async("window.os.cloudStatus()")
}

pub const ROOT_USER_ID: &str = "u-root-0000000000000000000000000000";

pub fn random_user_id() -> Result<String> {
    let rand = pqc_auth::UserSecretBundle::generate()
        .map_err(|e| CdpError::Message(format!("generate random user_id: {e}")))?;
    let mut out = String::with_capacity(34);
    out.push_str("u-");
    for byte in &rand.ml_dsa_87_seed[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Check whether an HTTP(S) base URL targets loopback local dev (`127.0.0.1`, `localhost`, or `[::1]`).
pub fn is_loopback_base_url(base_url: &str) -> bool {
    let Some(rest) = base_url
        .strip_prefix("http://")
        .or_else(|| base_url.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if let Some(ipv6_rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = ipv6_rest.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        return host.eq_ignore_ascii_case("::1");
    }
    let host = authority.split(':').next().unwrap_or("");
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1"
}

fn write_secret_file_exclusive(path: &Path, secret: &str) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    file.write_all(secret.trim().as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn persist_loopback_recovery_key(dir: &Path, recovery_key: &str) -> Result<PathBuf> {
    let primary = dir.join(".local-recovery-key");
    match write_secret_file_exclusive(&primary, recovery_key) {
        Ok(()) => return Ok(primary),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(CdpError::Message(format!(
                "failed to durably write root recovery key {}: {e}",
                primary.display()
            )));
        }
    }
    let fallback = dir.join(format!(".local-recovery-key.{}", unique_suffix()));
    write_secret_file_exclusive(&fallback, recovery_key).map_err(|e| {
        CdpError::Message(format!(
            "failed to durably write root recovery key {}: {e}",
            fallback.display()
        ))
    })?;
    Ok(fallback)
}

fn attach_enrollment_recovery_salt(payload: &mut Value, enrolled: &pqc_auth::EnrollmentOutput) {
    if let Ok(enrolled_json) = serde_json::to_value(enrolled)
        && let Some(salt) = enrolled_json
            .get("recovery_salt_b64")
            .and_then(Value::as_str)
        && !salt.is_empty()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("recovery_salt_b64".into(), Value::String(salt.to_owned()));
    }
}

pub fn api_bootstrap_root_in_dir(
    client: &mut HttpClient,
    bootstrap_secret: &str,
    root_password: &str,
    repo_root: Option<&Path>,
) -> Result<HttpResponse> {
    if bootstrap_secret.is_empty() || root_password.is_empty() {
        return Err(CdpError::Message(
            "api_bootstrap_root requires non-empty bootstrap_secret and root_password".into(),
        ));
    }
    if bootstrap_secret == root_password {
        return Err(CdpError::Message(
            "Codex B2: root_password must differ from deployment bootstrap_secret".into(),
        ));
    }
    let origin = client.origin();
    let loopback = is_loopback_base_url(&origin);
    let explicit_recovery_out = std::env::var("OS_E2E_RECOVERY_OUT")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    // Codex New High 2: NEVER silently discard the one-time root recovery key when bootstrapping
    // an unbootstrapped persistent/remote store!
    if !loopback && explicit_recovery_out.is_none() {
        let already_bootstrapped = client
            .get("/api/cloud-auth/status", &[])
            .ok()
            .filter(|r| r.ok())
            .and_then(|r| r.json().ok())
            .and_then(|v| v["root_bootstrapped"].as_bool());
        if already_bootstrapped != Some(true) {
            return Err(CdpError::Message(format!(
                "refusing to bootstrap unbootstrapped non-loopback target '{origin}' without durable recovery key storage; bootstrap root manually or set OS_E2E_RECOVERY_OUT=<path>"
            )));
        }
    }

    let enrolled = pqc_auth::generate_enrollment(ROOT_USER_ID, root_password)
        .map_err(|e| CdpError::Message(format!("pqc_auth root enrollment failed: {e}")))?;

    // Write & fsync the generated recovery key (`0o600 O_EXCL`) BEFORE sending POST /bootstrap-root!
    let written_recovery_path: Option<PathBuf> = if let Some(out_path) = explicit_recovery_out {
        let p = PathBuf::from(out_path);
        write_secret_file_exclusive(&p, &enrolled.recovery_key_display).map_err(|e| {
            CdpError::Message(format!(
                "failed to durably write root recovery key to {}: {e}",
                p.display()
            ))
        })?;
        Some(p)
    } else if loopback {
        let dir = if repo_root.is_some_and(is_workspace_root)
            && let Ok(dev) = crate::paths::dev_dir()
        {
            let _ = fs::create_dir_all(&dev);
            dev
        } else {
            repo_root
                .map(Path::to_path_buf)
                .or_else(|| std::env::current_dir().ok())
                .ok_or_else(|| {
                    CdpError::Message(
                        "could not determine directory to persist .local-recovery-key".into(),
                    )
                })?
        };
        Some(persist_loopback_recovery_key(&dir, &enrolled.recovery_key_display)?)
    } else {
        None
    };

    let mut payload = json!({
        "bootstrap_secret": bootstrap_secret,
        "user_id": ROOT_USER_ID,
        "kdf": enrolled.kdf_params,
        "auth_pk_b64": enrolled.auth_pk_b64,
        "recovery_pk_b64": enrolled.recovery_pk_b64,
        "ml_kem_1024_pk_b64": enrolled.ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": enrolled.ml_dsa_87_pk_b64,
        "pw_wrapped_keys": enrolled.pw_wrapped_keys,
        "recovery_wrapped_keys": enrolled.recovery_wrapped_keys,
    });
    attach_enrollment_recovery_salt(&mut payload, &enrolled);

    let resp = client.post_json(
        "/api/cloud-auth/bootstrap-root",
        &[("Origin", &origin)],
        &payload,
    )?;
    // ONLY remove the pre-fsynced recovery key if the server explicitly returned a 4xx rejection
    // proving root was NOT bootstrapped (e.g., 409 already bootstrapped or 401 bad secret).
    if (400..500).contains(&resp.status())
        && let Some(ref p) = written_recovery_path
    {
        let _ = fs::remove_file(p);
    }
    Ok(resp)
}

pub fn api_bootstrap_root(
    client: &mut HttpClient,
    bootstrap_secret: &str,
    root_password: &str,
) -> Result<HttpResponse> {
    api_bootstrap_root_in_dir(client, bootstrap_secret, root_password, None)
}

pub fn api_register_user_with_enrollment(
    client: &mut HttpClient,
    username: &str,
    password: &str,
    create_home: bool,
) -> Result<(HttpResponse, pqc_auth::EnrollmentOutput)> {
    let origin = client.origin();
    let user_id = random_user_id()?;
    let enrolled = pqc_auth::generate_enrollment(&user_id, password)
        .map_err(|e| CdpError::Message(format!("pqc_auth enrollment failed: {e}")))?;
    let mut payload = json!({
        "username": username,
        "user_id": user_id,
        "kdf": enrolled.kdf_params,
        "auth_pk_b64": enrolled.auth_pk_b64,
        "recovery_pk_b64": enrolled.recovery_pk_b64,
        "ml_kem_1024_pk_b64": enrolled.ml_kem_1024_pk_b64,
        "ml_dsa_87_pk_b64": enrolled.ml_dsa_87_pk_b64,
        "pw_wrapped_keys": enrolled.pw_wrapped_keys,
        "recovery_wrapped_keys": enrolled.recovery_wrapped_keys,
        "create_home": create_home,
    });
    attach_enrollment_recovery_salt(&mut payload, &enrolled);
    let resp = client.post_json("/api/cloud-auth/register", &[("Origin", &origin)], &payload)?;
    Ok((resp, enrolled))
}

pub fn api_register_user(
    client: &mut HttpClient,
    username: &str,
    password: &str,
    create_home: bool,
) -> Result<HttpResponse> {
    Ok(api_register_user_with_enrollment(client, username, password, create_home)?.0)
}

pub fn api_login_with_opts(
    client: &mut HttpClient,
    username: &str,
    password: &str,
    sudo: bool,
    switch: bool,
) -> Result<HttpResponse> {
    let origin = client.origin();
    let challenge_body = if sudo {
        json!({
            "username": username,
            "purpose": "reauth",
            "action": "sudo",
        })
    } else {
        json!({
            "username": username,
            "purpose": "login",
        })
    };
    let challenge_resp = client.post_json(
        "/api/cloud-auth/challenge",
        &[("Origin", &origin)],
        &challenge_body,
    )?;
    if !challenge_resp.ok() {
        return Ok(challenge_resp);
    }
    let ch: Value = challenge_resp.json()?;
    let user_id = ch["user_id"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("challenge missing user_id: {ch}")))?;
    let challenge_id = ch["challenge_id"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("challenge missing challenge_id: {ch}")))?;
    let nonce_b64 = ch["nonce_b64"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("challenge missing nonce_b64: {ch}")))?;
    let kdf: pqc_auth::KdfParams = serde_json::from_value(ch["kdf"].clone())
        .map_err(|e| CdpError::Message(format!("challenge invalid kdf: {e} ({ch})")))?;
    let nonce = URL_SAFE_NO_PAD
        .decode(nonce_b64)
        .map_err(|e| CdpError::Message(format!("challenge invalid nonce_b64: {e}")))?;

    let keys = pqc_auth::derive_password_keys(password, user_id, &kdf)
        .map_err(|e| CdpError::Message(format!("pqc_auth derive_password_keys failed: {e}")))?;
    let sig = if sudo {
        let empty_sha384: [u8; 48] = Sha384::digest(b"").into();
        pqc_auth::sign_reauth_challenge(
            &keys.auth_sign_seed,
            &origin,
            user_id,
            "sudo",
            challenge_id,
            &nonce,
            &empty_sha384,
        )
        .map_err(|e| CdpError::Message(format!("pqc_auth sign_reauth_challenge failed: {e}")))?
    } else {
        pqc_auth::sign_login_challenge(
            &keys.auth_sign_seed,
            &origin,
            user_id,
            challenge_id,
            &nonce,
        )
        .map_err(|e| CdpError::Message(format!("pqc_auth sign_login_challenge failed: {e}")))?
    };

    let mut payload = json!({
        "username": username,
        "challenge_id": challenge_id,
        "signature_b64": URL_SAFE_NO_PAD.encode(&sig),
    });
    if sudo {
        payload["sudo"] = json!(true);
    }
    if switch {
        payload["switch"] = json!(true);
    }
    client.post_json("/api/cloud-auth/login", &[("Origin", &origin)], &payload)
}

pub fn api_login(
    client: &mut HttpClient,
    username: &str,
    password: &str,
) -> Result<HttpResponse> {
    api_login_with_opts(client, username, password, false, false)
}

pub fn api_login_root_in_dir(
    client: &mut HttpClient,
    bootstrap_secret: &str,
    root_password: &str,
    repo_root: Option<&Path>,
) -> Result<HttpResponse> {
    if let Ok(status_resp) = client.get("/api/cloud-auth/status", &[])
        && status_resp.ok()
        && let Ok(status_json) = status_resp.json()
        && status_json["root_bootstrapped"].as_bool() == Some(false)
    {
        let boot_resp =
            api_bootstrap_root_in_dir(client, bootstrap_secret, root_password, repo_root)?;
        if boot_resp.status() != 409 {
            return Ok(boot_resp);
        }
    }
    api_login(client, "root", root_password)
}

pub fn api_login_root(
    client: &mut HttpClient,
    bootstrap_secret: &str,
    root_password: &str,
) -> Result<HttpResponse> {
    api_login_root_in_dir(client, bootstrap_secret, root_password, None)
}

/// Phase 2 (`#133`): self step-up PQC reauthentication (`POST /api/cloud-auth/sudo`).
/// Sets the authenticated caller's own `sessions.sudo_until` (never escalates to `uid == 0`).
pub fn api_pqc_sudo(
    client: &mut HttpClient,
    username: &str,
    password: &str,
) -> Result<HttpResponse> {
    let origin = client.origin();
    let ch_resp = client.post_json(
        "/api/cloud-auth/challenge",
        &[("Origin", &origin)],
        &json!({
            "username": username,
            "purpose": "reauth",
            "action": "sudo",
        }),
    )?;
    if !ch_resp.ok() {
        return Ok(ch_resp);
    }
    let ch: Value = ch_resp.json()?;
    let user_id = ch["user_id"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("sudo challenge missing user_id: {ch}")))?;
    let challenge_id = ch["challenge_id"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("sudo challenge missing challenge_id: {ch}")))?;
    let nonce_b64 = ch["nonce_b64"]
        .as_str()
        .ok_or_else(|| CdpError::Message(format!("sudo challenge missing nonce_b64: {ch}")))?;
    let kdf: pqc_auth::KdfParams = serde_json::from_value(ch["kdf"].clone())
        .map_err(|e| CdpError::Message(format!("sudo challenge invalid kdf: {e} ({ch})")))?;
    let nonce = URL_SAFE_NO_PAD
        .decode(nonce_b64)
        .map_err(|e| CdpError::Message(format!("sudo challenge invalid nonce_b64: {e}")))?;
    let keys = pqc_auth::derive_password_keys(password, user_id, &kdf)
        .map_err(|e| CdpError::Message(format!("pqc_auth derive_password_keys failed: {e}")))?;
    let empty_sha384: [u8; 48] = Sha384::digest(b"").into();
    let sig = pqc_auth::sign_reauth_challenge(
        &keys.auth_sign_seed,
        &origin,
        user_id,
        "sudo",
        challenge_id,
        &nonce,
        &empty_sha384,
    )
    .map_err(|e| CdpError::Message(format!("pqc_auth sign_reauth_challenge failed: {e}")))?;
    client.post_json(
        "/api/cloud-auth/sudo",
        &[("Origin", &origin)],
        &json!({
            "challenge_id": challenge_id,
            "signature_b64": URL_SAFE_NO_PAD.encode(&sig),
        }),
    )
}

/// Phase 2 (`#133`) explicit named `cloudfs` RWX Filestore/NFS claim metadata.
#[derive(Clone, Debug)]
pub struct NamedCloudfsClaim {
    pub org_slug: String,
    pub ns_slug: String,
    pub slug: String,
    pub sysroot_id: String,
    pub generation: u64,
}

impl NamedCloudfsClaim {
    pub fn gen_string(&self) -> String {
        self.generation.to_string()
    }
}

/// Return the signed-in caller's personal workspace slug (`personal-<uid>`).
pub fn api_personal_org_slug(client: &mut HttpClient) -> Result<String> {
    let resp = client.get("/api/cloud/context", &[])?;
    if !resp.ok() {
        return Err(CdpError::Message(format!(
            "GET /api/cloud/context failed HTTP {}: {}",
            resp.status(),
            resp.text()
        )));
    }
    let body: Value = resp.json()?;
    if let Some(slug) = body["orgs"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|o| o["is_personal"] == true || o["slug"].as_str().is_some_and(|s| s.starts_with("personal-")))
        .and_then(|o| o["slug"].as_str())
    {
        return Ok(slug.to_owned());
    }
    if let Some(org_id) = body["personal_org_id"]
        .as_str()
        .or_else(|| body["org_id"].as_str())
        .and_then(|s| s.strip_prefix("org:"))
    {
        return Ok(org_id.to_owned());
    }
    Err(CdpError::Message(format!(
        "personal workspace missing from /api/cloud/context: {body}"
    )))
}

/// Create an explicit named `cloudfs` claim inside `(org_slug, ns_slug)`.
pub fn api_create_cloudfs_claim(
    client: &mut HttpClient,
    org_slug: &str,
    ns_slug: &str,
    slug: &str,
) -> Result<NamedCloudfsClaim> {
    let origin = client.origin();
    let resp = client.post_json(
        &format!("/api/cloud/orgs/{org_slug}/namespaces/{ns_slug}/sysroots"),
        &[("Origin", &origin)],
        &json!({ "slug": slug, "backing": "cloudfs" }),
    )?;
    if !resp.ok() {
        return Err(CdpError::Message(format!(
            "create cloudfs claim {org_slug}/{ns_slug}/{slug} failed HTTP {}: {}",
            resp.status(),
            resp.text()
        )));
    }
    let body: Value = resp.json()?;
    let sr = &body["sysroot"];
    let sysroot_id = sr["id"]
        .as_str()
        .unwrap_or(&format!("sr:{org_slug}:{ns_slug}:{slug}"))
        .to_owned();
    let generation = sr["claim_generation"].as_u64().unwrap_or(1).max(1);
    Ok(NamedCloudfsClaim {
        org_slug: org_slug.to_owned(),
        ns_slug: ns_slug.to_owned(),
        slug: slug.to_owned(),
        sysroot_id,
        generation,
    })
}

/// Create an explicit named `cloudfs` claim in the caller's personal workspace (`personal-<uid>/default`).
pub fn api_create_personal_cloudfs_claim(
    client: &mut HttpClient,
    slug: &str,
) -> Result<NamedCloudfsClaim> {
    let org_slug = api_personal_org_slug(client)?;
    api_create_cloudfs_claim(client, &org_slug, "default", slug)
}

/// Delete a named `cloudfs` claim (retiring its monotonic `generation` row).
pub fn api_delete_cloudfs_claim(client: &mut HttpClient, claim: &NamedCloudfsClaim) -> Result<()> {
    let origin = client.origin();
    let resp = client.request(
        "DELETE",
        &format!(
            "/api/cloud/orgs/{}/namespaces/{}/sysroots/{}",
            claim.org_slug, claim.ns_slug, claim.slug
        ),
        &[("Origin", &origin)],
        None,
    )?;
    if !resp.ok() && resp.status() != 404 {
        return Err(CdpError::Message(format!(
            "delete cloudfs claim {} failed HTTP {}: {}",
            claim.sysroot_id,
            resp.status(),
            resp.text()
        )));
    }
    Ok(())
}

/// Attach an explicit named `cloudfs` claim via `sudo sysrootctl attach` (`/dev/cloud-ctl` is `0600 root:root`).
pub fn attach_cloudfs_claim(
    page: &Page<'_>,
    claim: &NamedCloudfsClaim,
    mountpoint: Option<&str>,
) -> Result<String> {
    let gen_str = claim.gen_string();
    let mut argv = vec![
        "sysrootctl",
        "attach",
        claim.org_slug.as_str(),
        claim.ns_slug.as_str(),
        claim.slug.as_str(),
        "--generation",
        gen_str.as_str(),
        "--json",
    ];
    if let Some(mp) = mountpoint {
        argv.push("--mountpoint");
        argv.push(mp);
    }
    let out = exec_cmd_ok(
        page,
        &argv,
        ExecOpts {
            sudo: true,
            ..ExecOpts::default()
        },
    )?;
    let parsed: Value = serde_json::from_str(&out.stdout).map_err(|e| {
        CdpError::Message(format!("parse sysrootctl attach json: {e} ({})", out.stdout))
    })?;
    Ok(parsed["mountpoint"]
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| {
            mountpoint.map(str::to_owned).unwrap_or_else(|| {
                format!(
                    "/mnt/sysroots/{}/{}/{}",
                    claim.org_slug, claim.ns_slug, claim.slug
                )
            })
        }))
}

fn claim_rand_hex_32() -> Result<String> {
    let b = pqc_auth::UserSecretBundle::generate()
        .map_err(|e| CdpError::Message(format!("csprng failed: {e}")))?;
    let mut out = String::with_capacity(64);
    for byte in &b.ml_dsa_87_seed {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

/// Execute `/api/fs` operations against a named `cloudfs` secondary DO using a disposable
/// `ServiceAuth v2` instance/credential for the currently signed-in `HttpClient`.
pub fn with_cloudfs_claim_session<T>(
    client: &mut HttpClient,
    claim: &NamedCloudfsClaim,
    f: impl FnOnce(&mut HttpClient, &str, &str, &Value, &Value) -> Result<T>,
) -> Result<T> {
    let origin = client.origin();
    let inst_id = format!("inst-claim-{}", unique_suffix());
    let proof = claim_rand_hex_32()?;
    let att = client.post_json(
        "/api/service-auth",
        &[("Origin", &origin)],
        &json!({
            "attach_instance": {
                "instance": { "instance": inst_id, "host": "e2e-claim-helper" },
                "host_proof": proof,
            }
        }),
    )?;
    if !att.ok() {
        return Err(CdpError::Message(format!(
            "attach_instance failed HTTP {}: {}",
            att.status(),
            att.text()
        )));
    }
    let mint = client.post_json(
        "/api/service-auth",
        &[("Origin", &origin)],
        &json!({
            "mint_service_cred": {
                "instance_id": inst_id,
                "host_proof": proof,
                "scope": { "cloud_fs": true, "devices": [], "containers": false, "relay": false },
                "cloud_access": true,
                "umask": 0o022,
            }
        }),
    )?;
    if !mint.ok() {
        let _ = client.post_json(
            "/api/service-auth",
            &[("Origin", &origin)],
            &json!({ "detach_instance": { "instance_id": inst_id, "host_proof": proof } }),
        );
        return Err(CdpError::Message(format!(
            "mint_service_cred failed HTTP {}: {}",
            mint.status(),
            mint.text()
        )));
    }
    let token = mint.json()?["cred"]["token"]
        .as_str()
        .ok_or_else(|| CdpError::Message("mint_service_cred missing token".into()))?
        .to_owned();
    let gen_str = claim.gen_string();
    let conn = client.post_json(
        "/api/fs",
        &[
            ("Origin", &origin),
            ("X-OS-Instance", &inst_id),
            ("X-OS-Sysroot", &claim.sysroot_id),
            ("X-OS-Sysroot-Generation", &gen_str),
        ],
        &json!({ "version": 2, "credential": token, "session": Value::Null, "call": "connect" }),
    )?;
    let res = if !conn.ok() {
        Err(CdpError::Message(format!(
            "/api/fs connect on {}@gen={} failed HTTP {}: {}",
            claim.sysroot_id,
            claim.generation,
            conn.status(),
            conn.text()
        )))
    } else {
        let cbody: Value = conn.json()?;
        let session = cbody["session"].clone();
        let root = cbody["root"].clone();
        let out = f(client, &inst_id, &token, &session, &root);
        let _ = client.post_json(
            "/api/fs",
            &[
                ("Origin", &origin),
                ("X-OS-Instance", &inst_id),
                ("X-OS-Sysroot", &claim.sysroot_id),
                ("X-OS-Sysroot-Generation", &gen_str),
            ],
            &json!({ "version": 2, "credential": token, "session": session, "call": "disconnect" }),
        );
        out
    };
    let _ = client.post_json(
        "/api/service-auth",
        &[("Origin", &origin)],
        &json!({ "detach_instance": { "instance_id": inst_id, "host_proof": proof } }),
    );
    res
}

/// Create parent directories recursively and write a file inside a named `cloudfs` secondary DO.
pub fn api_cloudfs_put(
    client: &mut HttpClient,
    claim: &NamedCloudfsClaim,
    path: &str,
    data: &[u8],
    mode: u32,
) -> Result<()> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(CdpError::Message("api_cloudfs_put: empty path".into()));
    }
    let origin = client.origin();
    let gen_str = claim.gen_string();
    with_cloudfs_claim_session(client, claim, |c, inst_id, token, session, root| {
        let rpc = |c: &mut HttpClient, call: Value| -> Result<Value> {
            let r = c.post_json(
                "/api/fs",
                &[
                    ("Origin", &origin),
                    ("X-OS-Instance", inst_id),
                    ("X-OS-Sysroot", &claim.sysroot_id),
                    ("X-OS-Sysroot-Generation", &gen_str),
                ],
                &json!({ "version": 2, "credential": token, "session": session, "call": call }),
            )?;
            let v: Value = r.json().unwrap_or(Value::Null);
            if !r.ok() {
                return Err(CdpError::Message(format!(
                    "/api/fs failed HTTP {}: {v}",
                    r.status()
                )));
            }
            Ok(v)
        };
        let mut dir = root.clone();
        for &seg in &parts[..parts.len() - 1] {
            let looked = c.post_json(
                "/api/fs",
                &[
                    ("Origin", &origin),
                    ("X-OS-Instance", inst_id),
                    ("X-OS-Sysroot", &claim.sysroot_id),
                    ("X-OS-Sysroot-Generation", &gen_str),
                ],
                &json!({
                    "version": 2, "credential": token, "session": session,
                    "call": { "lookup": { "dir": dir, "name": seg } }
                }),
            )?;
            let lv: Value = looked.json().unwrap_or(Value::Null);
            if looked.ok() && lv.get("handle").is_some() {
                dir = lv["handle"].clone();
            } else {
                let mk = rpc(
                    c,
                    json!({ "mkdir": { "dir": dir, "name": seg, "mode": 0o755, "umask": 0 } }),
                )?;
                dir = mk["handle"].clone();
            }
        }
        let leaf = parts[parts.len() - 1];
        let created = rpc(
            c,
            json!({
                "create": {
                    "ticket": format!("put-{}", unique_suffix()),
                    "dir": dir,
                    "name": leaf,
                    "mode": mode,
                    "umask": 0,
                    "options": {
                        "read": false, "write": true, "append": false,
                        "append_implies_write": false, "truncate": true,
                        "create": true, "create_new": false, "exec": false, "path": false,
                    }
                }
            }),
        )?;
        let open_ref = created[1].clone();
        if !data.is_empty() {
            let hdr = json!({
                "version": 2,
                "credential": token,
                "pid": 1,
                "session": session,
                "open": open_ref,
                "operation": { "write": { "at": { "offset": 0 }, "length": data.len() } },
            })
            .to_string();
            let wr = c.post_bytes(
                "/api/fs/data",
                &[
                    ("Origin", &origin),
                    ("X-OS-Instance", inst_id),
                    ("X-OS-Sysroot", &claim.sysroot_id),
                    ("X-OS-Sysroot-Generation", &gen_str),
                    ("X-OS-Filesystem", &hdr),
                ],
                data,
            )?;
            if !wr.ok() {
                let _ = rpc(c, json!({ "release": { "open": open_ref } }));
                return Err(CdpError::Message(format!(
                    "/api/fs/data write failed HTTP {}: {}",
                    wr.status(),
                    wr.text()
                )));
            }
        }
        let _ = rpc(c, json!({ "release": { "open": open_ref } }))?;
        Ok(())
    })
}

/// Create a directory path recursively inside a named `cloudfs` secondary DO.
pub fn api_cloudfs_mkdirp(
    client: &mut HttpClient,
    claim: &NamedCloudfsClaim,
    path: &str,
    mode: u32,
) -> Result<()> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(());
    }
    let origin = client.origin();
    let gen_str = claim.gen_string();
    with_cloudfs_claim_session(client, claim, |c, inst_id, token, session, root| {
        let mut dir = root.clone();
        for &seg in &parts {
            let looked = c.post_json(
                "/api/fs",
                &[
                    ("Origin", &origin),
                    ("X-OS-Instance", inst_id),
                    ("X-OS-Sysroot", &claim.sysroot_id),
                    ("X-OS-Sysroot-Generation", &gen_str),
                ],
                &json!({
                    "version": 2, "credential": token, "session": session,
                    "call": { "lookup": { "dir": dir, "name": seg } }
                }),
            )?;
            let lv: Value = looked.json().unwrap_or(Value::Null);
            if looked.ok() && lv.get("handle").is_some() {
                dir = lv["handle"].clone();
            } else {
                let mk = c.post_json(
                    "/api/fs",
                    &[
                        ("Origin", &origin),
                        ("X-OS-Instance", inst_id),
                        ("X-OS-Sysroot", &claim.sysroot_id),
                        ("X-OS-Sysroot-Generation", &gen_str),
                    ],
                    &json!({
                        "version": 2, "credential": token, "session": session,
                        "call": { "mkdir": { "dir": dir, "name": seg, "mode": mode, "umask": 0 } }
                    }),
                )?;
                if !mk.ok() {
                    return Err(CdpError::Message(format!(
                        "/api/fs mkdir {seg} failed HTTP {}: {}",
                        mk.status(),
                        mk.text()
                    )));
                }
                dir = mk.json()?["handle"].clone();
            }
        }
        Ok(())
    })
}

/// Perform PQC challenge-response login inside a browser page (`/` or `/login`)
/// using `window.os.pqcCloudLogin` or `window.osGreeter.pqcCloudLogin` (auto-bootstrapping
/// root if needed; never posts raw passwords to `/api/cloud-auth/login`).
pub fn browser_cloud_login(page: &Page<'_>, username: &str, password: &str) -> Result<Value> {
    page.wait_for(
        READY,
        POLL,
        "Boolean(window.os?.pqcCloudLogin || window.osGreeter?.pqcCloudLogin)",
    )?;
    let ip = format!("e2e-browser-{}", unique_suffix());
    page.evaluate_async(&format!(
        r#"(async () => {{
            const fn = window.os?.pqcCloudLogin || window.osGreeter?.pqcCloudLogin;
            if (typeof fn !== 'function') {{
                throw new Error('pqcCloudLogin helper unavailable on page');
            }}
            const res = await fn({username}, {password}, {{
                headers: {{ 'CF-Connecting-IP': {ip} }},
            }});
            return {{
                ok: true,
                user_id: res?.user_id ?? null,
                username: res?.username ?? res?.cloud_user ?? {username},
                bootstrapped: Boolean(res?.bootstrapped),
            }};
        }})()"#,
        username = json!(username),
        password = json!(password),
        ip = json!(ip),
    ))
}

pub fn unique_suffix() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let pid = std::process::id();
    format!("{:04x}{:02x}{:02x}", nanos & 0xFFFF, pid & 0xFF, seq & 0xFF)
}

fn candidate_repo_roots(repo_root: &Path) -> Vec<PathBuf> {
    let mut roots = vec![repo_root.to_path_buf()];
    let dot_git = repo_root.join(".git");
    if let Ok(text) = fs::read_to_string(&dot_git)
        && let Some(gitdir) = text.trim().strip_prefix("gitdir:")
    {
        let gitdir = PathBuf::from(gitdir.trim());
        let resolved = if gitdir.is_absolute() {
            gitdir
        } else {
            repo_root.join(gitdir)
        };
        if let Some(common_git) = resolved.parent().and_then(|p| p.parent())
            && let Some(main_root) = common_git.parent()
            && main_root != repo_root
        {
            roots.push(main_root.to_path_buf());
        }
    }
    roots
}

fn is_workspace_root(repo_root: &Path) -> bool {
    let ws = crate::paths::workspace_root();
    repo_root == ws
        || fs::canonicalize(repo_root)
            .ok()
            .zip(fs::canonicalize(ws).ok())
            .is_some_and(|(a, b)| a == b)
}

fn candidate_dev_vars_paths(repo_root: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if is_workspace_root(repo_root)
        && let Ok(dev) = crate::paths::dev_dir()
    {
        paths.push(dev.join(".dev.vars"));
    }
    for root in candidate_repo_roots(repo_root) {
        paths.push(root.join(".dev.vars"));
    }
    paths
}

fn candidate_local_password_paths(repo_root: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if is_workspace_root(repo_root)
        && let Ok(dev) = crate::paths::dev_dir()
    {
        paths.push(dev.join("local-password"));
    }
    for root in candidate_repo_roots(repo_root) {
        paths.push(root.join(".local-password"));
    }
    paths
}

/// Resolve the one-time deployment bootstrap secret (`ADMIN_PASSWORD` in `.dev.vars` or env).
pub fn bootstrap_secret(repo_root: &Path) -> Result<String> {
    for key in [
        "OS_TEST_BOOTSTRAP_SECRET",
        "BOOTSTRAP_SECRET",
        "OS_TEST_ADMIN_PASSWORD",
    ] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            return Ok(val.trim().to_owned());
        }
    }
    for dev_vars in candidate_dev_vars_paths(repo_root) {
        if let Ok(text) = fs::read_to_string(&dev_vars) {
            for line in text.lines() {
                if let Some(val) = line.strip_prefix("ADMIN_PASSWORD=") {
                    let val = val.trim();
                    if !val.is_empty() {
                        return Ok(val.to_owned());
                    }
                }
            }
        }
    }
    Err(CdpError::Message(
        "could not determine deployment bootstrap secret from OS_TEST_BOOTSTRAP_SECRET, BOOTSTRAP_SECRET, OS_TEST_ADMIN_PASSWORD, or <TARGET_DIR>/os/dev/.dev.vars".into(),
    ))
}

static LOCAL_PASSWORD_INIT_LOCK: Mutex<()> = Mutex::new(());

/// Generate a cryptographically random 256-bit CSPRNG root passphrase for fresh local dev
/// stores (Codex B2: NEVER deterministically derived from `bootstrap_secret`).
pub fn generate_random_root_password() -> Result<String> {
    let mut bytes = [0u8; 32];
    #[cfg(unix)]
    {
        use std::io::Read as _;
        let mut f = fs::File::open("/dev/urandom").map_err(|e| {
            CdpError::Message(format!(
                "failed to open /dev/urandom for E2E root password: {e}"
            ))
        })?;
        f.read_exact(&mut bytes).map_err(|e| {
            CdpError::Message(format!(
                "failed to read CSPRNG bytes for E2E root password: {e}"
            ))
        })?;
    }
    #[cfg(not(unix))]
    {
        return Err(CdpError::Message(
            "OS_E2E_ROOT_PASSWORD, ROOT_PASSWORD, or .local-password is required on non-Unix hosts"
                .into(),
        ));
    }
    Ok(format!("pqc-e2e-{}", URL_SAFE_NO_PAD.encode(bytes)))
}

fn read_configured_root_password(
    repo_root: &Path,
    bs: Option<&str>,
) -> Result<Option<String>> {
    for key in [
        "OS_E2E_ROOT_PASSWORD",
        "OS_TEST_ROOT_PASSWORD",
        "ROOT_PASSWORD",
        "OS_PASSWORD",
    ] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                if bs == Some(trimmed) {
                    return Err(CdpError::Message(format!(
                        "Codex B2: {key} MUST differ from deployment bootstrap secret (ADMIN_PASSWORD)"
                    )));
                }
                return Ok(Some(trimmed.to_owned()));
            }
        }
    }
    for local_pw in candidate_local_password_paths(repo_root) {
        if let Ok(text) = fs::read_to_string(&local_pw) {
            let val = text.trim();
            if !val.is_empty() {
                if bs == Some(val) {
                    return Err(CdpError::Message(format!(
                        "Codex B2: {} MUST differ from deployment bootstrap secret (ADMIN_PASSWORD)",
                        local_pw.display()
                    )));
                }
                return Ok(Some(val.to_owned()));
            }
        }
    }
    Ok(None)
}

/// Resolve the independent root passphrase for a given E2E target URL (Codex B2 + New High 2).
///
/// Order:
/// 1. Explicit env (`OS_E2E_ROOT_PASSWORD`, `OS_TEST_ROOT_PASSWORD`, `ROOT_PASSWORD`, `OS_PASSWORD`) —
///    REJECTED if equal to `bootstrap_secret`.
/// 2. `.local-password` in the repo/main worktree root — REJECTED if equal to `bootstrap_secret`.
/// 3. If no configured root passphrase exists:
///    - For non-loopback / remote `--url`: FAIL LOUDLY instead of generating ephemeral credentials
///      that would lock out a persistent store!
///    - For loopback local dev (`127.0.0.1` / `localhost` / `[::1]`): generate a 256-bit CSPRNG
///      root passphrase AND durably write & fsync it to `.local-password` (`0o600 O_EXCL`) BEFORE
///      any bootstrap request is sent!
pub fn root_password_for_url(repo_root: &Path, base_url: &str) -> Result<String> {
    let bs = bootstrap_secret(repo_root).ok();
    if let Some(configured) = read_configured_root_password(repo_root, bs.as_deref())? {
        return Ok(configured);
    }
    if !is_loopback_base_url(base_url) {
        return Err(CdpError::Message(format!(
            "refusing to auto-generate a root passphrase for non-loopback target '{base_url}'; configure an independent root passphrase via OS_E2E_ROOT_PASSWORD, OS_TEST_ROOT_PASSWORD, ROOT_PASSWORD, OS_PASSWORD, or .local-password (distinct from ADMIN_PASSWORD)"
        )));
    }
    let _guard = LOCAL_PASSWORD_INIT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(configured) = read_configured_root_password(repo_root, bs.as_deref())? {
        return Ok(configured);
    }
    let generated = generate_random_root_password()?;
    if bs.as_deref() == Some(generated.as_str()) {
        return Err(CdpError::Message(
            "Codex B2: generated root password collided with bootstrap_secret".into(),
        ));
    }
    let local_pw_path = if is_workspace_root(repo_root)
        && let Ok(dev) = crate::paths::dev_dir()
    {
        let _ = fs::create_dir_all(&dev);
        dev.join("local-password")
    } else {
        repo_root.join(".local-password")
    };
    match write_secret_file_exclusive(&local_pw_path, &generated) {
        Ok(()) => Ok(generated),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            read_configured_root_password(repo_root, bs.as_deref())?
                .ok_or_else(|| {
                    CdpError::Message(format!(
                        "{} existed but was empty",
                        local_pw_path.display()
                    ))
                })
        }
        Err(e) => Err(CdpError::Message(format!(
            "failed to durably write generated root passphrase to {}: {e}",
            local_pw_path.display()
        ))),
    }
}

/// Resolve the independent root passphrase for local loopback E2E runs (Codex B2 + New High 2).
pub fn root_password(repo_root: &Path) -> Result<String> {
    root_password_for_url(repo_root, "http://127.0.0.1:8787")
}

/// Deterministic SHA-384 counter DRBG for repeatable E2E-only root SLH-DSA-SHA2-256s keygen.
struct E2eDrbg {
    seed: [u8; 32],
    counter: u64,
    buf: [u8; 48],
    pos: usize,
}

impl E2eDrbg {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            buf: [0u8; 48],
            pos: 48,
        }
    }

    fn refill(&mut self) {
        let mut h = Sha384::new();
        h.update(b"os-xtask-e2e-slh-drbg-v1");
        h.update(self.seed);
        h.update(self.counter.to_be_bytes());
        self.counter += 1;
        self.buf.copy_from_slice(&h.finalize());
        self.pos = 0;
    }
}

impl TryRng for E2eDrbg {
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
        let mut off = 0;
        while off < dst.len() {
            if self.pos >= self.buf.len() {
                self.refill();
            }
            let take = (dst.len() - off).min(self.buf.len() - self.pos);
            dst[off..off + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            off += take;
        }
        Ok(())
    }
}

impl TryCryptoRng for E2eDrbg {}

#[derive(Clone, Debug)]
pub struct SignedReleaseV2 {
    pub release_id: String,
    pub key_id: String,
    pub trust_json: Value,
    pub raw_trust_bytes: Vec<u8>,
    pub root_mldsa_seed: [u8; 32],
    pub root_slh_sk: [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN],
}

/// Build and sign a complete pure-PQC Release v3 bundle directly in-process using `crate::package`
/// and `os_image` ML-DSA-87 + SLH-DSA-SHA2-256s root keys (zero subprocess invocations).
pub fn build_signed_release_v2(
    dist_dir: &Path,
    out_dir: &Path,
    name: &str,
    release_seq: Option<u64>,
) -> Result<SignedReleaseV2> {
    build_signed_release_v2_with_options(dist_dir, out_dir, name, release_seq, &[], &[], [71u8; 32])
}

pub fn build_signed_release_v2_with_options(
    dist_dir: &Path,
    out_dir: &Path,
    name: &str,
    release_seq: Option<u64>,
    sysext: &[PathBuf],
    confext: &[PathBuf],
    key_seed: [u8; 32],
) -> Result<SignedReleaseV2> {
    let release_id =
        crate::package::boot(dist_dir, out_dir, name, sysext, confext, release_seq)
            .map_err(|e| CdpError::Message(format!("package::boot failed: {e}")))?;
    sign_release_v2_bundle(out_dir, &release_id, key_seed)
}

/// Deterministically derive the paired v4 release `SLH-DSA-SHA2-256s` secret key from `key_seed`.
pub fn derive_release_slh_sk(key_seed: [u8; 32]) -> [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN] {
    let mut seed = key_seed;
    seed[0] ^= 0x3c;
    let mut drbg = E2eDrbg::new(seed);
    slh_dsa_keygen(&mut drbg)
}

/// Sign an already-packaged Release v4 bundle directory in-process with mandatory dual
/// `ML-DSA-87` + `SLH-DSA-SHA2-256s` signatures and verify its signatures.
pub fn sign_release_v2_bundle(
    bundle_dir: &Path,
    release_id: &str,
    key_seed: [u8; 32],
) -> Result<SignedReleaseV2> {
    let pub_bytes = mldsa87_public_key_from_seed(&key_seed);
    let key_id = key_id_hex(ALG_ML_DSA_87, &pub_bytes);
    let release_slh_sk = derive_release_slh_sk(key_seed);
    let release_slh_pk = slh_dsa_public_key_from_secret(&release_slh_sk)
        .map_err(|e| CdpError::Message(format!("derive release slh pk: {e}")))?;

    let mut root_mldsa_seed = key_seed;
    root_mldsa_seed[0] ^= 0xa5;
    let root_mldsa_pk = mldsa87_public_key_from_seed(&root_mldsa_seed);
    let mut slh_seed = key_seed;
    slh_seed[0] ^= 0x5a;
    let mut drbg = E2eDrbg::new(slh_seed);
    let root_slh_sk = slh_dsa_keygen(&mut drbg);
    let root_slh_pk = slh_dsa_public_key_from_secret(&root_slh_sk)
        .map_err(|e| CdpError::Message(format!("derive root slh pk: {e}")))?;

    let release_path = bundle_dir.join(format!("releases/{release_id}/manifest.json"));
    let release_bytes = fs::read(&release_path)?;
    let release = Release::parse(&release_bytes)
        .map_err(|e| CdpError::Message(format!("parse release manifest: {e}")))?;

    let make_sig = |domain: &str, data: &[u8]| -> Result<Vec<u8>> {
        let dual = sign_dual_v4(domain, data, &key_seed, &release_slh_sk)
            .map_err(|e| CdpError::Message(format!("sign_dual_v4: {e}")))?;
        serde_json::to_vec(&dual).map_err(|e| CdpError::Message(format!("serialize sig: {e}")))
    };

    for image in release.images() {
        let img_bytes = fs::read(bundle_dir.join(format!("images/{image}.json")))?;
        Image::parse(&img_bytes)
            .map_err(|e| CdpError::Message(format!("parse image {image}: {e}")))?;
        crate::package::replace(
            &bundle_dir.join(format!("images/{image}.sig")),
            &make_sig(SIGNING_DOMAIN_IMAGE_V4, &img_bytes)?,
        )
        .map_err(|e| CdpError::Message(format!("write image sig: {e}")))?;
    }
    crate::package::replace(
        &bundle_dir.join(format!("releases/{release_id}/signature.json")),
        &make_sig(SIGNING_DOMAIN_RELEASE_V4, &release_bytes)?,
    )
    .map_err(|e| CdpError::Message(format!("write release sig: {e}")))?;
    let kernel_bytes = fs::read(bundle_dir.join(format!("releases/{release_id}/kernel.json")))?;
    crate::package::replace(
        &bundle_dir.join(format!("releases/{release_id}/kernel.sig")),
        &make_sig(SIGNING_DOMAIN_KERNEL_V4, &kernel_bytes)?,
    )
    .map_err(|e| CdpError::Message(format!("write kernel sig: {e}")))?;
    let initramfs_desc_bytes =
        fs::read(bundle_dir.join(format!("releases/{release_id}/initramfs.json")))?;
    crate::package::replace(
        &bundle_dir.join(format!("releases/{release_id}/initramfs.sig")),
        &make_sig(SIGNING_DOMAIN_KERNEL_V4, &initramfs_desc_bytes)?,
    )
    .map_err(|e| CdpError::Message(format!("write initramfs sig: {e}")))?;

    let mut trust = Trust::default();
    let (rk_id, rk_entry) = TrustKeyEntry::new(ALG_ML_DSA_87, &pub_bytes)
        .map_err(|e| CdpError::Message(format!("release trust key: {e}")))?;
    trust.release_keys.insert(rk_id, rk_entry);
    let (rsk_id, rsk_entry) = TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, &release_slh_pk)
        .map_err(|e| CdpError::Message(format!("release slh trust key: {e}")))?;
    trust.release_slh_keys.insert(rsk_id, rsk_entry);
    let (rm_id, rm_entry) = TrustKeyEntry::new(ALG_ML_DSA_87, &root_mldsa_pk)
        .map_err(|e| CdpError::Message(format!("root mldsa trust key: {e}")))?;
    trust.root_mldsa_keys.insert(rm_id, rm_entry);
    let (rs_id, rs_entry) = TrustKeyEntry::new(ALG_SLH_DSA_SHA2_256S, &root_slh_pk)
        .map_err(|e| CdpError::Message(format!("root slh trust key: {e}")))?;
    trust.root_slh_keys.insert(rs_id, rs_entry);

    let publisher_bytes = serde_json::to_vec(&trust)
        .map_err(|e| CdpError::Message(format!("serialize publisher trust: {e}")))?;
    crate::package::replace(&bundle_dir.join("publisher.json"), &publisher_bytes)
        .map_err(|e| CdpError::Message(format!("write publisher.json: {e}")))?;

    // Also update bundle_dir/release.json to point at this release so package::verify checks it.
    crate::package::replace(&bundle_dir.join("release.json"), &release_bytes)
        .map_err(|e| CdpError::Message(format!("write release.json: {e}")))?;
    crate::package::verify(bundle_dir, Some(&trust))
        .map_err(|e| CdpError::Message(format!("verify signed bundle: {e}")))?;

    let trust_json: Value = serde_json::from_slice(&publisher_bytes)
        .map_err(|e| CdpError::Message(format!("parse publisher trust json: {e}")))?;
    Ok(SignedReleaseV2 {
        release_id: release_id.to_owned(),
        key_id,
        trust_json,
        raw_trust_bytes: publisher_bytes,
        root_mldsa_seed,
        root_slh_sk,
    })
}

/// Build a minimal valid WASI preview1 `.wasm` module whose `_start` calls `proc_exit(1)`.
/// Used by WEB-R3-P1-02 (failing Stage 1 `/init` -> `stage1_recovery`) and WASI runtime tests.
pub fn build_valid_wasi_exit1_wasm() -> Vec<u8> {
    fn section(id: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + body.len());
        out.push(id);
        out.push(body.len() as u8);
        out.extend_from_slice(body);
        out
    }

    let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type section: type 0 = (i32) -> (), type 1 = () -> ()
    bytes.extend_from_slice(&section(1, &[2, 0x60, 1, 0x7f, 0, 0x60, 0, 0]));
    // Import section: wasi_snapshot_preview1.proc_exit : func type 0
    let mut import_sec = vec![1, 22];
    import_sec.extend_from_slice(b"wasi_snapshot_preview1");
    import_sec.push(9);
    import_sec.extend_from_slice(b"proc_exit");
    import_sec.extend_from_slice(&[0x00, 0]);
    bytes.extend_from_slice(&section(2, &import_sec));
    // Function section: 1 function of type 1
    bytes.extend_from_slice(&section(3, &[1, 1]));
    // Memory section: 1 memory, min 1 page
    bytes.extend_from_slice(&section(5, &[1, 0x00, 1]));
    // Export section: memory (mem 0), _start (func 1)
    let mut export_sec = vec![2, 6];
    export_sec.extend_from_slice(b"memory");
    export_sec.extend_from_slice(&[0x02, 0, 6]);
    export_sec.extend_from_slice(b"_start");
    export_sec.extend_from_slice(&[0x00, 1]);
    bytes.extend_from_slice(&section(7, &export_sec));
    // Code section: body = 0 locals, i32.const 1, call 0, end
    bytes.extend_from_slice(&section(10, &[1, 6, 0, 0x41, 1, 0x10, 0, 0x0b]));
    bytes
}

/// URL query string booting the local immutable CowFS root with `systemd.volatile=yes`
/// (ephemeral tmpfs `/etc` upperdir that vanishes on the next non-volatile reboot).
pub const VOLATILE_CMDLINE_QUERY: &str =
    "cmdline=root%3Dcowfs%3AUUID%3Dauto%20ro%20systemd.volatile%3Dyes%20os.usr%3Dcurrent%20init%3D%2Fusr%2Fbin%2Finit";

/// Ensure a trusted local `ML-DSA-87` `homed` signer key exists at `signer_key_path` (enrolled via
/// `homectl enroll-signer`), then create and activate a portable LUKS2 `systemd-homed` user
/// (`uid` in `60001..=60513`) using `--password-stdin` (zero plaintext password on disk/argv).
pub fn provision_homed_user(
    page: &Page<'_>,
    signer_key_path: &str,
    username: &str,
    password: &str,
    uid: Option<u32>,
    extra_groups: &[&str],
) -> Result<Value> {
    let sudo = ExecOpts {
        sudo: true,
        ..ExecOpts::default()
    };
    let pub_path = format!("{signer_key_path}.pub.json");
    let has_key = exec_cmd(page, &["stat", signer_key_path], sudo.clone())?.status == 0
        && exec_cmd(page, &["stat", &pub_path], sudo.clone())?.status == 0;
    if !has_key {
        let _ = exec_cmd(page, &["mkdir", "-p", "/var/tmp"], sudo.clone());
        exec_cmd_ok(
            page,
            &[
                "homectl",
                "keygen",
                "--out",
                signer_key_path,
                "--label",
                "e2e-homed-signer",
                "--force",
                "--json",
            ],
            sudo.clone(),
        )?;
        exec_cmd_ok(
            page,
            &["homectl", "enroll-signer", &pub_path, "--json"],
            sudo.clone(),
        )?;
    }

    let mut owned_args: Vec<String> = vec![
        "homectl".into(),
        "create".into(),
        username.into(),
        "--storage=luks2".into(),
        "--image-size-mib".into(),
        "8".into(),
        "--signer-key".into(),
        signer_key_path.into(),
        "--password-stdin".into(),
        "--pbkdf-memory".into(),
        "47104".into(),
        "--pbkdf-force-iterations".into(),
        "1".into(),
        "--pbkdf-parallel".into(),
        "1".into(),
        "--activate".into(),
        "--json".into(),
    ];
    if let Some(id) = uid {
        owned_args.push("--uid".into());
        owned_args.push(id.to_string());
    }
    for grp in extra_groups {
        owned_args.push("--member-of".into());
        owned_args.push((*grp).into());
    }
    let argv: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    let res = exec_cmd_ok(
        page,
        &argv,
        ExecOpts {
            sudo: true,
            stdin: password,
            ..ExecOpts::default()
        },
    )?;
    serde_json::from_str(&res.stdout).map_err(|e| {
        CdpError::Message(format!(
            "homectl create {username} returned invalid JSON ({e}): {:?}",
            res.stdout
        ))
    })
}

/// Offline-generated dual (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) publisher key bundle and pinned
/// metadata staged into the guest VFS (`/boot/publisher-pins.json` + `0600` key file).
#[derive(Clone, Debug)]
pub struct LocalPublisherKey {
    pub key_path: String,
    pub key_id: String,
    pub publisher: String,
    pub mldsa_87_pk_b64: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
}

/// Generate a fresh offline dual publisher keypair, write its `0600` signing bundle JSON to
/// `key_path`, and register its [`os_image::PublisherPin`] in `/boot/publisher-pins.json` (`0644`).
pub fn enroll_local_publisher_pin(
    page: &Page<'_>,
    key_path: &str,
    key_id: &str,
    publisher: &str,
) -> Result<LocalPublisherKey> {
    let generated = pqc_auth::publisher_key::generate_publisher_key_offline()
        .map_err(|e| CdpError::Message(format!("generate_publisher_key_offline failed: {e}")))?;
    let pin = os_image::PublisherPin {
        key_id: key_id.to_owned(),
        mldsa_87_pk_b64: generated.ml_dsa_87_pk_b64.clone(),
        slh_dsa_sha2_256s_pk_b64: generated.slh_dsa_sha2_256s_pk_b64.clone(),
        scope: os_image::CatalogScope::Private,
        publisher: publisher.to_owned(),
        revoked: false,
    };
    let _ = pin
        .validate_and_decode()
        .map_err(|e| CdpError::Message(format!("invalid PublisherPin: {e}")))?;

    let sudo = ExecOpts {
        sudo: true,
        ..ExecOpts::default()
    };
    let mut pins: Vec<os_image::PublisherPin> =
        match exec_cmd(page, &["cat", "/boot/publisher-pins.json"], sudo.clone()) {
            Ok(out) if out.status == 0 && !out.stdout.trim().is_empty() => {
                os_image::PublisherPin::parse_list(out.stdout.as_bytes()).unwrap_or_default()
            }
            _ => Vec::new(),
        };
    pins.retain(|p| p.key_id != key_id);
    pins.push(pin);
    let pins_json = serde_json::to_string_pretty(&pins)
        .map_err(|e| CdpError::Message(format!("serialize publisher-pins.json: {e}")))?
        + "\n";
    let bundle_json = serde_json::to_string(&json!({
        "publisher_key_id": key_id,
        "key_epoch": 1,
        "offline_bundle_b64": generated.offline_bundle_b64,
    }))
    .map_err(|e| CdpError::Message(format!("serialize sign-key bundle: {e}")))?;

    let _ = exec_cmd(page, &["mkdir", "-p", "/var/tmp"], sudo.clone());
    page_put(page, key_path, bundle_json.as_bytes(), 0o600, true, true)?;
    page_put(
        page,
        "/boot/publisher-pins.json",
        pins_json.as_bytes(),
        0o644,
        true,
        true,
    )?;

    Ok(LocalPublisherKey {
        key_path: key_path.to_owned(),
        key_id: key_id.to_owned(),
        publisher: publisher.to_owned(),
        mldsa_87_pk_b64: generated.ml_dsa_87_pk_b64.clone(),
        slh_dsa_sha2_256s_pk_b64: generated.slh_dsa_sha2_256s_pk_b64.clone(),
    })
}

/// Cleanly close the mounted root and reload the desktop tab so Stage 0 re-reads and pins
/// updated `/boot/publisher-pins.json` (`R2-H3` strict Stage 0 boot-time pinning).
pub fn reboot_desktop_clean(page: &Page<'_>, url: &str) -> Result<()> {
    let closed = page.evaluate_async("window.os.closeCleanRoot()")?;
    if closed["closed"] != json!(true)
        || closed["clean"] == json!(false)
        || closed["shutdown"]["clean"] == json!(false)
    {
        return Err(CdpError::Message(format!(
            "reboot_desktop_clean: window.os.closeCleanRoot() did not close cleanly: {closed}"
        )));
    }
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)
}

/// Enroll a local dual publisher key in `/boot/publisher-pins.json` AND perform a clean reboot so
/// Stage 0 pins the new `/boot/publisher-pins.json` SHA-384 digest before `systemd-confext` or
/// `systemd-sysext` runs (`R2-H3` strict boot-time pinning).
pub fn enroll_local_publisher_pin_and_reboot(
    page: &Page<'_>,
    url: &str,
    key_path: &str,
    key_id: &str,
    publisher: &str,
) -> Result<LocalPublisherKey> {
    let key = enroll_local_publisher_pin(page, key_path, key_id, publisher)?;
    reboot_desktop_clean(page, url)?;
    Ok(key)
}

/// Build a dual-signed `confext` DDI from `src_dir` using `importctl build-confext` into
/// `/var/lib/confexts/<name>.v/` (or `out_dir`), optionally staging the triad into
/// `/boot/loader/entries/<entry_file>.extra.d/<name>_<version>.confext.{raw,manifest.json,sig.json}`
/// for Stage 1 `/.extra/confext/` early discovery.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_confext(
    page: &Page<'_>,
    src_dir: &str,
    name: &str,
    version: &str,
    pub_key: &LocalPublisherKey,
    out_dir: Option<&str>,
    include_initrd_scope: bool,
    extra_d_entry: Option<&str>,
) -> Result<Value> {
    let sudo = ExecOpts {
        sudo: true,
        ..ExecOpts::default()
    };
    let default_out = format!("/var/lib/confexts/{name}.v");
    let target_dir = out_dir.unwrap_or(&default_out);
    let mut owned: Vec<String> = vec![
        "importctl".into(),
        "build-confext".into(),
        src_dir.into(),
        "--name".into(),
        name.into(),
        "--version".into(),
        version.into(),
        "--sign-key".into(),
        pub_key.key_path.clone(),
        "--scope".into(),
        "private".into(),
        "--publisher".into(),
        pub_key.publisher.clone(),
        "--publisher-key-id".into(),
        pub_key.key_id.clone(),
        "--key-epoch".into(),
        "1".into(),
        "--id".into(),
        "os".into(),
        "--version-id".into(),
        "3".into(),
        "--out".into(),
        target_dir.into(),
        "--json".into(),
    ];
    if include_initrd_scope {
        owned.push("--scope-opt".into());
        owned.push("initrd".into());
        owned.push("--scope-opt".into());
        owned.push("system".into());
    }
    let argv: Vec<&str> = owned.iter().map(String::as_str).collect();
    let built = exec_cmd_ok(page, &argv, sudo.clone())?;
    let parsed: Value = serde_json::from_str(&built.stdout).map_err(|e| {
        CdpError::Message(format!(
            "importctl build-confext {name}@{version} invalid JSON ({e}): {:?}",
            built.stdout
        ))
    })?;

    if let Some(entry_file) = extra_d_entry {
        let extra_dir = format!("/boot/loader/entries/{entry_file}.extra.d");
        let stem = format!("{name}_{version}");
        exec_cmd_ok(
            page,
            &[
                "sh",
                "-c",
                &format!(
                    "mkdir -p '{extra_dir}' && \
                     cp '{target_dir}/{stem}.raw' '{extra_dir}/{stem}.confext.raw' && \
                     cp '{target_dir}/{stem}.manifest.json' '{extra_dir}/{stem}.confext.manifest.json' && \
                     cp '{target_dir}/{stem}.sig.json' '{extra_dir}/{stem}.confext.sig.json'"
                ),
            ],
            sudo,
        )?;
    }

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_suffix_produces_distinct_short_hex_tokens() {
        let a = unique_suffix();
        let b = unique_suffix();
        assert_ne!(a, b);
        assert!(a.len() == 8 && a.bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(b.len() == 8 && b.bytes().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn valid_wasi_exit1_wasm_has_expected_header_and_sections() {
        let wasm = build_valid_wasi_exit1_wasm();
        assert_eq!(&wasm[..8], b"\x00asm\x01\x00\x00\x00");
        assert!(wasm.windows(b"wasi_snapshot_preview1".len()).any(|w| w == b"wasi_snapshot_preview1"));
        assert!(wasm.windows(b"proc_exit".len()).any(|w| w == b"proc_exit"));
        assert!(wasm.windows(b"_start".len()).any(|w| w == b"_start"));
        // Ends with i32.const 1 (0x41 0x01), call 0 (0x10 0x00), end (0x0b).
        assert_eq!(&wasm[wasm.len() - 5..], &[0x41, 0x01, 0x10, 0x00, 0x0b]);
    }

    #[test]
    fn default_cloud_scope_matches_contract_fields() {
        let scope = default_cloud_scope();
        assert_eq!(scope["cloud_fs"], true);
        assert_eq!(scope["devices"], json!(["archive", "media", "snd"]));
        assert_eq!(scope["containers"], true);
        assert_eq!(scope["relay"], false);
    }

    #[test]
    fn root_password_reads_dev_vars_and_local_password() {
        let tmp = std::env::temp_dir().join(format!("os-e2e-pw-{}", unique_suffix()));
        fs::create_dir_all(&tmp).unwrap();
        // Only exercise file/CSPRNG fallback when env vars aren't overriding.
        if std::env::var("OS_E2E_ROOT_PASSWORD").is_err()
            && std::env::var("OS_TEST_BOOTSTRAP_SECRET").is_err()
            && std::env::var("BOOTSTRAP_SECRET").is_err()
            && std::env::var("OS_TEST_ADMIN_PASSWORD").is_err()
            && std::env::var("OS_TEST_ROOT_PASSWORD").is_err()
            && std::env::var("ROOT_PASSWORD").is_err()
            && std::env::var("OS_PASSWORD").is_err()
        {
            fs::write(tmp.join(".local-password"), "local-secret\n").unwrap();
            assert_eq!(root_password(&tmp).unwrap(), "local-secret");
            fs::write(tmp.join(".dev.vars"), "OTHER=1\nADMIN_PASSWORD=dev-secret\n").unwrap();
            assert_eq!(bootstrap_secret(&tmp).unwrap(), "dev-secret");
            // Distinct .local-password is preserved as root_password.
            assert_eq!(root_password(&tmp).unwrap(), "local-secret");
            assert_ne!(root_password(&tmp).unwrap(), bootstrap_secret(&tmp).unwrap());
            // Codex B2: When .local-password equals ADMIN_PASSWORD, MUST reject (never silently derive!).
            fs::write(tmp.join(".local-password"), "dev-secret\n").unwrap();
            let err = root_password(&tmp).unwrap_err().to_string();
            assert!(
                err.contains("MUST differ from deployment bootstrap secret"),
                "expected B2 rejection when .local-password equals ADMIN_PASSWORD, got: {err}"
            );
            // Codex New High 2: Remote / non-loopback URL with no configured root passphrase MUST
            // FAIL LOUDLY without generating unpersisted credentials or writing .local-password!
            fs::remove_file(tmp.join(".local-password")).unwrap();
            let remote_err = root_password_for_url(&tmp, "https://prod.example.com")
                .unwrap_err()
                .to_string();
            assert!(
                remote_err.contains("non-loopback"),
                "expected loud failure for remote URL without configured root password, got: {remote_err}"
            );
            assert!(
                !tmp.join(".local-password").exists(),
                "remote URL failure must not create .local-password"
            );

            // Loopback local dev with no .local-password durably writes & fsyncs .local-password
            // (0600 O_EXCL) and reuses it across subsequent calls (never ephemeral in-memory only).
            let persisted1 = root_password_for_url(&tmp, "http://127.0.0.1:8787").unwrap();
            assert!(persisted1.starts_with("pqc-e2e-"));
            assert_ne!(persisted1, "dev-secret");
            let on_disk = fs::read_to_string(tmp.join(".local-password")).unwrap();
            assert_eq!(on_disk.trim(), persisted1);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = fs::metadata(tmp.join(".local-password"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, ".local-password must be 0600");
            }
            fs::write(tmp.join(".dev.vars"), "ADMIN_PASSWORD=another-secret\n").unwrap();
            let persisted2 = root_password_for_url(&tmp, "http://localhost:8787").unwrap();
            assert_eq!(
                persisted1, persisted2,
                "persisted .local-password must be reused and must not depend on ADMIN_PASSWORD"
            );

            // Verify loopback recovery key persistence uses 0600 O_EXCL and never overwrites.
            let rk_path1 = persist_loopback_recovery_key(&tmp, "RK-FIRST-1111").unwrap();
            assert_eq!(rk_path1, tmp.join(".local-recovery-key"));
            assert_eq!(fs::read_to_string(&rk_path1).unwrap().trim(), "RK-FIRST-1111");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = fs::metadata(&rk_path1).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, ".local-recovery-key must be 0600");
            }
            let rk_path2 = persist_loopback_recovery_key(&tmp, "RK-SECOND-2222").unwrap();
            assert_ne!(rk_path2, rk_path1, "must never overwrite existing .local-recovery-key");
            assert_eq!(fs::read_to_string(&rk_path1).unwrap().trim(), "RK-FIRST-1111");
            assert_eq!(fs::read_to_string(&rk_path2).unwrap().trim(), "RK-SECOND-2222");

            let r1 = generate_random_root_password().unwrap();
            let r2 = generate_random_root_password().unwrap();
            assert_ne!(r1, r2, "CSPRNG generator must produce fresh random passphrases");
            assert!(r1.starts_with("pqc-e2e-") && r1.len() >= 48);
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn loopback_base_url_classification_is_strict() {
        assert!(is_loopback_base_url("http://127.0.0.1:8787"));
        assert!(is_loopback_base_url("http://127.0.0.1"));
        assert!(is_loopback_base_url("https://localhost:8443/app"));
        assert!(is_loopback_base_url("http://[::1]:8787"));
        assert!(!is_loopback_base_url("https://prod.example.com"));
        assert!(!is_loopback_base_url("http://127.0.0.1.evil.test:8787"));
        assert!(!is_loopback_base_url("http://localhost.evil.test:8787"));
        assert!(!is_loopback_base_url("http://user@127.0.0.1:8787"));
        assert!(!is_loopback_base_url("https://10.0.0.1:8787"));
    }

    #[test]
    fn remote_bootstrap_without_recovery_out_fails_loudly_without_bootstrapping() {
        if std::env::var("OS_E2E_RECOVERY_OUT").is_ok() {
            return;
        }
        let mut client = HttpClient::new("https://remote-unbootstrapped.invalid").unwrap();
        let err = api_bootstrap_root_in_dir(&mut client, "bootstrap-secret-1", "root-pass-2", None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("non-loopback") && err.contains("OS_E2E_RECOVERY_OUT"),
            "expected remote bootstrap refusal without OS_E2E_RECOVERY_OUT, got: {err}"
        );
    }
}
