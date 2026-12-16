//! Zero-friction Local OS Identity + explicit Cloud / Cluster Sign-In top-bar panel (`#57` `L3d`,
//! Contract v2 §1, §2.1, §2.4).
//!
//! Strictly separates:
//! - **Local OS Identity** (`/etc/passwd` on the instance's local `os-cowfs` root volume — never
//!   mutated by cloud authentication, zero OS-level `issuer`, zero `(issuer, subject)` UID mapping).
//! - **Cloud / Cluster Service Credentials** (explicit userspace `ServiceAuth v2` grants activating
//!   optional `/mnt/cloud` and remote device attachments `devattach@{archive,media,present,snd}`).

use abi::auth_v2::RemoteScope;
use leptos::prelude::*;
use serde::{Deserialize, Serialize};
use wasm_bindgen::JsCast;

/// Read-only summary of the instance's local OS account and mounted `os-cowfs` root volume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIdentityInfo {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    #[serde(default)]
    pub root_volume_uuid: Option<String>,
    #[serde(default)]
    pub forked_from: Option<String>,
    #[serde(default)]
    pub ephemeral_if_unmodified: bool,
}

impl Default for LocalIdentityInfo {
    fn default() -> Self {
        Self {
            username: "user".into(),
            uid: 1000,
            gid: 1000,
            home: "/home/user".into(),
            root_volume_uuid: None,
            forked_from: None,
            ephemeral_if_unmodified: false,
        }
    }
}

impl LocalIdentityInfo {
    pub fn is_fork(&self) -> bool {
        self.forked_from.is_some()
    }
}

/// Phase 1 (#132): Cloud sign-in authenticates your account only; `/mnt/cloud` is opt-in.
pub const DEFAULT_SCOPE_CLOUD_FS: bool = false;

/// Helper copy displayed alongside requested Cloud scopes.
pub const CLOUD_MOUNT_EXPLICIT_NOTE: &str =
    "Cloud sign-in authenticates your account only; mount storage explicitly.";

/// Maximum byte length accepted by portal/auth passphrase validation.
pub const MAX_PASSPHRASE_BYTES: usize = 512;

/// Reserved Cloud usernames rejected during account registration (plus any `root-*` prefix).
pub const RESERVED_CLOUD_USERNAMES: &[&str] = &[
    "root",
    "admin",
    "administrator",
    "system",
    "sysadmin",
    "operator",
    "official",
    "support",
    "security",
    "guest",
    "nobody",
];

fn default_registration_mode() -> String {
    "closed".into()
}

/// Normalize server `registration_mode` to one of `"open"`, `"invite"`, or `"closed"` (default).
pub fn normalize_registration_mode(mode: &str) -> String {
    match mode.trim().to_ascii_lowercase().as_str() {
        "open" => "open".into(),
        "invite" => "invite".into(),
        _ => "closed".into(),
    }
}

/// Human-readable notice shown when self-service account registration is disabled.
pub fn registration_disabled_note(mode: &str) -> &'static str {
    if mode.trim().eq_ignore_ascii_case("invite") {
        "Account registration currently requires an invitation."
    } else {
        "Account registration is currently disabled by server policy."
    }
}

/// Return `true` when `username` matches a reserved account name or `root-*` (case-insensitive).
pub fn is_reserved_cloud_username(username: &str) -> bool {
    let norm = username.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    RESERVED_CLOUD_USERNAMES.contains(&norm.as_str()) || norm.starts_with("root-")
}

/// Validate POSIX/Cloud username syntax: `[a-z][a-z0-9_-]{0,31}`.
pub fn is_valid_cloud_username_syntax(username: &str) -> bool {
    let bytes = username.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Validate a Cloud registration username against reserved names and `[a-z][a-z0-9_-]{0,31}`.
pub fn validate_registration_username(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter a Cloud username.");
    }
    if is_reserved_cloud_username(trimmed) {
        return Err("That username is reserved and cannot be registered.");
    }
    if !is_valid_cloud_username_syntax(trimmed) {
        return Err(
            "Username must start with a lowercase letter and use up to 32 lowercase letters, digits, underscores, or hyphens.",
        );
    }
    Ok(trimmed.to_owned())
}

/// Validate registration passphrase & confirmation matching the existing CNSA 2.0 passphrase policy.
pub fn validate_registration_passwords(password: &str, confirm: &str) -> Result<(), &'static str> {
    if password.is_empty() {
        return Err("Enter a Cloud passphrase.");
    }
    if password.contains('\0') {
        return Err("Cloud passphrase cannot contain NUL bytes.");
    }
    if password.len() > MAX_PASSPHRASE_BYTES {
        return Err("Cloud passphrase must be 512 bytes or fewer.");
    }
    if confirm.is_empty() {
        return Err("Confirm your Cloud passphrase.");
    }
    if password != confirm {
        return Err("Passphrase confirmation does not match.");
    }
    Ok(())
}

/// Server-advertised Cloud registration gate from `GET /api/cloud-auth/status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRegistrationPolicy {
    #[serde(default = "default_registration_mode")]
    pub registration_mode: String,
    #[serde(default)]
    pub registration_enabled: bool,
}

impl Default for CloudRegistrationPolicy {
    fn default() -> Self {
        Self {
            registration_mode: default_registration_mode(),
            registration_enabled: false,
        }
    }
}

impl CloudRegistrationPolicy {
    pub fn from_status(mode: Option<&str>, enabled: Option<bool>) -> Self {
        Self {
            registration_mode: normalize_registration_mode(mode.unwrap_or("closed")),
            registration_enabled: enabled.unwrap_or(false),
        }
    }

    pub fn disabled_note(&self) -> &'static str {
        registration_disabled_note(&self.registration_mode)
    }
}

/// Explicit userspace `ServiceAuth v2` cloud credential state (100% decoupled from `/etc/passwd`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAuthState {
    pub signed_in: bool,
    #[serde(default)]
    pub cloud_user: Option<String>,
    #[serde(default)]
    pub scope: RemoteScope,
    #[serde(default)]
    pub cloud_mount_active: bool,
    #[serde(default)]
    pub busy: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub notice: Option<String>,
}

/// Explicit credentials and requested `ServiceAuth v2` scope submitted by the Cloud Sign-In form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudSignInRequest {
    pub username: String,
    pub password: String,
    pub scope: RemoteScope,
}

/// Explicit credentials and requested `ServiceAuth v2` scope submitted by the Pure-PQC Create Account form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudRegisterRequest {
    pub username: String,
    pub password: String,
    pub scope: RemoteScope,
}

/// Format the compact top-bar pill text: `Local: <user> · Cloud: Signed out` or `<cloud-user>`.
pub fn format_pill_label(local_user: &str, cloud_user: Option<&str>) -> String {
    let local = if local_user.is_empty() {
        "user"
    } else {
        local_user
    };
    match cloud_user.filter(|u| !u.is_empty()) {
        Some(cloud) => format!("Local: {local} · Cloud: {cloud}"),
        None => format!("Local: {local} · Cloud: Signed out"),
    }
}

/// Format a compact 8-character prefix for displaying a local `os-cowfs` volume UUID.
pub fn short_volume_id(uuid: &str) -> &str {
    uuid.get(..8).unwrap_or(uuid)
}

#[allow(clippy::too_many_arguments)]
/// Build a `RemoteScope` from the popover's individual capability checkboxes.
pub fn build_requested_scope(
    cloud_fs: bool,
    dev_archive: bool,
    dev_media: bool,
    dev_snd: bool,
    containers: bool,
    relay: bool,
    (volumes, ids, volumes_ro): (bool, &str, bool),
) -> RemoteScope {
    let mut devices = Vec::new();
    if dev_archive {
        devices.push("archive".into());
    }
    if dev_media {
        devices.push("media".into());
    }
    if dev_snd {
        devices.push("snd".into());
    }
    RemoteScope {
        cloud_fs,
        devices,
        containers,
        relay,
        volumes,
        volume_ids: ids
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .collect(),
        volumes_ro,
        ..Default::default()
    }
}

/// Top-bar Local Identity & Cloud / Cluster Sign-In popover component.
///
/// Ready for direct wiring in `crates/frontend/src/lib.rs` via reactive signals and explicit
/// callbacks (`on_sign_in`, `on_sign_out`, optional `on_register`, `registration`,
/// `on_switch_local_user`, and `on_open_boot_profile`).
#[component]
pub fn CloudSignInPanel(
    local: Signal<LocalIdentityInfo>,
    cloud: Signal<CloudAuthState>,
    on_sign_in: Callback<CloudSignInRequest>,
    on_sign_out: Callback<()>,
    #[prop(optional)] on_register: Option<Callback<CloudRegisterRequest>>,
    #[prop(optional)] registration: Option<Signal<CloudRegistrationPolicy>>,
    #[prop(optional)] on_switch_local_user: Option<Callback<()>>,
    #[prop(optional)] on_open_boot_profile: Option<Callback<()>>,
    #[prop(optional)] on_open_change: Option<Callback<bool>>,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let auth_tab = RwSignal::new("signin");
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let confirm_password = RwSignal::new(String::new());
    let validation_error = RwSignal::new(Option::<String>::None);

    // Explicit opt-in ServiceAuth v2 scope toggles (`/mnt/cloud` defaults to false in Phase 1).
    let scope_cloud_fs = RwSignal::new(DEFAULT_SCOPE_CLOUD_FS);
    let scope_archive = RwSignal::new(true);
    let scope_media = RwSignal::new(true);
    let scope_snd = RwSignal::new(true);
    let scope_containers = RwSignal::new(true);
    let volumes = RwSignal::new(false);
    let volume_ids = RwSignal::new(String::new());
    let volumes_ro = RwSignal::new(false);
    let scope_relay = RwSignal::new(false);

    let reg_policy = move || {
        registration
            .map(|sig| sig.get())
            .unwrap_or_default()
    };

    let pill_label = move || {
        let local_info = local.get();
        let cloud_info = cloud.get();
        let cloud_name = cloud_info
            .signed_in
            .then_some(cloud_info.cloud_user)
            .flatten();
        format_pill_label(&local_info.username, cloud_name.as_deref())
    };

    let collect_scope = move || {
        build_requested_scope(
            scope_cloud_fs.get_untracked(),
            scope_archive.get_untracked(),
            scope_media.get_untracked(),
            scope_snd.get_untracked(),
            scope_containers.get_untracked(),
            scope_relay.get_untracked(),
            (
                volumes.get_untracked(),
                &volume_ids.get_untracked(),
                volumes_ro.get_untracked(),
            ),
        )
    };

    let submit_sign_in = move || {
        if cloud.with_untracked(|c| c.busy) {
            return;
        }
        validation_error.set(None);
        let user = username.get_untracked().trim().to_owned();
        let secret = password.get_untracked();
        if user.is_empty() || secret.is_empty() {
            return;
        }
        password.set(String::new());
        let scope = collect_scope();
        on_sign_in.run(CloudSignInRequest {
            username: user,
            password: secret,
            scope,
        });
    };

    let submit_register = move || {
        if cloud.with_untracked(|c| c.busy) {
            return;
        }
        let policy = registration
            .map(|sig| sig.get_untracked())
            .unwrap_or_default();
        if !policy.registration_enabled {
            validation_error.set(Some(policy.disabled_note().to_owned()));
            return;
        }
        let Some(register_cb) = on_register else {
            validation_error.set(Some(
                "Account registration handler is not configured in this panel.".into(),
            ));
            return;
        };
        let user = match validate_registration_username(&username.get_untracked()) {
            Ok(valid) => valid,
            Err(msg) => {
                validation_error.set(Some(msg.to_owned()));
                return;
            }
        };
        let secret = password.get_untracked();
        let confirm = confirm_password.get_untracked();
        if let Err(msg) = validate_registration_passwords(&secret, &confirm) {
            validation_error.set(Some(msg.to_owned()));
            return;
        }
        validation_error.set(None);
        password.set(String::new());
        confirm_password.set(String::new());
        let scope = collect_scope();
        register_cb.run(CloudRegisterRequest {
            username: user,
            password: secret,
            scope,
        });
    };

    let username_register_hint = move || {
        let raw = username.get();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        validate_registration_username(trimmed).err()
    };

    let password_confirm_hint = move || {
        let pw = password.get();
        let confirm = confirm_password.get();
        if confirm.is_empty() {
            return None;
        }
        if pw != confirm {
            Some("Passphrase confirmation does not match.")
        } else {
            None
        }
    };

    // Auto-close the popover once Cloud Sign-In succeeds while keeping it open during
    // in-flight requests and on error so status/error messages remain visible.
    let was_signed_in = RwSignal::new(cloud.with_untracked(|c| c.signed_in));
    Effect::new(move |_| {
        let now_signed_in = cloud.with(|c| c.signed_in);
        let prev = was_signed_in.get_untracked();
        was_signed_in.set(now_signed_in);
        if !prev && now_signed_in && open.get_untracked() {
            open.set(false);
        }
    });
    Effect::new(move |_| {
        let is_open = open.get();
        if let Some(cb) = on_open_change {
            cb.run(is_open);
        }
    });

    view! {
        <div
            class="cloud-panel"
            on:keydown=move |event: web_sys::KeyboardEvent| {
                if event.key() == "Escape" {
                    open.set(false);
                }
            }
            on:focusout=move |event: web_sys::FocusEvent| {
                if cloud.with_untracked(|c| c.busy) {
                    return;
                }
                let inside = event
                    .current_target()
                    .and_then(|node| node.dyn_into::<web_sys::Node>().ok())
                    .zip(
                        event
                            .related_target()
                            .and_then(|node| node.dyn_into::<web_sys::Node>().ok()),
                    )
                    .is_some_and(|(panel, target)| panel.contains(Some(&target)));
                if !inside {
                    open.set(false);
                }
            }
        >
            <button
                type="button"
                class="dock-item dock-app-cloud cloud-panel-trigger"
                class:cloud-connected=move || cloud.get().signed_in
                class:dock-focused=move || open.get()
                aria-haspopup="dialog"
                aria-expanded=move || open.get().to_string()
                title=pill_label
                on:click=move |_| open.update(|v| *v = !*v)
            >
                <span class="dock-tile dock-tile-cloud" aria-hidden="true">
                    <svg class="dock-svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M6.5 18.5h10.8a4.2 4.2 0 0 0 .8-8.3A5.8 5.8 0 0 0 6.9 8.4a3.8 3.8 0 0 0-.4 10.1Z"/>
                    </svg>
                    <span class="cloud-indicator" aria-hidden="true"></span>
                </span>
                <span class="dock-tooltip" aria-hidden="true">
                    {move || if cloud.get().signed_in {
                        format!("Cloud · {}", cloud.get().cloud_user.unwrap_or_else(|| "Connected".into()))
                    } else {
                        "Cloud & Account".into()
                    }}
                </span>
                <span class="sr-only cloud-pill-text">{pill_label}</span>
            </button>

            <Show when=move || open.get()>
                <section
                    class="cloud-panel-popover glass-surface"
                    role="dialog"
                    tabindex="-1"
                    aria-label="Local identity and Cloud sign-in"
                >
                    <div class="cloud-panel-section cloud-panel-local">
                        <header class="cloud-panel-heading">
                            <strong>
                                "Local OS Identity"
                                <span
                                    class="info-tip"
                                    tabindex="0"
                                    role="img"
                                    aria-label="More info"
                                    data-tooltip="Local accounts live in /etc/passwd on this instance's root volume. Cloud sign-in never changes your local UID."
                                >
                                    "i"
                                </span>
                            </strong>
                            <Show when=move || local.get().is_fork()>
                                <span
                                    class="cloud-badge cloud-badge-fork"
                                    tabindex="0"
                                    data-tooltip=move || {
                                        let info = local.get();
                                        let base = info.forked_from.unwrap_or_default();
                                        if info.ephemeral_if_unmodified {
                                            format!("Copy-on-write fork of {base} (discarded on clean shutdown if unchanged)")
                                        } else {
                                            format!("Modified fork of {base} (saved)")
                                        }
                                    }
                                >
                                    "Fork"
                                </span>
                            </Show>
                        </header>
                        <dl class="cloud-meta-list">
                            <div>
                                <dt>"Account"</dt>
                                <dd>{move || {
                                    let info = local.get();
                                    format!("{} (uid={}, gid={})", info.username, info.uid, info.gid)
                                }}</dd>
                            </div>
                            <div>
                                <dt>"Home"</dt>
                                <dd>{move || local.get().home}</dd>
                            </div>
                            <Show when=move || local.get().root_volume_uuid.is_some()>
                                <div>
                                    <dt>"Root volume"</dt>
                                    <dd data-tooltip=move || local.get().root_volume_uuid.unwrap_or_default()>
                                        {move || {
                                            local
                                                .get()
                                                .root_volume_uuid
                                                .as_deref()
                                                .map(|id| short_volume_id(id).to_owned())
                                                .unwrap_or_default()
                                        }}
                                    </dd>
                                </div>
                            </Show>
                        </dl>
                        <div class="cloud-panel-actions">
                            {on_switch_local_user.map(|cb| {
                                view! {
                                    <button
                                        type="button"
                                        class="cloud-btn-secondary"
                                        on:click=move |_| {
                                            open.set(false);
                                            cb.run(());
                                        }
                                    >
                                        "Switch local user"
                                    </button>
                                }
                            })}
                            {on_open_boot_profile.map(|cb| {
                                view! {
                                    <button
                                        type="button"
                                        class="cloud-btn-secondary"
                                        on:click=move |_| {
                                            open.set(false);
                                            cb.run(());
                                        }
                                    >
                                        "Volumes & boot profile"
                                    </button>
                                }
                            })}
                        </div>
                    </div>

                    <div class="cloud-panel-section cloud-panel-remote">
                        <header class="cloud-panel-heading">
                            <strong>"Cloud Account"</strong>
                            <span
                                class="cloud-badge"
                                data-tooltip=move || if cloud.get().signed_in {
                                    "Authenticated Cloud session"
                                } else {
                                    ""
                                }
                            >
                                {move || if cloud.get().signed_in { "Connected" } else { "Offline / Signed out" }}
                            </span>
                        </header>

                        <Show
                            when=move || cloud.get().signed_in
                            fallback=move || {
                                view! {
                                    <div
                                        class="cloud-auth-tabs"
                                        role="tablist"
                                        aria-label="Cloud authentication mode"
                                    >
                                        <button
                                            type="button"
                                            role="tab"
                                            class="cloud-auth-tab"
                                            class:active=move || auth_tab.get() == "signin"
                                            aria-selected=move || (auth_tab.get() == "signin").to_string()
                                            data-cloud-tab="signin"
                                            disabled=move || cloud.get().busy
                                            on:click=move |_| {
                                                auth_tab.set("signin");
                                                confirm_password.set(String::new());
                                                validation_error.set(None);
                                            }
                                        >
                                            "Sign in"
                                        </button>
                                        <button
                                            type="button"
                                            role="tab"
                                            class="cloud-auth-tab"
                                            class:active=move || auth_tab.get() == "register"
                                            aria-selected=move || (auth_tab.get() == "register").to_string()
                                            data-cloud-tab="register"
                                            disabled=move || cloud.get().busy
                                            on:click=move |_| {
                                                auth_tab.set("register");
                                                password.set(String::new());
                                                confirm_password.set(String::new());
                                                validation_error.set(None);
                                            }
                                        >
                                            "Create account"
                                        </button>
                                    </div>

                                    <form
                                        class="cloud-signin-form"
                                        on:submit=move |event| {
                                            event.prevent_default();
                                            if auth_tab.get_untracked() == "register" {
                                                submit_register();
                                            } else {
                                                submit_sign_in();
                                            }
                                        }
                                    >
                                        <Show when=move || auth_tab.get() == "register" && !reg_policy().registration_enabled>
                                            <p
                                                class="cloud-panel-note cloud-register-disabled-note"
                                                role="status"
                                            >
                                                {move || reg_policy().disabled_note()}
                                            </p>
                                        </Show>

                                        <Show
                                            when=move || auth_tab.get() == "register"
                                            fallback=move || view! {
                                                <label for="cloud-auth-user">"Username"</label>
                                                <input
                                                    id="cloud-auth-user"
                                                    name="cloud_username"
                                                    autocomplete="username"
                                                    required
                                                    maxlength="64"
                                                    disabled=move || cloud.get().busy
                                                    prop:value=move || username.get()
                                                    on:input=move |e| username.set(event_target_value(&e))
                                                />
                                                <label for="cloud-auth-pass">"Password"</label>
                                                <input
                                                    id="cloud-auth-pass"
                                                    name="cloud_password"
                                                    type="password"
                                                    autocomplete="current-password"
                                                    required
                                                    disabled=move || cloud.get().busy
                                                    prop:value=move || password.get()
                                                    on:input=move |e| password.set(event_target_value(&e))
                                                />
                                            }
                                        >
                                            <label for="cloud-reg-user">
                                                "Username"
                                                <span
                                                    class="info-tip"
                                                    tabindex="0"
                                                    role="img"
                                                    aria-label="More info"
                                                    data-tooltip="Lowercase letter followed by up to 31 lowercase letters, digits, _ or -. Reserved names (root, admin, system, guest, root-*) are disallowed."
                                                >
                                                    "i"
                                                </span>
                                            </label>
                                            <input
                                                id="cloud-reg-user"
                                                name="cloud_reg_username"
                                                autocomplete="username"
                                                required
                                                maxlength="32"
                                                pattern="[a-z][a-z0-9_-]{0,31}"
                                                placeholder="e.g. alice"
                                                disabled=move || cloud.get().busy
                                                prop:value=move || username.get()
                                                on:input=move |e| {
                                                    username.set(event_target_value(&e));
                                                    validation_error.set(None);
                                                }
                                            />
                                            <Show when=move || username_register_hint().is_some()>
                                                <p class="cloud-panel-error" role="alert">
                                                    {move || username_register_hint().unwrap_or_default()}
                                                </p>
                                            </Show>
                                            <label for="cloud-reg-pass">"Password"</label>
                                            <input
                                                id="cloud-reg-pass"
                                                name="cloud_reg_password"
                                                type="password"
                                                autocomplete="new-password"
                                                required
                                                maxlength="512"
                                                placeholder="Create passphrase (stays on device)"
                                                disabled=move || cloud.get().busy
                                                prop:value=move || password.get()
                                                on:input=move |e| {
                                                    password.set(event_target_value(&e));
                                                    validation_error.set(None);
                                                }
                                            />
                                            <label for="cloud-reg-pass-confirm">"Confirm password"</label>
                                            <input
                                                id="cloud-reg-pass-confirm"
                                                name="cloud_reg_password_confirm"
                                                type="password"
                                                autocomplete="new-password"
                                                required
                                                maxlength="512"
                                                placeholder="Re-enter password"
                                                disabled=move || cloud.get().busy
                                                prop:value=move || confirm_password.get()
                                                on:input=move |e| {
                                                    confirm_password.set(event_target_value(&e));
                                                    validation_error.set(None);
                                                }
                                            />
                                            <Show when=move || password_confirm_hint().is_some()>
                                                <p class="cloud-panel-error" role="alert">
                                                    {move || password_confirm_hint().unwrap_or_default()}
                                                </p>
                                            </Show>
                                            <p class="cloud-panel-note">
                                                "Keys are generated locally "
                                                <span
                                                    class="pqc-badge"
                                                    tabindex="0"
                                                    data-tooltip="CNSA 2.0: ML-KEM-1024 + ML-DSA-87 via Argon2id"
                                                >
                                                    "PQC"
                                                </span>
                                                ". You'll verify a one-time recovery key next."
                                            </p>
                                        </Show>

                                        <fieldset class="cloud-scope-toggles" disabled=move || cloud.get().busy>
                                            <legend>"Requested scopes"</legend>
                                            <p class="cloud-panel-note cloud-scope-note">
                                                {CLOUD_MOUNT_EXPLICIT_NOTE}
                                            </p>
                                            <label>
                                                <input
                                                    type="checkbox"
                                                    name="cloud_fs"
                                                    prop:checked=move || scope_cloud_fs.get()
                                                    on:change=move |e| scope_cloud_fs.set(event_target_checked(&e))
                                                />
                                                "Cloud filesystem (/mnt/cloud)"
                                            </label>
                                            <label>
                                                <input
                                                    type="checkbox"
                                                    prop:checked=move || scope_archive.get()
                                                    on:change=move |e| scope_archive.set(event_target_checked(&e))
                                                />
                                                "Device: /dev/archive"
                                            </label>
                                            <label>
                                                <input
                                                    type="checkbox"
                                                    prop:checked=move || scope_media.get()
                                                    on:change=move |e| scope_media.set(event_target_checked(&e))
                                                />
                                                "Device: /dev/media"
                                            </label>
                                            <label>
                                                <input
                                                    type="checkbox"
                                                    prop:checked=move || scope_snd.get()
                                                    on:change=move |e| scope_snd.set(event_target_checked(&e))
                                                />
                                                "Device: /dev/snd"
                                            </label>
                                            <label>
                                                <input
                                                    type="checkbox"
                                                    prop:checked=move || scope_containers.get()
                                                    on:change=move |e| scope_containers.set(event_target_checked(&e))
                                                />
                                                "Remote containers"
                                            </label>
                                            <label>
                                                <input
                                                    type="checkbox"
                                                    prop:checked=move || scope_relay.get()
                                                    on:change=move |e| scope_relay.set(event_target_checked(&e))
                                                />
                                                "Shared-mount relay"
                                            </label>
                                            <label><input type="checkbox" prop:checked=move || volumes.get()
                                                on:change=move |e| volumes.set(event_target_checked(&e))/>"Volumes"</label>
                                            <label class="cloud-scope-text">"Volume IDs (optional)"
                                                <input type="text" placeholder="vol-1, vol-2" disabled=move || !volumes.get() prop:value=move || volume_ids.get()
                                                    on:input=move |e| volume_ids.set(event_target_value(&e))/>
                                            </label>
                                            <label><input type="checkbox" disabled=move || !volumes.get() prop:checked=move || volumes_ro.get()
                                                on:change=move |e| volumes_ro.set(event_target_checked(&e))/>"Read-only volumes"</label>
                                        </fieldset>

                                        <Show when=move || validation_error.get().as_deref().is_some_and(|e| !e.is_empty())>
                                            <p class="cloud-panel-error" role="alert">
                                                {move || validation_error.get().unwrap_or_default()}
                                            </p>
                                        </Show>

                                        <Show
                                            when=move || auth_tab.get() == "register"
                                            fallback=move || view! {
                                                <button
                                                    type="submit"
                                                    class="primary cloud-btn-signin"
                                                    disabled=move || cloud.get().busy
                                                >
                                                    {move || if cloud.get().busy { "Signing in…" } else { "Sign in to Cloud" }}
                                                </button>
                                            }
                                        >
                                            <button
                                                type="submit"
                                                class="primary cloud-btn-register"
                                                disabled=move || {
                                                    cloud.get().busy
                                                        || !reg_policy().registration_enabled
                                                        || on_register.is_none()
                                                }
                                            >
                                                {move || if cloud.get().busy { "Creating account…" } else { "Create Cloud account" }}
                                            </button>
                                        </Show>
                                    </form>
                                }
                            }
                        >
                            <div class="cloud-connected-summary">
                                <p>
                                    "Signed in as "
                                    <strong>{move || cloud.get().cloud_user.unwrap_or_else(|| "cloud".into())}</strong>
                                </p>
                                <p class="cloud-scope-summary">
                                    {move || {
                                        let state = cloud.get();
                                        let mut parts = Vec::new();
                                        if state.scope.cloud_fs {
                                            parts.push(if state.cloud_mount_active {
                                                "/mnt/cloud (mounted)".to_owned()
                                            } else {
                                                "cloud_fs".to_owned()
                                            });
                                        }
                                        if !state.scope.devices.is_empty() {
                                            parts.push(format!("devices: {}", state.scope.devices.join(", ")));
                                        }
                                        if state.scope.containers {
                                            parts.push("containers".to_owned());
                                        }
                                        if state.scope.volumes {
                                            parts.push(if state.scope.volumes_ro { "Volumes (read-only)" } else { "Volumes" }.to_owned());
                                        }
                                        if state.scope.relay {
                                            parts.push("relay".to_owned());
                                        }
                                        if parts.is_empty() {
                                            "No active remote scopes".to_owned()
                                        } else {
                                            parts.join(" · ")
                                        }
                                    }}
                                </p>
                                <p class="cloud-panel-note">
                                    "Signing out unmounts /mnt/cloud and revokes Cloud tokens without stopping local apps."
                                </p>
                                <button
                                    type="button"
                                    class="cloud-btn-signout"
                                    disabled=move || cloud.get().busy
                                    on:click=move |_| on_sign_out.run(())
                                >
                                    {move || if cloud.get().busy { "Signing out…" } else { "Sign out of Cloud" }}
                                </button>
                            </div>
                        </Show>

                        <Show when=move || cloud.get().error.as_deref().is_some_and(|e| !e.is_empty())>
                            <p class="cloud-panel-error" role="alert">
                                {move || cloud.get().error.unwrap_or_default()}
                            </p>
                        </Show>
                        <Show when=move || cloud.get().notice.as_deref().is_some_and(|n| !n.is_empty())>
                            <p class="cloud-panel-status" role="status">
                                {move || cloud.get().notice.unwrap_or_default()}
                            </p>
                        </Show>
                    </div>
                </section>
            </Show>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pill_label_keeps_local_and_cloud_identity_distinct() {
        assert_eq!(
            format_pill_label("user", None),
            "Local: user · Cloud: Signed out"
        );
        assert_eq!(
            format_pill_label("user", Some("")),
            "Local: user · Cloud: Signed out"
        );
        assert_eq!(
            format_pill_label("user", Some("alice@cloud")),
            "Local: user · Cloud: alice@cloud"
        );
        assert_eq!(short_volume_id("12345678-9abc-def0"), "12345678");
    }

    #[test]
    fn requested_scope_builder_maps_checkboxes_faithfully() {
        let scope = build_requested_scope(
            true,
            true,
            false,
            true,
            true,
            false,
            (true, "data, work  backup", true),
        );
        assert!(scope.volumes && scope.volumes_ro);
        assert_eq!(scope.volume_ids, ["data", "work", "backup"]);
        assert!(scope.cloud_fs);
        assert_eq!(scope.devices, vec!["archive", "snd"]);
        assert!(scope.containers);
        assert!(!scope.relay);

        let empty = build_requested_scope(
            false,
            false,
            false,
            false,
            false,
            false,
            (false, "", false),
        );
        assert!(empty.is_empty());
    }

    #[test]
    fn default_scope_cloud_fs_is_opt_in_and_registration_defaults_closed() {
        const { assert!(!DEFAULT_SCOPE_CLOUD_FS) };
        let policy = CloudRegistrationPolicy::default();
        assert_eq!(policy.registration_mode, "closed");
        assert!(!policy.registration_enabled);
        assert_eq!(
            policy.disabled_note(),
            "Account registration is currently disabled by server policy."
        );
        let invite = CloudRegistrationPolicy::from_status(Some("invite"), Some(false));
        assert_eq!(invite.registration_mode, "invite");
        assert!(!invite.registration_enabled);
        assert!(invite.disabled_note().contains("requires an invitation"));
        let open = CloudRegistrationPolicy::from_status(Some("OPEN"), Some(true));
        assert_eq!(open.registration_mode, "open");
        assert!(open.registration_enabled);
    }

    #[test]
    fn reserved_and_invalid_registration_usernames_are_rejected() {
        for name in [
            "root",
            "ROOT",
            "Admin",
            "administrator",
            "system",
            "sysadmin",
            "operator",
            "official",
            "support",
            "security",
            "guest",
            "nobody",
            "root-0",
            "ROOT-admin",
            " root-backup ",
        ] {
            assert!(is_reserved_cloud_username(name), "expected reserved: {name}");
            assert!(validate_registration_username(name).is_err());
        }
        for allowed in ["alice", "bob_42", "charlie-1", "rooter", "my-root", "a"] {
            assert!(!is_reserved_cloud_username(allowed), "unexpected reserved: {allowed}");
            assert_eq!(validate_registration_username(allowed), Ok(allowed.into()));
        }
        for bad_syntax in ["", "1alice", "_alice", "-alice", "Alice", "a.b", &"a".repeat(33)] {
            assert!(validate_registration_username(bad_syntax).is_err(), "expected invalid syntax: {bad_syntax}");
        }
    }

    #[test]
    fn registration_password_validation_checks_non_empty_bounds_and_equality() {
        assert!(validate_registration_passwords("", "").is_err());
        assert!(validate_registration_passwords("secret", "").is_err());
        assert!(validate_registration_passwords("secret", "other").is_err());
        assert!(validate_registration_passwords("bad\0pw", "bad\0pw").is_err());
        let too_long = "x".repeat(MAX_PASSPHRASE_BYTES + 1);
        assert!(validate_registration_passwords(&too_long, &too_long).is_err());
        assert_eq!(
            validate_registration_passwords("Pass-1234!", "Pass-1234!"),
            Ok(())
        );
    }
}
