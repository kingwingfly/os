//! PID 1 System Service Manager (`/usr/bin/init`) and Per-User Service Manager
//! (`/usr/bin/init --user [uid]`, `#57` `L3d`, Contract v2 §2.8, §2.15).
//!
//! - System PID 1 mode:
//!   - Loads built-in units from `/usr/lib/os/units/*.json` (fallback `default_system_units()`)
//!     plus overrides in `/etc/services/*.json`, instantiates `user-session@<default_uid>.service`
//!     and `devattach@{archive,media,snd}.service`.
//!   - Binds `/run/init/notify.sock` (`SOCK_DGRAM`, mode `0666`, strictly `SO_PEERCRED`-checked
//!     `cred.pid == unit.pid`) and `/run/init/control.sock` (`SOCK_STREAM`, mode `0666`, mutating
//!     operations strictly require kernel `SO_PEERCRED` `cred.uid == 0`).
//!   - Activates `multi-user.target` offline (optional `cloud.mount` / `cloud-online.target` never
//!     block boot), writes `/run/os/boot-healthy` on `MarkBootHealthy`, reaps all children via
//!     `waitpid2(-1, WNOHANG)`, and executes ordered reverse shutdown + unmount + `/run/os/shutdown`
//!     on `Poweroff`/`Reboot`/`SIGTERM`.
//! - Per-user mode (`--user [uid]`):
//!   - Runs strictly attenuated under `ServiceManager::new_user(uid, graph)` (non-root only),
//!     binds `/run/user/<uid>/notify.sock` & `/run/user/<uid>/manager.sock` (`0600`), verifies
//!     `SO_PEERCRED.uid == uid`, rejects `grant.user` elevation and `Poweroff`/`Reboot` with
//!     `EPERM`, and notifies PID 1 readiness over `NOTIFY_SOCKET`.
#[allow(dead_code)]
mod notify;

#[cfg_attr(not(target_os = "wasi"), allow(dead_code))]
mod helpers {
    use abi::Errno;
    use os_services::control::{
        ControlRequest, ControlResponse, MAX_CONTROL_FRAME_BYTES, PeerCred, UnitResourceTelemetry,
        UnitStatusView, authorize_control, decode_request_frame, encode_response_frame,
    };
    use os_services::graph::{CLOUD_DEVICE_INSTANCES, GraphError, UnitGraph};
    use os_services::manager::{ManagerAction, ServiceManager, UnitState};
    use os_services::unit::{
        FailurePolicy, ResourceLimits, UnitKind, UnitSpec, split_template_instance,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{self, Read, Write};
    use std::path::Path;
    use std::time::{Duration, Instant};

    /// Path where Stage 1 `switch_root` retains a verified rescue binary across the pivot.
    /// Stage 2 PID 1 unlinks it cleanly on startup once PID 1 is alive.
    pub const RETAINED_RESCUE_PATH: &str = "/run/os/.rescue";

    /// Directory holding mutable system service enablement state off read-only `/etc`
    /// (Phase 4 #135). Created lazily on enable/disable with mode `0755` owned by `root:root`.
    pub const SYSTEM_ENABLED_DIR: &str = "/var/lib/os/services";

    /// Persistent system service enablement overrides file (Phase 4 #135).
    pub const SYSTEM_ENABLED_PATH: &str = "/var/lib/os/services/.enabled.json";

    /// Targets unmounted by PID 1 during `CloseCleanRoot`.
    pub const SHUTDOWN_UNMOUNT_TARGETS: &[&str] = &["/mnt/cloud", "/tmp", "/usr"];

    /// Runtime directories created early in Stage 2 PID 1 boot (`0o755`, owned by `root:root`).
    pub const STAGE2_EARLY_RUN_DIRS: &[(&str, u16)] = &[
        ("/run", 0o755),
        ("/run/init", 0o755),
        ("/run/os", 0o755),
        ("/run/user", 0o755),
        ("/run/systemd", 0o755),
        ("/run/log", 0o755),
        ("/run/log/systemd", 0o755),
    ];

    #[derive(Clone, Default)]
    struct FailedUnit {
        message: String,
        enabled: bool,
        required: bool,
        wanted_by: Vec<String>,
    }

    impl FailedUnit {
        fn status(&self, name: &str) -> UnitStatusView {
            let kind = if name.ends_with(".target") {
                UnitKind::Target
            } else if name.ends_with(".mount") {
                UnitKind::Mount
            } else {
                UnitKind::Service
            };
            UnitStatusView {
                name: name.to_owned(),
                kind,
                state: UnitState::Failed.as_str().into(),
                enabled: self.enabled,
                pid: None,
                attempts: 0,
                status_text: None,
                last_error: Some(self.message.clone()),
                cgroup: None,
                resources: None,
            }
        }
    }

    #[derive(Default)]
    pub struct FailedUnits(BTreeMap<String, FailedUnit>);

    impl FailedUnits {
        fn record(&mut self, name: String, message: String, replaced: Option<UnitSpec>) {
            eprintln!("init: {name}: {message}");
            let failure = self.0.entry(name).or_default();
            failure.message = message;
            if let Some(spec) = replaced {
                // Retain activation metadata for status and the boot health barrier.
                // No executable or grant from the shadowed unit enters the runnable graph.
                failure.enabled = spec.enabled;
                failure.required = spec.failure_policy == FailurePolicy::Required;
                failure.wanted_by = spec.wanted_by;
            }
        }

        pub fn record_mandatory_boot_failure(&mut self, name: &str, message: String) {
            eprintln!("init: {name}: {message}");
            let failure = self.0.entry(name.to_owned()).or_default();
            failure.message = message;
            failure.enabled = true;
            failure.required = true;
            if !failure.wanted_by.iter().any(|w| w == "multi-user.target") {
                failure.wanted_by.push("multi-user.target".to_owned());
            }
        }

        fn get(&self, unit: &str, graph: &UnitGraph) -> Option<&FailedUnit> {
            self.0.get(unit).or_else(|| {
                if graph.unit(unit).is_some() {
                    return None;
                }
                let (template, _) = split_template_instance(unit)?;
                self.0.get(&template)
            })
        }

        pub fn permits_boot_health(&self, manager: &ServiceManager) -> bool {
            if self.0.contains_key("boot-complete.target") {
                return false;
            }
            if !self.0.values().any(|f| f.required) {
                return true;
            }
            let graph = manager.graph();
            let Ok(plan) = graph.start_plan_for_with_enabled("multi-user.target", true, |name| {
                manager.unit_runtime(name).is_some_and(|r| r.enabled)
            }) else {
                return false;
            };
            !self.0.iter().any(|(name, f)| {
                f.required
                    && plan.iter().any(|root| {
                        (f.enabled && f.wanted_by.contains(root))
                            || graph.unit(root).is_some_and(|s| s.wants.contains(name))
                    })
            })
        }

        pub fn boot_target(
            &self,
            manager: &mut ServiceManager,
            target: &str,
        ) -> Result<(), String> {
            if !self.0.contains_key(target) {
                manager.boot_target(target).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
    }

    /// Gates publication of `/run/os/boot-healthy` so PID 1 refuses to mark boot healthy while
    /// Stage 2 `_netdev` extension auto-merge is deferred (`R4-H8`), re-verifies live required
    /// unit health when deferred Stage 2 merge succeeds (`R5-M18`), latches
    /// `boot_healthy_published = true` ONLY AFTER writing `/run/os/boot-healthy` succeeds
    /// (`R5-L8`), and tracks automatic `BOOT_IOC_BLESS` completion once `boot-complete.target`
    /// is active (Phase 5 #136).
    #[derive(Clone, Copy, Debug, Default)]
    pub struct BootHealthGate {
        pub is_system: bool,
        pub stage2_ext_deferred: bool,
        pub boot_healthy_requested: bool,
        pub boot_healthy_published: bool,
        pub boot_blessed: bool,
    }

    impl BootHealthGate {
        pub fn new(is_system: bool, stage2_ext_deferred: bool) -> Self {
            Self {
                is_system,
                stage2_ext_deferred,
                boot_healthy_requested: false,
                boot_healthy_published: false,
                boot_blessed: false,
            }
        }

        pub fn permits_publish(&self, failed: &FailedUnits, manager: &ServiceManager) -> bool {
            self.is_system
                && !self.stage2_ext_deferred
                && failed.permits_boot_health(manager)
                && manager.is_boot_healthy()
        }

        /// True when `boot-complete.target` is active (or absent from a minimal synthetic test
        /// graph that does not register `boot-complete.target`).
        pub fn boot_complete_active(manager: &ServiceManager) -> bool {
            if manager.graph().unit("boot-complete.target").is_some() {
                manager.unit_state("boot-complete.target") == Some(UnitState::Active)
            } else {
                true
            }
        }

        /// Invoke `bless_fn` (`BOOT_IOC_BLESS`) right after `/run/os/boot-healthy` has been
        /// published AND `boot-complete.target` is active, latching `boot_blessed = true` only
        /// on `Ok(())`.
        pub fn bless_if_ready<F>(
            &mut self,
            failed: &FailedUnits,
            manager: &ServiceManager,
            bless_fn: F,
        ) -> Result<bool, String>
        where
            F: FnOnce() -> Result<(), String>,
        {
            if !self.boot_blessed
                && self.boot_healthy_published
                && self.permits_publish(failed, manager)
                && Self::boot_complete_active(manager)
            {
                bless_fn()?;
                self.boot_blessed = true;
                Ok(true)
            } else {
                Ok(false)
            }
        }

        /// Record `ManagerAction::MarkBootHealthy` and attempt to publish `/run/os/boot-healthy`
        /// via `write_fn`, latching `boot_healthy_published = true` ONLY AFTER `write_fn` returns
        /// `Ok(())` (`R4-H8` / `R5-M18` / `R5-L8`).
        pub fn on_mark_boot_healthy<F>(
            &mut self,
            failed: &FailedUnits,
            manager: &ServiceManager,
            write_fn: F,
        ) -> bool
        where
            F: FnOnce() -> io::Result<()>,
        {
            self.boot_healthy_requested = true;
            self.try_publish_with(failed, manager, write_fn)
        }

        /// Clear `stage2_ext_deferred` after deferred `_netdev` Stage 2 extension auto-merge
        /// succeeds and attempt to publish `/run/os/boot-healthy` ONLY if required units are
        /// STILL live/active (`manager.is_boot_healthy()`) and `write_fn` returns `Ok(())`
        /// (`R4-H8` / `R5-M18` / `R5-L8`).
        pub fn on_deferred_stage2_ext_succeeded<F>(
            &mut self,
            failed: &FailedUnits,
            manager: &ServiceManager,
            write_fn: F,
        ) -> bool
        where
            F: FnOnce() -> io::Result<()>,
        {
            self.stage2_ext_deferred = false;
            if self.boot_healthy_requested || manager.is_boot_healthy() {
                self.try_publish_with(failed, manager, write_fn)
            } else {
                false
            }
        }

        /// Retry publishing `/run/os/boot-healthy` if boot health was previously requested and
        /// has not yet been durably written (e.g. after a transient write error `R5-L8` or
        /// recovery of a required unit `R5-M18`).
        pub fn retry_publish_if_pending<F>(
            &mut self,
            failed: &FailedUnits,
            manager: &ServiceManager,
            write_fn: F,
        ) -> bool
        where
            F: FnOnce() -> io::Result<()>,
        {
            if !self.boot_healthy_published
                && (self.boot_healthy_requested || manager.is_boot_healthy())
            {
                self.try_publish_with(failed, manager, write_fn)
            } else {
                false
            }
        }

        /// Clear published state when a mandatory post-boot/`_netdev` failure invalidates health.
        pub fn on_mandatory_failure(&mut self) {
            self.boot_healthy_published = false;
            self.boot_blessed = false;
        }

        fn try_publish_with<F>(
            &mut self,
            failed: &FailedUnits,
            manager: &ServiceManager,
            write_fn: F,
        ) -> bool
        where
            F: FnOnce() -> io::Result<()>,
        {
            if !self.boot_healthy_published && self.permits_publish(failed, manager) {
                match write_fn() {
                    Ok(()) => {
                        self.boot_healthy_published = true;
                        true
                    }
                    Err(err) => {
                        eprintln!("init: failed to publish /run/os/boot-healthy: {err}");
                        false
                    }
                }
            } else {
                false
            }
        }
    }

    /// Apply a systemd-style `<unit>.d/*.conf` drop-in snippet to `spec`.
    ///
    /// Currently supports `[Service]` `LoadCredentialEncrypted=<name>[:<path>]` (an empty value
    /// resets the unit's `load_credential_encrypted` list). Unknown sections, unknown keys, or
    /// malformed directives fail closed.
    pub fn apply_service_dropin_conf(spec: &mut UnitSpec, text: &str) -> Result<(), String> {
        let mut section: Option<&str> = None;
        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = line[1..line.len() - 1].trim();
                if sec != "Service" {
                    return Err(format!(
                        "line {line_no}: unsupported drop-in section '[{sec}]' (expected [Service])"
                    ));
                }
                section = Some(sec);
                continue;
            }
            let Some(active_section) = section else {
                return Err(format!(
                    "line {line_no}: directive outside section header"
                ));
            };
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                return Err(format!(
                    "line {line_no}: drop-in directive missing '=' separator"
                ));
            };
            let key = raw_key.trim();
            let val = raw_val.trim();
            match (active_section, key) {
                ("Service", "LoadCredentialEncrypted") => {
                    if val.is_empty() {
                        spec.load_credential_encrypted.clear();
                    } else {
                        let parsed = os_services::unit::parse_load_credential_encrypted_entry(val)
                            .map_err(|e| format!("line {line_no}: {e}"))?;
                        spec.load_credential_encrypted.push(parsed);
                    }
                }
                _ => {
                    return Err(format!(
                        "line {line_no}: unsupported drop-in key '{key}' in [{active_section}]"
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn load_units_from_dir(
        dir: &Path,
        units: &mut BTreeMap<String, UnitSpec>,
        failed: &mut FailedUnits,
        manager_uid: u32,
        packaged: bool,
    ) -> Result<(), String> {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("read {}: {e}", dir.display())),
        };
        let mut paths = Vec::new();
        let mut dropin_dirs: Vec<(String, std::path::PathBuf)> = Vec::new();
        for entry in entries {
            let path = entry
                .map_err(|e| format!("read {}: {e}", dir.display()))?
                .path();
            let fname = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            if fname.starts_with('.') {
                continue;
            }
            if path.extension().is_some_and(|e| e == "json") {
                paths.push(path);
            } else if let Some(unit_name) = fname.strip_suffix(".d")
                && [".service", ".mount", ".target"]
                    .iter()
                    .any(|s| unit_name.ends_with(s))
                && path.is_dir()
            {
                dropin_dirs.push((unit_name.to_owned(), path));
            }
        }
        paths.sort();
        dropin_dirs.sort_by(|a, b| a.0.cmp(&b.0));
        for path in paths {
            let stem = path.file_stem().unwrap_or_default().to_string_lossy();
            let canonical = [".service", ".mount", ".target"]
                .iter()
                .any(|s| stem.ends_with(s));
            let mut name = if canonical {
                stem.to_string()
            } else {
                format!("{stem}.service")
            };
            let result = (|| {
                let mut bytes = Vec::new();
                fs::File::open(&path)
                    .and_then(|f| {
                        f.take(os_services::unit::MAX_UNIT_SPEC_BYTES as u64 + 1)
                            .read_to_end(&mut bytes)
                    })
                    .map_err(|e| e.to_string())?;
                if !canonical {
                    // Older manifests may use an arbitrary JSON filename. Recover the declared
                    // identity even when other fields fail schema or manager validation.
                    #[derive(serde::Deserialize)]
                    struct Identity {
                        name: String,
                    }
                    if let Ok(id) = serde_json::from_slice::<Identity>(&bytes) {
                        name = id.name;
                    }
                }
                let spec = UnitSpec::parse_json(&bytes)?;
                if spec.name != name {
                    return Err(format!("manifest declares '{}' for '{name}'", spec.name));
                }
                if packaged
                    && spec.grant.export_impersonate
                    && let Some(builtin) = units.get(&name)
                    && builtin.grant.export_impersonate
                    && serde_json::to_value(builtin).map_err(|e| e.to_string())?
                        == serde_json::to_value(&spec).map_err(|e| e.to_string())?
                {
                    // The release image serializes the compiled catalog without its private
                    // provenance bit. Only the exact packaged copy can reuse that catalog entry.
                    return Ok(builtin.clone());
                }
                spec.authorize_for_manager(manager_uid)
                    .map_err(|e| e.to_string())?;
                Ok(spec)
            })();
            match result {
                Ok(spec) => {
                    failed.0.remove(&name);
                    units.insert(name, spec);
                }
                Err(error) => {
                    let replaced = units.remove(&name);
                    failed.record(
                        name,
                        format!("invalid override {}: {error}", path.display()),
                        replaced,
                    );
                }
            }
        }
        for (unit_name, dropin_dir) in dropin_dirs {
            let Some(existing) = units.get(&unit_name).cloned() else {
                continue;
            };
            let mut conf_paths = Vec::new();
            let dir_iter = match fs::read_dir(&dropin_dir) {
                Ok(it) => it,
                Err(e) => {
                    let replaced = units.remove(&unit_name);
                    failed.record(
                        unit_name,
                        format!("read drop-in dir {}: {e}", dropin_dir.display()),
                        replaced,
                    );
                    continue;
                }
            };
            let mut read_err = None;
            for entry in dir_iter {
                match entry {
                    Ok(e) => {
                        let p = e.path();
                        let fname = p.file_name().unwrap_or_default().to_string_lossy();
                        if !fname.starts_with('.') && p.extension().is_some_and(|ext| ext == "conf")
                        {
                            conf_paths.push(p);
                        }
                    }
                    Err(e) => {
                        read_err = Some(e.to_string());
                        break;
                    }
                }
            }
            if let Some(err) = read_err {
                let replaced = units.remove(&unit_name);
                failed.record(
                    unit_name,
                    format!("read drop-in dir {}: {err}", dropin_dir.display()),
                    replaced,
                );
                continue;
            }
            if conf_paths.is_empty() {
                continue;
            }
            conf_paths.sort();
            let mut updated = existing;
            let mut dropin_err: Option<(std::path::PathBuf, String)> = None;
            for conf_path in conf_paths {
                let applied = read_to_string_bounded(
                    &conf_path,
                    os_services::unit::MAX_UNIT_SPEC_BYTES,
                )
                .map_err(|e| e.to_string())
                .and_then(|text| apply_service_dropin_conf(&mut updated, &text));
                if let Err(err) = applied {
                    dropin_err = Some((conf_path, err));
                    break;
                }
            }
            let validated = match dropin_err {
                Some((conf_path, err)) => Err(format!(
                    "invalid drop-in {}: {err}",
                    conf_path.display()
                )),
                None => updated
                    .validate()
                    .and_then(|()| {
                        updated
                            .authorize_for_manager(manager_uid)
                            .map_err(|e| e.to_string())
                    })
                    .map_err(|err| {
                        format!(
                            "invalid drop-in under {}: {err}",
                            dropin_dir.display()
                        )
                    }),
            };
            match validated {
                Ok(()) => {
                    units.insert(unit_name, updated);
                }
                Err(msg) => {
                    let replaced = units.remove(&unit_name);
                    failed.record(unit_name, msg, replaced);
                }
            }
        }
        Ok(())
    }

    // Remove invalid graph members and their hard dependents so healthy units and the
    // control socket remain available even when a boot target itself failed to load.
    pub fn build_graph(
        mut units: BTreeMap<String, UnitSpec>,
        failed: &mut FailedUnits,
    ) -> Result<UnitGraph, String> {
        loop {
            match UnitGraph::build(units.values().cloned().collect()) {
                Ok(graph) => return Ok(graph),
                Err(e) => {
                    let message = e.to_string();
                    let names = match e {
                        GraphError::UnknownDependency { unit, .. } => vec![unit],
                        GraphError::Cycle(names) if !names.is_empty() => names,
                        _ => return Err(message),
                    };
                    for name in names {
                        if let Some(spec) = units.remove(&name) {
                            failed.record(name, message.clone(), Some(spec));
                        }
                    }
                }
            }
        }
    }

    pub fn build_system_graph(
        default_uid: u32,
        mut by_name: BTreeMap<String, UnitSpec>,
        failed: &mut FailedUnits,
    ) -> Result<UnitGraph, String> {
        let user_session =
            (default_uid != 0).then(|| format!("user-session@{default_uid}.service"));
        for name in user_session.iter().cloned().chain(
            CLOUD_DEVICE_INSTANCES
                .iter()
                .map(|d| format!("devattach@{d}.service")),
        ) {
            if by_name.contains_key(&name) || failed.0.contains_key(&name) {
                continue;
            }
            let (template, instance) = split_template_instance(&name).unwrap();
            if let Some(tmpl) = by_name.get(&template) {
                match tmpl.instantiate(&instance) {
                    Ok(spec) => {
                        by_name.insert(name, spec);
                    }
                    Err(e) => failed.record(name, e, Some(tmpl.clone())),
                }
            } else if let Some(e) = failed.0.get(&template) {
                failed.0.insert(name, e.clone());
            }
        }
        if let Some(us) = user_session {
            if let Some(multi_user) = by_name.get_mut("multi-user.target") {
                if !multi_user.after.contains(&us) {
                    multi_user.after.push(us.clone());
                }
                if !multi_user.requires.contains(&us) {
                    multi_user.requires.push(us.clone());
                }
            }
            if let Some(cloud_mount) = by_name.get_mut("cloud.mount")
                && !cloud_mount.after.contains(&us)
            {
                cloud_mount.after.push(us);
            }
        }
        build_graph(by_name, failed)
    }

    pub fn apply_enabled_overrides_map(
        graph: &mut UnitGraph,
        overrides: &BTreeMap<String, bool>,
        failed: &mut FailedUnits,
    ) {
        for (unit, &enabled) in overrides {
            if let Some(failure) = failed.0.get_mut(unit) {
                failure.enabled = enabled;
            } else if failed.get(unit, graph).is_none() {
                let _ = graph.set_unit_enabled(unit, enabled);
            }
        }
    }

    /// Maximum size for control/config text files read by PID 1 before string allocation (`R2-M25`).
    pub const MAX_INIT_CONFIG_BYTES: usize = 256 * 1024;

    /// Maximum size for `/proc/self/mountinfo` read by PID 1 (`R2-M25`).
    pub const MAX_MOUNTINFO_BYTES: usize = 1024 * 1024;

    /// Read at most `max_bytes` from `path` using `Read::take(max_bytes + 1)` BEFORE allocating
    /// the full buffer or `String` (`R2-M25`), optionally refusing symlinks (`no_follow`).
    pub fn read_bytes_bounded(
        path: &Path,
        max_bytes: usize,
        no_follow: bool,
    ) -> io::Result<Vec<u8>> {
        if no_follow {
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{} must be a regular file (not symlink)", path.display()),
                ));
            }
        }
        let file = fs::File::open(path)?;
        let limit = (max_bytes as u64).saturating_add(1);
        let mut buf = Vec::new();
        file.take(limit).read_to_end(&mut buf)?;
        if buf.len() > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} exceeds {max_bytes} byte limit (EFBIG)", path.display()),
            ));
        }
        Ok(buf)
    }

    /// Read a UTF-8 file strictly bounded to `max_bytes` BEFORE allocating a `String` (`R2-M25`).
    pub fn read_to_string_bounded(path: &Path, max_bytes: usize) -> io::Result<String> {
        let bytes = read_bytes_bounded(path, max_bytes, false)?;
        String::from_utf8(bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not valid UTF-8", path.display()),
            )
        })
    }

    /// Trigger Stage 2 automatic extension merge (`EXT_IOC_STAGE2_AUTO_MERGE`, `0x5457_0406`) on
    /// `/dev/ext-ctl` right after `mount_system_fstab(false)` completes (`R2-B3`).
    ///
    /// Ignores `Errno::ENOENT` ONLY when `/dev/ext-ctl` does not exist (legacy non-ext hosts).
    /// Any other open error, device mismatch, or ioctl failure returns `Err(...)` so PID 1
    /// records a mandatory boot failure (`stage2-extensions.service`).
    pub fn trigger_stage2_ext_auto_merge_with<F>(mut batch: F) -> Result<(), String>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        let open_reply = batch(&[abi::Call::Open {
            path: abi::ext_ctl::EXT_CTL_DEVICE.to_string(),
            flags: abi::O_RDWR | abi::O_NOFOLLOW,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        }])
        .map_err(|e| format!("open {}: {e}", abi::ext_ctl::EXT_CTL_DEVICE))?;
        let open_val = match open_reply
            .results
            .into_iter()
            .next()
            .ok_or_else(|| "missing /dev/ext-ctl open result".to_string())?
            .into_result()
        {
            Ok(v) => v,
            Err(e) if e.errno == Errno::ENOENT => return Ok(()),
            Err(e) => return Err(format!("open {}: {e}", abi::ext_ctl::EXT_CTL_DEVICE)),
        };
        let fd = open_val["fd"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| "invalid /dev/ext-ctl descriptor".to_string())?;
        let stat = serde_json::from_value::<abi::Stat>(open_val["stat"].clone());
        let is_ext_ctl = stat.is_ok_and(|st| {
            (st.mode & abi::S_IFMT) == abi::S_IFCHR && st.rdev.as_deref() == Some("ext-ctl")
        });
        if !is_ext_ctl {
            let _ = batch(&[abi::Call::Close { fd: fd.into() }]);
            return Err(format!(
                "{} is not the ext-ctl character device",
                abi::ext_ctl::EXT_CTL_DEVICE
            ));
        }
        let arg = serde_json::to_value(abi::ext_ctl::ExtStage2AutoMergeReq::default())
            .map_err(|e| format!("encode EXT_IOC_STAGE2_AUTO_MERGE req: {e}"))?;
        let ioctl_res = batch(&[abi::Call::Ioctl {
            fd: fd.into(),
            request: abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE,
            arg,
        }]);
        let _ = batch(&[abi::Call::Close { fd: fd.into() }]);
        let ioctl_reply =
            ioctl_res.map_err(|e| format!("EXT_IOC_STAGE2_AUTO_MERGE ioctl: {e}"))?;
        let ioctl_val = ioctl_reply
            .results
            .into_iter()
            .next()
            .ok_or_else(|| "missing EXT_IOC_STAGE2_AUTO_MERGE reply".to_string())?
            .into_result()
            .map_err(|e| format!("Stage 2 extension auto-merge failed: {e}"))?;
        let _resp: abi::ext_ctl::ExtStage2AutoMergeResp = serde_json::from_value(ioctl_val)
            .map_err(|e| format!("invalid EXT_IOC_STAGE2_AUTO_MERGE response: {e}"))?;
        Ok(())
    }

    /// Outcome of PID 1 automatic `BOOT_IOC_BLESS` right after `boot-complete.target` and
    /// `/run/os/boot-healthy` publication (`Phase 5 #136`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum BootBlessOutcome {
        /// Legacy host without `/dev/boot-ctl` (`ENOENT` on open).
        NoDevice,
        /// `/dev/boot-ctl` exists but no active boot attempt is tracked.
        NoActiveAttempt,
        /// Current boot attempt was blessed `Good` against its exact `attempt_id`.
        Blessed(Box<abi::boot_ctl::BootBlessResp>),
    }

    fn open_boot_ctl_rw<F>(batch: &mut F) -> Result<Option<u32>, String>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        let open_reply = batch(&[abi::Call::Open {
            path: abi::boot_ctl::BOOT_CTL_DEVICE.to_string(),
            flags: abi::O_RDWR | abi::O_NOFOLLOW,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        }])
        .map_err(|e| format!("open {}: {e}", abi::boot_ctl::BOOT_CTL_DEVICE))?;
        let open_val = match open_reply
            .results
            .into_iter()
            .next()
            .ok_or_else(|| "missing /dev/boot-ctl open result".to_string())?
            .into_result()
        {
            Ok(v) => v,
            Err(e) if e.errno == Errno::ENOENT => return Ok(None),
            Err(e) => return Err(format!("open {}: {e}", abi::boot_ctl::BOOT_CTL_DEVICE)),
        };
        let fd = open_val["fd"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| "invalid /dev/boot-ctl descriptor".to_string())?;
        let stat = serde_json::from_value::<abi::Stat>(open_val["stat"].clone());
        let is_boot_ctl = stat.is_ok_and(|st| {
            (st.mode & abi::S_IFMT) == abi::S_IFCHR && st.rdev.as_deref() == Some("boot-ctl")
        });
        if !is_boot_ctl {
            let _ = batch(&[abi::Call::Close { fd: fd.into() }]);
            return Err(format!(
                "{} is not the boot-ctl character device",
                abi::boot_ctl::BOOT_CTL_DEVICE
            ));
        }
        Ok(Some(fd))
    }

    /// Automatically bless the active boot attempt (`BootBlessAction::Good`) on `/dev/boot-ctl`
    /// right after `BootHealthGate` publishes `/run/os/boot-healthy` and `boot-complete.target`
    /// is active (`Phase 5 #136`).
    ///
    /// Ignores `Errno::ENOENT` ONLY when `/dev/boot-ctl` does not exist (legacy non-boot-ctl
    /// hosts). Reads the active `attempt_id` from `BOOT_IOC_STATUS` (falling back to
    /// `/run/os/boot-attempt.json` via `read_attempt_json`), then invokes `BOOT_IOC_BLESS` with
    /// `expected_attempt_id: Some(attempt_id)`.
    pub fn bless_boot_good_with<F, R>(
        mut batch: F,
        read_attempt_json: R,
    ) -> Result<BootBlessOutcome, String>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
        R: FnOnce() -> io::Result<Option<String>>,
    {
        let Some(fd) = open_boot_ctl_rw(&mut batch)? else {
            return Ok(BootBlessOutcome::NoDevice);
        };

        let result = (|| -> Result<BootBlessOutcome, String> {
            let status_reply = batch(&[abi::Call::Ioctl {
                fd: fd.into(),
                request: abi::boot_ctl::BOOT_IOC_STATUS,
                arg: serde_json::json!({}),
            }])
            .map_err(|e| format!("BOOT_IOC_STATUS ioctl: {e}"))?;
            let status_val = status_reply
                .results
                .into_iter()
                .next()
                .ok_or_else(|| "missing BOOT_IOC_STATUS reply".to_string())?
                .into_result()
                .map_err(|e| format!("BOOT_IOC_STATUS failed: {e}"))?;
            let status_resp: abi::boot_ctl::BootStatusResp = serde_json::from_value(status_val)
                .map_err(|e| format!("invalid BOOT_IOC_STATUS response: {e}"))?;

            let attempt_id = if let Some(active) = status_resp.active_attempt {
                if active.attempt_id == 0 {
                    return Err("BOOT_IOC_STATUS returned invalid attempt_id 0".into());
                }
                active.attempt_id
            } else {
                match read_attempt_json()
                    .map_err(|e| format!("read {}: {e}", abi::boot_ctl::BOOT_ATTEMPT_RUNTIME_PATH))?
                {
                    Some(raw) => {
                        let active: abi::boot_ctl::ActiveBootAttempt = serde_json::from_str(&raw)
                            .map_err(|e| {
                                format!(
                                    "parse {}: {e}",
                                    abi::boot_ctl::BOOT_ATTEMPT_RUNTIME_PATH
                                )
                            })?;
                        if active.attempt_id == 0 {
                            return Err("boot-attempt.json contains invalid attempt_id 0".into());
                        }
                        active.attempt_id
                    }
                    None => return Ok(BootBlessOutcome::NoActiveAttempt),
                }
            };

            let bless_req = abi::boot_ctl::BootBlessReq {
                action: abi::boot_ctl::BootBlessAction::Good,
                expected_attempt_id: Some(attempt_id),
            };
            let arg = serde_json::to_value(&bless_req)
                .map_err(|e| format!("encode BOOT_IOC_BLESS req: {e}"))?;
            let bless_reply = batch(&[abi::Call::Ioctl {
                fd: fd.into(),
                request: abi::boot_ctl::BOOT_IOC_BLESS,
                arg,
            }])
            .map_err(|e| format!("BOOT_IOC_BLESS ioctl: {e}"))?;
            let bless_val = bless_reply
                .results
                .into_iter()
                .next()
                .ok_or_else(|| "missing BOOT_IOC_BLESS reply".to_string())?
                .into_result()
                .map_err(|e| format!("BOOT_IOC_BLESS failed: {e}"))?;
            let bless_resp: abi::boot_ctl::BootBlessResp = serde_json::from_value(bless_val)
                .map_err(|e| format!("invalid BOOT_IOC_BLESS response: {e}"))?;
            if bless_resp.attempt.attempt_id != attempt_id
                || bless_resp.attempt.status != abi::boot_ctl::BootAttemptStatus::Good
            {
                return Err(format!(
                    "BOOT_IOC_BLESS returned unexpected attempt {} status {}",
                    bless_resp.attempt.attempt_id, bless_resp.attempt.status
                ));
            }
            Ok(BootBlessOutcome::Blessed(Box::new(bless_resp)))
        })();

        let _ = batch(&[abi::Call::Close { fd: fd.into() }]);
        result
    }

    /// Invoke `BOOT_IOC_SOFT_REBOOT_EXEC` (`0x5457_0609`) on `/dev/boot-ctl` and validate the
    /// returned [`abi::boot_ctl::BootSoftRebootExecResp`] (`Phase 5 #136`).
    pub fn invoke_boot_ctl_soft_reboot_exec_with<F>(
        mut batch: F,
    ) -> Result<abi::boot_ctl::BootSoftRebootExecResp, String>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        let Some(fd) = open_boot_ctl_rw(&mut batch)? else {
            return Err(format!(
                "{} does not exist (soft-reboot unavailable)",
                abi::boot_ctl::BOOT_CTL_DEVICE
            ));
        };
        let ioctl_res = batch(&[abi::Call::Ioctl {
            fd: fd.into(),
            request: abi::boot_ctl::BOOT_IOC_SOFT_REBOOT_EXEC,
            arg: serde_json::json!({}),
        }]);
        // Kernel closes non-stdio FDs during atomic cutover; best-effort close handles failure
        // paths cleanly and ignores EBADF on success.
        let _ = batch(&[abi::Call::Close { fd: fd.into() }]);
        let ioctl_reply =
            ioctl_res.map_err(|e| format!("BOOT_IOC_SOFT_REBOOT_EXEC ioctl: {e}"))?;
        let ioctl_val = ioctl_reply
            .results
            .into_iter()
            .next()
            .ok_or_else(|| "missing BOOT_IOC_SOFT_REBOOT_EXEC reply".to_string())?
            .into_result()
            .map_err(|e| format!("BOOT_IOC_SOFT_REBOOT_EXEC failed: {e}"))?;
        let resp: abi::boot_ctl::BootSoftRebootExecResp = serde_json::from_value(ioctl_val)
            .map_err(|e| format!("invalid BOOT_IOC_SOFT_REBOOT_EXEC response: {e}"))?;
        let valid_path = resp.reexec_path.starts_with('/')
            && !resp.reexec_path.contains('\0')
            && resp.reexec_path.len() <= abi::PATH_MAX
            && resp.reexec_path != "/"
            && !resp.reexec_path.ends_with('/')
            && resp.reexec_path[1..]
                .split('/')
                .all(|seg| !seg.is_empty() && seg != "." && seg != "..");
        if !valid_path {
            return Err(format!(
                "BOOT_IOC_SOFT_REBOOT_EXEC returned invalid reexec_path '{}'",
                resp.reexec_path
            ));
        }
        if resp.attempt_id == 0 {
            return Err("BOOT_IOC_SOFT_REBOOT_EXEC returned invalid attempt_id 0".into());
        }
        Ok(resp)
    }

    /// Build the PID 1 environment for in-place `execve` after `BOOT_IOC_SOFT_REBOOT_EXEC`,
    /// guaranteeing `OS_SOFT_REBOOT_COUNT=<soft_reboot_count>` is set.
    pub fn build_soft_reboot_env(
        base_env: &[(String, String)],
        soft_reboot_count: u64,
    ) -> Vec<String> {
        let mut map: BTreeMap<String, String> = BTreeMap::new();
        for (k, v) in base_env {
            if !k.is_empty() && !k.contains('=') && !k.contains('\0') && !v.contains('\0') {
                map.insert(k.clone(), v.clone());
            }
        }
        map.entry("PATH".into())
            .or_insert_with(|| "/usr/bin:/bin:/sbin".into());
        map.insert(
            "OS_SOFT_REBOOT_COUNT".into(),
            soft_reboot_count.to_string(),
        );
        map.into_iter().map(|(k, v)| format!("{k}={v}")).collect()
    }

    /// Execute the ordered Stage 2 PID 1 `SoftReboot` cutover sequence after all Stage 2 services
    /// have stopped in reverse dependency order (`Phase 5 #136`):
    /// 1. Tear down all mounted `/run/credentials/*` (`creds::teardown_all_credentials`).
    /// 2. Unlink `/run/os/boot-healthy`.
    /// 3. Close/remove `/run/init/{control,notify}.sock`.
    /// 4. Invoke `BOOT_IOC_SOFT_REBOOT_EXEC` (`0x5457_0609`) on `/dev/boot-ctl`.
    /// 5. Immediately execute in-place `execve(resp.reexec_path)` passing
    ///    `OS_SOFT_REBOOT_COUNT=<resp.soft_reboot_count>`.
    pub fn execute_soft_reboot_cutover_with<TC, UB, CS, B, E>(
        teardown_creds: TC,
        unlink_boot_healthy: UB,
        close_sockets: CS,
        batch: B,
        base_env: &[(String, String)],
        execve_fn: E,
    ) -> Result<(), String>
    where
        TC: FnOnce() -> Result<usize, String>,
        UB: FnOnce(),
        CS: FnOnce(),
        B: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
        E: FnOnce(&str, &[String], &[String]) -> Result<(), String>,
    {
        if let Err(err) = teardown_creds() {
            eprintln!("init: soft-reboot credential teardown warning: {err}");
        }
        unlink_boot_healthy();
        close_sockets();
        let resp = invoke_boot_ctl_soft_reboot_exec_with(batch)?;
        let argv = vec![resp.reexec_path.clone()];
        let env = build_soft_reboot_env(base_env, resp.soft_reboot_count);
        execve_fn(&resp.reexec_path, &argv, &env)
    }

    /// Decision for Stage 2 automatic extension merge right after `mount_system_fstab(false)`
    /// (`R3-H4`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Stage2AutoMergeDecision {
        /// `/var` (and any extension submounts) is mounted or not configured as a separate fstab
        /// mount — invoke `EXT_IOC_STAGE2_AUTO_MERGE` immediately.
        RunNow,
        /// `/var` (or `/var/lib{,/extensions,/confexts}`) is configured as a `_netdev` mount in
        /// `/etc/fstab` and not yet mounted — defer until `mount_system_fstab(true)` succeeds.
        DeferUntilNetdev,
        /// `/etc/fstab` failed to load/validate OR a local `/var` (or `/var/lib{,/extensions,/confexts}`)
        /// mount failed — do NOT invoke `EXT_IOC_STAGE2_AUTO_MERGE` against an unmounted `/var`.
        BlockedByVarMountFailure,
    }

    fn is_var_extension_mount_target(norm_target: &str) -> bool {
        matches!(
            norm_target,
            "/var" | "/var/lib" | "/var/lib/extensions" | "/var/lib/confexts"
        ) || norm_target.starts_with("/var/lib/extensions/")
            || norm_target.starts_with("/var/lib/confexts/")
    }

    fn parse_mountinfo_targets(mountinfo_text: &str) -> std::collections::BTreeSet<String> {
        let mut mounted = std::collections::BTreeSet::new();
        for line in mountinfo_text.lines() {
            let pre = line.split_once(" - ").map_or(line, |(p, _)| p);
            let cols: Vec<&str> = pre.split_whitespace().collect();
            if cols.len() >= 5 {
                let t = abi::mount_ctl::unescape_mountinfo(cols[4]);
                if let Ok(norm) = normalize_fstab_target(&t) {
                    mounted.insert(norm);
                }
            }
        }
        mounted
    }

    /// Inspect `local_fstab_res`, `/etc/fstab` (`None` if unreadable), and post-local
    /// `/proc/self/mountinfo` to decide whether Stage 2 extension auto-merge should run now,
    /// defer until `_netdev` `/var` mounts, or stay blocked on a failed `/var` mount (`R3-H4`).
    pub fn decide_stage2_auto_merge_after_local_fstab(
        fstab_text: Option<&str>,
        mountinfo_after_local: &str,
        local_fstab_res: &Result<(), Vec<String>>,
    ) -> Stage2AutoMergeDecision {
        let Some(fstab) = fstab_text else {
            return Stage2AutoMergeDecision::BlockedByVarMountFailure;
        };
        let mounted = parse_mountinfo_targets(mountinfo_after_local);
        if let Err(errs) = local_fstab_res {
            for err in errs {
                let target_prefix = err.split_once(": ").map_or(err.as_str(), |(p, _)| p).trim();
                if !target_prefix.starts_with('/') {
                    // Unreadable `/etc/fstab`, invalid boot policy, or crypttab status failure.
                    return Stage2AutoMergeDecision::BlockedByVarMountFailure;
                }
                if let Ok(norm) = normalize_fstab_target(target_prefix)
                    && is_var_extension_mount_target(&norm)
                {
                    return Stage2AutoMergeDecision::BlockedByVarMountFailure;
                }
            }
        }

        let mut has_pending_netdev_var = false;
        for entry in abi::boot::parse_fstab(fstab) {
            if entry.is_swap_or_ignore() {
                continue;
            }
            let opts = entry.parsed_options();
            if opts.noauto {
                continue;
            }
            let Ok(norm) = normalize_fstab_target(&entry.file) else {
                continue;
            };
            if is_var_extension_mount_target(&norm) && !mounted.contains(&norm) {
                if opts.netdev {
                    has_pending_netdev_var = true;
                } else {
                    // Local `/var` (even with `nofail`) is not mounted — do NOT run Stage 2 merge!
                    return Stage2AutoMergeDecision::BlockedByVarMountFailure;
                }
            }
        }

        if has_pending_netdev_var {
            Stage2AutoMergeDecision::DeferUntilNetdev
        } else {
            Stage2AutoMergeDecision::RunNow
        }
    }

    /// Execute the post-local-fstab Stage 2 extension auto-merge policy (`R3-H4`).
    /// Returns `(merge_result, deferred_until_netdev)`.
    pub fn run_stage2_auto_merge_after_local_fstab<F>(
        fstab_text: Option<&str>,
        mountinfo_after_local: &str,
        local_fstab_res: &Result<(), Vec<String>>,
        batch: F,
    ) -> (Result<(), String>, bool)
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        match decide_stage2_auto_merge_after_local_fstab(
            fstab_text,
            mountinfo_after_local,
            local_fstab_res,
        ) {
            Stage2AutoMergeDecision::RunNow => (trigger_stage2_ext_auto_merge_with(batch), false),
            Stage2AutoMergeDecision::DeferUntilNetdev => (Ok(()), true),
            Stage2AutoMergeDecision::BlockedByVarMountFailure => (
                Err(
                    "Stage 2 extension auto-merge blocked: /var mount failed during local fstab"
                        .to_string(),
                ),
                false,
            ),
        }
    }

    /// Execute deferred Stage 2 extension auto-merge right after `mount_system_fstab(true)`
    /// mounts `_netdev` `/var` (`R3-H4`). Never invokes `EXT_IOC_STAGE2_AUTO_MERGE` if `_netdev`
    /// fstab failed or `/var` (or `/var/lib{,/extensions,/confexts}`) is still unmounted.
    pub fn run_stage2_auto_merge_after_netdev_fstab<F>(
        fstab_text: Option<&str>,
        mountinfo_after_netdev: &str,
        netdev_fstab_res: &Result<(), Vec<String>>,
        batch: F,
    ) -> Result<(), String>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        if netdev_fstab_res.is_err() {
            return Err(
                "Stage 2 extension auto-merge blocked: _netdev fstab mount failed".to_string(),
            );
        }
        let Some(fstab) = fstab_text else {
            return Err(
                "Stage 2 extension auto-merge blocked: /etc/fstab unreadable".to_string(),
            );
        };
        let mounted = parse_mountinfo_targets(mountinfo_after_netdev);
        for entry in abi::boot::parse_fstab(fstab) {
            if entry.is_swap_or_ignore() {
                continue;
            }
            let opts = entry.parsed_options();
            if opts.noauto {
                continue;
            }
            let Ok(norm) = normalize_fstab_target(&entry.file) else {
                continue;
            };
            if is_var_extension_mount_target(&norm) && !mounted.contains(&norm) {
                return Err(format!(
                    "Stage 2 extension auto-merge blocked: deferred fstab mount '{norm}' is still not mounted"
                ));
            }
        }
        trigger_stage2_ext_auto_merge_with(batch)
    }

    fn lstat_with_batch<F>(path: &str, batch: &mut F) -> io::Result<Option<abi::Stat>>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        let stat_reply = batch(&[abi::Call::Lstat {
            path: path.to_owned(),
        }])?;
        let ret = stat_reply
            .results
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other("missing lstat result"))?;
        match ret.into_result() {
            Ok(val) => {
                let st: abi::Stat =
                    serde_json::from_value(val).map_err(|e| io::Error::other(e.to_string()))?;
                Ok(Some(st))
            }
            Err(e) if e.errno == Errno::ENOENT => Ok(None),
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }

    /// At boot (BEFORE `load_system_graph`), inspect an already-existing system enablement
    /// directory read-only via `lstat` (`B-04` / `R5-H11`):
    /// - If `path` (or any ancestor) does not exist (`ENOENT`), return `Ok(())` with ZERO writes
    ///   so unmodified `ForkOnBusy` `@var` forks remain 100% clean.
    /// - If `path` (or any ancestor) is a symlink or non-directory (or an ancestor is non-root /
    ///   group- or world-writable), fail closed with `PermissionDenied` without mutating.
    /// - If `path` exists as a real directory, invoke `set_system_dir_0755_with_batch` (which
    ///   skips `chown`/`chmod` when already `0:0 0o755`, repairing ONLY unsafe existing dirs).
    pub(super) fn repair_existing_system_enabled_dir_with_batch<F>(
        path: &str,
        mut batch: F,
    ) -> io::Result<()>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        if !path.starts_with('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system enablement directory path must be absolute",
            ));
        }
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system enablement directory path must not be root",
            ));
        }
        let mut prefix = String::new();
        for (idx, seg) in segments.iter().enumerate() {
            prefix.push('/');
            prefix.push_str(seg);
            let is_final = idx + 1 == segments.len();
            match lstat_with_batch(&prefix, &mut batch)? {
                None => return Ok(()),
                Some(st) => {
                    if (st.mode & abi::S_IFMT) != abi::S_IFDIR {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("{prefix} is not a real directory (refusing symlink/non-dir)"),
                        ));
                    }
                    if !is_final && (st.uid != 0 || (st.mode & 0o022) != 0) {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "ancestor {prefix} must be root-owned and not group/world-writable"
                            ),
                        ));
                    }
                }
            }
        }
        set_system_dir_0755_with_batch(path, batch)
    }

    pub(super) fn repair_existing_system_enabled_dir(path: &Path) -> io::Result<()> {
        let Some(path_str) = path.to_str() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "non-UTF-8 system enablement directory path",
            ));
        };
        #[cfg(target_os = "wasi")]
        {
            repair_existing_system_enabled_dir_with_batch(path_str, os_posix::batch)
        }
        #[cfg(all(unix, not(target_os = "wasi")))]
        {
            use std::os::unix::fs::MetadataExt;
            let segments: Vec<&str> = path_str.split('/').filter(|s| !s.is_empty()).collect();
            if !path_str.starts_with('/') || segments.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "system enablement directory path must be absolute",
                ));
            }
            let mut prefix = String::new();
            for (idx, seg) in segments.iter().enumerate() {
                prefix.push('/');
                prefix.push_str(seg);
                let is_final = idx + 1 == segments.len();
                match fs::symlink_metadata(&prefix) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                    Err(e) => return Err(e),
                    Ok(meta) => {
                        if !meta.file_type().is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "{prefix} is not a real directory (refusing symlink/non-dir)"
                                ),
                            ));
                        }
                        if !is_final && (meta.uid() != 0 || (meta.mode() & 0o022) != 0) {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "ancestor {prefix} must be root-owned and not group/world-writable"
                                ),
                            ));
                        }
                    }
                }
            }
            set_system_dir_0755(path_str)
        }
        #[cfg(not(any(unix, target_os = "wasi")))]
        {
            let _ = path_str;
            Ok(())
        }
    }

    /// Verify that a system enablement overrides path (`/var/lib/os/services/.enabled.json`) AND
    /// its parent directory chain are real non-symlinks, owned by `uid == 0`, and NOT
    /// group/world-writable (`(mode & 0o022) == 0`).
    ///
    /// Returns `Ok(false)` on `ENOENT` (zero writes on clean absent `@var` forks, `B-04`),
    /// `Ok(true)` when safe to read, or `Err(PermissionDenied)` when tampered (`R5-H11`).
    pub(super) fn verify_system_enabled_path_with_batch<F>(
        path: &str,
        mut batch: F,
    ) -> io::Result<bool>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        if !path.starts_with('/') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system enablement path must be absolute",
            ));
        }
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segments.len() < 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system enablement path must have a parent directory",
            ));
        }
        let mut prefix = String::new();
        for (idx, seg) in segments.iter().enumerate() {
            prefix.push('/');
            prefix.push_str(seg);
            let is_file = idx + 1 == segments.len();
            match lstat_with_batch(&prefix, &mut batch)? {
                None => return Ok(false),
                Some(st) => {
                    let ftype = st.mode & abi::S_IFMT;
                    if is_file {
                        if ftype != abi::S_IFREG {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("{prefix} must be a regular file (not symlink)"),
                            ));
                        }
                    } else if ftype != abi::S_IFDIR {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("{prefix} must be a real directory (not symlink)"),
                        ));
                    }
                    if st.uid != 0 || (st.mode & 0o022) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!(
                                "{prefix} must be root-owned and not group/world-writable (uid={}, mode={:#o})",
                                st.uid,
                                st.mode & 0o7777
                            ),
                        ));
                    }
                }
            }
        }
        Ok(true)
    }

    #[cfg(all(unix, not(target_os = "wasi")))]
    pub(super) fn verify_system_enabled_path_unix(path: &Path) -> io::Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let path_str = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 enablement path")
        })?;
        verify_system_enabled_path_with_batch(path_str, |calls| {
            let mut results = Vec::with_capacity(calls.len());
            for call in calls {
                match call {
                    abi::Call::Lstat { path: p } => match fs::symlink_metadata(p) {
                        Ok(meta) => {
                            let st = abi::Stat {
                                mode: meta.mode(),
                                uid: meta.uid(),
                                gid: meta.gid(),
                                size: meta.len(),
                                ..abi::Stat::default()
                            };
                            results.push(abi::Return::Ok(
                                serde_json::to_value(st)
                                    .map_err(|e| io::Error::other(e.to_string()))?,
                            ));
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            results.push(abi::Return::Err(abi::Error::new(Errno::ENOENT)));
                        }
                        Err(e) => return Err(e),
                    },
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "unexpected syscall in read-only verify_system_enabled_path_unix",
                        ));
                    }
                }
            }
            Ok(abi::Results { results })
        })
    }

    pub(super) fn read_enabled_overrides_for_system_with_batch<F>(
        path: &Path,
        batch: F,
    ) -> Result<BTreeMap<String, bool>, String>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        let path_str = path
            .to_str()
            .ok_or_else(|| format!("read {}: non-UTF-8 path", path.display()))?;
        match verify_system_enabled_path_with_batch(path_str, batch) {
            Ok(false) => return Ok(BTreeMap::new()),
            Ok(true) => {}
            Err(e) => return Err(format!("read {}: {e}", path.display())),
        }
        match read_bytes_bounded(path, MAX_INIT_CONFIG_BYTES, true) {
            Ok(raw) => {
                serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(format!("read {}: {e}", path.display())),
        }
    }

    pub fn read_enabled_overrides(path: &Path) -> Result<BTreeMap<String, bool>, String> {
        if path == Path::new(SYSTEM_ENABLED_PATH) {
            #[cfg(target_os = "wasi")]
            {
                return read_enabled_overrides_for_system_with_batch(path, os_posix::batch);
            }
            #[cfg(all(unix, not(target_os = "wasi")))]
            {
                match verify_system_enabled_path_unix(path) {
                    Ok(false) => return Ok(BTreeMap::new()),
                    Ok(true) => {}
                    Err(e) => return Err(format!("read {}: {e}", path.display())),
                }
            }
        }
        match read_bytes_bounded(path, MAX_INIT_CONFIG_BYTES, true) {
            Ok(raw) => {
                serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {e}", path.display()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(format!("read {}: {e}", path.display())),
        }
    }

    pub(super) fn ensure_enabled_parent_dir(parent: &Path, is_system: bool) -> io::Result<()> {
        if let Some(parent_str) = parent.to_str()
            && parent_str.starts_with('/')
        {
            if is_system {
                check_fstab_target_no_symlinks(parent_str, &mut host_lstat_is_symlink).map_err(
                    |msg| io::Error::new(io::ErrorKind::PermissionDenied, msg),
                )?;
            } else if host_lstat_is_symlink(parent_str)? == Some(true) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing enablement directory symlink",
                ));
            }
            let mut prefix = String::new();
            for seg in parent_str.split('/').filter(|s| !s.is_empty()) {
                prefix.push('/');
                prefix.push_str(seg);
                match host_lstat_is_symlink(&prefix)? {
                    Some(true) => {
                        if is_system || Path::new(&prefix) == parent {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("refusing symlink component '{prefix}' in enablement dir"),
                            ));
                        }
                    }
                    Some(false) => {}
                    None => {
                        match fs::create_dir(&prefix) {
                            Ok(()) => {}
                            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                                if host_lstat_is_symlink(&prefix)? == Some(true) {
                                    return Err(io::Error::new(
                                        io::ErrorKind::PermissionDenied,
                                        format!(
                                            "refusing symlink component '{prefix}' in enablement dir"
                                        ),
                                    ));
                                }
                            }
                            Err(e) => return Err(e),
                        }
                        if is_system {
                            set_system_dir_0755(&prefix)?;
                        }
                    }
                }
            }
            if is_system {
                let meta = fs::symlink_metadata(parent)?;
                if !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "system enablement parent path is not a directory",
                    ));
                }
                set_system_dir_0755(parent_str)?;
            }
            return Ok(());
        }
        fs::create_dir_all(parent)
    }

    /// Enforce `0:0` ownership and `0o755` permissions on a system directory ONLY when `lstat`
    /// shows ownership or mode actually differs, avoiding unnecessary metadata writes that would
    /// dirty unmodified `ForkOnBusy` `@var` subvolumes (`B-04`).
    pub(super) fn set_system_dir_0755_with_batch<F>(path: &str, mut batch: F) -> io::Result<()>
    where
        F: FnMut(&[abi::Call]) -> io::Result<abi::Results>,
    {
        let stat_reply = batch(&[abi::Call::Lstat {
            path: path.to_owned(),
        }])?;
        let val = stat_reply
            .results
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::other("missing lstat result"))?
            .into_result()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let st: abi::Stat =
            serde_json::from_value(val).map_err(|e| io::Error::other(e.to_string()))?;
        if (st.mode & abi::S_IFMT) != abi::S_IFDIR {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "system enablement parent path is not a directory",
            ));
        }
        let mut calls = Vec::new();
        if st.uid != 0 || st.gid != 0 {
            calls.push(abi::Call::Chown {
                path: path.to_owned(),
                uid: Some(0),
                gid: Some(0),
                nofollow: true,
            });
        }
        if (st.mode & 0o7777) != 0o755 {
            calls.push(abi::Call::Chmod {
                path: path.to_owned(),
                mode: 0o755,
            });
        }
        if calls.is_empty() {
            return Ok(());
        }
        let reply = batch(&calls)?;
        for res in reply.results {
            res.into_result()
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        Ok(())
    }

    pub(super) fn set_system_dir_0755(path: &str) -> io::Result<()> {
        #[cfg(target_os = "wasi")]
        {
            set_system_dir_0755_with_batch(path, os_posix::batch)
        }
        #[cfg(all(unix, not(target_os = "wasi")))]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt, lchown};
            let meta = fs::symlink_metadata(path)?;
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "system enablement parent path is not a directory",
                ));
            }
            if meta.uid() != 0 || meta.gid() != 0 {
                lchown(path, Some(0), Some(0)).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "{path} must be owned by 0:0 (actual {}:{}); chown failed: {e}",
                            meta.uid(),
                            meta.gid()
                        ),
                    )
                })?;
            }
            if (meta.permissions().mode() & 0o7777) != 0o755 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
            }
            Ok(())
        }
        #[cfg(not(any(unix, target_os = "wasi")))]
        {
            let _ = path;
            Ok(())
        }
    }

    pub(super) fn write_enabled_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let is_system = path == Path::new(SYSTEM_ENABLED_PATH);
        ensure_enabled_parent_dir(parent, is_system)?;
        if let Some(path_str) = path.to_str()
            && host_lstat_is_symlink(path_str)? == Some(true)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to overwrite symlinked enablement file",
            ));
        }
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".enabled.tmp.{stamp:x}.{seq}"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        let mut written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        if written.is_ok()
            && is_system
            && let Some(tmp_str) = tmp.to_str()
        {
            #[cfg(target_os = "wasi")]
            {
                written = os_posix::batch(&[
                    abi::Call::Chown {
                        path: tmp_str.to_owned(),
                        uid: Some(0),
                        gid: Some(0),
                        nofollow: true,
                    },
                    abi::Call::Chmod {
                        path: tmp_str.to_owned(),
                        mode: 0o644,
                    },
                ])
                .and_then(|reply| {
                    for res in reply.results {
                        res.into_result()
                            .map_err(|e| io::Error::other(e.to_string()))?;
                    }
                    Ok(())
                });
            }
            #[cfg(all(unix, not(target_os = "wasi")))]
            {
                use std::os::unix::fs::PermissionsExt;
                written = fs::set_permissions(tmp_str, fs::Permissions::from_mode(0o644));
            }
        }
        let result = written.and_then(|()| fs::rename(&tmp, path));
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }

    pub fn save_enabled_override(path: &Path, unit: &str, enabled: bool) -> Result<(), String> {
        let mut map = read_enabled_overrides(path)?;
        map.insert(unit.to_owned(), enabled);
        let bytes = serde_json::to_vec_pretty(&map).map_err(|e| e.to_string())?;
        write_enabled_file(path, &bytes).map_err(|e| format!("save {}: {e}", path.display()))
    }

    fn control_error(errno: Errno, message: String) -> (ControlResponse, Vec<ManagerAction>) {
        (ControlResponse::Error { errno, message }, Vec::new())
    }

    pub fn dispatch_control(
        manager: &mut ServiceManager,
        failed: &FailedUnits,
        path: Option<&Path>,
        peer: PeerCred,
        req: ControlRequest,
        now_ms: u64,
    ) -> (ControlResponse, Vec<ManagerAction>) {
        use ControlRequest::*;
        if let Err(e) = authorize_control(manager.manager_uid(), peer, &req) {
            return control_error(e.errno, e.to_string());
        }
        let name = match &req {
            Start { unit }
            | Stop { unit }
            | Restart { unit }
            | Reload { unit }
            | Enable { unit }
            | Disable { unit }
            | Status { unit: Some(unit) } => Some(unit),
            RegisterUnit { spec } => Some(&spec.name),
            _ => None,
        };
        if let Some(unit) = name
            && let Some(failure) = failed.get(unit, manager.graph())
        {
            if matches!(req, Status { .. }) {
                return (
                    ControlResponse::Unit {
                        unit: failure.status(unit),
                    },
                    Vec::new(),
                );
            }
            return control_error(Errno::EINVAL, format!("{unit} failed: {}", failure.message));
        }
        let toggle = match &req {
            Enable { unit } | Disable { unit } => Some((
                unit.clone(),
                matches!(req, Enable { .. }),
                manager.unit_runtime(unit).map(|rt| rt.enabled),
            )),
            _ => None,
        };
        let (mut response, actions) = manager.handle_control(peer, req, now_ms);
        if let ControlResponse::Units { units } = &mut response {
            units.extend(failed.0.iter().map(|(name, failure)| failure.status(name)));
        }
        if let Some((unit, enabled, previous)) = toggle
            && matches!(response, ControlResponse::Ok { .. })
        {
            let result = path
                .ok_or_else(|| "missing enablement file path".to_owned())
                .and_then(|path| save_enabled_override(path, &unit, enabled));
            if let Err(e) = result {
                // The manager may just have instantiated a template. Its graph spec
                // still holds the original flag, independent of the runtime toggle.
                let previous =
                    previous.unwrap_or_else(|| manager.graph().unit(&unit).unwrap().enabled);
                let undo = if previous {
                    Enable { unit }
                } else {
                    Disable { unit }
                };
                manager.handle_control(peer, undo, now_ms);
                return control_error(Errno::EIO, e);
            }
        }
        (response, actions)
    }

    pub const MAX_CONTROL_CLIENTS: usize = 32;
    pub const CONTROL_CLIENTS_PER_UID: usize = 4;
    pub const ACCEPTS_PER_TICK: usize = 8;
    const CONTROL_IO_CHUNK: usize = 4096;
    pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(3);

    pub struct ControlClient {
        pub peer: PeerCred,
        deadline: Instant,
        rx: Vec<u8>,
        tx: Vec<u8>,
        sent: usize,
    }

    pub fn admit_control<S>(clients: &[(S, ControlClient)], uid: u32, manager_uid: u32) -> bool {
        (manager_uid == 0 || uid == manager_uid)
            && clients.len() < MAX_CONTROL_CLIENTS
            && clients.iter().filter(|(_, c)| c.peer.uid == uid).count() < CONTROL_CLIENTS_PER_UID
    }

    impl ControlClient {
        pub fn new(peer: PeerCred, now: Instant) -> Self {
            Self {
                peer,
                deadline: now + CONTROL_TIMEOUT,
                rx: Vec::new(),
                tx: Vec::new(),
                sent: 0,
            }
        }

        // One receive and one send per client per tick. A trickle of bytes never
        // extends the receive deadline, and a partially sent response is never replayed.
        pub fn service(
            &mut self,
            now: Instant,
            recv: impl FnOnce(&mut [u8]) -> Result<usize, Errno>,
            send: impl FnOnce(&[u8]) -> Result<usize, Errno>,
            dispatch: impl FnOnce(PeerCred, ControlRequest) -> ControlResponse,
        ) -> bool {
            if now >= self.deadline {
                return false;
            }
            if self.tx.is_empty() {
                let mut buf = [0; CONTROL_IO_CHUNK];
                let limit = buf.len().min(MAX_CONTROL_FRAME_BYTES + 1 - self.rx.len());
                let request = match recv(&mut buf[..limit]) {
                    Ok(0) if self.rx.is_empty() => return false,
                    Ok(0) => decode_request_frame(&self.rx),
                    Ok(n) => {
                        let newline = buf[..n].iter().position(|&b| b == b'\n');
                        let end = newline.map_or(n, |i| i + 1);
                        if self.rx.len() + end > MAX_CONTROL_FRAME_BYTES {
                            Err(abi::Error::because(
                                Errno::E2BIG,
                                "control request too large",
                            ))
                        } else {
                            self.rx.extend_from_slice(&buf[..end]);
                            if newline.is_none() {
                                return true;
                            }
                            decode_request_frame(&self.rx)
                        }
                    }
                    Err(Errno::EAGAIN | Errno::EINTR) => return true,
                    Err(_) => return false,
                };
                let response = match request {
                    Ok(req) => dispatch(self.peer, req),
                    Err(e) => ControlResponse::Error {
                        errno: e.errno,
                        message: e.to_string(),
                    },
                };
                self.tx = match encode_response_frame(&response) {
                    Ok(tx) => tx,
                    Err(e) => encode_response_frame(&ControlResponse::Error {
                        errno: e.errno,
                        message: e.to_string(),
                    })
                    .expect("bounded frame encoding error"),
                };
                self.rx = Vec::new();
                self.deadline = now + CONTROL_TIMEOUT;
            }
            let end = (self.sent + CONTROL_IO_CHUNK).min(self.tx.len());
            match send(&self.tx[self.sent..end]) {
                Ok(0) => false,
                Ok(n) => {
                    self.sent += n;
                    self.sent < self.tx.len()
                }
                Err(Errno::EAGAIN | Errno::EINTR) => true,
                Err(_) => false,
            }
        }
    }

    /// Service every connected control client for one tick using a shared `tick_now` timestamp,
    /// collecting all resulting `ManagerAction`s to execute AFTER every client has been dispatched
    /// and replied to so synchronous unit spawning for one client can never expire a sibling client
    /// accepted in the same tick (`ECONNRESET`).
    pub fn service_control_clients<S>(
        clients: &mut Vec<(S, ControlClient)>,
        tick_now: Instant,
        mut recv: impl FnMut(&S, &mut [u8]) -> Result<usize, Errno>,
        mut send: impl FnMut(&S, &[u8]) -> Result<usize, Errno>,
        mut dispatch: impl FnMut(PeerCred, ControlRequest) -> (ControlResponse, Vec<ManagerAction>),
    ) -> Vec<ManagerAction> {
        let mut pending_actions = Vec::new();
        clients.retain_mut(|(stream, client)| {
            client.service(
                tick_now,
                |buf| recv(stream, buf),
                |buf| send(stream, buf),
                |peer, req| {
                    let (response, actions) = dispatch(peer, req);
                    pending_actions.extend(actions);
                    response
                },
            )
        });
        pending_actions
    }

    /// Collect shutdown unmount targets: every active mountpoint under `/mnt/sysroots/`
    /// (deepest-path-first), followed by static [`SHUTDOWN_UNMOUNT_TARGETS`].
    pub fn collect_shutdown_unmount_targets(mounts_text: &str) -> Vec<String> {
        let mut sysroots = std::collections::BTreeSet::new();
        for line in mounts_text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(_source), Some(target)) = (parts.next(), parts.next()) else {
                continue;
            };
            if target.starts_with("/mnt/sysroots/") {
                sysroots.insert(target.to_owned());
            }
        }
        let mut ordered: Vec<String> = sysroots.into_iter().collect();
        ordered.sort_by(|a, b| {
            let depth = |p: &str| p.bytes().filter(|&ch| ch == b'/').count();
            depth(b)
                .cmp(&depth(a))
                .then_with(|| b.len().cmp(&a.len()))
                .then_with(|| b.cmp(a))
        });
        for &target in SHUTDOWN_UNMOUNT_TARGETS {
            if !ordered.iter().any(|existing| existing == target) {
                ordered.push(target.to_owned());
            }
        }
        ordered
    }

    /// Unmount every target in `targets`, ignoring `ENOENT`/`EINVAL` (not mounted) and recording
    /// every real unmount error (`EBUSY`, `EIO`, `EPERM`, etc.).
    pub fn unmount_shutdown_targets<F>(targets: &[&str], mut umount_fn: F) -> Vec<String>
    where
        F: FnMut(&str) -> io::Result<()>,
    {
        let mut errors = Vec::new();
        for &target in targets {
            if let Err(err) = umount_fn(target) {
                if matches!(
                    os_posix::errno_of(&err),
                    Some(Errno::ENOENT | Errno::EINVAL)
                ) {
                    continue;
                }
                errors.push(format!("{target}: {err}"));
            }
        }
        errors
    }

    /// Format `/run/os/shutdown` JSON payload: `"clean":true` ONLY when `errors` is empty.
    pub fn format_shutdown_record(mode: &str, errors: &[String]) -> String {
        let mut value = if errors.is_empty() {
            serde_json::json!({
                "mode": mode,
                "clean": true,
            })
            .to_string()
        } else {
            serde_json::json!({
                "mode": mode,
                "clean": false,
                "errors": errors,
            })
            .to_string()
        };
        value.push('\n');
        value
    }

    /// Resolve `(uid, gid)` for a unit's `grant.user` (numeric UID or username) from merged
    /// `/etc/passwd` + `/run/systemd/userdb/passwd` text (`os_core::userdb::merge_passwd`).
    pub fn lookup_passwd_uid_gid(passwd_text: &str, user_spec: &str) -> Result<(u32, u32), String> {
        let numeric = user_spec.parse::<u32>().ok();
        for line in passwd_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = trimmed.split(':').collect();
            if fields.len() < 4 {
                continue;
            }
            let Ok(uid) = fields[2].parse::<u32>() else {
                continue;
            };
            let Ok(gid) = fields[3].parse::<u32>() else {
                continue;
            };
            let matched = match numeric {
                Some(wanted_uid) => uid == wanted_uid,
                None => fields[0] == user_spec,
            };
            if matched {
                return Ok((uid, gid));
            }
        }
        Err(format!("user '{user_spec}' not found in /etc/passwd"))
    }

    pub fn exportd_identity(passwd: &str) -> Result<(u32, u32), String> {
        let (uid, gid) = lookup_passwd_uid_gid(passwd, "exportd")?;
        if uid == 0 {
            return Err("exportd requires a non-root account".into());
        }
        Ok((uid, gid))
    }

    /// Resolve a group ID from merged `/etc/group` + `/run/systemd/userdb/group` text by group
    /// name or numeric GID.
    pub fn lookup_group_gid(group_text: &str, group_spec: &str) -> Result<u32, String> {
        let numeric = group_spec.parse::<u32>().ok();
        for line in group_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = trimmed.split(':').collect();
            if fields.len() < 3 {
                continue;
            }
            let Ok(gid) = fields[2].parse::<u32>() else {
                continue;
            };
            let matched = match numeric {
                Some(wanted_gid) => gid == wanted_gid,
                None => fields[0] == group_spec,
            };
            if matched {
                return Ok(gid);
            }
        }
        if let Some(wanted_gid) = numeric {
            return Ok(wanted_gid);
        }
        Err(format!("group '{group_spec}' not found in /etc/group"))
    }

    /// Resolve effective `(uid, gid)` ownership for a service unit's `/run/credentials/<unit>/`
    /// mount from `spec.grant.{user,group}` (defaulting to `0:0` when unset).
    pub fn resolve_service_uid_gid(
        passwd_text: &str,
        group_text: &str,
        user_spec: Option<&str>,
        group_spec: Option<&str>,
    ) -> Result<(u32, u32), String> {
        let (uid, mut gid) = match user_spec {
            Some(u) => lookup_passwd_uid_gid(passwd_text, u)?,
            None => (0, 0),
        };
        if let Some(g) = group_spec {
            gid = lookup_group_gid(group_text, g)?;
        }
        Ok((uid, gid))
    }

    /// Minimal filesystem status needed to verify `/run/user/<uid>` ownership and mode.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DirStat {
        pub is_dir: bool,
        pub uid: u32,
        pub gid: u32,
        pub mode: u32,
    }

    pub trait UserRuntimeDirOps {
        fn create_dir_all(&mut self, path: &str) -> Result<(), String>;
        fn chmod(&mut self, path: &str, mode: u16) -> Result<(), String>;
        fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), String>;
        fn lstat(&self, path: &str) -> Result<DirStat, String>;
    }

    /// PID 1 preparation of `/run/user` (`0755`) and `/run/user/<uid>` (`uid:gid`, `0700`) with
    /// explicit post-creation `lstat` verification before spawning `user-session@<uid>.service`.
    pub fn prepare_user_runtime_dir(
        ops: &mut impl UserRuntimeDirOps,
        uid: u32,
        gid: u32,
    ) -> Result<String, String> {
        ops.create_dir_all("/run/user")
            .map_err(|e| format!("create /run/user: {e}"))?;
        ops.chmod("/run/user", 0o755)
            .map_err(|e| format!("chmod /run/user: {e}"))?;
        let user_dir = format!("/run/user/{uid}");
        ops.create_dir_all(&user_dir)
            .map_err(|e| format!("create {user_dir}: {e}"))?;
        let pre = ops
            .lstat(&user_dir)
            .map_err(|e| format!("stat {user_dir}: {e}"))?;
        if !pre.is_dir {
            return Err(format!("{user_dir} is not a directory"));
        }
        ops.chown(&user_dir, uid, gid)
            .map_err(|e| format!("chown {user_dir} to {uid}:{gid}: {e}"))?;
        ops.chmod(&user_dir, 0o700)
            .map_err(|e| format!("chmod {user_dir} 0700: {e}"))?;
        let st = ops
            .lstat(&user_dir)
            .map_err(|e| format!("verify stat {user_dir}: {e}"))?;
        if !st.is_dir || st.uid != uid || st.gid != gid || (st.mode & 0o7777) != 0o700 {
            return Err(format!(
                "verification failed for {user_dir}: is_dir={} uid={} gid={} mode=0o{:o} (expected dir {uid}:{gid} 0o700)",
                st.is_dir,
                st.uid,
                st.gid,
                st.mode & 0o7777
            ));
        }
        Ok(user_dir)
    }

    /// Per-user manager (`--user`) validation/setup of `/run/user/<uid>`: propagates errors
    /// instead of silently ignoring directory creation or permission failures.
    pub fn ensure_user_mode_runtime_dir(
        ops: &mut impl UserRuntimeDirOps,
        uid: u32,
    ) -> Result<String, String> {
        let user_dir = format!("/run/user/{uid}");
        ops.create_dir_all(&user_dir)
            .map_err(|e| format!("create {user_dir}: {e}"))?;
        ops.chmod(&user_dir, 0o700)
            .map_err(|e| format!("chmod {user_dir} 0700: {e}"))?;
        let st = ops
            .lstat(&user_dir)
            .map_err(|e| format!("stat {user_dir}: {e}"))?;
        if !st.is_dir || st.uid != uid || (st.mode & 0o7777) != 0o700 {
            return Err(format!(
                "invalid runtime dir {user_dir}: is_dir={} uid={} mode=0o{:o}",
                st.is_dir,
                st.uid,
                st.mode & 0o7777
            ));
        }
        Ok(user_dir)
    }

    /// Encode a unit name into a collision-free, valid cgroup v2 path segment
    /// (`[a-zA-Z0-9._-]`, <= 64 chars) so distinct units (e.g. `foo@bar.service` vs
    /// `foo_bar.service`, or long names sharing a prefix) NEVER share or overwrite each other's
    /// cgroup limits (`USER2-P1-15`).
    pub fn sanitize_cgroup_unit_name(unit: &str) -> String {
        let digest = os_gui_proto::sha256_hex(unit.as_bytes());
        let suffix = &digest[..16];
        let mut prefix: String = unit
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                    c
                } else {
                    '_'
                }
            })
            .take(47)
            .collect();
        while prefix.starts_with('.') {
            prefix.remove(0);
        }
        if prefix.is_empty() {
            prefix = "unit".into();
        }
        format!("{prefix}-{suffix}")
    }

    /// Compute `(parent_cgroup, unit_cgroup)` for system PID 1 (`/services/<unit>`) or per-user
    /// managers (`/user/slice-<uid>/services/<unit>`).
    pub fn service_cgroup_paths(is_system: bool, manager_uid: u32, unit: &str) -> (String, String) {
        let seg = sanitize_cgroup_unit_name(unit);
        if is_system {
            ("/services".into(), format!("/services/{seg}"))
        } else {
            let parent = format!("/user/slice-{manager_uid}/services");
            let child = format!("{parent}/{seg}");
            (parent, child)
        }
    }

    /// Translate declared `ResourceLimits` into ordered `(key, value)` cgroup v2 control writes.
    pub fn resource_limit_controls(limits: &ResourceLimits) -> Vec<(&'static str, String)> {
        let mut controls = Vec::new();
        if let Some(ref cpu_max) = limits.cpu_max {
            controls.push(("cpu.max", cpu_max.clone()));
        }
        if let Some(cpu_weight) = limits.cpu_weight {
            controls.push(("cpu.weight", cpu_weight.to_string()));
        }
        if let Some(memory_max) = limits.memory_max {
            controls.push(("memory.max", memory_max.to_string()));
        }
        if let Some(pids_max) = limits.pids_max {
            controls.push(("pids.max", pids_max.to_string()));
        }
        if limits.io_read_bps.is_some() || limits.io_write_bps.is_some() {
            let rate = |v: Option<u64>| v.map_or_else(|| "max".to_string(), |n| n.to_string());
            controls.push((
                "io.max",
                format!(
                    "rbps={} wbps={}",
                    rate(limits.io_read_bps),
                    rate(limits.io_write_bps)
                ),
            ));
        }
        for rule in &limits.io_max {
            controls.push(("io.max", rule.clone()));
        }
        controls
    }

    pub trait CgroupOps {
        fn create(&mut self, path: &str, process_lifetime: bool) -> Result<(), abi::Error>;
        fn set(&mut self, path: &str, key: &str, value: &str) -> Result<(), abi::Error>;
        fn remove(&mut self, path: &str) -> Result<(), abi::Error>;
        fn chown_cgroup(&mut self, _path: &str, _uid: u32, _gid: u32) -> Result<(), abi::Error> {
            Ok(())
        }
        fn owner_uid(&mut self, _path: &str) -> Result<Option<u32>, abi::Error> {
            Ok(None)
        }
    }

    /// Compute `(root_slice, delegated_services, init_scope)` for a per-user
    /// `user-session@<uid>.service` manager (`init --user <uid>`).
    ///
    /// Session-wide `ResourceLimits` live strictly on the **root-owned** ancestor
    /// `/user/slice-<uid>` (never `chown`ed to `<uid>`) so neither `init --user <uid>` nor any
    /// sibling user service under `/user/slice-<uid>/services/<unit>` can weaken or escape the
    /// session's hierarchical limits. Only `/user/slice-<uid>/services` and
    /// `/user/slice-<uid>/services/init.scope` are delegated (`chown`ed) to `<uid>:<gid>`.
    pub fn delegated_user_session_cgroup_paths(target_uid: u32) -> (String, String, String) {
        let slice = format!("/user/slice-{target_uid}");
        let services = format!("{slice}/services");
        let scope = format!("{services}/init.scope");
        (slice, services, scope)
    }

    /// Create the root-controlled `/user/slice-<uid>` session slice (applying `limits` there) and
    /// delegate `/user/slice-<uid>/services` + `/user/slice-<uid>/services/init.scope` to
    /// `target_uid:target_gid` for PID 1 spawning `user-session@<uid>.service` (`target_uid != 0`).
    /// Fails closed if `/user/slice-<uid>` is owned by any non-root UID or if the delegated subtree
    /// is owned by another non-root UID.
    pub fn setup_delegated_user_session_cgroup(
        ops: &mut impl CgroupOps,
        target_uid: u32,
        target_gid: u32,
        limits: &ResourceLimits,
    ) -> Result<String, String> {
        let (slice, services, scope) = delegated_user_session_cgroup_paths(target_uid);
        let created_slice = match ops.create(&slice, false) {
            Ok(()) => true,
            Err(err) if err.errno == Errno::EEXIST => {
                if let Some(existing_owner) = ops
                    .owner_uid(&slice)
                    .map_err(|e| format!("cgroup stat {slice}: {e}"))?
                    && existing_owner != 0
                {
                    return Err(format!(
                        "cgroup {slice} owned by non-root uid {existing_owner} (expected 0)"
                    ));
                }
                false
            }
            Err(err) => return Err(format!("cgroup create {slice}: {err}")),
        };
        let _ = ops.set(
            &slice,
            "cgroup.subtree_control",
            "+cpu +io +memory +pids +devices",
        );
        for (key, value) in resource_limit_controls(limits) {
            if let Err(err) = ops.set(&slice, key, &value) {
                if created_slice {
                    let _ = ops.remove(&slice);
                }
                return Err(format!("cgroup set {slice} {key}={value}: {err}"));
            }
        }

        let created_services = match ops.create(&services, false) {
            Ok(()) => true,
            Err(err) if err.errno == Errno::EEXIST => {
                if let Some(existing_owner) = ops
                    .owner_uid(&services)
                    .map_err(|e| format!("cgroup stat {services}: {e}"))?
                    && existing_owner != 0
                    && existing_owner != target_uid
                {
                    return Err(format!(
                        "cgroup {services} owned by unexpected uid {existing_owner} (expected {target_uid})"
                    ));
                }
                false
            }
            Err(err) => {
                if created_slice {
                    let _ = ops.remove(&slice);
                }
                return Err(format!("cgroup create {services}: {err}"));
            }
        };
        let _ = ops.set(
            &services,
            "cgroup.subtree_control",
            "+cpu +io +memory +pids +devices",
        );
        if let Err(err) = ops.chown_cgroup(&services, target_uid, target_gid) {
            if created_services {
                let _ = ops.remove(&services);
            }
            if created_slice {
                let _ = ops.remove(&slice);
            }
            return Err(format!("cgroup chown {services}: {err}"));
        }

        let created_scope = match ops.create(&scope, false) {
            Ok(()) => true,
            Err(err) if err.errno == Errno::EEXIST => {
                if let Some(existing_owner) = ops
                    .owner_uid(&scope)
                    .map_err(|e| format!("cgroup stat {scope}: {e}"))?
                    && existing_owner != 0
                    && existing_owner != target_uid
                {
                    return Err(format!(
                        "cgroup {scope} owned by unexpected uid {existing_owner} (expected {target_uid})"
                    ));
                }
                false
            }
            Err(err) => {
                if created_services {
                    let _ = ops.remove(&services);
                }
                if created_slice {
                    let _ = ops.remove(&slice);
                }
                return Err(format!("cgroup create {scope}: {err}"));
            }
        };
        if let Err(err) = ops.chown_cgroup(&scope, target_uid, target_gid) {
            if created_scope {
                let _ = ops.remove(&scope);
            }
            if created_services {
                let _ = ops.remove(&services);
            }
            if created_slice {
                let _ = ops.remove(&slice);
            }
            return Err(format!("cgroup chown {scope}: {err}"));
        }
        Ok(scope)
    }

    /// Create and configure the cgroup for a service with declared `ResourceLimits`.
    /// Fails closed (cleaning up a freshly created cgroup) if creation or any limit write fails.
    pub fn setup_service_cgroup(
        ops: &mut impl CgroupOps,
        is_system: bool,
        manager_uid: u32,
        unit: &str,
        limits: &ResourceLimits,
    ) -> Result<String, String> {
        let (parent, cg_path) = service_cgroup_paths(is_system, manager_uid, unit);
        match ops.create(&parent, false) {
            Ok(()) => {}
            Err(err) if err.errno == Errno::EEXIST => {}
            Err(err) if !is_system && err.errno == Errno::ENOENT => {
                // Standalone `init --user <uid>` started outside PID 1 delegation: bootstrap the
                // intermediate `/user/slice-<uid>` parent before creating `/user/slice-<uid>/services`.
                let slice = format!("/user/slice-{manager_uid}");
                if let Err(slice_err) = ops.create(&slice, false)
                    && slice_err.errno != Errno::EEXIST
                {
                    return Err(format!("cgroup create {slice}: {slice_err}"));
                }
                let _ = ops.set(
                    &slice,
                    "cgroup.subtree_control",
                    "+cpu +io +memory +pids +devices",
                );
                if let Err(retry_err) = ops.create(&parent, false)
                    && retry_err.errno != Errno::EEXIST
                {
                    return Err(format!("cgroup create {parent}: {retry_err}"));
                }
            }
            Err(err) => return Err(format!("cgroup create {parent}: {err}")),
        }
        // Best-effort enable controllers on the service slice parent so nested limits apply.
        let _ = ops.set(
            &parent,
            "cgroup.subtree_control",
            "+cpu +io +memory +pids +devices",
        );
        let created_fresh = match ops.create(&cg_path, !is_system) {
            Ok(()) => true,
            Err(err) if err.errno == Errno::EEXIST => false,
            Err(err) => return Err(format!("cgroup create {cg_path}: {err}")),
        };
        for (key, value) in resource_limit_controls(limits) {
            if let Err(err) = ops.set(&cg_path, key, &value) {
                if created_fresh {
                    let _ = ops.remove(&cg_path);
                } else {
                    // Best-effort cleanup of empty stale cgroup on partial configuration failure.
                    let _ = ops.remove(&cg_path);
                }
                return Err(format!("cgroup set {cg_path} {key}={value}: {err}"));
            }
        }
        Ok(cg_path)
    }

    fn parse_kv_u64(text: &str, key: &str) -> u64 {
        for line in text.lines() {
            let mut it = line.split_whitespace();
            if it.next() == Some(key)
                && let Some(val) = it.next()
                && let Ok(n) = val.parse::<u64>()
            {
                return n;
            }
        }
        0
    }

    fn parse_opt_limit(text: &str) -> Option<u64> {
        let s = text.trim();
        if s.is_empty() || s == "max" {
            None
        } else {
            s.parse::<u64>().ok()
        }
    }

    /// Read live cgroup v2 resource telemetry for `cgroup_path` beneath `cgroup_root`
    /// (`/sys/fs/cgroup`). Returns `None` if the cgroup directory does not exist.
    pub fn read_unit_resource_telemetry(
        cgroup_root: &Path,
        cgroup_path: &str,
    ) -> Option<UnitResourceTelemetry> {
        let rel = cgroup_path.trim_start_matches('/');
        let dir = if rel.is_empty() {
            cgroup_root.to_path_buf()
        } else {
            cgroup_root.join(rel)
        };
        if !dir.is_dir() {
            return None;
        }
        let read_str = |name: &str| fs::read_to_string(dir.join(name)).unwrap_or_default();
        let cpu_stat = read_str("cpu.stat");
        let mem_cur = read_str("memory.current").trim().parse::<u64>().unwrap_or(0);
        let mem_max = parse_opt_limit(&read_str("memory.max"));
        let mem_peak = read_str("memory.peak").trim().parse::<u64>().unwrap_or(0);
        let pids_cur = read_str("pids.current").trim().parse::<u64>().unwrap_or(0);
        let pids_max = parse_opt_limit(&read_str("pids.max"));
        let events = read_str("cgroup.events");
        let frozen = parse_kv_u64(&events, "frozen") != 0;
        let io_stat = read_str("io.stat");
        let mut io_rbytes = 0u64;
        let mut io_wbytes = 0u64;
        for line in io_stat.lines() {
            for tok in line.split_whitespace().skip(1) {
                if let Some(v) = tok.strip_prefix("rbytes=") {
                    io_rbytes = io_rbytes.saturating_add(v.parse::<u64>().unwrap_or(0));
                } else if let Some(v) = tok.strip_prefix("wbytes=") {
                    io_wbytes = io_wbytes.saturating_add(v.parse::<u64>().unwrap_or(0));
                }
            }
        }
        Some(UnitResourceTelemetry {
            cpu_usage_usec: parse_kv_u64(&cpu_stat, "usage_usec"),
            cpu_nr_throttled: parse_kv_u64(&cpu_stat, "nr_throttled"),
            cpu_throttled_usec: parse_kv_u64(&cpu_stat, "throttled_usec"),
            memory_current: mem_cur,
            memory_max: mem_max,
            memory_peak: mem_peak,
            pids_current: pids_cur,
            pids_max,
            io_rbytes,
            io_wbytes,
            frozen,
        })
    }

    pub fn enrich_control_response_cgroups(resp: &mut ControlResponse, cgroup_root: &Path) {
        match resp {
            ControlResponse::Unit { unit } => {
                if let Some(ref cg) = unit.cgroup {
                    unit.resources = read_unit_resource_telemetry(cgroup_root, cg);
                }
            }
            ControlResponse::Units { units } => {
                for unit in units {
                    if let Some(ref cg) = unit.cgroup {
                        unit.resources = read_unit_resource_telemetry(cgroup_root, cg);
                    }
                }
            }
            _ => {}
        }
    }

    fn is_embedded_esp_fallback(
        entry: &abi::boot::FstabEntry,
        err: &io::Error,
        boot_loader_exists: &mut impl FnMut() -> bool,
    ) -> bool {
        let norm_target = match normalize_fstab_target(&entry.file) {
            Ok(p) => p,
            Err(_) => return false,
        };
        let is_esp_entry = norm_target == abi::boot::BOOT_DIR
            && entry.vfstype == "cowfs"
            && entry.spec == format!("UUID={}", abi::boot::ESP_VOLUME_ID);
        if !is_esp_entry {
            return false;
        }
        let missing_dev = err.kind() == io::ErrorKind::NotFound
            || matches!(os_posix::errno_of(err), Some(Errno::ENOENT | Errno::ENODEV));
        missing_dev && boot_loader_exists()
    }

    const LOCKED_SYSTEM_PATHS: &[&str] = &[
        "/", "/boot", "/usr", "/opt", "/etc", "/proc", "/dev", "/sys", "/run",
    ];

    /// Canonicalize an `/etc/fstab` target by collapsing duplicate and trailing `/` segments
    /// (matching VFS path walking so `//usr`, `/usr//`, and `///boot` cannot bypass
    /// `LOCKED_SYSTEM_PATHS`) and rejecting relative paths, `.`, `..`, NUL, and control chars
    /// (`#134` H8).
    pub fn normalize_fstab_target(raw: &str) -> Result<String, &'static str> {
        if raw.is_empty()
            || !raw.starts_with('/')
            || raw.contains('\0')
            || raw.chars().any(char::is_control)
        {
            return Err("EINVAL: invalid fstab target path");
        }
        let mut segs = Vec::new();
        for seg in raw.split('/') {
            if seg.is_empty() {
                continue;
            }
            if seg == ".." || seg == "." {
                return Err("EPERM: traversal component in fstab target path");
            }
            segs.push(seg);
        }
        if segs.is_empty() {
            Ok("/".to_string())
        } else {
            Ok(format!("/{}", segs.join("/")))
        }
    }

    fn is_opt_private_carrier(norm_target: &str) -> bool {
        matches!(
            norm_target.strip_prefix("/opt/private/"),
            Some(rest) if !rest.is_empty() && !rest.contains('/')
        )
    }

    fn is_locked_system_path(norm_target: &str) -> bool {
        if is_opt_private_carrier(norm_target) {
            return false;
        }
        LOCKED_SYSTEM_PATHS.iter().any(|&p| {
            norm_target == p || (p != "/" && norm_target.starts_with(&format!("{p}/")))
        })
    }

    fn path_overlaps(a: &str, b: &str) -> bool {
        a == b
            || a == "/"
            || b == "/"
            || a.starts_with(&format!("{b}/"))
            || b.starts_with(&format!("{a}/"))
    }

    struct OverlayFstabDirs {
        lowerdirs: Vec<String>,
        upperdir: Option<String>,
        workdir: Option<String>,
    }

    fn parse_overlay_fstab_dirs(fs_data: &str) -> Result<OverlayFstabDirs, &'static str> {
        if fs_data.is_empty()
            || fs_data.contains('\0')
            || fs_data.chars().any(char::is_control)
        {
            return Err("EPERM: invalid overlay mount options");
        }
        let mut lowerdirs: Option<Vec<String>> = None;
        let mut upperdir: Option<String> = None;
        let mut workdir: Option<String> = None;
        for item in fs_data.split(',') {
            let Some((key, val)) = item.split_once('=') else {
                return Err("EPERM: malformed overlay mount option");
            };
            if val.is_empty() {
                return Err("EPERM: empty overlay mount option");
            }
            match key {
                "lowerdir" => {
                    if lowerdirs.is_some() {
                        return Err("EPERM: duplicate overlay lowerdir option");
                    }
                    let mut parsed = Vec::new();
                    for raw_dir in val.split(':') {
                        parsed.push(normalize_fstab_target(raw_dir)?);
                    }
                    if parsed.is_empty() {
                        return Err("EPERM: empty overlay lowerdir option");
                    }
                    lowerdirs = Some(parsed);
                }
                "upperdir" => {
                    if upperdir.is_some() {
                        return Err("EPERM: duplicate overlay upperdir option");
                    }
                    upperdir = Some(normalize_fstab_target(val)?);
                }
                "workdir" => {
                    if workdir.is_some() {
                        return Err("EPERM: duplicate overlay workdir option");
                    }
                    workdir = Some(normalize_fstab_target(val)?);
                }
                _ => return Err("EPERM: unsupported overlay mount option"),
            }
        }
        let lowers = lowerdirs.ok_or("EPERM: overlay missing lowerdir option")?;
        match (&upperdir, &workdir) {
            (Some(u), Some(w)) => {
                if path_overlaps(u, w) {
                    return Err("EPERM: overlay upperdir and workdir overlap");
                }
            }
            (None, None) => {}
            _ => return Err("EPERM: overlay upperdir requires matching workdir"),
        }
        Ok(OverlayFstabDirs {
            lowerdirs: lowers,
            upperdir,
            workdir,
        })
    }

    fn backing_fstype_for_path<'a>(
        norm_path: &str,
        mounted_fstypes: &'a BTreeMap<String, String>,
    ) -> Option<&'a str> {
        let mut best: Option<(&str, &str)> = None;
        for (mp, fstype) in mounted_fstypes {
            let matches =
                norm_path == mp || mp == "/" || norm_path.starts_with(&format!("{mp}/"));
            if matches && best.is_none_or(|(prev, _)| mp.len() >= prev.len()) {
                best = Some((mp.as_str(), fstype.as_str()));
            }
        }
        best.map(|(_, fs)| fs)
    }

    fn is_canonical_default_system_fstab_entry(
        norm_target: &str,
        entry: &abi::boot::FstabEntry,
        opts: &abi::boot::FstabOptions,
        mounted_fstypes: &BTreeMap<String, String>,
    ) -> bool {
        let is_bind = (opts.mount_flags & abi::mount_flags::MS_BIND) != 0;
        let is_remount = (opts.mount_flags & abi::mount_flags::MS_REMOUNT) != 0;
        if is_bind || is_remount {
            return false;
        }
        match norm_target {
            "/" => matches!(entry.vfstype.as_str(), "cowfs" | "cloudfs" | "tmpfs"),
            "/boot" => {
                (entry.vfstype == "cowfs"
                    && entry.spec == format!("UUID={}", abi::boot::ESP_VOLUME_ID))
                    || (matches!(entry.vfstype.as_str(), "vfat" | "cowfs")
                        && mounted_fstypes.get("/boot").map(String::as_str)
                            == Some(entry.vfstype.as_str())
                        && (entry.spec.starts_with("UUID=")
                            || entry.spec.starts_with("PARTUUID=")))
            }
            "/usr" => {
                entry.vfstype == "image" && (opts.mount_flags & abi::mount_flags::MS_RDONLY) != 0
            }
            "/etc" => {
                entry.vfstype == "overlay"
                    && (opts.mount_flags & abi::mount_flags::MS_RDONLY) != 0
                    && matches!(
                        parse_overlay_fstab_dirs(&opts.fs_data),
                        Ok(OverlayFstabDirs {
                            upperdir: None,
                            workdir: None,
                            ..
                        })
                    )
            }
            _ => false,
        }
    }

    fn policy_root_is_read_only(policy: &abi::boot::LockedBootPolicy) -> bool {
        match &policy.root_target {
            abi::boot::RootTarget::CowfsLocal { read_only, .. }
            | abi::boot::RootTarget::CloudFs { read_only, .. }
            | abi::boot::RootTarget::Oci { read_only, .. }
            | abi::boot::RootTarget::RemoteCowfs { read_only, .. } => *read_only,
            abi::boot::RootTarget::Ephemeral => false,
        }
    }

    fn validate_fstab_entry_against_policy(
        entry: &abi::boot::FstabEntry,
        opts: &abi::boot::FstabOptions,
        policy: Option<&abi::boot::LockedBootPolicy>,
        active_crypt_mappers: &std::collections::BTreeSet<String>,
        already_mounted: &std::collections::BTreeSet<String>,
        mounted_fstypes: &BTreeMap<String, String>,
        boot_loader_exists: &mut impl FnMut() -> bool,
    ) -> Result<String, &'static str> {
        let norm_target = normalize_fstab_target(&entry.file)?;
        let src = abi::boot::resolve_fstab_source(&entry.spec, &entry.vfstype);

        let is_remote_fs = entry.spec.starts_with("remote:")
            || src.starts_with("remote:")
            || matches!(entry.vfstype.as_str(), "sharefs" | "cloudfs");
        if is_remote_fs && !opts.netdev {
            return Err("EPERM: remote filesystem in fstab requires _netdev");
        }

        for candidate in [entry.spec.as_str(), src.as_str()] {
            if let Some(mapper) = candidate.strip_prefix("/dev/mapper/")
                && (mapper.is_empty()
                    || mapper.contains(['/', '\\', '\0'])
                    || mapper == "."
                    || mapper == ".."
                    || !active_crypt_mappers.contains(mapper))
            {
                return Err("EPERM: /dev/mapper source was not unlocked by Stage 1 crypttab");
            }
        }

        let is_remount = (opts.mount_flags & abi::mount_flags::MS_REMOUNT) != 0;
        let is_bind = (opts.mount_flags & abi::mount_flags::MS_BIND) != 0;

        // Phase 4 (#135): Any `/etc` `overlay` upperdir is accepted EXCLUSIVELY when
        // `locked_policy.volatile_mode == true` AND both `upperdir` and `workdir` are backed by
        // `tmpfs` (never a persistent filesystem!).
        let mut allowed_volatile_etc_overlay = false;
        if entry.vfstype == "overlay"
            && (norm_target == "/etc" || norm_target.starts_with("/etc/"))
        {
            if is_remount || is_bind {
                return Err("EPERM: remounting or bind-mounting /etc overlay is forbidden");
            }
            let OverlayFstabDirs {
                lowerdirs: lowers,
                upperdir: upper_opt,
                workdir: work_opt,
            } = parse_overlay_fstab_dirs(&opts.fs_data)?;
            if norm_target == "/etc" && lowers.last().map(String::as_str) != Some("/etc") {
                return Err("EPERM: /etc overlay must keep /etc as the bottom lowerdir");
            }
            match (upper_opt, work_opt) {
                (Some(upper), Some(work)) => {
                    if norm_target != "/etc" {
                        return Err("EPERM: overlay upperdir under /etc subpath is forbidden");
                    }
                    if !policy.is_some_and(|p| p.volatile_mode) {
                        return Err(
                            "EPERM: /etc overlay upperdir requires systemd.volatile=yes",
                        );
                    }
                    if backing_fstype_for_path(&upper, mounted_fstypes) != Some("tmpfs")
                        || backing_fstype_for_path(&work, mounted_fstypes) != Some("tmpfs")
                    {
                        return Err(
                            "EPERM: /etc overlay upperdir and workdir must be backed by tmpfs",
                        );
                    }
                    if path_overlaps(&upper, "/etc")
                        || path_overlaps(&work, "/etc")
                        || lowers
                            .iter()
                            .any(|l| path_overlaps(&upper, l) || path_overlaps(&work, l))
                    {
                        return Err(
                            "EPERM: /etc overlay upperdir/workdir must not overlap /etc or lowerdir",
                        );
                    }
                    allowed_volatile_etc_overlay = true;
                }
                (None, None) => {
                    if (opts.mount_flags & abi::mount_flags::MS_RDONLY) == 0 {
                        return Err(
                            "EPERM: /etc overlay without volatile tmpfs upperdir must be read-only",
                        );
                    }
                }
                _ => return Err("EPERM: overlay upperdir requires matching workdir"),
            }
        }

        if is_locked_system_path(&norm_target) && !allowed_volatile_etc_overlay {
            if is_remount {
                return Err("EPERM: remounting locked system path is forbidden");
            }
            let is_canonical =
                is_canonical_default_system_fstab_entry(&norm_target, entry, opts, mounted_fstypes);
            let allowed_existing = already_mounted.contains(&norm_target) && is_canonical;
            let allowed_embedded_esp = norm_target == abi::boot::BOOT_DIR
                && is_canonical
                && match policy {
                    None => true,
                    Some(p) => p.source.is_local() && boot_loader_exists(),
                };
            if !allowed_existing && !allowed_embedded_esp {
                return Err("EPERM: shadowing locked system path violates boot policy");
            }
        }

        if norm_target == "/tmp" {
            let required_tmp_flags = abi::mount_flags::MS_NODEV | abi::mount_flags::MS_NOSUID;
            if is_remount || (opts.mount_flags & required_tmp_flags) != required_tmp_flags {
                return Err("EPERM: /tmp requires nodev,nosuid and forbids remount");
            }
        }
        if is_remount
            && policy.is_some_and(policy_root_is_read_only)
            && (opts.mount_flags & abi::mount_flags::MS_RDONLY) == 0
        {
            return Err("EPERM: cannot remount read-only boot root rw");
        }

        if policy.is_some_and(|p| p.volatile_mode)
            && !allowed_volatile_etc_overlay
            && (norm_target == "/var"
                || norm_target.starts_with("/var/")
                || norm_target == "/etc"
                || norm_target.starts_with("/etc/")
                || norm_target == "/home"
                || norm_target.starts_with("/home/")
                || norm_target == "/root"
                || norm_target.starts_with("/root/"))
        {
            if is_bind {
                if !matches!(entry.vfstype.as_str(), "none" | "auto")
                    || (opts.mount_flags & abi::mount_flags::MS_RDONLY) == 0
                {
                    return Err("EPERM: bind mount over volatile /var, /etc, /home, or /root requires none/auto fstype and MS_RDONLY");
                }
            } else if entry.vfstype != "tmpfs"
                && (opts.mount_flags & abi::mount_flags::MS_RDONLY) == 0
            {
                return Err("EPERM: persistent writable mount over /var, /etc, /home, or /root forbidden under systemd.volatile=yes");
            }
        }

        Ok(norm_target)
    }

    /// Reject any symlink component along `norm_target` using an `lstat` probe BEFORE comparing
    /// against `LOCKED_SYSTEM_PATHS` or issuing any mount (`#134` R2-H8).
    pub(crate) fn check_fstab_target_no_symlinks<L>(
        norm_target: &str,
        lstat_is_symlink: &mut L,
    ) -> Result<(), &'static str>
    where
        L: FnMut(&str) -> io::Result<Option<bool>>,
    {
        let mut cur = String::new();
        for seg in norm_target.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            match lstat_is_symlink(&cur) {
                Ok(Some(true)) => {
                    return Err("EPERM: fstab mount target traverses a symlink");
                }
                Ok(Some(false)) => {}
                Ok(None) => break,
                Err(_) => {
                    return Err("EPERM: cannot lstat fstab mount target component");
                }
            }
        }
        Ok(())
    }

    pub(crate) fn host_lstat_is_symlink(path: &str) -> io::Result<Option<bool>> {
        match fs::symlink_metadata(path) {
            Ok(meta) => Ok(Some(meta.file_type().is_symlink())),
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || os_posix::errno_of(&err) == Some(Errno::ENOENT) =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Mount `/etc/fstab` entries in order during Stage 2 PID 1 startup (when `only_netdev = false`,
    /// skipping `_netdev` so offline boot never blocks) or upon `cloud-online` activation
    /// (`only_netdev = true`). Strictly enforces [`abi::boot::LockedBootPolicy`], ancestor `lstat`
    /// symlink rejection, read-only bind remounting, and active `crypttab` mappers BEFORE honoring
    /// `nofail` or executing any mount (`#134` H8 / R2-H8 / R2-H9).
    #[allow(dead_code)]
    pub fn apply_fstab_mounts_with_policy<F, E>(
        fstab_text: &str,
        mountinfo_text: &str,
        only_netdev: bool,
        policy: Option<&abi::boot::LockedBootPolicy>,
        active_crypt_mappers: &std::collections::BTreeSet<String>,
        boot_loader_exists: E,
        mount_fn: F,
    ) -> Vec<String>
    where
        F: FnMut(&str, &str, Option<&str>, u64, Option<&str>) -> io::Result<()>,
        E: FnMut() -> bool,
    {
        apply_fstab_mounts_with_policy_and_lstat(
            fstab_text,
            mountinfo_text,
            only_netdev,
            policy,
            active_crypt_mappers,
            boot_loader_exists,
            |_| Ok(None),
            |_| Ok(()),
            mount_fn,
        )
    }

    /// Extended variant of [`apply_fstab_mounts_with_policy`] injecting `lstat` symlink ancestor
    /// checks and rollback `umount_fn` (used by live PID 1 `mount_system_fstab` and R2-H8/R2-H9 tests).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_fstab_mounts_with_policy_and_lstat<F, E, L, U>(
        fstab_text: &str,
        mountinfo_text: &str,
        only_netdev: bool,
        policy: Option<&abi::boot::LockedBootPolicy>,
        active_crypt_mappers: &std::collections::BTreeSet<String>,
        mut boot_loader_exists: E,
        mut lstat_is_symlink: L,
        _umount_fn: U,
        mut mount_fn: F,
    ) -> Vec<String>
    where
        F: FnMut(&str, &str, Option<&str>, u64, Option<&str>) -> io::Result<()>,
        E: FnMut() -> bool,
        L: FnMut(&str) -> io::Result<Option<bool>>,
        U: FnMut(&str) -> io::Result<()>,
    {
        let mut mounted: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut mounted_fstypes: BTreeMap<String, String> = BTreeMap::new();
        for line in mountinfo_text.lines() {
            if let Some((pre, post)) = line.split_once(" - ") {
                let pre_cols: Vec<&str> = pre.split_whitespace().collect();
                let post_cols: Vec<&str> = post.split_whitespace().collect();
                if pre_cols.len() >= 5 {
                    let t = abi::mount_ctl::unescape_mountinfo(pre_cols[4]);
                    if let Ok(norm) = normalize_fstab_target(&t) {
                        if let Some(raw_fs) = post_cols.first() {
                            mounted_fstypes
                                .insert(norm.clone(), abi::mount_ctl::unescape_mountinfo(raw_fs));
                        }
                        mounted.insert(norm);
                    }
                }
            } else {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 5 {
                    let t = abi::mount_ctl::unescape_mountinfo(cols[4]);
                    if let Ok(norm) = normalize_fstab_target(&t) {
                        mounted.insert(norm);
                    }
                }
            }
        }
        let mut errors = Vec::new();
        for entry in abi::boot::parse_fstab(fstab_text) {
            if entry.is_swap_or_ignore() {
                continue;
            }
            let opts = entry.parsed_options();
            if opts.noauto {
                continue;
            }
            // Run policy validation strictly BEFORE `nofail` tolerance on matching entries (and
            // always on non-`noauto` entries during the local boot pass so `remote:` lacking
            // `_netdev`, symlink traversal, and locked system-path shadowing fail closed).
            let should_validate = !only_netdev || opts.netdev;
            if !should_validate {
                continue;
            }
            let pre_norm = match normalize_fstab_target(&entry.file) {
                Ok(t) => t,
                Err(reason) => {
                    errors.push(format!("{}: {reason}", entry.file));
                    continue;
                }
            };
            if let Err(reason) = check_fstab_target_no_symlinks(&pre_norm, &mut lstat_is_symlink) {
                errors.push(format!("{}: {reason}", entry.file));
                continue;
            }
            let norm_target = match validate_fstab_entry_against_policy(
                &entry,
                &opts,
                policy,
                active_crypt_mappers,
                &mounted,
                &mounted_fstypes,
                &mut boot_loader_exists,
            ) {
                Ok(t) => t,
                Err(reason) => {
                    errors.push(format!("{}: {reason}", entry.file));
                    continue;
                }
            };
            if entry.vfstype == "overlay"
                && (norm_target == "/etc" || norm_target.starts_with("/etc/"))
                && let Ok(OverlayFstabDirs {
                    lowerdirs: lowers,
                    upperdir: upper_opt,
                    workdir: work_opt,
                }) = parse_overlay_fstab_dirs(&opts.fs_data)
            {
                let mut sym_err = None;
                for dir in lowers
                    .iter()
                    .chain(upper_opt.iter())
                    .chain(work_opt.iter())
                {
                    if let Err(reason) = check_fstab_target_no_symlinks(dir, &mut lstat_is_symlink)
                    {
                        sym_err = Some(reason);
                        break;
                    }
                }
                if let Some(reason) = sym_err {
                    errors.push(format!("{}: {reason}", entry.file));
                    continue;
                }
            }
            if only_netdev && !opts.netdev {
                continue;
            }
            if !only_netdev && opts.netdev {
                continue;
            }
            if mounted.contains(&norm_target) {
                continue;
            }
            let src = abi::boot::resolve_fstab_source(&entry.spec, &entry.vfstype);
            let is_bind = (opts.mount_flags & abi::mount_flags::MS_BIND) != 0;
            let fstype = if is_bind || entry.vfstype == "none" || entry.vfstype == "auto" {
                None
            } else {
                Some(entry.vfstype.as_str())
            };
            let data = (!opts.fs_data.is_empty()).then_some(opts.fs_data.as_str());
            // R3-H15 / R4-H20 (#134): `Vfs::mount` atomically applies `MS_RDONLY` and all
            // requested restrictive mount flags (`nosuid`/`nodev`/`noexec`/`nosymfollow`, across
            // root and `MS_REC` cloned submounts) during the initial `MS_BIND` transaction,
            // rejecting symlinks without TOCTOU. Never issue a redundant pathname follow-up
            // `MS_BIND | MS_REMOUNT | MS_RDONLY` or pathname rollback `umount2`.
            match mount_fn(&src, &norm_target, fstype, opts.mount_flags, data) {
                Ok(()) => {
                    if let Some(fs_name) = fstype {
                        mounted_fstypes.insert(norm_target.clone(), fs_name.to_owned());
                    }
                    mounted.insert(norm_target);
                }
                Err(err) => {
                    if is_embedded_esp_fallback(&entry, &err, &mut boot_loader_exists) {
                        mounted.insert(norm_target);
                    } else if !opts.nofail {
                        errors.push(format!("{}: {err}", entry.file));
                    }
                }
            }
        }
        errors
    }

    #[cfg(test)]
    pub fn apply_fstab_mounts_with_esp_check<F, E>(
        fstab_text: &str,
        mountinfo_text: &str,
        only_netdev: bool,
        boot_loader_exists: E,
        mount_fn: F,
    ) -> Vec<String>
    where
        F: FnMut(&str, &str, Option<&str>, u64, Option<&str>) -> io::Result<()>,
        E: FnMut() -> bool,
    {
        let empty_mappers = std::collections::BTreeSet::new();
        apply_fstab_mounts_with_policy(
            fstab_text,
            mountinfo_text,
            only_netdev,
            None,
            &empty_mappers,
            boot_loader_exists,
            mount_fn,
        )
    }

    /// Read `/etc/fstab`, `/run/os/boot-policy.json` (fail-closed when present or required), and
    /// `/run/crypttab/status.json`, then enforce [`abi::boot::LockedBootPolicy`] before applying
    /// matching mounts (`#134` H8).
    pub fn load_and_apply_fstab_with_policy<R, P, C, E, F>(
        read_fstab: R,
        read_policy: P,
        read_crypttab_status: C,
        mountinfo_text: &str,
        only_netdev: bool,
        boot_loader_exists: E,
        mount_fn: F,
    ) -> Result<(), Vec<String>>
    where
        R: FnOnce() -> io::Result<String>,
        P: FnOnce() -> io::Result<String>,
        C: FnOnce() -> io::Result<String>,
        E: FnMut() -> bool,
        F: FnMut(&str, &str, Option<&str>, u64, Option<&str>) -> io::Result<()>,
    {
        let fstab = match read_fstab() {
            Ok(text) => text,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || os_posix::errno_of(&err) == Some(Errno::ENOENT) =>
            {
                return Ok(());
            }
            Err(err) => {
                return Err(vec![format!("read {}: {err}", abi::boot::FSTAB_PATH)]);
            }
        };
        if fstab.trim().is_empty() {
            return Ok(());
        }
        let policy_raw = read_policy().map_err(|err| {
            vec![format!(
                "read locked boot policy {}: {err}",
                abi::boot::BOOT_POLICY_PATH
            )]
        })?;
        let policy: abi::boot::LockedBootPolicy =
            serde_json::from_str(&policy_raw).map_err(|err| {
                vec![format!(
                    "invalid locked boot policy {}: {err}",
                    abi::boot::BOOT_POLICY_PATH
                )]
            })?;
        policy.validate().map_err(|err| {
            vec![format!(
                "invalid locked boot policy {}: {err}",
                abi::boot::BOOT_POLICY_PATH
            )]
        })?;
        let active_mappers: std::collections::BTreeSet<String> = match read_crypttab_status() {
            Ok(text) => serde_json::from_str::<
                std::collections::BTreeMap<String, abi::boot::CryptMappingStatus>,
            >(&text)
            .map_err(|err| {
                vec![format!(
                    "invalid crypttab status {}: {err}",
                    abi::boot::CRYPTTAB_STATUS_PATH
                )]
            })?
            .into_keys()
            .collect(),
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || os_posix::errno_of(&err) == Some(Errno::ENOENT) =>
            {
                std::collections::BTreeSet::new()
            }
            Err(err) => {
                return Err(vec![format!(
                    "read {}: {err}",
                    abi::boot::CRYPTTAB_STATUS_PATH
                )]);
            }
        };
        let errors = apply_fstab_mounts_with_policy_and_lstat(
            &fstab,
            mountinfo_text,
            only_netdev,
            Some(&policy),
            &active_mappers,
            boot_loader_exists,
            host_lstat_is_symlink,
            |tgt| {
                os_posix::umount2(
                    std::path::Path::new(tgt),
                    abi::umount_flags::MNT_DETACH | abi::umount_flags::UMOUNT_NOFOLLOW,
                )
            },
            mount_fn,
        );
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    #[cfg(test)]
    pub fn apply_fstab_mounts<F>(
        fstab_text: &str,
        mountinfo_text: &str,
        only_netdev: bool,
        mount_fn: F,
    ) -> Vec<String>
    where
        F: FnMut(&str, &str, Option<&str>, u64, Option<&str>) -> io::Result<()>,
    {
        apply_fstab_mounts_with_esp_check(fstab_text, mountinfo_text, only_netdev, || false, mount_fn)
    }

    /// Read `/etc/fstab` distinguishing missing (`ENOENT`/`NotFound`) from unreadable files
    /// (`EACCES`/`EIO`/invalid UTF-8), then mount matching entries (`USER2-P1-05`).
    #[cfg(test)]
    pub fn load_and_apply_fstab_with_esp_check<R, E, F>(
        read_fstab: R,
        mountinfo_text: &str,
        only_netdev: bool,
        boot_loader_exists: E,
        mount_fn: F,
    ) -> Result<(), Vec<String>>
    where
        R: FnOnce() -> io::Result<String>,
        E: FnMut() -> bool,
        F: FnMut(&str, &str, Option<&str>, u64, Option<&str>) -> io::Result<()>,
    {
        let fstab = match read_fstab() {
            Ok(text) => text,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || os_posix::errno_of(&err) == Some(Errno::ENOENT) =>
            {
                return Ok(());
            }
            Err(err) => {
                return Err(vec![format!("read {}: {err}", abi::boot::FSTAB_PATH)]);
            }
        };
        let errors = apply_fstab_mounts_with_esp_check(
            &fstab,
            mountinfo_text,
            only_netdev,
            boot_loader_exists,
            mount_fn,
        );
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    #[cfg(test)]
    pub fn load_and_apply_fstab<R, F>(
        read_fstab: R,
        mountinfo_text: &str,
        only_netdev: bool,
        mount_fn: F,
    ) -> Result<(), Vec<String>>
    where
        R: FnOnce() -> io::Result<String>,
        F: FnMut(&str, &str, Option<&str>, u64, Option<&str>) -> io::Result<()>,
    {
        load_and_apply_fstab_with_esp_check(
            read_fstab,
            mountinfo_text,
            only_netdev,
            || false,
            mount_fn,
        )
    }
}

#[cfg(target_os = "wasi")]
mod runtime {
    use crate::helpers::{
        ACCEPTS_PER_TICK, BootHealthGate, CgroupOps, ControlClient, DirStat, FailedUnits,
        MAX_INIT_CONFIG_BYTES, MAX_MOUNTINFO_BYTES, RETAINED_RESCUE_PATH, STAGE2_EARLY_RUN_DIRS,
        SYSTEM_ENABLED_DIR, SYSTEM_ENABLED_PATH, UserRuntimeDirOps,
        admit_control, apply_enabled_overrides_map, bless_boot_good_with, build_graph,
        build_system_graph, check_fstab_target_no_symlinks, collect_shutdown_unmount_targets,
        dispatch_control, enrich_control_response_cgroups,
        ensure_user_mode_runtime_dir, execute_soft_reboot_cutover_with, exportd_identity,
        format_shutdown_record, host_lstat_is_symlink, load_and_apply_fstab_with_policy,
        load_units_from_dir, lookup_passwd_uid_gid, prepare_user_runtime_dir,
        read_enabled_overrides, read_to_string_bounded, repair_existing_system_enabled_dir,
        resolve_service_uid_gid, run_stage2_auto_merge_after_local_fstab,
        run_stage2_auto_merge_after_netdev_fstab, service_control_clients,
        setup_delegated_user_session_cgroup, setup_service_cgroup, unmount_shutdown_targets,
    };
    use crate::notify::{Notification, notify_socket_ready};
    use abi::{Call, CgroupLifetime, Creds, Errno};
    use os_posix::process::{
        Child, ServiceBindMount, ServiceGrant, SpawnOptions, Stdin, spawn_configured,
    };
    use os_posix::socket::{
        MSG_DONTWAIT, MSG_NOSIGNAL, SOCK_CLOEXEC, SOCK_NONBLOCK, UnixDatagram, UnixListener,
    };
    use os_services::control::{
        MAX_NOTIFY_DATAGRAM_BYTES, PeerCred, SYSTEM_CONTROL_SOCKET, SYSTEM_NOTIFY_SOCKET,
        user_manager_socket,
    };
    use os_services::graph::{UnitGraph, default_system_units};
    use os_services::manager::{ManagerAction, ServiceManager, ShutdownMode};
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    static REAP: AtomicBool = AtomicBool::new(true);
    static STOP: AtomicU32 = AtomicU32::new(0);

    #[unsafe(no_mangle)]
    pub extern "C" fn __os_init_signal(signal: u32) {
        if signal == 17 {
            REAP.store(true, Ordering::SeqCst);
        }
        if matches!(signal, 1 | 2 | 15) {
            let _ = STOP.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
        }
    }

    #[link(wasm_import_module = "wasix_32v1")]
    unsafe extern "C" {
        fn callback_signal(name: *const u8, len: usize);
        fn proc_id(pid: *mut u32) -> u32;
    }

    #[link(wasm_import_module = "os")]
    unsafe extern "C" {
        fn sigaction(signal: u32, kind: u32, mask: u32, flags: u32) -> i32;
        fn waitpid2(pid: i32, status: *mut u32, options: u32) -> i32;
    }

    struct LiveUnit {
        child: Option<Child>,
        ready_pipe: Option<Notification>,
        stop_child: Option<Child>,
        cgroup: Option<String>,
        cred_mount: Option<String>,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ActionOutcome {
        Continue,
        Exit,
        SoftReboot,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum LoopOutcome {
        Exit,
        SoftReboot,
    }

    fn install_signals() -> Result<(), String> {
        let name = b"__os_init_signal";
        // SAFETY: valid static callback name and scalar signal dispositions.
        unsafe {
            callback_signal(name.as_ptr(), name.len());
            let _ = sigaction(13, 1, 0, 0); // SIGPIPE -> SIG_IGN
            for sig in [1, 2, 15, 17] {
                if sigaction(sig, 2, 0, 0x1000_0000) < 0 {
                    return Err(format!("cannot install signal handler for {sig}"));
                }
            }
        }
        Ok(())
    }

    fn ensure_dir_mode(path: &str, mode: u16) {
        let _ = fs::create_dir_all(path);
        let _ = os_posix::batch(&[Call::Chmod {
            path: path.to_owned(),
            mode,
        }]);
    }

    fn chmod_path(path: &str, mode: u16) {
        let _ = os_posix::batch(&[Call::Chmod {
            path: path.to_owned(),
            mode,
        }]);
    }

    fn current_creds() -> Result<Creds, String> {
        let mut reply = os_posix::batch(&[Call::Getcreds]).map_err(|e| e.to_string())?;
        let val = reply
            .results
            .remove(0)
            .into_result()
            .map_err(|e| e.to_string())?;
        serde_json::from_value(val).map_err(|e| format!("invalid getcreds reply: {e}"))
    }

    fn resolve_default_uid() -> u32 {
        let wanted_user = read_to_string_bounded(
            Path::new("/run/os/boot-profile.json"),
            MAX_INIT_CONFIG_BYTES,
        )
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| v["default_user"].as_str().map(str::to_owned))
        .unwrap_or_else(|| "root".to_owned());
        if wanted_user == "root" {
            return 0;
        }
        if let Ok(passwd) = os_services::userdb::read_merged_passwd()
            && let Ok((uid, _gid)) = lookup_passwd_uid_gid(&passwd, &wanted_user)
        {
            return uid;
        }
        0
    }

    struct OsRuntimeOps;

    impl UserRuntimeDirOps for OsRuntimeOps {
        fn create_dir_all(&mut self, path: &str) -> Result<(), String> {
            fs::create_dir_all(path).map_err(|e| e.to_string())
        }

        fn chmod(&mut self, path: &str, mode: u16) -> Result<(), String> {
            let mut reply = os_posix::batch(&[Call::Chmod {
                path: path.to_owned(),
                mode,
            }])
            .map_err(|e| e.to_string())?;
            reply
                .results
                .remove(0)
                .into_result()
                .map(|_| ())
                .map_err(|e| e.to_string())
        }

        fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), String> {
            let mut reply = os_posix::batch(&[Call::Chown {
                path: path.to_owned(),
                uid: Some(uid),
                gid: Some(gid),
                nofollow: true,
            }])
            .map_err(|e| e.to_string())?;
            reply
                .results
                .remove(0)
                .into_result()
                .map(|_| ())
                .map_err(|e| e.to_string())
        }

        fn lstat(&self, path: &str) -> Result<DirStat, String> {
            let st = os_posix::stat(Path::new(path), false).map_err(|e| e.to_string())?;
            Ok(DirStat {
                is_dir: st.is_dir(),
                uid: st.uid,
                gid: st.gid,
                mode: st.mode,
            })
        }
    }

    impl CgroupOps for OsRuntimeOps {
        fn create(&mut self, path: &str, process_lifetime: bool) -> Result<(), abi::Error> {
            let mut reply = os_posix::batch(&[Call::CgroupCreate {
                path: path.to_owned(),
                controllers: None,
                lifetime: process_lifetime.then_some(CgroupLifetime::Process),
            }])
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
            reply.results.remove(0).into_result().map(|_| ())
        }

        fn set(&mut self, path: &str, key: &str, value: &str) -> Result<(), abi::Error> {
            let mut reply = os_posix::batch(&[Call::CgroupSet {
                path: path.to_owned(),
                key: key.to_owned(),
                value: value.to_owned(),
            }])
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
            reply.results.remove(0).into_result().map(|_| ())
        }

        fn remove(&mut self, path: &str) -> Result<(), abi::Error> {
            let mut reply = os_posix::batch(&[Call::CgroupRemove {
                path: path.to_owned(),
            }])
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
            reply.results.remove(0).into_result().map(|_| ())
        }

        fn chown_cgroup(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), abi::Error> {
            let fs_path = format!("/sys/fs/cgroup{}", path);
            let mut reply = os_posix::batch(&[Call::Chown {
                path: fs_path,
                uid: Some(uid),
                gid: Some(gid),
                nofollow: true,
            }])
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
            reply.results.remove(0).into_result().map(|_| ())
        }

        fn owner_uid(&mut self, path: &str) -> Result<Option<u32>, abi::Error> {
            let fs_path = format!("/sys/fs/cgroup{}", path);
            match os_posix::stat(Path::new(&fs_path), false) {
                Ok(st) => Ok(Some(st.uid)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(err) => Err(abi::Error::because(
                    os_posix::errno_of(&err).unwrap_or(Errno::EIO),
                    err.to_string(),
                )),
            }
        }
    }

    fn apply_enabled_file(path: &Path, graph: &mut UnitGraph, failed: &mut FailedUnits) {
        match read_enabled_overrides(path) {
            Ok(map) => apply_enabled_overrides_map(graph, &map, failed),
            Err(e) => eprintln!("init: {e}"),
        }
    }

    fn load_system_graph(default_uid: u32) -> Result<(UnitGraph, FailedUnits), String> {
        let mut units = default_system_units()
            .into_iter()
            .map(|u| (u.name.clone(), u))
            .collect();
        let mut failed = FailedUnits::default();
        load_units_from_dir(
            Path::new("/usr/lib/os/units"),
            &mut units,
            &mut failed,
            0,
            true,
        )?;
        load_units_from_dir(
            Path::new("/usr/lib/services"),
            &mut units,
            &mut failed,
            0,
            false,
        )?;
        load_units_from_dir(
            Path::new("/etc/services"),
            &mut units,
            &mut failed,
            0,
            false,
        )?;
        let mut graph = build_system_graph(default_uid, units, &mut failed)?;
        apply_enabled_file(Path::new(SYSTEM_ENABLED_PATH), &mut graph, &mut failed);
        Ok((graph, failed))
    }

    fn load_user_graph(home: &str, uid: u32) -> Result<(UnitGraph, FailedUnits), String> {
        let mut units = os_services::graph::default_user_units()
            .into_iter()
            .map(|u| (u.name.clone(), u))
            .collect();
        let mut failed = FailedUnits::default();
        let dir = Path::new(home).join(".config/os/units");
        if !home.is_empty() {
            load_units_from_dir(&dir, &mut units, &mut failed, uid, false)?;
        }
        let mut graph = build_graph(units, &mut failed)?;
        if !home.is_empty() {
            apply_enabled_file(&dir.join(".enabled.json"), &mut graph, &mut failed);
        }
        Ok((graph, failed))
    }

    fn run_devattach(device: &str) -> Result<(), String> {
        os_posix::init_preopens().map_err(|e| e.to_string())?;
        install_signals()?;
        let dev_path = format!("/dev/{device}");
        if !Path::new(&dev_path).exists() {
            return Err(format!("remote device {dev_path} is not attached"));
        }
        let _ = notify_socket_ready(Some(&format!("attached {dev_path}")));
        while STOP.load(Ordering::SeqCst) == 0 {
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    struct RuntimeScope<'a> {
        is_system: bool,
        user_home: Option<&'a str>,
        boot_health: BootHealthGate,
    }

    fn read_fstab_for_stage2_check() -> Option<String> {
        match read_to_string_bounded(Path::new(abi::boot::FSTAB_PATH), MAX_INIT_CONFIG_BYTES) {
            Ok(text) => Some(text),
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || os_posix::errno_of(&err) == Some(Errno::ENOENT) =>
            {
                Some(String::new())
            }
            Err(_) => None,
        }
    }

    fn read_boot_attempt_runtime_json() -> io::Result<Option<String>> {
        match read_to_string_bounded(
            Path::new(abi::boot_ctl::BOOT_ATTEMPT_RUNTIME_PATH),
            MAX_INIT_CONFIG_BYTES,
        ) {
            Ok(text) => Ok(Some(text)),
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || os_posix::errno_of(&err) == Some(Errno::ENOENT) =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    fn maybe_bless_boot_after_health(
        scope: &mut RuntimeScope<'_>,
        failed: &FailedUnits,
        manager: &ServiceManager,
    ) {
        if let Err(err) = scope.boot_health.bless_if_ready(failed, manager, || {
            bless_boot_good_with(os_posix::batch, read_boot_attempt_runtime_json).map(|_| ())
        }) {
            eprintln!("init: automatic BOOT_IOC_BLESS failed: {err}");
        }
    }

    fn execute_actions(
        actions: Vec<ManagerAction>,
        manager: &mut ServiceManager,
        failed: &mut FailedUnits,
        live: &mut BTreeMap<String, LiveUnit>,
        scope: &mut RuntimeScope<'_>,
        now_ms: u64,
    ) -> ActionOutcome {
        let mut outcome = ActionOutcome::Continue;
        for action in actions {
            match action {
                ManagerAction::SpawnService {
                    unit,
                    spec,
                    use_ready_fd,
                    notify_socket,
                } => {
                    let Some(mut argv) = spec.exec_start.clone() else {
                        let _ = manager.on_spawn_failed(&unit, "missing exec_start", now_ms);
                        continue;
                    };
                    // Built-in handler for optional `devattach@<name>.service` when no external
                    // `/usr/bin/devattach` binary is packaged.
                    if argv.first().map(String::as_str) == Some("/usr/bin/devattach")
                        && !Path::new("/usr/bin/devattach").exists()
                        && let Some(dev) = argv.get(1).cloned()
                    {
                        argv = vec!["/usr/bin/init".into(), "--devattach".into(), dev];
                    }
                    // Finding #17: Before PID 1 spawns `user-session@<uid>.service`, create and
                    // verify the UID-owned `0700` `/run/user/<uid>` directory so the per-user
                    // manager can bind its sockets cleanly after dropping privileges, and capture
                    // `(uid, gid)` so its cgroup subtree can be delegated to that UID.
                    let mut delegated_user_session: Option<(u32, u32)> = None;
                    if scope.is_system
                        && unit.starts_with("user-session@")
                        && let Some(ref user_spec) = spec.grant.user
                    {
                        let prep = os_services::userdb::read_merged_passwd()
                            .map_err(|e| format!("read merged passwd userdb: {e}"))
                            .and_then(|passwd| lookup_passwd_uid_gid(&passwd, user_spec))
                            .and_then(|(uid, gid)| {
                                let mut ops = OsRuntimeOps;
                                prepare_user_runtime_dir(&mut ops, uid, gid)?;
                                Ok((uid, gid))
                            });
                        match prep {
                            Ok((uid, gid)) => {
                                if uid != 0 {
                                    delegated_user_session = Some((uid, gid));
                                }
                            }
                            Err(err) => {
                                eprintln!("init: {unit}: prepare user runtime dir: {err}");
                                let _ = manager.on_spawn_failed(
                                    &unit,
                                    &format!("prepare user runtime dir: {err}"),
                                    now_ms,
                                );
                                continue;
                            }
                        }
                    }

                    // Place every managed service into its dedicated cgroup v2 subtree.
                    // Finding #19: Enforce declared cgroup v2 resource limits fail-closed
                    // instead of silently dropping limits if cgroup setup fails.
                    // For `user-session@<uid>.service` (`uid != 0`), enforce session limits on the
                    // root-owned `/user/slice-<uid>` ancestor and delegate `/user/slice-<uid>/services`
                    // + `/user/slice-<uid>/services/init.scope` to `<uid>:<gid>` so `init --user <uid>`
                    // can place its own services underneath without escaping or modifying session limits.
                    let cgroup_path = {
                        let mut ops = OsRuntimeOps;
                        let declared_limits = spec
                            .grant
                            .limits
                            .as_ref()
                            .filter(|limits| !limits.is_empty());
                        let effective_limits = declared_limits.cloned().unwrap_or_default();
                        let setup_res = if let Some((target_uid, target_gid)) =
                            delegated_user_session
                        {
                            setup_delegated_user_session_cgroup(
                                &mut ops,
                                target_uid,
                                target_gid,
                                &effective_limits,
                            )
                        } else {
                            setup_service_cgroup(
                                &mut ops,
                                scope.is_system,
                                manager.manager_uid(),
                                &unit,
                                &effective_limits,
                            )
                        };
                        match setup_res {
                            Ok(path) => Some(path),
                            Err(err) => {
                                if declared_limits.is_some() || delegated_user_session.is_some() {
                                    let _ = manager.on_spawn_failed(&unit, &err, now_ms);
                                    continue;
                                }
                                None
                            }
                        }
                    };

                    // Phase 5 (#136): Unseal and mount PQC-sealed `LoadCredentialEncrypted=`
                    // entries onto an isolated RO `tmpfs` at `/run/credentials/<unit>/` BEFORE
                    // spawning the service (fail closed on any error).
                    let cred_mount = if scope.is_system && !spec.load_credential_encrypted.is_empty()
                    {
                        let target_ids = if spec.grant.user.is_some() || spec.grant.group.is_some()
                        {
                            os_services::userdb::read_merged_passwd()
                                .map_err(|e| format!("read merged passwd: {e}"))
                                .and_then(|passwd| {
                                    let group = if spec.grant.group.is_some() {
                                        os_services::userdb::read_merged_group()
                                            .map_err(|e| format!("read merged group: {e}"))?
                                    } else {
                                        String::new()
                                    };
                                    resolve_service_uid_gid(
                                        &passwd,
                                        &group,
                                        spec.grant.user.as_deref(),
                                        spec.grant.group.as_deref(),
                                    )
                                })
                        } else {
                            Ok((0, 0))
                        };
                        match target_ids.and_then(|(svc_uid, svc_gid)| {
                            os_services::creds::prepare_unit_credentials(
                                &unit,
                                &spec.load_credential_encrypted,
                                svc_uid,
                                svc_gid,
                            )
                        }) {
                            Ok(dir) => dir,
                            Err(err) => {
                                if let Some(ref cg) = cgroup_path {
                                    let _ = OsRuntimeOps.remove(cg);
                                }
                                eprintln!("init: {unit}: credentials setup failed: {err}");
                                let _ = manager.on_spawn_failed(
                                    &unit,
                                    &format!("credentials: {err}"),
                                    now_ms,
                                );
                                continue;
                            }
                        }
                    } else {
                        None
                    };

                    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
                    env_map.insert("PATH".into(), "/usr/bin:/bin:/sbin".into());
                    if let Some(home) = scope.user_home
                        && !home.is_empty()
                    {
                        env_map.insert("HOME".into(), home.into());
                    }
                    for (k, v) in &spec.environment {
                        env_map.insert(k.clone(), v.clone());
                    }
                    if let Some(ref cred_dir) = cred_mount {
                        env_map.insert("CREDENTIALS_DIRECTORY".into(), cred_dir.clone());
                    }
                    let mut ready_pipe = None;
                    if use_ready_fd {
                        match Notification::open() {
                            Ok(pipe) => {
                                env_map.insert("OS_READY_FD".into(), pipe.fd());
                                ready_pipe = Some(pipe);
                            }
                            Err(err) => {
                                if cred_mount.is_some() {
                                    let _ = os_services::creds::teardown_unit_credentials(&unit);
                                }
                                if let Some(ref cg) = cgroup_path {
                                    let _ = OsRuntimeOps.remove(cg);
                                }
                                let _ = manager.on_spawn_failed(
                                    &unit,
                                    &format!("ready pipe: {err}"),
                                    now_ms,
                                );
                                continue;
                            }
                        }
                    }
                    if let Some(ref sock) = notify_socket {
                        env_map.insert("NOTIFY_SOCKET".into(), sock.clone());
                    }
                    let env: Vec<String> = env_map
                        .into_iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect();
                    let binds: Vec<ServiceBindMount<'_>> = spec
                        .grant
                        .bind_mounts
                        .iter()
                        .map(|b| ServiceBindMount {
                            source: b.source.as_str(),
                            target: b.target.as_str(),
                            read_only: b.read_only,
                        })
                        .collect();
                    let dev_refs: Vec<&str> =
                        spec.grant.devices.iter().map(String::as_str).collect();
                    let cloud_scope =
                        (!spec.grant.cloud_scope.is_empty()).then_some(&spec.grant.cloud_scope);
                    let needs_grant = matches!(
                        spec.name.as_str(),
                        "mountd.service"
                            | "compositor.service"
                            | "desktop-shell.service"
                            | "desktop-shell-root.service"
                            | "greeter.service"
                            | "kubelet.service"
                            | "netd.service"
                    ) || spec.grant.export_impersonate
                        || spec.grant.user.is_some()
                        || spec.grant.group.is_some()
                        || !binds.is_empty()
                        || spec.grant.mount_namespace.as_str() != "system"
                        || !dev_refs.is_empty()
                        || cloud_scope.is_some();
                    let service_grant = needs_grant.then(|| ServiceGrant {
                        export_impersonate: spec.grant.export_impersonate,
                        mount_namespace: spec.grant.mount_namespace.as_str(),
                        bind_mounts: &binds,
                        user: spec.grant.user.as_deref(),
                        group: spec.grant.group.as_deref(),
                        devices: &dev_refs,
                        cloud_scope,
                    });
                    let cwd = spec.cwd.as_deref().unwrap_or("/");
                    let opts = SpawnOptions {
                        cgroup: cgroup_path.as_deref(),
                        dup2: &[],
                        service_grant,
                        ..SpawnOptions::default()
                    };
                    match spawn_configured(&argv, Stdin::Null, cwd, &env, Some(0), &opts) {
                        Ok(child) => {
                            if let Some(ref mut pipe) = ready_pipe {
                                pipe.spawned();
                            }
                            let pid = child.id();
                            if manager.on_spawned(&unit, pid, now_ms).is_ok() {
                                manager.set_unit_cgroup(&unit, cgroup_path.clone());
                                if let Some(prev) = live.insert(
                                    unit,
                                    LiveUnit {
                                        child: Some(child),
                                        ready_pipe,
                                        stop_child: None,
                                        cgroup: cgroup_path,
                                        cred_mount,
                                    },
                                ) && let Some(old_sc) = prev.stop_child
                                {
                                    let _ = os_posix::batch(&[Call::Kill {
                                        pid: old_sc.id().to_string(),
                                        signal: Some(abi::SIGKILL),
                                    }]);
                                }
                            } else if cred_mount.is_some() {
                                let _ = os_services::creds::teardown_unit_credentials(&unit);
                            }
                        }
                        Err(err) => {
                            if cred_mount.is_some() {
                                let _ = os_services::creds::teardown_unit_credentials(&unit);
                            }
                            if let Some(ref cg) = cgroup_path {
                                let _ = OsRuntimeOps.remove(cg);
                            }
                            eprintln!("init: {unit}: spawn failed: {err}");
                            let _ = manager.on_spawn_failed(&unit, &err.to_string(), now_ms);
                        }
                    }
                }
                ManagerAction::ExecStop { unit, spec, pid } => {
                    let Some(argv) = spec.exec_stop.clone() else {
                        let follow = manager.on_exec_stop_finished(&unit, -1, now_ms);
                        match execute_actions(follow, manager, failed, live, scope, now_ms) {
                            ActionOutcome::Continue => {}
                            next => outcome = next,
                        }
                        continue;
                    };
                    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
                    env_map.insert("PATH".into(), "/usr/bin:/bin:/sbin".into());
                    if let Some(home) = scope.user_home
                        && !home.is_empty()
                    {
                        env_map.insert("HOME".into(), home.into());
                    }
                    for (k, v) in &spec.environment {
                        env_map.insert(k.clone(), v.clone());
                    }
                    if let Some(cred_dir) = live.get(&unit).and_then(|u| u.cred_mount.as_deref()) {
                        env_map.insert("CREDENTIALS_DIRECTORY".into(), cred_dir.to_owned());
                    }
                    env_map.insert("MAINPID".into(), pid.to_string());
                    let env: Vec<String> = env_map
                        .into_iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect();
                    let binds: Vec<ServiceBindMount<'_>> = spec
                        .grant
                        .bind_mounts
                        .iter()
                        .map(|b| ServiceBindMount {
                            source: b.source.as_str(),
                            target: b.target.as_str(),
                            read_only: b.read_only,
                        })
                        .collect();
                    let dev_refs: Vec<&str> =
                        spec.grant.devices.iter().map(String::as_str).collect();
                    let cloud_scope =
                        (!spec.grant.cloud_scope.is_empty()).then_some(&spec.grant.cloud_scope);
                    let needs_grant = spec.grant.export_impersonate
                        || spec.grant.user.is_some()
                        || spec.grant.group.is_some()
                        || !binds.is_empty()
                        || spec.grant.mount_namespace.as_str() != "system"
                        || !dev_refs.is_empty()
                        || cloud_scope.is_some();
                    let service_grant = needs_grant.then(|| ServiceGrant {
                        export_impersonate: spec.grant.export_impersonate,
                        mount_namespace: spec.grant.mount_namespace.as_str(),
                        bind_mounts: &binds,
                        user: spec.grant.user.as_deref(),
                        group: spec.grant.group.as_deref(),
                        devices: &dev_refs,
                        cloud_scope,
                    });
                    let cgroup = live.get(&unit).and_then(|u| u.cgroup.clone());
                    let cwd = spec.cwd.as_deref().unwrap_or("/");
                    let opts = SpawnOptions {
                        cgroup: cgroup.as_deref(),
                        dup2: &[],
                        service_grant,
                        ..SpawnOptions::default()
                    };
                    match spawn_configured(&argv, Stdin::Null, cwd, &env, Some(0), &opts) {
                        Ok(stop_child) => {
                            if let Some(entry) = live.get_mut(&unit) {
                                entry.stop_child = Some(stop_child);
                            }
                        }
                        Err(err) => {
                            eprintln!("init: {unit}: exec_stop spawn failed: {err}");
                            let follow = manager.on_exec_stop_finished(&unit, -1, now_ms);
                            match execute_actions(follow, manager, failed, live, scope, now_ms) {
                                ActionOutcome::Continue => {}
                                next => outcome = next,
                            }
                        }
                    }
                }
                ManagerAction::MountFs { unit, spec } => {
                    let _ = fs::create_dir_all(&spec.target);
                    let mut res = os_posix::mount(
                        Some(std::path::Path::new(&spec.source)),
                        std::path::Path::new(&spec.target),
                        Some(&spec.fstype),
                        spec.flags,
                        spec.options.as_deref(),
                    )
                    .map_err(|e| e.to_string());
                    let mut deferred_stage2_ext_ok = false;
                    if res.is_ok() && unit == "cloud.mount" {
                        let netdev_res = mount_system_fstab(true);
                        if let Err(errs) = netdev_res {
                            let summary = format!(
                                "mandatory _netdev fstab mount failed: {}",
                                errs.join("; ")
                            );
                            failed.record_mandatory_boot_failure(
                                "netdev-fstab.mount",
                                summary.clone(),
                            );
                            scope.boot_health.on_mandatory_failure();
                            if scope.is_system {
                                let _ = fs::remove_file("/run/os/boot-healthy");
                            }
                            res = Err(summary);
                        } else if scope.boot_health.stage2_ext_deferred {
                            // `R3-H4` / `R4-H8`: Trigger deferred Stage 2 extension auto-merge
                            // right after `_netdev` `/var` (or extension submount) finishes
                            // mounting in `mount_system_fstab(true)`.
                            let fstab_opt = read_fstab_for_stage2_check();
                            let mountinfo = read_to_string_bounded(
                                Path::new("/proc/self/mountinfo"),
                                MAX_MOUNTINFO_BYTES,
                            )
                            .unwrap_or_default();
                            match run_stage2_auto_merge_after_netdev_fstab(
                                fstab_opt.as_deref(),
                                &mountinfo,
                                &Ok(()),
                                os_posix::batch,
                            ) {
                                Ok(()) => {
                                    deferred_stage2_ext_ok = true;
                                }
                                Err(err) => {
                                    failed.record_mandatory_boot_failure(
                                        "stage2-extensions.service",
                                        err.clone(),
                                    );
                                    scope.boot_health.on_mandatory_failure();
                                    if scope.is_system {
                                        let _ = fs::remove_file("/run/os/boot-healthy");
                                    }
                                    res = Err(err);
                                }
                            }
                        }
                    }
                    let _ = manager.on_mount_result(&unit, res, now_ms);
                    if deferred_stage2_ext_ok
                        && scope.boot_health.on_deferred_stage2_ext_succeeded(
                            failed,
                            manager,
                            || {
                                ensure_dir_mode("/run/os", 0o755);
                                fs::write("/run/os/boot-healthy", "{\"healthy\":true}\n")
                            },
                        )
                    {
                        maybe_bless_boot_after_health(scope, failed, manager);
                    }
                }
                ManagerAction::UmountFs { target, .. } => {
                    let _ = os_posix::umount2(
                        std::path::Path::new(&target),
                        abi::umount_flags::MNT_DETACH,
                    );
                }
                ManagerAction::SignalUnit { unit, pid, signal } => {
                    let _ = os_posix::batch(&[Call::Kill {
                        pid: pid.to_string(),
                        signal: Some(signal),
                    }]);
                    // On `SIGKILL` (e.g. `stop_timeout_ms` escalation), also terminate any hung
                    // `exec_stop` helper so it cannot leak or pin the unit's cgroup (`USER3-P2-05`).
                    if signal == abi::SIGKILL
                        && let Some(stop_pid) = live
                            .get(&unit)
                            .and_then(|entry| entry.stop_child.as_ref().map(Child::id))
                    {
                        let _ = os_posix::batch(&[Call::Kill {
                            pid: stop_pid.to_string(),
                            signal: Some(abi::SIGKILL),
                        }]);
                    }
                }
                ManagerAction::MarkBootHealthy => {
                    if scope.boot_health.on_mark_boot_healthy(failed, manager, || {
                        ensure_dir_mode("/run/os", 0o755);
                        fs::write("/run/os/boot-healthy", "{\"healthy\":true}\n")
                    }) {
                        maybe_bless_boot_after_health(scope, failed, manager);
                    }
                }
                ManagerAction::CloseCleanRoot { reboot } => {
                    if scope.is_system {
                        if let Err(err) = os_services::creds::teardown_all_credentials() {
                            eprintln!("init: shutdown credential teardown warning: {err}");
                        }
                        let mounts_text = read_to_string_bounded(
                            Path::new("/proc/mounts"),
                            MAX_MOUNTINFO_BYTES,
                        )
                        .unwrap_or_default();
                        let targets = collect_shutdown_unmount_targets(&mounts_text);
                        let target_refs: Vec<&str> = targets.iter().map(String::as_str).collect();
                        let errors = unmount_shutdown_targets(&target_refs, |target| {
                            os_posix::umount2(
                                std::path::Path::new(target),
                                abi::umount_flags::MNT_DETACH,
                            )
                        });
                        ensure_dir_mode("/run/os", 0o755);
                        let mode = if reboot { "reboot" } else { "poweroff" };
                        let record = format_shutdown_record(mode, &errors);
                        let _ = fs::write("/run/os/shutdown", record);
                    }
                    outcome = ActionOutcome::Exit;
                }
                ManagerAction::ExecuteSoftReboot => {
                    for (_, removed) in std::mem::take(live) {
                        if let Some(ref cg) = removed.cgroup {
                            let _ = OsRuntimeOps.remove(cg);
                        }
                    }
                    outcome = ActionOutcome::SoftReboot;
                }
                ManagerAction::Log { unit, message } => {
                    eprintln!("init: {unit}: {message}");
                }
            }
        }
        outcome
    }

    fn run_manager_loop(
        mut manager: ServiceManager,
        mut failed: FailedUnits,
        control_sock: UnixListener,
        notify_sock: UnixDatagram,
        mut scope: RuntimeScope<'_>,
    ) -> Result<LoopOutcome, String> {
        let mut live: BTreeMap<String, LiveUnit> = BTreeMap::new();
        let mut clients = Vec::new();
        let enabled_path = if scope.is_system {
            Some(std::path::PathBuf::from(SYSTEM_ENABLED_PATH))
        } else {
            scope
                .user_home
                .filter(|h| !h.is_empty())
                .map(|h| Path::new(h).join(".config/os/units/.enabled.json"))
        };
        let clock = Instant::now();
        let now_ms = || clock.elapsed().as_millis().min(u64::MAX as u128) as u64;
        let mut notify_buf = vec![0u8; MAX_NOTIFY_DATAGRAM_BYTES];
        let mut reap_followup_at: Option<u64> = None;

        loop {
            let now = now_ms();

            // 1. Handle termination signals -> private manager-local ordered reverse shutdown
            //    (Finding #28: works for both PID 1 and per-user managers without routing through
            //    root-only external control-socket `Poweroff`).
            let stop_sig = STOP.load(Ordering::SeqCst);
            if stop_sig != 0 && manager.shutdown_mode() == ShutdownMode::None {
                let actions = manager.begin_local_shutdown(now);
                match execute_actions(
                    actions,
                    &mut manager,
                    &mut failed,
                    &mut live,
                    &mut scope,
                    now,
                ) {
                    ActionOutcome::Continue => {}
                    ActionOutcome::Exit => return Ok(LoopOutcome::Exit),
                    ActionOutcome::SoftReboot => return Ok(LoopOutcome::SoftReboot),
                }
            }

            // 2. Reap direct and adopted exited children on `SIGCHLD` (plus a single delayed
            //    follow-up pass for un-waited host-spawned children once their host-wait grace
            //    window expires), or check our own explicitly managed unit PIDs without stealing
            //    unrelated host-spawned children.
            let got_sigchld = REAP.swap(false, Ordering::SeqCst);
            let due_followup = reap_followup_at.is_some_and(|at| now >= at);
            if got_sigchld {
                reap_followup_at = Some(now.saturating_add(550));
            } else if due_followup {
                reap_followup_at = None;
            }
            let handle_reaped = |reaped_pid: u32,
                                 status: u32,
                                 manager: &mut ServiceManager,
                                 failed: &mut FailedUnits,
                                 live: &mut BTreeMap<String, LiveUnit>,
                                 scope: &mut RuntimeScope<'_>|
             -> ActionOutcome {
                let exit_code = if status & 0x7f == 0 {
                    ((status >> 8) & 0xff) as i32
                } else {
                    128 + (status & 0x7f) as i32
                };
                let stop_owner = live.iter().find_map(|(name, u)| {
                    u.stop_child
                        .as_ref()
                        .is_some_and(|c| c.id() == reaped_pid)
                        .then(|| name.clone())
                });
                let actions = if let Some(unit_name) = stop_owner {
                    let mut remove_entry = false;
                    if let Some(entry) = live.get_mut(&unit_name) {
                        entry.stop_child = None;
                        remove_entry = entry.child.is_none();
                    }
                    if remove_entry && let Some(removed) = live.remove(&unit_name) {
                        manager.set_unit_cgroup(&unit_name, None);
                        if removed.cred_mount.is_some() {
                            let _ = os_services::creds::teardown_unit_credentials(&unit_name);
                        }
                        if let Some(ref cg) = removed.cgroup {
                            let _ = OsRuntimeOps.remove(cg);
                        }
                    }
                    manager.on_exec_stop_finished(&unit_name, exit_code, now_ms())
                } else {
                    let main_owner = live.iter().find_map(|(name, u)| {
                        u.child
                            .as_ref()
                            .is_some_and(|c| c.id() == reaped_pid)
                            .then(|| name.clone())
                    });
                    if let Some(unit_name) = main_owner {
                        let mut remove_entry = false;
                        if let Some(entry) = live.get_mut(&unit_name) {
                            entry.child = None;
                            entry.ready_pipe = None;
                            remove_entry = entry.stop_child.is_none();
                        }
                        if remove_entry && let Some(removed) = live.remove(&unit_name) {
                            manager.set_unit_cgroup(&unit_name, None);
                            if removed.cred_mount.is_some() {
                                let _ = os_services::creds::teardown_unit_credentials(&unit_name);
                            }
                            if let Some(ref cg) = removed.cgroup {
                                let _ = OsRuntimeOps.remove(cg);
                            }
                        }
                    }
                    manager.on_exited(reaped_pid, exit_code, now_ms())
                };
                execute_actions(actions, manager, failed, live, scope, now_ms())
            };
            if got_sigchld || due_followup {
                loop {
                    let mut status = 0u32;
                    // SAFETY: status points to a live u32; -1/WNOHANG select ended children.
                    let pid = unsafe { waitpid2(-1, &mut status, 1) };
                    match pid {
                        1.. => match handle_reaped(
                            pid as u32,
                            status,
                            &mut manager,
                            &mut failed,
                            &mut live,
                            &mut scope,
                        ) {
                            ActionOutcome::Continue => {}
                            ActionOutcome::Exit => return Ok(LoopOutcome::Exit),
                            ActionOutcome::SoftReboot => return Ok(LoopOutcome::SoftReboot),
                        },
                        0 | -12 => break, // No ended child or ECHILD
                        -27 => continue,  // EINTR
                        _ => break,
                    }
                }
            } else if !live.is_empty() {
                let mut managed_pids: Vec<u32> = Vec::with_capacity(live.len());
                for u in live.values() {
                    if let Some(ref child) = u.child {
                        managed_pids.push(child.id());
                    }
                    if let Some(ref sc) = u.stop_child {
                        managed_pids.push(sc.id());
                    }
                }
                for target_pid in managed_pids {
                    let mut status = 0u32;
                    // SAFETY: status points to a live u32; specific managed PID + WNOHANG.
                    let pid = unsafe { waitpid2(target_pid as i32, &mut status, 1) };
                    if pid > 0 {
                        match handle_reaped(
                            pid as u32,
                            status,
                            &mut manager,
                            &mut failed,
                            &mut live,
                            &mut scope,
                        ) {
                            ActionOutcome::Continue => {}
                            ActionOutcome::Exit => return Ok(LoopOutcome::Exit),
                            ActionOutcome::SoftReboot => return Ok(LoopOutcome::SoftReboot),
                        }
                    }
                }
            }

            // 3. Drain non-blocking `NOTIFY_SOCKET` datagrams authenticated via kernel `SO_PEERCRED`.
            for _ in 0..32 {
                match notify_sock.recv_with_cred(&mut notify_buf, 0, MSG_DONTWAIT) {
                    Ok((n, _, raw_cred, _)) if n > 0 => {
                        let cred = PeerCred {
                            pid: raw_cred.pid,
                            uid: raw_cred.uid,
                            gid: raw_cred.gid,
                        };
                        let _ = manager.on_notify(cred, &notify_buf[..n], now_ms());
                    }
                    Ok(_) => break,
                    Err(Errno::EAGAIN) => break,
                    Err(Errno::EINTR) => continue,
                    Err(_) => break,
                }
            }

            // 4. Poll `OS_READY_FD` readiness pipes.
            let mut ready_events: Vec<(String, u32)> = Vec::new();
            let mut failed_pipes: Vec<String> = Vec::new();
            for (name, unit) in &mut live {
                if let Some(ref mut pipe) = unit.ready_pipe
                    && let Some(ref child) = unit.child
                {
                    match pipe.check() {
                        Ok(true) => {
                            ready_events.push((name.clone(), child.id()));
                            unit.ready_pipe = None;
                        }
                        Ok(false) => {}
                        Err(_) => {
                            failed_pipes.push(name.clone());
                            unit.ready_pipe = None;
                        }
                    }
                }
            }
            for (name, pid) in ready_events {
                let _ = manager.on_ready_fd(&name, pid, now_ms());
            }
            for _ in failed_pipes {
                // Readiness timeout or child exit handles failure cleanly.
            }

            // 5. Advance DAG state machine (starts, stops, backoffs, timeouts, shutdown barrier).
            let actions = manager.tick(now_ms());
            match execute_actions(
                actions,
                &mut manager,
                &mut failed,
                &mut live,
                &mut scope,
                now_ms(),
            ) {
                ActionOutcome::Continue => {}
                ActionOutcome::Exit => return Ok(LoopOutcome::Exit),
                ActionOutcome::SoftReboot => return Ok(LoopOutcome::SoftReboot),
            }
            if manager.is_shutdown_complete() {
                return Ok(if manager.shutdown_mode() == ShutdownMode::SoftReboot {
                    LoopOutcome::SoftReboot
                } else {
                    LoopOutcome::Exit
                });
            }
            if scope.boot_health.retry_publish_if_pending(&failed, &manager, || {
                ensure_dir_mode("/run/os", 0o755);
                fs::write("/run/os/boot-healthy", "{\"healthy\":true}\n")
            }) {
                maybe_bless_boot_after_health(&mut scope, &failed, &manager);
            }

            // 6. Bound both accept work and total I/O, including repeated EINTR.
            let tick_now = Instant::now();
            for _ in 0..ACCEPTS_PER_TICK {
                match control_sock.accept_flags(SOCK_CLOEXEC | SOCK_NONBLOCK) {
                    Ok((stream, raw))
                        if admit_control(&clients, raw.uid, manager.manager_uid()) =>
                    {
                        let peer = PeerCred {
                            pid: raw.pid,
                            uid: raw.uid,
                            gid: raw.gid,
                        };
                        clients.push((stream, ControlClient::new(peer, tick_now)));
                    }
                    Ok(_) | Err(Errno::EINTR) => {}
                    Err(_) => break,
                }
            }
            let pending_actions = service_control_clients(
                &mut clients,
                tick_now,
                |stream, buf| stream.recv(buf, MSG_DONTWAIT),
                |stream, buf| stream.send(buf, MSG_DONTWAIT | MSG_NOSIGNAL),
                |peer, req| {
                    let (mut resp, actions) = dispatch_control(
                        &mut manager,
                        &failed,
                        enabled_path.as_deref(),
                        peer,
                        req,
                        now_ms(),
                    );
                    enrich_control_response_cgroups(&mut resp, Path::new("/sys/fs/cgroup"));
                    (resp, actions)
                },
            );
            let client_outcome = if pending_actions.is_empty() {
                ActionOutcome::Continue
            } else {
                execute_actions(
                    pending_actions,
                    &mut manager,
                    &mut failed,
                    &mut live,
                    &mut scope,
                    now_ms(),
                )
            };
            match client_outcome {
                ActionOutcome::Continue => {}
                ActionOutcome::Exit => return Ok(LoopOutcome::Exit),
                ActionOutcome::SoftReboot => return Ok(LoopOutcome::SoftReboot),
            }

            let sleep_ms = if manager.has_transitioning_units() {
                8
            } else {
                25
            };
            std::thread::sleep(Duration::from_millis(sleep_ms));
        }
    }

    fn mount_system_fstab(only_netdev: bool) -> Result<(), Vec<String>> {
        let mountinfo = read_to_string_bounded(Path::new("/proc/self/mountinfo"), MAX_MOUNTINFO_BYTES)
            .unwrap_or_default();
        let res = load_and_apply_fstab_with_policy(
            || read_to_string_bounded(Path::new(abi::boot::FSTAB_PATH), MAX_INIT_CONFIG_BYTES),
            || {
                read_to_string_bounded(
                    Path::new(abi::boot::BOOT_POLICY_PATH),
                    MAX_INIT_CONFIG_BYTES,
                )
            },
            || {
                read_to_string_bounded(
                    Path::new(abi::boot::CRYPTTAB_STATUS_PATH),
                    MAX_INIT_CONFIG_BYTES,
                )
            },
            &mountinfo,
            only_netdev,
            || Path::new(abi::boot::BOOT_LOADER_CONF).is_file(),
            |src, tgt, fstype, flags, data| {
                let is_remount = (flags & abi::mount_flags::MS_REMOUNT) != 0;
                if !is_remount {
                    // R3-H13 (#134): Create missing directory prefixes without traversing
                    // symlinks; `os_posix::mount` (`Vfs::mount`) also atomically rejects any
                    // symlink component during mount target resolution (eliminating TOCTOU).
                    check_fstab_target_no_symlinks(tgt, &mut host_lstat_is_symlink).map_err(
                        |msg| io::Error::new(io::ErrorKind::PermissionDenied, msg),
                    )?;
                    let mut prefix = String::new();
                    for seg in tgt.split('/').filter(|s| !s.is_empty()) {
                        prefix.push('/');
                        prefix.push_str(seg);
                        match host_lstat_is_symlink(&prefix) {
                            Ok(Some(true)) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    format!(
                                        "refusing fstab mount target '{tgt}': component '{prefix}' is a symlink"
                                    ),
                                ));
                            }
                            Ok(Some(false)) => {}
                            Ok(None) => {
                                let _ = fs::create_dir(&prefix);
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    check_fstab_target_no_symlinks(tgt, &mut host_lstat_is_symlink).map_err(
                        |msg| io::Error::new(io::ErrorKind::PermissionDenied, msg),
                    )?;
                }
                let src_path = if src.is_empty() {
                    None
                } else {
                    Some(std::path::Path::new(src))
                };
                os_posix::mount(
                    src_path,
                    std::path::Path::new(tgt),
                    fstype,
                    flags,
                    data,
                )
            },
        );
        if let Err(ref errors) = res {
            for err in errors {
                eprintln!("init: fstab mount failed: {err}");
            }
        }
        res
    }

    pub fn run() -> Result<(), String> {
        let args: Vec<String> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("--devattach") {
            let dev = args
                .get(2)
                .ok_or_else(|| "missing device name for --devattach".to_owned())?;
            return run_devattach(dev);
        }

        os_posix::init_preopens().map_err(|e| e.to_string())?;
        install_signals()?;

        if args.get(1).map(String::as_str) == Some("--user") {
            let creds = current_creds()?;
            if creds.uid == 0 {
                return Err("per-user service manager refuses uid 0".into());
            }
            if let Some(arg_uid) = args.get(2)
                && arg_uid.parse::<u32>().ok() != Some(creds.uid)
            {
                return Err(format!(
                    "requested user uid '{arg_uid}' does not match process uid {}",
                    creds.uid
                ));
            }
            let mut dir_ops = OsRuntimeOps;
            let user_dir = ensure_user_mode_runtime_dir(&mut dir_ops, creds.uid)?;
            let notify_path = format!("{user_dir}/notify.sock");
            let control_path = user_manager_socket(creds.uid);
            let _ = fs::remove_file(&notify_path);
            let _ = fs::remove_file(&control_path);

            let notify_sock = UnixDatagram::bind(&notify_path)
                .map_err(|e| format!("bind {notify_path}: {}", e.text()))?;
            let _ = notify_sock.set_nonblocking(true);
            chmod_path(&notify_path, 0o600);

            let control_sock = UnixListener::bind(&control_path)
                .map_err(|e| format!("bind {control_path}: {}", e.text()))?;
            control_sock.set_nonblocking(true).map_err(|e| e.text().to_owned())?;
            chmod_path(&control_path, 0o600);

            let (graph, failed) = load_user_graph(&creds.home, creds.uid)?;
            let mut manager =
                ServiceManager::new_user(creds.uid, graph).map_err(|e| e.to_string())?;
            failed.boot_target(&mut manager, "mountd.service")?;
            failed.boot_target(&mut manager, "exportd.service")?;
            let _ = notify_socket_ready(Some(&format!("user manager ready (uid {})", creds.uid)));
            let _ = run_manager_loop(
                manager,
                failed,
                control_sock,
                notify_sock,
                RuntimeScope {
                    is_system: false,
                    user_home: Some(&creds.home),
                    boot_health: BootHealthGate::new(false, false),
                },
            )?;
            return Ok(());
        }

        // System PID 1 mode.
        let mut pid = 0u32;
        // SAFETY: `pid` points to a valid u32.
        unsafe {
            if proc_id(&mut pid) != 0 || pid != 1 {
                return Err("requires PID 1 boot capability".into());
            }
        }
        for &(dir, mode) in STAGE2_EARLY_RUN_DIRS {
            ensure_dir_mode(dir, mode);
        }
        let mut dirs = OsRuntimeOps;
        let passwd = os_services::userdb::read_merged_passwd().map_err(|e| e.to_string())?;
        let (uid, gid) = exportd_identity(&passwd)?;
        for (path, mode) in [
            ("/run/mount", 0o755),
            ("/run/kubelet", 0o755),
            ("/run/net", 0o755),
            ("/run/export", 0o755),
            ("/run/export/share", 0o1777),
        ] {
            dirs.create_dir_all(path)?;
            if path != "/run/mount" && path != "/run/kubelet" && path != "/run/net" {
                dirs.chown(path, uid, gid)?;
            }
            dirs.chmod(path, mode)?;
        }
        // Finding #9: Stage 2 PID 1 is alive; unlink retained Stage 1 rescue binary cleanly.
        let _ = fs::remove_file(RETAINED_RESCUE_PATH);
        // Mount local `/etc/fstab` filesystems (skipping `noauto` and `_netdev`, respecting `nofail`).
        // Distinguish ENOENT from unreadable `/etc/fstab` and record mandatory failures to block
        // `MarkBootHealthy` (`/run/os/boot-healthy`).
        let local_fstab_res = mount_system_fstab(false);
        // `R2-B3` / `R3-H4`: Trigger Stage 2 automatic extension merge (`EXT_IOC_STAGE2_AUTO_MERGE`)
        // ONLY AFTER `/var` is actually mounted! If `/var` failed in `local_fstab_res` (do NOT wipe
        // early confexts or lock `stage2_auto_merge_done = true`) or is deferred as `_netdev` (wait
        // until `mount_system_fstab(true)` mounts `/var`), hold off cleanly!
        let fstab_opt = read_fstab_for_stage2_check();
        let mountinfo_after_local =
            read_to_string_bounded(Path::new("/proc/self/mountinfo"), MAX_MOUNTINFO_BYTES)
                .unwrap_or_default();
        let (stage2_ext_res, stage2_ext_deferred) = run_stage2_auto_merge_after_local_fstab(
            fstab_opt.as_deref(),
            &mountinfo_after_local,
            &local_fstab_res,
            os_posix::batch,
        );
        // `B-04` / `R5-H11`: Do NOT eagerly create `/var/lib/os/services` on boot so unmodified
        // `ForkOnBusy` `@var` forks remain 100% clean (`ENOENT` => zero writes). If the directory
        // ALREADY exists, reject symlinks/unsafe ancestors and repair ownership/mode to `0:0 0o755`
        // ONLY when it differs (`set_system_dir_0755` skips writes when already `0:0 0o755`).
        if let Err(e) = repair_existing_system_enabled_dir(Path::new(SYSTEM_ENABLED_DIR)) {
            eprintln!("init: {SYSTEM_ENABLED_DIR}: {e}");
        }
        let _ = fs::remove_file(SYSTEM_NOTIFY_SOCKET);
        let _ = fs::remove_file(SYSTEM_CONTROL_SOCKET);

        let notify_sock = UnixDatagram::bind(SYSTEM_NOTIFY_SOCKET)
            .map_err(|e| format!("bind {SYSTEM_NOTIFY_SOCKET}: {}", e.text()))?;
        let _ = notify_sock.set_nonblocking(true);
        chmod_path(SYSTEM_NOTIFY_SOCKET, 0o666);

        let control_sock = UnixListener::bind(SYSTEM_CONTROL_SOCKET)
            .map_err(|e| format!("bind {SYSTEM_CONTROL_SOCKET}: {}", e.text()))?;
        control_sock
            .set_nonblocking(true)
            .map_err(|e| e.text().to_owned())?;
        chmod_path(SYSTEM_CONTROL_SOCKET, 0o666);

        let default_uid = resolve_default_uid();
        let (graph, mut failed) = load_system_graph(default_uid)?;
        if let Err(errs) = local_fstab_res {
            failed.record_mandatory_boot_failure(
                "local-fstab.mount",
                format!("mandatory local fstab mount failed: {}", errs.join("; ")),
            );
        }
        if let Err(err) = stage2_ext_res {
            failed.record_mandatory_boot_failure("stage2-extensions.service", err);
        }
        let mut manager = ServiceManager::new_system(graph).map_err(|e| e.to_string())?;
        failed.boot_target(&mut manager, "multi-user.target")?;
        let outcome = run_manager_loop(
            manager,
            failed,
            control_sock,
            notify_sock,
            RuntimeScope {
                is_system: true,
                user_home: None,
                boot_health: BootHealthGate::new(true, stage2_ext_deferred),
            },
        )?;
        match outcome {
            LoopOutcome::Exit => Ok(()),
            LoopOutcome::SoftReboot => {
                // `control_sock` and `notify_sock` were moved into `run_manager_loop` and are now
                // closed; execute the ordered Stage 2 PID 1 soft-reboot cutover and in-place execve.
                let base_env: Vec<(String, String)> = std::env::vars().collect();
                execute_soft_reboot_cutover_with(
                    os_services::creds::teardown_all_credentials,
                    || {
                        let _ = fs::remove_file("/run/os/boot-healthy");
                    },
                    || {
                        let _ = fs::remove_file(SYSTEM_CONTROL_SOCKET);
                        let _ = fs::remove_file(SYSTEM_NOTIFY_SOCKET);
                    },
                    os_posix::batch,
                    &base_env,
                    |path, argv, env| {
                        let err = os_posix::process::execve(path, argv, env);
                        Err(format!("soft-reboot execve('{path}') failed: {err}"))
                    },
                )
            }
        }
    }
}

fn main() {
    #[cfg(target_os = "wasi")]
    let result = runtime::run();
    #[cfg(not(target_os = "wasi"))]
    let result: Result<(), String> = Err("requires the OS WASI runtime".into());
    if let Err(error) = result {
        eprintln!("init: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::helpers::*;
    use abi::Errno;
    use os_services::control::{
        ControlRequest, ControlResponse, MAX_CONTROL_FRAME_BYTES, PeerCred, decode_response_frame,
    };
    use os_services::graph::{default_system_units, default_user_units};
    use os_services::manager::ServiceManager;
    use os_services::unit::ResourceLimits;
    use std::collections::BTreeMap;
    use std::fs;
    use std::io;
    use std::path::Path;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    fn test_dir(label: &str) -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("init-{label}-{stamp}"));
        fs::create_dir(&dir).unwrap();
        dir
    }

    fn os_err(errno: Errno) -> io::Error {
        io::Error::other(os_posix::OsCallError(abi::Error::new(errno)))
    }

    #[test]
    fn control_client_fragmented_request_and_blocked_partial_reply() {
        let now = Instant::now();
        let peer = PeerCred {
            uid: 12,
            pid: 88,
            gid: 13,
        };
        let mut c = ControlClient::new(peer, now);
        assert!(c.service(
            now,
            |_| Err(Errno::EAGAIN),
            |_| unreachable!(),
            |_, _| unreachable!()
        ));
        let first = br#"{"op":"li"#;
        assert!(c.service(
            now,
            |buf| {
                buf[..first.len()].copy_from_slice(first);
                Ok(first.len())
            },
            |_| unreachable!(),
            |_, _| unreachable!()
        ));
        let response = ControlResponse::Ok {
            message: Some("x".repeat(8192)),
        };
        assert!(c.service(
            now,
            |buf| {
                buf[..5].copy_from_slice(b"st\"}\n");
                Ok(5)
            },
            |_| Err(Errno::EAGAIN),
            |p, req| {
                assert_eq!(p, peer);
                assert_eq!(req, ControlRequest::List);
                response.clone()
            }
        ));
        let mut wire = Vec::new();
        while c.service(
            now,
            |_| unreachable!(),
            |buf| {
                assert!(buf.len() <= 4096);
                let n = buf.len().min(123);
                wire.extend_from_slice(&buf[..n]);
                Ok(n)
            },
            |_, _| unreachable!(),
        ) {}
        assert_eq!(decode_response_frame(&wire).unwrap(), response);
    }

    #[test]
    fn control_caps_deadlines_and_oversize_frames() {
        let now = Instant::now();
        let mut clients = Vec::new();
        for i in 0..MAX_CONTROL_CLIENTS {
            let uid = (i / CONTROL_CLIENTS_PER_UID) as u32;
            assert!(admit_control(&clients, uid, 0));
            clients.push((
                (),
                ControlClient::new(
                    PeerCred {
                        uid,
                        ..Default::default()
                    },
                    now,
                ),
            ));
            if i == CONTROL_CLIENTS_PER_UID - 1 {
                assert!(!admit_control(&clients, uid, 0));
                assert!(admit_control(&clients, 100, 100));
                assert!(!admit_control(&clients, 100, 101));
            }
        }
        assert!(!admit_control(&clients, 100, 0));
        let c = &mut clients[0].1;
        assert!(c.service(
            now,
            |b| {
                b[0] = b'{';
                Ok(1)
            },
            |_| unreachable!(),
            |_, _| unreachable!()
        ));
        assert!(!c.service(
            now + CONTROL_TIMEOUT,
            |_| unreachable!(),
            |_| unreachable!(),
            |_, _| unreachable!()
        ));

        let c = &mut clients[1].1;
        let mut received = 0;
        while received < MAX_CONTROL_FRAME_BYTES {
            assert!(c.service(
                now,
                |b| {
                    b.fill(b' ');
                    received += b.len();
                    Ok(b.len())
                },
                |_| unreachable!(),
                |_, _| unreachable!()
            ));
        }
        assert!(c.service(
            now,
            |b| {
                assert_eq!(b.len(), 1);
                b[0] = b'x';
                Ok(1)
            },
            |b| {
                assert!(matches!(
                    decode_response_frame(b),
                    Ok(ControlResponse::Error {
                        errno: Errno::E2BIG,
                        ..
                    })
                ));
                Err(Errno::EAGAIN)
            },
            |_, _| unreachable!()
        ));
        assert!(!c.service(
            now + CONTROL_TIMEOUT,
            |_| unreachable!(),
            |_| unreachable!(),
            |_, _| unreachable!()
        ));
    }

    #[test]
    fn invalid_overrides_are_failed_and_cannot_be_activated() {
        let dir = test_dir("failed-units");
        let mut units: BTreeMap<_, _> = default_system_units()
            .into_iter()
            .map(|u| (u.name.clone(), u))
            .collect();
        let mut failed = FailedUnits::default();
        let export = serde_json::to_vec(&units["exportd.service"]).unwrap();
        fs::write(dir.join("exportd.service.json"), &export).unwrap();
        load_units_from_dir(&dir, &mut units, &mut failed, 0, true).unwrap();
        assert!(units["exportd.service"].authorize_for_manager(0).is_ok());
        fs::write(dir.join("netd.service.json"), "{").unwrap();
        fs::write(
            dir.join("bad-version.json"),
            r#"{"name":"kubelet.service","kind":"service","version":55}"#,
        )
        .unwrap();
        fs::write(dir.join("devattach@snd.service.json"), "{}").unwrap();
        load_units_from_dir(&dir, &mut units, &mut failed, 0, false).unwrap();
        let graph = build_system_graph(1000, units, &mut failed).unwrap();
        let mut manager = ServiceManager::new_system(graph).unwrap();
        assert!(!failed.permits_boot_health(&manager));
        for unit in [
            "exportd.service",
            "netd.service",
            "kubelet.service",
            "devattach@snd.service",
        ] {
            assert!(manager.graph().unit(unit).is_none());
            let status = ControlRequest::Status {
                unit: Some(unit.into()),
            };
            let (resp, _) =
                dispatch_control(&mut manager, &failed, None, PeerCred::default(), status, 0);
            let ControlResponse::Unit { unit: status } = resp else {
                panic!("missing status for {unit}");
            };
            assert_eq!(status.name, unit);
            assert_eq!(status.state, "failed");
            assert!(status.last_error.as_deref().unwrap().contains(".json"));
            let (resp, actions) = dispatch_control(
                &mut manager,
                &failed,
                None,
                PeerCred::default(),
                ControlRequest::Start { unit: unit.into() },
                0,
            );
            assert!(actions.is_empty());
            assert!(matches!(
                resp,
                ControlResponse::Error {
                    errno: Errno::EINVAL,
                    ..
                }
            ));
        }
        let (resp, _) = dispatch_control(
            &mut manager,
            &failed,
            None,
            PeerCred::default(),
            ControlRequest::List,
            0,
        );
        let ControlResponse::Units { units } = resp else {
            panic!("missing unit list");
        };
        assert!(units.iter().filter(|s| s.state == "failed").count() >= 4);
        let mut units = default_user_units()
            .into_iter()
            .map(|u| (u.name.clone(), u))
            .collect();
        let mut failed = FailedUnits::default();
        load_units_from_dir(&dir, &mut units, &mut failed, 1000, false).unwrap();
        let graph = build_graph(units, &mut failed).unwrap();
        assert!(graph.unit("exportd.service").is_none());
        let mut manager = ServiceManager::new_user(1000, graph).unwrap();
        let peer = PeerCred {
            uid: 1000,
            ..Default::default()
        };
        let (resp, _) = dispatch_control(
            &mut manager,
            &failed,
            None,
            peer,
            ControlRequest::Start {
                unit: "exportd.service".into(),
            },
            0,
        );
        assert!(
            matches!(resp, ControlResponse::Error { message, .. } if message.contains("impersonation"))
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn enablement_is_atomic_and_failed_persistence_restores_the_original_flag() {
        let dir = test_dir("enablement");
        let path = dir.join(".enabled.json");
        let _ = fs::remove_file(&path);
        save_enabled_override(&path, "first.service", true).unwrap();
        save_enabled_override(&path, "second.service", false).unwrap();
        assert_eq!(
            read_enabled_overrides(&path).unwrap(),
            BTreeMap::from([
                ("first.service".into(), true),
                ("second.service".into(), false)
            ])
        );
        fs::create_dir_all(dir.join("directory")).unwrap();
        assert!(write_enabled_file(&dir.join("directory"), b"{}").is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);

        let mut failed = FailedUnits::default();
        let units = default_system_units()
            .into_iter()
            .map(|u| (u.name.clone(), u))
            .collect();
        let graph = build_system_graph(0, units, &mut failed).unwrap();
        let mut manager = ServiceManager::new_system(graph).unwrap();
        let unit = "kubelet.service";
        let enable = || ControlRequest::Enable { unit: unit.into() };
        let disable = || ControlRequest::Disable { unit: unit.into() };
        let toggle = |m: &mut ServiceManager, req, p: &Path| {
            dispatch_control(m, &failed, Some(p), PeerCred::default(), req, 0).0
        };
        assert!(matches!(
            toggle(&mut manager, enable(), &path),
            ControlResponse::Ok { .. }
        ));
        assert!(read_enabled_overrides(&path).unwrap()[unit]);
        fs::write(&path, b"broken json").unwrap();
        for req in [disable(), enable()] {
            assert!(matches!(
                toggle(&mut manager, req, &path),
                ControlResponse::Error { .. }
            ));
            assert!(manager.unit_runtime(unit).unwrap().enabled);
            assert_eq!(fs::read(&path).unwrap(), b"broken json");
        }
        fs::write(&path, b"{}").unwrap();
        assert!(matches!(
            toggle(&mut manager, disable(), &path),
            ControlResponse::Ok { .. }
        ));
        assert!(!read_enabled_overrides(&path).unwrap()[unit]);
        fs::write(&path, b"invalid").unwrap();
        assert!(matches!(
            toggle(&mut manager, enable(), &path),
            ControlResponse::Error { .. }
        ));
        assert!(!manager.unit_runtime(unit).unwrap().enabled);
        let instance = "devattach@extra.service";
        assert!(manager.unit_runtime(instance).is_none());
        let req = ControlRequest::Disable {
            unit: instance.into(),
        };
        assert!(matches!(
            toggle(&mut manager, req, &dir.join("directory")),
            ControlResponse::Error { .. }
        ));
        assert!(manager.unit_runtime(instance).unwrap().enabled);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cyclic_user_session_ordering_is_reported_as_a_failure() {
        let mut units: BTreeMap<_, _> = default_system_units()
            .into_iter()
            .map(|u| (u.name.clone(), u))
            .collect();
        units
            .get_mut("user-session@.service")
            .unwrap()
            .after
            .push("multi-user.target".into());
        let mut failed = FailedUnits::default();
        let graph = build_system_graph(1000, units, &mut failed).unwrap();
        let mut manager = ServiceManager::new_system(graph).unwrap();
        let (resp, _) = dispatch_control(
            &mut manager,
            &failed,
            None,
            PeerCred::default(),
            ControlRequest::Start {
                unit: "user-session@1000.service".into(),
            },
            0,
        );
        assert!(
            matches!(resp, ControlResponse::Error { message, .. } if message.contains("cycle"))
        );
    }

    #[test]
    fn exportd_requires_a_provisioned_nonroot_account() {
        assert!(exportd_identity("root:x:0:0:root:/:/bin/sh").is_err());
        assert!(exportd_identity("exportd:x:0:0::/:").is_err());
        assert_eq!(
            exportd_identity("exportd:x:77:88::/nonexistent:").unwrap(),
            (77, 88)
        );
    }

    #[test]
    fn build_system_graph_requires_user_session_before_multi_user() {
        let mut by_name = BTreeMap::new();
        for spec in default_system_units() {
            by_name.insert(spec.name.clone(), spec);
        }
        let graph = build_system_graph(1000, by_name, &mut FailedUnits::default()).unwrap();
        let order = graph.start_order();
        let pos = |n: &str| order.iter().position(|u| u == n).unwrap();
        assert!(pos("local-fs.target") < pos("user-session@1000.service"));
        assert!(pos("user-session@1000.service") < pos("multi-user.target"));
        let multi = graph.unit("multi-user.target").unwrap();
        assert!(multi.requires.contains(&"user-session@1000.service".into()));
        assert!(multi.after.contains(&"user-session@1000.service".into()));
    }

    #[test]
    fn shutdown_unmount_checks_ignore_enoent_einval_and_report_real_failures() {
        // Optional `/mnt/cloud` unmounted (`EINVAL`), `/tmp` & `/usr` unmount cleanly -> clean:true.
        let errs = unmount_shutdown_targets(SHUTDOWN_UNMOUNT_TARGETS, |target| match target {
            "/mnt/cloud" => Err(os_err(Errno::EINVAL)),
            "/tmp" | "/usr" => Ok(()),
            _ => Err(os_err(Errno::ENOENT)),
        });
        assert!(errs.is_empty());
        let ok_rec: serde_json::Value =
            serde_json::from_str(&format_shutdown_record("poweroff", &errs)).unwrap();
        assert_eq!(ok_rec["mode"], "poweroff");
        assert_eq!(ok_rec["clean"], true);
        assert!(ok_rec.get("errors").is_none());

        // Real failure (`EBUSY` on `/usr`, `EIO` on `/mnt/cloud`) -> clean:false + errors list!
        let errs = unmount_shutdown_targets(SHUTDOWN_UNMOUNT_TARGETS, |target| match target {
            "/mnt/cloud" => Err(os_err(Errno::EIO)),
            "/tmp" => Ok(()),
            "/usr" => Err(os_err(Errno::EBUSY)),
            _ => Ok(()),
        });
        assert_eq!(errs.len(), 2);
        let bad_rec: serde_json::Value =
            serde_json::from_str(&format_shutdown_record("reboot", &errs)).unwrap();
        assert_eq!(bad_rec["mode"], "reboot");
        assert_eq!(bad_rec["clean"], false);
        let list = bad_rec["errors"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].as_str().unwrap().contains("/mnt/cloud"));
        assert!(list[1].as_str().unwrap().contains("/usr"));
    }

    #[test]
    fn shutdown_unmount_targets_include_sysroots_deepest_first() {
        let mounts = "\
cowfs:root / cowfs ro 0 0
cloud:sr:acme:default:app@1 /mnt/sysroots/acme/default/app cloud rw 0 0
tmpfs /mnt/sysroots/acme/default/app/tmp tmpfs rw 0 0
cloud:sr:personal-0:default:docs@2 /mnt/sysroots/personal-0/default/docs cloud rw 0 0
tmpfs /tmp tmpfs rw 0 0
";
        let targets = collect_shutdown_unmount_targets(mounts);
        assert_eq!(
            targets,
            vec![
                "/mnt/sysroots/acme/default/app/tmp",
                "/mnt/sysroots/personal-0/default/docs",
                "/mnt/sysroots/acme/default/app",
                "/mnt/cloud",
                "/tmp",
                "/usr",
            ]
        );
    }

    struct MockDirOps {
        dirs: BTreeMap<String, DirStat>,
        fail_create: Option<String>,
        fail_chmod: Option<String>,
        override_post_stat: Option<DirStat>,
    }

    impl MockDirOps {
        fn new() -> Self {
            Self {
                dirs: BTreeMap::new(),
                fail_create: None,
                fail_chmod: None,
                override_post_stat: None,
            }
        }
    }

    impl UserRuntimeDirOps for MockDirOps {
        fn create_dir_all(&mut self, path: &str) -> Result<(), String> {
            if self.fail_create.as_deref() == Some(path) {
                return Err("EACCES".into());
            }
            self.dirs.entry(path.to_owned()).or_insert(DirStat {
                is_dir: true,
                uid: 0,
                gid: 0,
                mode: 0o755,
            });
            Ok(())
        }
        fn chmod(&mut self, path: &str, mode: u16) -> Result<(), String> {
            if self.fail_chmod.as_deref() == Some(path) {
                return Err("EPERM".into());
            }
            let entry = self.dirs.get_mut(path).ok_or_else(|| "ENOENT".to_owned())?;
            entry.mode = u32::from(mode);
            Ok(())
        }
        fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), String> {
            let entry = self.dirs.get_mut(path).ok_or_else(|| "ENOENT".to_owned())?;
            entry.uid = uid;
            entry.gid = gid;
            Ok(())
        }
        fn lstat(&self, path: &str) -> Result<DirStat, String> {
            if path == "/run/user/1000"
                && let Some(over) = self.override_post_stat
            {
                return Ok(over);
            }
            self.dirs
                .get(path)
                .copied()
                .ok_or_else(|| "ENOENT".to_owned())
        }
    }

    #[test]
    fn user_runtime_dir_preparation_and_user_mode_checks_fail_closed() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\nuser:x:1000:1005:User:/home/user:/bin/sh\n";
        assert_eq!(lookup_passwd_uid_gid(passwd, "1000").unwrap(), (1000, 1005));
        assert_eq!(lookup_passwd_uid_gid(passwd, "user").unwrap(), (1000, 1005));
        assert!(lookup_passwd_uid_gid(passwd, "ghost").is_err());

        // PID 1 creates `/run/user` (0755) and `/run/user/1000` (1000:1005 0700) and verifies stat.
        let mut ops = MockDirOps::new();
        let dir = prepare_user_runtime_dir(&mut ops, 1000, 1005).unwrap();
        assert_eq!(dir, "/run/user/1000");
        assert_eq!(
            ops.dirs["/run/user/1000"],
            DirStat {
                is_dir: true,
                uid: 1000,
                gid: 1005,
                mode: 0o700,
            }
        );

        // Verification fails closed if stat reports wrong owner/mode or non-directory!
        let mut bad_ops = MockDirOps::new();
        bad_ops.override_post_stat = Some(DirStat {
            is_dir: true,
            uid: 0,
            gid: 0,
            mode: 0o755,
        });
        assert!(prepare_user_runtime_dir(&mut bad_ops, 1000, 1005).is_err());

        // `--user` mode propagates `create_dir_all` and `chmod` errors instead of ignoring them!
        let mut unpriv_create_fail = MockDirOps::new();
        unpriv_create_fail.fail_create = Some("/run/user/1000".into());
        assert!(ensure_user_mode_runtime_dir(&mut unpriv_create_fail, 1000).is_err());

        let mut unpriv_chmod_fail = MockDirOps::new();
        unpriv_chmod_fail.dirs.insert(
            "/run/user/1000".into(),
            DirStat {
                is_dir: true,
                uid: 1000,
                gid: 1000,
                mode: 0o700,
            },
        );
        unpriv_chmod_fail.fail_chmod = Some("/run/user/1000".into());
        assert!(ensure_user_mode_runtime_dir(&mut unpriv_chmod_fail, 1000).is_err());
    }

    struct MockCgroupOps {
        calls: Vec<String>,
        fail_set_key: Option<String>,
    }

    impl CgroupOps for MockCgroupOps {
        fn create(&mut self, path: &str, process_lifetime: bool) -> Result<(), abi::Error> {
            self.calls
                .push(format!("create:{path}:proc={process_lifetime}"));
            Ok(())
        }
        fn set(&mut self, path: &str, key: &str, value: &str) -> Result<(), abi::Error> {
            self.calls.push(format!("set:{path}:{key}={value}"));
            if self.fail_set_key.as_deref() == Some(key) {
                return Err(abi::Error::new(Errno::EOPNOTSUPP));
            }
            Ok(())
        }
        fn remove(&mut self, path: &str) -> Result<(), abi::Error> {
            self.calls.push(format!("remove:{path}"));
            Ok(())
        }
        fn chown_cgroup(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), abi::Error> {
            self.calls.push(format!("chown:{path}:{uid}:{gid}"));
            Ok(())
        }
    }

    #[test]
    fn delegated_user_session_cgroup_creates_and_chowns_slice_and_init_scope() {
        let mut ops = MockCgroupOps {
            calls: Vec::new(),
            fail_set_key: None,
        };
        let limits = ResourceLimits {
            pids_max: Some(32),
            memory_max: Some(128 * 1024 * 1024),
            ..Default::default()
        };
        let cg = setup_delegated_user_session_cgroup(&mut ops, 60001, 60001, &limits).unwrap();
        assert_eq!(cg, "/user/slice-60001/services/init.scope");
        assert_eq!(
            ops.calls,
            vec![
                "create:/user/slice-60001:proc=false".to_string(),
                "set:/user/slice-60001:cgroup.subtree_control=+cpu +io +memory +pids +devices"
                    .to_string(),
                "set:/user/slice-60001:memory.max=134217728".to_string(),
                "set:/user/slice-60001:pids.max=32".to_string(),
                "create:/user/slice-60001/services:proc=false".to_string(),
                "set:/user/slice-60001/services:cgroup.subtree_control=+cpu +io +memory +pids +devices"
                    .to_string(),
                "chown:/user/slice-60001/services:60001:60001".to_string(),
                "create:/user/slice-60001/services/init.scope:proc=false".to_string(),
                "chown:/user/slice-60001/services/init.scope:60001:60001".to_string(),
            ]
        );
        assert!(
            !ops.calls.iter().any(|c| c.starts_with("chown:/user/slice-60001:")),
            "root-controlled session slice must never be chowned to the session user"
        );

        // Pre-existing slice owned by ANY non-root UID (even the target UID itself) must fail closed.
        struct SquattedOps(u32);
        impl CgroupOps for SquattedOps {
            fn create(&mut self, _path: &str, _process_lifetime: bool) -> Result<(), abi::Error> {
                Err(abi::Error::new(Errno::EEXIST))
            }
            fn set(&mut self, _path: &str, _key: &str, _value: &str) -> Result<(), abi::Error> {
                Ok(())
            }
            fn remove(&mut self, _path: &str) -> Result<(), abi::Error> {
                Ok(())
            }
            fn owner_uid(&mut self, _path: &str) -> Result<Option<u32>, abi::Error> {
                Ok(Some(self.0))
            }
        }
        for squatter in [60001, 60002] {
            let err = setup_delegated_user_session_cgroup(
                &mut SquattedOps(squatter),
                60001,
                60001,
                &ResourceLimits::default(),
            )
            .unwrap_err();
            assert!(err.contains(&format!("non-root uid {squatter}")));
        }
    }

    #[test]
    fn service_cgroup_setup_sanitizes_name_applies_limits_and_fails_closed_on_error() {
        let seg_at = sanitize_cgroup_unit_name("user-session@1000.service");
        let seg_us = sanitize_cgroup_unit_name("user-session_1000.service");
        assert!(seg_at.starts_with("user-session_1000.service-"));
        assert!(seg_at.len() <= 64);
        assert_ne!(
            seg_at, seg_us,
            "foo@bar and foo_bar units MUST map to distinct cgroups"
        );
        let long_a = format!("{}-alpha.service", "a".repeat(70));
        let long_b = format!("{}-beta.service", "a".repeat(70));
        let seg_long_a = sanitize_cgroup_unit_name(&long_a);
        let seg_long_b = sanitize_cgroup_unit_name(&long_b);
        assert!(seg_long_a.len() <= 64 && seg_long_b.len() <= 64);
        assert_ne!(
            seg_long_a, seg_long_b,
            "long unit names sharing a >64-char prefix MUST map to distinct cgroups"
        );

        let limits = ResourceLimits {
            cpu_max: Some("max 100000".into()),
            cpu_weight: Some(200),
            memory_max: Some(64 * 1024 * 1024),
            pids_max: Some(16),
            io_read_bps: Some(1_048_576),
            io_write_bps: None,
            io_max: vec!["254:0 riops=500".into()],
        };
        let mut ops = MockCgroupOps {
            calls: Vec::new(),
            fail_set_key: None,
        };
        let expected_worker_cg = format!("/services/{}", sanitize_cgroup_unit_name("worker@1.service"));
        let cg = setup_service_cgroup(&mut ops, true, 0, "worker@1.service", &limits).unwrap();
        assert_eq!(cg, expected_worker_cg);
        assert_eq!(
            ops.calls,
            vec![
                "create:/services:proc=false".to_string(),
                "set:/services:cgroup.subtree_control=+cpu +io +memory +pids +devices".to_string(),
                format!("create:{expected_worker_cg}:proc=false"),
                format!("set:{expected_worker_cg}:cpu.max=max 100000"),
                format!("set:{expected_worker_cg}:cpu.weight=200"),
                format!("set:{expected_worker_cg}:memory.max=67108864"),
                format!("set:{expected_worker_cg}:pids.max=16"),
                format!("set:{expected_worker_cg}:io.max=rbps=1048576 wbps=max"),
                format!("set:{expected_worker_cg}:io.max=254:0 riops=500"),
            ]
        );

        // If setting any limit fails (e.g. unsupported `cpu.max` quota), fail closed & remove cgroup!
        let mut fail_ops = MockCgroupOps {
            calls: Vec::new(),
            fail_set_key: Some("cpu.max".into()),
        };
        let expected_strict_cg = format!("/services/{}", sanitize_cgroup_unit_name("strict.service"));
        let err =
            setup_service_cgroup(&mut fail_ops, true, 0, "strict.service", &limits).unwrap_err();
        assert!(err.contains("cpu.max"));
        assert!(
            fail_ops
                .calls
                .contains(&format!("remove:{expected_strict_cg}"))
        );
    }

    #[test]
    fn enabled_overrides_apply_to_instantiated_templates_and_regular_units() {
        let mut by_name = BTreeMap::new();
        for spec in default_system_units() {
            by_name.insert(spec.name.clone(), spec);
        }
        let mut graph = build_system_graph(1000, by_name, &mut FailedUnits::default()).unwrap();
        let mut overrides = BTreeMap::new();
        overrides.insert("kubelet.service".to_owned(), true);
        overrides.insert("devattach@snd.service".to_owned(), false);
        overrides.insert("netd.service".to_owned(), false);
        apply_enabled_overrides_map(&mut graph, &overrides, &mut FailedUnits::default());

        assert!(graph.unit("kubelet.service").unwrap().enabled);
        assert!(!graph.unit("devattach@snd.service").unwrap().enabled);
        assert!(!graph.unit("netd.service").unwrap().enabled);

        let multi = graph.start_plan_for("multi-user.target").unwrap();
        assert!(multi.contains(&"kubelet.service".to_string()));
        assert!(!multi.contains(&"netd.service".to_string()));
        let cloud = graph.start_plan_for("cloud-online.target").unwrap();
        assert!(!cloud.contains(&"devattach@snd.service".to_string()));
        assert!(cloud.contains(&"devattach@media.service".to_string()));
    }

    #[test]
    fn apply_fstab_mounts_honors_noauto_netdev_nofail_and_mounted_skip() {
        let fstab = r#"
# Linux fstab test
UUID=vol-123          /                 cowfs   rw,relatime              0 1
tmpfs                 /tmp              tmpfs   rw,nosuid,nodev          0 0
tmpfs                 /mnt/auto         tmpfs   rw,nosuid,nodev          0 0
tmpfs                 /mnt/manual       tmpfs   rw,noauto                0 0
cloudfs:org/ns/sr     /mnt/cloud-extra  cloudfs rw,_netdev,nofail        0 0
/var/data             /mnt/bind         none    bind,ro                  0 0
tmpfs                 /mnt/broken       tmpfs   rw,nofail                0 0
tmpfs                 /mnt/strict-fail  tmpfs   rw                       0 0
"#;
        let mountinfo = "1 0 0:1 / / rw - cowfs cowfs:vol-123 rw\n\
                         2 1 0:2 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n";

        let mut local_calls = Vec::new();
        let local_errs = apply_fstab_mounts(fstab, mountinfo, false, |src, dst, fstype, flags, data| {
            local_calls.push((
                src.to_string(),
                dst.to_string(),
                fstype.map(str::to_string),
                flags,
                data.map(str::to_string),
            ));
            if dst == "/mnt/broken" || dst == "/mnt/strict-fail" {
                Err(std::io::Error::new(std::io::ErrorKind::NotFound, "ENOENT"))
            } else {
                Ok(())
            }
        });
        // Skips `/`, `/tmp` (already mounted), `/mnt/manual` (noauto), `/mnt/cloud-extra` (_netdev).
        // R4-H20 (#134): `bind,ro` applies `MS_BIND | MS_RDONLY` atomically in a single mount call
        // with NO redundant pathname follow-up `MS_REMOUNT`.
        assert_eq!(
            local_calls
                .iter()
                .map(|c| c.1.as_str())
                .collect::<Vec<_>>(),
            vec!["/mnt/auto", "/mnt/bind", "/mnt/broken", "/mnt/strict-fail"]
        );
        // Bind mount passes fstype=None and MS_BIND | MS_RDONLY atomically (no MS_REMOUNT).
        let bind_call = &local_calls[1];
        assert_eq!(bind_call.0, "/var/data");
        assert_eq!(bind_call.2, None);
        assert_eq!(bind_call.3 & abi::mount_flags::MS_REMOUNT, 0);
        assert_ne!(bind_call.3 & abi::mount_flags::MS_BIND, 0);
        assert_ne!(bind_call.3 & abi::mount_flags::MS_RDONLY, 0);
        // `nofail` on `/mnt/broken` is tolerated; `/mnt/strict-fail` is reported.
        assert_eq!(local_errs, vec!["/mnt/strict-fail: ENOENT".to_string()]);

        // Pass 2 (`only_netdev = true`): mounts only `_netdev` entries and respects `nofail`.
        let mut net_calls = Vec::new();
        let net_errs = apply_fstab_mounts(fstab, mountinfo, true, |src, dst, fstype, _flags, _data| {
            net_calls.push((src.to_string(), dst.to_string(), fstype.map(str::to_string)));
            Err(std::io::Error::new(std::io::ErrorKind::NotConnected, "ENOTCONN"))
        });
        assert_eq!(
            net_calls,
            vec![(
                "cloudfs:org/ns/sr".to_string(),
                "/mnt/cloud-extra".to_string(),
                Some("cloudfs".to_string())
            )]
        );
        assert!(net_errs.is_empty());
    }

    #[test]
    fn load_and_apply_fstab_distinguishes_enoent_and_blocks_boot_health_on_mandatory_failures() {
        let graph = os_services::graph::UnitGraph::build(default_system_units()).unwrap();
        let manager = os_services::manager::ServiceManager::new_system(graph).unwrap();

        // 1. Missing `/etc/fstab` (`NotFound`) is allowed and permits boot health.
        let ok_missing = load_and_apply_fstab(
            || Err(std::io::Error::new(std::io::ErrorKind::NotFound, "ENOENT")),
            "",
            false,
            |_, _, _, _, _| Ok(()),
        );
        assert!(ok_missing.is_ok());
        let failed_ok = FailedUnits::default();
        assert!(failed_ok.permits_boot_health(&manager));

        // 2. Unreadable `/etc/fstab` (`PermissionDenied` / `EIO`) fails and blocks boot health!
        let err_unreadable = load_and_apply_fstab(
            || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "EACCES",
                ))
            },
            "",
            false,
            |_, _, _, _, _| Ok(()),
        )
        .unwrap_err();
        assert!(err_unreadable[0].contains("/etc/fstab"));
        let mut failed_unreadable = FailedUnits::default();
        failed_unreadable.record_mandatory_boot_failure(
            "local-fstab.mount",
            err_unreadable.join("; "),
        );
        assert!(!failed_unreadable.permits_boot_health(&manager));

        // 3. Mandatory (non-nofail) local mount failure blocks boot health.
        let mandatory_local = load_and_apply_fstab(
            || Ok("tmpfs /mnt/required tmpfs rw 0 0\n".into()),
            "",
            false,
            |_, _, _, _, _| Err(std::io::Error::other("EIO")),
        )
        .unwrap_err();
        assert_eq!(mandatory_local.len(), 1);
        let mut failed_local = FailedUnits::default();
        failed_local.record_mandatory_boot_failure(
            "local-fstab.mount",
            mandatory_local.join("; "),
        );
        assert!(!failed_local.permits_boot_health(&manager));

        // 4. Mandatory (non-nofail) `_netdev` mount failure returns Err and blocks boot health.
        let mandatory_netdev = load_and_apply_fstab(
            || Ok("cloudfs:org/ns/sr /mnt/required-net cloudfs rw,_netdev 0 0\n".into()),
            "",
            true,
            |_, _, _, _, _| Err(std::io::Error::other("ENOTCONN")),
        )
        .unwrap_err();
        assert_eq!(mandatory_netdev.len(), 1);
        let mut failed_netdev = FailedUnits::default();
        failed_netdev.record_mandatory_boot_failure(
            "netdev-fstab.mount",
            mandatory_netdev.join("; "),
        );
        assert!(!failed_netdev.permits_boot_health(&manager));

        // 5. `nofail` entry failure still permits boot health.
        assert!(
            load_and_apply_fstab(
                || Ok("tmpfs /mnt/opt tmpfs rw,nofail 0 0\n".into()),
                "",
                false,
                |_, _, _, _, _| Err(std::io::Error::other("EIO")),
            )
            .is_ok()
        );

        // 6. Embedded ESP fallback: `UUID=os-esp-boot-v1 /boot cowfs` ENOENT is tolerated ONLY
        // when `/boot/loader/loader.conf` already exists on `/`; EIO or missing loader.conf still fail closed!
        let esp_fstab = "UUID=os-esp-boot-v1 /boot cowfs rw,relatime,subvol=@ 0 2\n";
        assert!(
            load_and_apply_fstab_with_esp_check(
                || Ok(esp_fstab.into()),
                "",
                false,
                || true,
                |_, _, _, _, _| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "ENOENT")),
            )
            .is_ok()
        );
        assert!(
            load_and_apply_fstab_with_esp_check(
                || Ok(esp_fstab.into()),
                "",
                false,
                || false,
                |_, _, _, _, _| Err(std::io::Error::new(std::io::ErrorKind::NotFound, "ENOENT")),
            )
            .is_err()
        );
        assert!(
            load_and_apply_fstab_with_esp_check(
                || Ok(esp_fstab.into()),
                "",
                false,
                || true,
                |_, _, _, _, _| Err(std::io::Error::other("EIO")),
            )
            .is_err()
        );
    }

    #[test]
    fn h8_pid1_fstab_enforces_locked_boot_policy_and_collapses_duplicate_slashes() {
        let policy = abi::boot::LockedBootPolicy {
            version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "local:os-local.conf".into(),
            source: abi::boot::BlsEntrySource::Local,
            entry_id: "os-local.conf".into(),
            uki_sha384: "aa".repeat(48),
            initrd_sha384: Some("bb".repeat(48)),
            default_cmdline: Some(
                "root=cowfs:UUID=vol-1 ro systemd.volatile=yes init=/usr/bin/init".into(),
            ),
            expected_root_sha384: Some("cc".repeat(48)),
            extra_sidecars: Vec::new(),
            effective_cmdline:
                "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=vol-1 ro systemd.volatile=yes init=/usr/bin/init"
                    .into(),
            root_target: abi::boot::RootTarget::CowfsLocal {
                volume_uuid: Some("vol-1".into()),
                subvol: "@".into(),
                read_only: true,
            },
            volatile_mode: true,
            init_path: "/usr/bin/init".into(),
            locked_at_stage: "stage1".into(),
            attempt_id: None,
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
        };
        let policy_json = serde_json::to_string(&policy).unwrap();
        let mut crypt_map = std::collections::BTreeMap::new();
        crypt_map.insert(
            "vault0".to_string(),
            abi::boot::CryptMappingStatus {
                name: "vault0".into(),
                type_name: "LUKS2".into(),
                device_path: "/dev/mapper/vault0".into(),
                backing_path: "UUID=enc-1".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "argon2id".into(),
                sector_size: 4096,
                data_offset: 16384,
                data_size: 1024 * 1024,
                read_only: false,
                uuid: "enc-1".into(),
                label: "vault0".into(),
                dm_minor: 0,
            },
        );
        let crypt_json = serde_json::to_string(&crypt_map).unwrap();
        let mountinfo = "1 0 0:1 / / ro - cowfs cowfs:vol-1 ro\n\
                         2 1 0:2 / /boot ro - cowfs cowfs:os-esp-boot-v1 ro\n\
                         3 1 0:3 / /usr ro - image os-base ro\n\
                         4 1 0:4 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n";

        // 1. Missing or corrupt `/run/os/boot-policy.json` fails closed without mounting anything.
        let mut called = false;
        let missing_err = load_and_apply_fstab_with_policy(
            || Ok("tmpfs /mnt/ok tmpfs rw,nosuid,nodev 0 0\n".into()),
            || Err(std::io::Error::new(std::io::ErrorKind::NotFound, "ENOENT")),
            || Err(std::io::Error::new(std::io::ErrorKind::NotFound, "ENOENT")),
            mountinfo,
            false,
            || true,
            |_, _, _, _, _| {
                called = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!called);
        assert!(missing_err[0].contains(abi::boot::BOOT_POLICY_PATH));

        // 2. Duplicate/trailing slashes shadowing locked paths, unlisted mappers, missing _netdev,
        //    weakened /tmp, remounting RO root rw, and writable persistent /var under volatile mode
        //    are ALL rejected even when `nofail` is set!
        for bad in [
            "tmpfs //usr tmpfs rw,nofail 0 0\n",
            "tmpfs /usr// tmpfs rw,nofail 0 0\n",
            "tmpfs ///usr//bin tmpfs rw 0 0\n",
            "tmpfs //etc//shadow tmpfs rw,nofail 0 0\n",
            "tmpfs ///boot tmpfs rw,nofail 0 0\n",
            "tmpfs /mnt/../usr tmpfs rw 0 0\n",
            "tmpfs /tmp// tmpfs rw 0 0\n",
            "UUID=vol-1 /// cowfs rw,remount 0 0\n",
            "tmpfs /mnt/data tmpfs rw,remount 0 0\n",
            "/dev/mapper/evil /mnt/evil cowfs rw,nofail 0 0\n",
            "remote:volume:v1 /mnt/rem cowfs rw,nofail 0 0\n",
            "cloud-pub /mnt/pub sharefs ro,nofail 0 0\n",
            "/dev/mapper/vault0 /var cowfs rw,nofail 0 0\n",
        ] {
            let mut mounted_any = false;
            let errs = load_and_apply_fstab_with_policy(
                || Ok(bad.into()),
                || Ok(policy_json.clone()),
                || Ok(crypt_json.clone()),
                mountinfo,
                false,
                || true,
                |_, _, _, _, _| {
                    mounted_any = true;
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(!mounted_any, "policy violation still invoked mount: {bad}");
            assert!(
                errs.iter().any(|e| e.contains("EPERM")),
                "expected EPERM for {bad}, got {errs:?}"
            );
        }

        // 3. `_netdev` pass also blocks shadowing `//usr` with `_netdev,nofail`.
        let mut net_mounted = false;
        let net_err = load_and_apply_fstab_with_policy(
            || Ok("cloudfs:org/ns/sr //usr cloudfs rw,_netdev,nofail 0 0\n".into()),
            || Ok(policy_json.clone()),
            || Ok(crypt_json.clone()),
            mountinfo,
            true,
            || true,
            |_, _, _, _, _| {
                net_mounted = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!net_mounted);
        assert!(net_err[0].contains("EPERM"));

        // 4. Canonical target collapsing applies to allowed mounts and active crypttab mapper passes.
        let mut targets = Vec::new();
        load_and_apply_fstab_with_policy(
            || {
                Ok(concat!(
                    "UUID=vol-1 / cowfs ro,subvol=@ 0 1\n",
                    "UUID=os-esp-boot-v1 /boot cowfs rw,subvol=@ 0 2\n",
                    "os-base /usr image ro 0 0\n",
                    "/dev/mapper/vault0 /mnt//vault/ cowfs rw,nodev,nosuid 0 0\n",
                    "tmpfs /var tmpfs rw,nodev,nosuid 0 0\n",
                )
                .into())
            },
            || Ok(policy_json),
            || Ok(crypt_json),
            mountinfo,
            false,
            || true,
            |_, tgt, _, _, _| {
                targets.push(tgt.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(targets, vec!["/mnt/vault", "/var"]);
    }

    #[test]
    fn r2_h8_r2_h9_rejects_symlink_ancestors_and_spoofed_volatile_binds() {
        let policy = abi::boot::LockedBootPolicy {
            version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "local:os-local.conf".into(),
            source: abi::boot::BlsEntrySource::Local,
            entry_id: "os-local.conf".into(),
            uki_sha384: "aa".repeat(48),
            initrd_sha384: Some("bb".repeat(48)),
            default_cmdline: Some(
                "root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init".into(),
            ),
            expected_root_sha384: Some("cc".repeat(48)),
            extra_sidecars: Vec::new(),
            effective_cmdline:
                "BOOT_IMAGE=/boot/vmlinuz-os-wasm root=cowfs:UUID=auto ro systemd.volatile=yes init=/usr/bin/init"
                    .into(),
            root_target: abi::boot::RootTarget::CowfsLocal {
                volume_uuid: None,
                subvol: "@".into(),
                read_only: true,
            },
            volatile_mode: true,
            init_path: "/usr/bin/init".into(),
            locked_at_stage: "stage1".into(),
            attempt_id: None,
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
        };
        let empty = std::collections::BTreeSet::new();

        // R2-H8: `/mnt/link` is a symlink (e.g. pointing to `/usr`) -> rejected BEFORE mount even with `nofail`!
        let mut mounted_any = false;
        let errs = apply_fstab_mounts_with_policy_and_lstat(
            "/dev/vd1 /mnt/link/sub cowfs rw,nofail 0 0\n",
            "",
            false,
            Some(&policy),
            &empty,
            || false,
            |p| Ok(Some(p == "/mnt/link")),
            |_| Ok(()),
            |_, _, _, _, _| {
                mounted_any = true;
                Ok(())
            },
        );
        assert!(!mounted_any);
        assert_eq!(errs.len(), 1);
        assert!(errs[0].contains("symlink"), "{errs:?}");

        // R2-H9: Spoofed `tmpfs` fstype on a writable `bind` under volatile `/var` is REJECTED!
        let mut called = Vec::new();
        let errs_rw_bind = apply_fstab_mounts_with_policy_and_lstat(
            "/mnt/persist /var/lib/app tmpfs bind,rw,nofail 0 0\n/mnt/persist /var/cache none bind,rw,nofail 0 0\n",
            "",
            false,
            Some(&policy),
            &empty,
            || false,
            |_| Ok(Some(false)),
            |_| Ok(()),
            |src, tgt, _, flags, _| {
                called.push((src.to_string(), tgt.to_string(), flags));
                Ok(())
            },
        );
        assert!(called.is_empty());
        assert_eq!(errs_rw_bind.len(), 2, "{errs_rw_bind:?}");

        // R4-H20: Read-only `bind` with `none` fstype executes a single atomic `MS_BIND | MS_RDONLY`
        // carrying all requested restrictive flags, with NO redundant pathname `MS_REMOUNT` or `umount2`.
        let mut ops = Vec::new();
        let mut unmounted_ok = Vec::new();
        let errs_ro_bind = apply_fstab_mounts_with_policy_and_lstat(
            "/mnt/persist /var/ro-data none rbind,ro,nosuid,nodev,noexec,nosymfollow 0 0\n",
            "",
            false,
            Some(&policy),
            &empty,
            || false,
            |_| Ok(Some(false)),
            |tgt| {
                unmounted_ok.push(tgt.to_string());
                Ok(())
            },
            |src, tgt, _, flags, _| {
                ops.push((src.to_string(), tgt.to_string(), flags));
                Ok(())
            },
        );
        assert!(errs_ro_bind.is_empty(), "{errs_ro_bind:?}");
        assert!(unmounted_ok.is_empty(), "{unmounted_ok:?}");
        assert_eq!(ops.len(), 1, "expected single atomic bind call: {ops:?}");
        assert_eq!(ops[0].2 & abi::mount_flags::MS_REMOUNT, 0);
        assert_ne!(ops[0].2 & abi::mount_flags::MS_BIND, 0);
        assert_ne!(ops[0].2 & abi::mount_flags::MS_REC, 0);
        assert_ne!(ops[0].2 & abi::mount_flags::MS_RDONLY, 0);
        assert_ne!(ops[0].2 & abi::mount_flags::MS_NOSUID, 0);
        assert_ne!(ops[0].2 & abi::mount_flags::MS_NODEV, 0);
        assert_ne!(ops[0].2 & abi::mount_flags::MS_NOEXEC, 0);
        assert_ne!(ops[0].2 & abi::mount_flags::MS_NOSYMFOLLOW, 0);

        // R4-H20: If atomic RO bind fails (e.g. concurrent `ELOOP` symlink swap), nothing was
        // mounted and NO pathname `umount2` rollback is issued (cannot detach unrelated mount).
        let mut unmounted = Vec::new();
        let errs_ro_fail = apply_fstab_mounts_with_policy_and_lstat(
            "/mnt/persist /var/ro-data none bind,ro 0 0\n",
            "",
            false,
            Some(&policy),
            &empty,
            || false,
            |_| Ok(Some(false)),
            |tgt| {
                unmounted.push(tgt.to_string());
                Ok(())
            },
            |_, _, _, _, _| Err(io::Error::new(io::ErrorKind::InvalidInput, "ELOOP")),
        );
        assert!(unmounted.is_empty(), "must not umount by pathname on failed atomic bind: {unmounted:?}");
        assert_eq!(errs_ro_fail.len(), 1, "{errs_ro_fail:?}");
    }

    #[test]
    fn phase4_enabled_path_opt_lock_etc_overlay_and_dynamic_userdb() {
        assert_eq!(SYSTEM_ENABLED_DIR, "/var/lib/os/services");
        assert_eq!(SYSTEM_ENABLED_PATH, "/var/lib/os/services/.enabled.json");

        // 1. Atomic enablement override writes safely into freshly created 0755 dir.
        let base = std::env::temp_dir().join(format!(
            "os-init-p4-enabled-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let nested = base.join("var/lib/os/services");
        let enabled_file = nested.join(".enabled.json");
        #[cfg(all(unix, not(target_os = "wasi")))]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            std::fs::create_dir_all(&base).unwrap();
            let running_as_root = std::fs::symlink_metadata(&base).unwrap().uid() == 0;
            if running_as_root {
                ensure_enabled_parent_dir(&nested, true).unwrap();
                let meta = std::fs::symlink_metadata(&nested).unwrap();
                assert_eq!(meta.uid(), 0);
                assert_eq!(meta.gid(), 0);
                assert_eq!(meta.permissions().mode() & 0o777, 0o755);
            } else {
                // `R6-L9`: Non-WASI Unix `set_system_dir_0755` rejects non-root-owned system dirs
                // cleanly with `PermissionDenied` when unable to `lchown` to `0:0`.
                let err = ensure_enabled_parent_dir(&nested, true)
                    .expect_err("non-root system enablement dir must fail PermissionDenied");
                assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
                ensure_enabled_parent_dir(&nested, false).unwrap();
            }
        }
        #[cfg(not(all(unix, not(target_os = "wasi"))))]
        {
            ensure_enabled_parent_dir(&nested, true).unwrap();
        }
        save_enabled_override(&enabled_file, "netd.service", false).unwrap();
        let loaded = read_enabled_overrides(&enabled_file).unwrap();
        assert_eq!(loaded.get("netd.service"), Some(&false));

        // 2. Dynamic userdb merge resolves `homed` UID 60001 for `user-session@60001.service`
        //    and gracefully ignores `ENOENT` when `/run/systemd/userdb/passwd` is absent.
        let static_pw = base.join("etc-passwd");
        let dyn_pw = base.join("userdb-passwd");
        std::fs::write(
            &static_pw,
            "root:x:0:0:root:/root:/bin/sh\nexportd:x:998:998:Export:/nonexistent:/sbin/nologin\n",
        )
        .unwrap();
        let only_static = os_services::userdb::read_merged_passwd_from(&static_pw, &dyn_pw).unwrap();
        assert_eq!(lookup_passwd_uid_gid(&only_static, "root").unwrap(), (0, 0));
        assert!(lookup_passwd_uid_gid(&only_static, "60001").is_err());

        std::fs::write(
            &dyn_pw,
            "alice:$argon2id$SECRET:60001:60001:Alice:/home/alice:/bin/sh\n\
             root:x:60002:60002:Spoof:/home/root:/bin/sh\n",
        )
        .unwrap();
        let merged = os_services::userdb::read_merged_passwd_from(&static_pw, &dyn_pw).unwrap();
        assert!(!merged.contains("SECRET"));
        assert_eq!(lookup_passwd_uid_gid(&merged, "60001").unwrap(), (60001, 60001));
        assert_eq!(lookup_passwd_uid_gid(&merged, "alice").unwrap(), (60001, 60001));
        assert!(lookup_passwd_uid_gid(&merged, "60002").is_err());
        let _ = std::fs::remove_dir_all(&base);

        // 3. `/opt` is locked EXCEPT explicit single-component `/opt/private/<name>` user carriers.
        let non_volatile_policy = abi::boot::LockedBootPolicy {
            version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "local:os-local.conf".into(),
            source: abi::boot::BlsEntrySource::Local,
            entry_id: "os-local.conf".into(),
            uki_sha384: "aa".repeat(48),
            initrd_sha384: Some("bb".repeat(48)),
            default_cmdline: Some("root=cowfs:UUID=vol-1 ro init=/usr/bin/init".into()),
            expected_root_sha384: Some("cc".repeat(48)),
            extra_sidecars: Vec::new(),
            effective_cmdline: "root=cowfs:UUID=vol-1 ro init=/usr/bin/init".into(),
            root_target: abi::boot::RootTarget::CowfsLocal {
                volume_uuid: Some("vol-1".into()),
                subvol: "@".into(),
                read_only: true,
            },
            volatile_mode: false,
            init_path: "/usr/bin/init".into(),
            locked_at_stage: "stage1".into(),
            attempt_id: None,
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
        };
        non_volatile_policy.validate().unwrap();
        let mut volatile_policy = non_volatile_policy.clone();
        volatile_policy.effective_cmdline =
            "root=cowfs:UUID=vol-1 ro systemd.volatile=yes init=/usr/bin/init".into();
        volatile_policy.volatile_mode = true;
        volatile_policy.validate().unwrap();

        let mountinfo = "1 0 0:1 / / ro - cowfs cowfs:vol-1 ro\n\
                         2 1 0:2 / /var rw - cowfs cowfs:vol-var rw\n\
                         3 1 0:3 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n";
        let empty = std::collections::BTreeSet::new();
        for blocked_opt in [
            "tmpfs /opt tmpfs rw,nofail 0 0\n",
            "tmpfs /opt/evil tmpfs rw,nofail 0 0\n",
            "tmpfs /opt/private tmpfs rw,nofail 0 0\n",
            "tmpfs /opt/private/pkg/nested tmpfs rw,nofail 0 0\n",
        ] {
            let errs = apply_fstab_mounts_with_policy(
                blocked_opt,
                mountinfo,
                false,
                Some(&non_volatile_policy),
                &empty,
                || false,
                |_, _, _, _, _| Ok(()),
            );
            assert_eq!(errs.len(), 1, "expected EPERM for {blocked_opt}: {errs:?}");
            assert!(errs[0].contains("EPERM"), "{errs:?}");
        }
        let mut allowed_targets = Vec::new();
        let ok_opt = apply_fstab_mounts_with_policy(
            "pkg-img /opt/private/tools image ro,nosuid,nodev,noexec 0 0\n",
            mountinfo,
            false,
            Some(&non_volatile_policy),
            &empty,
            || false,
            |_, tgt, _, _, _| {
                allowed_targets.push(tgt.to_string());
                Ok(())
            },
        );
        assert!(ok_opt.is_empty(), "{ok_opt:?}");
        assert_eq!(allowed_targets, vec!["/opt/private/tools"]);

        // 4. `/etc` overlay upperdir rejected when non-volatile or backed by persistent `cowfs`,
        //    accepted exclusively when `volatile_mode == true` AND upper+work live on `tmpfs`.
        let etc_tmpfs_overlay = "overlay /etc overlay rw,lowerdir=/etc,upperdir=/run/etc/upper,workdir=/run/etc/work 0 0\n";
        let etc_persist_overlay = "overlay /etc overlay rw,lowerdir=/etc,upperdir=/var/etc/upper,workdir=/var/etc/work 0 0\n";
        let etc_mixed_overlay = "overlay /etc overlay rw,lowerdir=/etc,upperdir=/run/etc/upper,workdir=/var/etc/work 0 0\n";
        for (pol, line) in [
            (&non_volatile_policy, etc_tmpfs_overlay),
            (&non_volatile_policy, etc_persist_overlay),
            (&volatile_policy, etc_persist_overlay),
            (&volatile_policy, etc_mixed_overlay),
            (&volatile_policy, "overlay /etc overlay rw,lowerdir=/etc,upperdir=/run/etc/upper 0 0\n"),
        ] {
            let errs = apply_fstab_mounts_with_policy(
                line,
                mountinfo,
                false,
                Some(pol),
                &empty,
                || false,
                |_, _, _, _, _| Ok(()),
            );
            assert_eq!(errs.len(), 1, "expected EPERM for {line}: {errs:?}");
            assert!(errs[0].contains("EPERM"), "{errs:?}");
        }
        let mut vol_etc_targets = Vec::new();
        let ok_vol_etc = apply_fstab_mounts_with_policy(
            etc_tmpfs_overlay,
            mountinfo,
            false,
            Some(&volatile_policy),
            &empty,
            || false,
            |_, tgt, _, _, _| {
                vol_etc_targets.push(tgt.to_string());
                Ok(())
            },
        );
        assert!(ok_vol_etc.is_empty(), "{ok_vol_etc:?}");
        assert_eq!(vol_etc_targets, vec!["/etc"]);

        // 5. M21: `/etc` overlay MUST retain base `/etc` as its bottom lowerdir; omitting it fails EPERM.
        let missing_base_etc = "overlay /etc overlay rw,lowerdir=/run/os/early-confexts/10-ext,upperdir=/run/etc/upper,workdir=/run/etc/work 0 0\n";
        let errs_no_base = apply_fstab_mounts_with_policy(
            missing_base_etc,
            mountinfo,
            false,
            Some(&volatile_policy),
            &empty,
            || false,
            |_, _, _, _, _| Ok(()),
        );
        assert_eq!(errs_no_base.len(), 1, "{errs_no_base:?}");
        assert!(errs_no_base[0].contains("EPERM"), "{errs_no_base:?}");
        let layered_etc = "overlay /etc overlay rw,lowerdir=/run/os/early-confexts/10-ext:/etc,upperdir=/run/etc/upper,workdir=/run/etc/work 0 0\n";
        let ok_layered = apply_fstab_mounts_with_policy(
            layered_etc,
            mountinfo,
            false,
            Some(&volatile_policy),
            &empty,
            || false,
            |_, _, _, _, _| Ok(()),
        );
        assert!(ok_layered.is_empty(), "{ok_layered:?}");

        // 6. H4: `systemd.volatile=yes` rejects persistent RW fstab mounts targeting `/home` or `/root`.
        for line in [
            "volume:vol-home /home cowfs rw 0 0\n",
            "volume:vol-root /root cowfs rw 0 0\n",
        ] {
            let errs = apply_fstab_mounts_with_policy(
                line,
                mountinfo,
                false,
                Some(&volatile_policy),
                &empty,
                || false,
                |_, _, _, _, _| Ok(()),
            );
            assert_eq!(errs.len(), 1, "expected EPERM for {line}: {errs:?}");
            assert!(errs[0].contains("EPERM"), "{errs:?}");
        }
    }

    #[test]
    fn r2_b3_stage2_auto_merge_ignores_enoent_and_fails_mandatory_on_error() {
        use abi::Call;
        use serde_json::json;

        let ok_stat = serde_json::to_value(abi::Stat {
            size: 0,
            mode: abi::S_IFCHR | 0o644,
            uid: 0,
            gid: 0,
            rdev: Some("ext-ctl".into()),
            ..abi::Stat::default()
        })
        .unwrap();

        // 1. Missing `/dev/ext-ctl` (`ENOENT`) is ignored cleanly on legacy non-ext hosts.
        let mut calls = Vec::new();
        let res = trigger_stage2_ext_auto_merge_with(|batch| {
            calls.extend_from_slice(batch);
            Ok(abi::Results {
                results: vec![abi::Return::Err(abi::Error::new(Errno::ENOENT))],
            })
        });
        assert!(res.is_ok(), "ENOENT must be ignored: {res:?}");
        assert_eq!(calls.len(), 1);

        // 2. Non-`ENOENT` open error (`EACCES`) fails closed.
        let err = trigger_stage2_ext_auto_merge_with(|_| {
            Ok(abi::Results {
                results: vec![abi::Return::Err(abi::Error::new(Errno::EACCES))],
            })
        })
        .expect_err("non-ENOENT open error must fail closed");
        assert!(err.contains("ext-ctl"), "err={err}");

        // 3. Non-ext-ctl file at `/dev/ext-ctl` is rejected and FD closed.
        let mut closed_bad = false;
        let bad_stat = serde_json::to_value(abi::Stat {
            mode: abi::S_IFREG | 0o644,
            ..abi::Stat::default()
        })
        .unwrap();
        let err = trigger_stage2_ext_auto_merge_with(|batch| match &batch[0] {
            Call::Open { .. } => Ok(abi::Results {
                results: vec![abi::Return::Ok(json!({ "fd": 9, "stat": bad_stat }))],
            }),
            Call::Close { fd } => {
                assert_eq!(*fd, abi::FdRef::Fd(9));
                closed_bad = true;
                Ok(abi::Results {
                    results: vec![abi::Return::Ok(serde_json::Value::Null)],
                })
            }
            other => panic!("unexpected call {other:?}"),
        })
        .expect_err("regular file at /dev/ext-ctl must be rejected");
        assert!(closed_bad);
        assert!(err.contains("not the ext-ctl character device"), "err={err}");

        // 4. `EXT_IOC_STAGE2_AUTO_MERGE` failure closes FD and records mandatory boot failure.
        let mut seen_req = None;
        let mut closed_fail = false;
        let err = trigger_stage2_ext_auto_merge_with(|batch| match &batch[0] {
            Call::Open { path, flags, .. } => {
                assert_eq!(path, abi::ext_ctl::EXT_CTL_DEVICE);
                assert_eq!(*flags, abi::O_RDWR | abi::O_NOFOLLOW);
                Ok(abi::Results {
                    results: vec![abi::Return::Ok(json!({ "fd": 11, "stat": ok_stat }))],
                })
            }
            Call::Ioctl { request, arg, .. } => {
                seen_req = Some((*request, arg.clone()));
                Ok(abi::Results {
                    results: vec![abi::Return::Err(abi::Error::because(
                        Errno::EACCES,
                        "required sysext missing",
                    ))],
                })
            }
            Call::Close { fd } => {
                assert_eq!(*fd, abi::FdRef::Fd(11));
                closed_fail = true;
                Ok(abi::Results {
                    results: vec![abi::Return::Ok(serde_json::Value::Null)],
                })
            }
            other => panic!("unexpected call {other:?}"),
        })
        .expect_err("failed EXT_IOC_STAGE2_AUTO_MERGE must return Err");
        assert!(closed_fail);
        assert_eq!(
            seen_req,
            Some((abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE, json!({})))
        );
        let mut failed = FailedUnits::default();
        failed.record_mandatory_boot_failure("stage2-extensions.service", err);
        let graph = os_services::graph::UnitGraph::build(default_system_units()).unwrap();
        let manager = ServiceManager::new_system(graph).unwrap();
        assert!(
            !failed.permits_boot_health(&manager),
            "mandatory stage2-extensions.service failure must block MarkBootHealthy"
        );

        // 5. Successful `EXT_IOC_STAGE2_AUTO_MERGE` returns Ok(()) and closes FD.
        let mut closed_ok = false;
        trigger_stage2_ext_auto_merge_with(|batch| match &batch[0] {
            Call::Open { .. } => Ok(abi::Results {
                results: vec![abi::Return::Ok(json!({ "fd": 12, "stat": ok_stat }))],
            }),
            Call::Ioctl { request, .. } => {
                assert_eq!(*request, abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE);
                Ok(abi::Results {
                    results: vec![abi::Return::Ok(json!({ "merged": true }))],
                })
            }
            Call::Close { fd } => {
                assert_eq!(*fd, abi::FdRef::Fd(12));
                closed_ok = true;
                Ok(abi::Results {
                    results: vec![abi::Return::Ok(serde_json::Value::Null)],
                })
            }
            other => panic!("unexpected call {other:?}"),
        })
        .expect("valid EXT_IOC_STAGE2_AUTO_MERGE must succeed");
        assert!(closed_ok);
    }

    #[test]
    fn r2_m25_bounded_reads_enforce_size_limit_and_reject_symlinks() {
        let dir = test_dir("r2-m25-bounded");
        let small = dir.join("small.txt");
        fs::write(&small, "hello-world").unwrap();
        assert_eq!(read_to_string_bounded(&small, 64).unwrap(), "hello-world");

        // Oversized file with invalid UTF-8 bytes past the limit MUST be rejected by byte cap
        // before attempting UTF-8 decoding or full allocation.
        let big = dir.join("big.bin");
        let mut data = vec![b'a'; 128];
        data.extend_from_slice(&[0xff, 0xfe, 0xff]);
        fs::write(&big, &data).unwrap();
        let err = read_to_string_bounded(&big, 64).expect_err("oversized file must fail");
        assert!(err.to_string().contains("EFBIG"), "err={err}");

        // `no_follow = true` refuses symlink overrides.
        #[cfg(unix)]
        {
            let link = dir.join("enabled-link.json");
            std::os::unix::fs::symlink(&small, &link).unwrap();
            let err = read_enabled_overrides(&link).expect_err("symlink must be rejected");
            assert!(err.contains("symlink") || err.contains("regular file"), "err={err}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r3_h4_stage2_auto_merge_respects_local_var_failure_and_netdev_deferral() {
        use abi::Call;
        use serde_json::json;

        let ok_stat = serde_json::to_value(abi::Stat {
            mode: abi::S_IFCHR | 0o600,
            rdev: Some("ext-ctl".into()),
            ..abi::Stat::default()
        })
        .unwrap();
        let mountinfo_root_only = "10 1 0:1 / / ro - cowfs /dev/vd0 ro\n";
        let mountinfo_with_var =
            "10 1 0:1 / / ro - cowfs /dev/vd0 ro\n11 10 0:2 / /var rw - cowfs /dev/mapper/var_enc rw\n";

        // 1. Local `/var` failed in `local_fstab_res`: MUST NOT invoke `EXT_IOC_STAGE2_AUTO_MERGE`!
        let local_var_fstab = "/dev/mapper/var_enc /var cowfs defaults 0 0\n";
        let mut called = 0usize;
        let (res, deferred) = run_stage2_auto_merge_after_local_fstab(
            Some(local_var_fstab),
            mountinfo_root_only,
            &Err(vec!["/var: mount failed".to_string()]),
            |_| {
                called += 1;
                panic!("EXT_IOC_STAGE2_AUTO_MERGE must NOT run when /var failed to mount");
            },
        );
        assert!(res.is_err());
        assert!(!deferred);
        assert_eq!(called, 0);

        // 2. Local `/var` marked `nofail` still failed to mount (absent from mountinfo): blocked!
        let nofail_var_fstab = "/dev/mapper/var_enc /var cowfs defaults,nofail 0 0\n";
        let (res, deferred) = run_stage2_auto_merge_after_local_fstab(
            Some(nofail_var_fstab),
            mountinfo_root_only,
            &Ok(()),
            |_| {
                called += 1;
                panic!("EXT_IOC_STAGE2_AUTO_MERGE must NOT run while local /var is unmounted");
            },
        );
        assert!(res.is_err());
        assert!(!deferred);
        assert_eq!(called, 0);

        // 3. `_netdev` `/var`: local fstab succeeds without mounting `/var` -> defer cleanly!
        let netdev_var_fstab = "remote:/var /var cloud _netdev,defaults 0 0\n";
        let (res, deferred) = run_stage2_auto_merge_after_local_fstab(
            Some(netdev_var_fstab),
            mountinfo_root_only,
            &Ok(()),
            |_| {
                called += 1;
                panic!("EXT_IOC_STAGE2_AUTO_MERGE must defer while _netdev /var is pending");
            },
        );
        assert!(res.is_ok(), "deferral must not fail local boot: {res:?}");
        assert!(deferred);
        assert_eq!(called, 0);

        // 4. `_netdev` fstab failed -> STILL must NOT invoke `EXT_IOC_STAGE2_AUTO_MERGE`!
        let err = run_stage2_auto_merge_after_netdev_fstab(
            Some(netdev_var_fstab),
            mountinfo_root_only,
            &Err(vec!["/var: network timeout".to_string()]),
            |_| {
                called += 1;
                panic!("EXT_IOC_STAGE2_AUTO_MERGE must NOT run when _netdev /var failed");
            },
        )
        .expect_err("failed _netdev fstab must block deferred merge");
        assert!(err.contains("_netdev"), "err={err}");
        assert_eq!(called, 0);

        // 5. `_netdev` fstab succeeded AND `/var` IS mounted -> triggers `EXT_IOC_STAGE2_AUTO_MERGE`!
        let mut saw_ioctl = false;
        run_stage2_auto_merge_after_netdev_fstab(
            Some(netdev_var_fstab),
            mountinfo_with_var,
            &Ok(()),
            |batch| match &batch[0] {
                Call::Open { .. } => Ok(abi::Results {
                    results: vec![abi::Return::Ok(json!({ "fd": 21, "stat": ok_stat }))],
                }),
                Call::Ioctl { request, .. } => {
                    assert_eq!(*request, abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE);
                    saw_ioctl = true;
                    Ok(abi::Results {
                        results: vec![abi::Return::Ok(json!({ "merged": true }))],
                    })
                }
                Call::Close { .. } => Ok(abi::Results {
                    results: vec![abi::Return::Ok(serde_json::Value::Null)],
                }),
                other => panic!("unexpected call {other:?}"),
            },
        )
        .expect("deferred Stage 2 auto-merge must run once _netdev /var mounts");
        assert!(saw_ioctl);

        // 6. Local `/var` mounted cleanly -> runs immediately after `mount_system_fstab(false)`!
        let mut saw_local_ioctl = false;
        let (res, deferred) = run_stage2_auto_merge_after_local_fstab(
            Some(local_var_fstab),
            mountinfo_with_var,
            &Ok(()),
            |batch| match &batch[0] {
                Call::Open { .. } => Ok(abi::Results {
                    results: vec![abi::Return::Ok(json!({ "fd": 22, "stat": ok_stat }))],
                }),
                Call::Ioctl { request, .. } => {
                    assert_eq!(*request, abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE);
                    saw_local_ioctl = true;
                    Ok(abi::Results {
                        results: vec![abi::Return::Ok(json!({ "merged": true }))],
                    })
                }
                Call::Close { .. } => Ok(abi::Results {
                    results: vec![abi::Return::Ok(serde_json::Value::Null)],
                }),
                other => panic!("unexpected call {other:?}"),
            },
        );
        assert!(res.is_ok(), "local /var auto-merge must succeed: {res:?}");
        assert!(!deferred);
        assert!(saw_local_ioctl);
    }

    #[test]
    fn b04_set_system_dir_0755_skips_mutating_syscalls_when_already_root_0755() {
        use abi::Call;

        let mk_stat = |uid: u32, gid: u32, mode: u32| abi::Stat {
            mode,
            uid,
            gid,
            ..abi::Stat::default()
        };

        // 1. Already `0:0 0o755` directory -> ONLY `Lstat` runs; ZERO `Chown`/`Chmod` calls
        //    so unmodified `ForkOnBusy` `@var` forks stay 100% clean (`user_modified == false`)!
        let mut seen_calls = Vec::new();
        set_system_dir_0755_with_batch("/var/lib/os/services", |batch| {
            seen_calls.extend(batch.iter().cloned());
            assert_eq!(batch.len(), 1);
            assert!(matches!(batch[0], Call::Lstat { .. }));
            Ok(abi::Results {
                results: vec![abi::Return::Ok(
                    serde_json::to_value(mk_stat(0, 0, abi::S_IFDIR | 0o755)).unwrap(),
                )],
            })
        })
        .unwrap();
        assert_eq!(
            seen_calls.len(),
            1,
            "must not emit Chown or Chmod when directory is already 0:0 0o755: {seen_calls:?}"
        );

        // 2. Wrong owner (`1000:0`), mode already `0o755` -> ONLY `Chown(0, 0)` (no `Chmod`)!
        let mut owner_calls = Vec::new();
        set_system_dir_0755_with_batch("/var/lib/os/services", |batch| {
            owner_calls.extend(batch.iter().cloned());
            match &batch[0] {
                Call::Lstat { .. } => Ok(abi::Results {
                    results: vec![abi::Return::Ok(
                        serde_json::to_value(mk_stat(1000, 0, abi::S_IFDIR | 0o755)).unwrap(),
                    )],
                }),
                _ => Ok(abi::Results {
                    results: batch.iter().map(|_| abi::Return::Ok(serde_json::Value::Null)).collect(),
                }),
            }
        })
        .unwrap();
        assert_eq!(owner_calls.len(), 2);
        assert!(matches!(
            owner_calls[1],
            Call::Chown {
                uid: Some(0),
                gid: Some(0),
                nofollow: true,
                ..
            }
        ));

        // 3. Owner already `0:0`, wrong mode (`0o700`) -> ONLY `Chmod(0o755)` (no `Chown`)!
        let mut mode_calls = Vec::new();
        set_system_dir_0755_with_batch("/var/lib/os/services", |batch| {
            mode_calls.extend(batch.iter().cloned());
            match &batch[0] {
                Call::Lstat { .. } => Ok(abi::Results {
                    results: vec![abi::Return::Ok(
                        serde_json::to_value(mk_stat(0, 0, abi::S_IFDIR | 0o700)).unwrap(),
                    )],
                }),
                _ => Ok(abi::Results {
                    results: batch.iter().map(|_| abi::Return::Ok(serde_json::Value::Null)).collect(),
                }),
            }
        })
        .unwrap();
        assert_eq!(mode_calls.len(), 2);
        assert!(matches!(mode_calls[1], Call::Chmod { mode: 0o755, .. }));

        // 4. Wrong owner AND wrong mode (`1000:1000 0o777`) -> BOTH `Chown` and `Chmod`!
        let mut both_calls = Vec::new();
        set_system_dir_0755_with_batch("/var/lib/os/services", |batch| {
            both_calls.extend(batch.iter().cloned());
            match &batch[0] {
                Call::Lstat { .. } => Ok(abi::Results {
                    results: vec![abi::Return::Ok(
                        serde_json::to_value(mk_stat(1000, 1000, abi::S_IFDIR | 0o777)).unwrap(),
                    )],
                }),
                _ => Ok(abi::Results {
                    results: batch.iter().map(|_| abi::Return::Ok(serde_json::Value::Null)).collect(),
                }),
            }
        })
        .unwrap();
        assert_eq!(both_calls.len(), 3);
        assert!(matches!(both_calls[1], Call::Chown { .. }));
        assert!(matches!(both_calls[2], Call::Chmod { mode: 0o755, .. }));

        // 5. Non-directory fails closed without mutating!
        let mut file_calls = Vec::new();
        let err = set_system_dir_0755_with_batch("/var/lib/os/services", |batch| {
            file_calls.extend(batch.iter().cloned());
            Ok(abi::Results {
                results: vec![abi::Return::Ok(
                    serde_json::to_value(mk_stat(0, 0, abi::S_IFREG | 0o755)).unwrap(),
                )],
            })
        })
        .expect_err("regular file must fail PermissionDenied");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(file_calls.len(), 1);

        // 6. Reading overrides on an absent `/var/lib/os/services` returns empty WITHOUT creating
        //    the directory, while `save_enabled_override` creates it lazily on demand!
        let dir = test_dir("b04-lazy-enabled");
        let missing_dir = dir.join("var/lib/os/services");
        let enabled_path = missing_dir.join(".enabled.json");
        assert!(read_enabled_overrides(&enabled_path).unwrap().is_empty());
        assert!(
            !missing_dir.exists(),
            "read_enabled_overrides must not create missing services dir on boot"
        );
        save_enabled_override(&enabled_path, "netd.service", false).unwrap();
        assert!(missing_dir.is_dir());
        assert_eq!(
            read_enabled_overrides(&enabled_path).unwrap().get("netd.service"),
            Some(&false)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r4_h8_and_r4_m20_boot_health_waits_for_deferred_netdev_and_v_dir_mounts() {
        use abi::Call;
        use serde_json::json;

        let mountinfo_root_only = "10 1 0:1 / / ro - cowfs /dev/vd0 ro\n";

        // R4-M20: `_netdev` mounts on `.v` version directories under `/var/lib/extensions/` and
        // `/var/lib/confexts/` MUST defer Stage 2 auto-merge until mounted!
        let v_dir_fstab = "remote:/exts/app.v /var/lib/extensions/app.raw.v cloud _netdev,defaults 0 0\n\
                           remote:/confs/corp.v /var/lib/confexts/10-corp.raw.v cloud _netdev,defaults 0 0\n";
        let (res, deferred) = run_stage2_auto_merge_after_local_fstab(
            Some(v_dir_fstab),
            mountinfo_root_only,
            &Ok(()),
            |_| panic!("EXT_IOC_STAGE2_AUTO_MERGE must defer while _netdev .v dir is unmounted"),
        );
        assert!(res.is_ok());
        assert!(
            deferred,
            "R4-M20: unmounted _netdev .v dir under /var/lib/extensions/ must defer Stage 2 merge"
        );

        // Partial mount (only extensions .v mounted, confexts .v still missing) MUST stay blocked!
        let mountinfo_only_ext_v = "10 1 0:1 / / ro - cowfs /dev/vd0 ro\n\
                                    11 10 0:2 / /var/lib/extensions/app.raw.v ro - cloud remote:/exts/app.v ro\n";
        assert!(
            run_stage2_auto_merge_after_netdev_fstab(
                Some(v_dir_fstab),
                mountinfo_only_ext_v,
                &Ok(()),
                |_| panic!("must not merge while /var/lib/confexts/10-corp.raw.v is unmounted"),
            )
            .is_err()
        );

        // Once BOTH `.v` mounts appear in mountinfo, deferred Stage 2 merge runs!
        let mountinfo_both_v = "10 1 0:1 / / ro - cowfs /dev/vd0 ro\n\
                                11 10 0:2 / /var/lib/extensions/app.raw.v ro - cloud remote:/exts/app.v ro\n\
                                12 10 0:3 / /var/lib/confexts/10-corp.raw.v ro - cloud remote:/confs/corp.v ro\n";
        let ok_stat = json!({
            "ino": 1, "mode": abi::S_IFCHR | 0o600, "nlink": 1, "uid": 0, "gid": 0,
            "user": "root", "group": "root", "size": 0, "mtime": 0, "ctime": 0,
            "rdev": "ext-ctl"
        });
        let mut saw_ioctl = false;
        run_stage2_auto_merge_after_netdev_fstab(
            Some(v_dir_fstab),
            mountinfo_both_v,
            &Ok(()),
            |batch| match &batch[0] {
                Call::Open { .. } => Ok(abi::Results {
                    results: vec![abi::Return::Ok(json!({ "fd": 31, "stat": ok_stat }))],
                }),
                Call::Ioctl { request, .. } => {
                    assert_eq!(*request, abi::ext_ctl::EXT_IOC_STAGE2_AUTO_MERGE);
                    saw_ioctl = true;
                    Ok(abi::Results {
                        results: vec![abi::Return::Ok(json!({ "merged": true }))],
                    })
                }
                Call::Close { .. } => Ok(abi::Results {
                    results: vec![abi::Return::Ok(serde_json::Value::Null)],
                }),
                other => panic!("unexpected call {other:?}"),
            },
        )
        .expect("deferred Stage 2 auto-merge must run once both _netdev .v dirs mount");
        assert!(saw_ioctl);

        // Unrelated sibling path `/var/lib/extensions-other` must NOT be treated as an extension
        // discovery mount target!
        let unrelated_fstab = "remote:/other /var/lib/extensions-other cloud _netdev,defaults 0 0\n";
        assert_eq!(
            decide_stage2_auto_merge_after_local_fstab(
                Some(unrelated_fstab),
                mountinfo_root_only,
                &Ok(()),
            ),
            Stage2AutoMergeDecision::RunNow
        );

        // R4-H8: `BootHealthGate` MUST refuse to publish `/run/os/boot-healthy` while
        // `stage2_ext_deferred == true`, then immediately publish once deferred Stage 2 merge
        // succeeds (and keep refusing if deferred Stage 2 merge fails!).
        let by_name: BTreeMap<_, _> = default_system_units()
            .into_iter()
            .map(|u| (u.name.clone(), u))
            .collect();
        let mut failed_ok = FailedUnits::default();
        let graph = build_system_graph(1000, by_name, &mut failed_ok).unwrap();
        let mut manager = ServiceManager::new_system(graph).unwrap();
        manager.boot_target("multi-user.target").unwrap();
        for (unit, pid, uid) in [
            ("mountd.service", 61, 0),
            ("exportd.service", 62, 998),
            ("user-session@1000.service", 63, 1000),
        ] {
            let _ = manager.tick(0);
            manager.on_spawned(unit, pid, 0).unwrap();
            manager
                .on_notify(PeerCred { pid, uid, gid: uid }, b"READY=1\n", 10)
                .unwrap();
        }
        let actions = manager.tick(20);
        assert!(actions.contains(&os_services::manager::ManagerAction::MarkBootHealthy));
        assert!(manager.is_boot_healthy());

        let mut gate = BootHealthGate::new(true, true);
        let mut writes = 0usize;
        assert!(
            !gate.on_mark_boot_healthy(&failed_ok, &manager, || {
                writes += 1;
                Ok(())
            }),
            "R4-H8: MarkBootHealthy must NOT publish /run/os/boot-healthy while stage2_ext_deferred is true"
        );
        assert_eq!(writes, 0);
        assert!(!gate.boot_healthy_published);
        assert!(
            gate.on_deferred_stage2_ext_succeeded(&failed_ok, &manager, || {
                writes += 1;
                Ok(())
            }),
            "R4-H8: clearing stage2_ext_deferred after MarkBootHealthy must re-evaluate and publish boot health"
        );
        assert_eq!(writes, 1);
        assert!(gate.boot_healthy_published);
        assert!(
            !gate.on_deferred_stage2_ext_succeeded(&failed_ok, &manager, || {
                writes += 1;
                Ok(())
            }),
            "subsequent re-evaluation must not double-publish"
        );
        assert_eq!(writes, 1);

        // When deferred Stage 2 merge fails, mandatory failure blocks boot health permanently.
        let mut failed_ext = FailedUnits::default();
        let mut gate_fail = BootHealthGate::new(true, true);
        assert!(!gate_fail.on_mark_boot_healthy(&failed_ext, &manager, || Ok(())));
        failed_ext.record_mandatory_boot_failure(
            "stage2-extensions.service",
            "deferred _netdev /var extension verification failed".into(),
        );
        gate_fail.on_mandatory_failure();
        assert!(
            !gate_fail.permits_publish(&failed_ext, &manager),
            "mandatory deferred stage2-extensions failure must continue blocking boot health"
        );
    }

    #[test]
    fn r5_h11_boot_repair_existing_system_enabled_dir_and_read_validation() {
        use abi::Call;

        let mk_stat = |uid: u32, gid: u32, mode: u32| abi::Stat {
            mode,
            uid,
            gid,
            ..abi::Stat::default()
        };
        let ok_stat = |uid: u32, gid: u32, mode: u32| {
            abi::Return::Ok(serde_json::to_value(mk_stat(uid, gid, mode)).unwrap())
        };
        let enoent = || abi::Return::Err(abi::Error::new(Errno::ENOENT));

        // 1. Clean absent `@var` fork (`/var` exists `0:0 0o755`, `/var/lib` is `ENOENT`):
        //    ZERO mutating syscalls — ONLY read-only `Lstat`!
        let mut absent_calls = Vec::new();
        repair_existing_system_enabled_dir_with_batch(SYSTEM_ENABLED_DIR, |batch| {
            absent_calls.extend(batch.iter().cloned());
            match &batch[0] {
                Call::Lstat { path } if path == "/var" => Ok(abi::Results {
                    results: vec![ok_stat(0, 0, abi::S_IFDIR | 0o755)],
                }),
                Call::Lstat { path } if path == "/var/lib" => Ok(abi::Results {
                    results: vec![enoent()],
                }),
                other => panic!("unexpected call on clean absent fork: {other:?}"),
            }
        })
        .expect("clean absent fork must succeed with zero writes");
        assert!(
            absent_calls
                .iter()
                .all(|c| matches!(c, Call::Lstat { .. })),
            "R5-H11 / B-04: absent /var/lib/os/services must emit ZERO mutating syscalls: {absent_calls:?}"
        );

        // 2. Clean existing `/var/lib/os/services` (`0:0 0o755`): ZERO mutating syscalls!
        let mut clean_existing_calls = Vec::new();
        repair_existing_system_enabled_dir_with_batch(SYSTEM_ENABLED_DIR, |batch| {
            clean_existing_calls.extend(batch.iter().cloned());
            match &batch[0] {
                Call::Lstat { .. } => Ok(abi::Results {
                    results: vec![ok_stat(0, 0, abi::S_IFDIR | 0o755)],
                }),
                other => panic!("unexpected mutating call on already-safe 0:0 0o755 dir: {other:?}"),
            }
        })
        .expect("already-safe existing dir must succeed with zero writes");
        assert!(
            clean_existing_calls
                .iter()
                .all(|c| matches!(c, Call::Lstat { .. })),
            "already-safe existing dir must emit ONLY Lstat calls"
        );

        // 3. Unsafe existing `/var/lib/os/services` (`1000:1000 0o777`) MUST be repaired via
        //    `Chown(0, 0)` + `Chmod(0o755)`!
        let mut repair_calls = Vec::new();
        repair_existing_system_enabled_dir_with_batch(SYSTEM_ENABLED_DIR, |batch| {
            repair_calls.extend(batch.iter().cloned());
            match &batch[0] {
                Call::Lstat { path } if path == SYSTEM_ENABLED_DIR => Ok(abi::Results {
                    results: vec![ok_stat(1000, 1000, abi::S_IFDIR | 0o777)],
                }),
                Call::Lstat { .. } => Ok(abi::Results {
                    results: vec![ok_stat(0, 0, abi::S_IFDIR | 0o755)],
                }),
                _ => Ok(abi::Results {
                    results: batch
                        .iter()
                        .map(|_| abi::Return::Ok(serde_json::Value::Null))
                        .collect(),
                }),
            }
        })
        .expect("unsafe existing /var/lib/os/services must be repaired to 0:0 0o755");
        assert!(
            repair_calls.iter().any(|c| matches!(
                c,
                Call::Chown {
                    path,
                    uid: Some(0),
                    gid: Some(0),
                    nofollow: true
                } if path == SYSTEM_ENABLED_DIR
            )),
            "must chown unsafe /var/lib/os/services to 0:0: {repair_calls:?}"
        );
        assert!(
            repair_calls.iter().any(|c| matches!(
                c,
                Call::Chmod { path, mode: 0o755 } if path == SYSTEM_ENABLED_DIR
            )),
            "must chmod unsafe /var/lib/os/services to 0o755: {repair_calls:?}"
        );

        // 4. Symlink at `/var/lib/os/services` MUST be rejected with ZERO mutating syscalls!
        let mut sym_calls = Vec::new();
        let sym_err = repair_existing_system_enabled_dir_with_batch(SYSTEM_ENABLED_DIR, |batch| {
            sym_calls.extend(batch.iter().cloned());
            match &batch[0] {
                Call::Lstat { path } if path == SYSTEM_ENABLED_DIR => Ok(abi::Results {
                    results: vec![ok_stat(0, 0, abi::S_IFLNK | 0o777)],
                }),
                Call::Lstat { .. } => Ok(abi::Results {
                    results: vec![ok_stat(0, 0, abi::S_IFDIR | 0o755)],
                }),
                other => panic!("must not mutate symlink: {other:?}"),
            }
        })
        .expect_err("symlinked /var/lib/os/services must be rejected");
        assert_eq!(sym_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(sym_calls.iter().all(|c| matches!(c, Call::Lstat { .. })));

        // 5. `read_enabled_overrides_for_system_with_batch`:
        //    verify BOTH `/var/lib/os/services` AND `.enabled.json` reject symlinks, non-root
        //    ownership (`uid != 0`), and group/world-writable modes (`mode & 0o022 != 0`), while
        //    clean absent fork returns empty with ZERO writes and clean `0:0 0o755` + `0:0 0o644`
        //    loads overrides!
        let dir = test_dir("r5-h11-system-enabled");
        let real_file = dir.join(".enabled.json");
        fs::write(&real_file, b"{\"netd.service\": false}\n").unwrap();
        let file_str = real_file.to_str().unwrap().to_string();
        let parent_str = dir.to_str().unwrap().to_string();

        // 5a. Clean absent fork -> Ok(empty) with ONLY Lstat!
        let mut read_absent_calls = Vec::new();
        let empty = read_enabled_overrides_for_system_with_batch(&real_file, |batch| {
            read_absent_calls.extend(batch.iter().cloned());
            Ok(abi::Results {
                results: vec![enoent()],
            })
        })
        .expect("absent system enabled path must return empty map");
        assert!(empty.is_empty());
        assert!(
            read_absent_calls
                .iter()
                .all(|c| matches!(c, Call::Lstat { .. }))
        );

        // 5b. Clean root-owned non-group/world-writable dir + file -> loads overrides!
        let loaded = read_enabled_overrides_for_system_with_batch(&real_file, |batch| {
            match &batch[0] {
                Call::Lstat { path } if path == &file_str => Ok(abi::Results {
                    results: vec![ok_stat(0, 0, abi::S_IFREG | 0o644)],
                }),
                Call::Lstat { .. } => Ok(abi::Results {
                    results: vec![ok_stat(0, 0, abi::S_IFDIR | 0o755)],
                }),
                other => panic!("unexpected call: {other:?}"),
            }
        })
        .expect("safe root-owned 0755 dir + 0644 file must load");
        assert_eq!(loaded.get("netd.service"), Some(&false));

        // 5c. Every tampered variant (dir symlink, dir non-root, dir group/world writable,
        //     file symlink, file non-root, file group/world writable) MUST be rejected!
        let bad_cases: &[(&str, u32, u32, u32, u32)] = &[
            ("dir-symlink", 0, abi::S_IFLNK | 0o777, 0, abi::S_IFREG | 0o644),
            ("dir-non-root", 1000, abi::S_IFDIR | 0o755, 0, abi::S_IFREG | 0o644),
            ("dir-group-writable", 0, abi::S_IFDIR | 0o775, 0, abi::S_IFREG | 0o644),
            ("dir-world-writable", 0, abi::S_IFDIR | 0o757, 0, abi::S_IFREG | 0o644),
            ("file-symlink", 0, abi::S_IFDIR | 0o755, 0, abi::S_IFLNK | 0o777),
            ("file-non-root", 0, abi::S_IFDIR | 0o755, 1000, abi::S_IFREG | 0o644),
            ("file-group-writable", 0, abi::S_IFDIR | 0o755, 0, abi::S_IFREG | 0o664),
            ("file-world-writable", 0, abi::S_IFDIR | 0o755, 0, abi::S_IFREG | 0o646),
        ];
        for &(label, dir_uid, dir_mode, file_uid, file_mode) in bad_cases {
            let err = read_enabled_overrides_for_system_with_batch(&real_file, |batch| {
                match &batch[0] {
                    Call::Lstat { path } if path == &file_str => Ok(abi::Results {
                        results: vec![ok_stat(file_uid, 0, file_mode)],
                    }),
                    Call::Lstat { path } if path == &parent_str => Ok(abi::Results {
                        results: vec![ok_stat(dir_uid, 0, dir_mode)],
                    }),
                    Call::Lstat { .. } => Ok(abi::Results {
                        results: vec![ok_stat(0, 0, abi::S_IFDIR | 0o755)],
                    }),
                    other => panic!("unexpected call for {label}: {other:?}"),
                }
            })
            .expect_err(&format!("R5-H11: tampered case '{label}' must be rejected"));
            assert!(
                err.contains("must be"),
                "unexpected error for {label}: {err}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn r5_m18_and_r5_l8_boot_health_rechecks_live_units_and_latches_only_after_write_ok() {
        let mut by_name: BTreeMap<_, _> = default_system_units()
            .into_iter()
            .map(|u| (u.name.clone(), u))
            .collect();
        let mut req_svc = by_name["mountd.service"].clone();
        req_svc.name = "auditd.service".into();
        req_svc.wanted_by = vec!["multi-user.target".into()];
        req_svc.failure_policy = os_services::unit::FailurePolicy::Required;
        req_svc.restart = os_services::unit::RestartPolicy::OnFailure {
            max_attempts: 3,
            backoff_ms: 100,
        };
        by_name.insert(req_svc.name.clone(), req_svc);

        let mut failed = FailedUnits::default();
        let graph = build_system_graph(1000, by_name, &mut failed).unwrap();
        let mut manager = ServiceManager::new_system(graph).unwrap();
        manager.boot_target("multi-user.target").unwrap();

        for (unit, pid, uid) in [
            ("mountd.service", 71, 0),
            ("exportd.service", 72, 998),
            ("user-session@1000.service", 73, 1000),
            ("auditd.service", 74, 0),
        ] {
            let _ = manager.tick(0);
            manager.on_spawned(unit, pid, 0).unwrap();
            manager
                .on_notify(PeerCred { pid, uid, gid: uid }, b"READY=1\n", 10)
                .unwrap();
        }
        let actions = manager.tick(20);
        assert!(actions.contains(&os_services::manager::ManagerAction::MarkBootHealthy));
        assert!(manager.is_boot_healthy());

        // 1. MarkBootHealthy fires while `_netdev` Stage 2 extension merge is still deferred.
        let mut gate = BootHealthGate::new(true, true);
        assert!(!gate.on_mark_boot_healthy(&failed, &manager, || Ok(())));
        assert!(!gate.boot_healthy_published);

        // 2. R5-M18: Before deferred Stage 2 merge finishes, required `auditd.service` crashes!
        //    `manager.is_boot_healthy()` MUST immediately flip to `false`, and
        //    `on_deferred_stage2_ext_succeeded` MUST refuse to publish `/run/os/boot-healthy`!
        let _ = manager.on_exited(74, 1, 30);
        assert!(
            !manager.is_boot_healthy(),
            "R5-M18: is_boot_healthy must reflect live required unit state, not historical latch"
        );
        assert!(
            !gate.on_deferred_stage2_ext_succeeded(&failed, &manager, || {
                panic!("R5-M18: must NOT publish boot-healthy while required unit is down")
            }),
            "R5-M18: deferred Stage 2 completion must NOT publish while required unit is not Active"
        );
        assert!(!gate.boot_healthy_published);

        // 3. Once `auditd.service` restarts and reaches `Active` again, `is_boot_healthy()` is
        //    true again, AND R5-L8: a transient write error MUST NOT latch `boot_healthy_published`!
        let _ = manager.tick(200);
        manager.on_spawned("auditd.service", 75, 200).unwrap();
        manager
            .on_notify(
                PeerCred {
                    pid: 75,
                    uid: 0,
                    gid: 0,
                },
                b"READY=1\n",
                210,
            )
            .unwrap();
        let _ = manager.tick(220);
        assert!(manager.is_boot_healthy());

        let mut attempts = 0usize;
        assert!(
            !gate.retry_publish_if_pending(&failed, &manager, || {
                attempts += 1;
                Err(io::Error::other("injected transient ENOSPC"))
            }),
            "R5-L8: failed fs::write must return false"
        );
        assert_eq!(attempts, 1);
        assert!(
            !gate.boot_healthy_published,
            "R5-L8: boot_healthy_published MUST stay false when fs::write fails"
        );

        // 4. Subsequent retry succeeds and latches `boot_healthy_published = true`!
        assert!(
            gate.retry_publish_if_pending(&failed, &manager, || {
                attempts += 1;
                Ok(())
            }),
            "R5-L8: retry after transient write error must publish boot health"
        );
        assert_eq!(attempts, 2);
        assert!(gate.boot_healthy_published);
        assert!(
            !gate.retry_publish_if_pending(&failed, &manager, || {
                panic!("must not write again after latched Ok(())")
            })
        );

        // 5. Direct (non-deferred) `on_mark_boot_healthy` also must NOT latch on write error!
        let mut gate_direct = BootHealthGate::new(true, false);
        assert!(!gate_direct.on_mark_boot_healthy(&failed, &manager, || {
            Err(io::Error::other("transient write error"))
        }));
        assert!(!gate_direct.boot_healthy_published);
        assert!(gate_direct.retry_publish_if_pending(&failed, &manager, || Ok(())));
        assert!(gate_direct.boot_healthy_published);
    }

    #[cfg(all(unix, not(target_os = "wasi")))]
    #[test]
    fn r6_l9_non_wasi_unix_set_system_dir_0755_enforces_root_ownership() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let base = std::env::temp_dir().join(format!(
            "os-init-r6-l9-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let dir_0755 = base.join("svc-0755");
        let dir_0777 = base.join("svc-0777");
        let link_path = base.join("svc-link");
        std::fs::create_dir_all(&dir_0755).unwrap();
        std::fs::create_dir_all(&dir_0777).unwrap();
        std::fs::set_permissions(&dir_0755, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&dir_0777, std::fs::Permissions::from_mode(0o777)).unwrap();
        symlink(&dir_0755, &link_path).unwrap();

        // Symlink must ALWAYS be rejected with PermissionDenied.
        let sym_err = set_system_dir_0755(link_path.to_str().unwrap())
            .expect_err("symlink must be rejected by set_system_dir_0755");
        assert_eq!(sym_err.kind(), std::io::ErrorKind::PermissionDenied);

        let meta_0755 = std::fs::symlink_metadata(&dir_0755).unwrap();
        if meta_0755.uid() != 0 || meta_0755.gid() != 0 {
            // Unprivileged caller: non-root `0o755` dir MUST fail PermissionDenied instead of
            // returning `Ok(())` and leaving a foreign-owned directory unrepaired!
            let err_0755 = set_system_dir_0755(dir_0755.to_str().unwrap())
                .expect_err("R6-L9: foreign-owned 0755 dir must fail PermissionDenied when unable to chown");
            assert_eq!(err_0755.kind(), std::io::ErrorKind::PermissionDenied);

            let err_0777 = set_system_dir_0755(dir_0777.to_str().unwrap())
                .expect_err("R6-L9: foreign-owned 0777 dir must fail PermissionDenied when unable to chown");
            assert_eq!(err_0777.kind(), std::io::ErrorKind::PermissionDenied);
        } else {
            // Privileged root caller: `set_system_dir_0755` repairs mode to 0755 and keeps 0:0.
            set_system_dir_0755(dir_0755.to_str().unwrap()).unwrap();
            set_system_dir_0755(dir_0777.to_str().unwrap()).unwrap();
            let repaired = std::fs::symlink_metadata(&dir_0777).unwrap();
            assert_eq!(repaired.uid(), 0);
            assert_eq!(repaired.gid(), 0);
            assert_eq!(repaired.permissions().mode() & 0o7777, 0o755);
        }

        // An already `0:0 0o755` directory (e.g., `/`) succeeds with zero mutating syscalls.
        if let Ok(root_meta) = std::fs::symlink_metadata("/")
            && root_meta.file_type().is_dir()
            && root_meta.uid() == 0
            && root_meta.gid() == 0
            && (root_meta.permissions().mode() & 0o7777) == 0o755
        {
            set_system_dir_0755("/").expect("already 0:0 0755 root dir must return Ok(())");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn phase5_dropin_parser_loads_reset_and_rejects_invalid_or_user_credentials() {
        let dir = test_dir("phase5-dropins");
        let mut units: BTreeMap<_, _> = default_system_units()
            .into_iter()
            .map(|u| (u.name.clone(), u))
            .collect();
        let mut failed = FailedUnits::default();

        // Add a custom service unit plus two lex-ordered drop-ins (including reset!).
        let svc_json = serde_json::json!({
            "version": 2,
            "name": "vault.service",
            "kind": "service",
            "exec_start": ["/usr/bin/vault"],
            "wanted_by": ["multi-user.target"]
        });
        fs::write(
            dir.join("vault.service.json"),
            serde_json::to_vec(&svc_json).unwrap(),
        )
        .unwrap();
        let dropin_dir = dir.join("vault.service.d");
        fs::create_dir_all(&dropin_dir).unwrap();
        fs::write(
            dropin_dir.join("10-initial.conf"),
            "[Service]\nLoadCredentialEncrypted=stale-pass\n",
        )
        .unwrap();
        fs::write(
            dropin_dir.join("20-override.conf"),
            "# Reset and bind fresh encrypted credentials\n\
             [Service]\n\
             LoadCredentialEncrypted=\n\
             LoadCredentialEncrypted=db-pass\n\
             LoadCredentialEncrypted=tls-key:/var/lib/credstore.encrypted/tls.cred\n",
        )
        .unwrap();

        load_units_from_dir(&dir, &mut units, &mut failed, 0, false).unwrap();
        let loaded = units.get("vault.service").expect("vault.service loaded");
        assert_eq!(
            loaded.load_credential_encrypted,
            vec![
                ("db-pass".to_owned(), None),
                (
                    "tls-key".to_owned(),
                    Some("/var/lib/credstore.encrypted/tls.cred".to_owned())
                ),
            ]
        );

        // Per-user manager (uid 1000) MUST reject drop-in LoadCredentialEncrypted= with EPERM!
        let mut user_units = BTreeMap::new();
        let mut user_failed = FailedUnits::default();
        let user_dir = test_dir("phase5-dropins-user");
        let user_svc = serde_json::json!({
            "version": 2,
            "name": "uapp.service",
            "kind": "service",
            "exec_start": ["/usr/bin/true"],
            "grant": { "mount_namespace": "session" }
        });
        fs::write(
            user_dir.join("uapp.service.json"),
            serde_json::to_vec(&user_svc).unwrap(),
        )
        .unwrap();
        let user_dropin = user_dir.join("uapp.service.d");
        fs::create_dir_all(&user_dropin).unwrap();
        fs::write(
            user_dropin.join("10-cred.conf"),
            "[Service]\nLoadCredentialEncrypted=db-pass\n",
        )
        .unwrap();
        load_units_from_dir(&user_dir, &mut user_units, &mut user_failed, 1000, false).unwrap();
        assert!(!user_units.contains_key("uapp.service"));

        // Invalid drop-in section/key fails closed on the targeted unit.
        let bad_dropin = dir.join("netd.service.d");
        fs::create_dir_all(&bad_dropin).unwrap();
        fs::write(bad_dropin.join("99-bad.conf"), "[Unknown]\nFoo=bar\n").unwrap();
        load_units_from_dir(&dir, &mut units, &mut failed, 0, false).unwrap();
        assert!(!units.contains_key("netd.service"));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&user_dir);
    }

    #[test]
    fn phase5_boot_complete_target_and_automatic_boot_ioc_bless_flow() {
        use abi::boot::BlsEntrySource;
        use abi::boot_ctl::{
            ActiveBootAttempt, BOOT_CTL_DEVICE, BOOT_IOC_BLESS, BOOT_IOC_STATUS, BootAttemptStatus,
            BootBlessAction, BootBlessReq, BootBlessResp, BootEntryAttemptRecord, BootStatusResp,
        };

        let graph = os_services::graph::default_boot_graph(0).unwrap();
        let mut manager = ServiceManager::new_system(graph).unwrap();
        manager.boot_target("multi-user.target").unwrap();

        // Advance mountd & exportd to Active -> multi-user.target + boot-complete.target Active -> MarkBootHealthy.
        let mut actions = manager.tick(0);
        assert!(!actions.contains(&os_services::manager::ManagerAction::MarkBootHealthy));
        for (unit, pid, uid) in [("mountd.service", 61, 0), ("exportd.service", 62, 998)] {
            manager.on_spawned(unit, pid, 0).unwrap();
            manager
                .on_notify(PeerCred { pid, uid, gid: uid }, b"READY=1\n", 1)
                .unwrap();
            actions.extend(manager.tick(2));
        }
        actions.extend(manager.tick(5));
        assert!(actions.contains(&os_services::manager::ManagerAction::MarkBootHealthy));
        assert_eq!(
            manager.unit_state("boot-complete.target"),
            Some(os_services::manager::UnitState::Active)
        );

        let failed = FailedUnits::default();
        let mut gate = BootHealthGate::new(true, false);
        // Before `/run/os/boot-healthy` is published, `bless_if_ready` does NOT run.
        assert!(!gate
            .bless_if_ready(&failed, &manager, || panic!("must not bless before boot-healthy"))
            .unwrap());
        assert!(gate.on_mark_boot_healthy(&failed, &manager, || Ok(())));

        // Once `/run/os/boot-healthy` is published AND `boot-complete.target` is active,
        // `bless_boot_good_with` opens `/dev/boot-ctl` RW, queries `BOOT_IOC_STATUS`, and invokes
        // `BOOT_IOC_BLESS` with `{ action: Good, expected_attempt_id: Some(7) }`.
        let uki_sha = "a".repeat(96);
        let active = ActiveBootAttempt {
            attempt_id: 7,
            qualified_id: "local:os-v2.conf".into(),
            source: BlsEntrySource::Local,
            release_seq: Some(2),
            uki_sha384: uki_sha.clone(),
            initrd_sha384: None,
            started_at_sec: 1_700_000_000,
            status: BootAttemptStatus::Unblessed,
            fallback_used: false,
        };
        let mut blessed_req_seen: Option<BootBlessReq> = None;
        let mut closed_fd = false;

        let did_bless = gate
            .bless_if_ready(&failed, &manager, || {
                let outcome = bless_boot_good_with(
                    |calls| {
                        let res = match &calls[0] {
                            abi::Call::Open { path, flags, .. } => {
                                assert_eq!(path, BOOT_CTL_DEVICE);
                                assert_eq!(*flags, abi::O_RDWR | abi::O_NOFOLLOW);
                                abi::Return::Ok(serde_json::json!({
                                    "fd": 19,
                                    "stat": abi::Stat {
                                        mode: abi::S_IFCHR | 0o644,
                                        rdev: Some("boot-ctl".into()),
                                        ..Default::default()
                                    }
                                }))
                            }
                            abi::Call::Ioctl {
                                fd: abi::FdRef::Fd(19),
                                request,
                                arg,
                            } if *request == BOOT_IOC_STATUS => {
                                abi::Return::Ok(
                                    serde_json::to_value(BootStatusResp {
                                        active_attempt: Some(active.clone()),
                                        entries: BTreeMap::new(),
                                        soft_reboot_count: 0,
                                        factory_reset_pending: false,
                                    })
                                    .unwrap(),
                                )
                            }
                            abi::Call::Ioctl {
                                fd: abi::FdRef::Fd(19),
                                request,
                                arg,
                            } if *request == BOOT_IOC_BLESS => {
                                let req: BootBlessReq = serde_json::from_value(arg.clone()).unwrap();
                                assert_eq!(req.action, BootBlessAction::Good);
                                assert_eq!(req.expected_attempt_id, Some(7));
                                blessed_req_seen = Some(req);
                                let mut good = active.clone();
                                good.status = BootAttemptStatus::Good;
                                abi::Return::Ok(
                                    serde_json::to_value(BootBlessResp {
                                        attempt: good,
                                        entry: BootEntryAttemptRecord {
                                            qualified_id: "local:os-v2.conf".into(),
                                            tries_left: 2,
                                            tries_done: 1,
                                            status: BootAttemptStatus::Good,
                                            release_seq: Some(2),
                                            last_attempt_id: 7,
                                            last_blessed_attempt_id: Some(7),
                                            updated_at_sec: 1_700_000_005,
                                        },
                                    })
                                    .unwrap(),
                                )
                            }
                            abi::Call::Close {
                                fd: abi::FdRef::Fd(19),
                            } => {
                                closed_fd = true;
                                abi::Return::Ok(serde_json::Value::Null)
                            }
                            other => panic!("unexpected call: {other:?}"),
                        };
                        Ok(abi::Results { results: vec![res] })
                    },
                    || panic!("should not need fallback file when BOOT_IOC_STATUS has attempt"),
                )?;
                assert!(matches!(outcome, BootBlessOutcome::Blessed(_)));
                Ok(())
            })
            .unwrap();
        assert!(did_bless);
        assert!(gate.boot_blessed);
        assert!(closed_fd);
        assert_eq!(
            blessed_req_seen,
            Some(BootBlessReq {
                action: BootBlessAction::Good,
                expected_attempt_id: Some(7),
            })
        );

        // Legacy host without `/dev/boot-ctl` (`ENOENT`) is ignored cleanly.
        let legacy = bless_boot_good_with(
            |_| {
                Ok(abi::Results {
                    results: vec![abi::Return::Err(abi::Error::new(Errno::ENOENT))],
                })
            },
            || Ok(None),
        )
        .unwrap();
        assert_eq!(legacy, BootBlessOutcome::NoDevice);

        // Fallback to `/run/os/boot-attempt.json` when `BOOT_IOC_STATUS.active_attempt` is None.
        let fallback_json = serde_json::to_string(&active).unwrap();
        let fallback = bless_boot_good_with(
            |calls| {
                let res = match &calls[0] {
                    abi::Call::Open { .. } => abi::Return::Ok(serde_json::json!({
                        "fd": 21,
                        "stat": abi::Stat {
                            mode: abi::S_IFCHR | 0o644,
                            rdev: Some("boot-ctl".into()),
                            ..Default::default()
                        }
                    })),
                    abi::Call::Ioctl { request, .. } if *request == BOOT_IOC_STATUS => {
                        abi::Return::Ok(
                            serde_json::to_value(BootStatusResp::default()).unwrap(),
                        )
                    }
                    abi::Call::Ioctl { request, arg, .. } if *request == BOOT_IOC_BLESS => {
                        let req: BootBlessReq = serde_json::from_value(arg.clone()).unwrap();
                        assert_eq!(req.expected_attempt_id, Some(7));
                        let mut good = active.clone();
                        good.status = BootAttemptStatus::Good;
                        abi::Return::Ok(
                            serde_json::to_value(BootBlessResp {
                                attempt: good,
                                entry: BootEntryAttemptRecord {
                                    qualified_id: "local:os-v2.conf".into(),
                                    tries_left: 2,
                                    tries_done: 1,
                                    status: BootAttemptStatus::Good,
                                    release_seq: Some(2),
                                    last_attempt_id: 7,
                                    last_blessed_attempt_id: Some(7),
                                    updated_at_sec: 1_700_000_005,
                                },
                            })
                            .unwrap(),
                        )
                    }
                    abi::Call::Close { .. } => abi::Return::Ok(serde_json::Value::Null),
                    other => panic!("unexpected call: {other:?}"),
                };
                Ok(abi::Results { results: vec![res] })
            },
            || Ok(Some(fallback_json)),
        )
        .unwrap();
        assert!(matches!(fallback, BootBlessOutcome::Blessed(_)));

        // Spoofed non-boot-ctl character device fails closed!
        let spoof_err = bless_boot_good_with(
            |calls| {
                let res = match &calls[0] {
                    abi::Call::Open { .. } => abi::Return::Ok(serde_json::json!({
                        "fd": 22,
                        "stat": abi::Stat {
                            mode: abi::S_IFREG | 0o644,
                            rdev: None,
                            ..Default::default()
                        }
                    })),
                    abi::Call::Close { .. } => abi::Return::Ok(serde_json::Value::Null),
                    other => panic!("unexpected call: {other:?}"),
                };
                Ok(abi::Results { results: vec![res] })
            },
            || Ok(None),
        )
        .unwrap_err();
        assert!(spoof_err.contains("boot-ctl"), "err={spoof_err}");
    }

    #[test]
    fn phase5_soft_reboot_cutover_tears_down_creds_closes_sockets_and_execves_with_count() {
        use abi::boot_ctl::{BOOT_CTL_DEVICE, BOOT_IOC_SOFT_REBOOT_EXEC, BootSoftRebootExecResp};

        let events: std::cell::RefCell<Vec<String>> = std::cell::RefCell::new(Vec::new());
        let mut execve_seen: Option<(String, Vec<String>, Vec<String>)> = None;

        execute_soft_reboot_cutover_with(
            || {
                events.borrow_mut().push("teardown_creds".into());
                Ok(2)
            },
            || events.borrow_mut().push("unlink_boot_healthy".into()),
            || events.borrow_mut().push("close_sockets".into()),
            |calls| {
                let res = match &calls[0] {
                    abi::Call::Open { path, flags, .. } => {
                        assert_eq!(path, BOOT_CTL_DEVICE);
                        assert_eq!(*flags, abi::O_RDWR | abi::O_NOFOLLOW);
                        events.borrow_mut().push("open_boot_ctl".into());
                        abi::Return::Ok(serde_json::json!({
                            "fd": 33,
                            "stat": abi::Stat {
                                mode: abi::S_IFCHR | 0o644,
                                rdev: Some("boot-ctl".into()),
                                ..Default::default()
                            }
                        }))
                    }
                    abi::Call::Ioctl {
                        fd: abi::FdRef::Fd(33),
                        request,
                        ..
                    } if *request == BOOT_IOC_SOFT_REBOOT_EXEC => {
                        events.borrow_mut().push("ioctl_soft_reboot_exec".into());
                        abi::Return::Ok(
                            serde_json::to_value(BootSoftRebootExecResp {
                                reexec_path: "/usr/bin/init".into(),
                                soft_reboot_count: 3,
                                attempt_id: 12,
                            })
                            .unwrap(),
                        )
                    }
                    abi::Call::Close {
                        fd: abi::FdRef::Fd(33),
                    } => abi::Return::Err(abi::Error::new(Errno::EBADF)),
                    other => panic!("unexpected call: {other:?}"),
                };
                Ok(abi::Results { results: vec![res] })
            },
            &[
                ("TERM".into(), "xterm-256color".into()),
                ("OS_SOFT_REBOOT_COUNT".into(), "2".into()),
            ],
            |path, argv, env| {
                events.borrow_mut().push("execve".into());
                execve_seen = Some((path.to_owned(), argv.to_vec(), env.to_vec()));
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(
            events.into_inner(),
            vec![
                "teardown_creds",
                "unlink_boot_healthy",
                "close_sockets",
                "open_boot_ctl",
                "ioctl_soft_reboot_exec",
                "execve",
            ]
        );
        let (path, argv, env) = execve_seen.expect("execve invoked");
        assert_eq!(path, "/usr/bin/init");
        assert_eq!(argv, vec!["/usr/bin/init".to_owned()]);
        assert!(env.contains(&"OS_SOFT_REBOOT_COUNT=3".to_owned()));
        assert!(env.contains(&"TERM=xterm-256color".to_owned()));
        assert!(!env.contains(&"OS_SOFT_REBOOT_COUNT=2".to_owned()));

        // Failure on BOOT_IOC_SOFT_REBOOT_EXEC (e.g. EXDEV kernel mismatch) never calls execve.
        let mut called_execve = false;
        let err = execute_soft_reboot_cutover_with(
            || Ok(0),
            || {},
            || {},
            |calls| {
                let res = match &calls[0] {
                    abi::Call::Open { .. } => abi::Return::Ok(serde_json::json!({
                        "fd": 34,
                        "stat": abi::Stat {
                            mode: abi::S_IFCHR | 0o644,
                            rdev: Some("boot-ctl".into()),
                            ..Default::default()
                        }
                    })),
                    abi::Call::Ioctl { .. } => {
                        abi::Return::Err(abi::Error::new(Errno::EXDEV))
                    }
                    abi::Call::Close { .. } => abi::Return::Ok(serde_json::Value::Null),
                    other => panic!("unexpected call: {other:?}"),
                };
                Ok(abi::Results { results: vec![res] })
            },
            &[],
            |_, _, _| {
                called_execve = true;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(!called_execve);
        assert!(err.contains("BOOT_IOC_SOFT_REBOOT_EXEC"), "err={err}");

        // Group/user resolution helper for credential ownership.
        let passwd = "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/sh\n";
        let group = "root:x:0:\nwheel:x:10:alice\nappgrp:x:2000:\n";
        assert_eq!(resolve_service_uid_gid(passwd, group, None, None).unwrap(), (0, 0));
        assert_eq!(
            resolve_service_uid_gid(passwd, group, Some("alice"), None).unwrap(),
            (1000, 1000)
        );
        assert_eq!(
            resolve_service_uid_gid(passwd, group, Some("alice"), Some("appgrp")).unwrap(),
            (1000, 2000)
        );
    }

    #[test]
    fn stage2_early_run_dirs_include_systemd_and_dispatch_reload_checks_failed_and_authz() {
        assert!(STAGE2_EARLY_RUN_DIRS.contains(&("/run/systemd", 0o755)));
        assert!(STAGE2_EARLY_RUN_DIRS.contains(&("/run/log/systemd", 0o755)));

        let graph = os_services::graph::default_boot_graph(0).unwrap();
        let mut manager = os_services::manager::ServiceManager::new_system(graph).unwrap();
        let mut failed = FailedUnits::default();
        failed.record_mandatory_boot_failure("broken.service", "bad override".into());

        let non_root = os_services::control::PeerCred {
            pid: 90,
            uid: 1000,
            gid: 1000,
        };
        let root = os_services::control::PeerCred {
            pid: 1,
            uid: 0,
            gid: 0,
        };

        let (resp, actions) = dispatch_control(
            &mut manager,
            &failed,
            None,
            non_root,
            os_services::control::ControlRequest::Reload {
                unit: "netd.service".into(),
            },
            100,
        );
        assert!(matches!(
            resp,
            os_services::control::ControlResponse::Error {
                errno: Errno::EPERM,
                ..
            }
        ));
        assert!(actions.is_empty());

        let (resp, actions) = dispatch_control(
            &mut manager,
            &failed,
            None,
            root,
            os_services::control::ControlRequest::Reload {
                unit: "broken.service".into(),
            },
            100,
        );
        assert!(matches!(
            resp,
            os_services::control::ControlResponse::Error {
                errno: Errno::EINVAL,
                ..
            }
        ));
        assert!(actions.is_empty());
    }

    #[test]
    fn same_tick_control_clients_all_receive_replies_before_actions_execute() {
        use os_services::control::encode_request_frame;
        use os_services::manager::ManagerAction;
        use std::cell::{Cell, RefCell};

        struct MockStream {
            id: usize,
            rx: Vec<u8>,
            rx_pos: Cell<usize>,
        }

        let graph = os_services::graph::default_boot_graph(0).unwrap();
        let mut manager = ServiceManager::new_system(graph).unwrap();
        let failed = FailedUnits::default();
        let tick_now = Instant::now();
        let root = PeerCred {
            pid: 42,
            uid: 0,
            gid: 0,
        };

        let req0 = encode_request_frame(&ControlRequest::Start {
            unit: "graphical.target".into(),
        })
        .unwrap();
        let req1 = encode_request_frame(&ControlRequest::Start {
            unit: "desktop-shell-root.service".into(),
        })
        .unwrap();

        let mut replies: Vec<Vec<u8>> = vec![Vec::new(), Vec::new()];
        let events: RefCell<Vec<String>> = RefCell::new(Vec::new());
        let mut clients = vec![
            (
                MockStream {
                    id: 0,
                    rx: req0,
                    rx_pos: Cell::new(0),
                },
                ControlClient::new(root, tick_now),
            ),
            (
                MockStream {
                    id: 1,
                    rx: req1,
                    rx_pos: Cell::new(0),
                },
                ControlClient::new(root, tick_now),
            ),
        ];

        let pending_actions = service_control_clients(
            &mut clients,
            tick_now,
            |stream, buf| {
                let pos = stream.rx_pos.get();
                let rem = &stream.rx[pos..];
                if rem.is_empty() {
                    return Err(Errno::EAGAIN);
                }
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                stream.rx_pos.set(pos + n);
                Ok(n)
            },
            |stream, buf| {
                replies[stream.id].extend_from_slice(buf);
                events.borrow_mut().push(format!("reply:{}", stream.id));
                Ok(buf.len())
            },
            |peer, req| {
                events.borrow_mut().push(format!("dispatch:{req:?}"));
                dispatch_control(&mut manager, &failed, None, peer, req, 100)
            },
        );

        assert!(
            clients.is_empty(),
            "both same-tick clients should finish replying and drain cleanly"
        );
        assert!(
            pending_actions
                .iter()
                .any(|a| matches!(a, ManagerAction::SpawnService { .. })),
            "accumulated actions must include unit spawns deferred until after replies: {pending_actions:?}"
        );

        // Execute deferred actions only AFTER every client in the tick has been replied to.
        events.borrow_mut().push("execute_actions".into());

        let resp0 = decode_response_frame(&replies[0]).expect("client 0 received valid reply");
        let resp1 = decode_response_frame(&replies[1]).expect("client 1 received valid reply");
        assert!(
            matches!(resp0, ControlResponse::Ok { .. }),
            "client 0 expected Ok, got {resp0:?}"
        );
        assert!(
            matches!(resp1, ControlResponse::Ok { .. }),
            "client 1 expected Ok, got {resp1:?}"
        );

        let events = events.into_inner();
        let reply0_idx = events.iter().position(|e| e == "reply:0").unwrap();
        let reply1_idx = events.iter().position(|e| e == "reply:1").unwrap();
        let exec_idx = events.iter().position(|e| e == "execute_actions").unwrap();
        assert!(
            reply0_idx < exec_idx && reply1_idx < exec_idx,
            "both control replies must be sent before actions execute: {events:?}"
        );
    }
}
