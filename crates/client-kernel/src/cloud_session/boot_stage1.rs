use super::*;
use crate::boot_stage::{
    BOOT_PROFILE_PATH, BootProfile, BootStage, BootWriterMode, COWFSCK_REPORT_PATH,
    MOUNTED_ROOT_INFO_PATH, MountedRootInfo, RecoveryReason, RecoveryState, RootSpec,
};
use crate::cowfs_bridge::{
    BootOpenError, JsCowfsStore, bind_dirty_flush_timer, cowfsck_volume_stores, now_timespec,
    open_for_boot_stores_detailed_pinned,
};
use crate::release_v2::VerifiedAssetBlobStore;
use crate::vfs_engine::BootVfsOptions;
use crate::{INIT, Kernel, LocalAccount, fail, now_secs};
use abi::contract::mount_flags;
use abi::{Errno, Error, S_IFDIR};
use cowfs::{CowFs, CowFsConfig, CowFsVolumeDevice};
use cowtree::{ArenaConfig, COWFS_FORMAT_VERSION, HeadStore, VolumeId};
use image::{Image, Kind};
use std::collections::HashMap;
use std::rc::Rc;
use vfs::imagefs::ImageFs;
use vfs::memfs::MemFs;
use vfs::{Cred, Filesystem, FsId, FsType, MountBacking, MountFlags, SetAttr, StartAnchor};

#[wasm_bindgen]
impl Kernel {
    // -------------------------------------------------------------------------
    // Standalone Two-Stage Offline Boot (`console-window.js`, Codex Findings #2 & #10):
    // Drives real Stage 1 `/init` (`early_init.wasm`) -> `switch_root` -> Stage 2 `/usr/bin/init`
    // (`init.wasm`) through the executor as PID 1, then attaches console operations to a separate
    // non-PID-1 login process & local `/dev/pts/0` PTY.
    // -------------------------------------------------------------------------

    /// Stage 0 -> Stage 1 setup for standalone offline boot on `Kernel`:
    /// replaces Stage 1 `tmpfs` with verified `Kind::Initramfs`, mounts Stage 1 `/usr`, prepares
    /// `/sysroot` (`os-cowfs` / `snapshot` / `ephemeral`), `/sysroot/usr`, `/sysroot/tmp`, `/dev/vd0`,
    /// `/run/os/boot-profile.json`, and `/run/os/root` — leaving `/` as Stage 1 `tmpfs` so the
    /// executor runs the real packaged `/init` -> `switch_root` -> `/usr/bin/init` chain as PID 1!
    #[allow(clippy::too_many_arguments)]
    pub async fn boot_stage1_standalone(
        &self,
        store: JsValue,
        boot_profile_json: String,
        initramfs_json: String,
        root_template_json: String,
        base_json: String,
        extensions_json: JsValue,
        boot_opts_json: Option<String>,
    ) -> Result<String, JsValue> {
        let _esp_guard = self.esp_lock.lock().await;
        let mut attempt = Stage1BootAttempt::default();
        let res = self
            .boot_stage1_standalone_inner(
                store,
                boot_profile_json,
                initramfs_json,
                root_template_json,
                base_json,
                extensions_json,
                boot_opts_json,
                &mut attempt,
            )
            .await;
        if let Err(e) = attempt.cleanup(self).await {
            let mut rt = self.vfs_rt.borrow_mut();
            if let Some(recovery) = &mut rt.recovery {
                recovery
                    .message
                    .push_str(&format!(" (boot cleanup: {e:?})"));
                drop(rt);
                return Ok(self.standalone_status_json().to_string());
            }
            return Err(fail(Error::from(e)));
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn boot_stage1_standalone_inner(
        &self,
        store: JsValue,
        boot_profile_json: String,
        initramfs_json: String,
        root_template_json: String,
        base_json: String,
        extensions_json: JsValue,
        boot_opts_json: Option<String>,
        attempt: &mut Stage1BootAttempt,
    ) -> Result<String, JsValue> {
        let boot_opts: Option<BootVfsOptions> = boot_opts_json
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(serde_json::from_str)
            .transpose()
            .map_err(|e| {
                fail(Error::because(
                    Errno::EINVAL,
                    format!("invalid boot_opts_json: {e}"),
                ))
            })?;
        let security =
            ParsedKernelBootSecurity::from_opts_json(boot_opts_json.as_deref()).map_err(fail)?;
        let mut profile: BootProfile = serde_json::from_str(&boot_profile_json).map_err(|e| {
            fail(Error::because(
                Errno::EINVAL,
                format!("invalid boot profile: {e}"),
            ))
        })?;
        profile.validate().map_err(|e| fail(Error::from(e)))?;

        security
            .verify_mounted_initramfs_bytes(initramfs_json.as_bytes())
            .map_err(|_| {
                fail(Error::because(
                    Errno::EACCES,
                    "initramfs image SHA-384 does not match authenticated release.initramfs",
                ))
            })?;
        let initramfs = Image::parse(initramfs_json.as_bytes()).map_err(|e| {
            fail(Error::because(
                Errno::EINVAL,
                format!("invalid initramfs: {e}"),
            ))
        })?;
        let root_template = Image::parse(root_template_json.as_bytes()).map_err(|e| {
            fail(Error::because(
                Errno::EINVAL,
                format!("invalid root_template: {e}"),
            ))
        })?;
        let base = Image::parse(base_json.as_bytes())
            .map_err(|e| fail(Error::because(Errno::EINVAL, format!("invalid base: {e}"))))?;
        if initramfs.kind != Kind::Initramfs
            || root_template.kind != Kind::RootTemplate
            || base.kind != Kind::Base
        {
            return Err(fail(Error::from(Errno::EINVAL)));
        }
        let mut extensions = Vec::new();
        if !extensions_json.is_undefined() && !extensions_json.is_null() {
            let arr = js_sys::Array::from(&extensions_json);
            for i in 0..arr.length() {
                let text = arr.get(i).as_string().ok_or_else(|| {
                    fail(Error::because(
                        Errno::EINVAL,
                        "extensions_json must be string array",
                    ))
                })?;
                extensions.push(Image::parse(text.as_bytes()).map_err(|e| {
                    fail(Error::because(
                        Errno::EINVAL,
                        format!("invalid extension: {e}"),
                    ))
                })?);
            }
        }

        // Populate Stage 1 tmpfs `/` cleanly from verified `Kind::Initramfs` and mount Stage 1 `/usr`.
        let now = now_timespec();
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;

        let stage1_entry_count = populate_stage1_initramfs_on_vfs(&vfs, &initramfs, now, true)
            .await
            .map_err(fail)?;
        {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.usr_blob_paths = Rc::new(HashMap::new());
            rt.stage1_reclaimed_entries = stage1_entry_count;
            rt.boot_stage = BootStage::Stage1;
            rt.recovery = None;
            rt.banners.clear();
            rt.fsck_report = None;
        }

        // Write `/run/os/boot-profile.json` (`0444`).
        let profile_bytes = serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;

        let js_store = Rc::new(JsCowfsStore { obj: store });
        self.vfs_rt.borrow().cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
        let enter_recovery = |prof: &BootProfile,
                              reason: RecoveryReason,
                              vol: Option<String>,
                              snaps: Vec<String>,
                              msg: String,
                              fsck_rep: Option<cowfs::FsckReport>| {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.boot_profile = prof.clone();
            rt.boot_stage = BootStage::Stage1Recovery;
            rt.fsck_report = fsck_rep;
            rt.recovery = Some(RecoveryState {
                reason,
                volume_uuid: vol,
                available_snapshots: snaps,
                message: msg,
            });
            drop(rt);
            self.standalone_status_json().to_string()
        };

        if profile.recovery {
            let vol = match &profile.root {
                RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
                RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
                RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
            };
            let snaps = match &vol {
                Some(v) => js_store
                    .list_snapshots(&VolumeId(v.clone()))
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.name)
                    .collect(),
                None => Vec::new(),
            };
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::Requested,
                vol,
                snaps,
                "Boot profile requested Stage 1 recovery chooser.".into(),
                None,
            ));
        }

        if matches!(profile.root, RootSpec::CloudOptIn { .. }) {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "EOPNOTSUPP".into(),
                    detail: "Standalone boot requires local root".into(),
                },
                None,
                Vec::new(),
                "Standalone offline boot requires a local CowFs, Snapshot, or Ephemeral root."
                    .into(),
                None,
            ));
        }

        let profile_vol_hint = match &profile.root {
            RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
            RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
            RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
        };
        match js_store.format_version().await {
            Ok(Some(ver)) if ver != COWFS_FORMAT_VERSION => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IncompatibleFormat {
                        found_version: Some(ver),
                        expected_version: COWFS_FORMAT_VERSION,
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!(
                        "Refusing to mount or reformat incompatible os-cowfs format version {ver} (expected {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                    ),
                    None,
                ));
            }
            Ok(_) => {}
            Err(Errno::EPROTONOSUPPORT) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IncompatibleFormat {
                        found_version: None,
                        expected_version: COWFS_FORMAT_VERSION,
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!(
                        "Refusing to mount or reformat incompatible os-cowfs store (expected version {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                    ),
                    None,
                ));
            }
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("format version probe failed: {e:?}"),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Failed to probe os-cowfs format version ({e:?})."),
                    None,
                ));
            }
        }

        // Open the independent local `/boot` ESP (`os-esp-boot-v1`) FIRST before selecting
        // or mounting `/sysroot`, resolve the single BLS entry + cmdline (`root=`, `os.usr=`,
        // `init=`), verify its kernel descriptor (`os.kernel.v3` + C2 release binding), and fail
        // closed on RO oneshot consumption (`BOOT-R3-P1-03`).
        let version = abi::boot::boot_version_for_generation(profile.generation.as_deref())
            .map_err(|e| fail(Error::because(Errno::EINVAL, e)))?;
        if let Err(e) = security.verify_before_esp() {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{e:?}"),
                    detail: format!("kernel signature verification failed: {e:?}"),
                },
                profile_vol_hint,
                Vec::new(),
                format!("Cannot verify kernel signature ({e:?})."),
                None,
            ));
        }
        let default_local_uuid_hint = match &profile.root {
            RootSpec::CowFs { volume_uuid, .. } => volume_uuid.as_deref(),
            _ => None,
        };
        let explicit_entry_id = boot_opts
            .as_ref()
            .and_then(|o| o.boot_entry.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let custom_cmdline = boot_opts
            .as_ref()
            .and_then(|o| o.cmdline_override.as_deref());
        let preset = boot_opts
            .as_ref()
            .and_then(|o| o.boot_entry_override.as_ref());
        // H11 (#134): Standalone boot exclusively mounts the local ESP (`os-esp-boot-v1`).
        // Reject any `cloud:` entry ID, `cloud:` preset, or Cloud ESP coordinate option before
        // touching the local ESP filesystem.
        if let Err(detail) = validate_standalone_local_esp_request(
            explicit_entry_id,
            preset,
            boot_opts
                .as_ref()
                .and_then(|o| o.cloud_esp_tenant.as_deref()),
            boot_opts
                .as_ref()
                .and_then(|o| o.cloud_esp_volume_id.as_deref()),
        ) {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "EINVAL".into(),
                    detail: detail.clone(),
                },
                profile_vol_hint,
                Vec::new(),
                format!(
                    "Standalone boot cannot load a Cloud ESP entry against the local ESP: {detail}"
                ),
                None,
            ));
        }
        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
        let (esp_cfg, esp_binder) = bind_dirty_flush_timer(
            CowFsConfig::local_browser(clock.clone()).with_arena(ArenaConfig::fixed_32mib()),
        );
        let esp = match crate::linux_boot::open_or_create_esp_with_seed(
            js_store.clone(),
            js_store.clone(),
            default_local_uuid_hint,
            &version,
            esp_cfg,
            security.esp_seed_artifacts(),
        )
        .await
        {
            Ok(esp) => esp,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!(
                            "open independent ESP {} failed: {e:?}",
                            abi::boot::ESP_VOLUME_ID
                        ),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Cannot open independent /boot ESP ({e:?})."),
                    None,
                ));
            }
        };
        if !esp.read_only {
            attempt.esp_dirty = Some(esp_binder.attach(&esp.fs));
        }
        let esp = attempt.esp.insert(esp);
        let esp_state = match crate::linux_boot::read_esp_boot_state(
            &esp.fs,
            if preset.is_some() {
                None
            } else {
                explicit_entry_id
            },
            preset.is_some() || custom_cmdline.is_some(),
        )
        .await
        {
            Ok(state) => state,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Cannot select a BLS boot entry from the ESP: {e}"),
                    None,
                ));
            }
        };
        let primary_bls_entry = preset.unwrap_or(&esp_state.selected).clone();
        if !primary_bls_entry.source.is_local() {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "EINVAL".into(),
                    detail: format!(
                        "selected BLS entry source {:?} does not match local ESP",
                        primary_bls_entry.source
                    ),
                },
                profile_vol_hint,
                Vec::new(),
                "Standalone boot refuses non-local BLS entries against the local ESP.".into(),
                None,
            ));
        }
        let explicit_selection =
            preset.is_some() || explicit_entry_id.is_some() || esp_state.oneshot_used;
        let esp_ro = esp.read_only;
        let (boot_ctl_after, sel_res) = {
            let mut boot_ctl = std::mem::take(&mut self.vfs_rt.borrow_mut().boot_ctl);
            crate::boot_ctl::hydrate_boot_ctl_from_esp(
                &*esp.fs,
                &mut boot_ctl,
                security
                    .trust
                    .as_ref()
                    .map(|t| (t, security.trust_raw.as_deref())),
                now_secs(),
            )
            .await;
            let res = crate::boot_ctl::select_boot_attempt_with_fallback(
                &*esp.fs,
                &mut boot_ctl,
                &primary_bls_entry,
                &esp_state.entries,
                &security.policy(),
                explicit_selection,
                now_secs(),
            )
            .await;
            (boot_ctl, res)
        };
        let (boot_state_mirror, sec_state_mirror) = (
            boot_ctl_after.boot_state.clone(),
            boot_ctl_after.security_state.clone(),
        );
        self.vfs_rt.borrow_mut().boot_ctl = boot_ctl_after;
        crate::boot_ctl::write_esp_boot_state_mirror_best_effort(
            &esp.fs,
            esp_ro,
            &boot_state_mirror,
        )
        .await;
        crate::boot_ctl::write_esp_security_state_mirror_best_effort(
            &esp.fs,
            esp_ro,
            &sec_state_mirror,
        )
        .await;
        let (chosen_bls_entry, kernel_desc, attempt_selection) = match sel_res {
            Ok(triple) => triple,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    e.to_string(),
                    None,
                ));
            }
        };
        let chosen_oneshot_used =
            preset.is_none() && !attempt_selection.fallback_used && esp_state.oneshot_used;
        let standalone_uki_cowtree_pin = match parse_uki_cowtree_root_pin_digest(
            kernel_desc.expected_root_sha384.as_deref(),
            kernel_desc.expected_root_kind.as_deref(),
            security
                .binding
                .as_ref()
                .and_then(|b| b.root_template_sha384.as_deref()),
        ) {
            Ok(pin) => pin,
            Err(msg) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: "EACCES".into(),
                        detail: msg.clone(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    msg,
                    None,
                ));
            }
        };
        let mut effective_cmdline = match crate::linux_boot::resolve_boot_cmdline_strict(
            &chosen_bls_entry,
            Some(&kernel_desc),
            custom_cmdline,
            false,
        ) {
            Ok(cmd) => cmd,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Refused invalid or conflicting UKI command line: {e}"),
                    None,
                ));
            }
        };
        let mut parsed_bls_target =
            match abi::boot::parse_root_target_from_cmdline(&effective_cmdline) {
                Ok(t) => t,
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EINVAL".into(),
                            detail: e.clone(),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Invalid BLS boot entry command line: {e}"),
                        None,
                    ));
                }
            };
        let mut explicit_snapshot: Option<(String, String)> = None;
        if !crate::linux_boot::kernel_locks_uki_cmdline(&kernel_desc)
            && preset.is_none()
            && explicit_entry_id.is_none()
            && custom_cmdline.is_none()
            && !chosen_oneshot_used
            && chosen_bls_entry.id == abi::boot::BOOT_DEFAULT_ENTRY_ID
            && matches!(parsed_bls_target, abi::boot::RootTarget::CowfsLocal { .. })
        {
            match &profile.root {
                RootSpec::Ephemeral => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=tmpfs:ephemeral rw os.usr={} init={}",
                        chosen_bls_entry.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        crate::boot_stage::DEFAULT_STAGE2_INIT
                    );
                    parsed_bls_target = abi::boot::RootTarget::Ephemeral;
                }
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                } => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=cowfs:UUID={volume_uuid} ro os.usr={} init={}",
                        chosen_bls_entry.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        crate::boot_stage::DEFAULT_STAGE2_INIT
                    );
                    explicit_snapshot = Some((volume_uuid.clone(), snapshot.clone()));
                }
                _ => {}
            }
        }
        let mount_ddi_usr = match abi::boot::cmdline_param(&effective_cmdline, "os.usr") {
            Some(spec) => spec.trim() != "none" && !spec.trim().is_empty(),
            None => true,
        };
        if let Some(raw_init) = abi::boot::cmdline_param(&effective_cmdline, "init")
            && (!raw_init.starts_with('/')
                || raw_init.contains('\0')
                || raw_init.split('/').any(|s| s == ".."))
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "EINVAL".into(),
                    detail: format!("invalid init= parameter: {raw_init}"),
                },
                profile_vol_hint,
                Vec::new(),
                format!("Invalid init= parameter on boot cmdline: {raw_init}"),
                None,
            ));
        }
        // Phase 3 (#134) + Phase 4 (#135): Discover lex-ordered `<entry>.extra.d/` sidecars,
        // `/boot/homed-keys/*.json` pins, and `/boot/publisher-pins.json` from the same ESP, lock
        // immutable `LockedBootPolicy` + `/run/os/boot-policy.json` (`0444`), and stage verified
        // sidecars into RO `tmpfs` (zero TOCTOU!) strictly BEFORE oneshot consumption, `/sysroot`
        // mount, or any `crypttab` prompt!
        let discovered_sidecars =
            match crate::linux_boot::discover_esp_entry_sidecars_with_bytes_fs(
                &*esp.fs,
                &chosen_bls_entry.id,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("invalid ESP sidecar directory: {e:?}"),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Refusing to boot: invalid ESP .extra.d sidecar ({e:?})."),
                        None,
                    ));
                }
            };
        let esp_homed_keys_full =
            match crate::linux_boot::discover_esp_homed_signer_pins_with_bytes_fs(&*esp.fs).await {
                Ok(k) => k,
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("invalid ESP /boot/homed-keys: {e:?}"),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Refusing to boot: invalid ESP /boot/homed-keys ({e:?})."),
                        None,
                    ));
                }
            };
        let (esp_publisher_pins, esp_publisher_pins_state) =
            match crate::linux_boot::read_esp_publisher_pins_with_digest_fs(&*esp.fs).await {
                Ok(p) => p,
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("invalid ESP /boot/publisher-pins.json: {e:?}"),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Refusing to boot: invalid ESP /boot/publisher-pins.json ({e:?})."),
                        None,
                    ));
                }
            };
        let extra_sidecars: Vec<abi::boot::ExtraSidecarEntry> = discovered_sidecars
            .iter()
            .map(|s| s.entry.clone())
            .collect();
        let homed_signer_pins: Vec<abi::boot::ExtraSidecarEntry> = esp_homed_keys_full
            .iter()
            .map(|(pin, _)| pin.clone())
            .collect();
        let locked_policy = match crate::linux_boot::build_locked_boot_policy_with_pins(
            &chosen_bls_entry,
            &kernel_desc,
            extra_sidecars,
            homed_signer_pins,
            &effective_cmdline,
        )
        .and_then(|p| {
            p.with_attempt_id(attempt_selection.attempt.attempt_id)
                .map_err(|msg| Error::because(Errno::EINVAL, msg))
        }) {
            Ok(p) => p,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Invalid Stage 1 boot policy: {e}"),
                    None,
                ));
            }
        };
        let extra_fs = match crate::linux_boot::verify_and_stage_extra_sidecars(
            &locked_policy,
            &discovered_sidecars,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        )
        .await
        {
            Ok(fs) => fs,
            Err(e) => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    profile_vol_hint,
                    Vec::new(),
                    format!("Failed to stage verified ESP .extra.d sidecars: {e}"),
                    None,
                ));
            }
        };
        let lock_res = self
            .vfs_rt
            .borrow_mut()
            .boot_policy
            .lock(locked_policy.clone())
            .map(|_| ());
        if let Err(e) = lock_res {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{:?}", e.errno),
                    detail: e.to_string(),
                },
                profile_vol_hint,
                Vec::new(),
                format!("Cannot lock Stage 1 boot policy: {e}"),
                None,
            ));
        }
        attempt.policy_locked = true;
        if let Err(e) =
            crate::linux_boot::publish_locked_boot_policy_file(&vfs, &locked_policy).await
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{:?}", e.errno),
                    detail: e.to_string(),
                },
                profile_vol_hint,
                Vec::new(),
                format!("Cannot publish {}: {e}", abi::boot::BOOT_POLICY_PATH),
                None,
            ));
        }
        {
            let boot_ctl_snap = {
                let rt = self.vfs_rt.borrow();
                crate::boot_ctl::BootCtlState {
                    boot_state: rt.boot_ctl.boot_state.clone(),
                    security_state: rt.boot_ctl.security_state.clone(),
                    boot_state_dirty: false,
                    security_state_dirty: false,
                    soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                    factory_reset_pending: rt.boot_ctl.factory_reset_pending,
                    soft_reboot_plan: None,
                    pending_soft_reboot_event: None,
                    last_auto_fallback: None,
                    committed_trust_raw: None,
                    #[cfg(test)]
                    test_remote_reset_transport: None,
                }
            };
            let _ = crate::boot_ctl::publish_boot_ctl_runtime_files(&vfs, &boot_ctl_snap).await;
        }
        // Stage 1 `rd.luks.name=<UUID|PARTUUID>=<mapper>` unlock strictly AFTER `LockedBootPolicy`
        // is published to `/run/os/boot-policy.json` (browser parity with native Stage 1).
        if !abi::boot::parse_rd_luks_from_cmdline(&locked_policy.effective_cmdline).is_empty() {
            let (vblk, dm_reg) = {
                let rt = self.vfs_rt.borrow();
                (Rc::clone(&rt.vblk), std::sync::Arc::clone(&rt.dm_reg))
            };
            match crate::linux_boot::unlock_stage1_rd_luks_with_prompter(
                &vfs,
                &vblk,
                &dm_reg,
                Some(&*esp.fs),
                &locked_policy,
                crate::linux_boot::browser_crypttab_prompter,
            )
            .await
            {
                Ok(names) => attempt.crypt_mappers.extend(names),
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{:?}", e.errno),
                            detail: e.to_string(),
                        },
                        profile_vol_hint,
                        Vec::new(),
                        format!("Stage 1 rd.luks unlock failed: {e}"),
                        None,
                    ));
                }
            }
        }
        // Fail closed on read-only ESP oneshot consumption (`BOOT-R3-P1-03`).
        if chosen_oneshot_used
            && let Err(e) = crate::linux_boot::consume_esp_oneshot(&esp.fs, &esp_state).await
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{e:?}"),
                    detail: format!("cannot consume {}: {e:?}", abi::boot::BOOT_ONESHOT_PATH),
                },
                profile_vol_hint,
                Vec::new(),
                format!(
                    "Refusing to boot: cannot consume {} on read-only ESP ({e:?}).",
                    abi::boot::BOOT_ONESHOT_PATH
                ),
                None,
            ));
        }

        let (target_subvol, target_ro, resolved_root) = if let Some((volume_uuid, snapshot)) =
            explicit_snapshot
        {
            (
                "@".to_string(),
                true,
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                },
            )
        } else {
            match parsed_bls_target {
                abi::boot::RootTarget::Ephemeral => ("@".to_string(), false, RootSpec::Ephemeral),
                abi::boot::RootTarget::CowfsLocal {
                    volume_uuid,
                    subvol,
                    read_only,
                } => {
                    let (profile_vol, profile_writer_mode) = match &profile.root {
                        RootSpec::CowFs {
                            volume_uuid,
                            writer_mode,
                        } => (volume_uuid.clone(), *writer_mode),
                        _ => (None, BootWriterMode::ForkOnBusy),
                    };
                    let cmdline_excl = abi::boot::cmdline_param(&effective_cmdline, "rootflags")
                        .is_some_and(|rf| rf.split(',').map(str::trim).any(|o| o == "excl"));
                    let writer_mode = if cmdline_excl {
                        BootWriterMode::Exclusive
                    } else {
                        profile_writer_mode
                    };
                    (
                        subvol,
                        read_only,
                        RootSpec::CowFs {
                            volume_uuid: volume_uuid.or(profile_vol),
                            writer_mode,
                        },
                    )
                }
                abi::boot::RootTarget::CloudFs { .. }
                | abi::boot::RootTarget::Oci { .. }
                | abi::boot::RootTarget::RemoteCowfs { .. } => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EOPNOTSUPP".into(),
                            detail: "Standalone boot requires local root".into(),
                        },
                        None,
                        Vec::new(),
                        "Standalone offline boot requires a local CowFs, Snapshot, or Ephemeral root."
                            .into(),
                        None,
                    ));
                }
            }
        };

        let root_fs: Rc<dyn Filesystem>;
        let mut root_fstype = FsType::Cowfs;
        let root_rdonly;
        let root_source: String;
        let info: MountedRootInfo;
        let mut banners: Vec<String> = Vec::new();
        let mut fsck_report: Option<cowfs::FsckReport> = None;

        match resolved_root {
            RootSpec::CloudOptIn { .. } => {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: "EOPNOTSUPP".into(),
                        detail: "Standalone boot requires local root".into(),
                    },
                    None,
                    Vec::new(),
                    "Standalone offline boot requires a local CowFs, Snapshot, or Ephemeral root."
                        .into(),
                    None,
                ));
            }
            RootSpec::Ephemeral => {
                // R4-H16 (#134): Match desktop boot fail-closed check when a signed UKI pins
                // `os.cowfs.root.sha384`.
                if let Err(err) = check_ephemeral_root_against_uki_pin(standalone_uki_cowtree_pin) {
                    let msg = err.to_string();
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EACCES".into(),
                            detail: msg.clone(),
                        },
                        None,
                        Vec::new(),
                        msg,
                        fsck_report,
                    ));
                }
                let eph = Rc::new(MemFs::new(
                    FsId("tmpfs:ephemeral-root".to_string()),
                    4,
                    0,
                    0,
                    0o755,
                    Box::new(|| {
                        let ts = now_timespec();
                        (ts.sec, ts.nsec)
                    }),
                ));
                if let Err(e) = populate_ephemeral_memfs(&eph, Some(&root_template)).await {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("failed to populate ephemeral root: {e:?}"),
                        },
                        None,
                        Vec::new(),
                        format!("Failed to populate ephemeral root ({e:?})."),
                        None,
                    ));
                }
                root_fs = eph as Rc<dyn Filesystem>;
                root_fstype = FsType::TmpFs;
                root_rdonly = true;
                root_source = "tmpfs:ephemeral".into();
                info = MountedRootInfo {
                    fstype: "tmpfs".into(),
                    volume_uuid: "ephemeral".into(),
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: true,
                    first_boot_seeded: true,
                    writer_mode: BootWriterMode::ForkOnBusy,
                    mounted_at: now_secs(),
                };
            }
            RootSpec::Snapshot {
                volume_uuid,
                snapshot,
            } => {
                match js_store.format_version().await {
                    Ok(Some(ver)) if ver != COWFS_FORMAT_VERSION => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IncompatibleFormat {
                                found_version: Some(ver),
                                expected_version: COWFS_FORMAT_VERSION,
                            },
                            Some(volume_uuid),
                            Vec::new(),
                            format!(
                                "Refusing to mount incompatible os-cowfs format version {ver} (expected {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                            ),
                            None,
                        ));
                    }
                    Ok(_) => {}
                    Err(Errno::EPROTONOSUPPORT) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IncompatibleFormat {
                                found_version: None,
                                expected_version: COWFS_FORMAT_VERSION,
                            },
                            Some(volume_uuid),
                            Vec::new(),
                            "Incompatible os-cowfs format version (EPROTONOSUPPORT).".into(),
                            None,
                        ));
                    }
                    Err(e) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("format version probe failed: {e:?}"),
                            },
                            Some(volume_uuid),
                            Vec::new(),
                            format!("Failed to probe format version ({e:?})."),
                            None,
                        ));
                    }
                }
                let vol_id = VolumeId(volume_uuid.clone());
                let snap_rec = match js_store.get_snapshot(&vol_id, &snapshot).await {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("snapshot {snapshot:?} unavailable: {e:?}"),
                            },
                            Some(volume_uuid),
                            Vec::new(),
                            format!("Snapshot {snapshot:?} unavailable ({e:?})."),
                            None,
                        ));
                    }
                };
                let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
                let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                    .with_arena(ArenaConfig::fixed_32mib());
                let snap_fs = match CowFs::open(
                    Rc::clone(&js_store),
                    Rc::clone(&js_store),
                    vol_id.clone(),
                    cowfs::CowFsOpenMode::Snapshot(snapshot.clone()),
                    cfg,
                )
                .await
                {
                    Ok(fs) => Rc::new(fs),
                    Err(e) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::CorruptVolume {
                                detail: format!("snapshot open failed: {e:?}"),
                                snapshots: vec![snapshot.clone()],
                            },
                            Some(volume_uuid),
                            vec![snapshot],
                            format!("Snapshot failed verification/open ({e:?})."),
                            None,
                        ));
                    }
                };
                if let Err(e) = verify_opened_cowfs_head_pin(
                    &snap_fs.current_head().root,
                    standalone_uki_cowtree_pin,
                ) {
                    let _ = snap_fs.close_clean().await;
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EACCES".into(),
                            detail: e.to_string(),
                        },
                        Some(volume_uuid),
                        vec![snapshot],
                        e.to_string(),
                        None,
                    ));
                }
                // R2-B4: NEVER authorize `AmutableLegacyEtcResetRequired` when booting a snapshot!
                if let Err(layout_err) =
                    crate::cowfs_bridge::verify_amutable_root_layout(&snap_fs).await
                {
                    let _ = snap_fs.close_clean().await;
                    let (errno_str, detail, msg) = match layout_err {
                        crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(
                            found_layout,
                        ) => {
                            let detail = format!(
                                "Snapshot '{snapshot}' of volume '{volume_uuid}' is incompatible with '{}' layout (found {:?}); live parent root volume preserved.",
                                abi::volume::AMUTABLE_LAYOUT_V1,
                                found_layout
                            );
                            ("EINVAL".into(), detail.clone(), detail)
                        }
                        crate::cowfs_bridge::AmutableRootLayoutError::IoError { errno, detail } => {
                            let msg = format!("Failed to verify snapshot layout: {detail}");
                            (format!("{errno:?}"), detail, msg)
                        }
                    };
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: errno_str,
                            detail,
                        },
                        Some(volume_uuid),
                        vec![snapshot],
                        msg,
                        None,
                    ));
                }
                {
                    let (vblk, dev_fs, cowfs_ctx) = {
                        let rt = self.vfs_rt.borrow();
                        (
                            Rc::clone(&rt.vblk),
                            Rc::clone(&rt.dev_fs),
                            Rc::clone(&rt.cowfs_ctx),
                        )
                    };
                    cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
                    let _ = vblk.detach("vd0");
                    let _ = vblk.attach_named(
                        "vd0",
                        Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&snap_fs))),
                    );
                    let _ = vblk.register_node(&dev_fs, "vd0", 0o660);
                    if vblk.get("vd1").is_none() {
                        let _ = vblk.attach_named(
                            "vd1",
                            Rc::new(CowFsVolumeDevice::unmounted(
                                VolumeId("scratch-vd1".to_string()),
                                Rc::clone(&js_store),
                                Rc::clone(&js_store),
                                abi::contract::WriterModel::Local,
                                abi::contract::Durability::TreeCommit,
                                Rc::new(now_timespec),
                            )),
                        );
                        let _ = vblk.register_node(&dev_fs, "vd1", 0o660);
                    }
                }
                root_fs = Rc::clone(&snap_fs) as Rc<dyn Filesystem>;
                attempt.root = Some(snap_fs);
                root_fstype = FsType::Cowfs;
                root_rdonly = true;
                root_source = format!("snapshot:{volume_uuid}@{snapshot}");
                info = MountedRootInfo {
                    fstype: "cowfs-snapshot".into(),
                    volume_uuid: format!("{volume_uuid}@{snapshot}"),
                    forked_from: None,
                    base_epoch: snap_rec.epoch,
                    ephemeral_if_unmodified: false,
                    first_boot_seeded: false,
                    writer_mode: BootWriterMode::Exclusive,
                    mounted_at: now_secs(),
                };
            }
            RootSpec::CowFs { volume_uuid, .. }
                if !abi::boot::parse_rd_luks_from_cmdline(&locked_policy.effective_cmdline)
                    .is_empty() =>
            {
                let prepared = attempt
                    .prepare_dm_root(
                        self,
                        &locked_policy,
                        volume_uuid.as_deref(),
                        standalone_uki_cowtree_pin,
                    )
                    .await;
                match prepared {
                    Ok((fs, source, mounted, report)) => {
                        root_fs = fs;
                        root_source = source;
                        root_rdonly = true;
                        info = mounted;
                        fsck_report = report;
                        profile.pending_provision = false;
                    }
                    Err(e) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IoError {
                                errno: format!("{:?}", e.errno),
                                detail: e.to_string(),
                            },
                            volume_uuid,
                            Vec::new(),
                            format!("Encrypted root acquisition failed: {e}"),
                            None,
                        ));
                    }
                }
            }
            RootSpec::CowFs {
                volume_uuid,
                writer_mode,
            } => {
                let _ = target_ro;
                let open_backing_ro = locked_policy.volatile_mode;
                let base_cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                    .with_arena(ArenaConfig::fixed_32mib())
                    .with_subvol(&target_subvol);
                let (cfg, dirty_binder) = if open_backing_ro {
                    (base_cfg, None)
                } else {
                    let (c, b) = bind_dirty_flush_timer::<JsCowfsStore, JsCowfsStore>(base_cfg);
                    (c, Some(b))
                };
                let opened = match open_for_boot_stores_detailed_pinned(
                    Rc::clone(&js_store),
                    Rc::clone(&js_store),
                    volume_uuid.clone(),
                    writer_mode.to_cowtree_mode(),
                    open_backing_ro,
                    profile.pending_provision,
                    Some(&root_template),
                    Some(&VerifiedAssetBlobStore),
                    cfg,
                    standalone_uki_cowtree_pin,
                    crate::boot_stage::make_uuid,
                )
                .await
                {
                    Ok(res) => res,
                    Err(BootOpenError::HeadPinMismatch {
                        volume,
                        expected,
                        actual,
                    }) => {
                        let msg = format!(
                            "Signed UKI os.cowfs.root.sha384 head pin mismatch (expected {}, got {})",
                            expected.to_hex(),
                            actual.to_hex(),
                        );
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IoError {
                                errno: "EACCES".into(),
                                detail: msg.clone(),
                            },
                            Some(volume),
                            Vec::new(),
                            msg,
                            fsck_report,
                        ));
                    }
                    Err(BootOpenError::Corrupt { volume, report }) => {
                        let report_bytes =
                            serde_json::to_vec_pretty(&report).unwrap_or_else(|_| b"{}".to_vec());
                        let _ =
                            write_file_vfs(&vfs, COWFSCK_REPORT_PATH, &report_bytes, 0o444).await;
                        let detail = if report.errors.is_empty() {
                            "cowfsck reported volume corruption".into()
                        } else {
                            report.errors.join("; ")
                        };
                        let snap_vol = volume_uuid.clone().unwrap_or_else(|| volume.clone());
                        let snaps: Vec<String> = js_store
                            .list_snapshots(&VolumeId(snap_vol.clone()))
                            .await
                            .unwrap_or_default()
                            .into_iter()
                            .map(|s| s.name)
                            .collect();
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::CorruptVolume {
                                detail: detail.clone(),
                                snapshots: snaps.clone(),
                            },
                            Some(snap_vol),
                            snaps,
                            format!(
                                "Stage 1 cowfsck detected corruption on volume {volume}: {detail}"
                            ),
                            Some(*report),
                        ));
                    }
                    Err(BootOpenError::Errno(Errno::EPROTONOSUPPORT)) => {
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IncompatibleFormat {
                                found_version: None,
                                expected_version: COWFS_FORMAT_VERSION,
                            },
                            volume_uuid,
                            Vec::new(),
                            "Incompatible os-cowfs format version (EPROTONOSUPPORT).".into(),
                            fsck_report,
                        ));
                    }
                    Err(BootOpenError::Errno(Errno::EBUSY)) => {
                        let busy = volume_uuid.clone().unwrap_or_default();
                        let snaps: Vec<String> = js_store
                            .list_snapshots(&VolumeId(busy.clone()))
                            .await
                            .unwrap_or_default()
                            .into_iter()
                            .map(|s| s.name)
                            .collect();
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::VolumeBusy {
                                volume_uuid: busy.clone(),
                            },
                            volume_uuid,
                            snaps,
                            format!(
                                "Volume {busy} is locked exclusively by another tab (EBUSY). Choose 'Fork & Boot' to open on an isolated copy-on-write fork."
                            ),
                            fsck_report,
                        ));
                    }
                    Err(BootOpenError::Errno(e)) => {
                        if let Some(ref existing_uuid) = volume_uuid {
                            let vol_id = VolumeId(existing_uuid.clone());
                            let snaps: Vec<String> = js_store
                                .list_snapshots(&vol_id)
                                .await
                                .unwrap_or_default()
                                .into_iter()
                                .map(|s| s.name)
                                .collect();
                            match cowfsck_volume_stores(&*js_store, &*js_store, &vol_id).await {
                                Ok(report) => {
                                    let report_bytes = serde_json::to_vec_pretty(&report)
                                        .unwrap_or_else(|_| b"{}".to_vec());
                                    let _ = write_file_vfs(
                                        &vfs,
                                        COWFSCK_REPORT_PATH,
                                        &report_bytes,
                                        0o444,
                                    )
                                    .await;
                                    let detail = if report.errors.is_empty() {
                                        format!("os-cowfs open failed: {e:?}")
                                    } else {
                                        report.errors.join("; ")
                                    };
                                    return Ok(enter_recovery(
                                        &profile,
                                        RecoveryReason::CorruptVolume {
                                            detail: detail.clone(),
                                            snapshots: snaps.clone(),
                                        },
                                        Some(existing_uuid.clone()),
                                        snaps,
                                        format!(
                                            "Stage 1 cowfsck detected corruption on volume {existing_uuid}: {detail}"
                                        ),
                                        Some(report),
                                    ));
                                }
                                Err(Errno::EPROTONOSUPPORT) => {
                                    return Ok(enter_recovery(
                                        &profile,
                                        RecoveryReason::IncompatibleFormat {
                                            found_version: None,
                                            expected_version: COWFS_FORMAT_VERSION,
                                        },
                                        Some(existing_uuid.clone()),
                                        Vec::new(),
                                        "Incompatible os-cowfs format version (EPROTONOSUPPORT)."
                                            .into(),
                                        None,
                                    ));
                                }
                                Err(_) => {
                                    return Ok(enter_recovery(
                                        &profile,
                                        RecoveryReason::CorruptVolume {
                                            detail: format!("os-cowfs open failed: {e:?}"),
                                            snapshots: snaps.clone(),
                                        },
                                        Some(existing_uuid.clone()),
                                        snaps,
                                        format!(
                                            "Stage 1 cowfsck failed on volume {existing_uuid} ({e:?})."
                                        ),
                                        None,
                                    ));
                                }
                            }
                        }
                        return Ok(enter_recovery(
                            &profile,
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("os-cowfs open failed: {e:?}"),
                            },
                            volume_uuid,
                            Vec::new(),
                            format!("Failed to open os-cowfs root volume ({e:?})."),
                            fsck_report,
                        ));
                    }
                };
                if let Some(ref rep) = opened.fsck_report {
                    let report_bytes =
                        serde_json::to_vec_pretty(rep).unwrap_or_else(|_| b"{}".to_vec());
                    let _ = write_file_vfs(&vfs, COWFSCK_REPORT_PATH, &report_bytes, 0o444).await;
                }
                if opened.fsck_report.is_some() {
                    fsck_report = opened.fsck_report;
                }
                let head_to_verify = if opened.newly_created {
                    opened.fs.current_head().root
                } else {
                    opened.initial_head_root
                };
                if let Err(e) =
                    verify_opened_cowfs_head_pin(&head_to_verify, standalone_uki_cowtree_pin)
                {
                    let _ = opened.fs.close_clean().await;
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: "EACCES".into(),
                            detail: e.to_string(),
                        },
                        Some(opened.volume_uuid),
                        Vec::new(),
                        e.to_string(),
                        fsck_report,
                    ));
                }
                // Phase 4 (#135) Greenfield cutover: reject existing legacy mutable `/etc` roots,
                // while keeping transient I/O errors strictly as `RecoveryReason::IoError` (`R2-B4`).
                if !opened.newly_created
                    && let Err(layout_err) =
                        crate::cowfs_bridge::verify_amutable_root_layout(&opened.fs).await
                {
                    let vol_id = opened.volume_uuid.clone();
                    let _ = opened.fs.close_clean().await;
                    return match layout_err {
                        crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(
                            found_layout,
                        ) => {
                            let snaps: Vec<String> = js_store
                                .list_snapshots(&VolumeId(vol_id.clone()))
                                .await
                                .unwrap_or_default()
                                .into_iter()
                                .map(|s| s.name)
                                .collect();
                            let msg = crate::cowfs_bridge::format_legacy_etc_message(
                                &vol_id,
                                found_layout.as_deref(),
                            );
                            Ok(enter_recovery(
                                &profile,
                                RecoveryReason::AmutableLegacyEtcResetRequired {
                                    found_layout,
                                    expected_layout: abi::volume::AMUTABLE_LAYOUT_V1.to_string(),
                                },
                                Some(vol_id),
                                snaps,
                                msg,
                                fsck_report,
                            ))
                        }
                        crate::cowfs_bridge::AmutableRootLayoutError::IoError { errno, detail } => {
                            Ok(enter_recovery(
                                &profile,
                                RecoveryReason::IoError {
                                    errno: format!("{errno:?}"),
                                    detail: detail.clone(),
                                },
                                Some(vol_id),
                                Vec::new(),
                                format!("Failed to verify os-cowfs root layout: {detail}"),
                                fsck_report,
                            ))
                        }
                    };
                }
                if !open_backing_ro {
                    attempt.root_dirty = dirty_binder.map(|b| b.attach(&opened.fs));
                }
                root_rdonly = true;
                profile.pending_provision = false;
                persist_provisioned_cowfs_profile_root(
                    &mut profile,
                    &opened.volume_uuid,
                    writer_mode,
                    opened.first_boot_seeded,
                    false,
                );
                if let Some(ref parent) = opened.forked_from {
                    banners.push(format!(
                        "ForkOnBusy: booted on O(1) copy-on-write fork {} (parent {}); unmodified forks are pruned automatically on clean exit.",
                        opened.volume_uuid, parent
                    ));
                }
                {
                    let (vblk, dev_fs, cowfs_ctx) = {
                        let rt = self.vfs_rt.borrow();
                        (
                            Rc::clone(&rt.vblk),
                            Rc::clone(&rt.dev_fs),
                            Rc::clone(&rt.cowfs_ctx),
                        )
                    };
                    {
                        let mut ctx = cowfs_ctx.borrow_mut();
                        ctx.store = Some(Rc::clone(&js_store));
                        ctx.active_volumes
                            .insert(opened.volume_uuid.clone(), Rc::clone(&opened.fs));
                    }
                    let _ = vblk.detach("vd0");
                    let _ = vblk.attach_named(
                        "vd0",
                        Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&opened.fs))),
                    );
                    let _ = vblk.register_node(&dev_fs, "vd0", 0o660);
                    if vblk.get("vd1").is_none() {
                        let _ = vblk.attach_named(
                            "vd1",
                            Rc::new(CowFsVolumeDevice::unmounted(
                                VolumeId("scratch-vd1".to_string()),
                                Rc::clone(&js_store),
                                Rc::clone(&js_store),
                                abi::contract::WriterModel::Local,
                                abi::contract::Durability::TreeCommit,
                                Rc::new(now_timespec),
                            )),
                        );
                        let _ = vblk.register_node(&dev_fs, "vd1", 0o660);
                    }
                }
                root_source = format!("cowfs:{}", opened.volume_uuid);
                root_fs = Rc::clone(&opened.fs) as Rc<dyn Filesystem>;
                info = MountedRootInfo {
                    fstype: "cowfs".into(),
                    volume_uuid: opened.volume_uuid.clone(),
                    forked_from: opened.forked_from.clone(),
                    base_epoch: opened.base_epoch,
                    ephemeral_if_unmodified: opened.ephemeral_if_unmodified,
                    first_boot_seeded: opened.first_boot_seeded,
                    writer_mode,
                    mounted_at: now_secs(),
                };
                attempt.root = Some(opened.fs);
            }
        }

        let profile_bytes = serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;
        let info_bytes = serde_json::to_vec_pretty(&info).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, MOUNTED_ROOT_INFO_PATH, &info_bytes, 0o444).await;

        // Mount prepared root strictly RO (`MS_RDONLY | MS_NODEV`) at `/sysroot`, stage RO
        // `/.extra` & dual-verified early `confext` `/sysroot/etc` BEFORE DPS & `crypttab`,
        // mount DPS / persistent RW `/var`, `/home`, `/root` (or volatile `tmpfs`), independent
        // ESP `/sysroot/boot`, Stage 2 `/usr`, fresh `/tmp`.
        ensure_dir_vfs(&vfs, "/sysroot", 0o755)
            .await
            .map_err(|e| fail(Error::from(e)))?;
        let root_handle_for_ext = root_fs.root();
        let mut root_backing = MountBacking::new(Rc::clone(&root_fs), root_fstype);
        if let Some(ref cowfs) = attempt.root {
            root_backing = root_backing
                .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(cowfs))));
        }
        if let Some(ref root) = attempt.dm_root {
            root_backing = root_backing.with_volume_device(Rc::new(
                CowFsVolumeDevice::from_mounted(Rc::clone(&root.fs)),
            ));
        }
        if root_rdonly {
            root_backing = root_backing.with_ceilings(true, false);
        }
        let standalone_sysroot_id = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                Rc::new(root_backing),
                None,
                &root_source,
                "/sysroot",
                MountFlags {
                    rdonly: root_rdonly,
                    nodev: root_rdonly,
                    ..MountFlags::default()
                },
                if root_rdonly {
                    mount_flags::MS_RDONLY | mount_flags::MS_NODEV
                } else {
                    0
                },
                None,
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
        attempt.record_sysroot(standalone_sysroot_id);

        let preserve_unmodified = root_rdonly || info.ephemeral_if_unmodified;

        // Phase 4 (#135): Mount RO `/sysroot/.extra` and dual-verified early `confext`
        // `/sysroot/etc` `OverlayFs` (`[early_confexts..., base_etc]`, ephemeral `tmpfs` upper
        // strictly when `volatile_mode == true`) BEFORE DPS discovery, `passwd_check`, & `crypttab`!
        if let Err(e) = self
            .mount_amutable_sysroot_etc_and_extra_for_attempt(
                &vfs,
                Rc::clone(&root_fs),
                root_handle_for_ext.clone(),
                &extra_fs,
                &locked_policy,
                security.trust.clone(),
                &esp_publisher_pins,
                esp_publisher_pins_state,
                &esp_homed_keys_full,
                attempt,
            )
            .await
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: format!("{:?}", e.errno),
                    detail: e.to_string(),
                },
                Some(info.volume_uuid),
                Vec::new(),
                format!("Failed to stage Phase 4 /sysroot/etc & /.extra: {e}"),
                fsck_report,
            ));
        }

        let is_snapshot_root = info.fstype == "cowfs-snapshot";
        let root_cowfs_opt = attempt.root.clone();
        let dps_usr_fs = match self
            .mount_amutable_local_state_and_dps(
                &vfs,
                &js_store,
                root_cowfs_opt.as_ref(),
                is_snapshot_root,
                &root_source,
                &info.volume_uuid,
                info.writer_mode,
                locked_policy.volatile_mode,
                mount_ddi_usr,
                attempt,
            )
            .await
        {
            Ok(u) => u,
            Err(e) => {
                let detail = e.to_string();
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: detail.clone(),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    format!("Refusing to boot: {detail}"),
                    fsck_report,
                ));
            }
        };

        for (sub, mode) in [
            ("/sysroot/proc", 0o555),
            ("/sysroot/dev", 0o755),
            ("/sysroot/run", 0o755),
            ("/sysroot/usr", 0o755),
            ("/sysroot/tmp", 0o1777),
        ] {
            let check_res = if preserve_unmodified {
                vfs.statat(INIT, StartAnchor::Root, sub, false)
                    .await
                    .and_then(|st| {
                        if st.kind() == S_IFDIR {
                            Ok(())
                        } else {
                            Err(Errno::ENOTDIR)
                        }
                    })
            } else {
                ensure_dir_vfs(&vfs, sub, mode).await
            };
            if let Err(e) = check_res {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("invalid sysroot mountpoint {sub}: {e:?}"),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    format!("Refusing to boot: {sub} is not a directory ({e:?})."),
                    fsck_report,
                ));
            }
        }

        // Mount independent ESP (`os-esp-boot-v1`) onto `/sysroot/boot` (`BOOT-R3-P1-03`, `H4`).
        // Keep `/boot` writable on non-snapshot, non-volatile boots when ESP lock is RW; enforce
        // strictly RO under `systemd.volatile=yes`!
        let esp_mount_ro = is_snapshot_root
            || locked_policy.volatile_mode
            || attempt.esp.as_ref().is_some_and(|e| e.read_only);
        {
            let esp_ref = attempt.esp.as_ref().expect("opened independent ESP");
            let boot_dir_res = if !preserve_unmodified {
                ensure_dir_vfs(&vfs, "/sysroot/boot", 0o755).await
            } else {
                vfs.statat(INIT, StartAnchor::Root, "/sysroot/boot", false)
                    .await
                    .and_then(|st| {
                        if st.kind() == S_IFDIR {
                            Ok(())
                        } else {
                            Err(Errno::ENOTDIR)
                        }
                    })
            };
            if let Err(e) = boot_dir_res {
                return Ok(enter_recovery(
                    &profile,
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("invalid /sysroot/boot mountpoint: {e:?}"),
                    },
                    Some(info.volume_uuid),
                    Vec::new(),
                    format!("Cannot mount independent ESP at /sysroot/boot ({e:?})."),
                    fsck_report,
                ));
            }
            let mut esp_backing =
                MountBacking::new(Rc::clone(&esp_ref.fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                        &esp_ref.fs,
                    ))));
            if esp_mount_ro {
                esp_backing = esp_backing.with_ceilings(true, false);
            }
            match vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::new(esp_backing),
                    None,
                    &format!("cowfs:{}", abi::boot::ESP_VOLUME_ID),
                    "/sysroot/boot",
                    MountFlags {
                        rdonly: esp_mount_ro,
                        ..MountFlags::default()
                    },
                    if esp_mount_ro {
                        mount_flags::MS_RDONLY
                    } else {
                        0
                    },
                    None,
                )
                .await
            {
                Ok(id) => attempt.record_mount(id),
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot/boot failed: {e:?}"),
                        },
                        Some(info.volume_uuid),
                        Vec::new(),
                        format!("Cannot mount independent ESP at /sysroot/boot ({e:?})."),
                        fsck_report,
                    ));
                }
            }
        }

        // H10 (#134): Check `/sysroot<init_path>` strictly BEFORE composing/overlaying the
        // packaged `/usr` DDI so default `os.usr` never masks an imported native ELF (`\x7fELF`)
        // or non-Wasm `/usr/bin/init` (`ENOEXEC`), matching desktop Stage 1 boot.
        let standalone_init_path = abi::boot::parse_init_from_cmdline(&effective_cmdline);
        if let Err(init_err) =
            validate_stage2_init_in_sysroot_detailed(&vfs, &standalone_init_path).await
            && init_err.errno == Errno::ENOEXEC
        {
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::IoError {
                    errno: "ENOEXEC".into(),
                    detail: format!(
                        "errno=ENOEXEC, init={standalone_init_path}, reason={}",
                        init_err.message
                    ),
                },
                Some(info.volume_uuid),
                Vec::new(),
                format!(
                    "Root filesystem is not bootable (ENOEXEC): {}.",
                    init_err.message
                ),
                fsck_report,
            ));
        }

        // Compose Stage 2 `/usr` strictly from verified Release v2 `base` + `extensions`
        // unless the BLS cmdline specified `os.usr=none` (in which case mount DPS `usr` or native `/usr`).
        if mount_ddi_usr {
            let stage2_usr_entries =
                crate::release_v2::compose_system_image_entries(&base, &extensions)
                    .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?;
            let stage2_usr_fs = ImageFs::new(
                FsId("image:stage2-usr".to_string()),
                true,
                now,
                stage2_usr_entries,
                VerifiedAssetBlobStore,
            )
            .map_err(|e| fail(Error::from(e)))?;
            let usr_subroot = stage2_usr_fs
                .handle_at("/usr")
                .map(|h| (h, "/usr".to_string()))
                .ok_or_else(|| fail(Error::from(Errno::ENOENT)))?;
            self.mount_stage2_usr_with_ext_base(
                &vfs,
                Rc::new(stage2_usr_fs) as Rc<dyn Filesystem>,
                Some(usr_subroot),
                "usr",
                FsType::Image,
                locked_policy.volatile_mode,
                attempt,
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
        } else if let Some(dps_usr) = dps_usr_fs {
            self.mount_stage2_usr_with_ext_base(
                &vfs,
                dps_usr as Rc<dyn Filesystem>,
                None,
                "dps-usr",
                FsType::Cowfs,
                locked_policy.volatile_mode,
                attempt,
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
        } else if let Some(base_usr) = crate::ext_bridge::lookup_base_dir_layer_at(
            Rc::clone(&root_fs),
            &root_handle_for_ext,
            "usr",
        )
        .await
        .map_err(|e| fail(Error::from(e)))?
        {
            let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
            ext_state
                .borrow_mut()
                .set_base_layer("/usr", base_usr.clone());
            if locked_policy.volatile_mode
                && let Ok(u) = crate::ext_bridge::make_ephemeral_volatile_upper(
                    "usr",
                    Box::new(|| {
                        let ts = now_timespec();
                        (ts.sec, ts.nsec)
                    }),
                )
                .await
            {
                ext_state
                    .borrow_mut()
                    .volatile_uppers
                    .insert("/usr".to_string(), u.clone());
                if let Ok((ov_backing, ov_flags, ov_locked)) =
                    crate::ext_bridge::build_hierarchy_overlay("/usr", vec![base_usr], Some(u))
                    && let Ok(id) = vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            Rc::clone(&ov_backing),
                            None,
                            "overlay",
                            "/sysroot/usr",
                            ov_flags,
                            ov_locked,
                            None,
                        )
                        .await
                {
                    attempt.record_mount(id);
                    ext_state
                        .borrow_mut()
                        .record_overlay_mount("/usr", id, ov_backing);
                }
            }
        }

        // Fresh `tmpfs` (`01777`, `nosuid,nodev`) at `/sysroot/tmp`.
        let tmp_fs = Rc::new(MemFs::new(
            FsId("tmpfs:stage2-tmp".to_string()),
            3,
            0,
            0,
            0o1777,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        ));
        let tmp_root = tmp_fs.root();
        let _ = tmp_fs
            .setattr(
                &root_cred,
                &tmp_root,
                &SetAttr {
                    mode: Some(0o1777),
                    ..SetAttr::default()
                },
            )
            .await;
        let tmp_backing = Rc::new(MountBacking::new(tmp_fs, FsType::TmpFs));
        let tmp_id = vfs
            .mount_on_namespace(
                &sys_ns,
                &root_cred,
                tmp_backing,
                None,
                "tmpfs",
                "/sysroot/tmp",
                MountFlags {
                    nosuid: true,
                    nodev: true,
                    ..MountFlags::default()
                },
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                None,
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
        attempt.record_mount(tmp_id);

        // Mount writable `tmpfs` (`0755 root:root`, `nosuid,nodev`) at `/sysroot/mnt` (`#1338` #2).
        if vfs
            .statat(INIT, StartAnchor::Root, "/sysroot/mnt", false)
            .await
            .is_ok_and(|st| st.kind() == S_IFDIR)
        {
            let mnt_id = crate::linux_boot::mount_writable_mnt_tmpfs(
                &vfs,
                "/sysroot/mnt",
                "stage2-mnt",
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            )
            .await
            .map_err(|e| fail(Error::from(e)))?;
            attempt.record_mount(mnt_id);
        }

        // Validate `/sysroot/etc/passwd` + `default_user` BEFORE launching `/init` -> `switch_root`
        // (Codex Finding #24: never synthesize hardcoded UID 1000 `wheel`!).
        let passwd_check: Result<(), String> = async {
            let p_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    "/sysroot/etc/passwd",
                    abi::O_RDONLY,
                    0,
                )
                .await
                .map_err(|e| format!("failed to open /sysroot/etc/passwd: {}", e.text()))?;
            let mut p_buf = Vec::new();
            let mut off = 0u64;
            let mut chunk = vec![0u8; 16384];
            loop {
                let n = vfs
                    .pread(INIT, p_fd, &mut chunk, off)
                    .await
                    .map_err(|e| format!("failed to read /sysroot/etc/passwd: {}", e.text()))?;
                if n == 0 {
                    break;
                }
                p_buf.extend_from_slice(&chunk[..n]);
                off += n as u64;
            }
            let _ = vfs.close(INIT, p_fd).await;
            let text = std::str::from_utf8(&p_buf)
                .map_err(|_| "/etc/passwd is not valid UTF-8".to_string())?;
            let entries = kernel::accounts::parse_passwd(text)
                .map_err(|e| format!("invalid /etc/passwd: {e}"))?;
            if !entries.iter().any(|e| e.name == profile.default_user) {
                return Err(format!(
                    "configured default_user {:?} not found in /etc/passwd",
                    profile.default_user
                ));
            }
            Ok(())
        }
        .await;
        if let Err(detail) = passwd_check {
            self.apply_account_update(LocalAccount::signed_out_nobody());
            return Ok(enter_recovery(
                &profile,
                RecoveryReason::AccountResolutionFailed {
                    default_user: profile.default_user.clone(),
                    detail: detail.clone(),
                },
                Some(info.volume_uuid),
                Vec::new(),
                format!("Refusing to auto-login synthetic user: {detail}"),
                fsck_report,
            ));
        }

        // Phase 4 (#135): NEVER run `seed_local_tables` against sealed RO `/sysroot/etc`!
        // Publish the resolved ESP BLS entry to `/run/os/boot-entry.json` and `/proc/cmdline`,
        // and auto-unlock keyfile-backed `/etc/crypttab` volumes BEFORE launching `/init` -> `switch_root`.
        let dm_reg = self.vfs_rt.borrow().dm_reg.clone();
        let active_boot_entry =
            match crate::linux_boot::publish_active_boot_entry_tracked_with_policy(
                &vfs,
                &dm_reg,
                "/sysroot",
                &chosen_bls_entry,
                &effective_cmdline,
                chosen_oneshot_used,
                &version,
                kernel_desc,
                &locked_policy,
            )
            .await
            {
                Ok((mut active, unlocked_mappers)) => {
                    let release_seq = attempt_selection
                        .attempt
                        .release_seq
                        .or(active.release_seq);
                    if attempt_selection.fallback_used || release_seq != active.release_seq {
                        active.fallback_used = attempt_selection.fallback_used;
                        active.release_seq = release_seq;
                        if let Ok(bytes) = serde_json::to_vec_pretty(&active) {
                            let _ = crate::boot_ctl::write_vfs_file_ro(
                                &vfs,
                                abi::boot::ACTIVE_BOOT_ENTRY_PATH,
                                &bytes,
                                0o444,
                            )
                            .await;
                        }
                    }
                    attempt.crypt_mappers.extend(unlocked_mappers);
                    active
                }
                Err(e) => {
                    return Ok(enter_recovery(
                        &profile,
                        RecoveryReason::IoError {
                            errno: format!("{:?}", e.errno),
                            detail: e.to_string(),
                        },
                        Some(info.volume_uuid),
                        Vec::new(),
                        e.to_string(),
                        fsck_report,
                    ));
                }
            };

        // Commit Stage 1 attempt handles cleanly into live kernel state (disarming cleanup).
        attempt.clear_sysroot_handoff();
        attempt.crypt_mappers.clear();
        attempt.policy_locked = false;
        {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.root_cowfs = attempt.root.take();
            rt.root_dirty_guard = attempt.root_dirty.take();
            rt.dps_cowfs = std::mem::take(&mut attempt.dps);
            rt.dps_dirty_guards = std::mem::take(&mut attempt.dps_dirty);
            rt.esp_mount_read_only = esp_mount_ro;
            rt.esp_cowfs = attempt.esp.take().map(|e| e.fs);
            rt.esp_dirty_guard = attempt.esp_dirty.take();
            rt.try_set_active_boot_entry(active_boot_entry)
                .map_err(fail)?;
            rt.mounted_root = Some(info);
            rt.boot_profile = profile;
            rt.boot_stage = BootStage::Stage1;
            rt.recovery = None;
            rt.banners = banners;
            rt.fsck_report = fsck_report;
            rt.usr_fs_id = if mount_ddi_usr {
                FsId("image:stage2-usr".to_string())
            } else {
                FsId(format!(
                    "native-usr:{}",
                    rt.mounted_root
                        .as_ref()
                        .map(|m| m.volume_uuid.as_str())
                        .unwrap_or("root")
                ))
            };
            rt.usr_blob_paths = Rc::new(HashMap::new());
            rt.trusted_service_digests = extract_service_digests_from_image(&base);
        }
        Ok(self.standalone_status_json().to_string())
    }
}
