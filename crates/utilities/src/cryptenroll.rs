#![forbid(unsafe_code)]
//! `systemd-cryptenroll` CLI applet — enroll and wipe TPM 2.0 (`systemd-tpm2`) unlock tokens on
//! Linux LUKS2 containers via `/dev/tpm-ctl` ioctls (Phase 6 #137).
//!
//! Strictly enforces pre-unlock PCR policy (`validate_pre_unlock_pcrs`: PCRs 11, 12, 13 ONLY;
//! PCR 14 is unconditionally rejected) and fails closed (`ENODEV`/`EOPNOTSUPP`) whenever
//! `/dev/tpm-ctl` reports `has_tpm2 == false` (`SoftwareVault`).

use crate::bless_boot::JsonMode;
use crate::tpm_ctl_client::{
    OsTpmCtlBackend, TpmCtlBackend, format_tpm_ctl_err, query_status_or_software_vault,
    seal_secret_bytes,
};
use abi::boot::LUKS2_MAX_KEYFILE_BYTES;
use abi::tpm_ctl::{
    LUKS2_TPM2_TOKEN_TYPE, Luks2Tpm2Token, PRE_UNLOCK_PCRS, STAGE2_EXT_PCR, TPM_CTL_DEVICE,
    validate_pre_unlock_pcrs,
};
use os_luks2::kdf::{KdfLimits, KdfParams};
use os_luks2::{
    add_passphrase_keyslot, inspect_from_reader, kill_keyslot_and_put_token, open_from_reader,
    read_tokens, remove_token, write_token,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MAX_PASSPHRASE_BYTES: usize = 512;

pub const USAGE: &str = "\
Usage: systemd-cryptenroll [OPTIONS] [DEVICE]

Enroll or wipe TPM 2.0 (systemd-tpm2) unlock tokens on LUKS2 containers via /dev/tpm-ctl.

Options:
  --tpm2-device=auto|list       list available TPM2 devices or enroll active TPM2 hardware
  --tpm2-pcrs=PCR[+PCR...]      pre-unlock PCRs to bind (default: 11+12+13; PCR 14 forbidden)
  --tpm2-with-pcrlock=yes|no    bind sealed blob to pcrlock PolicyOR store (default: yes)
  --unlock-key-file=PATH        existing LUKS2 passphrase/keyfile (or '-' for stdin)
  --wipe-slot=tpm2              remove existing systemd-tpm2 token(s) and bound keyslot(s)
  --json[=pretty|short|off]     emit structured JSON output
  -h, --help                    display this help and exit";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tpm2DeviceSpec {
    List,
    Auto,
    Path(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptenrollOptions {
    pub tpm2_device: Option<Tpm2DeviceSpec>,
    pub tpm2_pcrs: Vec<u8>,
    pub use_pcrlock: bool,
    pub unlock_key_file: Option<String>,
    pub wipe_tpm2: bool,
    pub json: JsonMode,
    pub device: Option<PathBuf>,
}

impl Default for CryptenrollOptions {
    fn default() -> Self {
        Self {
            tpm2_device: None,
            tpm2_pcrs: PRE_UNLOCK_PCRS.to_vec(),
            use_pcrlock: true,
            unlock_key_file: None,
            wipe_tpm2: false,
            json: JsonMode::Off,
            device: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptenrollAction {
    Help(String),
    Run(CryptenrollOptions),
}

/// Interactive passphrase prompt seam so unit tests never read real stdin/TTY.
pub trait CryptenrollPrompt {
    fn prompt_passphrase(&mut self, prompt: &str) -> Result<Zeroizing<String>, String> {
        crate::prompt_password_bounded(prompt, MAX_PASSPHRASE_BYTES)
    }
}

pub struct OsCryptenrollPrompt;

impl CryptenrollPrompt for OsCryptenrollPrompt {}

fn take_val(
    args: &[String],
    idx: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_owned());
    }
    let Some(next) = args.get(*idx + 1) else {
        return Err(format!("option '{flag}' requires a value"));
    };
    *idx += 1;
    Ok(next.clone())
}

fn parse_bool_flag(flag: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Ok(true),
        "no" | "false" | "0" | "off" => Ok(false),
        other => Err(format!(
            "invalid boolean '{other}' for {flag} (expected yes|no)"
        )),
    }
}

/// Parse `--tpm2-pcrs=11+12+13` (accepting `+` or `,` separators) and strictly validate via
/// `abi::tpm_ctl::validate_pre_unlock_pcrs` (rejecting PCR 14, duplicates, or non-pre-unlock PCRs).
pub fn parse_tpm2_pcrs(spec: &str) -> Result<Vec<u8>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("--tpm2-pcrs must specify at least one pre-unlock PCR (11, 12, 13)".into());
    }
    let mut pcrs = Vec::new();
    for tok in trimmed.split(['+', ',']) {
        let t = tok.trim();
        if t.is_empty() {
            return Err(format!("invalid empty PCR token in --tpm2-pcrs='{spec}'"));
        }
        let idx: u8 = t
            .parse()
            .map_err(|_| format!("invalid PCR index '{t}' in --tpm2-pcrs='{spec}'"))?;
        if idx == STAGE2_EXT_PCR {
            return Err(format!(
                "PCR {STAGE2_EXT_PCR} (Stage 2 sysext/confext) is forbidden for pre-unlock LUKS2 sealing (EINVAL; allowed: 11, 12, 13)"
            ));
        }
        pcrs.push(idx);
    }
    validate_pre_unlock_pcrs(&pcrs).map_err(|_| {
        format!(
            "invalid --tpm2-pcrs='{spec}': only unique pre-unlock PCRs from 11+12+13 are permitted (EINVAL)"
        )
    })?;
    Ok(pcrs)
}

pub fn parse_args(args: &[String]) -> Result<CryptenrollAction, (String, i32)> {
    const PROG: &str = "systemd-cryptenroll";
    let mut opts = CryptenrollOptions::default();
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        let (flag, inline) = arg
            .split_once('=')
            .filter(|(k, _)| k.starts_with("--"))
            .map_or((arg, None), |(k, v)| (k, Some(v)));

        match flag {
            "-h" | "--help" => return Ok(CryptenrollAction::Help(USAGE.to_owned())),
            "--tpm2-device" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.tpm2_device = Some(match v.as_str() {
                    "list" => Tpm2DeviceSpec::List,
                    "auto" => Tpm2DeviceSpec::Auto,
                    other if other == TPM_CTL_DEVICE || other.starts_with("/dev/tpm") => {
                        Tpm2DeviceSpec::Path(other.to_owned())
                    }
                    other => {
                        return Err((
                            format!(
                                "{PROG}: unsupported --tpm2-device '{other}' (expected auto|list|/dev/tpm-ctl)"
                            ),
                            2,
                        ));
                    }
                });
            }
            "--tpm2-pcrs" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.tpm2_pcrs =
                    parse_tpm2_pcrs(&v).map_err(|e| (format!("{PROG}: {e}"), 2))?;
            }
            "--tpm2-with-pcrlock" => {
                let v = match inline {
                    Some(v) => v.to_owned(),
                    None => take_val(args, &mut i, None, flag)
                        .map_err(|e| (format!("{PROG}: {e}"), 2))?,
                };
                opts.use_pcrlock = parse_bool_flag("--tpm2-with-pcrlock", &v)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
            }
            "--unlock-key-file" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                opts.unlock_key_file = Some(v);
            }
            "--wipe-slot" => {
                let v = take_val(args, &mut i, inline, flag)
                    .map_err(|e| (format!("{PROG}: {e}"), 2))?;
                for slot in v.split(',') {
                    match slot.trim().to_ascii_lowercase().as_str() {
                        "tpm2" => opts.wipe_tpm2 = true,
                        other => {
                            return Err((
                                format!(
                                    "{PROG}: unsupported --wipe-slot '{other}' (expected tpm2)"
                                ),
                                2,
                            ));
                        }
                    }
                }
            }
            "--json" => {
                opts.json = match inline.unwrap_or("pretty") {
                    "pretty" => JsonMode::Pretty,
                    "short" => JsonMode::Short,
                    "off" => JsonMode::Off,
                    other => {
                        return Err((
                            format!(
                                "{PROG}: invalid --json mode '{other}' (expected pretty|short|off)"
                            ),
                            2,
                        ));
                    }
                };
            }
            other if other.starts_with('-') => {
                return Err((format!("{PROG}: unsupported option '{other}'"), 2));
            }
            _ => {
                if opts.device.is_some() {
                    return Err((
                        format!("{PROG}: unexpected extra operand '{arg}'"),
                        2,
                    ));
                }
                opts.device = Some(PathBuf::from(arg));
            }
        }
        i += 1;
    }

    if opts.tpm2_device.is_none() && !opts.wipe_tpm2 && opts.device.is_none() {
        return Err((
            format!("{PROG}: missing DEVICE or --tpm2-device=list (use --help for usage)"),
            2,
        ));
    }

    Ok(CryptenrollAction::Run(opts))
}

fn format_json(mode: JsonMode, value: &Value) -> String {
    match mode {
        JsonMode::Pretty => serde_json::to_string_pretty(value).unwrap_or_default(),
        JsonMode::Short => serde_json::to_string(value).unwrap_or_default(),
        JsonMode::Off => String::new(),
    }
}

fn read_unlock_secret(
    key_file: Option<&str>,
    device: &Path,
    prompt: &mut dyn CryptenrollPrompt,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(kf) = key_file {
        if kf == "-" {
            let mut buf = Zeroizing::new(Vec::new());
            let limit = (LUKS2_MAX_KEYFILE_BYTES as u64).saturating_add(1);
            io::stdin()
                .take(limit)
                .read_to_end(&mut buf)
                .map_err(|e| format!("read unlock key from stdin: {e}"))?;
            if buf.len() > LUKS2_MAX_KEYFILE_BYTES {
                return Err(format!(
                    "unlock key exceeds maximum size ({LUKS2_MAX_KEYFILE_BYTES} bytes)"
                ));
            }
            return Ok(buf);
        }
        let file =
            fs::File::open(kf).map_err(|e| format!("open --unlock-key-file '{kf}': {e}"))?;
        let mut buf = Zeroizing::new(Vec::new());
        let limit = (LUKS2_MAX_KEYFILE_BYTES as u64).saturating_add(1);
        file.take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read --unlock-key-file '{kf}': {e}"))?;
        if buf.len() > LUKS2_MAX_KEYFILE_BYTES {
            return Err(format!(
                "unlock key file '{kf}' exceeds maximum size ({LUKS2_MAX_KEYFILE_BYTES} bytes)"
            ));
        }
        return Ok(buf);
    }
    let pw = prompt.prompt_passphrase(&format!(
        "Please enter current passphrase for {}: ",
        device.display()
    ))?;
    if pw.is_empty() {
        return Err("passphrase must not be empty".into());
    }
    Ok(Zeroizing::new(pw.as_bytes().to_vec()))
}

fn format_pcrs_spec(pcrs: &[u8]) -> String {
    pcrs.iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join("+")
}

fn allocate_free_token_id(existing: &std::collections::BTreeMap<String, Value>) -> String {
    for id in 0u32..1024 {
        let s = id.to_string();
        if !existing.contains_key(&s) {
            return s;
        }
    }
    "1024".to_owned()
}

fn collect_tpm2_tokens(
    tokens: &std::collections::BTreeMap<String, Value>,
) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for (tid, val) in tokens {
        if val.get("type").and_then(Value::as_str) == Some(LUKS2_TPM2_TOKEN_TYPE) {
            let slots: Vec<String> = val
                .get("keyslots")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            out.push((tid.clone(), slots));
        }
    }
    out
}

fn wipe_specific_tpm2_tokens(
    file: &mut fs::File,
    targets: &[(String, Vec<String>)],
) -> Result<(Vec<String>, Vec<String>), String> {
    let mut wiped_tokens = Vec::new();
    let mut wiped_keyslots = Vec::new();
    let mut candidate_slots: BTreeSet<String> = BTreeSet::new();

    for (tid, slots) in targets {
        remove_token(file, tid).map_err(|e| format!("remove LUKS2 token '{tid}': {e}"))?;
        wiped_tokens.push(tid.clone());
        for s in slots {
            candidate_slots.insert(s.clone());
        }
    }

    // Re-read remaining tokens so we never kill a keyslot still referenced by another token.
    let remaining_tokens = read_tokens(file).map_err(|e| format!("read LUKS2 tokens: {e}"))?;
    let mut referenced_slots: BTreeSet<String> = BTreeSet::new();
    for val in remaining_tokens.values() {
        if let Some(arr) = val.get("keyslots").and_then(Value::as_array) {
            for entry in arr {
                if let Some(s) = entry.as_str() {
                    referenced_slots.insert(s.to_owned());
                }
            }
        }
    }

    for slot_id in candidate_slots {
        if referenced_slots.contains(&slot_id) {
            continue;
        }
        // Only kill the keyslot if another active LUKS2 keyslot remains (`kill_keyslot_and_put_token`
        // enforces this invariant atomically and refuses to lock out the volume).
        match kill_keyslot_and_put_token(file, &slot_id, None, None) {
            Ok(()) => wiped_keyslots.push(slot_id),
            Err(os_luks2::Luks2Error::InvalidArgument(msg))
                if msg.contains("no other non-Ignore active") => {}
            Err(e) => return Err(format!("wipe keyslot '{slot_id}': {e}")),
        }
    }

    Ok((wiped_tokens, wiped_keyslots))
}

fn run_list_devices(
    opts: &CryptenrollOptions,
    tpm: &mut dyn TpmCtlBackend,
) -> (Option<String>, Option<String>, i32) {
    let status = match query_status_or_software_vault(tpm) {
        Ok(st) => st,
        Err(e) => return (None, Some(format_tpm_ctl_err("systemd-cryptenroll", &e)), 1),
    };

    if status.has_tpm2 {
        let bank = status
            .active_bank
            .map(|b| b.as_str().to_owned())
            .unwrap_or_else(|| "unknown".to_owned());
        let doc = json!({
            "has_tpm2": true,
            "backend": status.backend,
            "active_bank": status.active_bank.map(|b| b.as_str()),
            "pre_unlock_pcrs": status.pre_unlock_pcrs,
            "stage2_ext_pcr": status.stage2_ext_pcr,
            "pcrlock_policies": status.pcrlock_policies,
            "devices": [{
                "path": TPM_CTL_DEVICE,
                "backend": status.backend,
                "active_bank": bank,
                "pre_unlock_pcrs": status.pre_unlock_pcrs,
            }],
        });
        let text = if opts.json != JsonMode::Off {
            format_json(opts.json, &doc)
        } else {
            format!(
                "{:<16} {:<16} {:<8} {}\n{:<16} {:<16} {:<8} {}",
                "PATH",
                "BACKEND",
                "BANK",
                "PRE-UNLOCK-PCRS",
                TPM_CTL_DEVICE,
                status.backend,
                bank,
                format_pcrs_spec(&status.pre_unlock_pcrs),
            )
        };
        (Some(text), None, 0)
    } else {
        let msg = format!("No TPM2 device found (backend: {})", status.backend);
        let doc = json!({
            "has_tpm2": false,
            "backend": status.backend,
            "active_bank": Value::Null,
            "devices": [],
            "message": msg,
        });
        let text = if opts.json != JsonMode::Off {
            format_json(opts.json, &doc)
        } else {
            msg
        };
        (Some(text), None, 0)
    }
}

fn run_inspect_device(
    device: &Path,
    opts: &CryptenrollOptions,
) -> (Option<String>, Option<String>, i32) {
    let mut file = match fs::File::open(device) {
        Ok(f) => f,
        Err(e) => {
            return (
                None,
                Some(format!("systemd-cryptenroll: open {}: {e}", device.display())),
                1,
            );
        }
    };
    let info = match inspect_from_reader(&mut file) {
        Ok(i) => i,
        Err(e) => return (None, Some(format!("systemd-cryptenroll: {e}")), 1),
    };
    let tokens = match read_tokens(&mut file) {
        Ok(t) => t,
        Err(e) => return (None, Some(format!("systemd-cryptenroll: {e}")), 1),
    };
    let token_summaries: Vec<Value> = tokens
        .iter()
        .map(|(id, val)| {
            json!({
                "id": id,
                "type": val.get("type").and_then(Value::as_str).unwrap_or("unknown"),
                "keyslots": val.get("keyslots").cloned().unwrap_or_else(|| json!([])),
                "tpm2_pcrs": val.get("tpm2-pcrs").cloned(),
                "tpm2_pcr_bank": val.get("tpm2-pcr-bank").cloned(),
                "tpm2_pcrlock": val.get("tpm2-pcrlock").cloned(),
            })
        })
        .collect();
    if opts.json != JsonMode::Off {
        let doc = json!({
            "device": device.display().to_string(),
            "uuid": info.uuid,
            "keyslots": info.keyslots.iter().map(|k| k.id.clone()).collect::<Vec<_>>(),
            "tokens": token_summaries,
        });
        return (Some(format_json(opts.json, &doc)), None, 0);
    }
    let mut lines = vec![format!("{:<8} {:<16} KEYSLOTS", "SLOT", "TYPE")];
    for ks in &info.keyslots {
        lines.push(format!("{:<8} {:<16} {}", ks.id, "password", ks.id));
    }
    for (id, val) in &tokens {
        let ty = val.get("type").and_then(Value::as_str).unwrap_or("unknown");
        let ks_list: Vec<&str> = val
            .get("keyslots")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        lines.push(format!("{:<8} {:<16} {}", id, ty, ks_list.join(",")));
    }
    (Some(lines.join("\n")), None, 0)
}

pub fn run_with(
    args: &[String],
    tpm: &mut dyn TpmCtlBackend,
    prompt: &mut dyn CryptenrollPrompt,
) -> (Option<String>, Option<String>, i32) {
    const PROG: &str = "systemd-cryptenroll";
    let opts = match parse_args(args) {
        Ok(CryptenrollAction::Help(h)) => return (Some(h), None, 0),
        Ok(CryptenrollAction::Run(o)) => o,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    if matches!(opts.tpm2_device, Some(Tpm2DeviceSpec::List)) {
        return run_list_devices(&opts, tpm);
    }

    let Some(device) = opts.device.as_deref() else {
        return (
            None,
            Some(format!("{PROG}: DEVICE path is required for enrollment or wipe")),
            2,
        );
    };

    // Inspect-only invocation when neither enrollment nor wipe was requested.
    if opts.tpm2_device.is_none() && !opts.wipe_tpm2 {
        return run_inspect_device(device, &opts);
    }

    // Standalone `--wipe-slot=tpm2 <DEVICE>` (does not require live TPM2 hardware!).
    if opts.tpm2_device.is_none() && opts.wipe_tpm2 {
        let mut file = match OpenOptions::new().read(true).write(true).open(device) {
            Ok(f) => f,
            Err(e) => {
                return (
                    None,
                    Some(format!("{PROG}: open {}: {e}", device.display())),
                    1,
                );
            }
        };
        let tokens = match read_tokens(&mut file) {
            Ok(t) => t,
            Err(e) => return (None, Some(format!("{PROG}: {e}")), 1),
        };
        let tpm2_tokens = collect_tpm2_tokens(&tokens);
        if tpm2_tokens.is_empty() {
            let doc = json!({
                "device": device.display().to_string(),
                "wiped_tokens": [],
                "wiped_keyslots": [],
            });
            let out = if opts.json != JsonMode::Off {
                format_json(opts.json, &doc)
            } else {
                format!("No {LUKS2_TPM2_TOKEN_TYPE} tokens found on {}", device.display())
            };
            return (Some(out), None, 0);
        }
        let (wiped_tokens, wiped_keyslots) = match wipe_specific_tpm2_tokens(&mut file, &tpm2_tokens)
        {
            Ok(res) => res,
            Err(e) => return (None, Some(format!("{PROG}: {e}")), 1),
        };
        let _ = file.sync_all();
        let doc = json!({
            "device": device.display().to_string(),
            "wiped_tokens": wiped_tokens,
            "wiped_keyslots": wiped_keyslots,
        });
        let out = if opts.json != JsonMode::Off {
            format_json(opts.json, &doc)
        } else {
            format!(
                "Wiped {} {LUKS2_TPM2_TOKEN_TYPE} token(s) and {} keyslot(s) from {}",
                wiped_tokens.len(),
                wiped_keyslots.len(),
                device.display()
            )
        };
        return (Some(out), None, 0);
    }

    // Enrollment path (`--tpm2-device=auto` or `/dev/tpm-ctl`).
    if let Err(errno) = validate_pre_unlock_pcrs(&opts.tpm2_pcrs) {
        return (
            None,
            Some(format!(
                "{PROG}: invalid pre-unlock PCR selection {:?} ({})",
                opts.tpm2_pcrs,
                errno.text()
            )),
            2,
        );
    }

    // Probe `/dev/tpm-ctl` status FIRST — fail closed with ENODEV/EOPNOTSUPP on SoftwareVault!
    let status = match query_status_or_software_vault(tpm) {
        Ok(st) => st,
        Err(e) => return (None, Some(format_tpm_ctl_err(PROG, &e)), 1),
    };
    if !status.has_tpm2 {
        return (
            None,
            Some(format!(
                "{PROG}: no active TPM2 hardware available (backend: {}; ENODEV/EOPNOTSUPP — cannot enroll {LUKS2_TPM2_TOKEN_TYPE} token)",
                status.backend
            )),
            1,
        );
    }

    let unlock_secret = match read_unlock_secret(opts.unlock_key_file.as_deref(), device, prompt) {
        Ok(s) => s,
        Err(e) => return (None, Some(format!("{PROG}: {e}")), 1),
    };

    let mut file = match OpenOptions::new().read(true).write(true).open(device) {
        Ok(f) => f,
        Err(e) => {
            return (
                None,
                Some(format!("{PROG}: open {}: {e}", device.display())),
                1,
            );
        }
    };

    // Inspect LUKS2 container & verify unlock secret BEFORE generating/sealing key material.
    let info = match inspect_from_reader(&mut file) {
        Ok(i) => i,
        Err(e) => return (None, Some(format!("{PROG}: {e}")), 1),
    };
    if let Err(e) = open_from_reader(&mut file, &unlock_secret, &KdfLimits::default()) {
        return (
            None,
            Some(format!(
                "{PROG}: existing unlock key failed for {}: {e}",
                device.display()
            )),
            1,
        );
    }
    let prior_tpm2_tokens = if opts.wipe_tpm2 {
        match read_tokens(&mut file) {
            Ok(t) => collect_tpm2_tokens(&t),
            Err(e) => return (None, Some(format!("{PROG}: {e}")), 1),
        }
    } else {
        Vec::new()
    };

    // Generate 32-byte random LUKS2 TPM2 unlock secret in Zeroizing buffer.
    let mut tpm2_key = Zeroizing::new(vec![0u8; 32]);
    if let Err(e) = getrandom::fill(&mut tpm2_key) {
        return (
            None,
            Some(format!("{PROG}: CSPRNG unavailable: {e}")),
            1,
        );
    }

    // Seal the 32-byte secret via `/dev/tpm-ctl` `TPM_IOC_SEAL` (`pre_unlock_only: true`).
    let purpose = format!("luks2:{}", info.uuid);
    let seal_resp = match seal_secret_bytes(
        tpm,
        &opts.tpm2_pcrs,
        true,
        &purpose,
        &tpm2_key,
        opts.use_pcrlock,
    ) {
        Ok(r) => r,
        Err(e) => return (None, Some(format_tpm_ctl_err(PROG, &e)), 1),
    };

    // Add the new 32-byte keyslot atomically via `os_luks2::add_passphrase_keyslot`.
    let kdf = KdfParams::Pbkdf2 {
        hash: "sha512".to_owned(),
        iterations: 1_000,
    };
    let (_old_slot, new_slot_id) =
        match add_passphrase_keyslot(&mut file, &unlock_secret, &tpm2_key, &kdf) {
            Ok(pair) => pair,
            Err(e) => {
                return (
                    None,
                    Some(format!("{PROG}: add LUKS2 keyslot failed: {e}")),
                    1,
                );
            }
        };
    // Drop plaintext key material immediately once keyslot is encrypted on disk.
    drop(tpm2_key);
    drop(unlock_secret);

    let new_slot_num: u32 = match new_slot_id.parse() {
        Ok(n) => n,
        Err(_) => {
            return (
                None,
                Some(format!("{PROG}: invalid LUKS2 keyslot ID '{new_slot_id}'")),
                1,
            );
        }
    };
    let token = Luks2Tpm2Token::from_seal_resp(new_slot_num, &seal_resp);
    if let Err(errno) = token.validate(true) {
        return (
            None,
            Some(format!(
                "{PROG}: generated {LUKS2_TPM2_TOKEN_TYPE} token failed validation ({})",
                errno.text()
            )),
            1,
        );
    }
    let token_json = match serde_json::to_value(&token) {
        Ok(v) => v,
        Err(e) => return (None, Some(format!("{PROG}: serialize token: {e}")), 1),
    };
    let current_tokens = match read_tokens(&mut file) {
        Ok(t) => t,
        Err(e) => return (None, Some(format!("{PROG}: read tokens: {e}")), 1),
    };
    let token_id = allocate_free_token_id(&current_tokens);
    if let Err(e) = write_token(&mut file, &token_id, token_json) {
        return (
            None,
            Some(format!("{PROG}: write LUKS2 token '{token_id}': {e}")),
            1,
        );
    }

    let mut wiped_tokens = Vec::new();
    let mut wiped_keyslots = Vec::new();
    if opts.wipe_tpm2 && !prior_tpm2_tokens.is_empty() {
        match wipe_specific_tpm2_tokens(&mut file, &prior_tpm2_tokens) {
            Ok((wt, wk)) => {
                wiped_tokens = wt;
                wiped_keyslots = wk;
            }
            Err(e) => return (None, Some(format!("{PROG}: {e}")), 1),
        }
    }

    if let Err(e) = file.sync_all() {
        return (
            None,
            Some(format!("{PROG}: sync {}: {e}", device.display())),
            1,
        );
    }

    let doc = json!({
        "device": device.display().to_string(),
        "uuid": info.uuid,
        "token_id": token_id,
        "token_type": LUKS2_TPM2_TOKEN_TYPE,
        "keyslot": new_slot_num,
        "bank": seal_resp.bank.as_str(),
        "pcrs": seal_resp.pcrs,
        "policy_hash_hex": seal_resp.policy_hash_hex,
        "pcrlock": seal_resp.pcrlock,
        "wiped_tokens": wiped_tokens,
        "wiped_keyslots": wiped_keyslots,
    });
    let out = if opts.json != JsonMode::Off {
        format_json(opts.json, &doc)
    } else {
        format!(
            "Enrolled TPM2 token {token_id} (keyslot {new_slot_num}, bank={}, pcrs={}, pcrlock={}) on {}",
            seal_resp.bank,
            format_pcrs_spec(&seal_resp.pcrs),
            seal_resp.pcrlock,
            device.display()
        )
    };
    (Some(out), None, 0)
}

pub fn run(args: &[String]) -> i32 {
    let mut tpm = OsTpmCtlBackend::new();
    let mut prompt = OsCryptenrollPrompt;
    let (out, err, code) = run_with(args, &mut tpm, &mut prompt);
    if let Some(msg) = out {
        println!("{msg}");
    }
    if let Some(msg) = err {
        eprintln!("{msg}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpm_ctl_client::test_support::MockTpmCtlBackend;
    use crate::tpm_ctl_client::unseal_secret_bytes;
    use os_luks2::{FormatOptions, format_to_writer};

    struct FixedPrompt(String);
    impl CryptenrollPrompt for FixedPrompt {
        fn prompt_passphrase(&mut self, _prompt: &str) -> Result<Zeroizing<String>, String> {
            Ok(Zeroizing::new(self.0.clone()))
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("os-cryptenroll-{label}-{hex}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    fn create_test_luks2_image(path: &Path, passphrase: &[u8]) {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .unwrap();
        let size = 4 * 1024 * 1024u64;
        f.set_len(size).unwrap();
        let opts = FormatOptions {
            label: "test-var".into(),
            hdr_size: Some(32_768),
            device_size: Some(size),
            kdf: KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1_000,
            },
            ..Default::default()
        };
        format_to_writer(&mut f, passphrase, &opts).unwrap();
        f.sync_all().unwrap();
    }

    #[test]
    fn cryptenroll_list_honestly_reports_software_vault_and_hardware_tpm2() {
        let mut sw = MockTpmCtlBackend::software_vault();
        let mut prompt = FixedPrompt(String::new());
        let (out, err, code) = run_with(&s(&["--tpm2-device=list"]), &mut sw, &mut prompt);
        assert_eq!((err, code), (None, 0));
        assert_eq!(
            out.unwrap(),
            "No TPM2 device found (backend: software-vault)"
        );

        let mut hw = MockTpmCtlBackend::hardware_sha384();
        let (out2, err2, code2) =
            run_with(&s(&["--tpm2-device=list", "--json"]), &mut hw, &mut prompt);
        assert_eq!((err2, code2), (None, 0));
        let doc: Value = serde_json::from_str(&out2.unwrap()).unwrap();
        assert_eq!(doc["has_tpm2"], true);
        assert_eq!(doc["active_bank"], "sha384");
        assert_eq!(doc["pre_unlock_pcrs"], json!([11, 12, 13]));
    }

    #[test]
    fn cryptenroll_rejects_pcr_14_and_fails_closed_on_software_vault() {
        let dir = temp_dir("gates");
        let img = dir.join("var.img");
        let kf = dir.join("unlock.key");
        create_test_luks2_image(&img, b"recovery-pass");
        fs::write(&kf, b"recovery-pass").unwrap();
        let before = fs::read(&img).unwrap();

        let mut hw = MockTpmCtlBackend::hardware_sha384();
        let mut prompt = FixedPrompt("recovery-pass".into());

        // PCR 14 rejected strictly!
        for bad_pcrs in ["14", "11+12+14", "11+11", "0+7", ""] {
            let (_, err, code) = run_with(
                &s(&[
                    "--tpm2-device=auto",
                    &format!("--tpm2-pcrs={bad_pcrs}"),
                    &format!("--unlock-key-file={}", kf.display()),
                    img.to_str().unwrap(),
                ]),
                &mut hw,
                &mut prompt,
            );
            assert_eq!(code, 2, "bad pcrs '{bad_pcrs}' must exit 2");
            assert!(err.is_some());
        }
        assert_eq!(hw.seal_calls, 0);

        // SoftwareVault fails closed (ENODEV/EOPNOTSUPP) without touching LUKS2 image!
        let mut sw = MockTpmCtlBackend::software_vault();
        let (_, err, code) = run_with(
            &s(&[
                "--tpm2-device=auto",
                &format!("--unlock-key-file={}", kf.display()),
                img.to_str().unwrap(),
            ]),
            &mut sw,
            &mut prompt,
        );
        assert_eq!(code, 1);
        let msg = err.unwrap();
        assert!(msg.contains("ENODEV") || msg.contains("EOPNOTSUPP"), "msg={msg}");
        assert_eq!(fs::read(&img).unwrap(), before, "image must stay untouched");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cryptenroll_enroll_unseal_survives_pcr14_and_wipe_slot_restores_clean_state() {
        let dir = temp_dir("lifecycle");
        let img = dir.join("var.img");
        let kf = dir.join("unlock.key");
        create_test_luks2_image(&img, b"initial-recovery-pass");
        fs::write(&kf, b"initial-recovery-pass").unwrap();

        let mut hw = MockTpmCtlBackend::hardware_sha384();
        let mut prompt = FixedPrompt(String::new());

        let (out, err, code) = run_with(
            &s(&[
                "--tpm2-device=auto",
                "--tpm2-pcrs=11+12+13",
                &format!("--unlock-key-file={}", kf.display()),
                "--json",
                img.to_str().unwrap(),
            ]),
            &mut hw,
            &mut prompt,
        );
        assert_eq!((err, code), (None, 0));
        let doc: Value = serde_json::from_str(&out.unwrap()).unwrap();
        assert_eq!(doc["token_type"], LUKS2_TPM2_TOKEN_TYPE);
        assert_eq!(doc["bank"], "sha384");
        assert_eq!(doc["pcrs"], json!([11, 12, 13]));
        assert_eq!(doc["pcrlock"], true);

        // Read back the token, extend Stage 2 PCR 14, unseal via TPM_IOC_UNSEAL, and unlock LUKS2!
        let mut f = fs::File::open(&img).unwrap();
        let tokens = read_tokens(&mut f).unwrap();
        let raw_tok = tokens
            .values()
            .find(|v| v.get("type").and_then(Value::as_str) == Some(LUKS2_TPM2_TOKEN_TYPE))
            .expect("systemd-tpm2 token present");
        let parsed: Luks2Tpm2Token = serde_json::from_value(raw_tok.clone()).unwrap();
        parsed.validate(true).unwrap();

        hw.extend_pcr(STAGE2_EXT_PCR, b"stage2-sysext-merged");
        // Mismatched purpose must fail closed (anti-cross-purpose replay).
        assert!(
            unseal_secret_bytes(&mut hw, &parsed.to_unseal_req(Some("systemd-creds".into())))
                .is_err()
        );
        let unsealed = unseal_secret_bytes(&mut hw, &parsed.to_unseal_req(None)).unwrap();
        assert_eq!(unsealed.len(), 32);
        let unlocked = open_from_reader(&mut f, &unsealed, &KdfLimits::default()).unwrap();
        assert_eq!(unlocked.keyslot_id, parsed.keyslots[0]);
        drop(f);

        // Wipe the enrolled tpm2 token & keyslot while preserving recovery keyslot 0.
        let (w_out, w_err, w_code) = run_with(
            &s(&["--wipe-slot=tpm2", "--json", img.to_str().unwrap()]),
            &mut hw,
            &mut prompt,
        );
        assert_eq!((w_err, w_code), (None, 0));
        let w_doc: Value = serde_json::from_str(&w_out.unwrap()).unwrap();
        assert_eq!(w_doc["wiped_tokens"].as_array().unwrap().len(), 1);
        assert_eq!(w_doc["wiped_keyslots"].as_array().unwrap().len(), 1);

        let mut f2 = fs::File::open(&img).unwrap();
        assert!(read_tokens(&mut f2).unwrap().is_empty());
        assert!(open_from_reader(&mut f2, &unsealed, &KdfLimits::default()).is_err());
        assert!(open_from_reader(&mut f2, b"initial-recovery-pass", &KdfLimits::default()).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
