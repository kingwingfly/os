//! Strict `/etc/pacman.conf` parser for immutable DDI-native repositories.
//!
//! Unconditionally rejects any directive attempting to weaken or bypass signature verification
//! (`SigLevel = Never`, `Optional`, `TrustAll`, `NoVerify`, etc.).

use crate::error::{PackageError, Result};
use abi::boot_ctl::valid_repo_id;
use os_image::CatalogScope;
use std::collections::BTreeSet;
use std::path::PathBuf;

pub const DEFAULT_TRUST_FILE: &str = "/etc/os-trust/os.trust.json";
pub const DEFAULT_PINS_FILE: &str = "/etc/os-trust/publisher-pins.json";
pub const DEFAULT_METADATA_TTL_SECS: u64 = 86_400;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepoServer {
    FileDir(PathBuf),
    CloudOfficial,
    CloudOrg(String),
}

impl RepoServer {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if let Some(path) = trimmed.strip_prefix("file://") {
            if path.is_empty() || path.contains('\0') {
                return Err(PackageError::InvalidFormat(format!(
                    "invalid file:// server URI '{trimmed}'"
                )));
            }
            return Ok(Self::FileDir(PathBuf::from(path)));
        }
        if trimmed == "cloud://official" {
            return Ok(Self::CloudOfficial);
        }
        if let Some(org) = trimmed.strip_prefix("cloud://org/") {
            if !abi::sysroot::valid_slug(org) {
                return Err(PackageError::InvalidFormat(format!(
                    "invalid cloud://org/ slug '{org}'"
                )));
            }
            return Ok(Self::CloudOrg(org.to_string()));
        }
        Err(PackageError::InvalidFormat(format!(
            "unsupported pacman Server URI '{trimmed}' (expected file://<DIR>, cloud://official, or cloud://org/<SLUG>)"
        )))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoConfig {
    pub repo_id: String,
    pub scope: CatalogScope,
    pub server: RepoServer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacmanConfig {
    pub trust_file: PathBuf,
    pub pins_file: PathBuf,
    pub metadata_ttl_secs: u64,
    pub repos: Vec<RepoConfig>,
}

impl Default for PacmanConfig {
    fn default() -> Self {
        Self {
            trust_file: PathBuf::from(DEFAULT_TRUST_FILE),
            pins_file: PathBuf::from(DEFAULT_PINS_FILE),
            metadata_ttl_secs: DEFAULT_METADATA_TTL_SECS,
            repos: Vec::new(),
        }
    }
}

impl PacmanConfig {
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > 256 * 1024 {
            return Err(PackageError::InvalidFormat(
                "pacman.conf exceeds maximum size (256 KiB)".into(),
            ));
        }
        if text.contains('\0') {
            return Err(PackageError::InvalidFormat(
                "pacman.conf contains NUL byte".into(),
            ));
        }
        let mut cfg = Self::default();
        let mut current_section: Option<String> = None;
        let mut seen_repos = BTreeSet::new();
        let mut cur_repo_scope: Option<CatalogScope> = None;
        let mut cur_repo_server: Option<RepoServer> = None;

        let flush_repo = |sec: &Option<String>,
                          scope: &mut Option<CatalogScope>,
                          server: &mut Option<RepoServer>,
                          repos: &mut Vec<RepoConfig>|
         -> Result<()> {
            if let Some(name) = sec
                && name != "options"
            {
                let srv = server.take().ok_or_else(|| {
                    PackageError::InvalidFormat(format!(
                        "repository section '[{name}]' missing Server directive"
                    ))
                })?;
                let sc = scope.take().unwrap_or(match srv {
                    RepoServer::CloudOrg(_) => CatalogScope::Org,
                    RepoServer::CloudOfficial | RepoServer::FileDir(_) => {
                        CatalogScope::OfficialPublic
                    }
                });
                repos.push(RepoConfig {
                    repo_id: name.clone(),
                    scope: sc,
                    server: srv,
                });
            }
            *scope = None;
            *server = None;
            Ok(())
        };

        for (idx, raw_line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                flush_repo(
                    &current_section,
                    &mut cur_repo_scope,
                    &mut cur_repo_server,
                    &mut cfg.repos,
                )?;
                let name = inner.trim();
                if name != "options" {
                    if !valid_repo_id(name) {
                        return Err(PackageError::InvalidFormat(format!(
                            "pacman.conf line {line_no}: invalid repository section '[{name}]'"
                        )));
                    }
                    if !seen_repos.insert(name.to_string()) {
                        return Err(PackageError::InvalidFormat(format!(
                            "pacman.conf line {line_no}: duplicate repository section '[{name}]'"
                        )));
                    }
                }
                current_section = Some(name.to_string());
                continue;
            }
            let (key, val) = match line.split_once('=') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => (line, ""),
            };
            let key_lc = key.to_ascii_lowercase();
            // Unconditionally reject signature/security bypass directives!
            if matches!(
                key_lc.as_str(),
                "noverify" | "skipverify" | "allowunsigned" | "ignorettl" | "allowdowngrade"
            ) {
                return Err(PackageError::PolicyViolation(format!(
                    "pacman.conf line {line_no}: directive '{key}' is forbidden (dual PQC verification and anti-rollback cannot be disabled)"
                )));
            }
            if key_lc == "siglevel" {
                let v_lc = val.to_ascii_lowercase();
                if v_lc.contains("never")
                    || v_lc.contains("optional")
                    || v_lc.contains("trustall")
                    || v_lc.contains("none")
                {
                    return Err(PackageError::PolicyViolation(format!(
                        "pacman.conf line {line_no}: SigLevel '{val}' is forbidden; dual PQC signatures are always required"
                    )));
                }
                continue;
            }
            let Some(ref sec) = current_section else {
                return Err(PackageError::InvalidFormat(format!(
                    "pacman.conf line {line_no}: directive '{key}' outside any [section]"
                )));
            };
            if sec == "options" {
                match key_lc.as_str() {
                    "trustfile" => {
                        if val.is_empty() {
                            return Err(PackageError::InvalidFormat(format!(
                                "pacman.conf line {line_no}: empty TrustFile"
                            )));
                        }
                        cfg.trust_file = PathBuf::from(val);
                    }
                    "pinsfile" => {
                        if val.is_empty() {
                            return Err(PackageError::InvalidFormat(format!(
                                "pacman.conf line {line_no}: empty PinsFile"
                            )));
                        }
                        cfg.pins_file = PathBuf::from(val);
                    }
                    "metadatattlsecs" => {
                        let ttl: u64 = val.parse().map_err(|_| {
                            PackageError::InvalidFormat(format!(
                                "pacman.conf line {line_no}: invalid MetadataTtlSecs '{val}'"
                            ))
                        })?;
                        if ttl == 0 {
                            return Err(PackageError::InvalidFormat(format!(
                                "pacman.conf line {line_no}: MetadataTtlSecs must be >= 1"
                            )));
                        }
                        cfg.metadata_ttl_secs = ttl;
                    }
                    "architecture" => {
                        if val != "wasm32" && val != "auto" {
                            return Err(PackageError::InvalidFormat(format!(
                                "pacman.conf line {line_no}: unsupported Architecture '{val}' (expected wasm32)"
                            )));
                        }
                    }
                    other => {
                        return Err(PackageError::InvalidFormat(format!(
                            "pacman.conf line {line_no}: unknown [options] directive '{other}'"
                        )));
                    }
                }
            } else {
                match key_lc.as_str() {
                    "server" => {
                        cur_repo_server = Some(RepoServer::parse(val)?);
                    }
                    "scope" => {
                        cur_repo_scope = Some(CatalogScope::parse(val).map_err(|e| {
                            PackageError::InvalidFormat(format!(
                                "pacman.conf line {line_no}: {e}"
                            ))
                        })?);
                    }
                    other => {
                        return Err(PackageError::InvalidFormat(format!(
                            "pacman.conf line {line_no}: unknown repository directive '{other}'"
                        )));
                    }
                }
            }
        }

        flush_repo(
            &current_section,
            &mut cur_repo_scope,
            &mut cur_repo_server,
            &mut cfg.repos,
        )?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_pacman_conf_and_rejects_siglevel_bypass() {
        let cfg = PacmanConfig::parse(
            "\
[options]
TrustFile = /etc/os-trust/os.trust.json
MetadataTtlSecs = 3600

[core]
Scope = official_public
Server = file:///mnt/repo/core

[org:acme]
Scope = org
Server = cloud://org/acme
",
        )
        .unwrap();
        assert_eq!(cfg.metadata_ttl_secs, 3600);
        assert_eq!(cfg.repos.len(), 2);
        assert_eq!(cfg.repos[0].repo_id, "core");
        assert_eq!(
            cfg.repos[0].server,
            RepoServer::FileDir(PathBuf::from("/mnt/repo/core"))
        );
        assert_eq!(cfg.repos[1].repo_id, "org:acme");
        assert_eq!(cfg.repos[1].scope, CatalogScope::Org);

        for bad in [
            "[options]\nSigLevel = Never\n",
            "[options]\nSigLevel = Optional TrustAll\n",
            "[options]\nNoVerify = true\n",
        ] {
            assert!(matches!(
                PacmanConfig::parse(bad),
                Err(PackageError::PolicyViolation(_))
            ));
        }
    }
}
