//! Bounded, deterministic dependency, conflict, provides, replaces, and reverse-dependency
//! resolver for immutable DDI packages.

use crate::error::{PackageError, Result};
use crate::index::{AppEntrypoint, DepSpec, PackageDescriptor, PackageTargetRole, RepoIndex};
use abi::boot::compare_vpick_version;
use os_image::{CatalogScope, DdiKind};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

/// Whether a package operation targets system-wide DDI directories (`/var/lib/*`) or unprivileged
/// user apps (`~/.local/share/os/apps`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallScope {
    System,
    User,
}

impl InstallScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
        }
    }
}

/// Reason a package is present in the local package database.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InstallReason {
    Explicit,
    Dependency,
}

/// Persisted local package receipt stored at `/var/lib/pacman/local/<name>-<ver>/desc.json`
/// (or `~/.local/share/os/pacman/local/<name>-<ver>/desc.json` for `--user`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledPackageRecord {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub ddi_kind: DdiKind,
    pub role: PackageTargetRole,
    pub scope: CatalogScope,
    pub install_scope: InstallScope,
    pub repo_id: String,
    pub reason: InstallReason,
    pub manifest_sha384: String,
    pub root_sha384: String,
    pub ddi_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bls_entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_volume_id: Option<String>,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub pending_reboot: bool,
    #[serde(default)]
    pub blessed_fallback: bool,
    pub installed_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entrypoints: Vec<AppEntrypoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_grants: Vec<String>,
}

impl InstalledPackageRecord {
    pub fn satisfies(&self, spec: &DepSpec) -> bool {
        if self.name == spec.name && spec.matches(&self.version) {
            return true;
        }
        for prov in &self.provides {
            if let Ok(p) = DepSpec::parse(prov)
                && p.name == spec.name
            {
                let ver = p.version.as_deref().unwrap_or(self.version.as_str());
                if spec.matches(ver) {
                    return true;
                }
            }
        }
        false
    }
}

/// Hard solver bounds preventing pathological or adversarial dependency graph blowups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolveLimits {
    pub max_depth: usize,
    pub max_packages: usize,
    pub max_steps: usize,
}

impl Default for ResolveLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_packages: 256,
            max_steps: 4096,
        }
    }
}

/// One resolved package candidate paired with its originating repository ID and install reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedPackage {
    pub repo_id: String,
    pub descriptor: PackageDescriptor,
    pub reason: InstallReason,
    pub replaces: Option<InstalledPackageRecord>,
}

/// Deterministic, conflict-free topological deployment plan produced by [`resolve_install`] or
/// [`resolve_system_upgrade`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallPlan {
    /// Packages to install or upgrade in strict topological order (dependencies before dependents).
    pub ordered: Vec<PlannedPackage>,
    /// Already-installed packages replaced by `replaces` declarations in this plan.
    pub replaced_removed: Vec<InstalledPackageRecord>,
}

/// Deterministic reverse-topological removal plan produced by [`resolve_removal`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemovalPlan {
    pub to_remove: Vec<InstalledPackageRecord>,
}

#[derive(Clone)]
struct RepoCandidate<'a> {
    repo_id: &'a str,
    pkg: &'a PackageDescriptor,
}

fn find_best_candidate<'a>(
    spec: &DepSpec,
    repos: &'a [RepoIndex],
    scope: InstallScope,
) -> Result<RepoCandidate<'a>> {
    let mut matches: Vec<RepoCandidate<'a>> = Vec::new();
    let mut found_non_user_app = false;
    for repo in repos {
        for pkg in &repo.packages {
            if pkg.satisfies(spec) {
                if scope == InstallScope::User
                    && (pkg.ddi_kind != DdiKind::App || !pkg.user_installable)
                {
                    found_non_user_app = true;
                    continue;
                }
                matches.push(RepoCandidate {
                    repo_id: repo.repo_id.as_str(),
                    pkg,
                });
            }
        }
    }
    if matches.is_empty() {
        if found_non_user_app {
            return Err(PackageError::ScopeViolation(format!(
                "package '{}' is not a user-installable App DDI (--user only permits DdiKind::App)",
                spec
            )));
        }
        return Err(PackageError::NotFound(format!(
            "no verified repository package satisfies '{spec}'"
        )));
    }
    // Prefer exact name match over virtual provide, then highest version, then lexicographical
    // repo_id and package name for 100% deterministic selection.
    matches.sort_by(|a, b| {
        let a_exact = a.pkg.name == spec.name;
        let b_exact = b.pkg.name == spec.name;
        b_exact
            .cmp(&a_exact)
            .then_with(|| compare_vpick_version(&b.pkg.version, &a.pkg.version))
            .then_with(|| a.repo_id.cmp(b.repo_id))
            .then_with(|| a.pkg.name.cmp(&b.pkg.name))
    });
    Ok(matches.remove(0))
}

fn find_installed_satisfying<'a>(
    spec: &DepSpec,
    installed: &'a [InstalledPackageRecord],
) -> Option<&'a InstalledPackageRecord> {
    installed.iter().find(|r| r.satisfies(spec))
}

/// Resolve an explicit install/upgrade request set into a deterministic, conflict-free,
/// cycle-free, bounded topological [`InstallPlan`].
///
/// Scope invariant:
/// - In `InstallScope::System`, `user_installed` is NEVER consulted to satisfy dependencies.
/// - In `InstallScope::User`, ONLY `DdiKind::App` packages with `user_installable == true` can
///   be installed; already-installed `system_installed` packages MAY satisfy read-only deps.
pub fn resolve_install(
    requests: &[String],
    repos: &[RepoIndex],
    system_installed: &[InstalledPackageRecord],
    user_installed: &[InstalledPackageRecord],
    scope: InstallScope,
    limits: ResolveLimits,
) -> Result<InstallPlan> {
    if requests.is_empty() {
        return Err(PackageError::InvalidFormat(
            "at least one package name is required".into(),
        ));
    }
    let active_installed: &[InstalledPackageRecord] = match scope {
        InstallScope::System => system_installed,
        InstallScope::User => user_installed,
    };

    let mut explicit_names: BTreeSet<String> = BTreeSet::new();
    let mut parsed_reqs = Vec::with_capacity(requests.len());
    for raw in requests {
        let spec = DepSpec::parse(raw)?;
        explicit_names.insert(spec.name.clone());
        parsed_reqs.push(spec);
    }

    let mut selected: BTreeMap<String, (String, PackageDescriptor, InstallReason)> =
        BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    let mut stack_set: BTreeSet<String> = BTreeSet::new();
    let mut visited_done: BTreeSet<String> = BTreeSet::new();
    let mut topo_order: Vec<String> = Vec::new();
    let mut steps: usize = 0;

    #[allow(clippy::too_many_arguments)]
    fn visit<'a>(
        spec: &DepSpec,
        is_explicit: bool,
        depth: usize,
        repos: &'a [RepoIndex],
        system_installed: &[InstalledPackageRecord],
        active_installed: &[InstalledPackageRecord],
        scope: InstallScope,
        limits: ResolveLimits,
        selected: &mut BTreeMap<String, (String, PackageDescriptor, InstallReason)>,
        stack: &mut Vec<String>,
        stack_set: &mut BTreeSet<String>,
        visited_done: &mut BTreeSet<String>,
        topo_order: &mut Vec<String>,
        steps: &mut usize,
    ) -> Result<()> {
        *steps = steps.saturating_add(1);
        if *steps > limits.max_steps {
            return Err(PackageError::LimitExceeded(format!(
                "dependency resolution exceeded maximum step budget ({})",
                limits.max_steps
            )));
        }
        if depth > limits.max_depth {
            return Err(PackageError::LimitExceeded(format!(
                "dependency resolution exceeded maximum depth ({}) at '{spec}'",
                limits.max_depth
            )));
        }

        // For non-explicit transitive dependencies:
        // 1. Check already selected in this transaction.
        if !is_explicit {
            if let Some((_, existing_pkg, _)) = selected.values().find(|(_, p, _)| p.satisfies(spec))
            {
                let existing_name = existing_pkg.name.clone();
                if stack_set.contains(&existing_name) {
                    let pos = stack.iter().position(|n| n == &existing_name).unwrap_or(0);
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(existing_name);
                    return Err(PackageError::DependencyCycle(cycle));
                }
                return Ok(());
            }
            // 2. Check active installed packages.
            if find_installed_satisfying(spec, active_installed).is_some() {
                return Ok(());
            }
            // 3. In `--user` scope, system packages may satisfy read-only dependencies.
            if scope == InstallScope::User
                && find_installed_satisfying(spec, system_installed).is_some()
            {
                return Ok(());
            }
        }

        let cand = find_best_candidate(spec, repos, scope).map_err(|e| match e {
            PackageError::NotFound(m) if !is_explicit => PackageError::DependencyUnsatisfied(m),
            other => other,
        })?;
        let pkg_name = cand.pkg.name.clone();

        if stack_set.contains(&pkg_name) {
            let pos = stack.iter().position(|n| n == &pkg_name).unwrap_or(0);
            let mut cycle = stack[pos..].to_vec();
            cycle.push(pkg_name);
            return Err(PackageError::DependencyCycle(cycle));
        }

        if let Some((_, already, reason)) = selected.get_mut(&pkg_name) {
            if !already.satisfies(spec) {
                return Err(PackageError::Conflict(format!(
                    "conflicting version requirements for '{}': selected {}, need '{}'",
                    pkg_name, already.version, spec
                )));
            }
            if is_explicit {
                *reason = InstallReason::Explicit;
            }
            if visited_done.contains(&pkg_name) {
                return Ok(());
            }
        } else {
            if selected.len() >= limits.max_packages {
                return Err(PackageError::LimitExceeded(format!(
                    "transaction exceeds maximum package count ({})",
                    limits.max_packages
                )));
            }
            let reason = if is_explicit {
                InstallReason::Explicit
            } else {
                InstallReason::Dependency
            };
            selected.insert(
                pkg_name.clone(),
                (cand.repo_id.to_string(), cand.pkg.clone(), reason),
            );
        }

        stack.push(pkg_name.clone());
        stack_set.insert(pkg_name.clone());

        let deps = cand.pkg.parsed_depends()?;
        for dep in &deps {
            visit(
                dep,
                false,
                depth + 1,
                repos,
                system_installed,
                active_installed,
                scope,
                limits,
                selected,
                stack,
                stack_set,
                visited_done,
                topo_order,
                steps,
            )?;
        }

        stack.pop();
        stack_set.remove(&pkg_name);
        if visited_done.insert(pkg_name.clone()) {
            topo_order.push(pkg_name);
        }
        Ok(())
    }

    for req in &parsed_reqs {
        visit(
            req,
            true,
            0,
            repos,
            system_installed,
            active_installed,
            scope,
            limits,
            &mut selected,
            &mut stack,
            &mut stack_set,
            &mut visited_done,
            &mut topo_order,
            &mut steps,
        )?;
    }

    // Determine installed packages explicitly replaced by `replaces` in selected packages.
    // Enforce the same protected-slot & reverse-dependency guarantees as `resolve_removal`!
    let mut replaced_names: BTreeSet<String> = BTreeSet::new();
    let mut replaced_removed: Vec<InstalledPackageRecord> = Vec::new();
    for (_, pkg, _) in selected.values() {
        for rep_spec in pkg.parsed_replaces()? {
            for inst in active_installed {
                if inst.name != pkg.name
                    && !selected.contains_key(&inst.name)
                    && inst.satisfies(&rep_spec)
                    && replaced_names.insert(inst.name.clone())
                {
                    if matches!(
                        inst.role,
                        PackageTargetRole::OsSlot | PackageTargetRole::Kernel
                    ) && (inst.active || inst.blessed_fallback)
                    {
                        return Err(PackageError::ProtectedSlot(inst.name.clone()));
                    }
                    replaced_removed.push(inst.clone());
                }
            }
        }
    }

    // Pairwise conflict checks among newly selected packages.
    let selected_vec: Vec<&PackageDescriptor> = selected.values().map(|(_, p, _)| p).collect();
    for a in &selected_vec {
        let a_conflicts = a.parsed_conflicts()?;
        for b in &selected_vec {
            if a.name == b.name {
                continue;
            }
            for c in &a_conflicts {
                if b.satisfies(c) {
                    return Err(PackageError::Conflict(format!(
                        "'{}' conflicts with '{}' (rule '{}')",
                        a.name, b.name, c
                    )));
                }
            }
        }
    }

    // Conflict checks between newly selected packages and remaining already-installed packages.
    let remaining_installed: Vec<&InstalledPackageRecord> = active_installed
        .iter()
        .filter(|inst| !selected.contains_key(&inst.name) && !replaced_names.contains(&inst.name))
        .collect();
    for a in &selected_vec {
        let a_conflicts = a.parsed_conflicts()?;
        for inst in &remaining_installed {
            for c in &a_conflicts {
                if inst.satisfies(c) {
                    return Err(PackageError::Conflict(format!(
                        "'{}' conflicts with installed package '{}' (rule '{}')",
                        a.name, inst.name, c
                    )));
                }
            }
            for raw_c in &inst.conflicts {
                let c = DepSpec::parse(raw_c)?;
                if a.satisfies(&c) {
                    return Err(PackageError::Conflict(format!(
                        "installed package '{}' conflicts with '{}' (rule '{}')",
                        inst.name, a.name, c
                    )));
                }
            }
        }
    }

    // Validate that the complete resulting installed set still satisfies every dependency of
    // remaining already-installed packages (e.g., if `replaces` removed a dependency or an
    // upgraded package no longer satisfies an existing reverse-dependency version constraint).
    for inst in &remaining_installed {
        for raw_dep in &inst.depends {
            let dep = DepSpec::parse(raw_dep)?;
            let satisfied_by_selected = selected_vec.iter().any(|p| p.satisfies(&dep));
            let satisfied_by_remaining = remaining_installed.iter().any(|r| r.satisfies(&dep));
            let satisfied_by_system = scope == InstallScope::User
                && system_installed.iter().any(|r| r.satisfies(&dep));
            if !satisfied_by_selected && !satisfied_by_remaining && !satisfied_by_system {
                return Err(PackageError::ReverseDependency {
                    target: dep.name,
                    required_by: vec![inst.name.clone()],
                });
            }
        }
    }

    // Build deterministic topological plan.
    let mut ordered = Vec::with_capacity(topo_order.len());
    for name in topo_order {
        if let Some((repo_id, descriptor, reason)) = selected.remove(&name) {
            let prev = active_installed
                .iter()
                .find(|r| r.name == descriptor.name)
                .cloned();
            let final_reason = match (&prev, reason) {
                (Some(p), InstallReason::Dependency) if p.reason == InstallReason::Explicit => {
                    InstallReason::Explicit
                }
                (_, r) => r,
            };
            ordered.push(PlannedPackage {
                repo_id,
                descriptor,
                reason: final_reason,
                replaces: prev,
            });
        }
    }

    Ok(InstallPlan {
        ordered,
        replaced_removed,
    })
}

/// Compute a coherent system upgrade plan (`pacman -Syu`): finds every installed package with a
/// strictly newer version in verified repositories and resolves the full dependency closure.
pub fn resolve_system_upgrade(
    repos: &[RepoIndex],
    system_installed: &[InstalledPackageRecord],
    user_installed: &[InstalledPackageRecord],
    scope: InstallScope,
    limits: ResolveLimits,
) -> Result<InstallPlan> {
    let active_installed = match scope {
        InstallScope::System => system_installed,
        InstallScope::User => user_installed,
    };
    let mut upgrade_targets: Vec<String> = Vec::new();
    for inst in active_installed {
        let spec = DepSpec::parse(&inst.name)?;
        if let Ok(cand) = find_best_candidate(&spec, repos, scope)
            && compare_vpick_version(&cand.pkg.version, &inst.version) == Ordering::Greater
        {
            upgrade_targets.push(format!("{}={}", cand.pkg.name, cand.pkg.version));
        }
    }
    if upgrade_targets.is_empty() {
        return Ok(InstallPlan::default());
    }
    resolve_install(
        &upgrade_targets,
        repos,
        system_installed,
        user_installed,
        scope,
        limits,
    )
}

/// Resolve a package removal request (`pacman -R <pkgs...>`), enforcing:
/// 1. Every requested package is installed in `scope`.
/// 2. Protected active/blessed OS slots (`OsSlot`, `Kernel`) cannot be removed.
/// 3. Reverse-dependency check: refuses if any remaining installed package depends on a target!
/// 4. Returns targets in reverse topological order (dependents before dependencies).
pub fn resolve_removal(
    targets: &[String],
    installed: &[InstalledPackageRecord],
    scope: InstallScope,
    protected_slots: &BTreeSet<String>,
) -> Result<RemovalPlan> {
    if targets.is_empty() {
        return Err(PackageError::InvalidFormat(
            "at least one package name is required for removal".into(),
        ));
    }
    let mut target_set: BTreeSet<String> = BTreeSet::new();
    let mut target_records: BTreeMap<String, InstalledPackageRecord> = BTreeMap::new();
    for raw in targets {
        let spec = DepSpec::parse(raw)?;
        let rec = installed
            .iter()
            .find(|r| r.name == spec.name && r.install_scope == scope)
            .ok_or_else(|| {
                PackageError::NotFound(format!(
                    "package '{}' is not installed in {} scope",
                    spec.name,
                    scope.as_str()
                ))
            })?;
        if matches!(
            rec.role,
            PackageTargetRole::OsSlot | PackageTargetRole::Kernel
        ) && (rec.active || rec.blessed_fallback || protected_slots.contains(&rec.name))
        {
            return Err(PackageError::ProtectedSlot(format!(
                "'{}' ({}) is active or a protected fallback OS slot",
                rec.name, rec.version
            )));
        }
        target_set.insert(rec.name.clone());
        target_records.insert(rec.name.clone(), rec.clone());
    }

    let remaining: Vec<&InstalledPackageRecord> = installed
        .iter()
        .filter(|r| !target_set.contains(&r.name))
        .collect();

    // Check every remaining installed package's dependencies against remaining packages.
    for target_name in &target_set {
        let target_rec = &target_records[target_name];
        let mut broken_by = Vec::new();
        for rem in &remaining {
            for raw_dep in &rem.depends {
                let dep = DepSpec::parse(raw_dep)?;
                if target_rec.satisfies(&dep)
                    && !remaining.iter().any(|other| other.satisfies(&dep))
                {
                    broken_by.push(rem.name.clone());
                    break;
                }
            }
        }
        if !broken_by.is_empty() {
            broken_by.sort();
            return Err(PackageError::ReverseDependency {
                target: target_name.clone(),
                required_by: broken_by,
            });
        }
    }

    // Order removals so dependents are removed before their dependencies.
    let mut ordered = Vec::with_capacity(target_records.len());
    let mut visited = BTreeSet::new();
    fn emit_post(
        name: &str,
        records: &BTreeMap<String, InstalledPackageRecord>,
        visited: &mut BTreeSet<String>,
        out: &mut Vec<InstalledPackageRecord>,
    ) {
        if !visited.insert(name.to_string()) {
            return;
        }
        if let Some(rec) = records.get(name) {
            // Find any target in `records` that depends on `rec` and remove it FIRST.
            for (other_name, other) in records {
                if other_name == name {
                    continue;
                }
                let depends_on_rec = other.depends.iter().any(|raw| {
                    DepSpec::parse(raw)
                        .ok()
                        .is_some_and(|d| rec.satisfies(&d))
                });
                if depends_on_rec {
                    emit_post(other_name, records, visited, out);
                }
            }
            out.push(rec.clone());
        }
    }
    let names: Vec<String> = target_records.keys().cloned().collect();
    for name in names {
        emit_post(&name, &target_records, &mut visited, &mut ordered);
    }

    Ok(RemovalPlan { to_remove: ordered })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::{PKG_INDEX_FORMAT, PKG_INDEX_SCHEMA_VERSION};

    fn pkg(
        name: &str,
        ver: &str,
        kind: DdiKind,
        deps: &[&str],
        conflicts: &[&str],
    ) -> PackageDescriptor {
        let role = PackageTargetRole::from_ddi_kind(kind).unwrap();
        PackageDescriptor {
            name: name.into(),
            version: ver.into(),
            arch: "wasm32".into(),
            ddi_kind: kind,
            role,
            scope: CatalogScope::OfficialPublic,
            manifest_sha384: os_image::sha384_hex(format!("m-{name}-{ver}").as_bytes()),
            root_sha384: os_image::sha384_hex(format!("r-{name}-{ver}").as_bytes()),
            raw_size_bytes: 512,
            release_seq: Some(1),
            description: None,
            depends: deps.iter().map(|s| (*s).to_string()).collect(),
            provides: vec![],
            conflicts: conflicts.iter().map(|s| (*s).to_string()).collect(),
            replaces: vec![],
            entrypoints: vec![],
            declared_grants: vec![],
            files: vec![],
            raw_file: None,
            manifest_file: None,
            sig_file: None,
            delegation_file: None,
            kernel_file: None,
            kernel_sig_file: None,
            initramfs_file: None,
            initramfs_sig_file: None,
            user_installable: kind == DdiKind::App,
        }
    }

    fn repo(packages: Vec<PackageDescriptor>) -> RepoIndex {
        RepoIndex {
            format: PKG_INDEX_FORMAT.into(),
            version: PKG_INDEX_SCHEMA_VERSION,
            repo_id: "core".into(),
            scope: CatalogScope::OfficialPublic,
            publisher: "root".into(),
            publisher_key_id: None,
            key_epoch: None,
            repo_generation: 1,
            created_at: 1000,
            expires_at: 2000,
            trust_epoch: 1,
            min_release_seq: 1,
            packages,
        }
    }

    fn installed(p: &PackageDescriptor, scope: InstallScope) -> InstalledPackageRecord {
        InstalledPackageRecord {
            name: p.name.clone(),
            version: p.version.clone(),
            arch: p.arch.clone(),
            ddi_kind: p.ddi_kind,
            role: p.role,
            scope: p.scope,
            install_scope: scope,
            repo_id: "core".into(),
            reason: InstallReason::Explicit,
            manifest_sha384: p.manifest_sha384.clone(),
            root_sha384: p.root_sha384.clone(),
            ddi_path: format!("/var/lib/extensions/{}_{}.raw", p.name, p.version),
            launcher_path: None,
            bls_entry_id: None,
            slot_volume_id: None,
            active: true,
            pending_reboot: false,
            blessed_fallback: false,
            installed_at: 1000,
            release_seq: p.release_seq,
            description: None,
            depends: p.depends.clone(),
            provides: p.provides.clone(),
            conflicts: p.conflicts.clone(),
            files: vec![],
            entrypoints: p.entrypoints.clone(),
            declared_grants: p.declared_grants.clone(),
        }
    }

    #[test]
    fn resolves_topological_order_detects_cycles_conflicts_scope_and_reverse_deps() {
        let p_lib = pkg("libpcre", "1.2.0", DdiKind::Sysext, &[], &[]);
        let p_rg = pkg("ripgrep", "14.1.0", DdiKind::Sysext, &["libpcre>=1.0"], &[]);
        let p_conf = pkg("alt-grep", "1.0.0", DdiKind::Sysext, &[], &["ripgrep"]);
        let p_cyc_a = pkg("cyc-a", "1.0", DdiKind::Sysext, &["cyc-b"], &[]);
        let p_cyc_b = pkg("cyc-b", "1.0", DdiKind::Sysext, &["cyc-a"], &[]);
        let p_app = pkg("notes", "1.0.0", DdiKind::App, &["libpcre"], &[]);

        let r = repo(vec![
            p_lib.clone(),
            p_rg.clone(),
            p_conf,
            p_cyc_a,
            p_cyc_b,
            p_app.clone(),
        ]);

        // Deterministic topological order: libpcre strictly before ripgrep!
        let plan = resolve_install(
            &["ripgrep".into()],
            &[r.clone()],
            &[],
            &[],
            InstallScope::System,
            ResolveLimits::default(),
        )
        .unwrap();
        let names: Vec<&str> = plan
            .ordered
            .iter()
            .map(|p| p.descriptor.name.as_str())
            .collect();
        assert_eq!(names, vec!["libpcre", "ripgrep"]);

        // Cycle rejected cleanly.
        let cyc_err = resolve_install(
            &["cyc-a".into()],
            &[r.clone()],
            &[],
            &[],
            InstallScope::System,
            ResolveLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(cyc_err, PackageError::DependencyCycle(_)));

        // Conflict rejected cleanly.
        let conf_err = resolve_install(
            &["ripgrep".into(), "alt-grep".into()],
            &[r.clone()],
            &[],
            &[],
            InstallScope::System,
            ResolveLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(conf_err, PackageError::Conflict(_)));

        // User scope rejects Sysext, allows App whose dep is already in system_installed!
        let user_sysext_err = resolve_install(
            &["ripgrep".into()],
            &[r.clone()],
            &[],
            &[],
            InstallScope::User,
            ResolveLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(user_sysext_err, PackageError::ScopeViolation(_)));

        let sys_inst = vec![
            installed(&p_lib, InstallScope::System),
            installed(&p_rg, InstallScope::System),
        ];
        let user_app_plan = resolve_install(
            &["notes".into()],
            &[r.clone()],
            &sys_inst,
            &[],
            InstallScope::User,
            ResolveLimits::default(),
        )
        .unwrap();
        assert_eq!(user_app_plan.ordered.len(), 1);
        assert_eq!(user_app_plan.ordered[0].descriptor.name, "notes");

        // User package NEVER satisfies a system dependency!
        let user_inst = vec![installed(&p_app, InstallScope::User)];
        let p_sys_needs_notes = pkg("sys-wrapper", "1.0", DdiKind::Sysext, &["notes"], &[]);
        let r2 = repo(vec![p_sys_needs_notes]);
        assert!(matches!(
            resolve_install(
                &["sys-wrapper".into()],
                &[r2],
                &sys_inst,
                &user_inst,
                InstallScope::System,
                ResolveLimits::default(),
            ),
            Err(PackageError::DependencyUnsatisfied(_))
        ));

        // Reverse-dependency guard refuses removing libpcre while ripgrep depends on it.
        let rem_err = resolve_removal(
            &["libpcre".into()],
            &sys_inst,
            InstallScope::System,
            &BTreeSet::new(),
        )
        .unwrap_err();
        assert!(matches!(
            rem_err,
            PackageError::ReverseDependency { ref target, ref required_by }
                if target == "libpcre" && required_by == &vec!["ripgrep".to_string()]
        ));

        // Removing both succeeds with dependent (`ripgrep`) removed before `libpcre`.
        let rem_ok = resolve_removal(
            &["libpcre".into(), "ripgrep".into()],
            &sys_inst,
            InstallScope::System,
            &BTreeSet::new(),
        )
        .unwrap();
        let rem_names: Vec<&str> = rem_ok.to_remove.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(rem_names, vec!["ripgrep", "libpcre"]);
    }
}
