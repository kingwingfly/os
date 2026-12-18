#![forbid(unsafe_code)]
//! Pure-Rust immutable DDI package repository index verification, bounded dependency & conflict
//! resolver, `pacman.conf` parser, isolated `DdiKind::App` launch descriptors, and crash-safe
//! transactional deployment journal shared across `pacman`, `pacstrap`, and `updatectl`.
//!
//! Portable across `wasm32-wasip1`, `wasm32-unknown-unknown`, and native Linux with zero DOM,
//! zero `aws-lc-sys`, zero native GUI, and zero TPM2 dependencies.

pub mod app_launch;
pub mod config;
pub mod deployment;
pub mod error;
pub mod index;
pub mod resolver;

pub use app_launch::{AppLaunchDescriptor, AppMountPolicy, audit_app_ddi_paths};
pub use config::{PacmanConfig, RepoConfig, RepoServer};
pub use deployment::{
    DeploymentJournalEntry, DeploymentJournalStore, DeploymentLockGuard, DeploymentState,
    PublishedArtifact, RemovedArtifact,
};
pub use error::{PackageError, Result};
pub use os_image::PublisherPin;
pub use index::{
    AppEntrypoint, DEFAULT_INDEX_TTL_CEILING_SECS, DepSpec, IndexFreshnessPolicy,
    IndexFreshnessReport, MAX_CLOCK_SKEW_SECS, MAX_DEPS_PER_PACKAGE, MAX_INDEX_PACKAGES,
    MAX_PKG_INDEX_BYTES, PKG_INDEX_FORMAT, PKG_INDEX_SCHEMA_VERSION, PackageDescriptor,
    PackageTargetRole, RepoIndex, VerifiedRepoIndex, VersionOp, repo_index_transcript,
    verify_repo_index, verify_trust_anchor_bytes,
};
#[cfg(feature = "signing")]
pub use index::sign_repo_index;
pub use resolver::{
    InstallPlan, InstallReason, InstallScope, InstalledPackageRecord, PlannedPackage, RemovalPlan,
    ResolveLimits, resolve_install, resolve_removal, resolve_system_upgrade,
};
