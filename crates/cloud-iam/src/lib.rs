//! Cloud Tenancy & GCP-Style IAM Control Plane Engine (`#116` Track B).
//!
//! Pure, runtime-agnostic domain crate depended on only by the Cloudflare Worker control plane
//! (`crates/worker`) and Cloud CLIs (`crates/utilities`), keeping `crates/abi` strictly limited
//! to OS syscall / device-ioctl / wire-boundary contracts.
pub mod iam;
pub mod identity;
pub mod tenancy;
