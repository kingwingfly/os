//! Key Derivation Functions (Argon2id, Argon2i, PBKDF2) and LUKS2 digest verification.
//!
//! Enforces strict [`KdfLimits`] before allocating Argon2 memory or running PBKDF2 loops so
//! untrusted LUKS2 headers cannot cause OOM or CPU DoS on `wasm32` or native hosts.

use crate::Luks2Error;
use argon2::{Algorithm, Argon2, Params, Version};
use hmac::Hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Default Argon2id memory cost on format (`32 MiB` = `32_768 KiB`, ~80-200 ms in release WASM).
pub const DEFAULT_ARGON2_MEMORY_KIB: u32 = 32_768;
/// Default Argon2id time cost (iterations) on format.
pub const DEFAULT_ARGON2_TIME: u32 = 4;
/// Default Argon2id parallelism (threads/lanes) on format.
pub const DEFAULT_ARGON2_CPUS: u32 = 1;

/// Default PBKDF2 iterations on format when PBKDF2 is explicitly selected.
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 100_000;

/// Default LUKS2 digest PBKDF2 iterations (matches Linux `cryptsetup` standard `1000`).
pub const DEFAULT_DIGEST_ITERATIONS: u32 = 1000;

/// Default KDF and digest salt length in bytes (`32` bytes, matching Linux `cryptsetup`).
pub const DEFAULT_SALT_LEN: usize = 32;

/// Default SHA-512 digest length in bytes (`64` bytes, matching Linux `cryptsetup --hash sha512`).
pub const SHA512_DIGEST_LEN: usize = 64;

/// Key derivation parameters for formatting or inspecting a LUKS2 keyslot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum KdfParams {
    Argon2id {
        time: u32,
        #[serde(rename = "memory")]
        memory_kib: u32,
        cpus: u32,
    },
    Argon2i {
        time: u32,
        #[serde(rename = "memory")]
        memory_kib: u32,
        cpus: u32,
    },
    Pbkdf2 {
        hash: String,
        iterations: u32,
    },
}

impl KdfParams {
    /// Recommended format default: `argon2id` (`32 MiB`, `4` iterations, `1` thread).
    pub const fn default_argon2id() -> Self {
        Self::Argon2id {
            time: DEFAULT_ARGON2_TIME,
            memory_kib: DEFAULT_ARGON2_MEMORY_KIB,
            cpus: DEFAULT_ARGON2_CPUS,
        }
    }

    /// Standard PBKDF2-HMAC-SHA512 format parameters (`100_000` iterations).
    pub fn default_pbkdf2() -> Self {
        Self::Pbkdf2 {
            hash: "sha512".to_string(),
            iterations: DEFAULT_PBKDF2_ITERATIONS,
        }
    }

    /// Canonical LUKS2 KDF type string (`"argon2id"`, `"argon2i"`, or `"pbkdf2"`).
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Argon2id { .. } => "argon2id",
            Self::Argon2i { .. } => "argon2i",
            Self::Pbkdf2 { .. } => "pbkdf2",
        }
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::default_argon2id()
    }
}

/// Resource bounds enforced before allocating KDF RAM or running KDF iterations,
/// both per keyslot and cumulatively across all keyslots tried during a single unlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfLimits {
    /// Maximum Argon2 memory in KiB per keyslot (`262_144` = 256 MiB on `wasm32`, `1_048_576` = 1 GiB on 64-bit).
    pub max_memory_kib: u32,
    /// Maximum Argon2 time cost (iterations) per keyslot.
    pub max_time: u32,
    /// Maximum Argon2 parallelism (lanes/threads) per keyslot.
    pub max_cpus: u32,
    /// Minimum allowed PBKDF2 iterations.
    pub min_pbkdf2_iterations: u32,
    /// Maximum allowed PBKDF2 iterations per keyslot or digest.
    pub max_pbkdf2_iterations: u32,
    /// Maximum number of active keyslots evaluated in a single unlock attempt.
    pub max_keyslots_tried: usize,
    /// Maximum cumulative Argon2 memory (`sum(memory_kib)`) across all keyslots in one unlock.
    pub max_total_argon2_memory_kib: u64,
    /// Maximum cumulative Argon2 work (`sum(memory_kib * time)`) across all keyslots in one unlock.
    pub max_total_argon2_work_kib_iters: u64,
    /// Maximum cumulative PBKDF2 iterations (keyslot + digest) across all keyslots in one unlock.
    pub max_total_pbkdf2_iterations: u64,
}

impl Default for KdfLimits {
    fn default() -> Self {
        #[cfg(target_arch = "wasm32")]
        let (max_memory_kib, max_total_argon2_memory_kib, max_total_argon2_work_kib_iters) = (
            262_144u32,    // 256 MiB per-slot wasm32 OOM guard
            524_288u64,    // 512 MiB cumulative across slots
            4_194_304u64,  // 4 GiB-iterations cumulative across slots
        );
        #[cfg(not(target_arch = "wasm32"))]
        let (max_memory_kib, max_total_argon2_memory_kib, max_total_argon2_work_kib_iters) = (
            1_048_576u32,   // 1 GiB per-slot native guard
            2_097_152u64,   // 2 GiB cumulative across slots
            16_777_216u64,  // 16 GiB-iterations cumulative across slots
        );

        Self {
            max_memory_kib,
            max_time: 64,
            max_cpus: 16,
            min_pbkdf2_iterations: 1,
            max_pbkdf2_iterations: 5_000_000,
            max_keyslots_tried: 8,
            max_total_argon2_memory_kib,
            max_total_argon2_work_kib_iters,
            max_total_pbkdf2_iterations: 10_000_000,
        }
    }
}

/// Cumulative resource budget tracker across keyslot unlock attempts in a single `open_from_reader`.
#[derive(Clone, Copy, Debug)]
pub struct KdfUnlockBudget {
    limits: KdfLimits,
    keyslots_tried: usize,
    total_argon2_memory_kib: u64,
    total_argon2_work_kib_iters: u64,
    total_pbkdf2_iterations: u64,
}

impl KdfUnlockBudget {
    pub const fn new(limits: KdfLimits) -> Self {
        Self {
            limits,
            keyslots_tried: 0,
            total_argon2_memory_kib: 0,
            total_argon2_work_kib_iters: 0,
            total_pbkdf2_iterations: 0,
        }
    }

    pub const fn keyslots_exhausted(&self) -> bool {
        self.keyslots_tried >= self.limits.max_keyslots_tried
    }

    /// Validate per-slot and cumulative limits for one candidate keyslot + digest before running
    /// expensive KDF work. Updates cumulative counters only when all bounds pass.
    pub fn try_reserve(
        &mut self,
        params: &KdfParams,
        digest_iterations: u32,
    ) -> Result<(), Luks2Error> {
        self.limits.validate(params)?;
        self.limits
            .validate_pbkdf2_iterations(digest_iterations, "digest PBKDF2")?;

        let next_slots = self
            .keyslots_tried
            .checked_add(1)
            .ok_or_else(|| Luks2Error::KdfLimitExceeded("keyslot attempt count overflow".into()))?;
        if next_slots > self.limits.max_keyslots_tried {
            return Err(Luks2Error::KdfLimitExceeded(format!(
                "aggregate keyslot unlock budget exceeded (max {} keyslots tried)",
                self.limits.max_keyslots_tried
            )));
        }

        let mut next_argon2_mem = self.total_argon2_memory_kib;
        let mut next_argon2_work = self.total_argon2_work_kib_iters;
        let mut next_pbkdf2 = self
            .total_pbkdf2_iterations
            .checked_add(u64::from(digest_iterations))
            .ok_or_else(|| Luks2Error::KdfLimitExceeded("aggregate PBKDF2 iteration overflow".into()))?;

        match params {
            KdfParams::Argon2id {
                time, memory_kib, ..
            }
            | KdfParams::Argon2i {
                time, memory_kib, ..
            } => {
                let mem = u64::from(*memory_kib);
                let work = mem
                    .checked_mul(u64::from(*time))
                    .ok_or_else(|| Luks2Error::KdfLimitExceeded("Argon2 work overflow".into()))?;
                next_argon2_mem = next_argon2_mem.checked_add(mem).ok_or_else(|| {
                    Luks2Error::KdfLimitExceeded("aggregate Argon2 memory overflow".into())
                })?;
                next_argon2_work = next_argon2_work.checked_add(work).ok_or_else(|| {
                    Luks2Error::KdfLimitExceeded("aggregate Argon2 work overflow".into())
                })?;
                if next_argon2_mem > self.limits.max_total_argon2_memory_kib {
                    return Err(Luks2Error::KdfLimitExceeded(format!(
                        "aggregate Argon2 memory {next_argon2_mem} KiB exceeds unlock budget {} KiB",
                        self.limits.max_total_argon2_memory_kib
                    )));
                }
                if next_argon2_work > self.limits.max_total_argon2_work_kib_iters {
                    return Err(Luks2Error::KdfLimitExceeded(format!(
                        "aggregate Argon2 work {next_argon2_work} KiB*iters exceeds unlock budget {}",
                        self.limits.max_total_argon2_work_kib_iters
                    )));
                }
            }
            KdfParams::Pbkdf2 { iterations, .. } => {
                next_pbkdf2 = next_pbkdf2
                    .checked_add(u64::from(*iterations))
                    .ok_or_else(|| {
                        Luks2Error::KdfLimitExceeded("aggregate PBKDF2 iteration overflow".into())
                    })?;
            }
        }

        if next_pbkdf2 > self.limits.max_total_pbkdf2_iterations {
            return Err(Luks2Error::KdfLimitExceeded(format!(
                "aggregate PBKDF2 iterations {next_pbkdf2} exceeds unlock budget {}",
                self.limits.max_total_pbkdf2_iterations
            )));
        }

        self.keyslots_tried = next_slots;
        self.total_argon2_memory_kib = next_argon2_mem;
        self.total_argon2_work_kib_iters = next_argon2_work;
        self.total_pbkdf2_iterations = next_pbkdf2;
        Ok(())
    }
}

impl KdfLimits {
    /// Validate KDF parameters against these limits before running the KDF.
    pub fn validate(&self, params: &KdfParams) -> Result<(), Luks2Error> {
        match params {
            KdfParams::Argon2id {
                time,
                memory_kib,
                cpus,
            }
            | KdfParams::Argon2i {
                time,
                memory_kib,
                cpus,
            } => {
                if *time == 0 || *time > self.max_time {
                    return Err(Luks2Error::KdfLimitExceeded(format!(
                        "Argon2 time cost {time} out of allowed range 1..={}",
                        self.max_time
                    )));
                }
                if *cpus == 0 || *cpus > self.max_cpus {
                    return Err(Luks2Error::KdfLimitExceeded(format!(
                        "Argon2 cpus {cpus} out of allowed range 1..={}",
                        self.max_cpus
                    )));
                }
                let min_mem = cpus.saturating_mul(8);
                if *memory_kib < min_mem || *memory_kib > self.max_memory_kib {
                    return Err(Luks2Error::KdfLimitExceeded(format!(
                        "Argon2 memory {memory_kib} KiB out of allowed range {min_mem}..={}",
                        self.max_memory_kib
                    )));
                }
                Ok(())
            }
            KdfParams::Pbkdf2 { hash, iterations } => {
                validate_pbkdf2_hash(hash)?;
                self.validate_pbkdf2_iterations(*iterations, "keyslot PBKDF2")
            }
        }
    }

    /// Validate a PBKDF2 iteration count (for keyslot or digest).
    pub fn validate_pbkdf2_iterations(
        &self,
        iterations: u32,
        context: &str,
    ) -> Result<(), Luks2Error> {
        let min_iters = self.min_pbkdf2_iterations.max(1);
        if iterations < min_iters || iterations > self.max_pbkdf2_iterations {
            return Err(Luks2Error::KdfLimitExceeded(format!(
                "{context} iterations {iterations} out of allowed range {min_iters}..={}",
                self.max_pbkdf2_iterations
            )));
        }
        Ok(())
    }
}

pub(crate) fn validate_pbkdf2_hash(hash: &str) -> Result<(), Luks2Error> {
    match hash {
        "sha512" => Ok(()),
        other => Err(Luks2Error::Unsupported(format!(
            "unsupported PBKDF2 hash '{other}' (only 'sha512' is supported)"
        ))),
    }
}

/// Derive `out_len` key bytes from `passphrase` and `salt` using `params`, enforcing `limits`.
pub fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    params: &KdfParams,
    out_len: usize,
    limits: &KdfLimits,
) -> Result<Zeroizing<Vec<u8>>, Luks2Error> {
    if out_len == 0 || out_len > 1024 {
        return Err(Luks2Error::InvalidArgument(format!(
            "invalid KDF output length {out_len}"
        )));
    }
    if salt.len() < 8 || salt.len() > 1024 {
        return Err(Luks2Error::InvalidHeader(format!(
            "KDF salt length {} bytes out of allowed range 8..=1024",
            salt.len()
        )));
    }
    limits.validate(params)?;

    let mut out = Zeroizing::new(vec![0u8; out_len]);
    match params {
        KdfParams::Argon2id {
            time,
            memory_kib,
            cpus,
        } => {
            derive_argon2(
                Algorithm::Argon2id,
                *memory_kib,
                *time,
                *cpus,
                passphrase,
                salt,
                &mut out,
            )?;
        }
        KdfParams::Argon2i {
            time,
            memory_kib,
            cpus,
        } => {
            derive_argon2(
                Algorithm::Argon2i,
                *memory_kib,
                *time,
                *cpus,
                passphrase,
                salt,
                &mut out,
            )?;
        }
        KdfParams::Pbkdf2 { hash, iterations } => {
            derive_pbkdf2(hash, *iterations, passphrase, salt, &mut out)?;
        }
    }
    Ok(out)
}

fn derive_argon2(
    algorithm: Algorithm,
    memory_kib: u32,
    time: u32,
    cpus: u32,
    passphrase: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), Luks2Error> {
    let params = Params::new(memory_kib, time, cpus, Some(out.len()))
        .map_err(|e| Luks2Error::InvalidHeader(format!("invalid Argon2 parameters: {e}")))?;
    let block_count = params.block_count();
    let mut raw_blocks: Vec<argon2::Block> = Vec::new();
    raw_blocks.try_reserve_exact(block_count).map_err(|_| {
        Luks2Error::KdfLimitExceeded(format!(
            "failed to allocate {block_count} KiB Argon2 scratch memory"
        ))
    })?;
    raw_blocks.resize(block_count, argon2::Block::new());
    let mut blocks = Zeroizing::new(raw_blocks);
    let ctx = Argon2::new(algorithm, Version::V0x13, params);
    ctx.hash_password_into_with_memory(passphrase, salt, out, &mut blocks)
        .map_err(|e| Luks2Error::Kdf(format!("Argon2 derivation failed: {e}")))
}

fn derive_pbkdf2(
    hash: &str,
    iterations: u32,
    password: &[u8],
    salt: &[u8],
    out: &mut [u8],
) -> Result<(), Luks2Error> {
    match hash {
        "sha512" => pbkdf2::pbkdf2::<Hmac<Sha512>>(password, salt, iterations, out)
            .map_err(|e| Luks2Error::Kdf(format!("PBKDF2-HMAC-SHA512 failed: {e}"))),
        other => Err(Luks2Error::Unsupported(format!(
            "unsupported PBKDF2 hash '{other}' (only 'sha512' is supported)"
        ))),
    }
}

/// Compute a LUKS2 PBKDF2 volume-key digest.
pub fn compute_pbkdf2_digest(
    volume_key: &[u8],
    salt: &[u8],
    hash: &str,
    iterations: u32,
    digest_len: usize,
    limits: &KdfLimits,
) -> Result<Zeroizing<Vec<u8>>, Luks2Error> {
    validate_pbkdf2_hash(hash)?;
    limits.validate_pbkdf2_iterations(iterations, "digest PBKDF2")?;
    if !(20..=64).contains(&digest_len) {
        return Err(Luks2Error::InvalidHeader(format!(
            "invalid LUKS2 digest length: {digest_len} (expected 20..=64)"
        )));
    }
    if salt.is_empty() || salt.len() > 1024 {
        return Err(Luks2Error::InvalidHeader(format!(
            "invalid LUKS2 digest salt length: {} bytes",
            salt.len()
        )));
    }
    let mut out = Zeroizing::new(vec![0u8; digest_len]);
    derive_pbkdf2(hash, iterations, volume_key, salt, &mut out)?;
    Ok(out)
}

/// Verify a candidate volume key against an expected LUKS2 PBKDF2 digest in constant time.
pub fn verify_pbkdf2_digest(
    volume_key: &[u8],
    salt: &[u8],
    hash: &str,
    iterations: u32,
    expected_digest: &[u8],
    limits: &KdfLimits,
) -> Result<bool, Luks2Error> {
    let computed = compute_pbkdf2_digest(
        volume_key,
        salt,
        hash,
        iterations,
        expected_digest.len(),
        limits,
    )?;
    Ok(bool::from(computed.as_slice().ct_eq(expected_digest)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_limits_reject_excessive_argon2_and_pbkdf2() {
        let limits = KdfLimits {
            max_memory_kib: 65_536,
            max_time: 10,
            max_cpus: 4,
            min_pbkdf2_iterations: 1,
            max_pbkdf2_iterations: 10_000,
            ..Default::default()
        };
        let salt = [0x42u8; 32];

        // Memory too high
        let err = derive_key(
            b"pass",
            &salt,
            &KdfParams::Argon2id {
                time: 4,
                memory_kib: 65_537,
                cpus: 1,
            },
            64,
            &limits,
        )
        .unwrap_err();
        assert!(matches!(err, Luks2Error::KdfLimitExceeded(_)));

        // Time too high
        let err = derive_key(
            b"pass",
            &salt,
            &KdfParams::Argon2id {
                time: 11,
                memory_kib: 1024,
                cpus: 1,
            },
            64,
            &limits,
        )
        .unwrap_err();
        assert!(matches!(err, Luks2Error::KdfLimitExceeded(_)));

        // CPUs too high
        let err = derive_key(
            b"pass",
            &salt,
            &KdfParams::Argon2id {
                time: 4,
                memory_kib: 1024,
                cpus: 5,
            },
            64,
            &limits,
        )
        .unwrap_err();
        assert!(matches!(err, Luks2Error::KdfLimitExceeded(_)));

        // PBKDF2 iterations too high
        let err = derive_key(
            b"pass",
            &salt,
            &KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 10_001,
            },
            64,
            &limits,
        )
        .unwrap_err();
        assert!(matches!(err, Luks2Error::KdfLimitExceeded(_)));

        // Digest iterations too high
        let err = verify_pbkdf2_digest(
            &[1u8; 64],
            &salt,
            "sha512",
            10_001,
            &[0u8; 64],
            &limits,
        )
        .unwrap_err();
        assert!(matches!(err, Luks2Error::KdfLimitExceeded(_)));
    }

    #[test]
    fn pbkdf2_strictly_rejects_sha256_on_derive_and_digest() {
        let limits = KdfLimits::default();
        let salt = [0x42u8; 32];
        assert!(matches!(
            derive_key(
                b"pass",
                &salt,
                &KdfParams::Pbkdf2 {
                    hash: "sha256".into(),
                    iterations: 1000,
                },
                64,
                &limits,
            ),
            Err(Luks2Error::Unsupported(_))
        ));
        assert!(matches!(
            compute_pbkdf2_digest(&[1u8; 64], &salt, "sha256", 1000, 32, &limits),
            Err(Luks2Error::Unsupported(_))
        ));
        assert!(matches!(
            verify_pbkdf2_digest(&[1u8; 64], &salt, "sha256", 1000, &[0u8; 32], &limits),
            Err(Luks2Error::Unsupported(_))
        ));
    }

    #[test]
    fn pbkdf2_digest_verify_constant_time_roundtrip() {
        let limits = KdfLimits::default();
        let vk = [0x7eu8; 64];
        let salt = [0x19u8; 32];
        let digest =
            compute_pbkdf2_digest(&vk, &salt, "sha512", 1000, SHA512_DIGEST_LEN, &limits)
                .unwrap();
        assert_eq!(digest.len(), 64);
        assert!(
            verify_pbkdf2_digest(&vk, &salt, "sha512", 1000, &digest, &limits).unwrap()
        );

        let mut wrong_vk = vk;
        wrong_vk[0] ^= 1;
        assert!(
            !verify_pbkdf2_digest(&wrong_vk, &salt, "sha512", 1000, &digest, &limits).unwrap()
        );
    }

    #[test]
    fn argon2id_and_argon2i_derive_distinct_keys() {
        let limits = KdfLimits::default();
        let salt = [0x33u8; 32];
        let k_id = derive_key(
            b"secret",
            &salt,
            &KdfParams::Argon2id {
                time: 2,
                memory_kib: 1024,
                cpus: 1,
            },
            64,
            &limits,
        )
        .unwrap();
        let k_i = derive_key(
            b"secret",
            &salt,
            &KdfParams::Argon2i {
                time: 2,
                memory_kib: 1024,
                cpus: 1,
            },
            64,
            &limits,
        )
        .unwrap();
        assert_eq!(k_id.len(), 64);
        assert_eq!(k_i.len(), 64);
        assert_ne!(k_id.as_slice(), k_i.as_slice());
    }
}
