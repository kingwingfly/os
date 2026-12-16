#![forbid(unsafe_code)]
//! WASI-safe `/dev/tpm-ctl` ioctl client (`0x5457_0801..=0x5457_0808`) and testable
//! [`TpmCtlBackend`] abstraction (Phase 6 #137).
//!
//! Strictly communicates with the kernel `/dev/tpm-ctl` character device via `abi::Call::Open`
//! and `abi::Call::Ioctl` — zero native TPM2 or `aws-lc-sys` dependencies ever enter
//! `crates/utilities`.

use crate::bless_boot::{abi_err_io, errno_io};
use abi::Errno;
use abi::tpm_ctl::{
    AttestationBackend as _, PcrBank, SoftwareVault, TPM_CTL_DEVICE, TPM_IOC_EVENT_LOG,
    TPM_IOC_MEASURE, TPM_IOC_PCRLOCK_UPDATE, TPM_IOC_QUOTE, TPM_IOC_READ_PCRS, TPM_IOC_SEAL,
    TPM_IOC_STATUS, TPM_IOC_UNSEAL, TpmEventLogResp, TpmMeasureReq, TpmMeasureResp,
    TpmPcrlockUpdateReq, TpmPcrlockUpdateResp, TpmQuoteReq, TpmQuoteResp, TpmReadPcrsReq,
    TpmReadPcrsResp, TpmSealReq, TpmSealResp, TpmStatusResp, TpmUnsealReq, TpmUnsealResp,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::io;
use zeroize::{Zeroize as _, Zeroizing};

type BatchFn<'a> = dyn Fn(&[abi::Call]) -> io::Result<abi::Results> + 'a;

/// Shared `/dev/tpm-ctl` ioctl backend trait used by `systemd-cryptenroll`, `systemd-repart`,
/// `cryptsetup`, `systemd-creds`, `updatectl`/`systemd-sysupdate`, and `varlinkd`.
pub trait TpmCtlBackend {
    fn status(&mut self) -> io::Result<TpmStatusResp>;
    fn read_pcrs(&mut self, req: &TpmReadPcrsReq) -> io::Result<TpmReadPcrsResp>;
    fn event_log(&mut self) -> io::Result<TpmEventLogResp>;
    fn quote(&mut self, req: &TpmQuoteReq) -> io::Result<TpmQuoteResp>;
    fn measure(&mut self, req: &TpmMeasureReq) -> io::Result<TpmMeasureResp>;
    fn seal(&mut self, req: &TpmSealReq) -> io::Result<TpmSealResp>;
    fn unseal(&mut self, req: &TpmUnsealReq) -> io::Result<TpmUnsealResp>;
    fn pcrlock_update(&mut self, req: &TpmPcrlockUpdateReq) -> io::Result<TpmPcrlockUpdateResp>;
}

/// Format a `/dev/tpm-ctl` I/O error with human-readable POSIX errno context.
pub fn format_tpm_ctl_err(prog: &str, err: &io::Error) -> String {
    match os_posix::errno_of(err) {
        Some(Errno::ENODEV) => {
            format!("{prog}: no active TPM2 hardware device available (ENODEV): {err}")
        }
        Some(Errno::EOPNOTSUPP) => {
            format!("{prog}: TPM2 operation unsupported on this host (EOPNOTSUPP): {err}")
        }
        Some(Errno::EPERM | Errno::EACCES) => {
            format!("{prog}: TPM2 permission or PCR policy denied: {err}")
        }
        Some(Errno::EINVAL) => format!("{prog}: invalid TPM2 request parameters (EINVAL): {err}"),
        Some(errno) => format!("{prog}: {} ({err})", errno.text()),
        None => format!("{prog}: {err}"),
    }
}

/// Query `/dev/tpm-ctl` status, falling back honestly to [`SoftwareVault::status`] if the
/// character device is absent (`ENOENT`/`ENODEV`/`ENOSYS`, e.g. outside a WASI kernel).
pub fn query_status_or_software_vault(backend: &mut dyn TpmCtlBackend) -> io::Result<TpmStatusResp> {
    match backend.status() {
        Ok(resp) => Ok(resp),
        Err(err)
            if matches!(
                os_posix::errno_of(&err),
                Some(Errno::ENOENT | Errno::ENODEV | Errno::ENOSYS)
            ) || err.kind() == io::ErrorKind::NotFound
                || err.kind() == io::ErrorKind::Unsupported =>
        {
            Ok(SoftwareVault::new()
                .status()
                .expect("SoftwareVault::status is infallible"))
        }
        Err(err) => Err(err),
    }
}

/// Seal raw secret bytes via `TPM_IOC_SEAL`, zeroizing all temporary base64 buffers.
pub fn seal_secret_bytes(
    backend: &mut dyn TpmCtlBackend,
    pcrs: &[u8],
    pre_unlock_only: bool,
    purpose: &str,
    plaintext: &[u8],
    use_pcrlock: bool,
) -> io::Result<TpmSealResp> {
    let encoded = Zeroizing::new(BASE64.encode(plaintext));
    let mut req = TpmSealReq {
        pcrs: pcrs.to_vec(),
        pre_unlock_only,
        purpose: purpose.to_owned(),
        plaintext_b64: encoded.as_str().to_owned(),
        use_pcrlock,
    };
    let res = backend.seal(&req);
    req.plaintext_b64.zeroize();
    res
}

/// Unseal a TPM2 blob via `TPM_IOC_UNSEAL`, decoding into [`Zeroizing`] and immediately wiping
/// the base64 plaintext string.
pub fn unseal_secret_bytes(
    backend: &mut dyn TpmCtlBackend,
    req: &TpmUnsealReq,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut resp = backend.unseal(req)?;
    let decoded = BASE64
        .decode(resp.plaintext_b64.as_bytes())
        .map_err(|e| errno_io(Errno::EIO, &format!("invalid unsealed base64 payload: {e}")));
    resp.plaintext_b64.zeroize();
    decoded.map(Zeroizing::new)
}

/// Scrub sensitive string fields (`plaintext_b64`) inside a serialized JSON ioctl argument.
fn scrub_secret_json_fields(val: &mut Value) {
    if let Some(obj) = val.as_object_mut()
        && let Some(Value::String(s)) = obj.get_mut("plaintext_b64")
    {
        s.zeroize();
    }
}

/// Concrete `/dev/tpm-ctl` ioctl client backed by `os_posix::batch`.
pub struct OsTpmCtlBackend<'a> {
    batch: &'a BatchFn<'a>,
}

impl Default for OsTpmCtlBackend<'static> {
    fn default() -> Self {
        Self::new()
    }
}

impl OsTpmCtlBackend<'static> {
    pub fn new() -> Self {
        Self {
            batch: &os_posix::batch,
        }
    }
}

impl<'a> OsTpmCtlBackend<'a> {
    pub fn with_batch(batch: &'a BatchFn<'a>) -> Self {
        Self { batch }
    }

    fn close_fd(&self, fd: u32) {
        let _ = (self.batch)(&[abi::Call::Close { fd: fd.into() }]);
    }

    fn open_ctl(&self, writable: bool) -> io::Result<u32> {
        let flags = if writable {
            abi::O_RDWR | abi::O_NOFOLLOW
        } else {
            abi::O_RDONLY | abi::O_NOFOLLOW
        };
        let mut reply = (self.batch)(&[abi::Call::Open {
            path: TPM_CTL_DEVICE.to_owned(),
            flags,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        }])?;
        let val = reply
            .results
            .remove(0)
            .into_result()
            .map_err(abi_err_io)?;
        let fd = val["fd"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| errno_io(Errno::EIO, "invalid /dev/tpm-ctl descriptor"))?;
        let stat = serde_json::from_value::<abi::Stat>(val["stat"].clone());
        let is_tpm_ctl = stat.is_ok_and(|st| {
            (st.mode & abi::S_IFMT) == abi::S_IFCHR && st.rdev.as_deref() == Some("tpm-ctl")
        });
        if !is_tpm_ctl {
            self.close_fd(fd);
            return Err(errno_io(
                Errno::ENOTTY,
                "/dev/tpm-ctl is not the tpm-ctl character device",
            ));
        }
        Ok(fd)
    }

    fn call_ioctl<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        writable: bool,
        request: u32,
        req: &Req,
    ) -> io::Result<Resp> {
        let mut arg: Value =
            serde_json::to_value(req).map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
        let fd = match self.open_ctl(writable) {
            Ok(fd) => fd,
            Err(err) => {
                scrub_secret_json_fields(&mut arg);
                return Err(err);
            }
        };
        let mut calls = [abi::Call::Ioctl {
            fd: fd.into(),
            request,
            arg,
        }];
        let res = (self.batch)(&calls);
        if let abi::Call::Ioctl { ref mut arg, .. } = calls[0] {
            scrub_secret_json_fields(arg);
        }
        self.close_fd(fd);
        let mut reply = res?;
        let mut val = reply
            .results
            .remove(0)
            .into_result()
            .map_err(abi_err_io)?;
        let parsed = serde_json::from_value(val.clone())
            .map_err(|e| errno_io(Errno::EIO, &e.to_string()));
        scrub_secret_json_fields(&mut val);
        parsed
    }
}

impl TpmCtlBackend for OsTpmCtlBackend<'_> {
    fn status(&mut self) -> io::Result<TpmStatusResp> {
        self.call_ioctl(false, TPM_IOC_STATUS, &serde_json::json!({}))
    }

    fn read_pcrs(&mut self, req: &TpmReadPcrsReq) -> io::Result<TpmReadPcrsResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmReadPcrsReq"))?;
        self.call_ioctl(false, TPM_IOC_READ_PCRS, req)
    }

    fn event_log(&mut self) -> io::Result<TpmEventLogResp> {
        self.call_ioctl(false, TPM_IOC_EVENT_LOG, &serde_json::json!({}))
    }

    fn quote(&mut self, req: &TpmQuoteReq) -> io::Result<TpmQuoteResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmQuoteReq"))?;
        self.call_ioctl(false, TPM_IOC_QUOTE, req)
    }

    fn measure(&mut self, req: &TpmMeasureReq) -> io::Result<TpmMeasureResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmMeasureReq"))?;
        self.call_ioctl(true, TPM_IOC_MEASURE, req)
    }

    fn seal(&mut self, req: &TpmSealReq) -> io::Result<TpmSealResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmSealReq"))?;
        self.call_ioctl(true, TPM_IOC_SEAL, req)
    }

    fn unseal(&mut self, req: &TpmUnsealReq) -> io::Result<TpmUnsealResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmUnsealReq"))?;
        self.call_ioctl(true, TPM_IOC_UNSEAL, req)
    }

    fn pcrlock_update(&mut self, req: &TpmPcrlockUpdateReq) -> io::Result<TpmPcrlockUpdateResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmPcrlockUpdateReq"))?;
        self.call_ioctl(true, TPM_IOC_PCRLOCK_UPDATE, req)
    }
}

/// Pure-Rust in-memory [`TpmCtlBackend`] adapter over `abi::tpm_ctl::SoftwareVault` (honest
/// `has_tpm2 == false` fallback returning `ENODEV` on hardware TPM2 ioctls).
#[derive(Clone, Copy, Debug, Default)]
pub struct SoftwareVaultTpmCtlBackend;

impl TpmCtlBackend for SoftwareVaultTpmCtlBackend {
    fn status(&mut self) -> io::Result<TpmStatusResp> {
        SoftwareVault::new()
            .status()
            .map_err(|e| errno_io(e, "SoftwareVault status failed"))
    }

    fn read_pcrs(&mut self, req: &TpmReadPcrsReq) -> io::Result<TpmReadPcrsResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmReadPcrsReq"))?;
        SoftwareVault::new()
            .read_pcrs(req)
            .map_err(|e| errno_io(e, "no TPM2 device (software-vault)"))
    }

    fn event_log(&mut self) -> io::Result<TpmEventLogResp> {
        SoftwareVault::new()
            .event_log()
            .map_err(|e| errno_io(e, "event_log failed"))
    }

    fn quote(&mut self, req: &TpmQuoteReq) -> io::Result<TpmQuoteResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmQuoteReq"))?;
        SoftwareVault::new()
            .quote_attestation(req)
            .map_err(|e| errno_io(e, "no TPM2 device (software-vault)"))
    }

    fn measure(&mut self, req: &TpmMeasureReq) -> io::Result<TpmMeasureResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmMeasureReq"))?;
        SoftwareVault::new()
            .measure_event(req)
            .map_err(|e| errno_io(e, "no TPM2 device (software-vault)"))
    }

    fn seal(&mut self, req: &TpmSealReq) -> io::Result<TpmSealResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmSealReq"))?;
        SoftwareVault::new()
            .seal_secret(req)
            .map_err(|e| errno_io(e, "no TPM2 device (software-vault)"))
    }

    fn unseal(&mut self, req: &TpmUnsealReq) -> io::Result<TpmUnsealResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmUnsealReq"))?;
        SoftwareVault::new()
            .unseal_secret(req)
            .map_err(|e| errno_io(e, "no TPM2 device (software-vault)"))
    }

    fn pcrlock_update(&mut self, req: &TpmPcrlockUpdateReq) -> io::Result<TpmPcrlockUpdateResp> {
        req.validate()
            .map_err(|e| errno_io(e, "invalid TpmPcrlockUpdateReq"))?;
        SoftwareVault::new()
            .update_pcrlock(req)
            .map_err(|e| errno_io(e, "no TPM2 device (software-vault)"))
    }
}

/// Compute a single PCR extension `H(current_pcr || event_digest)` using `bank`'s hash function.
pub fn extend_pcr_digest(bank: PcrBank, current: &[u8], event_digest: &[u8]) -> Vec<u8> {
    let mut combined = Vec::with_capacity(current.len() + event_digest.len());
    combined.extend_from_slice(current);
    combined.extend_from_slice(event_digest);
    hash_for_bank(bank, &combined)
}

/// Hash `data` with `bank`'s digest algorithm (`SHA-384` or `SHA-256`).
pub fn hash_for_bank(bank: PcrBank, data: &[u8]) -> Vec<u8> {
    match bank {
        PcrBank::Sha384 => os_sha256::sha384_bytes(data).to_vec(),
        PcrBank::Sha256 => os_sha256::sha256_bytes(data).to_vec(),
    }
}

/// Encode bytes as lowercase hex.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use abi::tpm_ctl::{
        PRE_UNLOCK_PCRS, STAGE2_EXT_PCR, TpmEventLogEntry, validate_pre_unlock_pcrs,
    };
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    const AUTO_SEED_PCRLOCK_POLICY_ID: &str = "boot-current";

    fn decode_hex_lower(hex: &str) -> Result<Vec<u8>, Errno> {
        if !hex.len().is_multiple_of(2) {
            return Err(Errno::EINVAL);
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let hi = (bytes[i] as char).to_digit(16).ok_or(Errno::EINVAL)?;
            let lo = (bytes[i + 1] as char).to_digit(16).ok_or(Errno::EINVAL)?;
            out.push(((hi << 4) | lo) as u8);
            i += 2;
        }
        Ok(out)
    }

    #[derive(Clone, Serialize, Deserialize)]
    struct MockSealedBlob {
        bank: PcrBank,
        pcrs: Vec<u8>,
        pcr_snapshot: BTreeMap<u8, String>,
        policy_hash_hex: String,
        pcrlock: bool,
        purpose: String,
        plaintext_b64: String,
    }

    /// Deterministic pure-Rust mock TPM2 `/dev/tpm-ctl` backend for unit tests.
    ///
    /// Mirrors [`NativeTpm2Backend`]: supports both `has_tpm2 == false` (`SoftwareVault`) and
    /// `has_tpm2 == true` with real PCR registers, exact PCR snapshot sealing, and
    /// `PolicyAuthorize`-equivalent `pcrlock` semantics (auto-seeding `"boot-current"` when empty
    /// on `use_pcrlock=true`, verifying live PCRs strictly against active authorized `pcrlock`
    /// branches on `unseal`, and failing closed with `EACCES` on pruned or unpredicted branches).
    #[derive(Clone, Debug)]
    pub struct MockTpmCtlBackend {
        pub has_tpm2: bool,
        pub backend_name: String,
        pub bank: PcrBank,
        pub pcrs: BTreeMap<u8, Vec<u8>>,
        pub pcrlock_policies: BTreeMap<String, BTreeMap<u8, String>>,
        pub pcrlock_updates: Vec<TpmPcrlockUpdateReq>,
        pub events: Vec<TpmEventLogEntry>,
        pub seal_calls: usize,
        pub unseal_calls: usize,
    }

    impl MockTpmCtlBackend {
        pub fn software_vault() -> Self {
            Self {
                has_tpm2: false,
                backend_name: abi::tpm_ctl::SOFTWARE_VAULT_BACKEND.to_owned(),
                bank: PcrBank::Sha384,
                pcrs: BTreeMap::new(),
                pcrlock_policies: BTreeMap::new(),
                pcrlock_updates: Vec::new(),
                events: Vec::new(),
                seal_calls: 0,
                unseal_calls: 0,
            }
        }

        pub fn hardware_sha384() -> Self {
            let mut pcrs = BTreeMap::new();
            for pcr in 0..=23u8 {
                pcrs.insert(pcr, vec![0u8; PcrBank::Sha384.digest_len()]);
            }
            // Seed realistic non-zero pre-unlock PCRs 11, 12, 13.
            for pcr in PRE_UNLOCK_PCRS {
                let d = hash_for_bank(PcrBank::Sha384, format!("boot-pcr-{pcr}").as_bytes());
                let next = extend_pcr_digest(PcrBank::Sha384, &pcrs[&pcr], &d);
                pcrs.insert(pcr, next);
            }
            Self {
                has_tpm2: true,
                backend_name: "tpm2-sim".to_owned(),
                bank: PcrBank::Sha384,
                pcrs,
                pcrlock_policies: BTreeMap::new(),
                pcrlock_updates: Vec::new(),
                events: Vec::new(),
                seal_calls: 0,
                unseal_calls: 0,
            }
        }

        pub fn extend_pcr(&mut self, pcr: u8, data: &[u8]) {
            let ev = hash_for_bank(self.bank, data);
            let cur = self
                .pcrs
                .entry(pcr)
                .or_insert_with(|| vec![0u8; self.bank.digest_len()]);
            let next = extend_pcr_digest(self.bank, cur, &ev);
            *cur = next;
        }

        pub fn reset_pcrs(&mut self) {
            for pcr in 0..=23u8 {
                self.pcrs.insert(pcr, vec![0u8; self.bank.digest_len()]);
            }
        }

        pub fn set_pcr_hex(&mut self, pcr: u8, hex: &str) {
            let bytes = decode_hex_lower(hex).expect("valid mock PCR hex digest");
            assert_eq!(bytes.len(), self.bank.digest_len());
            self.pcrs.insert(pcr, bytes);
        }

        fn snapshot_hex(&self, pcrs: &[u8]) -> BTreeMap<u8, String> {
            let mut map = BTreeMap::new();
            for &p in pcrs {
                let val = self
                    .pcrs
                    .get(&p)
                    .cloned()
                    .unwrap_or_else(|| vec![0u8; self.bank.digest_len()]);
                map.insert(p, encode_hex_lower(&val));
            }
            map
        }

        fn policy_hash(&self, pcrs: &[u8], snap: &BTreeMap<u8, String>) -> String {
            let mut buf = Vec::new();
            for &p in pcrs {
                buf.push(p);
                if let Some(h) = snap.get(&p) {
                    buf.extend_from_slice(h.as_bytes());
                }
            }
            encode_hex_lower(&hash_for_bank(self.bank, &buf))
        }

        fn pcrlock_authorize_policy_hex(&self) -> String {
            encode_hex_lower(&hash_for_bank(
                self.bank,
                format!("mock-tpm2-policy-authorize:{}:os-pcrlock-v1", self.bank.as_str())
                    .as_bytes(),
            ))
        }
    }

    impl TpmCtlBackend for MockTpmCtlBackend {
        fn status(&mut self) -> io::Result<TpmStatusResp> {
            if !self.has_tpm2 {
                return SoftwareVaultTpmCtlBackend.status();
            }
            Ok(TpmStatusResp {
                has_tpm2: true,
                backend: self.backend_name.clone(),
                active_bank: Some(self.bank),
                fallback_from_sha384: self.bank == PcrBank::Sha256,
                pre_unlock_pcrs: PRE_UNLOCK_PCRS.to_vec(),
                stage2_ext_pcr: STAGE2_EXT_PCR,
                pcrlock_policies: self.pcrlock_policies.keys().cloned().collect(),
                event_count: if self.events.is_empty() {
                    3
                } else {
                    self.events.len() as u64
                },
            })
        }

        fn read_pcrs(&mut self, req: &TpmReadPcrsReq) -> io::Result<TpmReadPcrsResp> {
            req.validate()
                .map_err(|e| errno_io(e, "invalid TpmReadPcrsReq"))?;
            if !self.has_tpm2 {
                return Err(errno_io(Errno::ENODEV, "no TPM2 device"));
            }
            let list: Vec<u8> = if req.pcrs.is_empty() {
                PRE_UNLOCK_PCRS.to_vec()
            } else {
                req.pcrs.clone()
            };
            Ok(TpmReadPcrsResp {
                bank: self.bank,
                pcrs: self.snapshot_hex(&list),
            })
        }

        fn event_log(&mut self) -> io::Result<TpmEventLogResp> {
            Ok(TpmEventLogResp {
                active_bank: self.has_tpm2.then_some(self.bank),
                fallback_from_sha384: self.has_tpm2 && self.bank == PcrBank::Sha256,
                events: self.events.clone(),
            })
        }

        fn quote(&mut self, req: &TpmQuoteReq) -> io::Result<TpmQuoteResp> {
            req.validate()
                .map_err(|e| errno_io(e, "invalid TpmQuoteReq"))?;
            if !self.has_tpm2 {
                return Err(errno_io(Errno::ENODEV, "no TPM2 device"));
            }
            let list = if req.pcrs.is_empty() {
                PRE_UNLOCK_PCRS.to_vec()
            } else {
                req.pcrs.clone()
            };
            Ok(TpmQuoteResp {
                bank: self.bank,
                pcrs: self.snapshot_hex(&list),
                nonce_b64: req.nonce_b64.clone(),
                quote_b64: BASE64.encode(b"mock-quote"),
                signature_b64: BASE64.encode(b"mock-sig"),
                ak_pub_b64: BASE64.encode(b"mock-ak"),
                signature_alg: "ecdsa-p256-sha256".to_owned(),
            })
        }

        fn measure(&mut self, req: &TpmMeasureReq) -> io::Result<TpmMeasureResp> {
            req.validate()
                .map_err(|e| errno_io(e, "invalid TpmMeasureReq"))?;
            if !self.has_tpm2 {
                return Err(errno_io(Errno::ENODEV, "no TPM2 device"));
            }
            let ev = match (&req.digest_hex, &req.data_b64) {
                (Some(hex), None) => {
                    if !self.bank.is_valid_digest_hex(hex) {
                        return Err(errno_io(Errno::EINVAL, "digest_hex length mismatch"));
                    }
                    decode_hex_lower(hex).map_err(|e| errno_io(e, "invalid digest_hex"))?
                }
                (None, Some(b64)) => {
                    let data = BASE64
                        .decode(b64)
                        .map_err(|_| errno_io(Errno::EINVAL, "invalid data_b64"))?;
                    hash_for_bank(self.bank, &data)
                }
                (Some(hex), Some(b64)) => {
                    if !self.bank.is_valid_digest_hex(hex) {
                        return Err(errno_io(Errno::EINVAL, "digest_hex length mismatch"));
                    }
                    let expected =
                        decode_hex_lower(hex).map_err(|e| errno_io(e, "invalid digest_hex"))?;
                    let data = BASE64
                        .decode(b64)
                        .map_err(|_| errno_io(Errno::EINVAL, "invalid data_b64"))?;
                    let computed = hash_for_bank(self.bank, &data);
                    if expected != computed {
                        return Err(errno_io(Errno::EINVAL, "digest_hex disagrees with data_b64"));
                    }
                    expected
                }
                (None, None) => return Err(errno_io(Errno::EINVAL, "missing digest or data")),
            };
            let cur = self
                .pcrs
                .entry(req.pcr)
                .or_insert_with(|| vec![0u8; self.bank.digest_len()]);
            let next = extend_pcr_digest(self.bank, cur, &ev);
            *cur = next.clone();
            let sequence = (self.events.len() as u64) + 1;
            let event_digest_hex = encode_hex_lower(&ev);
            let new_pcr_value_hex = encode_hex_lower(&next);
            self.events.push(TpmEventLogEntry {
                sequence,
                timestamp_sec: 0,
                pcr: req.pcr,
                bank: self.bank,
                event_type: req.event_type.clone(),
                description: req.description.clone(),
                event_digest_hex: event_digest_hex.clone(),
                pcr_after_hex: new_pcr_value_hex.clone(),
            });
            Ok(TpmMeasureResp {
                sequence,
                pcr: req.pcr,
                bank: self.bank,
                event_digest_hex,
                new_pcr_value_hex,
            })
        }

        fn seal(&mut self, req: &TpmSealReq) -> io::Result<TpmSealResp> {
            req.validate()
                .map_err(|e| errno_io(e, "invalid TpmSealReq"))?;
            if !self.has_tpm2 {
                return Err(errno_io(Errno::ENODEV, "no TPM2 device"));
            }
            let mut canonical_pcrs = req.pcrs.clone();
            canonical_pcrs.sort_unstable();
            let snap = self.snapshot_hex(&canonical_pcrs);
            let policy_hash_hex = if req.use_pcrlock {
                validate_pre_unlock_pcrs(&canonical_pcrs)
                    .map_err(|e| errno_io(e, "use_pcrlock requires pre-unlock PCRs 11-13"))?;
                // B2 parity with NativeTpm2Backend::seal_secret: auto-seed an empty pcrlock
                // store with current live pre-unlock PCRs 11-13 under "boot-current".
                if self.pcrlock_policies.is_empty() {
                    self.pcrlock_policies.insert(
                        AUTO_SEED_PCRLOCK_POLICY_ID.to_owned(),
                        self.snapshot_hex(&PRE_UNLOCK_PCRS),
                    );
                }
                self.pcrlock_authorize_policy_hex()
            } else {
                self.policy_hash(&canonical_pcrs, &snap)
            };
            self.seal_calls += 1;
            let blob = MockSealedBlob {
                bank: self.bank,
                pcrs: canonical_pcrs.clone(),
                pcr_snapshot: snap,
                policy_hash_hex: policy_hash_hex.clone(),
                pcrlock: req.use_pcrlock,
                purpose: req.purpose.clone(),
                plaintext_b64: req.plaintext_b64.clone(),
            };
            let blob_bytes = serde_json::to_vec(&blob).unwrap();
            Ok(TpmSealResp {
                bank: self.bank,
                pcrs: canonical_pcrs,
                blob_b64: BASE64.encode(&blob_bytes),
                policy_hash_hex,
                pcrlock: req.use_pcrlock,
            })
        }

        fn unseal(&mut self, req: &TpmUnsealReq) -> io::Result<TpmUnsealResp> {
            req.validate()
                .map_err(|e| errno_io(e, "invalid TpmUnsealReq"))?;
            if !self.has_tpm2 {
                return Err(errno_io(Errno::ENODEV, "no TPM2 device"));
            }
            self.unseal_calls += 1;
            let raw = BASE64
                .decode(req.blob_b64.as_bytes())
                .map_err(|_| errno_io(Errno::EINVAL, "bad blob base64"))?;
            let blob: MockSealedBlob = serde_json::from_slice(&raw)
                .map_err(|_| errno_io(Errno::EACCES, "corrupt sealed blob"))?;
            if let Some(req_bank) = req.bank
                && req_bank != blob.bank
            {
                return Err(errno_io(Errno::EACCES, "PCR bank mismatch"));
            }
            if !req.pcrs.is_empty() {
                let mut req_pcrs = req.pcrs.clone();
                req_pcrs.sort_unstable();
                if req_pcrs != blob.pcrs {
                    return Err(errno_io(Errno::EACCES, "PCR selection mismatch"));
                }
            }
            if let Some(ref want_hash) = req.policy_hash_hex
                && want_hash != &blob.policy_hash_hex
            {
                return Err(errno_io(Errno::EACCES, "policy hash mismatch"));
            }
            if let Some(ref want_purpose) = req.purpose
                && want_purpose != &blob.purpose
            {
                return Err(errno_io(Errno::EACCES, "purpose mismatch"));
            }
            if req.pcrlock && !blob.pcrlock {
                return Err(errno_io(Errno::EACCES, "blob is not pcrlock-sealed"));
            }
            if blob.bank != self.bank {
                return Err(errno_io(Errno::EACCES, "active PCR bank mismatch"));
            }
            let current = self.snapshot_hex(&blob.pcrs);
            if blob.pcrlock {
                // PolicyAuthorize pcrlock parity with NativeTpm2Backend: live PCRs MUST match
                // an active authorized branch in `pcrlock_policies` (never fall back to the
                // original seal-time snapshot once pruned!).
                if self.pcrlock_policies.is_empty()
                    || blob.policy_hash_hex != self.pcrlock_authorize_policy_hex()
                {
                    return Err(errno_io(
                        Errno::EACCES,
                        "PCR policy mismatch (pcrlock authorization invalid or empty)",
                    ));
                }
                let pcrlock_match = self.pcrlock_policies.values().any(|pol| {
                    blob.pcrs
                        .iter()
                        .all(|p| pol.get(p).is_some_and(|v| current.get(p) == Some(v)))
                });
                if !pcrlock_match {
                    return Err(errno_io(
                        Errno::EACCES,
                        "PCR policy mismatch (live PCRs not in active pcrlock policies)",
                    ));
                }
                Ok(TpmUnsealResp {
                    plaintext_b64: blob.plaintext_b64,
                    bank: blob.bank,
                    pcrs: blob.pcrs,
                    pcrlock_used: true,
                })
            } else {
                if current != blob.pcr_snapshot {
                    return Err(errno_io(Errno::EACCES, "PCR policy mismatch"));
                }
                Ok(TpmUnsealResp {
                    plaintext_b64: blob.plaintext_b64,
                    bank: blob.bank,
                    pcrs: blob.pcrs,
                    pcrlock_used: false,
                })
            }
        }

        fn pcrlock_update(
            &mut self,
            req: &TpmPcrlockUpdateReq,
        ) -> io::Result<TpmPcrlockUpdateResp> {
            req.validate()
                .map_err(|e| errno_io(e, "invalid TpmPcrlockUpdateReq"))?;
            if !self.has_tpm2 {
                return Err(errno_io(Errno::ENODEV, "no TPM2 device"));
            }
            for digest in req.expected_pcrs.values() {
                if !self.bank.is_valid_digest_hex(digest) {
                    return Err(errno_io(
                        Errno::EINVAL,
                        "expected_pcrs digest length mismatches active PCR bank",
                    ));
                }
            }
            self.pcrlock_updates.push(req.clone());
            let mut pruned = Vec::new();
            if req.prune_others {
                self.pcrlock_policies.retain(|k, _| {
                    if k == &req.policy_id {
                        true
                    } else {
                        pruned.push(k.clone());
                        false
                    }
                });
            }
            self.pcrlock_policies
                .insert(req.policy_id.clone(), req.expected_pcrs.clone());
            let hash = self.pcrlock_authorize_policy_hex();
            Ok(TpmPcrlockUpdateResp {
                policy_id: req.policy_id.clone(),
                bank: self.bank,
                policy_hash_hex: hash,
                active_policies: self.pcrlock_policies.keys().cloned().collect(),
                pruned_policies: pruned,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::tpm_ctl::{PRE_UNLOCK_PCRS, STAGE2_EXT_PCR};
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn os_tpm_ctl_backend_sends_exact_ioctls_and_rejects_non_chr_device() {
        let seen_calls: Rc<RefCell<Vec<abi::Call>>> = Rc::new(RefCell::new(Vec::new()));
        let seen_clone = Rc::clone(&seen_calls);
        let batch = move |calls: &[abi::Call]| -> io::Result<abi::Results> {
            seen_clone.borrow_mut().extend_from_slice(calls);
            let mut results = Vec::new();
            for c in calls {
                match c {
                    abi::Call::Open { path, .. } => {
                        assert_eq!(path, TPM_CTL_DEVICE);
                        results.push(abi::Return::Ok(serde_json::json!({
                            "fd": 7,
                            "stat": abi::Stat {
                                mode: abi::S_IFCHR | 0o644,
                                rdev: Some("tpm-ctl".into()),
                                ..abi::Stat::default()
                            }
                        })));
                    }
                    abi::Call::Ioctl { request, .. } if *request == TPM_IOC_STATUS => {
                        results.push(abi::Return::Ok(
                            serde_json::to_value(SoftwareVault::new().status().unwrap()).unwrap(),
                        ));
                    }
                    abi::Call::Close { .. } => results.push(abi::Return::Ok(Value::Null)),
                    _ => results.push(abi::Return::Err(abi::Error::new(Errno::ENOSYS))),
                }
            }
            Ok(abi::Results { results })
        };
        let mut backend = OsTpmCtlBackend::with_batch(&batch);
        let status = backend.status().unwrap();
        assert!(!status.has_tpm2);
        assert_eq!(status.backend, abi::tpm_ctl::SOFTWARE_VAULT_BACKEND);
        assert_eq!(status.pre_unlock_pcrs, PRE_UNLOCK_PCRS);
        assert_eq!(status.stage2_ext_pcr, STAGE2_EXT_PCR);

        // Non-tpm-ctl device node fails closed with ENOTTY.
        let bad_batch = |calls: &[abi::Call]| -> io::Result<abi::Results> {
            let mut results = Vec::new();
            for c in calls {
                match c {
                    abi::Call::Open { .. } => results.push(abi::Return::Ok(serde_json::json!({
                        "fd": 9,
                        "stat": abi::Stat {
                            mode: abi::S_IFREG | 0o644,
                            rdev: None,
                            ..abi::Stat::default()
                        }
                    }))),
                    abi::Call::Close { .. } => results.push(abi::Return::Ok(Value::Null)),
                    _ => unreachable!(),
                }
            }
            Ok(abi::Results { results })
        };
        let mut bad = OsTpmCtlBackend::with_batch(&bad_batch);
        let err = bad.status().unwrap_err();
        assert_eq!(os_posix::errno_of(&err), Some(Errno::ENOTTY));
    }

    #[test]
    fn mock_tpm_ctl_backend_enforces_pre_unlock_pcr_14_rejection_and_unseal_policy() {
        let mut tpm = test_support::MockTpmCtlBackend::hardware_sha384();
        // PCR 14 rejected on pre-unlock seal.
        let err = seal_secret_bytes(&mut tpm, &[11, 14], true, "test", b"secret-key", true)
            .unwrap_err();
        assert_eq!(os_posix::errno_of(&err), Some(Errno::EINVAL));

        // Pre-unlock PCRs 11+12+13 succeed and survive PCR 14 Stage 2 extension!
        let sealed =
            seal_secret_bytes(&mut tpm, &PRE_UNLOCK_PCRS, true, "test", b"secret-key", true)
                .unwrap();
        tpm.extend_pcr(STAGE2_EXT_PCR, b"sysext-layer-digest");
        let unsealed = unseal_secret_bytes(
            &mut tpm,
            &TpmUnsealReq {
                blob_b64: sealed.blob_b64.clone(),
                pcrs: sealed.pcrs.clone(),
                bank: Some(sealed.bank),
                policy_hash_hex: Some(sealed.policy_hash_hex.clone()),
                pcrlock: sealed.pcrlock,
                purpose: Some("test".into()),
            },
        )
        .unwrap();
        assert_eq!(&*unsealed, b"secret-key");

        // Tampering PCR 11 breaks unseal (EACCES).
        tpm.extend_pcr(11, b"tampered-uki");
        let err2 = unseal_secret_bytes(
            &mut tpm,
            &TpmUnsealReq {
                blob_b64: sealed.blob_b64,
                pcrs: sealed.pcrs,
                bank: Some(sealed.bank),
                policy_hash_hex: Some(sealed.policy_hash_hex),
                pcrlock: sealed.pcrlock,
                purpose: Some("test".into()),
            },
        )
        .unwrap_err();
        assert_eq!(os_posix::errno_of(&err2), Some(Errno::EACCES));
    }

    #[test]
    fn mock_tpm_ctl_backend_mirrors_policy_authorize_pcrlock_auto_seed_upgrade_and_prune() {
        use std::collections::BTreeMap;

        let mut tpm = test_support::MockTpmCtlBackend::hardware_sha384();
        assert!(tpm.pcrlock_policies.is_empty());

        // Capture boot v1 pre-unlock PCRs.
        let v1_pcrs = tpm
            .read_pcrs(&TpmReadPcrsReq {
                pcrs: PRE_UNLOCK_PCRS.to_vec(),
                bank: Some(PcrBank::Sha384),
            })
            .unwrap()
            .pcrs;

        // 1. Fresh host (empty pcrlock store) sealing with use_pcrlock=true auto-seeds
        //    "boot-current" and succeeds without ENOENT (B2).
        let sealed =
            seal_secret_bytes(&mut tpm, &PRE_UNLOCK_PCRS, true, "luks2-var", b"var-master-key", true)
                .unwrap();
        assert!(sealed.pcrlock);
        assert_eq!(
            tpm.status().unwrap().pcrlock_policies,
            vec!["boot-current".to_owned()]
        );

        let make_unseal_req = || TpmUnsealReq {
            blob_b64: sealed.blob_b64.clone(),
            pcrs: sealed.pcrs.clone(),
            bank: Some(sealed.bank),
            policy_hash_hex: Some(sealed.policy_hash_hex.clone()),
            pcrlock: true,
            purpose: Some("luks2-var".into()),
        };

        // Unseal on v1 succeeds via pcrlock.
        let r1 = tpm.unseal(&make_unseal_req()).unwrap();
        assert!(r1.pcrlock_used);
        assert_eq!(BASE64.decode(&r1.plaintext_b64).unwrap(), b"var-master-key");

        // 2. Stage predicted boot v2 PCRs via pcrlock_update (prune_others=false) WITHOUT re-sealing.
        let mut v2_pcrs = BTreeMap::new();
        for pcr in PRE_UNLOCK_PCRS {
            let d = hash_for_bank(PcrBank::Sha384, format!("boot-v2-pcr-{pcr}").as_bytes());
            let ext = extend_pcr_digest(PcrBank::Sha384, &[0u8; 48], &d);
            v2_pcrs.insert(pcr, encode_hex_lower(&ext));
        }
        let upd = tpm
            .pcrlock_update(&TpmPcrlockUpdateReq {
                policy_id: "local:os-v2.conf".to_owned(),
                expected_pcrs: v2_pcrs.clone(),
                prune_others: false,
            })
            .unwrap();
        assert!(upd.active_policies.contains(&"boot-current".to_owned()));
        assert!(upd.active_policies.contains(&"local:os-v2.conf".to_owned()));

        // Simulate reboot into v2 -> original v1 blob unseals cleanly via pcrlock!
        tpm.reset_pcrs();
        for (&pcr, hex) in &v2_pcrs {
            tpm.set_pcr_hex(pcr, hex);
        }
        let r2 = tpm.unseal(&make_unseal_req()).unwrap();
        assert!(r2.pcrlock_used);
        assert_eq!(BASE64.decode(&r2.plaintext_b64).unwrap(), b"var-master-key");

        // 3. Simulate reboot into unpredicted v3 -> fails closed with EACCES!
        tpm.extend_pcr(11, b"unpredicted-v3");
        let err_v3 = tpm.unseal(&make_unseal_req()).unwrap_err();
        assert_eq!(os_posix::errno_of(&err_v3), Some(Errno::EACCES));

        // 4. Prune v1 via pcrlock_update(v2, prune_others=true) -> rebooting BACK into v1
        //    MUST fail closed with EACCES even though v1 was the original seal-time snapshot!
        let prune = tpm
            .pcrlock_update(&TpmPcrlockUpdateReq {
                policy_id: "local:os-v2.conf".to_owned(),
                expected_pcrs: v2_pcrs.clone(),
                prune_others: true,
            })
            .unwrap();
        assert_eq!(prune.pruned_policies, vec!["boot-current".to_owned()]);

        tpm.reset_pcrs();
        for (&pcr, hex) in &v1_pcrs {
            tpm.set_pcr_hex(pcr, hex);
        }
        let err_pruned_v1 = tpm.unseal(&make_unseal_req()).unwrap_err();
        assert_eq!(os_posix::errno_of(&err_pruned_v1), Some(Errno::EACCES));

        // Rebooting back to v2 still unseals the original blob cleanly.
        tpm.reset_pcrs();
        for (&pcr, hex) in &v2_pcrs {
            tpm.set_pcr_hex(pcr, hex);
        }
        let r2_again = tpm.unseal(&make_unseal_req()).unwrap();
        assert!(r2_again.pcrlock_used);
        assert_eq!(
            BASE64.decode(&r2_again.plaintext_b64).unwrap(),
            b"var-master-key"
        );
    }
}
