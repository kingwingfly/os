//! Browser-side `/dev/tpm-ctl` (`0x5457_0801..=0x5457_0808`) ioctl controller backed honestly by
//! [`abi::tpm_ctl::SoftwareVault`] (Phase 6 #137).
//!
//! Browser WebAssembly instances have no hardware TPM 2.0 device. This controller reports
//! `has_tpm2: false` and `backend: "software-vault"` on `TPM_IOC_STATUS`, returns an empty event
//! log on `TPM_IOC_EVENT_LOG`, enforces `O_PATH` / device-type / `rdev` / payload-cap / `uid == 0`
//! / writable-FD security gates, and fails closed with `Errno::ENODEV` on every hardware TPM2
//! operation (`READ_PCRS`, `QUOTE`, `MEASURE`, `SEAL`, `UNSEAL`, `PCRLOCK_UPDATE`) without ever
//! emulating or spoofing hardware TPM2 attestation.

use crate::Kernel;
use abi::fs::{Access, FileType};
use abi::tpm_ctl::{
    AttestationBackend, MAX_TPM_CTL_IOCTL_BYTES, SoftwareVault, TPM_IOC_EVENT_LOG,
    TPM_IOC_MEASURE, TPM_IOC_PCRLOCK_UPDATE, TPM_IOC_QUOTE, TPM_IOC_READ_PCRS, TPM_IOC_SEAL,
    TPM_IOC_STATUS, TPM_IOC_UNSEAL, tpm_ctl_ioctl_mutates,
};
use abi::{Errno, Error};
use serde_json::Value;
use vfs::Vfs;
use zeroize::Zeroizing;

/// Character device `rdev` tag registered by `DevTmpFs` for `/dev/tpm-ctl`.
pub const TPM_CTL_RDEV: &str = "tpm-ctl";

/// Per-kernel runtime state for browser `/dev/tpm-ctl`, backed honestly by [`SoftwareVault`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BrowserTpmCtl {
    vault: SoftwareVault,
}

impl BrowserTpmCtl {
    pub(crate) const fn new() -> Self {
        Self {
            vault: SoftwareVault::new(),
        }
    }

    pub(crate) fn backend(&self) -> &SoftwareVault {
        &self.vault
    }
}

impl Kernel {
    /// Dispatch `/dev/tpm-ctl` (`0x5457_0801..=0x5457_0808`) ioctls with strict `O_PATH`,
    /// `S_IFCHR`/`rdev == "tpm-ctl"`, 256 KiB payload cap, `uid == 0` + writable FD gates, and
    /// honest [`SoftwareVault`] behavior (never spoofing hardware TPM2).
    pub(crate) async fn tpm_ctl_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        raw_fd: u32,
        request: u32,
        arg: Value,
    ) -> Result<Value, Error> {
        let cred = vfs.process_cred(pid)?;
        let (access, meta) = {
            let file = vfs.process_fds(pid)?.borrow().get(raw_fd)?;
            if file.access() == Access::Path {
                return Err(Errno::EBADF.into());
            }
            if file.is_virtual() {
                return Err(Errno::ENOTTY.into());
            }
            let access = file.access();
            let meta = file.metadata_as(&cred).await?;
            (access, meta)
        };
        if meta.file_type != FileType::CharDevice || meta.rdev.as_deref() != Some(TPM_CTL_RDEV) {
            return Err(Errno::ENOTTY.into());
        }

        let payload_bytes = if arg.is_null() {
            Zeroizing::new(Vec::new())
        } else {
            Zeroizing::new(serde_json::to_vec(&arg).map_err(|_| Error::from(Errno::EINVAL))?)
        };
        if payload_bytes.len() > MAX_TPM_CTL_IOCTL_BYTES {
            return Err(Errno::E2BIG.into());
        }

        let mutates = tpm_ctl_ioctl_mutates(request).ok_or(Errno::ENOTTY)?;
        if mutates {
            if cred.identity.id != 0 {
                return Err(Errno::EPERM.into());
            }
            if !access.writes() {
                return Err(Errno::EBADF.into());
            }
        } else if !access.reads() {
            return Err(Errno::EBADF.into());
        }

        let vault = *self.vfs_rt.borrow().tpm_ctl.backend();
        match request {
            TPM_IOC_STATUS => {
                let resp = vault.status().map_err(Error::from)?;
                serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))
            }
            TPM_IOC_EVENT_LOG => {
                let resp = vault.event_log().map_err(Error::from)?;
                serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))
            }
            TPM_IOC_READ_PCRS
            | TPM_IOC_QUOTE
            | TPM_IOC_MEASURE
            | TPM_IOC_SEAL
            | TPM_IOC_UNSEAL
            | TPM_IOC_PCRLOCK_UPDATE => {
                debug_assert!(!vault.has_tpm2());
                Err(Error::because(
                    Errno::ENODEV,
                    "hardware TPM2 is unavailable on browser software-vault",
                ))
            }
            _ => Err(Errno::ENOTTY.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::INIT;
    use abi::tpm_ctl::{
        PRE_UNLOCK_PCRS, SOFTWARE_VAULT_BACKEND, STAGE2_EXT_PCR, TPM_CTL_DEVICE, TpmEventLogResp,
        TpmStatusResp,
    };
    use os_core::permissions::Identity;
    use serde_json::json;
    use vfs::{Cred, SetAttr, StartAnchor, now_or_never};

    #[test]
    fn browser_tpm_ctl_reports_honest_software_vault_status_and_empty_event_log() {
        let kernel = Kernel::new("tpm-p6-status", "inst-p6-status").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let empty_refs: [Option<u32>; 0] = [];
        now_or_never(async {
            for flags in [abi::O_RDONLY, abi::O_RDWR] {
                let fd = vfs
                    .openat(INIT, StartAnchor::Root, TPM_CTL_DEVICE, flags, 0)
                    .await
                    .unwrap();
                let status_val = kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        fd,
                        TPM_IOC_STATUS,
                        Value::Null,
                        &empty_refs,
                    )
                    .await
                    .expect("TPM_IOC_STATUS must succeed on RO/RW fd");
                let status: TpmStatusResp = serde_json::from_value(status_val).unwrap();
                assert!(!status.has_tpm2);
                assert_eq!(status.backend, SOFTWARE_VAULT_BACKEND);
                assert_eq!(status.active_bank, None);
                assert!(!status.fallback_from_sha384);
                assert_eq!(status.pre_unlock_pcrs, PRE_UNLOCK_PCRS.to_vec());
                assert_eq!(status.stage2_ext_pcr, STAGE2_EXT_PCR);
                assert!(status.pcrlock_policies.is_empty());
                assert_eq!(status.event_count, 0);

                let log_val = kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        fd,
                        TPM_IOC_EVENT_LOG,
                        json!({}),
                        &empty_refs,
                    )
                    .await
                    .expect("TPM_IOC_EVENT_LOG must succeed on RO/RW fd");
                let log: TpmEventLogResp = serde_json::from_value(log_val).unwrap();
                assert_eq!(log.active_bank, None);
                assert!(!log.fallback_from_sha384);
                assert!(log.events.is_empty());

                // Read-only hardware TPM2 operations fail closed with ENODEV.
                for (req_code, payload) in [
                    (TPM_IOC_READ_PCRS, json!({ "pcrs": [11, 12, 13] })),
                    (
                        TPM_IOC_QUOTE,
                        json!({ "pcrs": [11, 12, 13], "nonce_b64": "AQIDBA==" }),
                    ),
                ] {
                    let err = kernel
                        .eval_ioctl(&vfs, INIT, false, fd, req_code, payload, &empty_refs)
                        .await
                        .unwrap_err();
                    assert_eq!(
                        err.errno,
                        Errno::ENODEV,
                        "browser RO hardware TPM2 ioctl 0x{req_code:x} must fail closed with ENODEV"
                    );
                }

                vfs.close(INIT, fd).await.unwrap();
            }
        })
        .unwrap();
    }

    #[test]
    fn browser_tpm_ctl_enforces_privilege_fd_mode_opath_and_returns_enodev_for_root() {
        let kernel = Kernel::new("tpm-p6-gates", "inst-p6-gates").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let empty_refs: [Option<u32>; 0] = [];
        let seal_payload = json!({
            "pcrs": [11, 12, 13],
            "pre_unlock_only": true,
            "purpose": "var-luks2",
            "plaintext_b64": "c2VjcmV0LWtleQ=="
        });
        let privileged_reqs = [
            (
                TPM_IOC_MEASURE,
                json!({
                    "pcr": 11,
                    "event_type": "uki",
                    "description": "boot",
                    "data_b64": "AQID"
                }),
            ),
            (TPM_IOC_SEAL, seal_payload.clone()),
            (TPM_IOC_UNSEAL, json!({ "blob_b64": "AQID" })),
            (
                TPM_IOC_PCRLOCK_UPDATE,
                json!({
                    "policy_id": "next",
                    "expected_pcrs": { "11": "a".repeat(96) },
                    "prune_others": false
                }),
            ),
        ];

        now_or_never(async {
            // 1. Wrong char device (`/dev/null`) -> ENOTTY.
            let null_fd = vfs
                .openat(INIT, StartAnchor::Root, "/dev/null", abi::O_RDWR, 0)
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    null_fd,
                    TPM_IOC_STATUS,
                    json!({}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::ENOTTY);
            vfs.close(INIT, null_fd).await.unwrap();

            // 2. `O_PATH` descriptor on `/dev/tpm-ctl` -> EBADF for both RO and privileged ioctls.
            let path_fd = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    TPM_CTL_DEVICE,
                    abi::O_PATH | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            for (req_code, payload) in [
                (TPM_IOC_STATUS, json!({})),
                (TPM_IOC_EVENT_LOG, json!({})),
                (TPM_IOC_SEAL, seal_payload.clone()),
            ] {
                let err = kernel
                    .eval_ioctl(&vfs, INIT, false, path_fd, req_code, payload, &empty_refs)
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.errno,
                    Errno::EBADF,
                    "O_PATH fd on /dev/tpm-ctl ioctl 0x{req_code:x} must fail with EBADF"
                );
            }
            vfs.close(INIT, path_fd).await.unwrap();

            // 3. Oversized payload (> 256 KiB) -> E2BIG.
            let rw_fd = vfs
                .openat(INIT, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let oversized = json!({ "pad": "A".repeat(MAX_TPM_CTL_IOCTL_BYTES + 64) });
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    rw_fd,
                    TPM_IOC_STATUS,
                    oversized,
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::E2BIG);

            // 4. Root on RW fd: every privileged TPM2 ioctl fails closed with ENODEV (never spoofed).
            for (req_code, payload) in &privileged_reqs {
                let err = kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        rw_fd,
                        *req_code,
                        payload.clone(),
                        &empty_refs,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.errno,
                    Errno::ENODEV,
                    "root RW privileged TPM2 ioctl 0x{req_code:x} must fail closed with ENODEV"
                );
            }
            vfs.close(INIT, rw_fd).await.unwrap();

            // 5. Root on RO fd: privileged TPM2 ioctls must fail with EBADF.
            let ro_fd = vfs
                .openat(INIT, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDONLY, 0)
                .await
                .unwrap();
            for (req_code, payload) in &privileged_reqs {
                let err = kernel
                    .eval_ioctl(
                        &vfs,
                        INIT,
                        false,
                        ro_fd,
                        *req_code,
                        payload.clone(),
                        &empty_refs,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.errno,
                    Errno::EBADF,
                    "root RO privileged TPM2 ioctl 0x{req_code:x} must fail with EBADF"
                );
            }
            vfs.close(INIT, ro_fd).await.unwrap();

            // 6. Root on O_WRONLY fd: RO status query must fail with EBADF.
            let wo_fd = vfs
                .openat(INIT, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_WRONLY, 0)
                .await
                .unwrap();
            let err = kernel
                .eval_ioctl(
                    &vfs,
                    INIT,
                    false,
                    wo_fd,
                    TPM_IOC_STATUS,
                    json!({}),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EBADF);
            vfs.close(INIT, wo_fd).await.unwrap();

            // 7. Non-root (`uid == 1000`): allowed on STATUS & EVENT_LOG, rejected with EPERM on
            //    all privileged TPM2 ioctls (both on default O_RDONLY and on a chmod-0666 O_RDWR fd).
            let user_pid = 42u32;
            let user_cred = Cred {
                identity: Identity {
                    id: 1000,
                    group: 1000,
                    groups: [1000].into_iter().collect(),
                },
                umask: 0o022,
                token: None,
            };
            vfs.spawn_process(
                user_pid,
                INIT,
                user_cred,
                Some(vfs.system_namespace()),
                None,
                None,
            )
            .unwrap();

            // Default mode 0644 rejects non-root O_RDWR at open time.
            assert_eq!(
                vfs.openat(user_pid, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDWR, 0)
                    .await
                    .unwrap_err(),
                Errno::EACCES
            );

            let user_ro_fd = vfs
                .openat(user_pid, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDONLY, 0)
                .await
                .unwrap();
            let st: TpmStatusResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        user_pid,
                        false,
                        user_ro_fd,
                        TPM_IOC_STATUS,
                        json!({}),
                        &empty_refs,
                    )
                    .await
                    .expect("non-root RO TPM_IOC_STATUS allowed"),
            )
            .unwrap();
            assert!(!st.has_tpm2);
            assert_eq!(st.backend, SOFTWARE_VAULT_BACKEND);

            let ev: TpmEventLogResp = serde_json::from_value(
                kernel
                    .eval_ioctl(
                        &vfs,
                        user_pid,
                        false,
                        user_ro_fd,
                        TPM_IOC_EVENT_LOG,
                        json!({}),
                        &empty_refs,
                    )
                    .await
                    .expect("non-root RO TPM_IOC_EVENT_LOG allowed"),
            )
            .unwrap();
            assert!(ev.events.is_empty());

            let err = kernel
                .eval_ioctl(
                    &vfs,
                    user_pid,
                    false,
                    user_ro_fd,
                    TPM_IOC_SEAL,
                    seal_payload.clone(),
                    &empty_refs,
                )
                .await
                .unwrap_err();
            assert_eq!(err.errno, Errno::EPERM);
            vfs.close(user_pid, user_ro_fd).await.unwrap();

            // Even if `/dev/tpm-ctl` is chmodded 0666 so non-root holds an O_RDWR fd, every
            // privileged ioctl MUST still fail with EPERM!
            vfs.setattrat(
                INIT,
                StartAnchor::Root,
                TPM_CTL_DEVICE,
                &SetAttr {
                    mode: Some(0o666),
                    ..SetAttr::default()
                },
                true,
            )
            .await
            .unwrap();
            let user_rw_fd = vfs
                .openat(user_pid, StartAnchor::Root, TPM_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            for (req_code, payload) in &privileged_reqs {
                let err = kernel
                    .eval_ioctl(
                        &vfs,
                        user_pid,
                        false,
                        user_rw_fd,
                        *req_code,
                        payload.clone(),
                        &empty_refs,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.errno,
                    Errno::EPERM,
                    "non-root RW privileged TPM2 ioctl 0x{req_code:x} must reject with EPERM"
                );
            }
            vfs.close(user_pid, user_rw_fd).await.unwrap();
            let _ = vfs.exit_process(user_pid).await;
        })
        .unwrap();
    }
}
