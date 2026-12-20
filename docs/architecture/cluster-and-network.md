# Native Host, Varlink IPC, TPM 2.0, Cluster Runtime, CSI/NBD, & Networking

All native, Varlink, TPM2, cluster, CSI/NBD, and networking subsystems sit cleanly on the frozen 74-call `abi::Call`, VFS, and `os-cowfs` contracts without Linux ELF delegation (`\x7fELF` → `ENOEXEC`).

## 1. Native Linux Host (`crates/os-native`)

- Executes the same portable kernel (`os-kernel`, `os-vfs`, `os-cowfs`, `os-image`, `os-varlink`) on `wasmtime` with `< 200 ms` epoch preemption on `SIGKILL` and full parity with browser Amutable boot, recovery, `homed`, `repart`, and `boot-ctl`.
- Remote seat `attach` / `exec` (`crates/os-native/src/attach_cli.rs`) runs over `pqc-tunnel` Stream transport verifying the `ML-DSA-87` host key via `--host-key-pin <96-hex>` or TOFU (`~/.config/os-native/seat_known_hosts`, `0600`, `<= 1 MiB`).
- Key `os-native run` flags: `--tpm2-device <auto|/dev/tpmrm0|swtpm:...|sim|sim:FILE>` (`OS_TPM2_DEVICE`), `--varlink-tls-listen <ADDR> --varlink-tls-cert <PEM> --varlink-tls-key <PEM> --varlink-iam-config <JSON>`, and `--tls-profile <os-strict|third-party> --ca-cert <PATH>`.

## 2. Varlink IPC & Remote Varlink

Implemented in `crates/varlink` (`#![forbid(unsafe_code)]`), `crates/utilities/src/{varlinkd,varlinkctl}.rs`, `crates/os-native/src/varlink_bridge.rs`, `web/kernel/varlink-bridge.js`, and `crates/worker/src/varlink.rs`:

- **Protocol & Local Daemon (`/usr/bin/varlinkd`, `varlinkd.service`)**: NUL-delimited UTF-8 JSON (`<= 4 MiB`, single-reply / `--more` / `--oneway`) serving `org.varlink.service` plus 8 canonical sockets under `/run/systemd/` (`io.systemd.{Manager,Boot,SysUpdate,Sysext,Confext,Home,Credentials,Repart}`), signaling `NOTIFY_SOCKET` `READY=1` once all 8 are listening.
- **Fail-Closed `AUTHZ_MATRIX` (`45` methods, `crates/varlink/src/authz.rs`)**: Unknown methods fail `org.varlink.service.PermissionDenied`.
  - **Local (`SO_PEERCRED`)**: `AnyUid` for read-only introspection/status, `RootOrTargetUser { user_param: "user" }` for `io.systemd.Home.{Inspect,Activate,Deactivate}`, and `RootOnly` for all other mutations.
  - **Remote (Cloud IAM RBAC)**: Authenticated RFC 9964 `ML-DSA-87` SA JWT + matching `PERM_VARLINK_*` Allow without Deny + per-target checks (`TargetKind::{Unit,User,Volume,Entry,Extension,Host}`).
- **OpenAPI 3.1.0 & CLI**: Deterministic OpenAPI 3.1.0 projection (`/v1/<interface>/<Method>`, JSON Schema 2020-12, `x-varlink-authz`) served via `GET /api/varlink/openapi[?interface=<name>]` and `/usr/bin/varlinkctl` (`validate-idl`, `info`, `list-interfaces`, `list-methods`, `introspect`, `openapi`, `call`).
- **Transport split**:
  - **Native (`NativeVarlinkTlsServer`)**: NUL-delimited Varlink directly over `os_strict` TLS 1.3 (`MLKEM1024` + `TLS13_AES_256_GCM_SHA384` + `ML_DSA_87` only), stripping `_auth` and enforcing `authorize_remote` before dispatch.
  - **Browser (`web/kernel/varlink-bridge.js`)**: Lazily loads `dist/pqc_tunnel_bg.wasm`, wraps frames inside `pqc-tunnel` Stream E2EE with `WasmNonceReplayCache`, verifies against `POST /api/varlink/authorize` (`credentials: 'omit'`), and forwards to `/run/systemd/<iface>` strictly when `allowed === true`.

## 3. Native TPM 2.0 vs Browser `SoftwareVault`

Shared `AttestationBackend` (`crates/abi/src/tpm_ctl.rs`, `/dev/tpm-ctl` `0x5457_0801..=0x5457_0808`) enforces honest attestation across hosts:

| Aspect | Native Linux (`crates/os-tpm2`, `#![forbid(unsafe_code)]`, `compile_error!` on `wasm32`) | Browser Wasm (`crates/client-kernel/src/tpm_ctl.rs`) |
| --- | --- | --- |
| Backend | `/dev/tpmrm0`, `swtpm:<addr>`, or built-in wire `SimTpm2Transport` (falls back honestly to `SoftwareVault` if absent) | `abi::tpm_ctl::SoftwareVault` (`has_tpm2: false`, `backend: "software-vault"`, backed by `vault-host.js` IDB) |
| PCR Bank | Preferred **`SHA-384`** (`0x000c`); explicit logged fallback to **`SHA-256`** (`0x000b`, `fallback_from_sha384: true`) | `active_bank: null` (never spoofs hardware PCRs) |
| Pre-Unlock PCRs | **PCR 11** (UKI/release/initrd), **PCR 12** (locked cmdline/trust), **PCR 13** (`.extra.d/` + early confexts) measured **before** `/var` unlock; sealing rejects PCR 14 (`EINVAL`) | Hardware ops (`READ_PCRS`, `QUOTE`, `MEASURE`, `SEAL`, `UNSEAL`, `PCRLOCK_UPDATE`) fail `ENODEV`; `Encrypt=tpm2` fails `EOPNOTSUPP` |
| Stage 2 & `pcrlock` | **PCR 14** extended on Stage 2 `sysext`/`confext` merges; `PolicyOR` `$STATE/tpm2-pcrlock.json` refreshed by `updatectl`; `TPM2_Quote` verified via `TPM2_VerifySignature`; log at `/run/log/systemd/tpm2-measure.log` | Empty event log; `systemd-creds has-tpm2` exits `1` (`no`) |

## 4. Cloud Volumes, OCI v1.1 Registry, `ClusterState`, & `kubelet`

- **`StorageVolume` DO**: Triple-fenced single-writer remote `os-cowfs` storage (`fence_epoch` CAS, `ESTALE` fencing), default client-side ZK encryption (`COWE`/`COWP`/`COWK`, `412 rekey_required`, `Op::Fork`, `Op::FactoryResetVolume`, `pending_volume_revocations`; wire details in [storage.md](storage.md)).
- **OCI v1.1 Registry (`/v2/*`, `crates/oci`)**: Content-addressed blobs, manifests, dual-signed referrers, and Wasm/WASIX layers using wire-mandated `OciSha256([u8; 32])` at the OCI boundary and monotonic `ServiceAuth` scopes. Plaintext tar export from `Encrypted` mounts fails `EACCES`.
- **`ClusterState`, Multi-Node Scheduler, Service Discovery, `kubelet`, & Cloudflare Worker (`crates/cluster-state`, `crates/task-sdk`, `crates/worker/src/{cluster_gateway,cluster_do}.rs`, `cloudflare.config.ts`)**: Tenant-prefixed (`/t/<tenant>/...`) transactional KV/watch/lease control plane reconciling Wasm/WASIX tasks into cgroup-bounded `SandboxKernel`s.
  - **Multi-Node Scheduler (`crates/cluster-state/src/scheduler.rs`)**: Deterministic, fail-closed placement solver enforcing tenant/org/namespace isolation, allocatable capacity (`cpu_millicores`, `memory_bytes`, `ephemeral_bytes`, `max_pods`) with CAS-fenced `/t/<tenant>/scheduler/nodes/<node_id>` accounting (preventing overcommit races), node selectors, taints/tolerations (`NoSchedule`, `PreferNoSchedule`, `NoExecute`), hard pod anti-affinity, and topology spread `max_skew`. Assigns monotonic `(schedule_generation, lease_epoch)` per binding; controller reconcile detects expired heartbeats/leases and untolerated `NoExecute` taints, evicting and rescheduling cleanly while rejecting stale node status updates with `ESTALE`.
  - **Cluster DNS & VIP Service Discovery (`crates/cluster-state/src/discovery.rs`, `crates/net-policy/src/cluster_dns.rs`)**: First-class tenant-scoped `ServiceRecord` and `EndpointSliceRecord` (`deny_unknown_fields`), deterministic per-tenant ClusterIP VIP pools (`10.128.0.0/10` + `fd50:6f74::/32`, disjoint from pod overlay `10.64.0.0/10` + `fd50:6f73::/32`), Ready-endpoint reconciliation, and DNS `A` / `AAAA` / `SRV` / headless multi-A resolution wired into `os-cni`, `netd` (`ClusterStateDnsResolver`), and Worker `/api/cluster/*` control endpoints.
  - **Signed Multi-Region Snapshot Replication (`crates/cowfs/src/replication.rs`)**: Dual-signed (`ML-DSA-87 + SLH-DSA-SHA2-256s`, `os.snapshot.replication.v4`) `SnapshotReplicationManifest` and `SignedFailoverPromotion` replicating immutable content-addressed `COWE` v2 / `COWP` v2 ciphertext chunks and `WrappedDekMetadata` exclusively (preserving Zero-Knowledge E2EE with zero plaintext decryption or raw DEK exposure), enforcing incremental delta sync, SHA-384 + Merkle graph verification, monotonic generation anti-rollback, and fenced regional failover promotion (`ESTALE` against stale primaries).
  - Browser `KubeletAgent` verifies `ML-DSA-87` recipient DEK wrap signatures, refuses plaintext `dek_b64`, and chunks `key_custody > 200 KiB` with a SHA-384 manifest. Native `os-native kubelet` forwards `--tls-profile` and `--ca-cert`. The Cloudflare Worker builds with `cf@1.1.0` + `cloudflare.config.ts` (`workersDev: false`, `previewUrls: false`, `durable-object`-scheduled `JobRunnerV2` and `ModuleCompilerV2` containers) into `<TARGET_DIR>/os/{worker,cf}`.

## 5. CSI v1.9, NBD, & `containerd-shim-os-v1`

- **`os-nbd`**: Pure-Rust NBD Fixed Newstyle server/client over `0600` Unix sockets (`READ`/`WRITE`/`FLUSH`/`TRIM`/`WRITE_ZEROES`, `FUA` fenced commits, `4 MiB` cap) over `ROOT_FEATURE_RAW_BLOCK` CoW volumes.
- **`os-csi` (`cowfs.csi.os.dev`)**: Zero-dependency Protobuf v3 + gRPC-over-h2c CSI v1.9 Controller & Node plugin enforcing single-writer `ClusterState` publish fences (refusing `MULTI_NODE_MULTI_WRITER`), default `Encrypted` volumes (`public_unencrypted` RO opt-in only), FUSE3 (`/dev/fuse` v7.31) or host-subvol staging, and per-volume `0600` `os-nbd` block sockets.
- **`containerd-shim-os-v1`**: Containerd shim v2 (TTRPC `v2.Task`/`v3.Task`) running Wasm/WASIX containers in isolated `os-native` kernels with CSI `cowfs` + `/dev/vdN` mounts (`-csi-state /var/lib/os-csi/node` or `OS_CSI_NODE_STATE`).

```bash
# Configure containerd runtime_type = "io.containerd.os.v1" (RuntimeClass handler: os-wasm), then run:
os-csi --mode all --endpoint unix:///run/os-csi/csi.sock --cluster-endpoint http://127.0.0.1:8787 \
  --cluster production --token-file /run/secrets/os-csi-token --instance-id csi-node-1 \
  --node-id node-1 --state /var/lib/os-csi --tenant u0 --stage-mode auto
```

## 6. Outbound Gateway (`netd`), Pure-PQC E2EE Transports, L3 Overlay, & Native TLS 1.3

- **`netd` (`crates/net-policy/src/egress.rs`, `/usr/bin/netctl`)**: Default-deny egress with CIDR/domain allowlists, SSRF & DNS-rebinding defenses, `SO_PEERCRED` attribution, and native TLS 1.3 (`TlsMode::StartTls` → `EOPNOTSUPP`).
- **`pqc-tunnel` (`crates/pqc-tunnel`, lazy `dist/pqc_tunnel_bg.wasm`)**: `ML-KEM-1024 + ML-DSA-87 + HKDF-SHA-384 + HMAC-SHA-384 + AES-256-GCM`, 3-flight handshake, stream + 256-packet sliding datagram anti-replay (zeroizes after 64 auth failures), and in-band rekey. Powers `ShareFs` (`exportd`), `os-native attach`, Browser Remote Varlink, and the L3 overlay.
- **L3 Overlay & `os-cni` (`/dev/net/tun` `0x5457_0301..=0x5457_0303`, `/usr/bin/tunctl`)**: Deterministic IPAM, stateful `OverlayFirewall`, WebRTC/relay (`OverlayRelay` DO, `ConnOrderQueue`), standard CNI plugin (`ADD`/`DEL`/`CHECK`/`VERSION`), wrapping datagrams in `[0x02]` `pqc-tunnel` envelopes (`1280..=1500` B inner IPv6 MTU, `2048` B outer cap).
- **Live Audio SFrame E2EE (`/dev/snd`)**: Mandatory RFC 9605 SFrame `0x0005` (`AES_256_GCM_SHA512_128`) via `RTCRtpScriptTransform` (strips `audio/red`, fails closed if unsupported) with `ML-KEM-1024 + ML-DSA-87` key grants, `required_key_epoch`, `stream_instance_id`, and `sframe_revoke_ack`.
- **Native TLS 1.3 (`rustls 0.23.48` + `aws-lc-rs 1.19.0`, TLS 1.2 compiled out)**:
  - `os-strict`: `MLKEM1024` + `TLS13_AES_256_GCM_SHA384` + `ML_DSA_87` only, requiring explicit pinned `--ca-cert`.
  - `third-party`: `[MLKEM1024, X25519MLKEM768, SECP384R1]`, `AES-256/128-GCM`, `webpki-roots` + optional `--ca-cert` (`<= 4 MiB`).

## 7. `scripts/conformance/check-browser.mjs` Dependency & Size Gates

| Gate | Target / Scope | Enforced Invariant |
| --- | --- | --- |
| `aws-lc-sys` = 0 | `--workspace` on `wasm32-unknown-unknown` & `wasm32-wasip1` | Zero native TLS/C crypto enters any browser or WASI build. |
| Native TPM2 = 0 | `--workspace` + all browser/WASI crates on `wasm32*` | Zero `os-tpm2`, `tss-esapi*`, `tpm2*`, `tpm-protocol*`, or `tcti*` edges in Wasm. |
| Native GUI = 0 | `wasm32*` workspace & headless `os-native` | Zero `os-native-gui`, `tao`, `wry`, `wgpu`, `softbuffer`, or GTK/WebKit edges in Wasm or headless `os-native`. |
| Slim kernel | `os-client-kernel` (`wasm32-unknown-unknown`) | `ml-kem` = 0, normal `pqc-auth` = 0, `os-image/signing` = 0; no dual publisher keygen/signing exports in `<TARGET_DIR>/os/dist/client_kernel.js`. |
| Lazy PQC signing | `pqc-auth` (`wasm32-unknown-unknown`) | `slh-dsa` dual publisher signing lives strictly in lazy `<TARGET_DIR>/os/dist/pqc_auth_bg.wasm`. |
| Pure-PQC lockfile | `Cargo.lock` | Zero `ed25519` crates anywhere in the graph. |
| Raw WASM cap | All `<TARGET_DIR>/os/dist/*.wasm` (`--profile size`) | Every raw `.wasm` file `<= 25 MiB` (`26,214,400` bytes); enforced alongside target-dir isolation by `cargo xtask check --require-dist`. |

## 8. Planned Cluster Roadmap

- **QUIC / WebTransport dataplane**: High-throughput overlay & storage transport.
- **Rolling updates & traffic shifting**: Health-gated canary rollouts built on top of `EndpointSlice` service discovery.
