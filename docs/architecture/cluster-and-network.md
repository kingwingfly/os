# Native Host, Varlink IPC, TPM2 Attestation, Cluster Runtime, CSI/NBD, & Networking

All Phase 6 (#137), Phase 9, and Phase 10 subsystems build strictly on the frozen OS kernel, VFS, 74-call `abi::Call`, and `os-cowfs` contracts without introducing Linux ELF delegation or weakening local-first isolation.

## 1. Native Linux Host (`crates/os-native`)
- Runs the same portable Rust kernel (`os-kernel`, `os-vfs`, `os-cowfs`, `os-image`, `os-varlink`) with `wasmtime` executing Release v4 WASI/WASIX binaries on native Linux.
- Enforces epoch-based Wasmtime preemption (`< 200 ms` on `SIGKILL`), strict `\0asm` execution (any `\x7fELF` returns `ENOEXEC`), and full parity with browser `os-cowfs` v2 Amutable boot, recovery, `homed`, `repart`, `boot-ctl`, and POSIX conformance tests.
- Remote seat `attach` / `exec` (`crates/os-native/src/attach_cli.rs`) runs over authenticated `pqc-tunnel` Stream transport, verifying the server's `ML-DSA-87` host key via explicit `--host-key-pin <96-hex>` or TOFU persisted in `~/.config/os-native/seat_known_hosts` (mode `0600`, `1 MiB` hard cap; overrideable via `--known-hosts <FILE>`).
- `os-native run` accepts:
  - `--tpm2-device <auto|/dev/tpmrm0|swtpm:...|sim|sim:FILE>` (or `OS_TPM2_DEVICE`) for native TPM 2.0 measured boot and `/dev/tpm-ctl`
  - `--varlink-tls-listen <ADDR> --varlink-tls-cert <PEM> --varlink-tls-key <PEM> --varlink-iam-config <JSON>` for Remote Varlink over Wave F `os_strict` TLS 1.3
  - `--tls-profile <os-strict|third-party>` and `--ca-cert <PATH>` for outbound native TLS 1.3 connections

## 2. Varlink IPC & Remote Varlink Transport Split (`crates/varlink`, `varlinkd`, `varlinkctl`)
Implemented in `crates/varlink` (`os-varlink`, `#![forbid(unsafe_code)]`), `crates/utilities/src/{varlinkd,varlinkctl}.rs`, `crates/os-native/src/varlink_bridge.rs`, `web/kernel/varlink-bridge.js`, and `crates/worker/src/varlink.rs`:

- **Protocol & IDL Validation (`crates/varlink/idl/*.varlink`, `crates/varlink/src/{framing,idl}.rs`)**:
  - Compact NUL-delimited (`\0`) UTF-8 JSON framing (`MAX_VARLINK_FRAME_BYTES = 4 MiB`), supporting single-reply, `--more` streaming, and `--oneway` calls.
  - Embeds and strictly validates `org.varlink.service.varlink` (`GetInfo`, `GetInterfaceDescription`) plus 8 canonical `io.systemd.*` interfaces (`45` total governed methods).
- **Local Unix-Domain Sockets (`/usr/bin/varlinkd`, supervised by PID 1 via `varlinkd.service`)**:
  - Binds all 8 sockets under `/run/systemd/` (`0o666`, cleaning stale sockets first) and signals `NOTIFY_SOCKET` `READY=1` only after all 8 are listening:
    - `/run/systemd/io.systemd.Manager`
    - `/run/systemd/io.systemd.Boot`
    - `/run/systemd/io.systemd.SysUpdate`
    - `/run/systemd/io.systemd.Sysext`
    - `/run/systemd/io.systemd.Confext`
    - `/run/systemd/io.systemd.Home`
    - `/run/systemd/io.systemd.Credentials`
    - `/run/systemd/io.systemd.Repart`
  - Uses a non-spinning WASI `poll_oneoff` event loop and authenticates every peer strictly via kernel `SO_PEERCRED` (`pid`, `uid`, `gid`), enforcing the fail-closed 45-method `AUTHZ_MATRIX` (`LocalRule::AnyUid`, `LocalRule::RootOnly`, or `LocalRule::RootOrTargetUser { user_param: "user" }` for `io.systemd.Home.{Inspect,Activate,Deactivate}`).
- **CLI (`/usr/bin/varlinkctl`)**:
  - `varlinkctl validate-idl --builtin | <FILE...>`
  - `varlinkctl info <ADDRESS>`
  - `varlinkctl list-interfaces <ADDRESS>`
  - `varlinkctl list-methods <ADDRESS> [INTERFACE]`
  - `varlinkctl introspect <ADDRESS> [INTERFACE] [--openapi]`
  - `varlinkctl openapi [--builtin | <ADDRESS> [INTERFACE]] [--title=STR] [--version=STR]`
  - `varlinkctl call <ADDRESS> <INTERFACE.METHOD> [PARAMETERS_JSON] [--more] [--oneway]`
- **Deterministic OpenAPI 3.1.0 Projection (`crates/varlink/src/openapi.rs`, `GET /api/varlink/openapi`)**:
  - Projects every validated `.varlink` interface onto `/v1/<interface>/<Method>` HTTP POST operations using JSON Schema 2020-12 (`["<type>", "null"]` / `anyOf`, never OpenAPI 3.0 `nullable: true`), `BTreeMap`-ordered maps, `<interface>.<TypeName>` scoped schema names, and `x-varlink-authz` metadata documenting local and remote RBAC rules. Served statelessly by the Worker edge at `GET /api/varlink/openapi[?interface=<name>]`.
- **Remote Varlink Transport Split & Authorization**:
  - **Native `os-native` (`NativeVarlinkTlsServer` / `NativeVarlinkTlsClient`, `crates/os-native/src/varlink_bridge.rs`)**: runs NUL-delimited Varlink directly over Wave F **`os_strict` TLS 1.3** (`MLKEM1024` + `TLS13_AES_256_GCM_SHA384` + `ML_DSA_87` ONLY; zero TLS 1.2), strips `_auth` (`RemoteAuthEnvelope`) prior to dispatch, and enforces RFC 9964 `ML-DSA-87` Service Account JWT + org RBAC (`os_varlink::authz::authorize_remote`) against `VarlinkIamConfig` before forwarding to `/run/systemd/<iface>` or `VarlinkBridgeTarget::GuestKernel`.
  - **Browser Wasm (`web/kernel/varlink-bridge.js`)**: lazily loads `dist/pqc-tunnel.js` + `dist/pqc_tunnel_bg.wasm` on demand (zero `client_kernel_bg.wasm` bloat), tunnels NUL-delimited Varlink frames exclusively inside authenticated **`pqc-tunnel` Stream E2EE** (`ML-KEM-1024 + ML-DSA-87 + HKDF-SHA-384 + AES-256-GCM`) with a bounded `WasmNonceReplayCache` (`accept_with_cache`), strips `_auth`, verifies authorization against **`POST /api/varlink/authorize`** (`credentials: 'omit'`, never ambient cookies), and never touches local `/run/systemd/<iface>` sockets unless `allowed === true`.

## 3. Native TPM 2.0 vs Browser `SoftwareVault` Attestation Boundary
- **Shared Contract (`crates/abi/src/tpm_ctl.rs`)**: defines `AttestationBackend`, `/dev/tpm-ctl` (`0x5457_0801..=0x5457_0808`), `PRE_UNLOCK_PCRS = [11, 12, 13]`, `STAGE2_EXT_PCR = 14`, `TPM_MEASURE_LOG_PATH = "/run/log/systemd/tpm2-measure.log"`, `Luks2Tpm2Token` (`"systemd-tpm2"`), and `SoftwareVault`.
- **Native-Only TPM 2.0 Implementation (`crates/os-tpm2`, `crates/os-native/src/tpm_ctl.rs`)**:
  - Hard-gated against Wasm (`#[cfg(target_arch = "wasm32")] compile_error!`), `#![forbid(unsafe_code)]`, pure-Rust TCG TPM 2.0 wire protocol (`wire.rs`) supporting `/dev/tpmrm0` (`LinuxTpmRmTransport`), `swtpm:<addr>` (`SwtpmSocketTransport`), and a built-in wire-level simulator (`SimTpm2Transport` for CI and host testing).
  - Probes `TPM2_GetCapability(TPM_CAP_PCRS)` and selects **`SHA-384`** (`0x000c`) first, with explicit documented fallback to **`SHA-256`** (`0x000b`, `fallback_from_sha384: true`).
  - Measures Stage 0/1 UKI/release/initramfs (PCR 11), locked cmdline/trust anchor (PCR 12), and sorted `<entry>.extra.d/` sidecars + Stage 1 early confexts (PCR 13) strictly **before** `/var` LUKS2 unlock; extends Stage 2 `sysext`/`confext` digests into PCR 14 (unconditionally refused by `validate_pre_unlock_pcrs` for pre-unlock `/var` sealing).
  - Supports `pcrlock` (`PolicyOR`, `$STATE/tpm2-pcrlock.json`) automatically updated by `updatectl` / `systemd-sysupdate`, plus `TPM2_Quote` attestation verified via `TPM2_VerifySignature`.
- **Honest Browser Wasm Boundary (`crates/client-kernel/src/tpm_ctl.rs`, `web/kernel/vault-host.js`)**:
  - Browser tabs run `abi::tpm_ctl::SoftwareVault`, reporting `has_tpm2: false` and `backend: "software-vault"` on `TPM_IOC_STATUS` (and `systemd-creds has-tpm2` → `no`, exit `1`).
  - All hardware TPM2 operations (`READ_PCRS`, `QUOTE`, `MEASURE`, `SEAL`, `UNSEAL`, `PCRLOCK_UPDATE`) fail closed with `ENODEV`, and `systemd-repart Encrypt=tpm2` fails closed with `EOPNOTSUPP`. Browser key custody remains backed honestly by `web/kernel/vault-host.js` + passphrase / split-share IndexedDB without ever spoofing hardware attestation.

## 4. Cloud Volumes & OCI v1.1 Registry (`crates/oci`, `crates/worker`)
- **`StorageVolume` Durable Object (`VOLUME_VERSION = 2`, `STORAGE_SCHEMA_VERSION = 4`, `CONTROL_BODY_MAX = 10 MiB`)**: Triple-fenced single-writer remote `os-cowfs` v2 head & pack storage (`fence_epoch` CAS, `ESTALE` sticky fencing on takeover). Enforces client-side zero-knowledge encryption by default (`VolumeEncryptionMode::Encrypted` with Option 2 `COWE` v2 envelopes, IND-CPA `COWP` v2 packs carrying `key_epoch` + `origin_lineage_id[16]` in the 30-byte trailer header, `COWK` v2 `LineageKeyring`, and `DekWrapV2` up to 512 wraps per update; explicit `PublicUnencrypted` catalog sysroots lock `EROFS` once `epoch >= 1`), HTTP `412` `rekey_required` + 64-bit `min_write_epoch` epoch-exhaustion fencing, `Op::Fork` fresh lineage/DEK isolation, `Op::FactoryResetVolume` (`POST /api/volumes/factory-reset`) cryptographic wrap/snapshot/keyring purge + incarnation advance, sticky `packs.owner_volume` (`''` for permanently shared packs), and transactional `pending_volume_revocations` outbox draining (see [storage.md](storage.md)).
- **OCI v1.1 Distribution Registry (`/v2/*`, `crates/oci`)**: Content-addressed blobs, manifests, referrers (dual `ML-DSA-87 + SLH-DSA-SHA2-256s` signed under `os.oci.artifact.v4`), and Wasm/WASIX OCI image layers with monotonic registry scope attenuation (`ServiceAuth v2`). Uses `OciSha256([u8; 32])` strictly at the wire-mandated OCI boundary (OS-internal CAS uses SHA-384 `CasDigest([u8; 48])`). Plaintext tar/stream export from `Encrypted` CowFS mounts is refused (`EACCES`).

## 5. Cluster State & Kubelet (`crates/cluster-state`, `crates/task-sdk`, `crates/services/src/bin/kubelet.rs`)
- **`ClusterState` (`crates/cluster-state`, `CLUSTER_SCHEMA_VERSION = 2`)**: Transactional key-value control plane (`Txn` compare-and-swap, leases, watch streams) storing node heartbeats, task specs/status, and CSI publish fences under tenant-isolated prefixes (`/t/<tenant>/...`).
- **`kubelet` & `os-task-sdk`**: Node agent reconciling scheduled Wasm/WASIX tasks into isolated `SandboxKernel` instances (enforcing `pids.max`, `memory.max`, `io.max`, read-only image roots, and bounded task timeouts). Native `os-native run` and `os-native kubelet {enroll,run,submit,cancel}` accept `--tls-profile <os-strict|third-party>` and `--ca-cert <PATH>`, propagating `tls_config` through `SandboxRemoteAuth` transports (`crates/os-native/src/sandbox.rs`).
- **Browser sandbox key custody (`crates/client-kernel/src/sandbox.rs`, `web/kernel/kubelet-agent.js`)**: Verifies `ML-DSA-87` `DekWrapV2` signatures against `granter_vk_b64` on encrypted outputs. `KubeletAgent` refuses plaintext `dek_b64` inside `key_custody` and chunks serialized `key_custody` > 200 KiB across `.../key_custody/0..N-1` (within the 256 KiB value and 512 KiB per-txn limits) with a SHA-384 manifest at `.../key_custody`.

## 6. CSI v1.9, NBD, & `containerd-shim-os-v1` (`crates/os-csi`, `crates/os-nbd`, `crates/containerd-shim-os`)
- **Raw LBA CoW Block Volumes (`os-cowtree`, `os-cowfs`)**: Block-addressable CoW volumes inside the same Merkle B+tree (`ROOT_FEATURE_RAW_BLOCK`), supporting O(1) snapshots/forks, SHA-384 `fsck` (with `ScopedShared` shared-pack verification), and `/dev/vdN` raw I/O.
- **`os-nbd`**: Pure-Rust NBD Fixed Newstyle server/client over `0600` Unix sockets (`NBD_CMD_{READ,WRITE,FLUSH,TRIM,WRITE_ZEROES}`, `FUA` fenced commits, `4 MiB` I/O cap).
- **`os-csi` (`cowfs.csi.os.dev`)**: Zero-dependency Protobuf v3 + gRPC-over-h2c CSI v1.9 Controller & Node plugin over `0600` Unix sockets:
  - Enforces single-writer fenced publish leases in `ClusterState` (refuses `MULTI_NODE_MULTI_WRITER`, allows `MULTI_NODE_READER_ONLY`).
  - Provisions `Encrypted` CowFS volumes by default (requiring explicit read-only opt-in for `os.csi/encryption_mode=public_unencrypted`), with atomic `0600` wrap persistence and shared-wrap migration (`crates/os-csi/src/{controller,node}.rs`).
  - Stages filesystem volumes through FUSE (`/dev/fuse` ABI v7.31, `fusermount3` and `SCM_RIGHTS`) or a live, fenced CowFS actor in host-subvol mode. Block volumes use per-volume `0600` `os-nbd` sockets.
- **`containerd-shim-os-v1`**: Standard containerd shim v2 speaking TTRPC v1 (`containerd.task.v2.Task` and `v3.Task`), running Wasm/WASIX containers in isolated `os-native` kernels with CSI `cowfs` + raw `/dev/vdN` mounts and `< 200 ms` `SIGKILL` preemption (refuses `\x7fELF` with `ENOEXEC`).

### Containerd & CSI Quick Setup
```toml
# /etc/containerd/config.toml
version = 2
[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.os-wasm]
  runtime_type = "io.containerd.os.v1"
```

```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: os-wasm
handler: os-wasm
```

```bash
# Standalone combined CSI Controller + Node plugin
os-csi --mode all \
  --endpoint unix:///run/os-csi/csi.sock \
  --cluster-endpoint http://127.0.0.1:8787 \
  --cluster production \
  --token-file /run/secrets/os-csi-token \
  --instance-id csi-node-1 \
  --node-id node-1 \
  --state /var/lib/os-csi \
  --tenant u0 \
  --stage-mode auto
```

Supply the ClusterState endpoint, cluster name, instance ID, and a process token using `--token TOKEN` or `--token-file PATH`.

Pass `-csi-state /var/lib/os-csi/node` (or `OS_CSI_NODE_STATE`) to `containerd-shim-os-v1` to coordinate single-writer leases and NBD block sockets with `os-csi`.

## 7. Outbound Gateway (`netd`), Pure-PQC E2EE Transports, Native TLS 1.3, L3 Overlay (`os-cni`), & WASM Isolation Matrix
- **`netd` (`crates/net-policy/src/egress.rs`, `crates/services/src/netd.rs`, `crates/os-native/src/netd.rs`, `/usr/bin/netctl`)**:
  - Default-deny egress policy with explicit CIDR/domain allowlists, SSRF protection (blocking loopback, link-local, RFC1918, metadata IPs, and DNS rebinding), per-process `SO_PEERCRED` attribution, and bounded HTTP/TCP proxying. On native hosts, `netd` terminates `TlsMode::On` via native TLS 1.3 (`tokio-rustls`); `TlsMode::StartTls` returns `EOPNOTSUPP`.
- **Pure-PQC Tunnel (`crates/pqc-tunnel` v2, lazy `dist/pqc_tunnel_bg.wasm`)**:
  - `ML-KEM-1024` + `ML-DSA-87` + `HKDF-SHA-384` + `HMAC-SHA-384` + `AES-256-GCM`; 3-flight handshake (`ClientHello`, `ServerHello`, mandatory `ClientFinished`), ordered stream and unordered 256-packet datagram sliding anti-replay bitmap modes (`DATAGRAM_REPLAY_WINDOW = 256`, updated strictly after AEAD tag verification; fail-closed and zeroized after 64 failed auth attempts), and in-band rekey (`FRAME_REKEY_INIT` / `FRAME_REKEY_RESP`).
  - Used by **Shared Mounts (`ShareFs` / `exportd`)** (`osfs:<uuid>.<96hex>`, mutual in-tunnel Argon2id PSK proof, SAS verification, `PortMessagePolicy::NegotiatedRemote`, `crates/client-kernel/src/export_bridge.rs`) and **Browser Remote Varlink** (`web/kernel/varlink-bridge.js`).
- **L3 Overlay & CNI (`crates/net-policy/src/overlay.rs`, `crates/client-kernel/src/tun_bridge.rs`, `web/kernel/overlay-transport.js`, `crates/os-native/src/overlay.rs`, `crates/os-cni`, `/usr/bin/tunctl`)**:
  - Virtual `/dev/net/tun` interface (`0x5457_0301..=0x5457_0303`) with deterministic IPAM, stateful L3 `OverlayFirewall`, WebRTC/relay peer transport (`OverlayRelay` DO, `wss://` on native), and a standard Linux CNI plugin binary (`os-cni` implementing `ADD`/`DEL`/`CHECK`/`VERSION`).
  - Both browser and native overlay peers wrap datagrams in canonical `[0x02]` `pqc-tunnel` Datagram envelopes, enforcing RFC 8200 IPv6 `1280..=1500` B inner TUN MTU and a `2048` B outer wire cap (`OVERLAY_MAX_PQC_DATAGRAM_BYTES = 2048`), with per-`conn_id` FIFO ordering via `ConnOrderQueue` (`crates/worker/src/overlay_do.rs`).
- **Live Audio WebRTC SFrame E2EE (`/dev/snd`, `web/gui/sframe-transform.js`, `web/gui/media-broker.js`, `crates/worker/src/dev/snd.rs`)**:
  - Mandatory RFC 9605 SFrame `0x0005` (`AES_256_GCM_SHA512_128`, 128-bit tag, canonical minimal header codec, single-direction keys) over per-`RTCRtpSender`/`RTCRtpReceiver` `RTCRtpScriptTransform` Workers (fails closed if `RTCRtpScriptTransform` is unavailable).
  - Strips `audio/red` (RFC 2198) from SDP and codec preferences; distributes keys via signed `ML-KEM-1024` + `ML-DSA-87` grants, enforcing durable server-side `required_key_epoch`, per-publish 128-bit `stream_instance_id`, periodic `/api/events` heartbeat `pong` epoch leases, and monotonic `req_id`-matched `sframe_revoke_ack` confirmations.
- **Native TLS 1.3 (`rustls 0.23.48` + `aws-lc-rs 1.19.0`, TLS 1.2 compiled out; `crates/os-native/src/tls.rs`, `xtask/src/tls.rs`)**:
  - `os-strict` (`TlsProfile::OsStrict`): `TLS13_AES_256_GCM_SHA384` only, `[MLKEM1024]` key exchange only, `ML_DSA_87` certificate and handshake signature verification only, requiring an explicit pinned non-empty root store (`--ca-cert`, fails closed when empty/omitted). Used by `NativeVarlinkTlsServer` / `NativeVarlinkTlsClient`.
  - `third-party` (`TlsProfile::ThirdParty`): key exchange `[MLKEM1024, X25519MLKEM768, SECP384R1]` (no classical `X25519`), cipher suites `[TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256]`, `webpki-roots` plus optional `--ca-cert` (`MAX_CA_PEM_BYTES = 4 MiB`).
  - Wired across `netd` (`TlsMode::On`), `http_client`, `cluster_http`, `overlay` (`wss://`), `sandbox` (`SandboxRemoteAuth`), `varlink_bridge`, `kubelet` / `main`, and `xtask/src/oci.rs` (`https://`).

### `scripts/conformance/check-browser.mjs` Dependency & Size Isolation Matrix

| Gate | Target / Scope | Enforced Invariant |
| --- | --- | --- |
| `aws-lc-sys` = 0 | `--workspace` on `wasm32-unknown-unknown` & `wasm32-wasip1` | Zero native TLS/C crypto crates enter any browser or WASI target. |
| Native TPM2 = 0 | `--workspace` + `os-client-kernel`, `os-ui`, `pqc-verify`, `pqc-auth`, `pqc-tunnel`, `os`, `os-utilities`, `os-services` on `wasm32-unknown-unknown` & `wasm32-wasip1` | Zero `os-tpm2`, `tss-esapi*`, `tpm2*`, `tpm-protocol*`, or `tcti*` edges enter any Wasm target. |
| Kernel PQC & signing slimness | `os-client-kernel` on `wasm32-unknown-unknown` | `ml-kem` = 0, normal `pqc-auth` = 0, `os-image/signing` (`default`) = 0; no `wasm_generate_publisher_key*` or `wasm_sign_*publisher_dual` exports in `dist/client_kernel.js`. |
| Lazy publisher keygen | `pqc-auth` on `wasm32-unknown-unknown` | `slh-dsa` dual publisher keygen/signing resides exclusively in lazy-loaded `dist/pqc_auth_bg.wasm`. |
| Pure-PQC lockfile | `Cargo.lock` | Zero `ed25519` crates anywhere in the dependency graph. |
| Raw WASM size ceiling | All `dist/*.wasm` built with `--profile size` (`scripts/build.mjs`) | Every raw `.wasm` file `<= 25 MiB` (`26,214,400` bytes). |

## 8. Planned Cluster Roadmap
- **Phase 9.2**: Multi-node scheduler, placement constraints, affinity/anti-affinity, and automated rescheduling on node lease expiry.
- **Phase 9.2-Q**: QUIC / WebTransport low-latency overlay & storage dataplane alongside WebRTC/HTTP.
- **Phase 9.3**: Cluster service discovery (DNS/VIP), rolling updates, and health-gated traffic shifting.
- **Phase 9.4**: Multi-region `os-cowfs` async snapshot replication and regional failover.
