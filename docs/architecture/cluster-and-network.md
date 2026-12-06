# Native Host, Cluster Runtime, CSI/NBD, & Networking

All Phase 9 and Phase 10 subsystems build strictly on the frozen OS kernel, VFS, and `os-cowfs` contracts without introducing Linux ELF delegation or weakening local-first isolation.

## 1. Native Linux Host (`crates/os-native`)
- Runs the same portable Rust kernel (`os-kernel`, `os-vfs`, `os-cowfs`, `os-image`) with `wasmtime` executing Release v3 WASI/WASIX binaries on native Linux.
- Enforces epoch-based Wasmtime preemption (`< 200 ms` on `SIGKILL`), strict `\0asm` execution (any `\x7fELF` returns `ENOEXEC`), and full parity with browser `os-cowfs` v2 boot, recovery, and POSIX conformance tests.
- Remote seat `attach` / `exec` (`crates/os-native/src/attach_cli.rs`) runs over authenticated `pqc-tunnel` Stream transport, verifying the server's `ML-DSA-87` host key via explicit `--host-key-pin <96-hex>` or TOFU persisted in `~/.config/os-native/seat_known_hosts` (mode `0600`, `1 MiB` hard cap; overrideable via `--known-hosts <FILE>`).

## 2. Cloud Volumes & OCI v1.1 Registry (`crates/oci`, `crates/worker`)
- **`StorageVolume` Durable Object (`VOLUME_VERSION = 2`, `CONTROL_BODY_MAX = 10 MiB`)**: Triple-fenced single-writer remote `os-cowfs` v2 head & pack storage (`fence_epoch` CAS, `ESTALE` sticky fencing on takeover). Enforces client-side zero-knowledge encryption by default (`VolumeEncryptionMode::Encrypted` with Option 2 `COWE` v2 envelopes, IND-CPA `COWP` v2 packs carrying `key_epoch` + `origin_lineage_id[16]` in the 30-byte trailer header, `COWK` v2 `LineageKeyring`, and `DekWrapV2` up to 512 wraps per update; explicit `PublicUnencrypted` catalog sysroots lock `EROFS` once `epoch >= 1`), HTTP `412` `rekey_required` + 64-bit `min_write_epoch` epoch-exhaustion fencing, `Op::Fork` fresh lineage/DEK isolation, sticky `packs.owner_volume` (`''` for permanently shared packs), and transactional `pending_volume_revocations` outbox draining (see [storage.md](storage.md)).
- **OCI v1.1 Distribution Registry (`/v2/*`, `crates/oci`)**: Content-addressed blobs, manifests, referrers (`ML-DSA-87` signed under `os.oci.artifact.v3`), and Wasm/WASIX OCI image layers with monotonic registry scope attenuation (`ServiceAuth v2`). Uses `OciSha256([u8; 32])` strictly at the wire-mandated OCI boundary (OS-internal CAS uses SHA-384 `CasDigest([u8; 48])`). Plaintext tar/stream export from `Encrypted` CowFS mounts is refused (`EACCES`).

## 3. Cluster State & Kubelet (`crates/cluster-state`, `crates/task-sdk`, `crates/services/src/bin/kubelet.rs`)
- **`ClusterState` (`crates/cluster-state`)**: Transactional key-value control plane (`Txn` compare-and-swap, leases, watch streams) storing node heartbeats, task specs/status, and CSI publish fences under tenant-isolated prefixes (`/t/<tenant>/...`).
- **`kubelet` & `os-task-sdk`**: Node agent reconciling scheduled Wasm/WASIX tasks into isolated `SandboxKernel` instances (enforcing `pids.max`, `memory.max`, `io.max`, read-only image roots, and bounded task timeouts). Native `os-native run` and `os-native kubelet {enroll,run,submit,cancel}` accept `--tls-profile <os-strict|third-party>` and `--ca-cert <PATH>`, propagating `tls_config` through `SandboxRemoteAuth` transports (`crates/os-native/src/sandbox.rs`).
- **Browser sandbox key custody (`crates/client-kernel/src/sandbox.rs`, `web/kernel/kubelet-agent.js`)**: Verifies `ML-DSA-87` `DekWrapV2` signatures against `granter_vk_b64` on encrypted outputs. `KubeletAgent` refuses plaintext `dek_b64` inside `key_custody` and chunks serialized `key_custody` > 200 KiB across `.../key_custody/0..N-1` (within the 256 KiB value and 512 KiB per-txn limits) with a SHA-384 manifest at `.../key_custody`.

## 4. CSI v1.9, NBD, & `containerd-shim-os-v1` (`crates/os-csi`, `crates/os-nbd`, `crates/containerd-shim-os`)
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

## 5. Outbound Gateway (`netd`), Pure-PQC E2EE Transports, Native TLS 1.3, & L3 Overlay (`os-cni`)
- **`netd` (`crates/net-policy/src/egress.rs`, `crates/services/src/netd.rs`, `crates/os-native/src/netd.rs`, `/usr/bin/netctl`)**:
  - Default-deny egress policy with explicit CIDR/domain allowlists, SSRF protection (blocking loopback, link-local, RFC1918, metadata IPs, and DNS rebinding), per-process `SO_PEERCRED` attribution, and bounded HTTP/TCP proxying. On native hosts, `netd` terminates `TlsMode::On` via native TLS 1.3 (`tokio-rustls`); `TlsMode::StartTls` returns `EOPNOTSUPP`.
- **Pure-PQC Tunnel (`crates/pqc-tunnel` v2, lazy `dist/pqc_tunnel_bg.wasm`)**:
  - `ML-KEM-1024` + `ML-DSA-87` + `HKDF-SHA-384` + `HMAC-SHA-384` + `AES-256-GCM`; 3-flight handshake (`ClientHello`, `ServerHello`, mandatory `ClientFinished`), ordered stream and unordered 256-packet datagram sliding anti-replay bitmap modes (`DATAGRAM_REPLAY_WINDOW = 256`, updated strictly after AEAD tag verification; fail-closed and zeroized after 64 failed auth attempts), and in-band rekey (`FRAME_REKEY_INIT` / `FRAME_REKEY_RESP`).
  - **Shared Mounts Stream E2EE (`ShareFs` / `exportd`)**: `osfs:<uuid>.<96hex>` key-pinned addresses, mutual in-tunnel Argon2id PSK proof (`os.mount.psk-proof.v2` / `os.mount.psk-ack.v2`), SAS verification modal, and `PortMessagePolicy::NegotiatedRemote` enforcing negotiated framing over remote `P2p`/`Relay` transports (`crates/client-kernel/src/export_bridge.rs`).
- **L3 Overlay & CNI (`crates/net-policy/src/overlay.rs`, `crates/client-kernel/src/tun_bridge.rs`, `web/kernel/overlay-transport.js`, `crates/os-native/src/overlay.rs`, `crates/os-cni`, `/usr/bin/tunctl`)**:
  - Virtual `/dev/net/tun` interface with deterministic IPAM, stateful L3 `OverlayFirewall`, WebRTC/relay peer transport (`OverlayRelay` DO, `wss://` on native), and a standard Linux CNI plugin binary (`os-cni` implementing `ADD`/`DEL`/`CHECK`/`VERSION`).
  - Both browser and native overlay peers wrap datagrams in canonical `[0x02]` `pqc-tunnel` Datagram envelopes, enforcing RFC 8200 IPv6 `1280..=1500` B inner TUN MTU and a `2048` B outer wire cap (`OVERLAY_MAX_PQC_DATAGRAM_BYTES = 2048`), with per-`conn_id` FIFO ordering via `ConnOrderQueue` (`crates/worker/src/overlay_do.rs`).
- **Live Audio WebRTC SFrame E2EE (`/dev/snd`, `web/gui/sframe-transform.js`, `web/gui/media-broker.js`, `crates/worker/src/dev/snd.rs`)**:
  - Mandatory RFC 9605 SFrame `0x0005` (`AES_256_GCM_SHA512_128`, 128-bit tag, canonical minimal header codec, single-direction keys) over per-`RTCRtpSender`/`RTCRtpReceiver` `RTCRtpScriptTransform` Workers (fails closed if `RTCRtpScriptTransform` is unavailable).
  - Strips `audio/red` (RFC 2198) from SDP and codec preferences; distributes keys via signed `ML-KEM-1024` + `ML-DSA-87` grants (with per-session ephemeral `ML-KEM-1024` keys for anonymous `0666` guest listeners), enforcing durable server-side `required_key_epoch`, per-publish 128-bit `stream_instance_id`, periodic `/api/events` heartbeat `pong` epoch leases, and monotonic `req_id`-matched `sframe_revoke_ack` confirmations.
- **Native TLS 1.3 (`rustls 0.23.48` + `aws-lc-rs 1.19.0`, TLS 1.2 compiled out; `crates/os-native/src/tls.rs`, `xtask/src/tls.rs`)**:
  - `os-strict` (`TlsProfile::OsStrict`): `TLS13_AES_256_GCM_SHA384` only, `[MLKEM1024]` key exchange only, `ML_DSA_87` certificate and handshake signature verification only, requiring an explicit pinned non-empty root store (`--ca-cert`, fails closed when empty/omitted).
  - `third-party` (`TlsProfile::ThirdParty`): key exchange `[MLKEM1024, X25519MLKEM768, SECP384R1]` (no classical `X25519`), cipher suites `[TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256]` (AES-256 preferred, RFC 8446 fallback for public Web PKI interop), `webpki-roots` plus optional `--ca-cert` (up to `MAX_CA_PEM_BYTES = 4 MiB`).
  - Wired across `netd` (`TlsMode::On`), `http_client`, `cluster_http`, `overlay` (`wss://`), `sandbox` (`SandboxRemoteAuth`), `kubelet` / `main` (`--tls-profile`, `--ca-cert`), and `xtask/src/oci.rs` (`https://`).
  - `scripts/conformance/check-browser.mjs` enforces automated dependency isolation (`aws-lc-sys` absent on `wasm32-unknown-unknown` and `wasm32-wasip1`, `ml-kem` and normal `pqc-auth` absent from `os-client-kernel`, zero `ed25519` crates in `Cargo.lock`).

## 6. Planned Cluster Roadmap
- **Phase 9.2**: Multi-node scheduler, placement constraints, affinity/anti-affinity, and automated rescheduling on node lease expiry.
- **Phase 9.2-Q**: QUIC / WebTransport low-latency overlay & storage dataplane alongside WebRTC/HTTP.
- **Phase 9.3**: Cluster service discovery (DNS/VIP), rolling updates, and health-gated traffic shifting.
- **Phase 9.4**: Multi-region `os-cowfs` async snapshot replication and regional failover.
