# Native Host, Cluster Runtime, CSI/NBD, & Networking

All Phase 9 and Phase 10 subsystems build strictly on the frozen OS kernel, VFS, and `os-cowfs` contracts without introducing Linux ELF delegation or weakening local-first isolation.

## 1. Native Linux Host (`crates/os-native`)
- Runs the same portable Rust kernel (`os-kernel`, `os-vfs`, `os-cowfs`, `os-image`) with `wasmtime` executing Release v2 WASI/WASIX binaries on native Linux.
- Enforces epoch-based Wasmtime preemption (`< 200 ms` on `SIGKILL`), strict `\0asm` execution (any `\x7fELF` returns `ENOEXEC`), and full parity with browser `os-cowfs` boot, recovery, and POSIX conformance tests.

## 2. Cloud Volumes & OCI v1.1 Registry (`crates/oci`, `crates/worker`)
- **`StorageVolume` Durable Object**: Triple-fenced single-writer remote `os-cowfs` head & pack storage (`fence_epoch` CAS, `ESTALE` sticky fencing on takeover).
- **OCI v1.1 Distribution Registry (`/v2/*`, `crates/oci`)**: Content-addressed blobs, manifests, referrers, and Wasm/WASIX OCI image layers with monotonic registry scope attenuation (`ServiceAuth v2`).

## 3. Cluster State & Kubelet (`crates/cluster-state`, `crates/task-sdk`, `crates/services/src/bin/kubelet.rs`)
- **`ClusterState` (`crates/cluster-state`)**: Transactional key-value control plane (`Txn` compare-and-swap, leases, watch streams) storing node heartbeats, task specs/status, and CSI publish fences under tenant-isolated prefixes (`/t/<tenant>/...`).
- **`kubelet` & `os-task-sdk`**: Node agent reconciling scheduled Wasm/WASIX tasks into isolated `SandboxKernel` instances (enforcing `pids.max`, `memory.max`, `io.max`, read-only image roots, and bounded task timeouts).

## 4. CSI v1.9, NBD, & `containerd-shim-os-v1` (`crates/os-csi`, `crates/os-nbd`, `crates/containerd-shim-os`)
- **Raw LBA CoW Block Volumes (`os-cowtree`, `os-cowfs`)**: Block-addressable CoW volumes inside the same Merkle B+tree (`ROOT_FEATURE_RAW_BLOCK`), supporting O(1) snapshots/forks, SHA-256 `fsck`, and `/dev/vdN` raw I/O.
- **`os-nbd`**: Pure-Rust NBD Fixed Newstyle server/client over `0600` Unix sockets (`NBD_CMD_{READ,WRITE,FLUSH,TRIM,WRITE_ZEROES}`, `FUA` fenced commits, `4 MiB` I/O cap).
- **`os-csi` (`cowfs.csi.os.dev`)**: Zero-dependency Protobuf v3 + gRPC-over-h2c CSI v1.9 Controller & Node plugin over `0600` Unix sockets:
  - Enforces single-writer fenced publish leases in `ClusterState` (refuses `MULTI_NODE_MULTI_WRITER`, allows `MULTI_NODE_READER_ONLY`).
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

## 5. Outbound Gateway (`netd`) & L3 Overlay (`os-cni`)
- **`netd` (`crates/net-policy/src/egress.rs`, `crates/services/src/netd.rs`, `/usr/bin/netctl`)**:
  - Default-deny egress policy with explicit CIDR/domain allowlists, SSRF protection (blocking loopback, link-local, RFC1918, metadata IPs, and DNS rebinding), per-process `SO_PEERCRED` attribution, and bounded HTTP/TCP proxying.
- **L3 Overlay & CNI (`crates/net-policy/src/overlay.rs`, `crates/client-kernel/src/tun_bridge.rs`, `crates/os-cni`, `/usr/bin/tunctl`)**:
  - Virtual `/dev/net/tun` interface with deterministic IPAM, stateful L3 `OverlayFirewall`, WebRTC/relay peer transport (`OverlayRelay` DO), and a standard Linux CNI plugin binary (`os-cni` implementing `ADD`/`DEL`/`CHECK`/`VERSION`).

## 6. Planned Cluster Roadmap
- **Phase 9.2**: Multi-node scheduler, placement constraints, affinity/anti-affinity, and automated rescheduling on node lease expiry.
- **Phase 9.2-Q**: QUIC / WebTransport low-latency overlay & storage dataplane alongside WebRTC/HTTP.
- **Phase 9.3**: Cluster service discovery (DNS/VIP), rolling updates, and health-gated traffic shifting.
- **Phase 9.4**: Multi-region `os-cowfs` async snapshot replication and regional failover.
