# Linux vs OS Conformance Suite

Machine-checked behavioral parity between OS and Linux across filesystem, mount, namespace, IPC, process, and ABI contracts.

## Artifacts in This Directory

- **[matrix.md](matrix.md)** — Auto-generated compatibility table comparing recorded Linux and OS runs (checked byte-for-byte by `cargo xtask conformance --check --recorded`; **do not edit manually**).
- **`baseline.json`** — Recorded Linux and OS probe outputs.
- **`expected-differences.toml`** — Explicitly documented permanent browser/WASM differences and their exact rationales (referencing [../architecture/contract.md](../architecture/contract.md)).
- **`follow-up-issues.json`** — Tracked differences mapped to GitHub issues (empty when zero uncategorized diffs remain).
- **`evidence.json` / `linux-evidence.json` / `latency.json` / `linux-latency.json`** — Recorded timing and probe evidence.

## Running Conformance Checks

- `cargo xtask conformance --check --recorded` checks the recorded `baseline.json`, `expected-differences.toml`, `follow-up-issues.json`, and `matrix.md` offline. It skips live probes and the ABI compile gate.
- `cargo xtask conformance --check` reruns the Linux and OS probes and checks that they reproduce the recorded baseline byte for byte.
- `cargo xtask conformance --report` renders `matrix.md` from the recorded baseline. Refresh the observations first with `cargo xtask conformance --target linux` and `cargo xtask conformance --target os`. The GUI rows `G-01` through `G-10` are a coverage index rendered by `scripts/conformance/report.mjs`.
- `node scripts/conformance/check-abi.mjs` runs the separate compile gate that checks exhaustive handling of `abi::Call` against `crates/conformance/src/abi_audit.rs`.

Run the harness unit tests with `node --test tests/conformance*.test.mjs`.

### Contract Guards

- Run `cargo xtask e2e --dist dist --filter local-isolation` to check local boot traffic, retired desktop controls, per-user desktop actions, and cross-UID IPC isolation in Chromium.
