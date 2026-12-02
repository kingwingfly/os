# Linux vs OS Conformance Suite

Machine-checked behavioral parity between OS and Linux across filesystem, mount, namespace, IPC, process, and ABI contracts.

## Artifacts in This Directory

- **[matrix.md](matrix.md)** — Auto-generated compatibility table comparing recorded Linux and OS runs (checked byte-for-byte by `cargo xtask conformance --check --recorded`; **do not edit manually**).
- **`baseline.json`** — Recorded Linux and OS probe outputs.
- **`expected-differences.toml`** — Explicitly documented permanent browser/WASM differences and their exact rationales (referencing [../architecture/contract.md](../architecture/contract.md)).
- **`follow-up-issues.json`** — Tracked differences mapped to GitHub issues (empty when zero uncategorized diffs remain).
- **`evidence.json` / `linux-evidence.json` / `latency.json` / `linux-latency.json`** — Recorded timing and probe evidence.

## Running Conformance Checks

```bash
# Verify recorded matrix, expected differences, and ABI invariants (fast, offline)
cargo xtask conformance --check --recorded

# Re-run live Linux + OS probes and regenerate matrix.md
cargo xtask conformance --report

# Run conformance Node unit tests
node --test tests/conformance*.test.mjs
```

### ABI & Contract Guards
- `node scripts/conformance/check-abi.mjs` verifies that `abi::Call` remains frozen at **74 variants** and boundary versions match [../architecture/contract.md#6-versioned-boundaries](../architecture/contract.md#6-versioned-boundaries).
- `tests/l6d-retirement.test.mjs` guards against reintroducing retired legacy bundles (`web/kernel/{init,login-boot}.js`) or deleted `/dev/present` drivers.
