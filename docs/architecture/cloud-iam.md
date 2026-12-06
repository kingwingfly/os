# Multi-Sysroot CloudFS & GCP-Style Cloud IAM

Cloud features are strictly opt-in via explicit **Cloud Sign-In** (Pure-PQC `ML-DSA-87` challenge-response via `crates/pqc-auth`, `ServiceAuth v2`; zero raw-password login). Local OS accounts (`/etc/passwd`, `/etc/shadow` using strict `$argon2id$v=19$` hashes with default `m=65536,t=3,p=1`) and local `root` (`uid 0`) are never mutated or trusted as remote administrators.

## 1. Resource Hierarchy & Multi-Sysroot Isolation

Cloud resources follow a 3-level GCP-style hierarchy (`crates/abi/src/sysroot.rs`, `crates/cloud-iam`, `crates/worker`):

```text
org:<org_slug>
  └── ns:<org_slug>:<ns_slug>
        └── sr:<org_slug>:<ns_slug>:<sr_slug>
```

- Each CloudFS sysroot has its own filesystem Durable Object and scoped R2 data. CowFS sysroots use a tenant-sharded `StorageVolume` Durable Object. The tenant is `org-<org>` and the volume ID is `sr_<org>_<namespace>_<slug>`. Volume-scoped credentials and sysroot IAM checks isolate each volume within the tenant.
- **Mounting & booting**:
  - Mount additional cloud sysroots under `/mnt/sysroots/<org>/<namespace>/<slug>` (or via `sysrootctl` / Settings → **Accounts & Cloud**).
  - Pinning a Cloud boot preference in Settings writes/selects a standard BLS entry (`/boot/loader/entries/os-cloud-<org>-<ns>-<sr>.conf`). An offline Cloud boot pauses in the Stage 0 Boot Menu for inline sign-in or manual selection of a local entry. Switching to local `os-cowfs` requires that selection.

---

## 2. IAM Policy Engine (`crates/cloud-iam`)

Implemented in pure Rust (`crates/cloud-iam/src/{iam,identity}.rs`) and enforced on all `/api/cloud/*`, `/api/fs*`, and `/api/ws/*` endpoints:

- **Canonical Principals**:
  - `user:<username>` (human cloud account)
  - `group:<org>:<group_slug>`
  - `serviceAccount:<org>:<sa_slug>` (auto-normalized in Settings even if email form is pasted)
  - `allOrgMembers` / `allUsers`
- **Allow + Explicit Deny Precedence**:
  - **Predefined & Custom Roles**: The catalog includes `roles/owner`, `roles/org.admin`, `roles/iam.admin`, `roles/iam.tagAdmin`, `roles/namespace.admin`, `roles/sysroot.admin`, `roles/sysroot.writer`, `roles/sysroot.reader`, `roles/cluster.operator`, `roles/registry.writer`, `roles/registry.reader`, `roles/oslogin.user`, and `roles/oslogin.admin`. Organizations can also define custom roles.
  - **Hierarchical Inheritance**: bindings at `org:` cascade to `ns:` and `sr:`; `ns:` cascades to `sr:`.
  - **Explicit Deny Guardrails**: deny rules support permission prefix wildcards and `exception_principals`; an applicable Deny always overrides any Allow.
- **CEL Conditions & Governed Tags**:
  - Pure-Rust CEL evaluator supporting boolean precedence (`!`, `&&`, `||`), string helpers, `request.time`, `resource.hasTag(...)` / `resource.tag(...)`, with strict token/length/depth caps.
  - Governed key/value Tags attach at Org, Namespace, or Sysroot scope and inherit downward with clear inheritance provenance.
- **Policy Troubleshooter (`Explain`)**:
  - Evaluates `(principal, permission, resource_id)` and returns an explicit verdict (`ALLOW` / `DENY`) with matched allow bindings, deny rules, evaluated CEL conditions, and inherited scopes.

---

## 3. Pure-PQC Identity, Vault Custody, Service Accounts, OIDC/SSO, & Audit

- **Pure-PQC User Identity & Worker Key Custody (`crates/pqc-auth`, lazy `dist/pqc_auth_bg.wasm`)**: Accounts authenticate via `ML-DSA-87` challenges and hold `ML-KEM-1024` + `ML-DSA-87` identity keys (no raw-password login). In the browser, the unwrapped 96-byte `UserSecretBundle` (`64B ML-KEM-1024 seed || 32B ML-DSA-87 seed`) stays strictly as a raw `Uint8Array` inside the dedicated kernel Worker (`web/kernel/vault-host.js`) or standalone pre-desktop vault Worker (`web/kernel/vault-worker.js` for `/login` and Stage 0) — zero plaintext seed strings ever cross to the main page. Buffers are zeroized on overwrite, lock, logout, poweroff, or cross-tab revocation, guarded by a monotonic `custodyEpoch`, Worker-side credential checks, and authoritative same-origin directory fetches (`credentials: 'same-origin'`, never trusting page-supplied member/wrap lists).
- **Reload Wrap & Strict Volatile Mode**: By default, browser reload survival uses a session-bound split-share IndexedDB wrap (`GET`/`POST /api/cloud-auth/unlock-share`). Users can opt into strict volatile custody via `sessions.strict_volatile` guarded by optimistic CAS (`sessions.strict_volatile_ver`, returning HTTP `409` `strict_volatile_enabled` against stale writers).
- **Enrollment, Keyless State, Recovery PoP, & PATs**:
  - One-time root enrollment uses `POST /api/cloud-auth/bootstrap-root`, gated by the Worker secret `ADMIN_PASSWORD` (kept distinct from the root vault passphrase).
  - OIDC- and admin-provisioned accounts start in an explicit `keyless` state (`user_pqc_keys.keyless`) until vault enrollment.
  - Account recovery verifies a cryptographic proof-of-possession signature (`recovery_sig_b64`).
  - Personal Access Token CRUD (`GET`/`POST /api/cloud-auth/pats`, `DELETE /api/cloud-auth/pats/<id>`) strictly requires an interactive browser session cookie (process credentials and bearer tokens are rejected).
- **Identity Rotation & Prior-Key Retention**: Outgoing encrypted key backups archive in `user_pqc_prior_keys` (`GET /api/cloud-auth/prior-keys`, `DELETE /api/cloud-auth/prior-keys/<ver>`). Identity rotation queries `GET /api/cloud-auth/rotation-volumes`, optionally pre-stages large batches via `POST /api/cloud-auth/rotation-handoffs`, and binds both inline handoffs and pre-staged `StagedHandoffDigest` entries under the `v3` PoP digest (`os.pqc.rotate-payload-bound.v3\0`), draining through the transactional `pending_volume_revocations` outbox (`MAX_PENDING_REVOCATION_ROW_BYTES = 1 MiB` + adaptive chunking).
- **OS Login NSS & `root_squash`**: Maps cloud principals cleanly onto remote POSIX `uid`/`gid`/groups on `/mnt/cloud` without altering local `/etc/passwd`, enforcing `root_squash` and `read_only` mounts per policy.
- **Service Accounts & RFC 9964 Org Key Policy**: Org-scoped machine identities with optional client-generated RFC 9964 `AKP` `ML-DSA-87` (+ `ML-KEM-1024`) key pairs (compact JWS signed with empty context `b""`; server never generates or accepts private key material), impersonation (`actAs`), and org-level `disable_sa_key_creation` guardrail. Set the Worker variable `SA_TOKEN_AUDIENCE` to the expected audience for service account assertions. The token exchange validates the JWT’s `aud` against that value and returns HTTP 503 if the variable is missing or blank.
- **Workload Identity & JTI Replay Defense**: Short-lived signed JWT exchange with strict `iss`/`aud`/`nbf`/`iat`/`exp` (±60s skew) checks and single-use `jti` replay protection.
- **Two-Layer OIDC / SSO & JWK Hardening**: External IdP integration (HTTPS-only issuer validation; JWKS verifies `ML-DSA-87` by default, with explicit per-provider `allow_classical_rsa` opt-in for `PS384`/`RS384`/`RS256`; all classical ECC — `EdDSA`, `ES256`, `ES384`, `ES512` — and symmetric/`none` algorithms are permanently forbidden). Enforces RFC 9964 / 7797 / 7518 hardening (`crates/cloud-iam/src/identity.rs`): raw `MAX_JWKS_BYTES = 128 KiB` cap, recursive duplicate JSON key rejection, recursive private/secret field rejection (`priv`, `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`), rejection of RFC 7797 `b64` unencoded payloads, and canonical non-zero-padded RSA modulus `>= 2048` bits (`MIN_RSA_MODULUS_BITS = 2048`). Supports group sync, safe `sanitize_oidc_username` (preventing reserved local names like `root`/`user`/`nobody`), and optional `sso_only` org enforcement.
- **Immutable Audit Log**: Records IAM mutations, sign-ins, SA key/token exchanges, and denials with UTF-8-safe detail clamping and live search filtering.

---

## 4. Management Surfaces

- **Settings → Cloud IAM Console** (`web/gui/settings/`): Cascading `Org → Namespace → Sysroot` scope picker with live breadcrumb & canonical ID `Copy ID` chip, KPI summary tiles, expandable Role Catalog, Guided Grant Access (principal normalization, role preview, CEL presets), Policy Troubleshooter verdict card, Explicit Deny Guardrails builder, per-scope Governed Tags with inheritance badges, Service Accounts & SSO management, and searchable Audit Log.
- **CLI Tools** (`crates/utilities/src/{iamctl,sysrootctl}.rs`):
  - `/usr/bin/sysrootctl` — list, create, inspect, mount, and pin orgs/namespaces/sysroots (`--json`).
  - `/usr/bin/iamctl` — manage roles, bindings, deny rules, tags, service accounts, OIDC providers, policy explain, and audit logs (`--json`). `--out` generates RFC 9964 `ML-DSA-87` + `ML-KEM-1024` SA keys locally and creates private key files exclusively (`O_CREAT | O_EXCL`) with mode `0600`.
