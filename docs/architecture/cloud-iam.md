# Multi-Sysroot CloudFS & GCP-Style Cloud IAM

Cloud features are strictly opt-in via explicit **Cloud Sign-In** (`ServiceAuth v2`). Local OS accounts (`/etc/passwd`) and local `root` (`uid 0`) are never mutated or trusted as remote administrators.

## 1. Resource Hierarchy & Multi-Sysroot Isolation

Cloud resources follow a 3-level GCP-style hierarchy (`crates/abi/src/sysroot.rs`, `crates/cloud-iam`, `crates/worker`):

```text
org:<org_slug>
  └── ns:<org_slug>:<ns_slug>
        └── sr:<org_slug>:<ns_slug>:<sr_slug>
```

- Each sysroot (`sr:<org>:<ns>:<sr>`) is backed by an isolated Cloudflare Durable Object instance and scoped R2 prefix, preventing cross-tenant or cross-sysroot data leaks.
- **Mounting & booting**:
  - Mount additional cloud sysroots under `/mnt/sysroots/<slug>` (or via `sysrootctl` / Settings → **Accounts & Cloud**).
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
  - **Predefined & Custom Roles**: bundled catalog (`roles/owner`, `roles/admin`, `roles/editor`, `roles/viewer`, sysroot/IAM/storage roles) plus org-scoped custom roles.
  - **Hierarchical Inheritance**: bindings at `org:` cascade to `ns:` and `sr:`; `ns:` cascades to `sr:`.
  - **Explicit Deny Guardrails**: deny rules support permission prefix wildcards and `exception_principals`; an applicable Deny always overrides any Allow.
- **CEL Conditions & Governed Tags**:
  - Pure-Rust CEL evaluator supporting boolean precedence (`!`, `&&`, `||`), string helpers, `request.time`, `resource.hasTag(...)` / `resource.getTag(...)`, with strict token/length/depth caps.
  - Governed key/value Tags attach at Org, Namespace, or Sysroot scope and inherit downward with clear inheritance provenance.
- **Policy Troubleshooter (`Explain`)**:
  - Evaluates `(principal, permission, resource_id)` and returns an explicit verdict (`ALLOW` / `DENY`) with matched allow bindings, deny rules, evaluated CEL conditions, and inherited scopes.

---

## 3. OS Login NSS, Service Accounts, Workload Identity, OIDC/SSO, & Audit

- **OS Login NSS & `root_squash`**: Maps cloud principals cleanly onto remote POSIX `uid`/`gid`/groups on `/mnt/cloud` without altering local `/etc/passwd`, enforcing `root_squash` and `read_only` mounts per policy.
- **Service Accounts & Org Key Policy**: Org-scoped machine identities with optional Ed25519 key pairs, impersonation (`actAs`), and org-level `disable_sa_key_creation` guardrail.
- **Workload Identity & JTI Replay Defense**: Short-lived signed JWT exchange with strict `iss`/`aud`/`nbf`/`iat`/`exp` (±60s skew) checks and single-use `jti` replay protection.
- **Two-Layer OIDC / SSO**: External IdP integration (HTTPS-only issuer validation, JWKS ES256/RS256 verification, group sync, safe `sanitize_oidc_username` preventing reserved local names like `root`/`user`/`nobody`, optional `sso_only` org enforcement).
- **Immutable Audit Log**: Records IAM mutations, sign-ins, SA key/token exchanges, and denials with UTF-8-safe detail clamping and live search filtering.

---

## 4. Management Surfaces

- **Settings → Cloud IAM Console** (`web/gui/settings/`): Cascading `Org → Namespace → Sysroot` scope picker with live breadcrumb & canonical ID `Copy ID` chip, KPI summary tiles, expandable Role Catalog, Guided Grant Access (principal normalization, role preview, CEL presets), Policy Troubleshooter verdict card, Explicit Deny Guardrails builder, per-scope Governed Tags with inheritance badges, Service Accounts & SSO management, and searchable Audit Log.
- **CLI Tools** (`crates/utilities/src/{iamctl,sysrootctl}.rs`):
  - `/usr/bin/sysrootctl` — list, create, inspect, mount, and pin orgs/namespaces/sysroots (`--json`).
  - `/usr/bin/iamctl` — manage roles, bindings, deny rules, tags, service accounts, OIDC providers, policy explain, and audit logs (`--json`).
