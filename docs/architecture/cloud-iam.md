# Multi-Sysroot CloudFS, Equal Cloud Accounts, Publisher Keys, & GCP-Style Cloud IAM

Cloud features are strictly opt-in via explicit **Cloud Sign-In** (Pure-PQC `ML-DSA-87` challenge-response via `crates/pqc-auth`, `ServiceAuth v2`; zero raw-password login). Local OS accounts (`/etc/passwd`, `/etc/shadow` using strict `$argon2id$v=19$` hashes, and dynamic `systemd-homed` accounts `60001..=60513`) and local `root` (`uid 0`) are never mutated or trusted as remote administrators.

## 1. Equal Cloud Accounts, Personal Workspaces, & Multi-Sysroot Isolation

Cloud resources follow a 3-level GCP-style hierarchy (`crates/abi/src/sysroot.rs`, `crates/cloud-iam`, `crates/worker`):

```text
org:<org_slug>
  └── ns:<org_slug>:<ns_slug>
        └── sr:<org_slug>:<ns_slug>:<sr_slug>
```

- **Equal Cloud Accounts & Retired `org:default` (`crates/worker/src/tenancy.rs`, `crates/worker/src/api.rs`)**:
  - `org:default`, `ns:default:default`, and `sr:default:default:default` are permanently retired and never seeded in production.
  - All `uid == 0` cross-tenant admin bypasses are stripped: cloud `root` (`uid == 0`) has zero implicit access to personal workspaces or other organizations and may only manage its own `bootstrap-root` break-glass toggle (`POST /api/cloud/admin/break-glass` with active `pqcSudo`) and publish verified `official_public` catalog DDIs backed by an active offline cold-root delegation.
  - **Self-Registration Policy (`REGISTRATION_MODE`)**: parsed from Worker env `REGISTRATION_MODE` (`open` | `invite` | `closed`), defaulting and failing closed to `closed` on unset or unrecognized values.
  - **Reserved Username Blocklist (`is_reserved_cloud_username`)**: blocks case-insensitive exact names (`root`, `admin`, `administrator`, `system`, `sysadmin`, `operator`, `official`, `support`, `security`, `guest`, `nobody`) and any `root-*` prefix from self-registration.
- **Per-Account Personal Workspaces (`crates/cloud-iam/src/tenancy.rs`)**:
  - Every non-guest cloud account automatically receives an isolated personal workspace `org:personal-<uid>` (`slug: personal-<uid>`, `ns:personal-<uid>:default`, `is_personal = 1`, `owner_uid = uid`, role `owner`) that cannot be made discoverable or squatted.
  - Non-personal org creation (`POST /api/cloud/orgs`) rejects reserved slugs (`default`, `personal-*`) and retired org slugs (`retired_org_slugs`), enforcing `DEFAULT_MAX_ORGS_PER_USER = 16` across non-personal orgs (`is_personal = 0`).
- **Storage Sharding & Generation-Bound Claims**:
  - Each `cloudfs` sysroot claim uses its own secondary `OsAuthority` Durable Object (`sysroot:<sysroot_id>`) and scoped R2 data, enforcing explicit `X-OS-Sysroot` + monotonic positive `X-OS-Sysroot-Generation` (`>= 1`) headers (`crates/worker/src/cloudfs_claims.rs`, failing `409 stale_claim_generation` on stale claims).
  - CowFS sysroots use tenant-sharded `StorageVolume` Durable Objects (`tenant: org-<org>`, `volume_id: sr_<org>_<namespace>_<slug>`) with mandatory client-side ZK encryption (`os-cowfs-zk`) by default.
  - **Cloud `/var` Factory Reset (`POST /api/volumes/factory-reset`, `crates/worker/src/pack_gateway.rs`)**: dispatches `Operation::FactoryResetVolume` under an authenticated RW process token with explicit `confirm == "FACTORY-RESET"`, atomically purging all historical `volume_dek_wraps`, `volume_keyrings`, snapshots, pins, and leases, advancing `incarnation`, and optionally initializing a fresh epoch-1 `origin_lineage_id`.
- **Mounting & Booting**:
  - Mount additional cloud sysroots under `/mnt/sysroots/<org>/<namespace>/<slug>` (via `sysrootctl` or Settings → **Accounts & Cloud**).
  - Pinning a Cloud boot preference writes/selects a BLS entry (`/boot/loader/entries/os-cloud-<org>-<ns>-<sr>.conf`). Offline Cloud boot pauses in the Stage 0 Boot Menu for inline sign-in or manual local selection (never silently falling back to local).

---

## 2. Consent-Based Org Membership & Approved-Only ZK DEK Rotation

- **Consent-Based Invites, Links, & Join Requests (`crates/worker/src/org_invites.rs`)**:
  - **Direct Username Invites**: `GET`/`POST /api/cloud/orgs/:org/invites`, `DELETE /api/cloud/orgs/:org/invites/:id`; invitees view and accept/decline via `GET /api/cloud/invites`, `POST /api/cloud/invites/:id/{accept,decline}`.
  - **Revocable Hashed Invite Links**: `GET`/`POST /api/cloud/orgs/:org/invite-links`, `DELETE /api/cloud/orgs/:org/invite-links/:id` (stores only SHA-384 `token_hash`, bounded TTL `60..=30d`, `max_uses <= 1000`); redeemed via `POST /api/cloud/invites/redeem`.
  - **Discoverable Orgs & Join Requests**: `GET /api/cloud/orgs/discoverable` (strictly `discoverable = 1 AND is_personal = 0`), `GET`/`POST /api/cloud/orgs/:org/join-requests`, `POST /api/cloud/orgs/:org/join-requests/:id/{approve,deny}`.
  - **Zero-DEK-on-Join Invariant**: accepting an invite, redeeming an invite link, or approving a join request grants `org_members` membership and bumps IAM `policy_epoch` while exchanging **zero** encrypted volume DEKs (`volume_dek_wraps`).
- **Approved-Only ZK Volume DEK Requests & Rotation (`crates/worker/src/dek_requests.rs`, `crates/worker/src/pack_gateway.rs`)**:
  - Org members with IAM access to an encrypted `os-cowfs` volume explicitly apply for a wrapped DEK via `POST`/`GET /api/volumes/:vol/dek-requests`, reviewed by an existing keyholder/admin via `POST /api/volumes/:vol/dek-requests/:id/{approve,deny}`.
  - `GET /api/volumes/members-keys?volume=<vol>` returns strictly approved active keyholders (`filter_approved_member_keys`).
  - Whenever a member or key is revoked, `StorageVolume` sets `rekey_required = true` and bumps `min_write_epoch = key_epoch + 1`: pending wrap approvals and stale-epoch commits fail closed with HTTP `412` (`rekey_required`) until an active keyholder rotates the volume DEK to the next epoch across approved recipients only.

---

## 3. Dual-Algorithm Publisher Keypairs, Cold-Root Delegation, & v4 Catalog

Implemented in `crates/pqc-auth/src/publisher_key.rs`, `crates/worker/src/publisher_keys.rs`, `crates/worker/src/catalog.rs`, and `crates/image/src/lib.rs`:

- **Dual-Algorithm Publisher Keypairs (`ML-DSA-87 + SLH-DSA-SHA2-256s`)**:
  - Generated and used for dual signing strictly inside lazy-loaded `dist/pqc_auth_bg.wasm` (never in `client_kernel_bg.wasm` or server memory).
  - Supports two custody modes under `/api/cloud/orgs/:org/publisher-keys` (`GET`, `POST`, `POST .../:id/rotate`, `DELETE .../:id`):
    - `wrapped` (ZK owner custody): the 128-byte publisher secret bundle is wrapped client-side per active org owner (`PublisherKeyWrapV1`: `ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM`, signed under `ML-DSA-87` context `os.pub-key-wrap-sig.v1` with uniform `bundle_commit_b64`). The server never sees private keys.
    - `offline_ci` (pubkey-only custody): stores only verified `ML-DSA-87` + `SLH-DSA-SHA2-256s` public keys for offline/CI signing workflows.
- **Independent Pinned Publisher Trust Store**: `/api/cloud/trust/publisher-pins` (`GET`, `POST`, `DELETE .../:id`, `pinned_publisher_keys` table) keeps org/user trust pins completely separate from untrusted catalog metadata.
- **Cold-Root Delegation (`ColdRootDelegationV4`) & v4 DDI Catalog (`/api/cloud/catalog*`, `/api/cloud/trust/delegations*`)**:
  - `official_public` DDIs (`publisher_org_id = "official:root"`, `public_unencrypted`) require an offline cold-root delegation (`ColdRootDelegationV4`, dual-signed under `os.delegation.v4` by the pinned `OS_IMAGE_TRUST_SHA384` root keys) and dual-signed `os.catalog.ddi.v4` manifest.
  - `private` (`org:personal-<uid>`) and `org` catalog DDIs enforce mandatory Wave E ZK `encrypted` backing and active non-stale org `publisher_keys`. Third-party public scopes are rejected (`403`).
  - Catalog update feeds enforce bounded `OFFLINE_METADATA_TTL_SECS` (`60..=2_592_000` s, default `86_400` s) for `updatectl` freeze-attack protection.

---

## 4. IAM Policy Engine & Remote Varlink RBAC (`crates/cloud-iam`, `crates/varlink`, `crates/worker/src/varlink.rs`)

Implemented in pure Rust (`crates/cloud-iam/src/{iam,identity}.rs`) and enforced across `/api/cloud/*`, `/api/fs*`, `/api/ws/*`, `/api/volumes/*`, and `/api/varlink/authorize`:

- **Canonical Principals**:
  - `user:<username>` (human cloud account)
  - `group:<org>:<group_slug>`
  - `serviceAccount:<org>:<sa_slug>` (auto-normalized in Settings even if email form is pasted)
  - `allOrgMembers` / `allUsers`
- **Allow + Explicit Deny Precedence**:
  - **Predefined & Custom Roles**: `roles/owner`, `roles/org.admin`, `roles/iam.admin`, `roles/iam.tagAdmin`, `roles/namespace.admin`, `roles/sysroot.admin`, `roles/sysroot.writer`, `roles/sysroot.reader`, `roles/cluster.operator`, `roles/registry.writer`, `roles/registry.reader`, `roles/oslogin.user`, `roles/oslogin.admin`, plus org custom roles.
  - **Hierarchical Inheritance**: bindings at `org:` cascade to `ns:` and `sr:`; `ns:` cascades to `sr:`.
  - **Explicit Deny Guardrails**: deny rules support permission prefix wildcards (`*`, `varlink.*`, `sysroot.roots.*`, etc.) and `exception_principals`; an applicable Deny always overrides any Allow.
- **CEL Conditions, Governed Tags, & Policy Troubleshooter (`Explain`)**:
  - Pure-Rust ReDoS-free CEL evaluator (`!`, `&&`, `||`, `request.time`, `resource.hasTag(...)`, `resource.tag(...)` with strict token/length/depth caps), hierarchical Governed Tags, and `Explain` verdict output.
- **Remote Varlink Authority (`POST /api/varlink/authorize`, `GET /api/varlink/openapi`) & 16 `PERM_VARLINK_*` Permissions**:
  - `GET /api/varlink/openapi[?interface=<name>]`: stateless Worker edge handler emitting deterministic OpenAPI 3.1.0 JSON annotated with `x-varlink-authz` metadata for all 8 `io.systemd.*` + `org.varlink.service` interfaces.
  - `POST /api/varlink/authorize`: Primary `OsAuthority` DO endpoint authenticating RFC 9964 `ML-DSA-87` compact Service Account JWTs (`Authorization: Bearer <jwt>` or `bearer_jwt`, bounded `<= 64 KiB`) against `service_accounts` / `service_account_keys` (rejecting tampered, expired, premature, wrong-audience, unknown-kid, or revoked keys with HTTP `401`), evaluating the 45-method fail-closed `AUTHZ_MATRIX` (`crates/varlink/src/authz.rs`) against org IAM bindings, explicit Deny policies, and JWT per-target allowlists (`units`, `users`, `volumes`, `entries`, `extensions`, `hosts`), and logging every allow/deny decision to `iam_audit_events`.
  - **16 Canonical `PERM_VARLINK_*` Permissions (`crates/cloud-iam/src/iam.rs`)**:
    - Introspection: `varlink.introspect`
    - Manager: `varlink.manager.read`, `varlink.manager.manage`
    - Boot: `varlink.boot.read`, `varlink.boot.manage`, `varlink.boot.factory_reset`
    - SysUpdate: `varlink.sysupdate.read`, `varlink.sysupdate.manage`
    - Extensions (`Sysext`/`Confext`): `varlink.ext.read`, `varlink.ext.manage`
    - Home: `varlink.home.read`, `varlink.home.manage`
    - Credentials: `varlink.credentials.read`, `varlink.credentials.manage`
    - Repart: `varlink.repart.read`, `varlink.repart.manage`
  - **Per-Method / Per-Target Authorization Matrix (`AUTHZ_MATRIX`, 45 methods)**:
    - **Local Unix sockets (`SO_PEERCRED`)**: `LocalRule::AnyUid` for read-only introspection/status, `LocalRule::RootOrTargetUser { user_param: "user" }` for `io.systemd.Home.{Inspect,Activate,Deactivate}`, and `LocalRule::RootOnly` for all other mutating calls. Unknown methods fail closed (`org.varlink.service.PermissionDenied`).
    - **Remote Varlink (`authorize_remote`)**: requires valid org-scoped `ML-DSA-87` SA JWT, matching `PERM_VARLINK_*` IAM Allow without Explicit Deny, and per-target validation across `TargetKind::{Unit, User, Volume, Entry, Extension, Host}`.

---

## 5. Pure-PQC Identity, Vault Custody, Service Accounts, OIDC/SSO, & Audit

- **Pure-PQC User Identity & Worker Key Custody (`crates/pqc-auth`, lazy `dist/pqc_auth_bg.wasm`)**: Accounts authenticate via `ML-DSA-87` challenges and hold `ML-KEM-1024` + `ML-DSA-87` identity keys (no raw-password login). In the browser, the unwrapped 96-byte `UserSecretBundle` (`64B ML-KEM-1024 seed || 32B ML-DSA-87 seed`) stays strictly as a raw `Uint8Array` inside the dedicated kernel Worker (`web/kernel/vault-host.js`) or standalone pre-desktop vault Worker (`web/kernel/vault-worker.js` for `/login.html` and Stage 0) — zero plaintext seed strings ever cross to the main page. Buffers are zeroized on overwrite, lock, logout, poweroff, or cross-tab revocation, guarded by a monotonic `custodyEpoch`, Worker-side credential checks, and authoritative same-origin directory fetches (`credentials: 'same-origin'`).
- **Reload Wrap & Strict Volatile Mode**: Browser reload survival uses a session-bound split-share IndexedDB wrap (`GET`/`POST /api/cloud-auth/unlock-share`). Users can opt into strict volatile custody via `sessions.strict_volatile` guarded by optimistic CAS (`sessions.strict_volatile_ver`, returning HTTP `409` `strict_volatile_enabled` against stale writers).
- **Enrollment, Keyless State, Recovery PoP, & PATs**:
  - One-time root enrollment uses `POST /api/cloud-auth/bootstrap-root`, gated by the Worker secret `ADMIN_PASSWORD` (kept distinct from the root vault passphrase).
  - OIDC- and admin-provisioned accounts start in an explicit `keyless` state (`user_pqc_keys.keyless`) until vault enrollment.
  - Account recovery verifies a cryptographic proof-of-possession signature (`recovery_sig_b64`).
  - Personal Access Token CRUD (`GET`/`POST /api/cloud-auth/pats`, `DELETE /api/cloud-auth/pats/<id>`, mirrored under `/api/cloud/pats`) strictly requires an interactive browser session cookie (process credentials and bearer tokens are rejected).
- **Identity Rotation & Prior-Key Retention**: Outgoing encrypted key backups archive in `user_pqc_prior_keys` (`GET /api/cloud-auth/prior-keys`, `DELETE /api/cloud-auth/prior-keys/<ver>`). Identity rotation queries `GET /api/cloud-auth/rotation-volumes`, optionally pre-stages large batches via `POST /api/cloud-auth/rotation-handoffs`, binds both inline and pre-staged handoffs under the `v3` PoP digest (`os.pqc.rotate-payload-bound.v3\0`), and drains through `pending_volume_revocations` (`MAX_PENDING_REVOCATION_ROW_BYTES = 1 MiB` + adaptive chunking).
- **OS Login NSS & `root_squash`**: Maps cloud principals cleanly onto remote POSIX `uid`/`gid`/groups (`OSLOGIN_UID_BASE = 100_000`, `OSLOGIN_GROUP_GID_BASE = 150_000`, `OSLOGIN_SA_UID_BASE = 200_000`, `OSLOGIN_NOBODY_UID = 65_534`) without altering local `/etc/passwd`, enforcing `root_squash` and `read_only` mounts per policy.
- **Service Accounts & RFC 9964 Org Key Policy**: Org-scoped machine identities with optional client-generated RFC 9964 `AKP` `ML-DSA-87` (+ `ML-KEM-1024`) key pairs (compact JWS signed with empty context `b""`; server never generates or accepts private key material), impersonation (`actAs`), and org-level `disable_sa_key_creation` guardrail. Worker variable `SA_TOKEN_AUDIENCE` validates JWT `aud` (returning HTTP `503` if missing or blank).
- **Workload Identity & JTI Replay Defense**: Short-lived signed JWT exchange with strict `iss`/`aud`/`nbf`/`iat`/`exp` (±60 s skew) checks and single-use `jti` replay protection.
- **Two-Layer OIDC / SSO & JWK Hardening**: External IdP integration (HTTPS-only issuer validation; JWKS verifies `ML-DSA-87` by default, with explicit per-provider `allow_classical_rsa` opt-in for `PS384`/`RS384`/`RS256`; all classical ECC — `EdDSA`, `ES256`, `ES384`, `ES512` — and symmetric/`none` algorithms are permanently forbidden). Enforces RFC 9964 / 7797 / 7518 hardening (`crates/cloud-iam/src/identity.rs`: `MAX_JWKS_BYTES = 128 KiB`, duplicate key rejection, private/secret field rejection, RFC 7797 `b64` rejection, `MIN_RSA_MODULUS_BITS = 2048`), group sync, safe `sanitize_oidc_username`, and optional `sso_only` org enforcement.
- **Immutable Audit Log**: Records IAM mutations, sign-ins, SA key/token exchanges, Varlink authorizations, and denials with UTF-8-safe detail clamping and live search filtering.

---

## 6. Management Surfaces

- **Settings (`web/gui/settings/`)**: 6-section console covering **Accounts & Cloud** (Sign in / Create Account, Cloud Storage Claims & Sysroots), **Security** (Recovery Key backup status, verification, key rotation, `pqcSudo`), **Cloud IAM** (org lifecycle, invite inbox, direct invites, revocable invite links, discoverable orgs & join requests, dual Publisher Keys, Pinned Publisher Keys, Volume DEK Access Requests & Approved-Only Rotation, IAM Explain, Allow Bindings, Explicit Deny Guardrails, Governed Tags, Service Accounts, OIDC IdPs, Audit Log), **Image Catalog** (`.tar`/`.tar.gz` import & dual-sign v4 publish, trust verification, claim, revoke), **Local User & System**, and **Appearance & Dock**.
- **CLI Tools (`crates/utilities/src/{iamctl,sysrootctl,importctl,varlinkctl}.rs`)**:
  - `/usr/bin/sysrootctl` — list, create, inspect, mount, and pin orgs/namespaces/sysroots (`--json`).
  - `/usr/bin/iamctl` — manage roles, bindings, deny rules, tags, service accounts, OIDC providers, policy explain, and audit logs (`--json`). `--out` generates RFC 9964 `ML-DSA-87` + `ML-KEM-1024` SA keys locally (`O_CREAT | O_EXCL`, mode `0600`).
  - `/usr/bin/importctl` — `.tar`/`.tar.gz` & OCI DDI import, dual-sign publish, verify, and claim (`os.catalog.ddi.v4`).
  - `/usr/bin/varlinkctl` — local/OpenAPI Varlink inspection and invocation.
