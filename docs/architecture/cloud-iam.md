# Multi-Sysroot Cloud, Publisher Keys, & GCP-Style Cloud IAM

Cloud features are strictly opt-in via explicit **Cloud Sign-In** (`ML-DSA-87` challenge-response via `crates/pqc-auth`; zero raw-password login). Local OS accounts (`/etc/passwd`, `/etc/shadow` strict `$argon2id$v=19$`, `systemd-homed` `60001..=60513`) and local `root` (`uid 0`) are never mutated or trusted as remote admins.

## 1. Equal Cloud Accounts, Personal Workspaces, & Multi-Sysroot Isolation

Resources follow a 3-level hierarchy (`crates/abi/src/sysroot.rs`, `crates/cloud-iam`, `crates/worker`):

```text
org:<org_slug>  ──▶  ns:<org_slug>:<ns_slug>  ──▶  sr:<org_slug>:<ns_slug>:<sr_slug>
```

- **Equal accounts & retired defaults (`crates/worker/src/tenancy.rs`)**:
  - `org:default`, `ns:default:default`, and `sr:default:default:default` are permanently retired.
  - All cross-tenant `uid == 0` bypasses are stripped: cloud `root` has zero implicit access to personal workspaces or other orgs and may only toggle its own `bootstrap-root` break-glass flag (`POST /api/cloud/admin/break-glass` with `pqcSudo`) and publish delegated `official_public` catalog DDIs.
  - Worker env `REGISTRATION_MODE` (`open` | `invite` | `closed`) fails closed to `closed` on unset/invalid values. Reserved usernames (`root`, `admin`, `administrator`, `system`, `sysadmin`, `operator`, `official`, `support`, `security`, `guest`, `nobody`, `root-*`) are blocked from self-registration.
- **Personal workspaces & org quotas**: Every non-guest account gets an isolated personal org `org:personal-<uid>` (`ns:personal-<uid>:default`, `is_personal = 1`, non-discoverable). Non-personal orgs reject reserved/retired slugs and enforce `DEFAULT_MAX_ORGS_PER_USER = 16`.
- **Storage sharding & generation-bound claims**:
  - `cloudfs` claims run in per-claim secondary `OsAuthority` DOs (`sysroot:<sysroot_id>`) + scoped R2, requiring explicit `X-OS-Sysroot` + monotonic `X-OS-Sysroot-Generation >= 1` (`409 stale_claim_generation` on stale claims).
  - `cowfs` sysroots use tenant-sharded `StorageVolume` DOs (`tenant: org-<org>`, `volume_id: sr_<org>_<ns>_<slug>`) with default client-side ZK encryption (`os-cowfs-zk`). `POST /api/volumes/factory-reset` (`confirm == "FACTORY-RESET"`) atomically shreds remote wraps/keyrings/snapshots/pins/leases and advances `incarnation`.
- **Mounting & booting**: Attach cloud sysroots at `/mnt/sysroots/<org>/<ns>/<slug>` via `sysrootctl` or Settings → **Accounts & Cloud**. Cloud boot entries live in `/boot/loader/entries/os-cloud-<org>-<ns>-<sr>.conf`; offline Cloud boot pauses in the Stage 0 menu instead of silently falling back to local.

## 2. Consent-Based Org Membership & Approved-Only ZK DEK Rotation

- **Invites, links, & join requests (`crates/worker/src/org_invites.rs`)**:
  - Direct invites (`/api/cloud/orgs/:org/invites`, `/api/cloud/invites/:id/{accept,decline}`), revocable SHA-384-hashed invite links (`/api/cloud/orgs/:org/invite-links`, TTL `60..=30d`, `max_uses <= 1000`, `/api/cloud/invites/redeem`), and discoverable org join requests (`/api/cloud/orgs/discoverable`, `/api/cloud/orgs/:org/join-requests/:id/{approve,deny}`).
  - **Zero-DEK-on-Join**: joining an org grants membership and bumps IAM `policy_epoch` while transferring **zero** volume DEK wraps.
- **Approved-only ZK DEK access (`crates/worker/src/dek_requests.rs`, `crates/worker/src/pack_gateway.rs`)**:
  - Org members explicitly apply via `/api/volumes/:vol/dek-requests`, approved/denied by existing keyholders; `GET /api/volumes/members-keys?volume=<vol>` returns strictly approved active keyholders.
  - Member/key revocations set `rekey_required = true` and advance `min_write_epoch = key_epoch + 1`; stale commits and approvals fail `412 rekey_required` until a keyholder rotates the DEK across approved recipients only.

## 3. Dual Publisher Keypairs, Cold-Root Delegation, & DDI Catalog

- **Publisher Keypairs (`crates/pqc-auth/src/publisher_key.rs`, `/api/cloud/orgs/:org/publisher-keys`)**: Dual `ML-DSA-87 + SLH-DSA-SHA2-256s` keys generated and signed strictly in lazy `dist/pqc_auth_bg.wasm`. Supports `wrapped` (per-owner ZK `ML-KEM-1024 + HKDF-SHA-384 + AES-256-GCM`, signed by publisher key) and `offline_ci` (pubkey-only) custody.
- **Independent Publisher Trust Pins**: `/api/cloud/trust/publisher-pins` (`pinned_publisher_keys`) keeps trust pins isolated from untrusted catalog metadata.
- **DDI Catalog, Packages, & Delegations (`/api/cloud/catalog*`, `/api/cloud/trust/delegations*`)**: `official_public` DDIs (`public_unencrypted`) require an offline cold-root delegation rooted in `OS_IMAGE_TRUST_SHA384` + dual-signed catalog DDI manifest. `private` and `org` DDIs require ZK `encrypted` backing and active org `publisher_keys`; third-party public scopes return `403`. Feeds enforce `OFFLINE_METADATA_TTL_SECS` (`60..=2_592_000` s, default `86_400` s). `os-package` (`crates/package`, `pacman`/`pacstrap`) builds on the same dual-signed publisher trust model over local repository artifacts for `Sysext`/`Confext`/`OsSlot`/`Kernel` and `DdiKind::App` packages, advancing system per-repo anti-rollback floors outside `/var` (`BOOT_IOC_ADVANCE_REPO_GENERATION`) and user-scoped rollback floors in user configuration.

## 4. IAM Policy Engine & Remote Varlink RBAC

Implemented in `crates/cloud-iam/src/{iam,identity}.rs` and `crates/worker/src/varlink.rs`:
- **Principals**: `user:<name>`, `group:<org>:<slug>`, `serviceAccount:<org>:<slug>`, `allOrgMembers`, `allUsers`.
- **Allow + Explicit Deny**: Predefined roles (`roles/{owner,org.admin,iam.admin,iam.tagAdmin,namespace.admin,sysroot.admin,sysroot.writer,sysroot.reader,cluster.operator,registry.writer,registry.reader,oslogin.user,oslogin.admin}`) plus custom roles inherit down `org:` → `ns:` → `sr:`. Explicit Deny rules (prefix wildcards + `exception_principals`) always win.
- **CEL, Governed Tags, & Explain**: ReDoS-free pure-Rust CEL (`!`, `&&`, `||`, `request.time`, `resource.hasTag`, `resource.tag`), hierarchical Governed Tags, and `Explain` Policy Troubleshooter.
- **Remote Varlink Authority (`POST /api/varlink/authorize`, `GET /api/varlink/openapi`)**:
  - `GET /api/varlink/openapi[?interface=<name>]` serves deterministic OpenAPI 3.1.0 with `x-varlink-authz` metadata statelessly.
  - `POST /api/varlink/authorize` authenticates RFC 9964 `ML-DSA-87` Service Account JWTs (`<= 64 KiB`) against `service_accounts` / `service_account_keys` (`401` on tampered/expired/revoked/wrong-aud), evaluates the 45-method `AUTHZ_MATRIX` against org IAM bindings, Deny rules, and JWT target allowlists (`units`, `users`, `volumes`, `entries`, `extensions`, `hosts`), and audits every decision in `iam_audit_events`.
  - **16 `PERM_VARLINK_*` permissions**: `varlink.introspect`, `varlink.{manager,sysupdate,ext,home,credentials,repart}.{read,manage}`, `varlink.boot.{read,manage,factory_reset}`. (Local `SO_PEERCRED` rules & transports are documented in [cluster-and-network.md](cluster-and-network.md#2-varlink-ipc--remote-varlink).)

## 5. Pure-PQC Identity, Vault Custody, Service Accounts, OIDC/SSO, & Audit

- **Worker Vault Custody (`crates/pqc-auth`, `web/kernel/vault-{host,worker}.js`)**: Unwrapped 96-byte `UserSecretBundle` (`64B ML-KEM-1024 || 32B ML-DSA-87` seeds) stays strictly as a `Uint8Array` inside the kernel/vault Worker, zeroized on overwrite, lock, logout, poweroff, or revocation. Reload survival uses a session-bound split-share IDB wrap (`/api/cloud-auth/unlock-share`), with opt-in `sessions.strict_volatile` (`409` CAS via `strict_volatile_ver`).
- **Lifecycle & Rotation**: Root bootstrap (`POST /api/cloud-auth/bootstrap-root`) is gated by `ADMIN_PASSWORD` (kept distinct from root vault passphrase). OIDC/admin-created accounts start `keyless` until enrollment. Recovery verifies `recovery_sig_b64` PoP. PAT CRUD (`/api/cloud-auth/pats`) requires an interactive browser cookie. Rotation archives outgoing backups in `user_pqc_prior_keys`, supports pre-staged `/api/cloud-auth/rotation-handoffs` bound to the rotation payload, and drains via `pending_volume_revocations`.
- **OS Login NSS**: Maps cloud principals to remote POSIX IDs (`OSLOGIN_UID_BASE = 100_000`, `GROUP_GID_BASE = 150_000`, `SA_UID_BASE = 200_000`, `NOBODY_UID = 65_534`) with `root_squash` and `read_only` enforcement.
- **Service Accounts, Workload Identity, & OIDC/SSO**: Client-generated RFC 9964 `AKP` `ML-DSA-87` (+ `ML-KEM-1024`) keys (server never sees private keys; `disable_sa_key_creation` guardrail; `SA_TOKEN_AUDIENCE` required or `503`), single-use `jti` Workload Identity exchange (±60 s skew), HTTPS-only OIDC/SSO verifying `ML-DSA-87` by default (optional `allow_classical_rsa` for `PS384`/`RS384`/`RS256`, `MIN_RSA_MODULUS_BITS = 2048`; all classical ECC and `none`/HS* forbidden; `MAX_JWKS_BYTES = 128 KiB`), optional `sso_only`, and immutable `iam_audit_events`.

## 6. Management Surfaces

- **Settings UI**: **Accounts & Cloud**, **Security**, **Cloud IAM**, and **Image Catalog** tabs in `/usr/bin/settings` ([gui-and-present.md](gui-and-present.md)).
- **Worker Deployment (`cf@1.1.0` & `cloudflare.config.ts`)**: `cloudflare.config.ts` disables public `*.workers.dev` and preview endpoints (`workersDev: false`, `previewUrls: false`), binds SQLite Durable Objects (`OsAuthority`, `Machine`, `StorageVolume`, `ClusterState`, `MountRelay`, `OverlayRelay`), and schedules Worker containers via `schedulingPolicy: "durable-object"` on `JobRunnerV2` and `ModuleCompilerV2` (with isolated `<TARGET_DIR>/os/{worker,cf}` staging managed by `cargo xtask`).
- **CLIs**: `/usr/bin/sysrootctl`, `/usr/bin/iamctl` (`--out` generates `0600` `O_CREAT|O_EXCL` SA keys locally), `/usr/bin/importctl`, `/usr/bin/pacman`, and `/usr/bin/varlinkctl`.
