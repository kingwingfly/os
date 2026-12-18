import { join } from "node:path";
import { bindings, defineConfig, defineContainer, exports } from "cf/config";
import { REPO_ROOT, workerOutDir } from "./scripts/paths.mjs";

const VALID_REGISTRATION_MODES = new Set(["open", "invite", "closed"]);
const VALID_MODE_PATTERN = /^[a-z0-9][a-z0-9-]*$/;

export default defineConfig(({ mode }) => {
  if (mode !== undefined && mode !== "" && !VALID_MODE_PATTERN.test(mode)) {
    throw new Error(
      `Invalid Cloudflare config mode ${JSON.stringify(mode)} (expected lowercase alphanumeric/hyphen identifier)`,
    );
  }
  const isConformance = mode === "conformance";
  const isOciE2e = mode === "oci-e2e";
  const isNamedEnv = Boolean(mode) && !isConformance && !isOciE2e;

  // Preserve environment-scoped Worker identity (`--mode staging` / `--env staging` -> `os-staging`)
  // and isolate local test modes (`conformance`, `oci-e2e`) so non-production configs can never
  // accidentally target production `os` or `os-files`.
  const workerName = isOciE2e
    ? "os-oci-e2e"
    : isConformance
      ? "os-conformance"
      : process.env.OS_CF_WORKER_NAME || (isNamedEnv ? `os-${mode}` : "os");
  const entrypoint = process.env.OS_CF_WORKER_ENTRY || join(workerOutDir(), "entry.js");

  const registrationMode = process.env.OS_CF_REGISTRATION_MODE || "open";
  if (!VALID_REGISTRATION_MODES.has(registrationMode)) {
    throw new Error(
      `Invalid OS_CF_REGISTRATION_MODE ${JSON.stringify(registrationMode)} (expected "open", "invite", or "closed")`,
    );
  }
  const trustSha384 = process.env.OS_CF_IMAGE_TRUST_SHA384;
  if (trustSha384 !== undefined && trustSha384 !== "" && !/^[0-9a-fA-F]{96}$/.test(trustSha384)) {
    throw new Error(
      `Invalid OS_CF_IMAGE_TRUST_SHA384 (expected 96-character hex SHA-384 digest)`,
    );
  }

  const disableContainers = process.env.OS_CF_DISABLE_CONTAINERS === "1";
  const includeJobRunnerContainer = !disableContainers && !isConformance && !isOciE2e;
  const includeCompilerContainer = !disableContainers && !isOciE2e;

  // Replacement Durable Object-scheduled container applications (`-v2` classes & app names).
  // Cloudflare forbids switching existing `default`-scheduled container apps/DO namespaces in place;
  // keeping container-less legacy `JobRunner`/`ModuleCompiler` exports allows zero-downtime cutover
  // to `JobRunnerV2`/`ModuleCompilerV2` before deleting legacy container apps.
  const jobRunnerContainer = defineContainer({
    name: `${workerName}-jobrunner-v2`,
    schedulingPolicy: "durable-object",
    images: {
      jobs: {
        dockerfile: join(REPO_ROOT, "containers/jobs/Dockerfile"),
        buildContext: REPO_ROOT,
      },
    },
  });

  const compilerDockerfile =
    isConformance && process.env.OS_CONFORMANCE_COMPILER_DOCKERFILE
      ? process.env.OS_CONFORMANCE_COMPILER_DOCKERFILE
      : join(REPO_ROOT, "containers/compiler/Dockerfile");

  const moduleCompilerContainer = defineContainer({
    name: `${workerName}-modulecompiler-v2`,
    schedulingPolicy: "durable-object",
    images: {
      compiler: {
        dockerfile: compilerDockerfile,
        buildContext: REPO_ROOT,
      },
    },
  });

  const containers = [
    ...(includeJobRunnerContainer ? [jobRunnerContainer] : []),
    ...(includeCompilerContainer ? [moduleCompilerContainer] : []),
  ];

  const r2BucketName = isOciE2e
    ? "os-files-e2e"
    : isConformance
      ? "os-files-conformance"
      : isNamedEnv
        ? `os-files-${mode}`
        : "os-files";

  return {
    worker: {
      name: workerName,
      entrypoint,
      compatibilityDate: "2026-10-24",
      // Disable *.workers.dev and preview URLs: attach explicit custom domains/routes for
      // production so no unguarded default or preview endpoint ever shares live R2 and DOs.
      workersDev: false,
      previewUrls: false,
      assets: {
        runWorkerFirst: isOciE2e
          ? ["/v2", "/v2/*", "/api/*"]
          : [
              "/v2",
              "/v2/*",
              "/api/*",
              "/boot/*",
              "/",
              "/index.html",
              "/login",
              "/login.html",
              "/shell",
              "/shell.html",
              "/console",
              "/console.html",
            ],
        htmlHandling: "none",
      },
      // Declarative SQLite Durable Object lifecycle.
      exports: {
        MountRelay: exports.durableObject({ storage: "sqlite" }),
        OsAuthority: exports.durableObject({ storage: "sqlite" }),
        // Narrowed `Machine` Durable Object (machine.rs / procs.rs, MACHINE_SCHEMA_VERSION = 5):
        // `ServiceAuth v2` instance leases and scoped credentials, remote `io.max` accounting, and
        // `netd` outbound stream tickets/quotas (local process tables live in each instance's kernel).
        Machine: exports.durableObject({ storage: "sqlite" }),
        // Legacy container DO classes retained without containers for zero-downtime migration from
        // `default` scheduling; traffic is bound to `JobRunnerV2` and `ModuleCompilerV2` below.
        JobRunner: exports.durableObject({ storage: "sqlite" }),
        ModuleCompiler: exports.durableObject({ storage: "sqlite" }),
        // Jobs (zip, unzip, tar, faststart): one JobRunnerV2 Durable Object (bounded to 4 concurrent
        // containers via `__pool_lease__`), and its durable-object-scheduled container, a job.
        JobRunnerV2: exports.durableObject({
          storage: "sqlite",
          ...(includeJobRunnerContainer ? { container: jobRunnerContainer } : {}),
        }),
        // Binaryen parses and transforms immutable executable content across 4 ModuleCompilerV2 slots.
        ModuleCompilerV2: exports.durableObject({
          storage: "sqlite",
          ...(includeCompilerContainer ? { container: moduleCompilerContainer } : {}),
        }),
        StorageVolume: exports.durableObject({ storage: "sqlite" }),
        ClusterState: exports.durableObject({ storage: "sqlite" }),
        OverlayRelay: exports.durableObject({ storage: "sqlite" }),
      },
      env: {
        // Cloud self-registration policy: "open", "invite", or "closed" (fail-closed if unset/invalid).
        REGISTRATION_MODE: bindings.text(registrationMode),
        // Maximum non-personal organizations a single user may own (defaults to 16; invalid values fail closed).
        MAX_ORGS_PER_USER: bindings.text("16"),
        // Offline catalog metadata freshness TTL in seconds (bounded 60..=2592000; default 86400; invalid fails closed with 503).
        OFFLINE_METADATA_TTL_SECS: bindings.text("86400"),
        ...(trustSha384 ? { OS_IMAGE_TRUST_SHA384: bindings.text(trustSha384) } : {}),

        ASSETS: bindings.assets(),
        FILES: bindings.r2({ name: r2BucketName }),

        ...(isOciE2e
          ? {}
          : {
              LOGIN_LIMIT: bindings.rateLimit({
                namespace: "1001",
                simple: { limit: 12, period: 60 },
              }),
              // Hearing live sound (sound.rs): a room of listeners may come from one address, as venue Wi-Fi
              // does, and join at once.
              LISTEN_LIMIT: bindings.rateLimit({
                namespace: "1002",
                simple: { limit: 300, period: 60 },
              }),
            }),

        MOUNTS: bindings.durableObject({ worker: workerName, exportName: "MountRelay" }),
        AUTHORITY: bindings.durableObject({ worker: workerName, exportName: "OsAuthority" }),
        MACHINE: bindings.durableObject({ worker: workerName, exportName: "Machine" }),
        JOBS: bindings.durableObject({ worker: workerName, exportName: "JobRunnerV2" }),
        COMPILER: bindings.durableObject({ worker: workerName, exportName: "ModuleCompilerV2" }),
        STORAGE: bindings.durableObject({ worker: workerName, exportName: "StorageVolume" }),
        CLUSTER_STATE: bindings.durableObject({ worker: workerName, exportName: "ClusterState" }),
        OVERLAY_RELAY: bindings.durableObject({ worker: workerName, exportName: "OverlayRelay" }),
      },
    },
    ...(containers.length > 0 ? { containers } : {}),
  };
});
