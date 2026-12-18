import { join, relative } from "node:path";
import { defineWranglerConfig } from "wrangler/experimental-config";
import { REPO_ROOT, defaultDistDir } from "./scripts/paths.mjs";

const WATCH_DIRS = [
  "crates/abi/src",
  "crates/cloud-iam/src",
  "crates/cluster-state/src",
  "crates/core/src",
  "crates/cowtree/src",
  "crates/gui-proto/src",
  "crates/image/src",
  "crates/kernel/src",
  "crates/luks2/src",
  "crates/net-policy/src",
  "crates/oci/src",
  "crates/pqc-auth/src",
  "crates/pqc-common/src",
  "crates/pqc-tunnel/src",
  "crates/pqc-verify/src",
  "crates/sha256/src",
  "crates/varlink/src",
  "crates/vfs/src",
  "crates/worker/src",
];

export default defineWranglerConfig(({ mode }) => {
  const skipBuild =
    mode === "conformance" || mode === "oci-e2e" || process.env.OS_CF_OMIT_BUILD === "1";
  const disableContainers = process.env.OS_CF_DISABLE_CONTAINERS === "1";
  const assetsDirectory =
    mode === "oci-e2e" && process.env.OS_OCI_E2E_ASSETS_DIR
      ? process.env.OS_OCI_E2E_ASSETS_DIR
      : process.env.OS_CF_DIST_DIR || defaultDistDir();
  const baseDir = process.cwd();

  return {
    ...(skipBuild
      ? {}
      : {
          build: {
            command: "cargo xtask build --worker-only --no-cf-workspace",
            cwd: REPO_ROOT,
            // Wrangler normalizes `watch_dir` via `path.join(configDir, entry)`; relative paths
            // from `process.cwd()` resolve cleanly whether run from `<repo>` or `<TARGET_DIR>/os/cf/`.
            watchDir: WATCH_DIRS.map((rel) => relative(baseDir, join(REPO_ROOT, rel))),
          },
        }),
    assetsDirectory,
    dev: {
      localProtocol: "http",
      port: 8787,
      ...(disableContainers ? { enableContainers: false } : {}),
    },
    types: {
      generate: false,
    },
  };
});
