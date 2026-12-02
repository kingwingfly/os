// Test-only offline Release v2 installer & Stage 1 diagnostic fixture (WEB-R2-P1-05).
// Never emitted into production `dist/`: production health acknowledgement is tied
// strictly to real PID 1 `/usr/bin/init` writing `/run/os/boot-healthy`.

export const OFFLINE_BOOT_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>OS Offline Test Fixture (Release v2)</title><link rel="icon" href="data:,"></head>
<body><pre id="status">Offline test fixture ready.</pre>
<script src="/client_kernel.js"></script>
<script type="module">
import { createOfflineInstaller, registerOfflineServiceWorker } from '/offline-installer.js';
import { createImagePager } from '/image-pager.js';
const installer = createOfflineInstaller();
const pager = createImagePager();
globalThis.imageBlobRead = pager.imageBlobRead;

function hexOf(buf) {
  const bytes = new Uint8Array(buf);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

// Inspects Stage 1 initramfs offline WITHOUT calling markBootHealthy():
// production health acknowledgement belongs exclusively to PID 1 /run/os/boot-healthy.
async function runStage1Check({ verifyAllBlobs = true, verifyCache = true } = {}) {
  const statusEl = document.getElementById('status');
  const state = await installer.getState();
  if (!state.active) {
    statusEl.textContent = 'No offline Release v2 installed.';
    return { status: 'not-installed', state };
  }
  const boot = await installer.beginOfflineBoot({ verifyAllBlobs, verifyCache });
  const wasmUrl = '/boot/releases/' + boot.releaseId + '/assets' + boot.release.loader.client_kernel_wasm;
  const wasmRes = await fetch(wasmUrl, { cache: 'no-store' });
  if (!wasmRes.ok) {
    await installer.abortOfflineBoot(boot.releaseId).catch(() => {});
    throw new Error('Failed to load client kernel Wasm (HTTP ' + wasmRes.status + ')');
  }
  const wasmBytes = new Uint8Array(await wasmRes.arrayBuffer());
  const actualWasmSha = hexOf(await crypto.subtle.digest('SHA-256', wasmBytes));
  if (actualWasmSha !== boot.release.loader.client_kernel_sha256) {
    await installer.abortOfflineBoot(boot.releaseId).catch(() => {});
    throw new Error('Client kernel Wasm SHA-256 mismatch before instantiation.');
  }
  await wasm_bindgen({ module_or_path: wasmBytes });
  const bundleSummary = wasm_bindgen.verify_release_v2_bundle(
    boot.manifestText,
    boot.signatureText,
    boot.trustText,
    boot.imagesRaw,
    boot.sigsRaw,
  );
  const stage1 = await wasm_bindgen.boot_stage1_initramfs(boot.imagesRaw[1]);
  const liveState = await installer.getState();
  statusEl.textContent = 'Stage 1 verified (awaiting PID 1 boot-healthy): ' + boot.releaseId;
  return {
    status: 'stage1-verified',
    releaseId: boot.releaseId,
    rolledBack: boot.rolledBack,
    rolledBackFrom: boot.rolledBackFrom,
    bundleSummary,
    stage1,
    pagerStats: pager.stats(),
    state: liveState,
  };
}

globalThis.osOffline = {
  installer,
  pager,
  registerOfflineServiceWorker,
  runStage1Check,
};
</script></body></html>
`;

export function serveOfflineBootFixture(url, res, baseHeaders) {
  if (url.pathname !== '/offline-boot.html' && url.pathname !== '/__test/offline-boot.html') {
    return false;
  }
  const body = Buffer.from(OFFLINE_BOOT_HTML, 'utf8');
  res.writeHead(200, {
    ...baseHeaders,
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': String(body.length),
  });
  res.end(body);
  return true;
}
