// Standalone dedicated Worker hosting `vault-host.js` for pre-desktop pages (`/login` greeter,
// Stage 0) that do not have a booted `client-kernel.js` Worker yet (Codex H4).
//
// Plaintext `UserSecretBundle` seeds stay strictly inside this dedicated Worker's memory
// and are zeroized before the caller terminates the Worker.
import { createVaultHost, VAULT_HOST_RPCS } from './vault-host.js';

const VERSION = 2;
const vaultHost = createVaultHost();

self.onmessage = async ({ data }) => {
  if (!data || data.v !== VERSION) {
    self.postMessage({
      v: VERSION,
      id: data?.id ?? null,
      err: { errno: 'EPROTONOSUPPORT', detail: `HostAdapter v${VERSION} required` },
    });
    return;
  }
  if (!VAULT_HOST_RPCS.has(data.type)) {
    self.postMessage({
      v: VERSION,
      id: data.id,
      err: { errno: 'ENOSYS', detail: `Unsupported vault RPC: ${data.type}` },
    });
    return;
  }
  try {
    const ok = await vaultHost.handleRpc(data.type, data.args ?? {});
    self.postMessage({ v: VERSION, id: data.id, ok });
  } catch (err) {
    self.postMessage({
      v: VERSION,
      id: data.id,
      err: {
        errno: err?.errno ?? 'EIO',
        detail: String(err?.message ?? err),
        message: String(err?.message ?? err),
        ...(typeof err?.status === 'number' ? { status: err.status } : {}),
        ...(typeof err?.code === 'string' ? { code: err.code } : {}),
      },
    });
  }
};
