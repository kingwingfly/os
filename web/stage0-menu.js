// Stage 0 Interactive Boot Menu (`systemd-boot` BLS Type #1 + Online Cloud Boot Presets, #128).
//
// Mounted directly on `/` whenever Stage 0 pauses:
//   - `/boot/loader/loader.conf` has `timeout > 0` or `timeout menu-force`
//   - User held Space/Esc during load, clicked "Reboot to Boot Menu", ran `reboot --boot-menu`, or passed `?boot_menu=1`
//   - Stage 1 failed (e.g., `CloudAuthRequired`, `CloudOffline`, `NotBootable`, `SubvolMissing`, `VolumeMissing`)
//
// Local ESP (`/boot` on `os-esp-boot-v1`) is ALWAYS primary (0 network RPCs when offline).
// Signed-in users and those who load Cloud presets can also boot them or save them to the ESP.

import { onKernelPort, kernelPort } from './kernel/protocol.js';
import { pqcCloudLogin, pqcBootstrapRoot, pqcCloudStatus } from './pqc-auth-client.js';
import { promptRootBootstrapCredentials, showOneTimeSecretDialog } from './pqc-bootstrap-modal.js';

import { bootCloudScope, bootVolumeOptions, findBootSysroot, parseBootCmdline } from './kernel/boot-target.js';
export { bootCloudScope, findBootSysroot, parseBootCmdline };

function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function entryOptionsString(entry) {
  if (!entry) return '';
  if (Array.isArray(entry.options)) return entry.options.filter(Boolean).join(' ').trim();
  if (typeof entry.options === 'string') return entry.options.trim();
  return '';
}

function extractRootPreview(entry) {
  const opts = entryOptionsString(entry);
  const { root, rootflags } = parseBootCmdline(opts);
  if (!root) return opts || '(default)';
  return rootflags ? `root=${root} rootflags=${rootflags}` : `root=${root}`;
}

function buildCloudPresetEntry(sr) {
  const backing = sr.backing || 'cloudfs';
  const usrSpec = sr.labels?.['os.usr'] || 'current';
  const opts = [
    `root=${backing}:sr:${sr.org_slug}:${sr.namespace_slug}:${sr.slug}`,
    backing === 'oci' ? 'ro' : 'rw',
    ...(usrSpec && usrSpec !== 'none' ? [`os.usr=${usrSpec}`] : []),
    'init=/usr/bin/init',
  ].join(' ');
  const id = `os-cloud-${sr.org_slug}-${sr.namespace_slug}-${sr.slug}.conf`;
  return {
    id,
    title: sr.display_name
      ? `${sr.display_name} (${sr.org_slug}/${sr.namespace_slug}/${sr.slug})`
      : `OS Cloud (${sr.org_slug}/${sr.namespace_slug}/${sr.slug})`,
    version: '2.0.0-os',
    machine_id: null,
    sort_key: 'os-cloud',
    linux: '/vmlinuz-os-wasm',
    initrd: ['/initramfs-os.img'],
    options: [opts],
    architecture: 'wasm32',
    _source: 'cloud-preset',
  };
}

function isBootableSysroot(sr) {
  if (!sr || typeof sr !== 'object') return false;
  const v = sr.labels?.['os.bootable'];
  return typeof v === 'string' && (v.toLowerCase() === 'true' || v === '1');
}

function failureHeading(kind) {
  switch (kind) {
    case 'legacy_profile': return 'Legacy Pre-PQC Profile Detected';
    case 'cloud_auth_required': return 'Cloud Sign-In Required';
    case 'cloud_offline': return 'Cloud Sysroot Unreachable';
    case 'not_bootable': return 'Root Filesystem Is Not Bootable';
    case 'subvol_missing': return 'Subvolume Not Found';
    case 'volume_missing': return 'Volume Not Found';
    case 'stage0_inspect_failed': return 'Boot Menu Inspection Failed';
    default: return 'Stage 1 Boot Halted';
  }
}

function resolveStage0Theme() {
  try {
    const stored = localStorage.getItem('os-theme');
    if (stored === 'dark' || stored === 'light') return stored;
  } catch {}
  try {
    if (typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)').matches) {
      return 'dark';
    }
  } catch {}
  return typeof document !== 'undefined' && document.documentElement?.dataset?.theme === 'dark'
    ? 'dark'
    : 'light';
}

function applyStage0Theme(next, { persist = false } = {}) {
  const normalized = next === 'dark' ? 'dark' : 'light';
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.dataset.theme = normalized;
  }
  if (persist) {
    try { localStorage.setItem('os-theme', normalized); } catch {}
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('os:theme', { detail: normalized }));
      let dockAutohide = false;
      try { dockAutohide = localStorage.getItem('os-dock-autohide') === 'true'; } catch {}
      window.dispatchEvent(new CustomEvent('os:preferences-changed', {
        detail: { theme: normalized, dock_autohide: dockAutohide, source: 'stage0' },
      }));
    }
  }
  return normalized;
}

function themeToggleIconSvg(currentTheme) {
  if (currentTheme === 'dark') {
    return '<svg class="stage0-theme-ico" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="10" cy="10" r="3.4"/><path d="M10 2.6v1.6M10 15.8v1.6M2.6 10h1.6M15.8 10h1.6M4.8 4.8l1.1 1.1M14.1 14.1l1.1 1.1M15.2 4.8l-1.1 1.1M5.9 14.1l-1.1 1.1"/></svg>';
  }
  return '<svg class="stage0-theme-ico" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M16.5 11.8A6.8 6.8 0 0 1 8.2 3.5a6.8 6.8 0 1 0 8.3 8.3Z"/></svg>';
}

export function installStage0BootMenu() {
  let rootEl = null;
  let state = null;
  let cloudSysroots = [];
  let cloudContextUser = null;
  let cloudFetchError = null;
  let contextRequest = null;
  let selectedIdx = 0;
  let editorOpen = false;
  let editorText = '';
  let showSignIn = false;
  let busy = false;
  let statusNote = '';
  let countdown = null;
  let countdownTotal = 0;
  let countdownDeadlineMs = 0;
  let countdownPaused = false;
  let countdownPausedPct = 0;
  let countdownTimer = null;
  let currentTheme = resolveStage0Theme();

  function currentCountdownPct() {
    if (countdownPaused) return countdownPausedPct;
    if (countdown == null || countdownTotal <= 0) return 0;
    const remainingMs = Math.max(0, countdownDeadlineMs - Date.now());
    return Math.max(0, Math.min(100, (remainingMs / (countdownTotal * 1000)) * 100));
  }

  function buildCountdownHtml(active) {
    if (countdown == null && !countdownPaused) return '';
    const pct = currentCountdownPct();
    const roundedPct = Math.round(pct);
    const label = active?.title || active?.id || '';
    if (countdownPaused) {
      return `
        <div class="stage0-countdown is-paused" role="status" data-stage0-countdown data-stage0-countdown-state="paused">
          <div class="stage0-countdown-row">
            <span class="stage0-countdown-pill" data-stage0-countdown-seconds>Paused</span>
            <span class="stage0-countdown-text" data-stage0-countdown-text>Auto-boot paused — press Enter or click Boot Selected when ready.</span>
          </div>
          <div class="stage0-countdown-track" role="progressbar" aria-label="Auto-boot countdown (paused)" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${roundedPct}">
            <div class="stage0-countdown-bar" data-stage0-countdown-bar style="width: ${pct.toFixed(1)}%"></div>
          </div>
        </div>
      `;
    }
    return `
      <div class="stage0-countdown is-active" role="status" aria-live="off" data-stage0-countdown data-stage0-countdown-state="active">
        <div class="stage0-countdown-row">
          <span class="stage0-countdown-pill" data-stage0-countdown-seconds>${countdown}s</span>
          <span class="stage0-countdown-text" data-stage0-countdown-text>Auto-booting &ldquo;${escHtml(label)}&rdquo; in ${countdown}s &mdash; press any key or click to pause</span>
          <button type="button" class="stage0-countdown-pause" data-stage0-countdown-pause>Pause</button>
        </div>
        <div class="stage0-countdown-track" role="progressbar" aria-label="Auto-boot countdown" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${roundedPct}">
          <div class="stage0-countdown-bar" data-stage0-countdown-bar style="width: ${pct.toFixed(1)}%"></div>
        </div>
      </div>
    `;
  }

  function syncCountdownDom() {
    if (!rootEl) return;
    const wrap = rootEl.querySelector('[data-stage0-countdown]');
    if (!wrap) return;
    const pct = currentCountdownPct();
    const roundedPct = Math.round(pct);
    const bar = wrap.querySelector('[data-stage0-countdown-bar]');
    const track = wrap.querySelector('.stage0-countdown-track');
    const pill = wrap.querySelector('[data-stage0-countdown-seconds]');
    const text = wrap.querySelector('[data-stage0-countdown-text]');
    const pauseBtn = wrap.querySelector('[data-stage0-countdown-pause]');
    if (countdownPaused) {
      wrap.classList.remove('is-active');
      wrap.classList.add('is-paused');
      wrap.dataset.stage0CountdownState = 'paused';
      if (pill) pill.textContent = 'Paused';
      if (text) text.textContent = 'Auto-boot paused — press Enter or click Boot Selected when ready.';
      if (pauseBtn) pauseBtn.remove();
      if (track) {
        track.setAttribute('aria-label', 'Auto-boot countdown (paused)');
        track.setAttribute('aria-valuenow', String(roundedPct));
      }
      if (bar) bar.style.width = `${pct.toFixed(1)}%`;
      return;
    }
    if (countdown != null) {
      const entries = combinedEntries();
      const active = entries[selectedIdx] ?? null;
      const label = active?.title || active?.id || '';
      wrap.classList.remove('is-paused');
      wrap.classList.add('is-active');
      wrap.dataset.stage0CountdownState = 'active';
      if (pill) pill.textContent = `${countdown}s`;
      if (text) text.textContent = `Auto-booting "${label}" in ${countdown}s — press any key or click to pause`;
      if (track) {
        track.setAttribute('aria-label', 'Auto-boot countdown');
        track.setAttribute('aria-valuenow', String(roundedPct));
      }
      if (bar) bar.style.width = `${pct.toFixed(1)}%`;
    }
  }

  function stopCountdown({ clearPaused = true } = {}) {
    if (countdownTimer != null) {
      clearInterval(countdownTimer);
      countdownTimer = null;
    }
    countdown = null;
    countdownDeadlineMs = 0;
    if (clearPaused) {
      countdownTotal = 0;
      countdownPaused = false;
      countdownPausedPct = 0;
    }
  }

  function pauseCountdown({ updateDom = true } = {}) {
    if (countdown == null) return false;
    countdownPausedPct = currentCountdownPct();
    stopCountdown({ clearPaused: false });
    countdownPaused = true;
    if (updateDom) {
      if (rootEl?.querySelector('[data-stage0-countdown]')) {
        syncCountdownDom();
      } else if (state) {
        render();
      }
    }
    return true;
  }

  function onExternalThemeChange() {
    const resolved = resolveStage0Theme();
    if (resolved !== currentTheme) {
      currentTheme = resolved;
      if (rootEl && state) render();
    }
  }

  function onStorageThemeChange(e) {
    if (e?.key && e.key !== 'os-theme') return;
    const resolved = resolveStage0Theme();
    if (resolved !== currentTheme) {
      currentTheme = applyStage0Theme(resolved, { persist: false });
      if (rootEl && state) render();
    }
  }

  function onRootPointerDown() {
    if (countdown != null && !busy) {
      pauseCountdown({ updateDom: true });
    }
  }

  function combinedEntries() {
    const localEntries = (Array.isArray(state?.esp?.entries) ? state.esp.entries : []).map(e => ({
      ...e,
      _source: 'esp',
    }));
    const existingIds = new Set(localEntries.map(e => e.id));
    const existingRoots = new Set(localEntries.map(e => extractRootPreview(e)));
    const presets = cloudSysroots.filter(isBootableSysroot).map(buildCloudPresetEntry)
      .filter(p => !existingIds.has(p.id) && !existingRoots.has(extractRootPreview(p)));
    const entries = [...localEntries, ...presets];
    const attempted = state?.bootEntryOverride;
    if (attempted && !entries.some(e => e.id === attempted.id)) {
      entries.push({ ...attempted, _source: 'one-shot' });
    }
    return entries;
  }

  function ensureSelectionInBounds(entries) {
    if (entries.length === 0) {
      selectedIdx = 0;
      return;
    }
    if (selectedIdx >= entries.length) selectedIdx = entries.length - 1;
    if (selectedIdx < 0) selectedIdx = 0;
  }

  function clearCloudPresets() {
    contextRequest?.abort();
    cloudSysroots = [];
    cloudContextUser = null;
    cloudFetchError = null;
  }

  function cleanup() {
    stopCountdown({ clearPaused: true });
    document.removeEventListener('keydown', onKeyDown, true);
    window.removeEventListener('os:theme', onExternalThemeChange);
    window.removeEventListener('storage', onStorageThemeChange);
    if (rootEl) {
      rootEl.removeEventListener('pointerdown', onRootPointerDown, true);
      rootEl.remove();
      rootEl = null;
    }
    state = null;
    clearCloudPresets();
    busy = false;
    editorOpen = false;
    statusNote = '';
  }

  async function fetchOnlineCloudPresets({ explicit = false } = {}) {
    contextRequest?.abort();
    const request = new AbortController();
    contextRequest = request;
    let ctx = null;
    let error = null;
    try {
      if (navigator.onLine === false) {
        error = 'Offline — showing local /boot ESP entries only.';
      } else {
        const res = await fetch('/api/cloud/context', { signal: request.signal });
        if (res.ok) ctx = await res.json();
      }
    } catch {
      error = 'Cloud unreachable — showing local /boot ESP entries only.';
    }
    if (request.signal.aborted) return null;
    const previous = combinedEntries()[selectedIdx];
    cloudSysroots = ctx?.signed_in === true && Array.isArray(ctx.sysroots) ? ctx.sysroots : [];
    cloudContextUser = ctx?.signed_in === true ? ctx.username || `uid:${ctx.uid}` : null;
    cloudFetchError = error ?? (explicit && ctx?.signed_in !== true
      ? 'Not signed in to Cloud — sign in to load Cloud presets.'
      : null);
    if (previous) {
      const idx = combinedEntries().findIndex(e => e.id === previous.id);
      if (idx >= 0) selectedIdx = idx;
    }
    render();
    return ctx?.signed_in === true ? ctx : null;
  }

  async function bootSelected(overrideEntry = null, { autoBoot = false } = {}) {
    if (busy || !state) return;
    stopCountdown();
    const entries = combinedEntries();
    const target = overrideEntry ?? entries[selectedIdx] ?? entries[0];
    if (!target) return;
    if (overrideEntry) {
      selectedIdx = entries.findIndex(e => e.id === target.id);
      editorOpen = false;
    }
    busy = true;
    statusNote = `Booting ${target.title || target.id}…`;
    render();
    try {
      const payload = {};
      if (target._source !== 'esp') {
        const cleanEntry = { ...target };
        delete cleanEntry._source;
        payload.bootEntryOverride = cleanEntry;
      } else if (!autoBoot) {
        payload.bootEntry = target.id;
      }
      if (!overrideEntry && editorOpen) {
        payload.cmdlineOverride = editorText.trim();
      }
      const root = parseBootCmdline(payload.cmdlineOverride ?? entryOptionsString(target));
      const sysroot = findBootSysroot(root, cloudSysroots);
      if (sysroot?.backing === 'cowfs') {
        payload.cloudVolumeId = sysroot.volume_id;
        payload.cloudTenant = sysroot.tenant;
      } else if (sysroot?.backing === 'oci') {
        payload.cloudImageRef = sysroot.image_ref;
      }
      const res = await kernelPort().request('stage0_boot', payload);
      if (res?.stage === 'stage0_menu') {
        busy = false;
        statusNote = '';
        if (res.esp) state.esp = res.esp;
        state.failure = res.failure ?? null;
        if (state.failure?.kind === 'cloud_auth_required') {
          showSignIn = true;
        }
        render();
      } else {
        cleanup();
      }
    } catch (err) {
      busy = false;
      statusNote = `Boot error: ${err?.detail || err?.message || err}`;
      render();
    }
  }

  async function setDefaultSelected(entryIdOverride = null) {
    if (busy || !state) return;
    stopCountdown();
    const entries = combinedEntries();
    const target = entryIdOverride ? { id: entryIdOverride, _source: 'esp' } : entries[selectedIdx];
    if (!target) return;
    busy = true;
    statusNote = `Saving default ${target.id} to /boot ESP…`;
    render();
    try {
      if (target._source !== 'esp') {
        const cleanEntry = { ...target };
        delete cleanEntry._source;
        await kernelPort().request('stage0_esp_save_entry', { entry: cleanEntry, setDefault: true });
      } else {
        await kernelPort().request('stage0_esp_set_default', { entryId: target.id });
      }
      const fresh = await kernelPort().request('stage0_status');
      if (fresh?.esp) state.esp = fresh.esp;
      busy = false;
      statusNote = `Saved default entry '${target.id}' to /boot ESP.`;
      render();
    } catch (err) {
      busy = false;
      statusNote = `Failed to update /boot ESP: ${err?.detail || err?.message || err}`;
      render();
    }
  }

  async function resetLegacyProfile() {
    if (busy || !state) return;
    stopCountdown();
    busy = true;
    statusNote = 'Resetting legacy pre-PQC profile…';
    render();
    try {
      await kernelPort().request('stage0_reset_legacy_profile', {});
      const fresh = await kernelPort().request('stage0_status');
      if (fresh?.esp) state.esp = fresh.esp;
      state.failure = fresh?.failure ?? null;
      busy = false;
      statusNote = 'Legacy pre-PQC profile reset. Select a boot entry to continue.';
      render();
    } catch (err) {
      busy = false;
      statusNote = `Failed to reset legacy profile: ${err?.detail || err?.message || err}`;
      render();
    }
  }

  async function saveSelectedPresetToEsp() {
    if (busy || !state) return;
    stopCountdown();
    const entries = combinedEntries();
    const target = entries[selectedIdx];
    if (!target || target._source !== 'cloud-preset') return;
    busy = true;
    statusNote = `Saving '${target.id}' to local /boot ESP…`;
    render();
    try {
      const cleanEntry = { ...target };
      delete cleanEntry._source;
      await kernelPort().request('stage0_esp_save_entry', { entry: cleanEntry, setDefault: false });
      const fresh = await kernelPort().request('stage0_status');
      if (fresh?.esp) state.esp = fresh.esp;
      busy = false;
      statusNote = `Saved '${target.id}' into /boot/loader/entries/.`;
      render();
    } catch (err) {
      busy = false;
      statusNote = `Failed to save entry to /boot ESP: ${err?.detail || err?.message || err}`;
      render();
    }
  }

  async function handleInlineSignIn(username, password, retryAfter) {
    if (busy) return;
    stopCountdown();
    busy = true;
    statusNote = 'Signing in to Cloud…';
    render();
    try {
      const port = kernelPort();
      const vaultBefore = port ? await port.request('vault_status', {}).catch(() => null) : null;
      const startLockEpoch = typeof vaultBefore?.lockEpoch === 'number' ? vaultBefore.lockEpoch : null;
      const status = username === 'root'
        ? await pqcCloudStatus({ origin: location.origin }).catch(() => null)
        : null;
      let payload;
      if (username === 'root' && status?.root_bootstrapped === false) {
        // Codex B2 & M3: Collect an independent new root passphrase separate from the deployment
        // bootstrap secret, then require explicit acknowledgement of the one-time Recovery Key
        // before loading presets or booting.
        statusNote = 'Root account requires first-time CNSA 2.0 bootstrap…';
        render();
        const creds = await promptRootBootstrapCredentials({
          initialBootstrapSecret: password || '',
        });
        statusNote = 'Bootstrapping root account (ML-KEM-1024 + ML-DSA-87)…';
        render();
        let recoveryModalShown = false;
        const presentRootRecoveryKey = async ({ recovery_key_display }) => {
          if (recoveryModalShown || !recovery_key_display) return;
          recoveryModalShown = true;
          statusNote = 'Root account bootstrapped. Save and acknowledge your one-time Recovery Key to continue.';
          render();
          await showOneTimeSecretDialog({
            kind: 'root-recovery-key',
            title: 'Save Your One-Time Root Recovery Key',
            subtitle: 'Your root account is now bootstrapped with CNSA 2.0 keys. Store this 256-bit recovery key offline before continuing — it will NOT be shown again and is required if you lose your root passphrase.',
            secretText: recovery_key_display,
            filename: 'os-root-recovery-key.txt',
            requireAck: true,
          });
        };
        payload = await pqcBootstrapRoot(creds.bootstrapSecret, creds.rootPassword, {
          origin: location.origin,
          kernelPort: port,
          ...(startLockEpoch !== null ? { startLockEpoch } : {}),
          onRecoveryKeyCommitted: presentRootRecoveryKey,
        });
        if (payload?.recovery_key_display && !recoveryModalShown) {
          await presentRootRecoveryKey({ recovery_key_display: payload.recovery_key_display });
        }
      } else {
        payload = await pqcCloudLogin(username, password, {
          origin: location.origin,
          kernelPort: port,
          ...(startLockEpoch !== null ? { startLockEpoch } : {}),
          autoBootstrapRoot: false,
        });
      }
      if (payload?.switchedOrLocked === true || payload?.recovery_key_suppressed === true) {
        throw Object.assign(
          new Error('Session changed or vault locked during Cloud sign-in; aborted credential attachment.'),
          { errno: 'ECANCELED' },
        );
      }
      const selectedId = combinedEntries()[selectedIdx]?.id;
      const ctx = await fetchOnlineCloudPresets();
      const entry = combinedEntries()[selectedIdx];
      if (selectedId !== undefined && entry?.id !== selectedId) {
        throw new Error('The selected boot entry changed. Select it again.');
      }
      const target = selectedId !== undefined
        ? parseBootCmdline(editorOpen ? editorText : entryOptionsString(entry))
        : { backing: null };
      if (target.backing) {
        if (!ctx) throw new Error('Could not load Cloud context for the selected sysroot.');
        const sr = findBootSysroot(target, ctx.sysroots);
        const volume = bootVolumeOptions(target, sr?.volume_id, sr?.tenant);
        const scope = bootCloudScope(target, volume.cloudVolumeId, sr?.image_ref);
        if (scope.registry_pull && !scope.registry_repos.length) throw new Error('The selected OCI sysroot has no valid image repository.');
        await kernelPort().request('stage0_cloud_sign_in', {
          cloudUser: payload.username ?? payload.user ?? username,
          cloudUid: payload.uid,
          cloudGid: typeof payload.gid === 'number' ? payload.gid : payload.uid,
          cloudGroups: Array.isArray(payload.groups) ? payload.groups : [],
          scope,
        });
        state.cloudSignedIn = true;
      }
      showSignIn = false;
      busy = false;
      statusNote = `Signed in as ${payload.username ?? username}.`;
      if (retryAfter) {
        await bootSelected();
      } else {
        render();
      }
    } catch (err) {
      busy = false;
      statusNote = err?.message || 'Cloud sign-in failed.';
      render();
    }
  }

  function onKeyDown(e) {
    if (!rootEl || !state || busy) return;
    const tag = (e.target?.tagName || '').toLowerCase();
    const inInput = tag === 'input' || tag === 'textarea' || tag === 'select';
    const pausedNow = countdown != null ? pauseCountdown({ updateDom: true }) : false;
    if (inInput) {
      if (e.key === 'Escape') {
        e.preventDefault();
        editorOpen = false;
        showSignIn = false;
        render();
      } else if (e.key === 'Enter' && e.target?.dataset?.stage0CmdlineInput) {
        e.preventDefault();
        void bootSelected();
      }
      return;
    }
    if (pausedNow && (e.key === ' ' || e.code === 'Space')) {
      e.preventDefault();
      return;
    }
    if (e.key === 'Escape') {
      if (editorOpen || showSignIn) {
        e.preventDefault();
        editorOpen = false;
        showSignIn = false;
        render();
      }
      return;
    }
    const entries = combinedEntries();
    if (e.key === 'ArrowDown' || e.key === 'j') {
      e.preventDefault();
      if (entries.length > 0) {
        selectedIdx = (selectedIdx + 1) % entries.length;
        editorOpen = false;
        render();
      }
    } else if (e.key === 'ArrowUp' || e.key === 'k') {
      e.preventDefault();
      if (entries.length > 0) {
        selectedIdx = (selectedIdx - 1 + entries.length) % entries.length;
        editorOpen = false;
        render();
      }
    } else if (e.key === 'Enter') {
      e.preventDefault();
      void bootSelected();
    } else if (e.key === 'e' || e.key === 'E') {
      if (state.esp?.loader?.editor !== false) {
        e.preventDefault();
        const cur = entries[selectedIdx];
        editorOpen = !editorOpen;
        if (editorOpen && cur) editorText = entryOptionsString(cur);
        render();
        rootEl.querySelector('[data-stage0-cmdline-input]')?.focus();
      }
    } else if (e.key === 'd' || e.key === 'D') {
      e.preventDefault();
      void setDefaultSelected();
    } else if (e.key === 's' || e.key === 'S') {
      e.preventDefault();
      void saveSelectedPresetToEsp();
    }
  }

  function render() {
    if (!state) return;
    if (!rootEl) {
      rootEl = document.createElement('section');
      rootEl.className = 'stage0-menu-overlay';
      rootEl.dataset.stage0Menu = '1';
      rootEl.setAttribute('role', 'dialog');
      rootEl.setAttribute('aria-modal', 'true');
      rootEl.setAttribute('aria-label', 'Stage 0 Boot Menu');
      document.body.appendChild(rootEl);
      rootEl.addEventListener('pointerdown', onRootPointerDown, true);
      document.addEventListener('keydown', onKeyDown, true);
      window.addEventListener('os:theme', onExternalThemeChange);
      window.addEventListener('storage', onStorageThemeChange);
    }

    const entries = combinedEntries();
    ensureSelectionInBounds(entries);
    const active = entries[selectedIdx] ?? null;
    const defaultId = state.esp?.loader?.default || null;
    const oneshotId = state.esp?.oneshot || null;
    const failure = state.failure || null;
    const localEntries = entries.filter(e => e._source === 'esp' &&
      /^(?:ephemeral|tmpfs:ephemeral|(?:cowfs:)?UUID=[A-Za-z0-9_.:-]{1,128})$/.test(parseBootCmdline(entryOptionsString(e)).root));
    const localEntry = localEntries.find(e => e.id === 'os-local.conf') ?? localEntries[0];

    let failureHtml = '';
    if (failure) {
      failureHtml = `
        <div class="stage0-alert" role="alert" data-stage0-failure="${escHtml(failure.kind)}">
          <div class="stage0-alert-title">${escHtml(failureHeading(failure.kind))}</div>
          <div class="stage0-alert-msg">${escHtml(failure.message)}</div>
          ${failure.detail ? `<div class="stage0-alert-detail">${escHtml(failure.detail)}</div>` : ''}
          <div class="stage0-alert-actions">
            ${failure.kind === 'legacy_profile' ? `<button type="button" class="primary" data-stage0-reset-legacy-profile ${busy ? 'disabled' : ''}>Reset Legacy Profile</button>` : ''}
            ${failure.kind === 'cloud_auth_required' ? `<button type="button" class="primary" data-stage0-toggle-signin>Sign in to Cloud</button>` : ''}
            <button type="button" data-stage0-retry ${busy ? 'disabled' : ''}>Retry Selected</button>
            ${localEntry ? `<button type="button" data-stage0-boot-local ${busy ? 'disabled' : ''}>Boot Local OS (${escHtml(localEntry.id)})</button>` : ''}
            ${localEntry && defaultId !== localEntry.id ? `<button type="button" data-stage0-reset-local-default ${busy ? 'disabled' : ''}>Set Local as Default</button>` : ''}
          </div>
        </div>
      `;
    }

    const signInHtml = showSignIn ? `
      <form class="stage0-signin" data-stage0-signin-form>
        <div class="stage0-signin-title">Cloud Sign-In (Stage 0)</div>
        <div class="stage0-signin-fields">
          <input type="text" name="username" placeholder="Username (e.g. root)" autocomplete="username" required data-stage0-user>
          <input type="password" name="password" placeholder="Password" autocomplete="current-password" required data-stage0-pass>
          <button type="submit" class="primary" ${busy ? 'disabled' : ''} data-stage0-signin-submit>
            ${failure?.kind === 'cloud_auth_required' ? 'Sign In & Retry Boot' : 'Sign In'}
          </button>
          <button type="button" data-stage0-signin-cancel>Cancel</button>
        </div>
      </form>
    ` : '';

    const listHtml = entries.map((entry, idx) => {
      const isSel = idx === selectedIdx;
      const badges = [];
      if (entry._source === 'cloud-preset') {
        badges.push('<span class="stage0-badge cloud">Cloud Preset</span>');
      } else if (entry._source === 'esp') {
        badges.push('<span class="stage0-badge esp">/boot ESP</span>');
      }
      if (entry.id === defaultId) badges.push('<span class="stage0-badge def">Default</span>');
      if (entry._source === 'one-shot' || entry.id === oneshotId) badges.push('<span class="stage0-badge oneshot">One-Shot</span>');
      return `
        <button type="button" role="option" aria-selected="${isSel ? 'true' : 'false'}" class="stage0-entry ${isSel ? 'selected' : ''}" data-stage0-entry-idx="${idx}" data-stage0-entry-id="${escHtml(entry.id)}" ${busy ? 'disabled' : ''}>
          <div class="stage0-entry-main">
            <span class="stage0-entry-cursor">${isSel ? '▶' : ''}</span>
            <span class="stage0-entry-title">${escHtml(entry.title || entry.id)}</span>
            <span class="stage0-entry-badges">${badges.join('')}</span>
          </div>
          <div class="stage0-entry-sub">
            <span>${escHtml(entry.id)}</span>
            <code>${escHtml(extractRootPreview(entry))}</code>
          </div>
        </button>
      `;
    }).join('');

    const cmdPreview = active
      ? `BOOT_IMAGE=${active.linux || '/vmlinuz-os-wasm'} ${editorOpen ? editorText : entryOptionsString(active)}`
      : '';

    const editorHtml = editorOpen ? `
      <div class="stage0-editor">
        <label>Kernel cmdline options (for this boot only)</label>
        <input type="text" data-stage0-cmdline-input value="${escHtml(editorText)}" spellcheck="false" autocomplete="off" ${busy || state.esp?.loader?.editor === false ? 'disabled' : ''}>
      </div>
    ` : `
      <div class="stage0-cmdline-preview">
        <span class="stage0-cmdline-label">cmdline</span>
        <code>${escHtml(cmdPreview)}</code>
      </div>
    `;

    rootEl.innerHTML = `
      <div class="stage0-card">
        <header class="stage0-header">
          <div>
            <div class="stage0-eyebrow">OS STAGE 0 · SYSTEMD-BOOT (BLS TYPE #1)</div>
            <h1>Select Boot Entry</h1>
          </div>
          <div class="stage0-meta">
            <span class="stage0-pill">ESP: ${escHtml(state.esp?.esp_volume || 'os-esp-boot-v1')}${state.esp?.esp_read_only ? ' (ro)' : ''}</span>
            ${cloudContextUser
              ? `<span class="stage0-pill cloud">Cloud: ${escHtml(cloudContextUser)}</span>`
              : `<button type="button" class="stage0-link-btn" data-stage0-load-cloud-presets ${busy ? 'disabled' : ''}>Load Cloud Presets</button>
                 <button type="button" class="stage0-link-btn" data-stage0-toggle-signin>Sign in for Cloud Presets…</button>`}
            <button type="button" class="stage0-theme-btn" data-stage0-theme-toggle aria-label="Switch to ${currentTheme === 'dark' ? 'light' : 'dark'} theme" aria-pressed="${currentTheme === 'dark' ? 'true' : 'false'}" title="Switch to ${currentTheme === 'dark' ? 'light' : 'dark'} theme">
              ${themeToggleIconSvg(currentTheme)}
              <span>${currentTheme === 'dark' ? 'Light' : 'Dark'}</span>
            </button>
          </div>
        </header>

        ${failureHtml}
        ${signInHtml}

        <div class="stage0-list" role="listbox" aria-label="Boot entries">
          ${listHtml || '<div class="stage0-empty">No boot entries found in /boot/loader/entries/.</div>'}
        </div>

        ${cloudFetchError ? `<div class="stage0-note">${escHtml(cloudFetchError)}</div>` : ''}
        ${editorHtml}
        ${statusNote ? `<div class="stage0-status" role="status" data-stage0-status>${escHtml(statusNote)}</div>` : ''}
        ${buildCountdownHtml(active)}

        <footer class="stage0-footer">
          <div class="stage0-actions">
            <button type="button" class="primary" data-stage0-boot-btn ${busy || !active ? 'disabled' : ''}>Boot Selected (Enter)</button>
            ${state.esp?.loader?.editor !== false ? `<button type="button" data-stage0-edit-btn ${busy || !active ? 'disabled' : ''}>${editorOpen ? 'Close Editor' : 'Edit Cmdline (e)'}</button>` : ''}
            <button type="button" data-stage0-default-btn ${busy || !active ? 'disabled' : ''}>Set Default (d)</button>
            ${active?._source === 'cloud-preset' ? `<button type="button" data-stage0-save-btn ${busy ? 'disabled' : ''}>Save to /boot (s)</button>` : ''}
          </div>
          <div class="stage0-hints">↑/↓ select · Enter boot · e edit · d default · s save cloud preset</div>
        </footer>
      </div>
    `;

    rootEl.querySelectorAll('[data-stage0-entry-idx]').forEach(btn => {
      btn.addEventListener('click', () => {
        pauseCountdown({ updateDom: false });
        const idx = Number(btn.dataset.stage0EntryIdx);
        if (Number.isInteger(idx)) {
          selectedIdx = idx;
          editorOpen = false;
          render();
        }
      });
      btn.addEventListener('dblclick', () => {
        const idx = Number(btn.dataset.stage0EntryIdx);
        if (Number.isInteger(idx)) {
          selectedIdx = idx;
          void bootSelected();
        }
      });
    });

    rootEl.querySelector('[data-stage0-theme-toggle]')?.addEventListener('click', () => {
      pauseCountdown({ updateDom: false });
      currentTheme = applyStage0Theme(currentTheme === 'dark' ? 'light' : 'dark', { persist: true });
      render();
    });
    rootEl.querySelector('[data-stage0-countdown-pause]')?.addEventListener('click', () => {
      pauseCountdown({ updateDom: true });
    });
    rootEl.querySelector('[data-stage0-boot-btn]')?.addEventListener('click', () => void bootSelected());
    rootEl.querySelector('[data-stage0-retry]')?.addEventListener('click', () => void bootSelected());
    rootEl.querySelector('[data-stage0-reset-legacy-profile]')?.addEventListener('click', () => void resetLegacyProfile());
    rootEl.querySelector('[data-stage0-boot-local]')?.addEventListener('click', () => {
      if (localEntry) void bootSelected(localEntry);
    });
    rootEl.querySelector('[data-stage0-reset-local-default]')?.addEventListener('click', () => {
      if (localEntry) void setDefaultSelected(localEntry.id);
    });
    rootEl.querySelector('[data-stage0-edit-btn]')?.addEventListener('click', () => {
      pauseCountdown({ updateDom: false });
      editorOpen = !editorOpen;
      if (editorOpen && active) editorText = entryOptionsString(active);
      render();
      rootEl.querySelector('[data-stage0-cmdline-input]')?.focus();
    });
    rootEl.querySelector('[data-stage0-cmdline-input]')?.addEventListener('input', e => {
      editorText = e.target.value;
    });
    rootEl.querySelector('[data-stage0-default-btn]')?.addEventListener('click', () => void setDefaultSelected());
    rootEl.querySelector('[data-stage0-save-btn]')?.addEventListener('click', () => void saveSelectedPresetToEsp());
    rootEl.querySelector('[data-stage0-load-cloud-presets]')?.addEventListener('click', () => {
      pauseCountdown({ updateDom: false });
      void fetchOnlineCloudPresets({ explicit: true });
    });
    rootEl.querySelectorAll('[data-stage0-toggle-signin]').forEach(btn => {
      btn.addEventListener('click', () => {
        pauseCountdown({ updateDom: false });
        showSignIn = !showSignIn;
        render();
        rootEl.querySelector('[data-stage0-user]')?.focus();
      });
    });
    rootEl.querySelector('[data-stage0-signin-cancel]')?.addEventListener('click', () => {
      showSignIn = false;
      render();
    });
    rootEl.querySelector('[data-stage0-signin-form]')?.addEventListener('submit', e => {
      e.preventDefault();
      const user = rootEl.querySelector('[data-stage0-user]')?.value?.trim() || '';
      const pass = rootEl.querySelector('[data-stage0-pass]')?.value || '';
      if (user) void handleInlineSignIn(user, pass, failure?.kind === 'cloud_auth_required');
    });
  }

  function showMenu(menuState) {
    state = {
      esp: menuState?.esp ?? null,
      failure: menuState?.failure ?? null,
      bootEntryOverride: menuState?.bootEntryOverride,
      timeout: menuState?.timeout ?? null,
      forced: Boolean(menuState?.forced),
      cloudSignedIn: menuState?.cloudSignedIn === true,
    };
    if (!state.cloudSignedIn) clearCloudPresets();
    busy = false;
    statusNote = '';
    showSignIn = state.failure?.kind === 'cloud_auth_required';

    const entries = combinedEntries();
    const targetId = state.failure?.entry_id || state.bootEntryOverride?.id || state.esp?.selected?.id || state.esp?.loader?.default;
    const foundIdx = targetId ? entries.findIndex(e => e.id === targetId) : 0;
    selectedIdx = foundIdx >= 0 ? foundIdx : 0;
    editorOpen = Boolean(state.failure) && typeof menuState.cmdlineOverride === 'string';
    if (editorOpen) editorText = menuState.cmdlineOverride;

    currentTheme = applyStage0Theme(resolveStage0Theme(), { persist: false });
    stopCountdown({ clearPaused: true });
    const timeoutSecs = typeof state.timeout?.seconds === 'number' ? state.timeout.seconds : 0;
    if (!state.failure && !state.forced && timeoutSecs > 0) {
      countdownTotal = timeoutSecs;
      countdown = timeoutSecs;
      countdownDeadlineMs = Date.now() + timeoutSecs * 1000;
      countdownTimer = setInterval(() => {
        if (countdown == null || busy) {
          stopCountdown({ clearPaused: false });
          return;
        }
        const remainingMs = countdownDeadlineMs - Date.now();
        if (remainingMs <= 0) {
          stopCountdown({ clearPaused: true });
          void bootSelected(null, { autoBoot: true });
          return;
        }
        countdown = Math.max(1, Math.ceil(remainingMs / 1000));
        syncCountdownDom();
      }, 100);
    }

    render();
    if (state.cloudSignedIn) void fetchOnlineCloudPresets();
  }

  const bindPort = port => {
    port.on('stage0-menu', showMenu);
    port.on('stage0-booted', () => cleanup());
    // Query current Stage 0 pause state in case the event fired right before we attached.
    void port.request('stage0_status').then(s => {
      if (s?.paused && !rootEl) showMenu(s);
    }).catch(() => {});
  };
  onKernelPort(bindPort);
}
