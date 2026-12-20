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

const HEX96_RE = /^[a-f0-9]{96}$/;
const CONTROL_OR_WS_RE = /[\u0000-\u001f\u007f-\u009f\s]/;

export const STAGE0_FACTORY_RESET_CONFIRM = 'FACTORY-RESET';

export function isFactoryResetConfirmValid(value) {
  return value === STAGE0_FACTORY_RESET_CONFIRM;
}

export function formatBootAttemptBadge(attemptRecord, securityFloor = null) {
  const badges = [];
  if (attemptRecord && typeof attemptRecord === 'object') {
    const status = String(attemptRecord.status || '').toLowerCase();
    const triesLeft = Number.isFinite(Number(attemptRecord.tries_left))
      ? Math.max(0, Number(attemptRecord.tries_left))
      : 0;
    if (status === 'good') {
      badges.push({
        cls: 'blessed',
        status: 'good',
        triesLeft,
        label: 'Good',
      });
    } else if (status === 'bad' || (status && status !== 'good' && triesLeft === 0)) {
      badges.push({
        cls: 'bad',
        status: 'bad',
        triesLeft: 0,
        label: 'Bad',
      });
    } else if (status === 'unblessed' || status === 'indeterminate') {
      badges.push({
        cls: 'tries',
        status,
        triesLeft,
        label: `Tries: ${triesLeft}/3`,
      });
    }
    const minSeq = Number(securityFloor?.min_release_seq ?? 0);
    if (minSeq > 0) {
      const seq = attemptRecord.release_seq;
      if (seq == null || Number(seq) < minSeq) {
        badges.push({
          cls: 'bad',
          status: 'rollback-blocked',
          triesLeft: 0,
          label: 'Blocked',
          tooltip: 'Below minimum security version (min_release_seq)',
          rollbackBlocked: true,
        });
      }
    }
  }
  return badges;
}

export function formatKernelMetaBadges(meta) {
  const badges = [];
  if (!meta || typeof meta !== 'object') return badges;
  if (meta.is_uki) {
    badges.push({ cls: 'uki', label: 'UKI', kind: 'uki' });
  }
  if (meta.wasm_location_kind === 'esp') {
    badges.push({ cls: 'kernel-esp', label: 'Custom Kernel', kind: 'esp-kernel' });
  }
  if (typeof meta.release_seq === 'number' && Number.isSafeInteger(meta.release_seq) && meta.release_seq > 0) {
    badges.push({ cls: 'seq', label: `seq #${meta.release_seq}`, kind: 'release-seq', releaseSeq: meta.release_seq });
  }
  if (typeof meta.sha384 === 'string' && HEX96_RE.test(meta.sha384)) {
    badges.push({ cls: 'digest', label: meta.sha384.slice(0, 12), kind: 'digest', sha384: meta.sha384 });
  }
  if (meta.valid === false) {
    badges.push({ cls: 'bad', label: 'Invalid Kernel', kind: 'invalid', tooltip: meta.error || 'Kernel descriptor invalid' });
  }
  return badges;
}

function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function validSourceSegment(seg) {
  return (
    typeof seg === 'string'
    && seg.length > 0
    && seg.length <= 128
    && seg !== '.'
    && seg !== '..'
    && !seg.includes('..')
    && !seg.includes(':')
    && !seg.includes('/')
    && !CONTROL_OR_WS_RE.test(seg)
  );
}

export function entryQualifiedId(entry) {
  if (!entry || typeof entry !== 'object') return '';
  if (typeof entry.qualified_id === 'string' && entry.qualified_id) {
    return entry.qualified_id;
  }
  const id = typeof entry.id === 'string' ? entry.id : '';
  if (entry.source?.kind === 'cloud' && entry.source.tenant && entry.source.volume_id) {
    return `cloud:${entry.source.tenant}/${entry.source.volume_id}/${id}`;
  }
  return `local:${id}`;
}

function isCloudEspEntry(entry) {
  if (!entry || typeof entry !== 'object') return false;
  return (
    entry._source === 'cloud-esp'
    || entry.source?.kind === 'cloud'
    || (typeof entry.qualified_id === 'string' && entry.qualified_id.startsWith('cloud:'))
  );
}

function parseCloudSourceFromEntry(entry) {
  if (entry?.source?.kind === 'cloud' && entry.source.tenant && entry.source.volume_id) {
    return { tenant: entry.source.tenant, volumeId: entry.source.volume_id };
  }
  const qid = entryQualifiedId(entry);
  if (qid.startsWith('cloud:')) {
    const rest = qid.slice('cloud:'.length);
    const parts = rest.split('/');
    if (parts.length === 3 && parts[0] && parts[1]) {
      return { tenant: parts[0], volumeId: parts[1] };
    }
  }
  return { tenant: '', volumeId: '' };
}

function stripLocalPrefix(id) {
  if (typeof id !== 'string') return '';
  return id.startsWith('local:') ? id.slice('local:'.length) : id;
}

function normalizeTargetQualifiedId(id) {
  if (typeof id !== 'string' || !id) return null;
  if (id.startsWith('local:') || id.startsWith('cloud:')) return id;
  return `local:${id}`;
}

function isEnoexecFailure(failure) {
  if (!failure || typeof failure !== 'object') return false;
  if (failure.errno === 'ENOEXEC') return true;
  if (failure.kind === 'not_bootable') {
    const combined = `${failure.message ?? ''} ${failure.detail ?? ''}`;
    return /\bENOEXEC\b/i.test(combined) || /\bELF\b/.test(combined);
  }
  return false;
}

function zeroizeBufferSafe(buf) {
  if (!buf) return;
  try {
    if (buf.buffer && buf.buffer.byteLength > 0) buf.fill(0);
  } catch { /* detached or already zeroized */ }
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
    source: { kind: 'local' },
    qualified_id: `local:${id}`,
    title: sr.display_name
      ? `${sr.display_name} (${sr.org_slug}/${sr.namespace_slug}/${sr.slug})`
      : `OS Cloud (${sr.org_slug}/${sr.namespace_slug}/${sr.slug})`,
    version: '1.0.0',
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

function failureHeading(failureOrKind) {
  if (failureOrKind && typeof failureOrKind === 'object') {
    if (isEnoexecFailure(failureOrKind)) {
      return 'Executable Format Not Supported (ENOEXEC)';
    }
    return failureHeading(failureOrKind.kind);
  }
  switch (failureOrKind) {
    case 'amutable_legacy_etc_reset_required': return 'Incompatible Root Format — Reset Required';
    case 'legacy_profile': return 'Incompatible Boot Profile — Reset Required';
    case 'cloud_auth_required': return 'Cloud Sign-In Required';
    case 'cloud_offline': return 'Cloud Sysroot Unreachable';
    case 'not_bootable': return 'Root Filesystem Is Not Bootable';
    case 'subvol_missing': return 'Subvolume Not Found';
    case 'volume_missing': return 'Volume Not Found';
    case 'kernel_verify_failed': return 'Kernel Verification Failed';
    case 'kernel_compat_failed': return 'Incompatible Kernel ABI / Binary';
    case 'kernel_rollback_blocked': return 'Kernel Rollback Refused';
    case 'stage0_inspect_failed': return 'Boot Menu Inspection Failed';
    default: return 'Boot Halted';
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
  let loadedCloudEsps = new Map();
  let cloudEspPinnedRoots = new Map();
  let showCloudEspPanel = false;
  let cloudEspTenantDraft = '';
  let cloudEspVolumeDraft = '';
  let cloudEspRootDraft = '';
  let cloudEspError = null;
  let showFactoryResetModal = false;
  let factoryResetConfirmDraft = '';
  let factoryResetIncludeCloud = false;
  let factoryResetCloudTenantDraft = '';
  let factoryResetCloudVolumeDraft = '';
  let factoryResetError = null;
  let pendingStorageReset = null; // null | 'legacy_profile' | 'legacy_root'
  let pendingStorageResetKey = null;
  let storageResetAckChecked = false;

  function storageResetTargetKey(kind, failure) {
    if (!kind || !failure) return null;
    if (kind === 'legacy_root' && failure.kind !== 'amutable_legacy_etc_reset_required') return null;
    if (kind === 'legacy_profile' && failure.kind !== 'legacy_profile') return null;
    return JSON.stringify([
      kind,
      failure.kind || '',
      typeof failure.volume_uuid === 'string' ? failure.volume_uuid : '',
      typeof failure.entry_id === 'string' ? failure.entry_id : '',
      typeof failure.detail === 'string' ? failure.detail : '',
    ]);
  }

  function clearPendingStorageReset() {
    pendingStorageReset = null;
    pendingStorageResetKey = null;
    storageResetAckChecked = false;
  }
  let activeCrypttabPrompt = null;
  let crypttabSubmitting = false;
  let crypttabBackdropEl = null;
  let crypttabStandaloneEl = null;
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
  let vaultSyncChannel = null;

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
            <span class="stage0-countdown-text" data-stage0-countdown-text>Auto-boot paused</span>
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
          <span class="stage0-countdown-text" data-stage0-countdown-text>Booting &ldquo;${escHtml(label)}&rdquo; in ${countdown}s</span>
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
      if (text) text.textContent = 'Auto-boot paused';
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
      if (text) text.textContent = `Booting "${label}" in ${countdown}s`;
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

  function normalizeLocalEntry(e) {
    const isCloud = e?.source?.kind === 'cloud'
      || (typeof e?.qualified_id === 'string' && e.qualified_id.startsWith('cloud:'));
    const normalized = {
      ...e,
      source: isCloud ? e.source : { kind: 'local' },
      _source: isCloud ? 'cloud-esp' : 'esp',
    };
    normalized.qualified_id = entryQualifiedId(normalized);
    return normalized;
  }

  function normalizeCloudEspEntry(e, fallbackSource = null, expectedPublicRoot = null) {
    const src = e?.source?.kind === 'cloud'
      ? e.source
      : fallbackSource?.kind === 'cloud'
        ? fallbackSource
        : null;
    const normalized = {
      ...e,
      ...(src ? { source: { kind: 'cloud', tenant: src.tenant, volume_id: src.volume_id } } : {}),
      _source: 'cloud-esp',
      ...(expectedPublicRoot ? { _expectedPublicRoot: expectedPublicRoot } : {}),
    };
    normalized.qualified_id = entryQualifiedId(normalized);
    return normalized;
  }

  function combinedEntries() {
    const seenQualifiedIds = new Set();
    const localEntries = [];
    for (const raw of (Array.isArray(state?.esp?.entries) ? state.esp.entries : [])) {
      const entry = normalizeLocalEntry(raw);
      const qid = entryQualifiedId(entry);
      if (!qid || seenQualifiedIds.has(qid)) continue;
      seenQualifiedIds.add(qid);
      localEntries.push(entry);
    }

    const cloudEspEntries = [];
    for (const espRec of loadedCloudEsps.values()) {
      for (const raw of (Array.isArray(espRec.entries) ? espRec.entries : [])) {
        const entry = normalizeCloudEspEntry(raw, espRec.source, espRec.expectedPublicRoot);
        const qid = entryQualifiedId(entry);
        if (!qid || seenQualifiedIds.has(qid)) continue;
        seenQualifiedIds.add(qid);
        cloudEspEntries.push(entry);
      }
    }
    for (const raw of (Array.isArray(state?.cloudEntries) ? state.cloudEntries : [])) {
      const { tenant, volumeId } = parseCloudSourceFromEntry(raw);
      const pinned = tenant && volumeId ? (cloudEspPinnedRoots.get(`${tenant}/${volumeId}`) ?? null) : null;
      const entry = normalizeCloudEspEntry(
        raw,
        tenant && volumeId ? { kind: 'cloud', tenant, volume_id: volumeId } : null,
        pinned,
      );
      const qid = entryQualifiedId(entry);
      if (!qid || seenQualifiedIds.has(qid)) continue;
      seenQualifiedIds.add(qid);
      cloudEspEntries.push(entry);
    }

    const existingLocalRoots = new Set(
      localEntries.filter(e => !isCloudEspEntry(e)).map(e => extractRootPreview(e)),
    );
    const presets = [];
    for (const sr of cloudSysroots.filter(isBootableSysroot)) {
      const preset = buildCloudPresetEntry(sr);
      const qid = entryQualifiedId(preset);
      if (seenQualifiedIds.has(qid) || existingLocalRoots.has(extractRootPreview(preset))) continue;
      seenQualifiedIds.add(qid);
      presets.push(preset);
    }

    const entries = [...localEntries, ...cloudEspEntries, ...presets];
    const attempted = state?.bootEntryOverride;
    if (attempted) {
      const attemptedQid = entryQualifiedId(attempted);
      if (attemptedQid && !seenQualifiedIds.has(attemptedQid)) {
        entries.push({ ...attempted, qualified_id: attemptedQid, _source: 'one-shot' });
      }
    }
    return entries;
  }

  function preserveSelectionByQualifiedId(prevQualifiedId) {
    if (!prevQualifiedId) return;
    const idx = combinedEntries().findIndex(e => entryQualifiedId(e) === prevQualifiedId);
    if (idx >= 0) selectedIdx = idx;
  }

  function ensureSelectionInBounds(entries) {
    if (entries.length === 0) {
      selectedIdx = 0;
      return;
    }
    if (selectedIdx >= entries.length) selectedIdx = entries.length - 1;
    if (selectedIdx < 0) selectedIdx = 0;
  }

  function clearCloudEspState({ resetDraft = false } = {}) {
    loadedCloudEsps.clear();
    cloudEspPinnedRoots.clear();
    cloudEspError = null;
    if (state) state.cloudEntries = [];
    if (resetDraft) {
      cloudEspTenantDraft = '';
      cloudEspVolumeDraft = '';
      cloudEspRootDraft = '';
      showCloudEspPanel = false;
    }
  }

  function clearCloudPresets() {
    contextRequest?.abort();
    cloudSysroots = [];
    cloudContextUser = null;
    cloudFetchError = null;
    clearCloudEspState({ resetDraft: true });
  }

  function unmountCrypttabModal() {
    if (crypttabBackdropEl) {
      const input = crypttabBackdropEl.querySelector('[data-crypttab-input]');
      if (input) input.value = '';
      crypttabBackdropEl.remove();
      crypttabBackdropEl = null;
    }
    if (crypttabStandaloneEl) {
      crypttabStandaloneEl.remove();
      crypttabStandaloneEl = null;
    }
    document.removeEventListener('keydown', onCrypttabKeyDown, true);
  }

  async function submitCrypttabPassphrase(inputEl) {
    const prompt = activeCrypttabPrompt;
    if (!prompt || crypttabSubmitting) return;
    crypttabSubmitting = true;
    const submitBtn = crypttabBackdropEl?.querySelector('[data-crypttab-submit]');
    const cancelBtn = crypttabBackdropEl?.querySelector('[data-crypttab-cancel]');
    if (submitBtn) submitBtn.disabled = true;
    if (cancelBtn) cancelBtn.disabled = true;
    const val = inputEl ? inputEl.value : '';
    const rawBuf = new Uint8Array(val.length * 3 + 16);
    let passBuf = null;
    try {
      const { written } = new TextEncoder().encodeInto(val, rawBuf);
      passBuf = new Uint8Array(written);
      passBuf.set(rawBuf.subarray(0, written));
      if (inputEl) inputEl.value = '';
      rawBuf.fill(0);
      await kernelPort().request(
        'stage1_crypttab_reply',
        { requestId: prompt.requestId, cancelled: false, passphrase: passBuf },
        [passBuf.buffer],
      );
      if (activeCrypttabPrompt?.requestId === prompt.requestId) {
        activeCrypttabPrompt = null;
        unmountCrypttabModal();
      }
    } catch {
      if (activeCrypttabPrompt?.requestId === prompt.requestId) {
        activeCrypttabPrompt = null;
        unmountCrypttabModal();
      }
    } finally {
      if (inputEl) inputEl.value = '';
      rawBuf.fill(0);
      zeroizeBufferSafe(passBuf);
      crypttabSubmitting = false;
    }
  }

  async function cancelCrypttabPrompt(inputEl = null) {
    const prompt = activeCrypttabPrompt;
    if (!prompt || crypttabSubmitting) return;
    crypttabSubmitting = true;
    if (inputEl) inputEl.value = '';
    const existingInput = crypttabBackdropEl?.querySelector('[data-crypttab-input]');
    if (existingInput) existingInput.value = '';
    activeCrypttabPrompt = null;
    unmountCrypttabModal();
    try {
      await kernelPort().request('stage1_crypttab_reply', {
        requestId: prompt.requestId,
        cancelled: true,
        passphrase: null,
      });
    } catch { /* ignore late cancel failure */ }
    finally {
      crypttabSubmitting = false;
    }
  }

  function onCrypttabKeyDown(e) {
    if (!activeCrypttabPrompt) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      void cancelCrypttabPrompt();
    }
  }

  function mountCrypttabModal() {
    const prompt = activeCrypttabPrompt;
    unmountCrypttabModal();
    if (!prompt || typeof document === 'undefined' || !document.body) return;

    currentTheme = applyStage0Theme(resolveStage0Theme(), { persist: false });
    let host = rootEl;
    if (!host) {
      crypttabStandaloneEl = document.createElement('section');
      crypttabStandaloneEl.className = 'stage0-menu-overlay stage0-crypttab-standalone';
      crypttabStandaloneEl.setAttribute('aria-label', 'Encrypted Volume Prompt');
      document.body.appendChild(crypttabStandaloneEl);
      host = crypttabStandaloneEl;
    }

    const backdrop = document.createElement('div');
    backdrop.className = 'stage0-crypttab-backdrop';
    backdrop.dataset.stage1CrypttabModal = '1';
    backdrop.dataset.crypttabRequestId = String(prompt.requestId);

    const dialog = document.createElement('div');
    dialog.className = 'stage0-crypttab-dialog';
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    const titleId = `stage1-crypttab-title-${String(prompt.requestId).replace(/[^A-Za-z0-9_-]/g, '')}`;
    dialog.setAttribute('aria-labelledby', titleId);

    const head = document.createElement('div');
    head.className = 'stage0-crypttab-head';
    const title = document.createElement('h2');
    title.id = titleId;
    title.className = 'stage0-crypttab-title';
    title.textContent = 'Unlock Encrypted Volume';
    title.setAttribute('data-tooltip', 'Encrypted volume unlock (crypttab)');
    title.setAttribute('data-tooltip-align', 'start');
    head.appendChild(title);
    if (prompt.readonly) {
      const roBadge = document.createElement('span');
      roBadge.className = 'stage0-badge oneshot';
      roBadge.dataset.crypttabReadonly = '1';
      roBadge.textContent = 'Read-Only';
      head.appendChild(roBadge);
    }
    dialog.appendChild(head);

    const meta = document.createElement('dl');
    meta.className = 'stage0-crypttab-meta';
    const addMetaRow = (labelText, valueText, dataAttr) => {
      const row = document.createElement('div');
      row.className = 'stage0-crypttab-row';
      const dt = document.createElement('dt');
      dt.textContent = labelText;
      const dd = document.createElement('dd');
      const code = document.createElement('code');
      code.textContent = valueText;
      if (dataAttr) code.setAttribute(dataAttr, valueText);
      dd.appendChild(code);
      row.append(dt, dd);
      meta.appendChild(row);
    };
    addMetaRow('Locked Boot Entry', prompt.qualifiedEntryId || '(unknown)', 'data-crypttab-entry-id');
    addMetaRow('Mapper', prompt.mapperName ? `/dev/mapper/${prompt.mapperName}` : '(unknown)', 'data-crypttab-mapper');
    addMetaRow('Device', prompt.device || '(unknown)', 'data-crypttab-device');
    addMetaRow('Attempt', `${prompt.attempt} / ${prompt.maxTries}`, 'data-crypttab-attempt');
    dialog.appendChild(meta);

    if (prompt.error) {
      const errBox = document.createElement('div');
      errBox.className = 'stage0-crypttab-error';
      errBox.setAttribute('role', 'alert');
      errBox.dataset.crypttabError = '1';
      errBox.textContent = prompt.error;
      dialog.appendChild(errBox);
    }

    const form = document.createElement('form');
    form.className = 'stage0-crypttab-form';
    form.dataset.crypttabForm = '1';

    const label = document.createElement('label');
    label.className = 'stage0-crypttab-label';
    const inputId = `stage1-crypttab-input-${String(prompt.requestId).replace(/[^A-Za-z0-9_-]/g, '')}`;
    label.setAttribute('for', inputId);
    label.textContent = 'Volume Passphrase';
    const passTip = document.createElement('span');
    passTip.className = 'info-tip';
    passTip.setAttribute('tabindex', '0');
    passTip.setAttribute('role', 'img');
    passTip.setAttribute('aria-label', 'More info');
    passTip.setAttribute('data-tooltip', 'LUKS2 encrypted volume passphrase');
    passTip.textContent = 'i';
    label.appendChild(passTip);

    const input = document.createElement('input');
    input.id = inputId;
    input.type = 'password';
    input.name = 'passphrase';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.required = true;
    input.placeholder = 'Enter volume passphrase';
    input.dataset.crypttabInput = '1';

    const actions = document.createElement('div');
    actions.className = 'stage0-crypttab-actions';
    const submitBtn = document.createElement('button');
    submitBtn.type = 'submit';
    submitBtn.className = 'primary';
    submitBtn.dataset.crypttabSubmit = '1';
    submitBtn.textContent = 'Unlock';

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.dataset.crypttabCancel = '1';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.setAttribute('data-tooltip', 'Cancel unlock (Esc)');
    cancelBtn.addEventListener('click', () => {
      void cancelCrypttabPrompt(input);
    });

    actions.append(submitBtn, cancelBtn);
    form.append(label, input, actions);
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      void submitCrypttabPassphrase(input);
    });
    dialog.appendChild(form);
    backdrop.appendChild(dialog);
    host.appendChild(backdrop);
    crypttabBackdropEl = backdrop;
    document.addEventListener('keydown', onCrypttabKeyDown, true);
    input.focus();
  }

  function handleCrypttabPromptEvent(ev) {
    if (!ev || typeof ev !== 'object') return;
    const requestId = ev.requestId ?? ev.request_id;
    if (typeof requestId !== 'string' || !requestId) return;
    pauseCountdown({ updateDom: true });
    crypttabSubmitting = false;
    activeCrypttabPrompt = {
      requestId,
      qualifiedEntryId: String(ev.qualifiedEntryId ?? ev.qualified_entry_id ?? ''),
      mapperName: String(ev.mapperName ?? ev.mapper_name ?? ''),
      device: String(ev.device ?? ''),
      attempt: Number.isInteger(ev.attempt) && ev.attempt > 0 ? ev.attempt : 1,
      maxTries: Number.isInteger(ev.maxTries ?? ev.max_tries) && (ev.maxTries ?? ev.max_tries) > 0
        ? (ev.maxTries ?? ev.max_tries)
        : 1,
      readonly: Boolean(ev.readonly),
      error: typeof ev.error === 'string' && ev.error ? ev.error : null,
    };
    mountCrypttabModal();
  }

  function handleCrypttabPromptClosedEvent(ev) {
    const requestId = ev?.requestId ?? ev?.request_id ?? null;
    if (!activeCrypttabPrompt) return;
    if (requestId && activeCrypttabPrompt.requestId !== requestId) return;
    activeCrypttabPrompt = null;
    crypttabSubmitting = false;
    unmountCrypttabModal();
  }

  function cleanup() {
    stopCountdown({ clearPaused: true });
    activeCrypttabPrompt = null;
    crypttabSubmitting = false;
    unmountCrypttabModal();
    document.removeEventListener('keydown', onKeyDown, true);
    window.removeEventListener('os:theme', onExternalThemeChange);
    window.removeEventListener('storage', onStorageThemeChange);
    if (vaultSyncChannel) {
      try { vaultSyncChannel.close(); } catch {}
      vaultSyncChannel = null;
    }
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
    const prevQid = entryQualifiedId(combinedEntries()[selectedIdx]);
    const prevUser = cloudContextUser;
    const nextUser = ctx?.signed_in === true ? ctx.username || `uid:${ctx.uid}` : null;
    if (prevUser && nextUser !== prevUser) {
      clearCloudEspState({ resetDraft: false });
    }
    if (ctx?.signed_in !== true && state && !error) {
      state.cloudSignedIn = false;
      clearCloudEspState({ resetDraft: false });
    }
    cloudSysroots = ctx?.signed_in === true && Array.isArray(ctx.sysroots) ? ctx.sysroots : [];
    cloudContextUser = nextUser;
    if (ctx?.signed_in === true && state) {
      state.cloudSignedIn = true;
    }
    cloudFetchError = error ?? (explicit && ctx?.signed_in !== true
      ? 'Not signed in to Cloud — sign in to load Cloud presets.'
      : null);
    preserveSelectionByQualifiedId(prevQid);
    render();
    return ctx?.signed_in === true ? ctx : null;
  }

  async function loadCloudEsp(tenantRaw, volumeIdRaw, expectedRootRaw = '') {
    if (busy || !state) return;
    stopCountdown();
    const tenant = String(tenantRaw ?? '').trim();
    const volumeId = String(volumeIdRaw ?? '').trim();
    const expectedPublicRoot = String(expectedRootRaw ?? '').trim();
    cloudEspTenantDraft = tenant;
    cloudEspVolumeDraft = volumeId;
    cloudEspRootDraft = expectedPublicRoot;
    cloudEspError = null;

    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      cloudEspError = 'Offline — local /boot ESP remains primary. Reconnect to inspect a Cloud /boot ESP.';
      render();
      return;
    }
    if (!(state.cloudSignedIn || cloudContextUser)) {
      cloudEspError = 'Sign in to Cloud first to load a read-only Cloud /boot ESP.';
      showSignIn = true;
      render();
      return;
    }
    if (!validSourceSegment(tenant)) {
      cloudEspError = 'Invalid tenant identifier (1–128 chars, no ":", "/", "..", whitespace, or control chars).';
      render();
      return;
    }
    if (!validSourceSegment(volumeId)) {
      cloudEspError = 'Invalid volume ID (1–128 chars, no ":", "/", "..", whitespace, or control chars).';
      render();
      return;
    }
    if (expectedPublicRoot && !HEX96_RE.test(expectedPublicRoot)) {
      cloudEspError = 'Expected public root must be a 96-character lowercase hex SHA-384 digest.';
      render();
      return;
    }

    const prevQid = entryQualifiedId(combinedEntries()[selectedIdx]);
    busy = true;
    statusNote = `Loading read-only Cloud /boot ESP (${tenant}/${volumeId})…`;
    render();
    try {
      const rpcArgs = {
        tenant,
        volumeId,
        ...(expectedPublicRoot ? { expectedPublicRoot } : {}),
      };
      const res = await kernelPort().request('stage0_load_cloud_esp', rpcArgs);
      if (!res || res.ok === false) {
        throw new Error(res?.detail || res?.message || 'Failed to load Cloud /boot ESP.');
      }
      const source = res.source?.kind === 'cloud'
        ? { kind: 'cloud', tenant: res.source.tenant || tenant, volume_id: res.source.volume_id || volumeId }
        : { kind: 'cloud', tenant, volume_id: volumeId };
      const rawEntries = Array.isArray(res.entries)
        ? res.entries
        : Array.isArray(res.esp?.entries)
          ? res.esp.entries
          : [];
      const key = `${source.tenant}/${source.volume_id}`;
      const normalizedEntries = rawEntries.map(e => normalizeCloudEspEntry(e, source, expectedPublicRoot || null));
      loadedCloudEsps.set(key, {
        source,
        esp_volume: res.esp_volume || source.volume_id,
        esp_read_only: res.esp_read_only !== false,
        entries: normalizedEntries,
        extra_sidecars: res.extra_sidecars ?? res.esp?.extra_sidecars ?? {},
        kernel_meta: res.kernel_meta ?? res.esp?.kernel_meta ?? {},
        expectedPublicRoot: expectedPublicRoot || null,
      });
      if (expectedPublicRoot) {
        cloudEspPinnedRoots.set(key, expectedPublicRoot);
      } else {
        cloudEspPinnedRoots.delete(key);
      }
      cloudEspError = null;
      busy = false;
      preserveSelectionByQualifiedId(prevQid);
      statusNote = normalizedEntries.length > 0
        ? `Loaded ${normalizedEntries.length} read-only entry(ies) from Cloud ESP ${key}.`
        : `Cloud ESP ${key} loaded (no BLS entries found).`;
      render();
    } catch (err) {
      busy = false;
      cloudEspError = err?.detail || err?.message || 'Failed to load Cloud /boot ESP.';
      statusNote = '';
      render();
    }
  }

  async function clearCloudEsp() {
    if (busy || !state) return;
    stopCountdown();
    const prevQid = entryQualifiedId(combinedEntries()[selectedIdx]);
    busy = true;
    statusNote = 'Clearing loaded Cloud /boot ESP entries…';
    render();
    try {
      await kernelPort().request('stage0_load_cloud_esp', { clear: true });
      clearCloudEspState({ resetDraft: false });
      busy = false;
      preserveSelectionByQualifiedId(prevQid);
      statusNote = 'Cleared loaded Cloud /boot ESP entries. Showing local /boot ESP.';
      render();
    } catch (err) {
      clearCloudEspState({ resetDraft: false });
      busy = false;
      preserveSelectionByQualifiedId(prevQid);
      cloudEspError = err?.detail || err?.message || 'Failed to clear Cloud /boot ESP.';
      statusNote = '';
      render();
    }
  }

  async function bootSelected(overrideEntry = null, { autoBoot = false } = {}) {
    if (busy || !state) return;
    stopCountdown();
    const entries = combinedEntries();
    const target = overrideEntry ?? entries[selectedIdx] ?? entries[0];
    if (!target) return;
    const targetQid = entryQualifiedId(target);
    if (overrideEntry) {
      const idx = entries.findIndex(e => entryQualifiedId(e) === targetQid);
      if (idx >= 0) selectedIdx = idx;
      editorOpen = false;
    }
    busy = true;
    statusNote = `Booting ${target.title || targetQid}…`;
    render();
    try {
      const payload = {};
      if (isCloudEspEntry(target)) {
        payload.bootEntry = targetQid;
        const { tenant, volumeId } = parseCloudSourceFromEntry(target);
        if (tenant) payload.cloudEspTenant = tenant;
        if (volumeId) payload.cloudEspVolumeId = volumeId;
        const pinnedRoot = target._expectedPublicRoot
          || (tenant && volumeId ? cloudEspPinnedRoots.get(`${tenant}/${volumeId}`) : null);
        if (pinnedRoot && HEX96_RE.test(pinnedRoot)) {
          payload.cloudEspExpectedPublicRoot = pinnedRoot;
        }
      } else if (target._source !== 'esp') {
        const cleanEntry = { ...target };
        delete cleanEntry._source;
        delete cleanEntry._expectedPublicRoot;
        payload.bootEntryOverride = cleanEntry;
      } else if (!autoBoot) {
        payload.bootEntry = targetQid;
      } else {
        payload.autoBoot = true;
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
        if (typeof sysroot.image_ref === 'string' && sysroot.image_ref) {
          payload.cloudImageRef = sysroot.image_ref;
        }
        if (typeof sysroot.volume_id === 'string' && sysroot.volume_id) {
          payload.cloudVolumeId = sysroot.volume_id;
        }
        if (typeof sysroot.tenant === 'string' && sysroot.tenant) {
          payload.cloudTenant = sysroot.tenant;
        }
        if (typeof sysroot.catalog_id === 'string' && sysroot.catalog_id) {
          payload.cloudCatalogId = sysroot.catalog_id;
        }
      }
      const res = await kernelPort().request('stage0_boot', payload);
      if (res?.stage === 'stage0_menu') {
        busy = false;
        statusNote = '';
        if (res.esp) state.esp = res.esp;
        if (Array.isArray(res.cloudEntries)) state.cloudEntries = res.cloudEntries;
        if (res.cloudSignedIn === false) {
          state.cloudSignedIn = false;
          clearCloudPresets();
        }
        state.failure = res.failure ?? null;
        if (state.failure?.kind === 'cloud_auth_required') {
          showSignIn = true;
        }
        preserveSelectionByQualifiedId(targetQid);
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
    let target = null;
    if (entryIdOverride) {
      if (typeof entryIdOverride === 'string' && entryIdOverride.startsWith('cloud:')) {
        statusNote = 'Cloud ESP entries cannot be set as the local /boot ESP default.';
        render();
        return;
      }
      const normQid = normalizeTargetQualifiedId(entryIdOverride);
      target = entries.find(e => entryQualifiedId(e) === normQid)
        ?? { id: stripLocalPrefix(entryIdOverride), source: { kind: 'local' }, qualified_id: normQid, _source: 'esp' };
    } else {
      target = entries[selectedIdx];
    }
    if (!target) return;
    if (isCloudEspEntry(target)) {
      statusNote = 'Cloud ESP entries cannot be set as the local /boot ESP default.';
      render();
      return;
    }
    const bareId = stripLocalPrefix(target.id);
    const targetQid = entryQualifiedId(target);
    busy = true;
    statusNote = `Saving default ${targetQid} to local /boot ESP…`;
    render();
    try {
      if (target._source !== 'esp') {
        const cleanEntry = { ...target };
        delete cleanEntry._source;
        delete cleanEntry._expectedPublicRoot;
        await kernelPort().request('stage0_esp_save_entry', { entry: cleanEntry, setDefault: true });
      } else {
        await kernelPort().request('stage0_esp_set_default', { entryId: bareId });
      }
      const fresh = await kernelPort().request('stage0_status');
      if (fresh?.esp) state.esp = fresh.esp;
      if (Array.isArray(fresh?.cloudEntries)) state.cloudEntries = fresh.cloudEntries;
      busy = false;
      preserveSelectionByQualifiedId(targetQid);
      statusNote = `Saved default entry '${targetQid}' to local /boot ESP.`;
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
    clearPendingStorageReset();
    statusNote = 'Resetting incompatible boot profile…';
    render();
    try {
      await kernelPort().request('stage0_reset_legacy_profile', {});
      const fresh = await kernelPort().request('stage0_status');
      if (fresh?.esp) state.esp = fresh.esp;
      if (Array.isArray(fresh?.cloudEntries)) state.cloudEntries = fresh.cloudEntries;
      state.failure = fresh?.failure ?? null;
      busy = false;
      statusNote = 'Boot profile reset. Select a boot entry to continue.';
      render();
    } catch (err) {
      busy = false;
      statusNote = `Failed to reset boot profile: ${err?.detail || err?.message || err}`;
      render();
    }
  }

  async function resetLegacyRootVolume() {
    if (busy || !state) return;
    stopCountdown();
    busy = true;
    clearPendingStorageReset();
    statusNote = 'Resetting incompatible root volume…';
    render();
    try {
      const volumeUuid = typeof state.failure?.volume_uuid === 'string' ? state.failure.volume_uuid : '';
      await kernelPort().request('stage0_reset_legacy_root', { volumeUuid });
      const fresh = await kernelPort().request('stage0_status');
      if (fresh?.esp) state.esp = fresh.esp;
      if (Array.isArray(fresh?.cloudEntries)) state.cloudEntries = fresh.cloudEntries;
      state.failure = fresh?.failure ?? null;
      busy = false;
      statusNote = 'Root volume reset. Select a boot entry to initialize a clean system root.';
      render();
    } catch (err) {
      busy = false;
      statusNote = `Failed to reset root volume: ${err?.detail || err?.message || err}`;
      render();
    }
  }

  async function saveSelectedPresetToEsp() {
    if (busy || !state) return;
    stopCountdown();
    const entries = combinedEntries();
    const target = entries[selectedIdx];
    if (!target || target._source !== 'cloud-preset') return;
    const targetQid = entryQualifiedId(target);
    busy = true;
    statusNote = `Saving '${target.id}' to local /boot ESP…`;
    render();
    try {
      const cleanEntry = { ...target };
      delete cleanEntry._source;
      delete cleanEntry._expectedPublicRoot;
      await kernelPort().request('stage0_esp_save_entry', { entry: cleanEntry, setDefault: false });
      const fresh = await kernelPort().request('stage0_status');
      if (fresh?.esp) state.esp = fresh.esp;
      if (Array.isArray(fresh?.cloudEntries)) state.cloudEntries = fresh.cloudEntries;
      busy = false;
      preserveSelectionByQualifiedId(targetQid);
      statusNote = `Saved '${targetQid}' into /boot/loader/entries/.`;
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
        statusNote = 'First-time root setup required…';
        render();
        const creds = await promptRootBootstrapCredentials({
          initialBootstrapSecret: password || '',
        });
        statusNote = 'Setting up post-quantum root keys…';
        render();
        let recoveryModalShown = false;
        const presentRootRecoveryKey = async ({ recovery_key_display }) => {
          if (recoveryModalShown || !recovery_key_display) return;
          recoveryModalShown = true;
          statusNote = 'Root account ready. Save and acknowledge your one-time recovery key to continue.';
          render();
          await showOneTimeSecretDialog({
            kind: 'root-recovery-key',
            title: 'Save Your One-Time Root Recovery Key',
            subtitle: 'Root account ready. Save this one-time recovery key offline — it will not be shown again.',
            badgeLabel: 'PQC',
            badgeTooltip: '256-bit post-quantum recovery key (ML-KEM-1024 + ML-DSA-87). Deployment bootstrap secret is now disabled.',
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
        clearCloudEspState({ resetDraft: true });
        throw Object.assign(
          new Error('Session changed or vault locked during Cloud sign-in; aborted credential attachment.'),
          { errno: 'ECANCELED' },
        );
      }
      const selectedBefore = combinedEntries()[selectedIdx];
      const selectedQid = selectedBefore ? entryQualifiedId(selectedBefore) : undefined;
      const ctx = await fetchOnlineCloudPresets();
      const entry = combinedEntries()[selectedIdx];
      if (selectedQid !== undefined && (!entry || entryQualifiedId(entry) !== selectedQid)) {
        throw new Error('The selected boot entry changed. Select it again.');
      }
      const target = selectedQid !== undefined
        ? parseBootCmdline(editorOpen ? editorText : entryOptionsString(entry))
        : { backing: null };
      if (target.backing) {
        if (!ctx) throw new Error('Could not load Cloud context for the selected sysroot.');
        const sr = findBootSysroot(target, ctx.sysroots);
        const volume = bootVolumeOptions(target, sr?.volume_id, sr?.tenant);
        const scope = bootCloudScope(target, volume.cloudVolumeId, sr?.image_ref, sr);
        if (scope.registry_pull && !scope.registry_repos.length) throw new Error('The selected OCI sysroot has no valid image repository.');
        await kernelPort().request('stage0_cloud_sign_in', {
          cloudUser: payload.username ?? payload.user ?? username,
          cloudUid: payload.uid,
          cloudGid: typeof payload.gid === 'number' ? payload.gid : payload.uid,
          cloudGroups: Array.isArray(payload.groups) ? payload.groups : [],
          scope,
        });
        state.cloudSignedIn = true;
      } else if (ctx?.signed_in === true && state) {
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
    if (activeCrypttabPrompt) {
      if (e.key === 'Escape') {
        e.preventDefault();
        void cancelCrypttabPrompt();
      }
      return;
    }
    if (!rootEl || !state || busy) return;
    const tag = (e.target?.tagName || '').toLowerCase();
    const inInput = tag === 'input' || tag === 'textarea' || tag === 'select';
    const pausedNow = countdown != null ? pauseCountdown({ updateDom: true }) : false;
    if (inInput) {
      if (e.key === 'Escape') {
        e.preventDefault();
        editorOpen = false;
        showSignIn = false;
        showCloudEspPanel = false;
        showFactoryResetModal = false;
        factoryResetConfirmDraft = '';
        factoryResetError = null;
        clearPendingStorageReset();
        render();
      } else if (e.key === 'Enter' && Object.hasOwn(e.target?.dataset || {}, 'stage0CmdlineInput')) {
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
      if (editorOpen || showSignIn || showCloudEspPanel || showFactoryResetModal || pendingStorageReset) {
        e.preventDefault();
        editorOpen = false;
        showSignIn = false;
        showCloudEspPanel = false;
        showFactoryResetModal = false;
        factoryResetConfirmDraft = '';
        factoryResetError = null;
        clearPendingStorageReset();
        render();
      }
      return;
    }
    if (showFactoryResetModal || pendingStorageReset) {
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
      if ((tag === 'button' || tag === 'a') && !Object.hasOwn(e.target?.dataset || {}, 'stage0EntryIdx')) {
        return;
      }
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
      rootEl.setAttribute('aria-label', 'Boot Menu');
      document.body.appendChild(rootEl);
      rootEl.addEventListener('pointerdown', onRootPointerDown, true);
      document.addEventListener('keydown', onKeyDown, true);
      window.addEventListener('os:theme', onExternalThemeChange);
      window.addEventListener('storage', onStorageThemeChange);
      if (typeof BroadcastChannel === 'function' && !vaultSyncChannel) {
        try {
          vaultSyncChannel = new BroadcastChannel('os-vault-sync');
          vaultSyncChannel.onmessage = ({ data: msg }) => {
            if (!msg || typeof msg !== 'object') return;
            if (msg.type === 'locked' || msg.type === 'vault-locked' || msg.type === 'account-switched' || msg.type === 'signed-out') {
              clearCloudPresets();
              if (state) state.cloudSignedIn = false;
              if (rootEl && state) render();
            }
          };
        } catch { vaultSyncChannel = null; }
      }
    }

    const entries = combinedEntries();
    ensureSelectionInBounds(entries);
    const active = entries[selectedIdx] ?? null;
    const activeIsCloudEsp = isCloudEspEntry(active);
    const defaultId = state.esp?.loader?.default || null;
    const localDefaultQid = defaultId ? normalizeTargetQualifiedId(defaultId) : null;
    const oneshotId = state.esp?.oneshot || null;
    const localOneshotQid = oneshotId ? normalizeTargetQualifiedId(oneshotId) : null;
    const failure = state.failure || null;
    const failureIsEnoexec = isEnoexecFailure(failure);
    const isOffline = typeof navigator !== 'undefined' && navigator.onLine === false;
    const cloudSignedIn = Boolean(state.cloudSignedIn || cloudContextUser);
    const hasLoadedCloudEsp = loadedCloudEsps.size > 0
      || (Array.isArray(state.cloudEntries) && state.cloudEntries.length > 0);
    const localEntries = entries.filter(e => e._source === 'esp' && !isCloudEspEntry(e) &&
      /^(?:ephemeral|tmpfs:ephemeral|(?:cowfs:)?UUID=[A-Za-z0-9_.:-]{1,128})$/.test(parseBootCmdline(entryOptionsString(e)).root));
    const localEntry = localEntries.find(e => e.id === 'os-local.conf') ?? localEntries[0];

    if (pendingStorageReset) {
      const currentKey = storageResetTargetKey(pendingStorageReset, state.failure);
      if (!currentKey || currentKey !== pendingStorageResetKey) {
        clearPendingStorageReset();
      }
    }
    const modalOpen = showFactoryResetModal || Boolean(pendingStorageReset);
    const bgDisabled = busy || modalOpen;

    let failureHtml = '';
    if (failure) {
      const enoexecHint = failureIsEnoexec
        && !/native ELF/i.test(`${failure.message ?? ''} ${failure.detail ?? ''}`)
        ? '<div class="stage0-alert-detail">Native ELF binaries cannot execute as WebAssembly init. Select a valid wasm32 boot entry or edit the kernel command line.</div>'
        : '';
      const errnoAttr = failureIsEnoexec
        ? ' data-stage0-failure-errno="ENOEXEC"'
        : (typeof failure.errno === 'string' && failure.errno ? ` data-stage0-failure-errno="${escHtml(failure.errno)}"` : '');
      failureHtml = `
        <div class="stage0-alert" role="alert" data-stage0-failure="${escHtml(failure.kind)}"${errnoAttr}>
          <div class="stage0-alert-title">${escHtml(failureHeading(failure))}</div>
          <div class="stage0-alert-msg">${escHtml(failure.message)}</div>
          ${failure.detail ? `<div class="stage0-alert-detail">${escHtml(failure.detail)}</div>` : ''}
          ${enoexecHint}
          <div class="stage0-alert-actions">
            ${failure.kind === 'amutable_legacy_etc_reset_required' ? `<button type="button" class="primary" data-stage0-reset-legacy-root ${bgDisabled ? 'disabled' : ''}>Reset Root Volume…</button>` : ''}
            ${failure.kind === 'legacy_profile' ? `<button type="button" class="primary" data-stage0-reset-legacy-profile ${bgDisabled ? 'disabled' : ''}>Reset Boot Profile…</button>` : ''}
            ${failure.kind === 'cloud_auth_required' ? `<button type="button" class="primary" data-stage0-toggle-signin ${bgDisabled ? 'disabled' : ''}>Sign in to Cloud</button>` : ''}
            <button type="button" data-stage0-retry ${bgDisabled ? 'disabled' : ''}>Retry Selected</button>
            ${localEntry ? `<button type="button" data-stage0-boot-local ${bgDisabled ? 'disabled' : ''}>Boot Local OS (${escHtml(entryQualifiedId(localEntry))})</button>` : ''}
            ${localEntry && localDefaultQid !== entryQualifiedId(localEntry) ? `<button type="button" data-stage0-reset-local-default ${bgDisabled ? 'disabled' : ''}>Set Local as Default</button>` : ''}
          </div>
        </div>
      `;
    }

    const signInHtml = showSignIn ? `
      <form class="stage0-signin" data-stage0-signin-form>
        <div class="stage0-signin-title">Cloud Sign-In <span class="pqc-badge" tabindex="0" data-tooltip="Post-quantum authentication (ML-KEM-1024 + ML-DSA-87)">PQC</span></div>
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

    const knownTenants = [...new Set(cloudSysroots.map(sr => sr?.tenant || sr?.org_slug).filter(validSourceSegment))];
    const knownBootVols = [...new Set(
      cloudSysroots
        .filter(sr => validSourceSegment(sr?.volume_id))
        .map(sr => sr.volume_id),
    )];
    const cloudEspPanelHtml = showCloudEspPanel ? `
      <form class="stage0-cloud-esp-panel" data-stage0-cloud-esp-form>
        <div class="stage0-cloud-esp-head">
          <span class="stage0-cloud-esp-title">Load Cloud Boot Volume <span class="info-tip" tabindex="0" role="img" aria-label="More info" data-tooltip="Read-only remote /boot ESP scope. Zero network requests are made until loaded.">i</span></span>
        </div>
        ${isOffline
          ? '<div class="stage0-cloud-esp-note" data-stage0-cloud-esp-offline>Offline — showing local boot entries only. Reconnect and sign in to load a Cloud boot volume.</div>'
          : !cloudSignedIn
            ? '<div class="stage0-cloud-esp-note" data-stage0-cloud-esp-offline>Sign in to Cloud to inspect a read-only remote boot volume.</div>'
            : ''}
        <div class="stage0-cloud-esp-fields">
          <input type="text" name="tenant" placeholder="Tenant / org (e.g. acme)" value="${escHtml(cloudEspTenantDraft)}" list="stage0-cloud-esp-tenants" spellcheck="false" autocomplete="off" ${busy || isOffline || !cloudSignedIn ? 'disabled' : ''} data-stage0-cloud-esp-tenant required>
          <input type="text" name="volumeId" placeholder="Remote boot volume ID" value="${escHtml(cloudEspVolumeDraft)}" list="stage0-cloud-esp-volumes" spellcheck="false" autocomplete="off" ${busy || isOffline || !cloudSignedIn ? 'disabled' : ''} data-stage0-cloud-esp-volume required>
          <input type="text" name="expectedPublicRoot" placeholder="Pinned SHA-384 digest (optional)" value="${escHtml(cloudEspRootDraft)}" spellcheck="false" autocomplete="off" ${busy || isOffline || !cloudSignedIn ? 'disabled' : ''} data-stage0-cloud-esp-root>
        </div>
        ${knownTenants.length ? `<datalist id="stage0-cloud-esp-tenants">${knownTenants.map(t => `<option value="${escHtml(t)}"></option>`).join('')}</datalist>` : ''}
        ${knownBootVols.length ? `<datalist id="stage0-cloud-esp-volumes">${knownBootVols.map(v => `<option value="${escHtml(v)}"></option>`).join('')}</datalist>` : ''}
        ${cloudEspError ? `<div class="stage0-cloud-esp-error" role="alert" data-stage0-cloud-esp-error>${escHtml(cloudEspError)}</div>` : ''}
        <div class="stage0-cloud-esp-actions">
          <button type="submit" class="primary" ${busy || isOffline || !cloudSignedIn ? 'disabled' : ''} data-stage0-cloud-esp-submit>Load Boot Volume</button>
          ${!cloudSignedIn && !isOffline ? `<button type="button" data-stage0-toggle-signin ${busy ? 'disabled' : ''}>Sign in to Cloud…</button>` : ''}
          ${hasLoadedCloudEsp ? `<button type="button" data-stage0-cloud-esp-clear ${busy ? 'disabled' : ''}>Clear Cloud Volume</button>` : ''}
          <button type="button" data-stage0-cloud-esp-cancel>Close</button>
        </div>
      </form>
    ` : '';

    const loadedCloudEspPills = [...loadedCloudEsps.values()].map(rec => {
      const label = `${rec.source.tenant}/${rec.esp_volume || rec.source.volume_id}${rec.esp_read_only ? ' (ro)' : ''}`;
      return `<span class="stage0-pill cloud-esp" data-stage0-cloud-esp-pill="${escHtml(`${rec.source.tenant}/${rec.source.volume_id}`)}">Cloud ESP: ${escHtml(label)}</span>`;
    }).join('');

    const securityFloor = state.esp?.security_floor ?? null;
    const minReleaseSeq = Number(securityFloor?.min_release_seq ?? 0);
    const securityFloorPill = minReleaseSeq > 0
      ? `<span class="stage0-pill" tabindex="0" data-stage0-min-release-seq="${minReleaseSeq}" data-tooltip="Anti-rollback minimum release sequence (min_release_seq)">Security Floor: #${minReleaseSeq}</span>`
      : '';
    const autoFallback = state.esp?.auto_fallback ?? null;
    const autoFallbackHtml = autoFallback
      ? `<div class="stage0-autofallback-banner" role="status" data-stage0-auto-fallback="1">Auto-fallback engaged: <code>${escHtml(autoFallback.from_qualified_id || '')}</code> &rarr; <code>${escHtml(autoFallback.to_qualified_id || '')}</code>${autoFallback.reason ? ` (${escHtml(autoFallback.reason)})` : ''}</div>`
      : '';

    const canSubmitFactoryReset = !busy
      && isFactoryResetConfirmValid(factoryResetConfirmDraft)
      && (!factoryResetIncludeCloud || (factoryResetCloudTenantDraft.trim().length > 0 && factoryResetCloudVolumeDraft.trim().length > 0));
    const factoryResetModalHtml = showFactoryResetModal ? `
      <form class="stage0-factory-reset-modal" role="dialog" aria-modal="true" aria-label="Confirm Factory Reset" data-stage0-factory-reset-dialog="1" data-stage0-factory-reset-modal>
        <div class="stage0-factory-reset-title">Factory Reset <span class="info-tip" tabindex="0" role="img" aria-label="More info" data-tooltip="Cryptographically shreds local /var LUKS2 keyslots and DEK, then creates a blank /var volume. Out-of-/var min_release_seq and key revocations remain preserved.">i</span></div>
        <div class="stage0-factory-reset-desc">
          Erases all local <code>/var</code> data and keys to start fresh. Security rollback limits and key revocations are preserved.
        </div>
        ${cloudSignedIn ? `
          <div class="stage0-factory-reset-cloud-row">
            <label>
              <input type="checkbox" data-stage0-factory-reset-cloud ${factoryResetIncludeCloud ? 'checked' : ''} ${busy ? 'disabled' : ''}>
              Also erase Cloud <code>/var</code> snapshots &amp; revoke encryption keys
            </label>
            ${factoryResetIncludeCloud ? `
              <div class="stage0-factory-reset-cloud-fields">
                <input type="text" placeholder="Cloud tenant (e.g. org-acme)" value="${escHtml(factoryResetCloudTenantDraft)}" spellcheck="false" autocomplete="off" data-stage0-factory-reset-cloud-tenant ${busy ? 'disabled' : ''}>
                <input type="text" placeholder="Cloud /var volume ID" value="${escHtml(factoryResetCloudVolumeDraft)}" spellcheck="false" autocomplete="off" data-stage0-factory-reset-cloud-volume ${busy ? 'disabled' : ''}>
              </div>
            ` : ''}
          </div>
        ` : ''}
        <div class="stage0-factory-reset-confirm-row">
          <label>Type <code>${STAGE0_FACTORY_RESET_CONFIRM}</code> to enable confirmation:</label>
          <input type="text" value="${escHtml(factoryResetConfirmDraft)}" placeholder="${STAGE0_FACTORY_RESET_CONFIRM}" spellcheck="false" autocomplete="off" data-stage0-factory-reset-confirm-input ${busy ? 'disabled' : ''}>
        </div>
        ${factoryResetError ? `<div class="stage0-factory-reset-error" role="alert" data-stage0-factory-reset-error>${escHtml(factoryResetError)}</div>` : ''}
        <div class="stage0-factory-reset-actions">
          <button type="submit" class="stage0-danger-btn" data-stage0-factory-reset-confirm ${canSubmitFactoryReset ? '' : 'disabled'}>Confirm Factory Reset</button>
          <button type="button" data-stage0-factory-reset-cancel ${busy ? 'disabled' : ''}>Cancel</button>
        </div>
      </form>
    ` : '';

    const storageResetModalHtml = pendingStorageReset ? `
      <form class="stage0-factory-reset-modal stage0-storage-reset-modal" role="dialog" aria-modal="true" aria-label="Confirm Storage Reset" data-stage0-storage-reset-dialog="1" data-stage0-storage-reset-kind="${escHtml(pendingStorageReset)}">
        <div class="stage0-factory-reset-title">${pendingStorageReset === 'legacy_root' ? 'Confirm Root Volume Reset' : 'Confirm Boot Profile Reset'}</div>
        <div class="stage0-factory-reset-desc">
          ${pendingStorageReset === 'legacy_root'
            ? 'This permanently erases the incompatible local root volume so a clean system root can be initialized.'
            : 'This permanently clears cached offline boot profile metadata so you can start fresh with verified releases.'}
        </div>
        <div class="stage0-factory-reset-cloud-row">
          <label>
            <input type="checkbox" data-stage0-storage-reset-ack ${storageResetAckChecked ? 'checked' : ''} ${busy ? 'disabled' : ''}>
            I understand this permanently erases the affected local storage.
          </label>
        </div>
        <div class="stage0-factory-reset-actions">
          <button type="submit" class="stage0-danger-btn" data-stage0-storage-reset-confirm ${busy || !storageResetAckChecked ? 'disabled' : ''}>Confirm Reset</button>
          <button type="button" data-stage0-storage-reset-cancel ${busy ? 'disabled' : ''}>Cancel</button>
        </div>
      </form>
    ` : '';

    const bootAttemptsMap = state.esp?.boot_attempts && typeof state.esp.boot_attempts === 'object'
      ? state.esp.boot_attempts
      : {};
    const kernelMetaMap = {
      ...(state.esp?.kernel_meta && typeof state.esp.kernel_meta === 'object' ? state.esp.kernel_meta : {}),
    };
    for (const rec of loadedCloudEsps.values()) {
      if (rec?.kernel_meta && typeof rec.kernel_meta === 'object') {
        Object.assign(kernelMetaMap, rec.kernel_meta);
      }
    }

    const listHtml = entries.map((entry, idx) => {
      const isSel = idx === selectedIdx;
      const qid = entryQualifiedId(entry);
      const isCloud = isCloudEspEntry(entry);
      const isLocalEsp = entry._source === 'esp' && !isCloud;
      const sourceKind = isCloud ? 'cloud' : entry._source === 'cloud-preset' ? 'cloud-preset' : 'local';
      const kernelMeta = kernelMetaMap[qid] ?? kernelMetaMap[entry.id] ?? null;
      const badges = [];
      if (isCloud) {
        const { tenant, volumeId } = parseCloudSourceFromEntry(entry);
        const loc = tenant && volumeId ? ` · ${escHtml(tenant)}/${escHtml(volumeId)}` : '';
        badges.push(`<span class="stage0-badge cloud-esp">Cloud ESP${loc}</span>`);
      } else if (entry._source === 'cloud-preset') {
        badges.push('<span class="stage0-badge cloud">Cloud Preset</span>');
      } else if (isLocalEsp) {
        badges.push('<span class="stage0-badge esp local">Local</span>');
      }
      if (isLocalEsp && (qid === localDefaultQid || entry.id === defaultId)) {
        badges.push('<span class="stage0-badge def">Default</span>');
      }
      if (entry._source === 'one-shot' || (isLocalEsp && (qid === localOneshotQid || entry.id === oneshotId))) {
        badges.push('<span class="stage0-badge oneshot">One-Shot</span>');
      }
      for (const kb of formatKernelMetaBadges(kernelMeta)) {
        if (kb.kind === 'digest') {
          badges.push(`<span class="stage0-badge ${kb.cls}" data-stage0-kernel-sha384="${escHtml(kb.sha384)}" title="Kernel WASM SHA-384: ${escHtml(kb.sha384)}">${escHtml(kb.label)}</span>`);
        } else if (kb.tooltip) {
          badges.push(`<span class="stage0-badge ${kb.cls}" data-stage0-kernel-badge="${escHtml(kb.kind)}" data-tooltip="${escHtml(kb.tooltip)}">${escHtml(kb.label)}</span>`);
        } else {
          badges.push(`<span class="stage0-badge ${kb.cls}" data-stage0-kernel-badge="${escHtml(kb.kind)}">${escHtml(kb.label)}</span>`);
        }
      }
      const attemptRecord = bootAttemptsMap[qid] ?? bootAttemptsMap[entry.id] ?? null;
      for (const b of formatBootAttemptBadge(attemptRecord, securityFloor)) {
        if (b.rollbackBlocked) {
          badges.push(`<span class="stage0-badge ${b.cls}" tabindex="0" data-stage0-rollback-blocked="1" data-tooltip="${escHtml(b.tooltip || 'Below minimum security version (min_release_seq)')}">${escHtml(b.label)}</span>`);
        } else {
          badges.push(`<span class="stage0-badge ${b.cls}" data-stage0-attempt-status="${escHtml(b.status)}" data-stage0-tries-left="${b.triesLeft}">${escHtml(b.label)}</span>`);
        }
      }
      const kernelPathMeta = kernelMeta?.wasm_path
        ? `<span class="stage0-entry-kernel" data-stage0-kernel-wasm-path="${escHtml(kernelMeta.wasm_path)}">${escHtml(kernelMeta.wasm_path)}</span>`
        : '';
      return `
        <button type="button" role="option" aria-selected="${isSel ? 'true' : 'false'}" class="stage0-entry ${isSel ? 'selected' : ''}" data-stage0-entry-idx="${idx}" data-stage0-entry-id="${escHtml(qid)}" data-stage0-entry-bare-id="${escHtml(entry.id)}" data-stage0-entry-source="${escHtml(sourceKind)}" ${bgDisabled ? 'disabled' : ''}>
          <div class="stage0-entry-main">
            <span class="stage0-entry-cursor">${isSel ? '▶' : ''}</span>
            <span class="stage0-entry-title">${escHtml(entry.title || entry.id)}</span>
            <span class="stage0-entry-badges">${badges.join('')}</span>
          </div>
          <div class="stage0-entry-sub">
            <span>${escHtml(qid)}</span>
            ${kernelPathMeta}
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

    const cloudEspToggleLabel = loadedCloudEsps.size > 0
      ? `Cloud Boot (${loadedCloudEsps.size})`
      : 'Cloud Boot…';
    const espVolumeId = state.esp?.esp_volume || 'os-esp-boot-v1';

    rootEl.innerHTML = `
      <div class="stage0-card">
        <header class="stage0-header">
          <div>
            <div class="stage0-eyebrow" tabindex="0" data-tooltip="Boot loader (BLS Type #1) · Local /boot ESP primary" data-tooltip-align="start">OS BOOT LOADER</div>
            <h1>Select Boot Entry</h1>
          </div>
          <div class="stage0-meta">
            <span class="stage0-pill" tabindex="0" data-tooltip="Local /boot ESP volume: ${escHtml(espVolumeId)}">Local ESP${state.esp?.esp_read_only ? ' (ro)' : ''}</span>
            ${securityFloorPill}
            ${loadedCloudEspPills}
            ${cloudContextUser
              ? `<span class="stage0-pill cloud">Cloud: ${escHtml(cloudContextUser)}</span>`
              : `<button type="button" class="stage0-link-btn" data-stage0-load-cloud-presets data-tooltip="Load Cloud boot presets" ${bgDisabled ? 'disabled' : ''}>Cloud Presets</button>
                 <button type="button" class="stage0-link-btn" data-stage0-toggle-signin data-tooltip="Sign in to Cloud for remote boot presets" ${bgDisabled ? 'disabled' : ''}>Sign in…</button>`}
            <button type="button" class="stage0-link-btn stage0-cloud-esp-toggle" data-stage0-toggle-cloud-esp data-tooltip="Load a read-only Cloud /boot volume" aria-expanded="${showCloudEspPanel ? 'true' : 'false'}" ${bgDisabled ? 'disabled' : ''}>${escHtml(cloudEspToggleLabel)}</button>
            <button type="button" class="stage0-theme-btn" data-stage0-theme-toggle aria-label="Switch to ${currentTheme === 'dark' ? 'light' : 'dark'} theme" aria-pressed="${currentTheme === 'dark' ? 'true' : 'false'}" data-tooltip="Switch to ${currentTheme === 'dark' ? 'light' : 'dark'} theme" data-tooltip-align="end" ${bgDisabled ? 'disabled' : ''}>
              ${themeToggleIconSvg(currentTheme)}
              <span>${currentTheme === 'dark' ? 'Light' : 'Dark'}</span>
            </button>
          </div>
        </header>

        ${failureHtml}
        ${autoFallbackHtml}
        ${signInHtml}
        ${cloudEspPanelHtml}
        ${factoryResetModalHtml}
        ${storageResetModalHtml}

        <div class="stage0-list" role="listbox" aria-label="Boot entries">
          ${listHtml || '<div class="stage0-empty">No boot entries found in /boot/loader/entries/.</div>'}
        </div>

        ${cloudFetchError ? `<div class="stage0-note">${escHtml(cloudFetchError)}</div>` : ''}
        ${editorHtml}
        ${statusNote ? `<div class="stage0-status" role="status" data-stage0-status>${escHtml(statusNote)}</div>` : ''}
        ${buildCountdownHtml(active)}

        <footer class="stage0-footer">
          <div class="stage0-actions">
            <button type="button" class="primary" data-stage0-boot-btn data-tooltip="Boot selected entry (Enter)" ${bgDisabled || !active ? 'disabled' : ''}>Boot</button>
            ${state.esp?.loader?.editor !== false ? `<button type="button" data-stage0-edit-btn data-tooltip="Edit kernel options (e)" ${bgDisabled || !active ? 'disabled' : ''}>${editorOpen ? 'Close Editor' : 'Edit Options'}</button>` : ''}
            <button type="button" data-stage0-default-btn ${bgDisabled || !active || activeIsCloudEsp ? 'disabled' : ''} data-tooltip="${activeIsCloudEsp ? 'Local /boot ESP default only accepts local entries' : 'Set as default boot entry (d)'}">Set Default</button>
            ${active?._source === 'cloud-preset' ? `<button type="button" data-stage0-save-btn data-tooltip="Save Cloud preset to /boot (s)" ${bgDisabled ? 'disabled' : ''}>Save to /boot</button>` : ''}
            <button type="button" class="stage0-danger-btn" data-stage0-factory-reset data-tooltip="Erase local /var data and keys" ${bgDisabled ? 'disabled' : ''}>Factory Reset…</button>
          </div>
          <div class="stage0-hints">↑/↓ select · Enter boot · e edit · d default (local only) · s save preset</div>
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
    rootEl.querySelector('[data-stage0-reset-legacy-profile]')?.addEventListener('click', () => {
      const targetKey = storageResetTargetKey('legacy_profile', state?.failure);
      if (!targetKey) return;
      pauseCountdown({ updateDom: false });
      showFactoryResetModal = false;
      pendingStorageReset = 'legacy_profile';
      pendingStorageResetKey = targetKey;
      storageResetAckChecked = false;
      render();
      rootEl.querySelector('[data-stage0-storage-reset-ack]')?.focus();
    });
    rootEl.querySelector('[data-stage0-reset-legacy-root]')?.addEventListener('click', () => {
      const targetKey = storageResetTargetKey('legacy_root', state?.failure);
      if (!targetKey) return;
      pauseCountdown({ updateDom: false });
      showFactoryResetModal = false;
      pendingStorageReset = 'legacy_root';
      pendingStorageResetKey = targetKey;
      storageResetAckChecked = false;
      render();
      rootEl.querySelector('[data-stage0-storage-reset-ack]')?.focus();
    });
    rootEl.querySelector('[data-stage0-storage-reset-ack]')?.addEventListener('change', e => {
      storageResetAckChecked = Boolean(e.target.checked);
      const btn = rootEl?.querySelector('[data-stage0-storage-reset-confirm]');
      if (btn) btn.disabled = busy || !storageResetAckChecked;
    });
    rootEl.querySelector('[data-stage0-storage-reset-cancel]')?.addEventListener('click', () => {
      clearPendingStorageReset();
      render();
    });
    rootEl.querySelector('[data-stage0-storage-reset-dialog]')?.addEventListener('submit', e => {
      e.preventDefault();
      if (busy || !storageResetAckChecked) return;
      const kind = pendingStorageReset;
      const currentKey = storageResetTargetKey(kind, state?.failure);
      if (!currentKey || currentKey !== pendingStorageResetKey) {
        clearPendingStorageReset();
        render();
        return;
      }
      if (kind === 'legacy_profile') void resetLegacyProfile();
      else if (kind === 'legacy_root') void resetLegacyRootVolume();
    });
    rootEl.querySelector('[data-stage0-boot-local]')?.addEventListener('click', () => {
      if (localEntry) void bootSelected(localEntry);
    });
    rootEl.querySelector('[data-stage0-reset-local-default]')?.addEventListener('click', () => {
      if (localEntry) void setDefaultSelected(entryQualifiedId(localEntry));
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
    rootEl.querySelector('[data-stage0-factory-reset]')?.addEventListener('click', () => {
      pauseCountdown({ updateDom: false });
      showFactoryResetModal = !showFactoryResetModal;
      factoryResetConfirmDraft = '';
      factoryResetError = null;
      render();
      if (showFactoryResetModal) {
        rootEl.querySelector('[data-stage0-factory-reset-confirm-input]')?.focus();
      }
    });
    const syncFactoryResetConfirmBtn = () => {
      const btn = rootEl?.querySelector('[data-stage0-factory-reset-confirm]');
      if (!btn) return;
      const ok = !busy
        && isFactoryResetConfirmValid(factoryResetConfirmDraft)
        && (!factoryResetIncludeCloud || (factoryResetCloudTenantDraft.trim().length > 0 && factoryResetCloudVolumeDraft.trim().length > 0));
      btn.disabled = !ok;
    };
    rootEl.querySelector('[data-stage0-factory-reset-confirm-input]')?.addEventListener('input', e => {
      factoryResetConfirmDraft = e.target.value;
      syncFactoryResetConfirmBtn();
    });
    rootEl.querySelector('[data-stage0-factory-reset-cloud]')?.addEventListener('change', e => {
      factoryResetIncludeCloud = Boolean(e.target.checked);
      render();
    });
    rootEl.querySelector('[data-stage0-factory-reset-cloud-tenant]')?.addEventListener('input', e => {
      factoryResetCloudTenantDraft = e.target.value;
      syncFactoryResetConfirmBtn();
    });
    rootEl.querySelector('[data-stage0-factory-reset-cloud-volume]')?.addEventListener('input', e => {
      factoryResetCloudVolumeDraft = e.target.value;
      syncFactoryResetConfirmBtn();
    });
    rootEl.querySelector('[data-stage0-factory-reset-cancel]')?.addEventListener('click', () => {
      showFactoryResetModal = false;
      factoryResetConfirmDraft = '';
      factoryResetError = null;
      render();
    });
    rootEl.querySelector('[data-stage0-factory-reset-modal]')?.addEventListener('submit', e => {
      e.preventDefault();
      if (!isFactoryResetConfirmValid(factoryResetConfirmDraft) || busy) return;
      void (async () => {
        busy = true;
        factoryResetError = null;
        statusNote = 'Running factory reset…';
        render();
        try {
          const payload = {
            confirm: STAGE0_FACTORY_RESET_CONFIRM,
            scope: factoryResetIncludeCloud ? 'local_and_cloud_var' : 'local_var_only',
            includeCloud: factoryResetIncludeCloud,
            ...(factoryResetIncludeCloud
              ? {
                cloud_var: {
                  tenant: factoryResetCloudTenantDraft.trim(),
                  volume_id: factoryResetCloudVolumeDraft.trim(),
                },
                cloudTenant: factoryResetCloudTenantDraft.trim(),
                cloudVolumeId: factoryResetCloudVolumeDraft.trim(),
              }
              : {}),
          };
          const res = await kernelPort().request('stage0_factory_reset', payload);
          if (res?.esp) state.esp = res.esp;
          showFactoryResetModal = false;
          factoryResetConfirmDraft = '';
          const seqMsg = res?.preserved_min_release_seq != null
            ? ` (security floor #${res.preserved_min_release_seq} preserved)`
            : '';
          statusNote = `Factory reset completed${seqMsg}. Select an entry to boot.`;
        } catch (err) {
          factoryResetError = err?.detail || err?.message || String(err);
        } finally {
          busy = false;
          render();
        }
      })();
    });
    rootEl.querySelector('[data-stage0-load-cloud-presets]')?.addEventListener('click', () => {
      pauseCountdown({ updateDom: false });
      void fetchOnlineCloudPresets({ explicit: true });
    });
    rootEl.querySelector('[data-stage0-toggle-cloud-esp]')?.addEventListener('click', () => {
      pauseCountdown({ updateDom: false });
      showCloudEspPanel = !showCloudEspPanel;
      cloudEspError = null;
      render();
      if (showCloudEspPanel) {
        rootEl.querySelector('[data-stage0-cloud-esp-tenant]')?.focus();
      }
    });
    rootEl.querySelector('[data-stage0-cloud-esp-tenant]')?.addEventListener('input', e => {
      cloudEspTenantDraft = e.target.value;
    });
    rootEl.querySelector('[data-stage0-cloud-esp-volume]')?.addEventListener('input', e => {
      cloudEspVolumeDraft = e.target.value;
    });
    rootEl.querySelector('[data-stage0-cloud-esp-root]')?.addEventListener('input', e => {
      cloudEspRootDraft = e.target.value;
    });
    rootEl.querySelector('[data-stage0-cloud-esp-cancel]')?.addEventListener('click', () => {
      showCloudEspPanel = false;
      cloudEspError = null;
      render();
    });
    rootEl.querySelector('[data-stage0-cloud-esp-clear]')?.addEventListener('click', () => {
      void clearCloudEsp();
    });
    rootEl.querySelector('[data-stage0-cloud-esp-form]')?.addEventListener('submit', e => {
      e.preventDefault();
      const tenant = rootEl.querySelector('[data-stage0-cloud-esp-tenant]')?.value ?? '';
      const volumeId = rootEl.querySelector('[data-stage0-cloud-esp-volume]')?.value ?? '';
      const expectedRoot = rootEl.querySelector('[data-stage0-cloud-esp-root]')?.value ?? '';
      void loadCloudEsp(tenant, volumeId, expectedRoot);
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

    if (activeCrypttabPrompt) {
      mountCrypttabModal();
    }
  }

  function showMenu(menuState) {
    state = {
      esp: menuState?.esp ?? null,
      cloudEntries: Array.isArray(menuState?.cloudEntries) ? menuState.cloudEntries : [],
      failure: menuState?.failure ?? null,
      bootEntryOverride: menuState?.bootEntryOverride,
      timeout: menuState?.timeout ?? null,
      forced: Boolean(menuState?.forced),
      cloudSignedIn: menuState?.cloudSignedIn === true,
    };
    if (!state.cloudSignedIn) clearCloudPresets();
    busy = false;
    statusNote = '';
    showFactoryResetModal = false;
    factoryResetConfirmDraft = '';
    factoryResetError = null;
    clearPendingStorageReset();
    showSignIn = state.failure?.kind === 'cloud_auth_required';

    const entries = combinedEntries();
    const targetQid = normalizeTargetQualifiedId(state.failure?.qualified_id)
      || normalizeTargetQualifiedId(state.failure?.entry_id)
      || (state.bootEntryOverride ? entryQualifiedId(state.bootEntryOverride) : null)
      || (state.esp?.selected ? entryQualifiedId(state.esp.selected) : null)
      || normalizeTargetQualifiedId(state.esp?.loader?.default);
    const foundIdx = targetQid ? entries.findIndex(e => entryQualifiedId(e) === targetQid) : 0;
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
    port.on('stage1-crypttab-prompt', handleCrypttabPromptEvent);
    port.on('stage1-crypttab-prompt-closed', handleCrypttabPromptClosedEvent);
    port.on('vault-locked', () => {
      if (activeCrypttabPrompt) {
        activeCrypttabPrompt = null;
        crypttabSubmitting = false;
        unmountCrypttabModal();
      }
      clearCloudPresets();
      if (state) state.cloudSignedIn = false;
      if (rootEl && state) render();
    });
    port.on('cloud-signed-out', () => {
      clearCloudPresets();
      if (state) state.cloudSignedIn = false;
      if (rootEl && state) render();
    });
    // Query current Stage 0 pause state in case the event fired right before we attached.
    void port.request('stage0_status').then(s => {
      if (s?.paused && !rootEl) showMenu(s);
    }).catch(() => {});
  };
  onKernelPort(bindPort);
}
