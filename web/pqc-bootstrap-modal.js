// Shared blocking modals for one-time Root Bootstrap (Codex B2) and
// reliable one-time Recovery Key / SA Private Key handoff (Codex M3 + H1 + Phase 1 #132).
import {
  decodeBase64Url,
  formatRecoveryKeyDisplay,
  pickSpotCheckIndices,
  splitRecoveryKeyGroups,
  verifyRecoveryKeySpotCheck,
} from './pqc-auth-client.js';

const CANONICAL_HEX64_RE = /^[0-9a-fA-F]{64}$/;

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function isCanonicalRecoveryKey256(raw) {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return false;
  if (trimmed.length === 43 && !/\s/.test(trimmed)) {
    try {
      return decodeBase64Url(trimmed).byteLength === 32;
    } catch {
      return false;
    }
  }
  return CANONICAL_HEX64_RE.test(trimmed.replace(/[-\s]+/g, ''));
}

function formatSecretForDisplay(secretText, kind) {
  const raw = String(secretText ?? '');
  if (kind === 'sa-key') return raw;
  if (isCanonicalRecoveryKey256(raw)) {
    return formatRecoveryKeyDisplay(raw);
  }
  return raw;
}

/**
 * Build a 100% self-contained, zero-network printable HTML Emergency Kit document.
 * All dynamic fields are strictly HTML-escaped and CSP disables every network & script surface.
 */
export function buildEmergencyKitHtml({
  title = 'Cloud Account Recovery Key — Emergency Kit',
  username = null,
  userId = null,
  keyVersion = null,
  timestamp = new Date().toISOString(),
  secretText = '',
} = {}) {
  const displayKey = formatSecretForDisplay(secretText, 'recovery-key');
  const groups = splitRecoveryKeyGroups(displayKey);
  const groupCells = groups
    .map((g, i) => `<div class="grp"><span class="idx">#${i + 1}</span><code>${escapeHtml(g)}</code></div>`)
    .join('');
  const metaRows = [
    username ? ['Username', String(username)] : null,
    userId ? ['User ID', String(userId)] : null,
    keyVersion != null && keyVersion !== '' ? ['Key version', `v${keyVersion}`] : null,
    ['Generated (UTC)', String(timestamp)],
  ].filter(Boolean);
  const metaHtml = metaRows
    .map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td><code>${escapeHtml(v)}</code></td></tr>`)
    .join('');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; font-src 'none'; form-action 'none'; base-uri 'none';">
<title>${escapeHtml(title)}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, sans-serif; color: #111827; background: #ffffff; margin: 28px auto; max-width: 720px; padding: 0 20px; line-height: 1.45; }
  .kit { border: 2px solid #111827; border-radius: 10px; padding: 24px 26px; }
  h1 { margin: 0 0 6px; font-size: 20px; }
  .warn { margin: 0 0 18px; padding: 10px 12px; border: 1px solid #b45309; background: #fffbeb; color: #78350f; border-radius: 6px; font-size: 13px; }
  table { width: 100%; border-collapse: collapse; margin: 0 0 18px; font-size: 13px; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #e5e7eb; }
  th { width: 160px; color: #374151; font-weight: 600; }
  .full-key { margin: 0 0 16px; padding: 14px; border: 1px solid #111827; border-radius: 6px; background: #f9fafb; font: 700 14px/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; word-break: break-all; letter-spacing: 0.04em; }
  .grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px; margin: 0 0 18px; }
  .grp { border: 1px solid #d1d5db; border-radius: 6px; padding: 8px 10px; background: #ffffff; }
  .grp .idx { display: block; font-size: 11px; color: #6b7280; margin-bottom: 2px; }
  .grp code { font: 700 13px/1.2 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .foot { font-size: 11.5px; color: #4b5563; border-top: 1px solid #e5e7eb; padding-top: 10px; }
  @media print { .no-print { display: none; } body { margin: 0; max-width: none; } }
</style>
</head>
<body>
<main class="kit">
  <h1>${escapeHtml(title)}</h1>
  <p class="warn"><strong>Store offline in a safe place.</strong> This 256-bit post-quantum recovery key is shown only once and is never transmitted to or stored by the server. Anyone with this key can recover your account passphrase.</p>
  <table><tbody>${metaHtml}</tbody></table>
  <div class="full-key">${escapeHtml(displayKey)}</div>
  ${groupCells ? `<div class="grid">${groupCells}</div>` : ''}
  <p class="foot">Generated 100% locally in your browser (zero network requests). <span class="no-print">Use Ctrl+P / Cmd+P if the print dialog did not open automatically, then close this tab.</span></p>
</main>
</body>
</html>`;
}

// Active one-time secret dialogs & download object URLs tracked so account switches,
// lock, logout, and poweroff IMMEDIATELY close/clear every displayed secret (Codex H1).
const activeSecretDialogs = new Set();

export function dismissOneTimeSecretDialogs({ kinds = null } = {}) {
  const allowed = Array.isArray(kinds) && kinds.length > 0 ? new Set(kinds) : null;
  for (const entry of [...activeSecretDialogs]) {
    if (allowed && !allowed.has(entry.kind)) continue;
    try { entry.forceClose(); } catch {}
  }
  if (typeof document !== 'undefined') {
    for (const el of document.querySelectorAll('[data-pqc-secret-modal]')) {
      const k = el.dataset?.pqcSecretModal || '';
      if (allowed && !allowed.has(k)) continue;
      for (const pre of el.querySelectorAll('[data-pqc-secret-value]')) {
        pre.textContent = '';
      }
      for (const grp of el.querySelectorAll('[data-pqc-secret-groups]')) {
        grp.textContent = '';
      }
      for (const inp of el.querySelectorAll('[data-pqc-spotcheck-input]')) {
        inp.value = '';
      }
      try { el.close?.(); } catch {}
      el.remove();
    }
  }
}

/**
 * Prompt the user in a blocking modal dialog to enter BOTH the one-time deployment
 * Bootstrap Secret AND an independent New Root Passphrase (must differ from the bootstrap secret).
 * Resolves with `{ bootstrapSecret, rootPassword }` or rejects on cancel.
 */
export function promptRootBootstrapCredentials({
  initialBootstrapSecret = '',
  heading = 'Set Up Root Account',
  subtitle = 'Enter your one-time deployment bootstrap secret and choose an independent root passphrase.',
  badgeLabel = 'PQC',
  badgeTooltip = 'Post-quantum authentication and vault keys (ML-KEM-1024 + ML-DSA-87 + Argon2id + AES-256-GCM)',
} = {}) {
  if (typeof document === 'undefined' || !document.body) {
    return Promise.reject(new Error('Root bootstrap requires both a deployment bootstrap secret and an independent new root passphrase.'));
  }
  document.querySelector('[data-pqc-bootstrap-modal]')?.remove();

  return new Promise((resolve, reject) => {
    const dialog = document.createElement('dialog');
    dialog.className = 'pqc-modal';
    dialog.dataset.pqcBootstrapModal = '1';
    dialog.setAttribute('aria-label', heading);

    const headRow = document.createElement('div');
    headRow.className = 'pqc-modal-head';

    const titleEl = document.createElement('h3');
    titleEl.className = 'pqc-modal-title';
    titleEl.textContent = heading;
    headRow.append(titleEl);

    if (badgeLabel) {
      const badge = document.createElement('span');
      badge.className = 'pqc-badge';
      badge.setAttribute('tabindex', '0');
      if (badgeTooltip) badge.setAttribute('data-tooltip', badgeTooltip);
      badge.textContent = badgeLabel;
      headRow.append(badge);
    }

    const descEl = document.createElement('p');
    descEl.className = 'pqc-modal-subtitle';
    descEl.textContent = subtitle;
    const infoTip = document.createElement('span');
    infoTip.className = 'info-tip';
    infoTip.setAttribute('tabindex', '0');
    infoTip.setAttribute('role', 'img');
    infoTip.setAttribute('aria-label', 'More info');
    infoTip.setAttribute(
      'data-tooltip',
      'The deployment bootstrap secret authorizes first-time setup only and is permanently disabled afterwards.',
    );
    infoTip.textContent = 'i';
    descEl.append(infoTip);

    const form = document.createElement('form');
    form.className = 'pqc-modal-form';

    const makeField = (labelText, name, attr, autocomplete, value = '') => {
      const wrap = document.createElement('label');
      wrap.className = 'pqc-modal-field';
      const span = document.createElement('span');
      span.textContent = labelText;
      const input = document.createElement('input');
      input.className = 'pqc-modal-input';
      input.type = 'password';
      input.name = name;
      input.required = true;
      input.autocomplete = autocomplete;
      input.value = value;
      input.setAttribute(attr, '1');
      wrap.append(span, input);
      return { wrap, input };
    };

    const bsField = makeField(
      'One-Time Deployment Bootstrap Secret',
      'bootstrap_secret',
      'data-pqc-bootstrap-secret',
      'off',
      initialBootstrapSecret || '',
    );
    const rpField = makeField(
      'New Root Passphrase (must differ from bootstrap secret)',
      'root_password',
      'data-pqc-bootstrap-root-pass',
      'new-password',
    );
    const confirmField = makeField(
      'Confirm New Root Passphrase',
      'root_password_confirm',
      'data-pqc-bootstrap-root-pass-confirm',
      'new-password',
    );

    const errEl = document.createElement('div');
    errEl.className = 'pqc-modal-error';
    errEl.setAttribute('role', 'alert');
    errEl.dataset.pqcBootstrapError = '1';

    const actions = document.createElement('div');
    actions.className = 'pqc-modal-actions';

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'pqc-modal-btn';
    cancelBtn.dataset.pqcBootstrapCancel = '1';
    cancelBtn.textContent = 'Cancel';

    const submitBtn = document.createElement('button');
    submitBtn.type = 'submit';
    submitBtn.className = 'pqc-modal-btn pqc-modal-btn-primary';
    submitBtn.dataset.pqcBootstrapSubmit = '1';
    submitBtn.textContent = 'Set Up Root Account';

    let settled = false;
    const cleanup = () => {
      bsField.input.value = '';
      rpField.input.value = '';
      confirmField.input.value = '';
      dialog.remove();
    };
    const cancel = () => {
      if (settled) return;
      settled = true;
      cleanup();
      const err = new Error('Root bootstrap canceled by user.');
      err.name = 'AbortError';
      reject(err);
    };

    cancelBtn.onclick = cancel;
    dialog.addEventListener('cancel', ev => {
      ev.preventDefault();
      cancel();
    });

    form.addEventListener('submit', ev => {
      ev.preventDefault();
      const bootstrapSecret = bsField.input.value;
      const rootPassword = rpField.input.value;
      const confirm = confirmField.input.value;
      if (!bootstrapSecret) {
        errEl.textContent = 'Enter the one-time Deployment Bootstrap Secret.';
        bsField.input.focus();
        return;
      }
      if (!rootPassword) {
        errEl.textContent = 'Enter a new independent Root Passphrase.';
        rpField.input.focus();
        return;
      }
      if (rootPassword !== confirm) {
        errEl.textContent = 'Root passphrase confirmation does not match.';
        confirmField.input.focus();
        return;
      }
      if (rootPassword === bootstrapSecret) {
        errEl.textContent = 'New root passphrase MUST differ from the deployment bootstrap secret.';
        rpField.input.focus();
        return;
      }
      settled = true;
      cleanup();
      resolve({ bootstrapSecret, rootPassword });
    });

    actions.append(cancelBtn, submitBtn);
    form.append(bsField.wrap, rpField.wrap, confirmField.wrap, errEl, actions);
    dialog.append(headRow, descEl, form);
    document.body.appendChild(dialog);
    if (typeof dialog.showModal === 'function') {
      try { dialog.showModal(); } catch { dialog.show(); }
    } else {
      dialog.show();
    }
    (initialBootstrapSecret ? rpField.input : bsField.input).focus();
  });
}

/**
 * Present a one-time secret (Root Recovery Key, Vault Recovery Key, or SA Private Key) in a
 * modal dialog.
 * - When `requireAck === true` (without `requireSpotCheck`), returns a Promise that resolves
 *   ONLY after the user explicitly checks the acknowledgement box and clicks Continue.
 * - When `requireSpotCheck === true`, additionally requires clicking Copy or Download AND
 *   accurately re-entering `spotCheckCount` (default 2) distinct randomly selected groups from
 *   the recovery key using normalized constant-time comparison before resolving.
 */
export function showOneTimeSecretDialog({
  kind,
  title,
  subtitle,
  secretText,
  filename,
  badgeLabel = null,
  badgeTooltip = null,
  requireAck = false,
  requireSpotCheck = false,
  spotCheckCount = 2,
  spotCheckIndices = null,
  username = null,
  userId = null,
  keyVersion = null,
  allowPrint = null,
  cryptoApi = undefined,
  ackLabel = 'I have saved this one-time recovery key offline and understand it will not be shown again.',
  confirmLabel = null,
}) {
  if (typeof document === 'undefined' || !document.body) {
    return Promise.resolve();
  }
  dismissOneTimeSecretDialogs();

  const blocking = Boolean(requireAck || requireSpotCheck);
  const formattedInitial = formatSecretForDisplay(secretText, kind);
  const showPrint = allowPrint !== null ? Boolean(allowPrint) : (kind !== 'sa-key');

  let chosenIndices = [];
  let initialGroups = [];
  if (requireSpotCheck) {
    initialGroups = splitRecoveryKeyGroups(formattedInitial);
    const count = Number.isInteger(spotCheckCount) && spotCheckCount >= 1 ? spotCheckCount : 2;
    if (initialGroups.length < count) {
      return Promise.reject(
        new Error(`Recovery key spot-check requires at least ${count} groups (got ${initialGroups.length}).`),
      );
    }
    if (Array.isArray(spotCheckIndices) && spotCheckIndices.length === count) {
      const unique = new Set(spotCheckIndices);
      const valid = unique.size === count
        && spotCheckIndices.every(i => Number.isInteger(i) && i >= 0 && i < initialGroups.length);
      if (!valid) {
        return Promise.reject(new RangeError('spotCheckIndices must contain distinct valid group indices.'));
      }
      chosenIndices = [...spotCheckIndices].sort((a, b) => a - b);
    } else {
      chosenIndices = pickSpotCheckIndices(initialGroups.length, count, cryptoApi);
    }
  }

  return new Promise((resolve, reject) => {
    let secretValue = formattedInitial;
    const activeBlobUrls = new Map();
    const trackedPrintWindows = new Set();
    const revokeBlob = url => {
      if (!url) return;
      const timer = activeBlobUrls.get(url);
      if (timer != null) clearTimeout(timer);
      activeBlobUrls.delete(url);
      try { URL.revokeObjectURL(url); } catch {}
    };
    const revokeAllBlobs = () => {
      for (const [url, timer] of activeBlobUrls) {
        if (timer != null) clearTimeout(timer);
        try { URL.revokeObjectURL(url); } catch {}
      }
      activeBlobUrls.clear();
    };
    const closePrintWindows = () => {
      for (const win of [...trackedPrintWindows]) {
        trackedPrintWindows.delete(win);
        try { win.close?.(); } catch {}
      }
    };

    const overlay = document.createElement('dialog');
    overlay.className = blocking ? 'pqc-modal pqc-modal-secret' : 'pqc-modal pqc-modal-secret pqc-modal-toast';
    overlay.dataset.pqcSecretModal = kind;
    overlay.setAttribute('data-pqc-secret-modal', String(kind ?? ''));
    overlay.setAttribute('aria-label', title);

    const headRow = document.createElement('div');
    headRow.className = 'pqc-modal-head';

    const heading = document.createElement('h3');
    heading.className = 'pqc-modal-title';
    heading.textContent = title;
    headRow.append(heading);

    const resolvedBadgeLabel = badgeLabel ?? (
      kind === 'publisher-key' ? 'Dual-Signed' : 'PQC'
    );
    const resolvedBadgeTooltip = badgeTooltip ?? (
      kind === 'publisher-key'
        ? 'ML-DSA-87 + SLH-DSA-SHA2-256s 128-byte seed bundle'
        : kind === 'sa-key'
          ? 'ML-DSA-87 + ML-KEM-1024 generated locally; only public keys uploaded'
          : 'Encrypted on this device · ML-KEM-1024 + ML-DSA-87 + AES-256-GCM'
    );
    if (resolvedBadgeLabel) {
      const badge = document.createElement('span');
      badge.className = 'pqc-badge';
      badge.setAttribute('tabindex', '0');
      if (resolvedBadgeTooltip) badge.setAttribute('data-tooltip', resolvedBadgeTooltip);
      badge.textContent = resolvedBadgeLabel;
      headRow.append(badge);
    }

    const desc = document.createElement('p');
    desc.className = 'pqc-modal-subtitle';
    desc.textContent = subtitle;

    const pre = document.createElement('pre');
    pre.className = 'pqc-secret-pre';
    pre.dataset.pqcSecretValue = '1';
    pre.setAttribute('data-pqc-secret-value', '1');
    pre.textContent = secretValue;

    let groupsGrid = null;
    if (requireSpotCheck && initialGroups.length > 0) {
      groupsGrid = document.createElement('div');
      groupsGrid.className = 'pqc-secret-groups';
      groupsGrid.dataset.pqcSecretGroups = '1';
      groupsGrid.setAttribute('data-pqc-secret-groups', '1');
      for (let i = 0; i < initialGroups.length; i++) {
        const cell = document.createElement('div');
        cell.className = 'pqc-secret-group';
        cell.textContent = `#${i + 1}: ${initialGroups[i]}`;
        groupsGrid.append(cell);
      }
    }

    let hasSavedSecret = false;
    let savedMethod = null;
    let spotCheckBox = null;
    let spotCheckSavedHint = null;
    let spotCheckErr = null;
    let manualCopyWrap = null;
    let manualCopyMsg = null;
    let manualCopyConfirmBtn = null;
    const spotCheckFields = [];

    const createManualCopyFallback = () => {
      manualCopyWrap = document.createElement('div');
      manualCopyWrap.className = 'pqc-manual-copy-box';
      manualCopyWrap.dataset.pqcManualCopyBox = '1';
      manualCopyWrap.setAttribute('data-pqc-manual-copy-box', '1');
      manualCopyWrap.hidden = true;

      manualCopyMsg = document.createElement('div');
      manualCopyMsg.className = 'pqc-manual-copy-msg';
      manualCopyMsg.setAttribute('role', 'status');
      manualCopyMsg.dataset.pqcManualCopyMsg = '1';

      manualCopyConfirmBtn = document.createElement('button');
      manualCopyConfirmBtn.type = 'button';
      manualCopyConfirmBtn.className = 'pqc-modal-btn';
      manualCopyConfirmBtn.dataset.pqcManualCopyConfirm = '1';
      manualCopyConfirmBtn.setAttribute('data-pqc-manual-copy-confirm', '1');
      manualCopyConfirmBtn.textContent = 'I copied this key manually';
      manualCopyConfirmBtn.onclick = () => {
        if (settled || !secretValue) return;
        manualCopyWrap.hidden = true;
        copyBtn.textContent = 'Copied manually';
        if (spotCheckErr && spotCheckErr.textContent === manualCopyMsg?.textContent) {
          spotCheckErr.textContent = '';
        }
        markSecretSaved('manual');
      };

      manualCopyWrap.append(manualCopyMsg, manualCopyConfirmBtn);
    };
    createManualCopyFallback();

    if (requireSpotCheck) {
      spotCheckBox = document.createElement('div');
      spotCheckBox.className = 'pqc-spotcheck-box';
      spotCheckBox.dataset.pqcSpotcheckBox = '1';
      spotCheckBox.setAttribute('data-pqc-spotcheck-box', '1');

      spotCheckSavedHint = document.createElement('div');
      spotCheckSavedHint.className = 'pqc-spotcheck-hint';
      spotCheckSavedHint.dataset.pqcSpotcheckSavedHint = '1';
      spotCheckSavedHint.dataset.state = 'pending';
      spotCheckSavedHint.textContent = 'Step 1: Click Copy or Download to save your recovery key offline.';

      const step2Title = document.createElement('div');
      step2Title.className = 'pqc-spotcheck-title';
      step2Title.textContent = `Step 2: Confirm you saved it by re-entering Group #${chosenIndices.map(i => i + 1).join(' and Group #')} below:`;

      const inputsRow = document.createElement('div');
      inputsRow.className = 'pqc-spotcheck-row';

      chosenIndices.forEach((groupIdx, slot) => {
        const lbl = document.createElement('label');
        lbl.className = 'pqc-spotcheck-field';
        const span = document.createElement('span');
        span.textContent = `Group #${groupIdx + 1}`;
        const input = document.createElement('input');
        input.className = 'pqc-spotcheck-input';
        input.type = 'text';
        input.value = '';
        input.autocomplete = 'off';
        input.spellcheck = false;
        input.placeholder = `Enter group #${groupIdx + 1}`;
        input.dataset.pqcSpotcheckInput = String(slot);
        input.dataset.pqcSpotcheckIdx = String(groupIdx);
        input.setAttribute('data-pqc-spotcheck-input', String(slot));
        input.setAttribute('data-pqc-spotcheck-idx', String(groupIdx));
        input.setAttribute('autocapitalize', 'characters');
        input.setAttribute('aria-label', `Recovery key group ${groupIdx + 1}`);
        lbl.append(span, input);
        inputsRow.append(lbl);
        spotCheckFields.push({ slot, index: groupIdx, input, expectedLen: initialGroups[groupIdx].length });
      });

      spotCheckErr = document.createElement('div');
      spotCheckErr.className = 'pqc-modal-error';
      spotCheckErr.setAttribute('role', 'alert');
      spotCheckErr.dataset.pqcSpotcheckError = '1';
      spotCheckErr.setAttribute('data-pqc-spotcheck-error', '1');

      spotCheckBox.append(spotCheckSavedHint, step2Title, inputsRow, spotCheckErr);
    }

    let ackCheckbox = null;
    let ackWrap = null;
    if (requireAck) {
      ackWrap = document.createElement('label');
      ackWrap.className = 'pqc-secret-ack';
      ackCheckbox = document.createElement('input');
      ackCheckbox.type = 'checkbox';
      ackCheckbox.dataset.pqcSecretAck = '1';
      const ackSpan = document.createElement('span');
      ackSpan.textContent = ackLabel;
      ackWrap.append(ackCheckbox, ackSpan);
    }

    const bar = document.createElement('div');
    bar.className = 'pqc-modal-actions';

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'pqc-modal-btn pqc-modal-btn-primary';
    closeBtn.dataset.pqcSecretClose = '1';
    closeBtn.textContent = confirmLabel || (
      requireSpotCheck
        ? 'Verify & Continue'
        : (requireAck ? 'I Saved This — Continue' : 'I Saved This — Dismiss')
    );
    closeBtn.disabled = blocking;

    const buildSpotChecks = () => spotCheckFields.map(f => ({
      index: f.index,
      value: String(f.input.value ?? ''),
    }));

    const updateContinueEnabled = ({ showLiveMismatch = false } = {}) => {
      if (!blocking) {
        closeBtn.disabled = false;
        return;
      }
      const ackOk = !requireAck || Boolean(ackCheckbox?.checked);
      if (!requireSpotCheck) {
        closeBtn.disabled = !ackOk;
        return;
      }
      const allNonEmpty = spotCheckFields.every(f => String(f.input.value ?? '').replace(/[-\s]+/g, '').length > 0);
      if (spotCheckSavedHint) {
        if (hasSavedSecret) {
          spotCheckSavedHint.textContent = savedMethod === 'downloaded'
            ? 'Step 1 complete: recovery key downloaded.'
            : savedMethod === 'manual'
              ? 'Step 1 complete: manual copy confirmed.'
              : 'Step 1 complete: recovery key copied to clipboard.';
          spotCheckSavedHint.dataset.state = 'done';
        } else {
          spotCheckSavedHint.textContent = 'Step 1: Click Copy or Download to save your recovery key offline.';
          spotCheckSavedHint.dataset.state = 'pending';
        }
      }
      if (showLiveMismatch && spotCheckErr) {
        const allFullLen = spotCheckFields.every(
          f => String(f.input.value ?? '').replace(/[-\s]+/g, '').length >= f.expectedLen,
        );
        if (allFullLen && !verifyRecoveryKeySpotCheck(secretValue, buildSpotChecks())) {
          spotCheckErr.textContent = `Recovery key group mismatch. Re-check Group #${chosenIndices.map(i => i + 1).join(' and Group #')} from your saved key.`;
        } else {
          spotCheckErr.textContent = '';
        }
      }
      closeBtn.disabled = !(ackOk && hasSavedSecret && allNonEmpty);
    };

    const markSecretSaved = (method = 'copied') => {
      hasSavedSecret = true;
      savedMethod = method;
      updateContinueEnabled();
    };

    const selectSecretText = () => {
      try {
        if (typeof document.createRange === 'function' && typeof window !== 'undefined' && typeof window.getSelection === 'function') {
          const range = document.createRange();
          range.selectNodeContents(pre);
          const sel = window.getSelection();
          sel?.removeAllRanges?.();
          sel?.addRange?.(range);
        }
      } catch { /* best-effort selection */ }
    };

    const showManualCopyFallback = reason => {
      selectSecretText();
      copyBtn.textContent = 'Select Key';
      if (manualCopyMsg) {
        manualCopyMsg.textContent = reason;
      }
      if (manualCopyWrap) {
        manualCopyWrap.hidden = false;
      }
      if (spotCheckErr && !hasSavedSecret) {
        spotCheckErr.textContent = reason;
      }
    };

    for (const f of spotCheckFields) {
      f.input.addEventListener('input', () => {
        updateContinueEnabled({ showLiveMismatch: true });
      });
    }

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'pqc-modal-btn';
    copyBtn.dataset.pqcSecretCopy = '1';
    copyBtn.textContent = 'Copy';
    copyBtn.onclick = () => {
      if (!secretValue || settled) return;
      const clip = typeof navigator !== 'undefined' ? navigator.clipboard : null;
      if (clip && typeof clip.writeText === 'function') {
        copyBtn.textContent = 'Copying…';
        void Promise.resolve()
          .then(() => clip.writeText(secretValue))
          .then(() => {
            if (settled || !secretValue) return;
            copyBtn.textContent = 'Copied';
            if (manualCopyWrap) manualCopyWrap.hidden = true;
            if (spotCheckErr && spotCheckErr.textContent === manualCopyMsg?.textContent) {
              spotCheckErr.textContent = '';
            }
            markSecretSaved('copied');
          })
          .catch(() => {
            if (settled) return;
            showManualCopyFallback(
              'Clipboard copy failed or was blocked. Select the key above and press Ctrl/Cmd+C, or click Download.',
            );
          });
      } else {
        showManualCopyFallback(
          'Automatic clipboard copy is unavailable here. Select the key above and press Ctrl/Cmd+C, or click Download.',
        );
      }
    };

    const dlBtn = document.createElement('button');
    dlBtn.type = 'button';
    dlBtn.className = 'pqc-modal-btn';
    dlBtn.dataset.pqcSecretDownload = '1';
    dlBtn.textContent = 'Download';
    dlBtn.onclick = () => {
      if (!secretValue || settled) return;
      let url = null;
      try {
        const blob = new Blob([secretValue + '\n'], { type: filename.endsWith('.json') ? 'application/json' : 'text/plain' });
        url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        a.click();
        const t = setTimeout(() => {
          activeBlobUrls.delete(url);
          try { URL.revokeObjectURL(url); } catch {}
        }, 1000);
        activeBlobUrls.set(url, t);
        dlBtn.textContent = 'Downloaded';
        if (manualCopyWrap) manualCopyWrap.hidden = true;
        if (spotCheckErr && spotCheckErr.textContent === manualCopyMsg?.textContent) {
          spotCheckErr.textContent = '';
        }
        markSecretSaved('downloaded');
      } catch {
        if (url) revokeBlob(url);
        dlBtn.textContent = 'Download failed';
        showManualCopyFallback(
          'File download could not start. Select the key above and press Ctrl/Cmd+C to copy it manually.',
        );
      }
    };

    let printBtn = null;
    if (showPrint) {
      printBtn = document.createElement('button');
      printBtn.type = 'button';
      printBtn.className = 'pqc-modal-btn';
      printBtn.dataset.pqcSecretPrint = '1';
      printBtn.textContent = 'Print Emergency Kit';
      printBtn.onclick = () => {
        if (!secretValue) return;
        const html = buildEmergencyKitHtml({
          title: title || 'Cloud Account Recovery Key — Emergency Kit',
          username,
          userId,
          keyVersion,
          timestamp: new Date().toISOString(),
          secretText: secretValue,
        });
        const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const timer = setTimeout(() => revokeBlob(url), 30000);
        activeBlobUrls.set(url, timer);
        const openFn = typeof globalThis.open === 'function' ? globalThis.open.bind(globalThis) : null;
        const printWin = openFn ? openFn(url, '_blank') : null;
        if (!printWin) {
          revokeBlob(url);
          printBtn.textContent = 'Popup blocked — use Download';
          return;
        }
        try { printWin.opener = null; } catch {}
        trackedPrintWindows.add(printWin);
        const cleanupWin = () => {
          revokeBlob(url);
          trackedPrintWindows.delete(printWin);
          try { printWin.close?.(); } catch {}
        };
        try {
          printWin.addEventListener?.('load', () => {
            try { printWin.focus?.(); printWin.print?.(); } catch {}
          }, { once: true });
          printWin.addEventListener?.('afterprint', cleanupWin, { once: true });
          printWin.addEventListener?.('beforeunload', () => {
            revokeBlob(url);
            trackedPrintWindows.delete(printWin);
          }, { once: true });
        } catch { /* best-effort print trigger */ }
      };
    }

    if (ackCheckbox) {
      ackCheckbox.addEventListener('change', () => {
        updateContinueEnabled();
      });
    }

    let settled = false;
    let dialogEntry = null;
    const teardownDom = () => {
      if (dialogEntry) activeSecretDialogs.delete(dialogEntry);
      secretValue = '';
      initialGroups = [];
      closePrintWindows();
      revokeAllBlobs();
      pre.textContent = '';
      if (groupsGrid) {
        groupsGrid.textContent = '';
        for (const child of groupsGrid.children || []) {
          child.textContent = '';
        }
      }
      for (const f of spotCheckFields) {
        f.input.value = '';
      }
      if (spotCheckErr) spotCheckErr.textContent = '';
      try { overlay.close?.(); } catch {}
      overlay.remove();
    };
    const finish = () => {
      if (settled) return;
      if (requireAck && !ackCheckbox?.checked) {
        if (spotCheckErr) spotCheckErr.textContent = 'Check the acknowledgement box before continuing.';
        return;
      }
      if (requireSpotCheck) {
        if (!hasSavedSecret) {
          if (spotCheckErr) spotCheckErr.textContent = 'Click Copy or Download first to save your recovery key offline.';
          return;
        }
        const checks = buildSpotChecks();
        if (!verifyRecoveryKeySpotCheck(secretValue, checks)) {
          if (spotCheckErr) {
            spotCheckErr.textContent = `Recovery key group mismatch. Re-enter the exact characters for Group #${chosenIndices.map(i => i + 1).join(' and Group #')}.`;
          }
          spotCheckFields[0]?.input?.focus?.();
          return;
        }
      }
      settled = true;
      const verifiedIndices = requireSpotCheck ? [...chosenIndices] : null;
      teardownDom();
      resolve(requireSpotCheck ? { verified: true, indices: verifiedIndices } : undefined);
    };
    const forceClose = () => {
      if (!settled) {
        settled = true;
        teardownDom();
        if (blocking) {
          // Codex M3: NEVER resolve a mandatory recovery-key acknowledgement promise on forced
          // close/dismissal — reject so callers cannot proceed without explicit user acknowledgement!
          const err = new Error('One-time secret dialog closed before explicit user acknowledgement.');
          err.name = 'AbortError';
          err.code = 'SECRET_ACK_ABORTED';
          reject(err);
        } else {
          resolve();
        }
      } else {
        teardownDom();
      }
    };
    dialogEntry = { kind, forceClose };
    activeSecretDialogs.add(dialogEntry);
    closeBtn.onclick = finish;
    overlay.addEventListener('click', ev => {
      if (blocking && ev?.target === overlay) {
        ev.preventDefault?.();
        ev.stopPropagation?.();
      }
    });
    overlay.addEventListener('cancel', ev => {
      if (blocking) {
        ev.preventDefault();
      } else {
        finish();
      }
    });
    overlay.addEventListener('close', () => {
      if (settled) return;
      if (blocking) {
        // Codex M3: If `<dialog>` is closed via double-Escape or programmatic `close()` before the
        // user completes acknowledgement/spot-check and clicks Continue, re-open modal (or reject if detached)!
        if (!overlay.isConnected) {
          settled = true;
          teardownDom();
          const err = new Error('One-time secret dialog closed before explicit user acknowledgement.');
          err.name = 'AbortError';
          err.code = 'SECRET_ACK_ABORTED';
          reject(err);
          return;
        }
        try {
          if (typeof overlay.showModal === 'function') overlay.showModal();
          else overlay.show();
        } catch {
          settled = true;
          teardownDom();
          const err = new Error('One-time secret dialog closed before explicit user acknowledgement.');
          err.name = 'AbortError';
          err.code = 'SECRET_ACK_ABORTED';
          reject(err);
        }
      } else {
        finish();
      }
    });

    if (printBtn) bar.append(copyBtn, dlBtn, printBtn, closeBtn);
    else bar.append(copyBtn, dlBtn, closeBtn);
    overlay.append(headRow, desc, pre);
    if (manualCopyWrap) overlay.append(manualCopyWrap);
    if (groupsGrid) overlay.append(groupsGrid);
    if (spotCheckBox) overlay.append(spotCheckBox);
    if (ackWrap) overlay.append(ackWrap);
    overlay.append(bar);
    document.body.appendChild(overlay);
    if (blocking && typeof overlay.showModal === 'function') {
      try { overlay.showModal(); } catch { overlay.show(); }
    } else {
      overlay.show();
    }
    if (!blocking) resolve();
  });
}
