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
  <p class="warn"><strong>Store offline in a safe place.</strong> This 256-bit CNSA 2.0 recovery key is shown only once and is never transmitted to or stored by the server. Anyone with this key can recover your account passphrase.</p>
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
  heading = 'Bootstrap Root Account (CNSA 2.0)',
  subtitle = 'First-time deployment bootstrap requires the one-time Deployment Bootstrap Secret (to authorize enrollment) AND a separate New Root Passphrase (used to derive root PQC authentication and vault keys). The bootstrap secret will never work as a root password afterwards.',
} = {}) {
  if (typeof document === 'undefined' || !document.body) {
    return Promise.reject(new Error('Root bootstrap requires both a deployment bootstrap secret and an independent new root passphrase.'));
  }
  document.querySelector('[data-pqc-bootstrap-modal]')?.remove();

  return new Promise((resolve, reject) => {
    const dialog = document.createElement('dialog');
    dialog.dataset.pqcBootstrapModal = '1';
    dialog.setAttribute('aria-label', heading);
    dialog.style.cssText = 'position:fixed;inset:0;margin:auto;z-index:2147483100;max-width:520px;width:calc(100vw - 40px);padding:18px 20px;border:1px solid #444;border-radius:10px;background:#181a1f;color:#f3f4f6;box-shadow:0 20px 50px rgba(0,0,0,0.6);font-family:system-ui,sans-serif;';

    const titleEl = document.createElement('h3');
    titleEl.textContent = heading;
    titleEl.style.cssText = 'margin:0 0 6px;font-size:16px;';

    const descEl = document.createElement('p');
    descEl.textContent = subtitle;
    descEl.style.cssText = 'margin:0 0 12px;font-size:12px;line-height:1.45;color:#b8c0cc;';

    const form = document.createElement('form');
    form.style.cssText = 'display:flex;flex-direction:column;gap:10px;';

    const makeField = (labelText, name, attr, autocomplete, value = '') => {
      const wrap = document.createElement('label');
      wrap.style.cssText = 'display:flex;flex-direction:column;gap:4px;font-size:12px;color:#d1d5db;';
      const span = document.createElement('span');
      span.textContent = labelText;
      const input = document.createElement('input');
      input.type = 'password';
      input.name = name;
      input.required = true;
      input.autocomplete = autocomplete;
      input.value = value;
      input.setAttribute(attr, '1');
      input.style.cssText = 'padding:8px 10px;border-radius:6px;border:1px solid #3f4451;background:#0e1014;color:#f3f4f6;font-size:13px;';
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
    errEl.setAttribute('role', 'alert');
    errEl.dataset.pqcBootstrapError = '1';
    errEl.style.cssText = 'min-height:16px;font-size:12px;color:#f87171;';

    const actions = document.createElement('div');
    actions.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;margin-top:4px;';

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.dataset.pqcBootstrapCancel = '1';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.style.cssText = 'padding:7px 14px;border-radius:6px;border:1px solid #4b5563;background:#262932;color:#e5e7eb;cursor:pointer;';

    const submitBtn = document.createElement('button');
    submitBtn.type = 'submit';
    submitBtn.dataset.pqcBootstrapSubmit = '1';
    submitBtn.textContent = 'Bootstrap Root Account';
    submitBtn.style.cssText = 'padding:7px 14px;border-radius:6px;border:1px solid #3b82f6;background:#2563eb;color:#ffffff;font-weight:600;cursor:pointer;';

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
    dialog.append(titleEl, descEl, form);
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
    overlay.dataset.pqcSecretModal = kind;
    overlay.setAttribute('data-pqc-secret-modal', String(kind ?? ''));
    overlay.setAttribute('aria-label', title);
    overlay.style.cssText = blocking
      ? 'position:fixed;inset:0;margin:auto;z-index:2147483100;max-width:580px;width:calc(100vw - 40px);padding:18px 20px;border:1px solid #444;border-radius:10px;background:#181a1f;color:#f3f4f6;box-shadow:0 20px 50px rgba(0,0,0,0.6);font-family:system-ui,sans-serif;'
      : 'position:fixed;inset:auto 20px 20px auto;z-index:2147483000;max-width:560px;width:calc(100vw - 40px);padding:16px 18px;border:1px solid #444;border-radius:10px;background:#181a1f;color:#f3f4f6;box-shadow:0 16px 40px rgba(0,0,0,0.45);font-family:system-ui,sans-serif;';

    const heading = document.createElement('h3');
    heading.textContent = title;
    heading.style.cssText = 'margin:0 0 6px;font-size:15px;';

    const desc = document.createElement('p');
    desc.textContent = subtitle;
    desc.style.cssText = 'margin:0 0 10px;font-size:12px;line-height:1.45;color:#b8c0cc;';

    const pre = document.createElement('pre');
    pre.dataset.pqcSecretValue = '1';
    pre.setAttribute('data-pqc-secret-value', '1');
    pre.textContent = secretValue;
    pre.style.cssText = 'margin:0 0 10px;padding:10px;max-height:220px;overflow:auto;background:#0e1014;color:#e5e7eb;border-radius:6px;font-size:12px;letter-spacing:0.03em;white-space:pre-wrap;word-break:break-all;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;';

    let groupsGrid = null;
    if (requireSpotCheck && initialGroups.length > 0) {
      groupsGrid = document.createElement('div');
      groupsGrid.dataset.pqcSecretGroups = '1';
      groupsGrid.setAttribute('data-pqc-secret-groups', '1');
      groupsGrid.style.cssText = 'display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;margin:0 0 12px;';
      for (let i = 0; i < initialGroups.length; i++) {
        const cell = document.createElement('div');
        cell.style.cssText = 'padding:5px 7px;border-radius:5px;background:#11141a;border:1px solid #2b313e;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;color:#e5e7eb;';
        cell.textContent = `#${i + 1}: ${initialGroups[i]}`;
        groupsGrid.append(cell);
      }
    }

    let hasSavedSecret = false;
    let spotCheckBox = null;
    let spotCheckSavedHint = null;
    let spotCheckErr = null;
    const spotCheckFields = [];

    if (requireSpotCheck) {
      spotCheckBox = document.createElement('div');
      spotCheckBox.dataset.pqcSpotcheckBox = '1';
      spotCheckBox.setAttribute('data-pqc-spotcheck-box', '1');
      spotCheckBox.style.cssText = 'margin:0 0 12px;padding:10px 12px;border-radius:7px;border:1px solid #374151;background:#111318;display:flex;flex-direction:column;gap:8px;';

      spotCheckSavedHint = document.createElement('div');
      spotCheckSavedHint.dataset.pqcSpotcheckSavedHint = '1';
      spotCheckSavedHint.textContent = 'Step 1: Click Copy or Download to save your recovery key offline.';
      spotCheckSavedHint.style.cssText = 'font-size:11.5px;color:#fbbf24;';

      const step2Title = document.createElement('div');
      step2Title.textContent = `Step 2: Confirm you saved it by re-entering Group #${chosenIndices.map(i => i + 1).join(' and Group #')} below:`;
      step2Title.style.cssText = 'font-size:12px;color:#e5e7eb;font-weight:500;';

      const inputsRow = document.createElement('div');
      inputsRow.style.cssText = 'display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;';

      chosenIndices.forEach((groupIdx, slot) => {
        const lbl = document.createElement('label');
        lbl.style.cssText = 'display:flex;flex-direction:column;gap:4px;font-size:11.5px;color:#cbd5e1;';
        const span = document.createElement('span');
        span.textContent = `Group #${groupIdx + 1}`;
        const input = document.createElement('input');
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
        input.style.cssText = 'padding:7px 9px;border-radius:6px;border:1px solid #3f4451;background:#0b0d11;color:#f3f4f6;font-size:12px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;text-transform:uppercase;';
        lbl.append(span, input);
        inputsRow.append(lbl);
        spotCheckFields.push({ slot, index: groupIdx, input, expectedLen: initialGroups[groupIdx].length });
      });

      spotCheckErr = document.createElement('div');
      spotCheckErr.setAttribute('role', 'alert');
      spotCheckErr.dataset.pqcSpotcheckError = '1';
      spotCheckErr.setAttribute('data-pqc-spotcheck-error', '1');
      spotCheckErr.style.cssText = 'min-height:15px;font-size:11.5px;color:#f87171;';

      spotCheckBox.append(spotCheckSavedHint, step2Title, inputsRow, spotCheckErr);
    }

    let ackCheckbox = null;
    let ackWrap = null;
    if (requireAck) {
      ackWrap = document.createElement('label');
      ackWrap.style.cssText = 'display:flex;align-items:flex-start;gap:8px;margin:0 0 12px;font-size:12px;color:#e5e7eb;cursor:pointer;';
      ackCheckbox = document.createElement('input');
      ackCheckbox.type = 'checkbox';
      ackCheckbox.dataset.pqcSecretAck = '1';
      ackCheckbox.style.cssText = 'margin-top:2px;';
      const ackSpan = document.createElement('span');
      ackSpan.textContent = ackLabel;
      ackWrap.append(ackCheckbox, ackSpan);
    }

    const bar = document.createElement('div');
    bar.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;flex-wrap:wrap;';

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.dataset.pqcSecretClose = '1';
    closeBtn.textContent = confirmLabel || (
      requireSpotCheck
        ? 'Verify & Continue'
        : (requireAck ? 'I Saved This — Continue' : 'I Saved This — Dismiss')
    );
    closeBtn.disabled = blocking;
    closeBtn.style.cssText = 'padding:7px 14px;border-radius:6px;border:1px solid #3b82f6;background:#2563eb;color:#ffffff;font-weight:600;cursor:pointer;';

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
          spotCheckSavedHint.textContent = 'Step 1 complete: recovery key copied or downloaded.';
          spotCheckSavedHint.style.color = '#34d399';
        } else {
          spotCheckSavedHint.textContent = 'Step 1: Click Copy or Download to save your recovery key offline.';
          spotCheckSavedHint.style.color = '#fbbf24';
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

    const markSecretSaved = () => {
      hasSavedSecret = true;
      updateContinueEnabled();
    };

    for (const f of spotCheckFields) {
      f.input.addEventListener('input', () => {
        updateContinueEnabled({ showLiveMismatch: true });
      });
    }

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.dataset.pqcSecretCopy = '1';
    copyBtn.textContent = 'Copy';
    copyBtn.style.cssText = 'padding:7px 12px;border-radius:6px;border:1px solid #4b5563;background:#262932;color:#e5e7eb;cursor:pointer;';
    copyBtn.onclick = () => {
      if (!secretValue) return;
      markSecretSaved();
      const clip = typeof navigator !== 'undefined' ? navigator.clipboard : null;
      if (clip && typeof clip.writeText === 'function') {
        void clip.writeText(secretValue).then(() => { copyBtn.textContent = 'Copied'; }).catch(() => {
          copyBtn.textContent = 'Copy (manual)';
        });
      } else {
        copyBtn.textContent = 'Copied';
      }
    };

    const dlBtn = document.createElement('button');
    dlBtn.type = 'button';
    dlBtn.dataset.pqcSecretDownload = '1';
    dlBtn.textContent = 'Download';
    dlBtn.style.cssText = 'padding:7px 12px;border-radius:6px;border:1px solid #4b5563;background:#262932;color:#e5e7eb;cursor:pointer;';
    dlBtn.onclick = () => {
      if (!secretValue) return;
      markSecretSaved();
      const blob = new Blob([secretValue + '\n'], { type: filename.endsWith('.json') ? 'application/json' : 'text/plain' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      a.click();
      const t = setTimeout(() => {
        activeBlobUrls.delete(url);
        try { URL.revokeObjectURL(url); } catch {}
      }, 1000);
      activeBlobUrls.set(url, t);
    };

    let printBtn = null;
    if (showPrint) {
      printBtn = document.createElement('button');
      printBtn.type = 'button';
      printBtn.dataset.pqcSecretPrint = '1';
      printBtn.textContent = 'Print Emergency Kit';
      printBtn.style.cssText = 'padding:7px 12px;border-radius:6px;border:1px solid #4b5563;background:#262932;color:#e5e7eb;cursor:pointer;';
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
    overlay.append(heading, desc, pre);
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
