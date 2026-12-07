// Shared blocking modals for one-time Root Bootstrap (Codex B2) and
// reliable one-time Recovery Key / SA Private Key handoff (Codex M3 + H1).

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
 * modal dialog. When `requireAck === true` (default for recovery keys), returns a Promise that
 * resolves ONLY after the user explicitly checks the acknowledgement box and clicks Continue.
 */
export function showOneTimeSecretDialog({
  kind,
  title,
  subtitle,
  secretText,
  filename,
  requireAck = false,
  ackLabel = 'I have saved this one-time recovery key offline and understand it will not be shown again.',
  confirmLabel = null,
}) {
  if (typeof document === 'undefined' || !document.body) {
    return Promise.resolve();
  }
  dismissOneTimeSecretDialogs();

  return new Promise((resolve, reject) => {
    let secretValue = String(secretText ?? '');
    const activeBlobUrls = new Map();
    const revokeAllBlobs = () => {
      for (const [url, timer] of activeBlobUrls) {
        if (timer != null) clearTimeout(timer);
        try { URL.revokeObjectURL(url); } catch {}
      }
      activeBlobUrls.clear();
    };

    const overlay = document.createElement('dialog');
    overlay.dataset.pqcSecretModal = kind;
    overlay.setAttribute('aria-label', title);
    overlay.style.cssText = requireAck
      ? 'position:fixed;inset:0;margin:auto;z-index:2147483100;max-width:560px;width:calc(100vw - 40px);padding:18px 20px;border:1px solid #444;border-radius:10px;background:#181a1f;color:#f3f4f6;box-shadow:0 20px 50px rgba(0,0,0,0.6);font-family:system-ui,sans-serif;'
      : 'position:fixed;inset:auto 20px 20px auto;z-index:2147483000;max-width:560px;width:calc(100vw - 40px);padding:16px 18px;border:1px solid #444;border-radius:10px;background:#181a1f;color:#f3f4f6;box-shadow:0 16px 40px rgba(0,0,0,0.45);font-family:system-ui,sans-serif;';

    const heading = document.createElement('h3');
    heading.textContent = title;
    heading.style.cssText = 'margin:0 0 6px;font-size:15px;';

    const desc = document.createElement('p');
    desc.textContent = subtitle;
    desc.style.cssText = 'margin:0 0 10px;font-size:12px;line-height:1.45;color:#b8c0cc;';

    const pre = document.createElement('pre');
    pre.dataset.pqcSecretValue = '1';
    pre.textContent = secretValue;
    pre.style.cssText = 'margin:0 0 12px;padding:10px;max-height:220px;overflow:auto;background:#0e1014;color:#e5e7eb;border-radius:6px;font-size:11px;white-space:pre-wrap;word-break:break-all;';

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

    const copyBtn = document.createElement('button');
    copyBtn.type = 'button';
    copyBtn.dataset.pqcSecretCopy = '1';
    copyBtn.textContent = 'Copy';
    copyBtn.style.cssText = 'padding:7px 12px;border-radius:6px;border:1px solid #4b5563;background:#262932;color:#e5e7eb;cursor:pointer;';
    copyBtn.onclick = () => {
      if (!secretValue) return;
      void navigator.clipboard?.writeText?.(secretValue).then(() => { copyBtn.textContent = 'Copied'; }).catch(() => {});
    };

    const dlBtn = document.createElement('button');
    dlBtn.type = 'button';
    dlBtn.dataset.pqcSecretDownload = '1';
    dlBtn.textContent = 'Download';
    dlBtn.style.cssText = 'padding:7px 12px;border-radius:6px;border:1px solid #4b5563;background:#262932;color:#e5e7eb;cursor:pointer;';
    dlBtn.onclick = () => {
      if (!secretValue) return;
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

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.dataset.pqcSecretClose = '1';
    closeBtn.textContent = confirmLabel || (requireAck ? 'I Saved This — Continue' : 'I Saved This — Dismiss');
    closeBtn.disabled = Boolean(requireAck);
    closeBtn.style.cssText = 'padding:7px 14px;border-radius:6px;border:1px solid #3b82f6;background:#2563eb;color:#ffffff;font-weight:600;cursor:pointer;';

    if (ackCheckbox) {
      ackCheckbox.addEventListener('change', () => {
        closeBtn.disabled = !ackCheckbox.checked;
      });
    }

    let settled = false;
    let dialogEntry = null;
    const teardownDom = () => {
      if (dialogEntry) activeSecretDialogs.delete(dialogEntry);
      secretValue = '';
      revokeAllBlobs();
      pre.textContent = '';
      try { overlay.close?.(); } catch {}
      overlay.remove();
    };
    const finish = () => {
      if (settled) return;
      if (requireAck && !ackCheckbox?.checked) return;
      settled = true;
      teardownDom();
      resolve();
    };
    const forceClose = () => {
      if (!settled) {
        settled = true;
        teardownDom();
        if (requireAck) {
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
    overlay.addEventListener('cancel', ev => {
      if (requireAck) {
        ev.preventDefault();
      } else {
        finish();
      }
    });
    overlay.addEventListener('close', () => {
      if (settled) return;
      if (requireAck) {
        // Codex M3: If `<dialog>` is closed via double-Escape or programmatic `close()` before the
        // user checks acknowledgement and clicks Continue, re-open modal (or reject if detached)!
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

    bar.append(copyBtn, dlBtn, closeBtn);
    overlay.append(heading, desc, pre);
    if (ackWrap) overlay.append(ackWrap);
    overlay.append(bar);
    document.body.appendChild(overlay);
    if (requireAck && typeof overlay.showModal === 'function') {
      try { overlay.showModal(); } catch { overlay.show(); }
    } else {
      overlay.show();
    }
    if (!requireAck) resolve();
  });
}
