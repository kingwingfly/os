(() => {
  'use strict';

  const MAX_ASSEMBLED_BYTES = 256 * 1024;
  const root = document.getElementById('settings-app');
  if (!root) return;

  let seq = 0;
  const chunks = new Map();
  let state = null;
  let noticeTimer = null;
  let lastNoticeText = '';
  let lastErrorText = '';
  let selectedOrgSlug = null;
  let selectedNsSlug = null;
  let selectedSrSlug = null;
  let pendingSelectSrSlug = null;
  let showCreateForm = false;
  let localSection = null;
  let cloudAuthTab = 'signin'; // 'signin' | 'register'
  const CLOUD_USERNAME_RE = /^[a-z][a-z0-9_-]{0,31}$/;
  const RESERVED_CLOUD_USERNAMES = new Set([
    'root', 'admin', 'administrator', 'system', 'sysadmin',
    'operator', 'official', 'support', 'security', 'guest', 'nobody',
  ]);
  function isReservedCloudUsername(name) {
    const clean = String(name || '').trim().toLowerCase();
    return RESERVED_CLOUD_USERNAMES.has(clean) || clean.startsWith('root-');
  }
  function normalizeRegistrationMode(raw) {
    const norm = typeof raw === 'string' ? raw.trim().toLowerCase() : 'closed';
    return norm === 'open' || norm === 'invite' || norm === 'closed' ? norm : 'closed';
  }
  function registrationDisabledNote(mode) {
    return mode === 'invite'
      ? 'Account registration requires an invitation on this server.'
      : 'Account registration is currently disabled by server policy.';
  }

  // Phase 1 (#132) Recovery key local verification reminder state keyed by `(user_id, key_version)`.
  const RECOVERY_VERIFIED_PREFIX = 'os-pqc-recovery-verified:';
  const recoveryVerifiedMem = new Map();
  let pendingRecoveryVerify = null;
  let pendingRecoveryRotate = null;
  let recoveryVerifyFeedback = null; // { ok: boolean, text: string }

  function recoveryVerifiedKey(userId, keyVersion) {
    const uid = typeof userId === 'string' ? userId.trim() : '';
    const ver = Number(keyVersion);
    if (!uid || !Number.isInteger(ver) || ver < 1) return null;
    return `${RECOVERY_VERIFIED_PREFIX}${uid}:v${ver}`;
  }

  function readRecoveryVerifiedAt(cloud) {
    const key = recoveryVerifiedKey(cloud?.user_id, cloud?.key_version);
    if (!key) return null;
    if (typeof cloud?.recovery_key_verified_at === 'string' && cloud.recovery_key_verified_at.trim()) {
      return cloud.recovery_key_verified_at.trim();
    }
    try {
      const stored = window.localStorage?.getItem(key);
      if (typeof stored === 'string' && stored.trim()) return stored.trim();
    } catch { /* sandboxed opaque iframe falls back to host snapshot + memory */ }
    return recoveryVerifiedMem.get(key) || null;
  }

  function writeRecoveryVerifiedAt(userId, keyVersion, iso = new Date().toISOString()) {
    const key = recoveryVerifiedKey(userId, keyVersion);
    if (!key) return null;
    recoveryVerifiedMem.set(key, iso);
    try { window.localStorage?.setItem(key, iso); } catch { /* ignore opaque sandbox */ }
    return iso;
  }

  function removeRecoveryVerifiedAt(userId, keyVersion) {
    const key = recoveryVerifiedKey(userId, keyVersion);
    if (!key) return;
    recoveryVerifiedMem.delete(key);
    try { window.localStorage?.removeItem(key); } catch { /* ignore opaque sandbox */ }
  }

  // Phase B3 / #124 GCP-Style Cloud IAM Admin state
  let cloudApiReqSeq = 0;
  const pendingCloudApi = new Map();
  let iamOrgSlug = null;
  let iamNsSlug = '';
  let iamSrSlug = '';
  let iamBindFilter = 'scope';
  let iamAuditQuery = '';
  let iamActiveTab = 'members';
  let iamLoadedOrg = null;
  let iamLoading = false;
  let iamData = {
    epoch: 1,
    members: [],
    groups: [],
    roles: [],
    bindings: [],
    denies: [],
    tagKeys: [],
    tagValues: [],
    tagBindings: [],
    serviceAccounts: [],
    secPolicy: { disable_sa_key_creation: false, sso_only: false },
    oidcProviders: [],
    auditEvents: [],
  };

  function findDuplicateJsonObjectKey(raw) {
    const s = String(raw);
    const len = s.length;
    let i = 0;
    const skipWs = () => {
      while (i < len && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r')) i++;
    };
    const parseString = () => {
      const start = i;
      if (s[i] !== '"') throw new SyntaxError('Expected string');
      i++;
      while (i < len) {
        const ch = s[i++];
        if (ch === '\\') {
          if (i >= len) throw new SyntaxError('Unterminated escape');
          if (s[i] === 'u') i += 5;
          else i += 1;
        } else if (ch === '"') {
          return JSON.parse(s.slice(start, i));
        }
      }
      throw new SyntaxError('Unterminated string');
    };
    const scanValue = () => {
      skipWs();
      if (i >= len) throw new SyntaxError('Unexpected end of JSON');
      const ch = s[i];
      if (ch === '{') {
        i++;
        skipWs();
        const keys = new Set();
        if (s[i] === '}') { i++; return null; }
        while (true) {
          skipWs();
          const key = parseString();
          if (keys.has(key)) return key;
          keys.add(key);
          skipWs();
          if (s[i] !== ':') throw new SyntaxError('Expected :');
          i++;
          const dup = scanValue();
          if (dup !== null) return dup;
          skipWs();
          if (s[i] === ',') { i++; continue; }
          if (s[i] === '}') { i++; return null; }
          throw new SyntaxError('Expected , or }');
        }
      }
      if (ch === '[') {
        i++;
        skipWs();
        if (s[i] === ']') { i++; return null; }
        while (true) {
          const dup = scanValue();
          if (dup !== null) return dup;
          skipWs();
          if (s[i] === ',') { i++; continue; }
          if (s[i] === ']') { i++; return null; }
          throw new SyntaxError('Expected , or ]');
        }
      }
      if (ch === '"') {
        parseString();
        return null;
      }
      const start = i;
      while (i < len && !' \t\n\r,}]'.includes(s[i])) i++;
      if (i === start) throw new SyntaxError('Unexpected token');
      return null;
    };
    const dup = scanValue();
    if (dup !== null) return dup;
    skipWs();
    if (i !== len) throw new SyntaxError('Trailing characters');
    return null;
  }

  function showToast(kind, text) {
    const isErr = kind === 'error';
    const toast = root.querySelector(isErr ? '[data-error-toast]' : '[data-notice-toast]');
    const elText = root.querySelector(isErr ? '[data-error]' : '[data-notice]');
    if (!toast || !elText) return;
    elText.textContent = String(text || '');
    toast.hidden = !text;
    if (!isErr && text) {
      if (noticeTimer) clearTimeout(noticeTimer);
      noticeTimer = setTimeout(() => { toast.hidden = true; }, 4200);
    }
  }

  function cloudApiCall(method, path, body = undefined) {
    return new Promise((resolve, reject) => {
      const req_id = ++cloudApiReqSeq;
      const timer = setTimeout(() => {
        pendingCloudApi.delete(req_id);
        reject(new Error('Cloud API request timed out'));
      }, 15000);
      pendingCloudApi.set(req_id, {
        resolve: resp => { clearTimeout(timer); resolve(resp); },
        reject: err => { clearTimeout(timer); reject(err); },
      });
      send({ t: 'cloud_api', req_id, method, path, body: body === undefined ? null : body });
    });
  }

  function send(msg) {
    const raw = JSON.stringify(msg);
    if (new TextEncoder().encode(raw).length <= 3900) {
      window.gui?.send(raw);
      return;
    }
    const id = ++seq;
    const partSize = 3200;
    const parts = [];
    for (let i = 0; i < raw.length; i += partSize) parts.push(raw.slice(i, i + partSize));
    parts.forEach((d, i) => {
      window.gui?.send(JSON.stringify({ t: 'chunk', id, i, n: parts.length, d }));
    });
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function renderMeta(dl, rows) {
    dl.replaceChildren();
    for (const [label, value, title] of rows) {
      const wrap = el('div', 'meta-item');
      wrap.append(el('dt', null, label));
      const dd = el('dd', null, value);
      if (title) dd.title = title;
      wrap.append(dd);
      dl.append(wrap);
    }
  }

  function shortUuid(id) {
    return typeof id === 'string' && id.length > 8 ? id.slice(0, 8) : (id || '—');
  }

  function buildScopeFromForm(form) {
    const fd = new FormData(form);
    const devices = [];
    if (fd.has('dev_archive')) devices.push('archive');
    if (fd.has('dev_media')) devices.push('media');
    if (fd.has('dev_snd')) devices.push('snd');
    const volumes = fd.has('volumes');
    const rawIds = String(fd.get('volume_ids') || '');
    const volume_ids = volumes
      ? rawIds.split(/[,\s]+/).map(s => s.trim()).filter(Boolean)
      : [];
    return {
      cloud_fs: fd.has('cloud_fs'),
      devices,
      containers: fd.has('containers'),
      relay: fd.has('relay'),
      volumes,
      volume_ids,
      volumes_ro: volumes && fd.has('volumes_ro'),
    };
  }

  function render() {
    if (!state) return;
    const section = localSection || state.section || 'accounts';

    for (const tab of root.querySelectorAll('.settings-nav [role="tab"]')) {
      const active = tab.dataset.section === section;
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
    }
    for (const pane of root.querySelectorAll('[role="tabpanel"]')) {
      pane.hidden = pane.dataset.view !== section;
    }

    const errToast = root.querySelector('[data-error-toast]');
    const errEl = root.querySelector('[data-error]');
    const nextErr = state.error ? String(state.error) : '';
    if (nextErr) {
      if (nextErr !== lastErrorText) {
        lastErrorText = nextErr;
        errEl.textContent = nextErr;
        if (errToast) errToast.hidden = false;
      }
    } else {
      lastErrorText = '';
      errEl.textContent = '';
      if (errToast) errToast.hidden = true;
    }

    const noticeToast = root.querySelector('[data-notice-toast]');
    const noticeEl = root.querySelector('[data-notice]');
    const nextNotice = state.notice ? String(state.notice) : '';
    if (nextNotice) {
      if (nextNotice !== lastNoticeText) {
        lastNoticeText = nextNotice;
        noticeEl.textContent = nextNotice;
        if (noticeToast) noticeToast.hidden = false;
        if (noticeTimer) clearTimeout(noticeTimer);
        noticeTimer = setTimeout(() => {
          if (noticeToast) noticeToast.hidden = true;
        }, 4200);
      }
    } else {
      lastNoticeText = '';
      noticeEl.textContent = '';
      if (noticeToast) noticeToast.hidden = true;
      if (noticeTimer) {
        clearTimeout(noticeTimer);
        noticeTimer = null;
      }
    }

    const local = state.local || {};
    const cloud = state.cloud || {};
    const signedIn = Boolean(cloud.signed_in);
    const busy = Boolean(state.busy);

    const sidebarStatus = root.querySelector('[data-sidebar-status]');
    if (sidebarStatus) {
      sidebarStatus.textContent = signedIn
        ? `Cloud: ${cloud.cloud_user || 'Connected'}`
        : `Local: ${local.username || 'user'} · Offline`;
      sidebarStatus.classList.toggle('online', signedIn);
    }

    const cloudBadge = root.querySelector('[data-cloud-badge]');
    if (cloudBadge) {
      cloudBadge.textContent = signedIn ? 'ServiceAuth v2' : 'Offline / Signed out';
      cloudBadge.classList.toggle('badge-online', signedIn);
    }

    if (signedIn && cloudAuthTab !== 'signin') cloudAuthTab = 'signin';
    const isRegisterTab = !signedIn && cloudAuthTab === 'register';
    const regMode = normalizeRegistrationMode(cloud.registration_mode);
    const regEnabled = regMode === 'open' && cloud.registration_enabled === true;

    const signinForm = root.querySelector('[data-signin-form]');
    const connectedBox = root.querySelector('[data-connected-box]');
    if (signinForm) signinForm.hidden = signedIn;
    if (connectedBox) connectedBox.hidden = !signedIn;

    for (const tabBtn of root.querySelectorAll('[data-cloud-tab]')) {
      const active = tabBtn.dataset.cloudTab === cloudAuthTab;
      tabBtn.classList.toggle('active', active);
      tabBtn.setAttribute('aria-selected', String(active));
      tabBtn.disabled = busy;
    }
    const userLabel = root.querySelector('[data-cloud-user-label]');
    if (userLabel) userLabel.textContent = isRegisterTab ? 'Choose Cloud username' : 'Cloud username';
    const passInputEl = root.querySelector('#cloud-auth-pass');
    if (passInputEl) passInputEl.autocomplete = isRegisterTab ? 'new-password' : 'current-password';
    const confirmWrap = root.querySelector('[data-register-confirm-wrap]');
    if (confirmWrap) confirmWrap.hidden = !isRegisterTab;
    const disabledNote = root.querySelector('[data-register-disabled-note]');
    if (disabledNote) {
      disabledNote.hidden = !(isRegisterTab && !regEnabled);
      disabledNote.textContent = registrationDisabledNote(regMode);
    }

    const signinBtn = root.querySelector('[data-signin-btn]');
    if (signinBtn) {
      signinBtn.hidden = isRegisterTab;
      signinBtn.disabled = busy;
      signinBtn.textContent = busy ? 'Signing in…' : 'Sign in to Cloud';
    }
    const registerBtn = root.querySelector('[data-register-btn]');
    if (registerBtn) {
      registerBtn.hidden = !isRegisterTab;
      registerBtn.disabled = busy || !regEnabled;
      registerBtn.textContent = busy ? 'Creating account…' : 'Create Cloud account';
    }
    const signoutBtn = root.querySelector('[data-signout-btn]');
    if (signoutBtn) {
      signoutBtn.disabled = busy;
      signoutBtn.textContent = busy ? 'Signing out…' : 'Sign out of Cloud';
    }
    const scopeFieldset = root.querySelector('[data-scope-fieldset]');
    if (scopeFieldset) scopeFieldset.disabled = busy || (isRegisterTab && !regEnabled);
    for (const inp of root.querySelectorAll('#cloud-auth-user, #cloud-auth-pass, #cloud-auth-pass-confirm')) {
      inp.disabled = busy || (isRegisterTab && !regEnabled);
    }

    if (signedIn) {
      const userEl = root.querySelector('[data-cloud-user]');
      if (userEl) userEl.textContent = cloud.cloud_user || 'cloud';
      const chips = root.querySelector('[data-scope-chips]');
      if (chips) {
        chips.replaceChildren();
        const sc = cloud.scope || {};
        const labels = [];
        if (sc.cloud_fs) labels.push(cloud.cloud_mount_active ? '/mnt/cloud (mounted)' : 'cloud_fs');
        if (Array.isArray(sc.devices) && sc.devices.length) labels.push(`devices: ${sc.devices.join(', ')}`);
        if (sc.containers) labels.push('containers');
        if (sc.volumes) labels.push(sc.volumes_ro ? 'volumes (ro)' : 'volumes');
        if (sc.relay) labels.push('relay');
        if (!labels.length) labels.push('No active remote scopes');
        for (const text of labels) chips.append(el('span', 'chip', text));
      }
    }

    renderSysrootsCard(cloud, signedIn, busy);
    renderVaultCard(cloud, signedIn, busy);
    renderSecuritySection(cloud, signedIn, busy);

    const forkBadge = root.querySelector('[data-fork-badge]');
    if (forkBadge) {
      forkBadge.hidden = !local.forked_from;
      if (local.forked_from) {
        forkBadge.title = local.ephemeral_if_unmodified
          ? `O(1) fork of ${local.forked_from} (pruned on clean shutdown if unmodified)`
          : `Modified O(1) fork of ${local.forked_from} (retained)`;
      }
    }

    const localSummary = root.querySelector('[data-local-summary]');
    if (localSummary) {
      const rows = [
        ['Account', `${local.username || 'user'} (uid=${local.uid ?? 1000}, gid=${local.gid ?? 1000})`],
        ['Home', local.home || '/home/user'],
      ];
      if (local.root_volume_uuid) {
        rows.push(['Root volume', shortUuid(local.root_volume_uuid), local.root_volume_uuid]);
      }
      renderMeta(localSummary, rows);
    }

    const systemDetails = root.querySelector('[data-system-details]');
    if (systemDetails) {
      renderMeta(systemDetails, [
        ['Local account', `${local.username || 'user'} (uid=${local.uid ?? 1000}, gid=${local.gid ?? 1000})`],
        ['Home directory', local.home || '/home/user'],
        ['Local sudo', local.can_sudo ? 'Enabled (wheel)' : 'Standard user'],
        ['Root filesystem', local.root_fstype || 'cowfs'],
        ['Root volume UUID', local.root_volume_uuid || '—'],
        ['Volume lineage', local.forked_from ? `Fork of ${local.forked_from}` : 'Primary root volume'],
      ]);
    }

    renderBootSection(state.boot || {}, busy);

    const pathEl = root.querySelector('[data-settings-path]');
    if (pathEl && state.settings_path) pathEl.textContent = state.settings_path;

    const activeTheme = state.theme === 'dark' ? 'dark' : 'light';
    for (const btn of root.querySelectorAll('[data-theme-choice]')) {
      btn.setAttribute('aria-pressed', String(btn.dataset.themeChoice === activeTheme));
      btn.disabled = busy;
    }

    const autohideBtn = root.querySelector('[data-pref-autohide]');
    if (autohideBtn) {
      autohideBtn.setAttribute('aria-checked', String(Boolean(state.dock_autohide)));
      autohideBtn.disabled = busy;
    }

    const fsBtn = root.querySelector('[data-pref-fullscreen]');
    if (fsBtn) {
      fsBtn.textContent = state.fullscreen ? 'Exit Fullscreen' : 'Enter Fullscreen';
      fsBtn.disabled = busy;
    }

    renderIamSection(cloud, signedIn);
  }

  function renderBootSection(boot, busy) {
    const cmdEl = root.querySelector('[data-boot-cmdline]');
    if (cmdEl) cmdEl.textContent = boot.cmdline || '(not set)';

    const timeoutBadge = root.querySelector('[data-boot-timeout-badge]');
    const rawTimeout = boot.loader_timeout || '0';
    if (timeoutBadge) {
      timeoutBadge.textContent = /^\d+$/.test(rawTimeout)
        ? `timeout: ${rawTimeout}s`
        : `timeout: ${rawTimeout}`;
    }
    const timeoutSel = root.querySelector('[data-boot-timeout-select]');
    if (timeoutSel && [...timeoutSel.options].some(o => o.value === rawTimeout)) {
      timeoutSel.value = rawTimeout;
      timeoutSel.disabled = busy;
    }

    const entriesList = root.querySelector('[data-boot-entries-list]');
    if (entriesList) {
      entriesList.replaceChildren();
      const entries = Array.isArray(boot.entries) ? boot.entries : [];
      if (!entries.length) {
        entriesList.append(el('div', 'iam-empty', 'No BLS entries found in /boot/loader/entries/. Run sudo bootctl install.'));
      } else {
        const activeId = boot.active_entry?.entry_id || null;
        for (const entry of entries) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(el('strong', null, entry.title || entry.id), el('code', null, entry.id));
          if (entry.id === boot.loader_default) title.append(el('span', 'badge badge-accent', 'Default'));
          if (entry.id === boot.oneshot) title.append(el('span', 'badge badge-online', 'One-Shot'));
          if (entry.id === activeId) title.append(el('span', 'badge badge-online', 'Booted'));
          main.append(title);
          const optsStr = Array.isArray(entry.options) ? entry.options.join(' ') : '';
          main.append(el('span', 'iam-row-sub', `linux=${entry.linux}${entry.version ? ` · ver=${entry.version}` : ''}${optsStr ? ` · ${optsStr}` : ''}`));
          const acts = el('div', 'iam-row-actions');
          if (entry.id !== boot.loader_default) {
            const defBtn = el('button', 'btn-secondary', 'Set Default');
            defBtn.type = 'button';
            defBtn.disabled = busy;
            defBtn.dataset.bootSetDefault = entry.id;
            acts.append(defBtn);
          }
          const oneBtn = el('button', 'btn-secondary', entry.id === boot.oneshot ? 'Clear One-Shot' : 'Boot Once');
          oneBtn.type = 'button';
          oneBtn.disabled = busy;
          oneBtn.dataset.bootSetOneshot = entry.id === boot.oneshot ? '' : entry.id;
          acts.append(oneBtn);
          row.append(main, acts);
          entriesList.append(row);
        }
      }
    }

    const fstabList = root.querySelector('[data-boot-fstab-list]');
    if (fstabList) {
      fstabList.replaceChildren();
      const rows = Array.isArray(boot.fstab) ? boot.fstab : [];
      if (!rows.length) {
        fstabList.append(el('div', 'iam-empty', 'No entries in /etc/fstab.'));
      } else {
        for (const f of rows) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(el('strong', null, f.file), el('span', 'badge', f.vfstype), el('code', null, f.spec));
          main.append(title);
          main.append(el('span', 'iam-row-sub', `options=${f.options} · dump=${f.freq} pass=${f.passno}`));
          row.append(main);
          fstabList.append(row);
        }
      }
    }

    const cryptList = root.querySelector('[data-boot-crypt-list]');
    if (cryptList) {
      cryptList.replaceChildren();
      const active = Array.isArray(boot.crypt_active) ? boot.crypt_active : [];
      const configured = Array.isArray(boot.crypttab) ? boot.crypttab : [];
      if (!active.length && !configured.length) {
        cryptList.append(el('div', 'iam-empty', 'No encrypted volumes configured in /etc/crypttab. Use sudo cryptsetup luksFormat to create a LUKS2 volume.'));
      } else {
        for (const m of active) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(el('strong', null, m.device_path), el('span', 'badge badge-online', 'Unlocked'), el('code', null, m.cipher));
          main.append(title);
          main.append(el('span', 'iam-row-sub', `backing=${m.backing_path} · uuid=${m.uuid}`));
          row.append(main);
          cryptList.append(row);
        }
        for (const c of configured) {
          if (active.some(a => a.name === c.name)) continue;
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(el('strong', null, `/dev/mapper/${c.name}`), el('span', 'badge', 'Locked / Inactive'), el('code', null, c.device));
          main.append(title);
          main.append(el('span', 'iam-row-sub', `keyfile=${c.key_file || 'none'} · options=${(c.options || []).join(',') || 'luks'}`));
          row.append(main);
          cryptList.append(row);
        }
      }
    }
  }

  function currentIamResourceId() {
    if (!iamOrgSlug) return '';
    if (iamNsSlug && iamSrSlug) return `sr:${iamOrgSlug}:${iamNsSlug}:${iamSrSlug}`;
    if (iamNsSlug) return `ns:${iamOrgSlug}:${iamNsSlug}`;
    return `org:${iamOrgSlug}`;
  }

  function resourceAncestors(resId) {
    if (!resId) return [];
    if (resId.startsWith('sr:')) {
      const parts = resId.slice(3).split(':');
      if (parts.length === 3) {
        return [`org:${parts[0]}`, `ns:${parts[0]}:${parts[1]}`, resId];
      }
    } else if (resId.startsWith('ns:')) {
      const parts = resId.slice(3).split(':');
      if (parts.length === 2) {
        return [`org:${parts[0]}`, resId];
      }
    }
    return [resId];
  }

  function syncIamScopeInputs(resId, force) {
    if (!resId) return;
    for (const sel of ['[data-iam-exp-res]', '[data-iam-bind-res]', '[data-iam-deny-res]']) {
      const inp = root.querySelector(sel);
      if (inp && (force || !inp.value)) inp.value = resId;
    }
  }

  function describePrincipal(principal) {
    const p = String(principal || '');
    if (p === 'allUsers') return { kindLabel: 'Public', cls: 'iam-ptype-public', shortName: 'allUsers' };
    if (p.startsWith('serviceAccount:')) {
      return { kindLabel: 'SA', cls: 'iam-ptype-sa', shortName: p.slice('serviceAccount:'.length) };
    }
    if (p.startsWith('group:')) {
      return { kindLabel: 'Group', cls: 'iam-ptype-group', shortName: p.slice('group:'.length) };
    }
    if (p.startsWith('user:')) {
      return { kindLabel: 'User', cls: 'iam-ptype-user', shortName: p.slice('user:'.length) };
    }
    return { kindLabel: 'Principal', cls: '', shortName: p };
  }

  function normalizePrincipalInput(ptype, raw) {
    const trimmed = String(raw || '').trim();
    if (ptype === 'allUsers') return 'allUsers';
    if (!trimmed) return '';
    if (
      trimmed === 'allUsers' ||
      trimmed.startsWith('user:') ||
      trimmed.startsWith('group:') ||
      trimmed.startsWith('serviceAccount:')
    ) {
      return trimmed;
    }
    if (ptype === 'user') return `user:${trimmed}`;
    if (ptype === 'group') {
      return trimmed.includes(':') ? `group:${trimmed}` : `group:${iamOrgSlug}:${trimmed}`;
    }
    if (ptype === 'serviceAccount') {
      const m = trimmed.match(/^([a-z0-9-]+)@([a-z0-9-]+)\./i);
      if (m) return `serviceAccount:${m[2]}:${m[1]}`;
      return trimmed.includes(':')
        ? `serviceAccount:${trimmed}`
        : `serviceAccount:${iamOrgSlug}:${trimmed}`;
    }
    return trimmed;
  }

  function updateRolePreview() {
    const roleSel = root.querySelector('[data-iam-bind-role]');
    const preview = root.querySelector('[data-iam-bind-role-desc]');
    if (!roleSel || !preview) return;
    const role = iamData.roles.find(r => r.id === roleSel.value);
    if (!role) {
      preview.textContent = '';
      return;
    }
    const permCount = Array.isArray(role.permissions) ? role.permissions.length : 0;
    const desc = role.description ? `${role.description} ` : '';
    preview.textContent = `${desc}(${permCount} permission${permCount === 1 ? '' : 's'})`;
  }

  function updateTagAttachValues() {
    const keySel = root.querySelector('[data-iam-tag-bind-key]');
    const valSel = root.querySelector('[data-iam-tag-bind-val]');
    const btn = root.querySelector('[data-iam-tag-bind-add]');
    if (!keySel || !valSel) return;
    const chosenKey = keySel.value;
    const vals = iamData.tagValues.filter(v => v.key_short_name === chosenKey);
    const prevVal = valSel.value;
    valSel.replaceChildren();
    if (!vals.length) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = chosenKey ? 'No values defined for key' : 'Create a tag key/value below first';
      valSel.append(opt);
      valSel.disabled = true;
      if (btn) btn.disabled = true;
      return;
    }
    for (const v of vals) {
      const opt = document.createElement('option');
      opt.value = v.short_name;
      opt.textContent = v.short_name;
      if (v.short_name === prevVal) opt.selected = true;
      valSel.append(opt);
    }
    valSel.disabled = false;
    if (btn) btn.disabled = false;
  }

  function populateIamDatalists(ctx, org) {
    const resList = root.querySelector('#iam-resources-datalist');
    if (resList && org) {
      resList.replaceChildren();
      const addOpt = val => {
        const o = document.createElement('option');
        o.value = val;
        resList.append(o);
      };
      addOpt(`org:${org.slug}`);
      const nss = (Array.isArray(ctx?.namespaces) ? ctx.namespaces : []).filter(n => n.org_id === org.id);
      for (const n of nss) {
        addOpt(`ns:${org.slug}:${n.slug}`);
        const srs = (Array.isArray(ctx?.sysroots) ? ctx.sysroots : []).filter(s => s.namespace_id === n.id);
        for (const s of srs) addOpt(`sr:${org.slug}:${n.slug}:${s.slug}`);
      }
    }

    const prinList = root.querySelector('#iam-principals-datalist');
    if (prinList) {
      prinList.replaceChildren();
      const seen = new Set();
      const addP = val => {
        if (!val || seen.has(val)) return;
        seen.add(val);
        const o = document.createElement('option');
        o.value = val;
        prinList.append(o);
      };
      for (const m of iamData.members) addP(`user:${m.username}`);
      for (const g of iamData.groups) addP(`group:${iamOrgSlug}:${g.slug}`);
      for (const sa of iamData.serviceAccounts) {
        addP(`serviceAccount:${iamOrgSlug}:${sa.slug}`);
      }
      addP('allUsers');
    }

    const permSet = new Set();
    for (const r of iamData.roles) {
      for (const p of (r.permissions || [])) permSet.add(p);
    }
    const perms = [...permSet].sort();
    const permList = root.querySelector('#iam-permissions-datalist');
    if (permList) {
      permList.replaceChildren();
      for (const p of perms) {
        const o = document.createElement('option');
        o.value = p;
        permList.append(o);
      }
    }
    const denyPermList = root.querySelector('#iam-deny-perms-datalist');
    if (denyPermList) {
      denyPermList.replaceChildren();
      for (const w of ['*', 'sysroot.roots.*', 'iam.*', 'volume.*', 'registry.*', 'cluster.*', ...perms]) {
        const o = document.createElement('option');
        o.value = w;
        denyPermList.append(o);
      }
    }
  }

  function renderExplainResult(box, r) {
    box.hidden = false;
    box.className = `iam-explain-box ${r.allowed ? 'allow' : 'deny'}`;
    box.replaceChildren();

    const head = el('div', 'iam-verdict-head');
    head.append(
      el('span', r.allowed ? 'iam-verdict-allow' : 'iam-verdict-deny', r.allowed ? 'ALLOW' : 'DENY'),
      el('span', r.allowed ? 'badge badge-online' : 'badge badge-danger', String(r.effect || (r.allowed ? 'ALLOW' : 'DENY'))),
      el('code', null, `${r.permission} on ${r.resource_id}`),
    );
    box.append(head);

    if (r.reason) {
      box.append(el('div', 'iam-row-sub', r.reason));
    }

    if (Array.isArray(r.matched_deny) && r.matched_deny.length) {
      const sec = el('div', 'iam-verdict-section');
      sec.append(el('div', 'iam-verdict-label', `Matched Explicit Deny (${r.matched_deny.length})`));
      for (const d of r.matched_deny) {
        const cond = d.condition ? ` · if ${d.condition}` : '';
        sec.append(el('div', 'iam-row-sub', `${d.policy_name || d.policy_id} @ ${d.resource_id} (${d.denied_permission || r.permission})${cond}`));
      }
      box.append(sec);
    }

    if (Array.isArray(r.matched_allow) && r.matched_allow.length) {
      const sec = el('div', 'iam-verdict-section');
      sec.append(el('div', 'iam-verdict-label', `Matched Allow Bindings (${r.matched_allow.length})`));
      for (const a of r.matched_allow) {
        const cond = a.condition ? ` · if ${a.condition}` : '';
        sec.append(el('div', 'iam-row-sub', `${a.principal} → ${a.role} @ ${a.resource_id}${cond}`));
      }
      box.append(sec);
    }

    if (Array.isArray(r.principals) && r.principals.length) {
      const sec = el('div', 'iam-verdict-section');
      sec.append(el('div', 'iam-verdict-label', 'Evaluated Principals'));
      const chips = el('div', 'chip-row');
      for (const p of r.principals) chips.append(el('span', 'chip', p));
      sec.append(chips);
      box.append(sec);
    }

    const tagEntries = r.effective_tags && typeof r.effective_tags === 'object'
      ? Object.entries(r.effective_tags)
      : [];
    if (tagEntries.length) {
      const sec = el('div', 'iam-verdict-section');
      sec.append(el('div', 'iam-verdict-label', 'Effective Governed Tags'));
      const chips = el('div', 'chip-row');
      for (const [k, v] of tagEntries) chips.append(el('span', 'chip', `${k}=${v}`));
      sec.append(chips);
      box.append(sec);
    }
  }

  function renderIamSection(cloud, signedIn) {
    const outCard = root.querySelector('[data-iam-signed-out]');
    const adminWrap = root.querySelector('[data-iam-admin-wrap]');
    if (!outCard || !adminWrap) return;
    const ctx = signedIn ? cloud.context : null;
    const orgs = ctx && Array.isArray(ctx.orgs) ? ctx.orgs : [];
    if (!signedIn || !orgs.length) {
      outCard.hidden = false;
      adminWrap.hidden = true;
      iamLoadedOrg = null;
      return;
    }
    outCard.hidden = true;
    adminWrap.hidden = false;

    const org = orgs.find(o => o.slug === iamOrgSlug) || orgs.find(o => o.slug === selectedOrgSlug) || orgs[0];
    const orgChanged = iamOrgSlug !== org.slug;
    iamOrgSlug = org.slug;
    if (orgChanged) {
      iamNsSlug = '';
      iamSrSlug = '';
    }

    const nss = (Array.isArray(ctx.namespaces) ? ctx.namespaces : []).filter(n => n.org_id === org.id);
    const activeNs = iamNsSlug ? nss.find(n => n.slug === iamNsSlug) || null : null;
    iamNsSlug = activeNs ? activeNs.slug : '';

    const srs = activeNs
      ? (Array.isArray(ctx.sysroots) ? ctx.sysroots : []).filter(s => s.namespace_id === activeNs.id)
      : [];
    const activeSr = iamSrSlug ? srs.find(s => s.slug === iamSrSlug) || null : null;
    iamSrSlug = activeSr ? activeSr.slug : '';

    const orgSel = root.querySelector('[data-iam-org]');
    if (orgSel) {
      orgSel.replaceChildren();
      for (const o of orgs) {
        const opt = document.createElement('option');
        opt.value = o.slug;
        opt.textContent = o.display_name && o.display_name !== o.slug ? `${o.display_name} (${o.slug})` : o.slug;
        opt.selected = o.slug === iamOrgSlug;
        orgSel.append(opt);
      }
    }

    const nsSel = root.querySelector('[data-iam-ns]');
    if (nsSel) {
      nsSel.replaceChildren();
      const allOpt = document.createElement('option');
      allOpt.value = '';
      allOpt.textContent = 'All (Organization scope)';
      allOpt.selected = !iamNsSlug;
      nsSel.append(allOpt);
      for (const n of nss) {
        const opt = document.createElement('option');
        opt.value = n.slug;
        opt.textContent = n.slug;
        opt.selected = n.slug === iamNsSlug;
        nsSel.append(opt);
      }
    }

    const srSel = root.querySelector('[data-iam-sr]');
    if (srSel) {
      srSel.replaceChildren();
      const allOpt = document.createElement('option');
      allOpt.value = '';
      allOpt.textContent = activeNs ? 'All (Namespace scope)' : 'Select a Namespace first';
      allOpt.selected = !iamSrSlug;
      srSel.append(allOpt);
      for (const s of srs) {
        const opt = document.createElement('option');
        opt.value = s.slug;
        opt.textContent = `${s.slug} [${s.backing}]`;
        opt.selected = s.slug === iamSrSlug;
        srSel.append(opt);
      }
      srSel.disabled = !activeNs || !srs.length;
    }

    const scopeId = currentIamResourceId();
    const crumb = root.querySelector('[data-iam-breadcrumb]');
    if (crumb) {
      crumb.replaceChildren();
      crumb.append(el('span', 'iam-crumb-seg', `Org: ${org.slug}`));
      if (activeNs) {
        crumb.append(el('span', 'iam-crumb-sep', '›'), el('span', 'iam-crumb-seg', `Namespace: ${activeNs.slug}`));
      }
      if (activeSr) {
        crumb.append(el('span', 'iam-crumb-sep', '›'), el('span', 'iam-crumb-seg', `Sysroot: ${activeSr.slug}`));
      }
    }
    const scopeCode = root.querySelector('[data-iam-scope-id]');
    if (scopeCode) scopeCode.textContent = scopeId;
    const tagScopeLbl = root.querySelector('[data-iam-tag-scope-label]');
    if (tagScopeLbl) tagScopeLbl.textContent = scopeId;

    syncIamScopeInputs(scopeId, orgChanged);
    populateIamDatalists(ctx, org);

    for (const pill of root.querySelectorAll('[data-iam-tab]')) {
      pill.classList.toggle('active', pill.dataset.iamTab === iamActiveTab);
    }
    for (const panel of root.querySelectorAll('[data-iam-panel]')) {
      panel.hidden = panel.dataset.iamPanel !== iamActiveTab;
    }
    for (const fbtn of root.querySelectorAll('[data-iam-bind-filter]')) {
      fbtn.classList.toggle('active', fbtn.dataset.iamBindFilter === iamBindFilter);
    }

    if (state?.section === 'iam' && iamLoadedOrg !== iamOrgSlug && !iamLoading) {
      loadIamOrgData(iamOrgSlug);
    }
    renderIamData();
  }

  async function loadIamOrgData(orgSlug) {
    if (!orgSlug) return;
    iamLoading = true;
    try {
      const [mR, gR, rR, bR, dR, tR, tbR, saR, spR, oidcR, audR] = await Promise.all([
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/members`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/groups`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/iam/roles`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/iam/bindings`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/iam/deny`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/tags/keys`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/tags/bindings`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/service-accounts`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/security-policy`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/oidc/providers`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/audit?limit=40`),
      ]);
      iamLoadedOrg = orgSlug;
      iamData = {
        epoch: bR.body?.policy_epoch || rR.body?.policy_epoch || 1,
        members: Array.isArray(mR.body?.members) ? mR.body.members : [],
        groups: Array.isArray(gR.body?.groups) ? gR.body.groups : [],
        roles: Array.isArray(rR.body?.roles) ? rR.body.roles : [],
        bindings: Array.isArray(bR.body?.bindings) ? bR.body.bindings : [],
        denies: Array.isArray(dR.body?.policies) ? dR.body.policies : [],
        tagKeys: Array.isArray(tR.body?.keys) ? tR.body.keys : [],
        tagValues: Array.isArray(tR.body?.values) ? tR.body.values : [],
        tagBindings: Array.isArray(tbR.body?.bindings) ? tbR.body.bindings : [],
        serviceAccounts: Array.isArray(saR.body?.service_accounts) ? saR.body.service_accounts : [],
        secPolicy: spR.body?.security_policy || { disable_sa_key_creation: false, sso_only: false },
        oidcProviders: Array.isArray(oidcR.body?.providers) ? oidcR.body.providers : [],
        auditEvents: Array.isArray(audR.body?.events) ? audR.body.events : [],
      };
      const ctx = state?.cloud?.context;
      const org = Array.isArray(ctx?.orgs) ? ctx.orgs.find(o => o.slug === orgSlug) : null;
      populateIamDatalists(ctx, org);
      renderIamData();
    } catch (err) {
      showToast('error', err?.message || 'Failed loading Cloud IAM data');
    } finally {
      iamLoading = false;
    }
  }

  function renderIamData() {
    const scopeId = currentIamResourceId();
    const ancestors = new Set(resourceAncestors(scopeId));
    const roleMap = new Map(iamData.roles.map(r => [r.id, r]));

    const epochBadge = root.querySelector('[data-iam-epoch-badge]');
    if (epochBadge) epochBadge.textContent = `Epoch ${iamData.epoch || 1}`;

    const setStat = (sel, val) => {
      const node = root.querySelector(sel);
      if (node) node.textContent = String(val);
    };
    setStat('[data-iam-stat-members]', iamData.members.length);
    setStat('[data-iam-stat-bindings]', iamData.bindings.length);
    setStat('[data-iam-stat-denies]', iamData.denies.length);
    setStat('[data-iam-stat-sas]', iamData.serviceAccounts.length);

    const memList = root.querySelector('[data-iam-members-list]');
    if (memList) {
      memList.replaceChildren();
      if (!iamData.members.length) {
        memList.append(el('div', 'iam-empty', 'No organization members.'));
      } else {
        const roleLabels = {
          owner: 'Owner · Full Control',
          admin: 'Admin · Org Admin',
          member: 'Member · Sysroot Writer',
          viewer: 'Viewer · Read-Only',
        };
        for (const m of iamData.members) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('span', 'iam-avatar', (m.username || '?')[0].toUpperCase()),
            el('strong', null, m.username),
          );
          main.append(title);
          main.append(el('span', 'iam-row-sub', `Cloud POSIX uid=${m.uid} · Baseline: ${roleLabels[m.role] || m.role}`));
          const acts = el('div', 'iam-row-actions');
          const badgeCls = m.role === 'owner' || m.role === 'admin' ? 'badge badge-accent' : 'badge';
          acts.append(el('span', badgeCls, m.role));
          row.append(main, acts);
          memList.append(row);
        }
      }
    }

    const rolesCount = root.querySelector('[data-iam-roles-count]');
    if (rolesCount) rolesCount.textContent = `${iamData.roles.length} role${iamData.roles.length === 1 ? '' : 's'}`;
    const roleCat = root.querySelector('[data-iam-roles-catalog]');
    if (roleCat) {
      roleCat.replaceChildren();
      if (!iamData.roles.length) {
        roleCat.append(el('div', 'iam-empty', 'No roles loaded yet.'));
      } else {
        for (const r of iamData.roles) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('strong', null, r.title || r.id),
            el('code', null, r.id),
            el('span', 'badge', r.predefined ? 'Predefined' : 'Custom'),
          );
          main.append(title);
          if (r.description) main.append(el('span', 'iam-row-sub', r.description));
          const perms = Array.isArray(r.permissions) ? r.permissions : [];
          const chips = el('div', 'chip-row iam-perm-chips');
          for (const p of perms.slice(0, 8)) chips.append(el('span', 'chip', p));
          if (perms.length > 8) chips.append(el('span', 'chip', `+${perms.length - 8} more`));
          main.append(chips);
          row.append(main);
          roleCat.append(row);
        }
      }
    }

    const roleSel = root.querySelector('[data-iam-bind-role]');
    if (roleSel && iamData.roles.length) {
      const prev = roleSel.value;
      roleSel.replaceChildren();
      for (const r of iamData.roles) {
        const opt = document.createElement('option');
        opt.value = r.id;
        const n = Array.isArray(r.permissions) ? r.permissions.length : 0;
        opt.textContent = r.title ? `${r.title} — ${r.id} (${n} perms)` : `${r.id} (${n} perms)`;
        if (r.id === prev) opt.selected = true;
        roleSel.append(opt);
      }
      updateRolePreview();
    }

    const bindList = root.querySelector('[data-iam-bindings-list]');
    if (bindList) {
      bindList.replaceChildren();
      const visibleBindings = iamBindFilter === 'scope' && scopeId
        ? iamData.bindings.filter(b => ancestors.has(b.resource_id))
        : iamData.bindings;
      if (!visibleBindings.length) {
        bindList.append(el('div', 'iam-empty', iamBindFilter === 'scope'
          ? `No IAM bindings apply to ${scopeId}.`
          : 'No IAM bindings in this organization.'));
      } else {
        for (const b of visibleBindings) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const info = describePrincipal(b.principal);
          const roleDesc = roleMap.get(b.role);
          const title = el('div', 'iam-row-title');
          title.append(
            el('span', `iam-ptype ${info.cls}`, info.kindLabel),
            el('strong', null, info.shortName),
            el('span', 'iam-row-sub', '→'),
            el('strong', null, roleDesc?.title || b.role),
            el('code', null, b.role),
          );
          main.append(title);

          const meta = el('div', 'chip-row');
          meta.append(el('span', 'chip', `scope: ${b.resource_id}`));
          if (b.synthetic) {
            meta.append(el('span', 'chip', 'Org membership'));
          } else if (b.resource_id !== scopeId && ancestors.has(b.resource_id)) {
            meta.append(el('span', 'chip', 'Inherited'));
          } else if (b.resource_id === scopeId) {
            meta.append(el('span', 'chip', 'Direct'));
          }
          if (b.condition?.expression) {
            meta.append(el('span', 'chip', `if: ${b.condition.expression}`));
          }
          main.append(meta);

          const acts = el('div', 'iam-row-actions');
          if (!b.synthetic) {
            const del = el('button', 'btn-secondary', 'Revoke');
            del.type = 'button';
            del.dataset.iamUnbindId = b.id;
            acts.append(del);
          }
          row.append(main, acts);
          bindList.append(row);
        }
      }
    }

    const denyList = root.querySelector('[data-iam-deny-list]');
    if (denyList) {
      denyList.replaceChildren();
      if (!iamData.denies.length) {
        denyList.append(el('div', 'iam-empty', 'No Explicit Deny guardrails configured.'));
      } else {
        for (const p of iamData.denies) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('span', 'badge badge-danger', 'DENY'),
            el('strong', null, p.display_name || p.id),
            el('code', null, p.resource_id),
          );
          main.append(title);
          const rules = Array.isArray(p.rules) ? p.rules : [];
          for (const rule of rules) {
            const dp = (rule.denied_principals || []).join(', ');
            const perms = (rule.denied_permissions || []).join(', ');
            const exc = (rule.exception_principals || []).length
              ? ` · except ${rule.exception_principals.join(', ')}`
              : '';
            const cond = rule.condition?.expression ? ` · if ${rule.condition.expression}` : '';
            main.append(el('span', 'iam-row-sub', `Blocks [${perms}] for [${dp}]${exc}${cond}`));
          }
          const acts = el('div', 'iam-row-actions');
          const del = el('button', 'btn-secondary', 'Delete');
          del.type = 'button';
          del.dataset.iamDenyDel = p.id;
          acts.append(del);
          row.append(main, acts);
          denyList.append(row);
        }
      }
    }

    const tagBindKeySel = root.querySelector('[data-iam-tag-bind-key]');
    if (tagBindKeySel) {
      const prevKey = tagBindKeySel.value;
      tagBindKeySel.replaceChildren();
      if (!iamData.tagKeys.length) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = 'No tag keys yet';
        tagBindKeySel.append(opt);
        tagBindKeySel.disabled = true;
      } else {
        for (const k of iamData.tagKeys) {
          const opt = document.createElement('option');
          opt.value = k.short_name;
          opt.textContent = k.short_name;
          if (k.short_name === prevKey) opt.selected = true;
          tagBindKeySel.append(opt);
        }
        tagBindKeySel.disabled = false;
      }
      updateTagAttachValues();
    }

    const tagAttachedList = root.querySelector('[data-iam-tag-attached-list]');
    if (tagAttachedList) {
      tagAttachedList.replaceChildren();
      const effectiveByKey = new Map();
      const order = resourceAncestors(scopeId);
      for (const anc of order) {
        for (const tb of iamData.tagBindings) {
          if (tb.resource_id === anc) {
            effectiveByKey.set(tb.key_short_name, tb);
          }
        }
      }
      const attached = [...effectiveByKey.values()];
      if (!attached.length) {
        tagAttachedList.append(el('div', 'iam-empty', `No governed tags attached to or inherited by ${scopeId}.`));
      } else {
        for (const tb of attached) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const isDirect = tb.resource_id === scopeId;
          const title = el('div', 'iam-row-title');
          title.append(
            el('code', null, `${tb.key_short_name}=${tb.value_short_name}`),
            el('span', isDirect ? 'badge badge-accent' : 'badge', isDirect ? 'Direct' : `Inherited from ${tb.resource_id}`),
          );
          main.append(title);
          const acts = el('div', 'iam-row-actions');
          if (isDirect) {
            const det = el('button', 'btn-secondary', 'Detach');
            det.type = 'button';
            det.dataset.iamTagUnbindKey = tb.key_short_name;
            det.dataset.iamTagUnbindRes = tb.resource_id;
            acts.append(det);
          }
          row.append(main, acts);
          tagAttachedList.append(row);
        }
      }
    }

    const tagsList = root.querySelector('[data-iam-tags-list]');
    if (tagsList) {
      tagsList.replaceChildren();
      if (!iamData.tagKeys.length) {
        tagsList.append(el('div', 'iam-empty', 'No governed tag keys defined yet.'));
      } else {
        for (const k of iamData.tagKeys) {
          const vals = iamData.tagValues
            .filter(v => v.key_short_name === k.short_name)
            .map(v => v.short_name);
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          main.append(el('strong', null, k.short_name));
          if (vals.length) {
            const chips = el('div', 'chip-row');
            for (const v of vals) chips.append(el('span', 'chip', `${k.short_name}=${v}`));
            main.append(chips);
          } else {
            main.append(el('span', 'iam-row-sub', 'No allowed values yet'));
          }
          row.append(main);
          tagsList.append(row);
        }
      }
    }

    const saList = root.querySelector('[data-iam-sa-list]');
    if (saList) {
      saList.replaceChildren();
      if (!iamData.serviceAccounts.length) {
        saList.append(el('div', 'iam-empty', 'No service accounts in this organization.'));
      } else {
        for (const sa of iamData.serviceAccounts) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('span', 'iam-ptype iam-ptype-sa', 'SA'),
            el('strong', null, `${sa.slug} (${sa.disabled ? 'disabled' : 'active'})`),
            el('span', sa.disabled ? 'badge badge-danger' : 'badge badge-online', sa.disabled ? 'Disabled' : 'Active'),
          );
          main.append(title);
          main.append(el('span', 'iam-row-sub', `${sa.email} · posix_uid=${sa.posix_uid}`));
          const acts = el('div', 'iam-row-actions');
          const keyBtn = el('button', 'btn-secondary', 'Generate PQC Key');
          keyBtn.type = 'button';
          keyBtn.dataset.iamSaKeygen = sa.slug;
          const tokBtn = el('button', 'btn-secondary', 'Mint Token');
          tokBtn.type = 'button';
          tokBtn.dataset.iamSaToken = sa.slug;
          const togBtn = el('button', 'btn-secondary', sa.disabled ? 'Enable' : 'Disable');
          togBtn.type = 'button';
          togBtn.dataset.iamSaToggle = sa.slug;
          togBtn.dataset.iamSaDisabled = String(Boolean(sa.disabled));
          acts.append(keyBtn, tokBtn, togBtn);
          row.append(main, acts);
          saList.append(row);
        }
      }
    }

    const noKeysBtn = root.querySelector('[data-iam-sec-nokeys]');
    if (noKeysBtn) noKeysBtn.setAttribute('aria-checked', String(Boolean(iamData.secPolicy?.disable_sa_key_creation)));
    const ssoBtn = root.querySelector('[data-iam-sec-sso]');
    if (ssoBtn) ssoBtn.setAttribute('aria-checked', String(Boolean(iamData.secPolicy?.sso_only)));

    ensureOidcCreateForm();
    const oidcList = root.querySelector('[data-iam-oidc-list]');
    if (oidcList) {
      oidcList.replaceChildren();
      if (!iamData.oidcProviders.length) {
        oidcList.append(el('div', 'iam-empty', 'No organization OIDC providers configured.'));
      } else {
        for (const p of iamData.oidcProviders) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('strong', null, `${p.display_name || p.slug} (${p.slug})`),
            el(
              'span',
              p.allow_classical_rsa ? 'badge badge-accent' : 'badge badge-online',
              p.allow_classical_rsa ? 'ML-DSA-87 + RSA opt-in' : 'Pure ML-DSA-87',
            ),
          );
          main.append(title);
          main.append(el('span', 'iam-row-sub', `${p.issuer}${p.verified_domain ? ` · domain=${p.verified_domain}` : ''}`));
          const acts = el('div', 'iam-row-actions');
          const rsaBtn = el('button', 'btn-secondary', p.allow_classical_rsa ? 'Enforce ML-DSA-87 Only' : 'Allow Classical RSA');
          rsaBtn.type = 'button';
          rsaBtn.dataset.iamOidcToggleRsa = p.slug;
          acts.append(
            rsaBtn,
            el('span', p.enabled ? 'badge badge-online' : 'badge', p.enabled ? 'enabled' : 'disabled'),
          );
          row.append(main, acts);
          oidcList.append(row);
        }
      }
    }

    const auditList = root.querySelector('[data-iam-audit-list]');
    if (auditList) {
      auditList.replaceChildren();
      const q = iamAuditQuery.trim().toLowerCase();
      const events = q
        ? iamData.auditEvents.filter(ev =>
            `${ev.action || ''} ${ev.actor_principal || ''} ${ev.resource_id || ''} ${ev.detail || ''} ${ev.decision || ''}`
              .toLowerCase()
              .includes(q))
        : iamData.auditEvents;
      if (!events.length) {
        auditList.append(el('div', 'iam-empty', q ? 'No audit events match this filter.' : 'No audit events recorded yet.'));
      } else {
        for (const ev of events) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('span', 'badge', `#${ev.seq}`),
            el('strong', null, ev.action),
          );
          main.append(title);
          main.append(el('span', 'iam-row-sub', `${ev.actor_principal} → ${ev.resource_id}${ev.detail ? ` · ${ev.detail}` : ''}`));
          const dec = String(ev.decision || '').toLowerCase();
          const decCls = dec === 'allow' ? 'badge badge-online' : (dec === 'deny' ? 'badge badge-danger' : 'badge');
          row.append(main, el('span', decCls, ev.decision));
          auditList.append(row);
        }
      }
    }
  }

  function ensureVaultCard() {
    let card = root.querySelector('[data-vault-card]');
    if (card) return card;
    const accountsPane = root.querySelector('#settings-pane-accounts');
    if (!accountsPane) return null;

    card = el('article', 'card');
    card.dataset.vaultCard = '1';

    const head = el('header', 'card-head');
    const titleWrap = el('div');
    titleWrap.append(
      el('h2', null, 'Post-Quantum Vault Custody (CNSA 2.0)'),
      el('p', 'card-sub', 'ML-KEM-1024 + ML-DSA-87 user secrets stay in dedicated kernel Worker memory; optional split-share reload wrapping protects against storage-only or server-only compromise.'),
    );
    const badge = el('span', 'badge', 'Signed out');
    badge.dataset.vaultBadge = '1';
    head.append(titleWrap, badge);
    card.append(head);

    const statusErrBanner = el('div', 'banner banner-error');
    statusErrBanner.setAttribute('role', 'alert');
    statusErrBanner.dataset.vaultStatusError = '1';
    statusErrBanner.hidden = true;
    card.append(statusErrBanner);

    const meta = el('dl', 'meta-grid');
    meta.dataset.vaultMeta = '1';
    card.append(meta);

    // Subtle non-intrusive reminder row when recovery key for `(user_id, key_version)` is unverified
    const reminderRow = el('div', 'sysroot-admin-row');
    reminderRow.dataset.vaultRecoveryReminder = '1';
    reminderRow.hidden = true;
    const remText = el('div');
    const remBadge = el('span', 'badge badge-accent', 'Recovery key unverified');
    remBadge.style.marginRight = '8px';
    remText.append(
      remBadge,
      el('span', 'card-sub', 'Confirm your saved offline recovery key with a quick client-side check.'),
    );
    const remBtn = el('button', 'btn-secondary', 'Verify in Security…');
    remBtn.type = 'button';
    remBtn.dataset.vaultOpenSecurity = '1';
    reminderRow.append(remText, remBtn);
    card.append(reminderRow);

    // Enroll vault (shown when signedIn && keyless)
    const enrollBox = el('div', 'iam-inline-form');
    enrollBox.dataset.vaultEnrollBox = '1';
    enrollBox.hidden = true;
    const enrollPass = document.createElement('input');
    enrollPass.type = 'password';
    enrollPass.placeholder = 'New vault passphrase';
    enrollPass.autocomplete = 'new-password';
    enrollPass.dataset.vaultEnrollPass = '1';
    const enrollBtn = el('button', 'btn-primary', 'Enroll Vault & Show Recovery Key');
    enrollBtn.type = 'button';
    enrollBtn.dataset.vaultEnrollBtn = '1';
    enrollBox.append(enrollPass, enrollBtn);
    card.append(enrollBox);

    // Unlock vault (shown when signedIn && !keyless && !vault_unlocked)
    const unlockBox = el('div', 'iam-inline-form');
    unlockBox.dataset.vaultUnlockBox = '1';
    unlockBox.hidden = true;
    const unlockPass = document.createElement('input');
    unlockPass.type = 'password';
    unlockPass.placeholder = 'Vault passphrase';
    unlockPass.autocomplete = 'current-password';
    unlockPass.dataset.vaultUnlockPass = '1';
    const unlockBtn = el('button', 'btn-primary', 'Unlock Vault');
    unlockBtn.type = 'button';
    unlockBtn.dataset.vaultUnlockBtn = '1';
    unlockBox.append(unlockPass, unlockBtn);
    card.append(unlockBox);

    // Lock vault (shown when signedIn && !keyless && vault_unlocked)
    const lockBox = el('div', 'card-actions');
    lockBox.dataset.vaultLockBox = '1';
    lockBox.hidden = true;
    const lockBtn = el('button', 'btn-secondary', 'Lock Vault & Zeroize Memory');
    lockBtn.type = 'button';
    lockBtn.dataset.vaultLockBtn = '1';
    lockBox.append(lockBtn);
    card.append(lockBox);

    // Strict volatile-only reload toggle (Decision 3)
    const prefList = el('div', 'pref-list');
    const prefRow = el('div', 'pref-row');
    const prefText = el('div');
    prefText.append(
      el('strong', null, 'Strict volatile-only key custody'),
      el('p', 'pref-desc', 'Clears server unlock share and IndexedDB wrap blob immediately. Requires vault passphrase re-entry after every page reload.'),
    );
    const volSwitch = el('button', 'switch');
    volSwitch.type = 'button';
    volSwitch.setAttribute('role', 'switch');
    volSwitch.setAttribute('aria-checked', 'false');
    volSwitch.setAttribute('aria-label', 'Strict volatile-only key custody');
    volSwitch.dataset.vaultStrictVolatile = '1';
    volSwitch.append(el('span', 'switch-thumb'));
    prefRow.append(prefText, volSwitch);
    prefList.append(prefRow);
    card.append(prefList);

    // Change Password form (signed-in, non-keyless)
    const pwDetails = el('details', 'vault-details');
    pwDetails.dataset.vaultPwSection = '1';
    const pwSummary = el('summary', 'vault-summary');
    pwSummary.append(el('span', null, 'Change Cloud Password (Signed Re-Auth)'));
    pwDetails.append(pwSummary);
    const pwForm = el('div', 'iam-inline-form');
    const pwOld = document.createElement('input');
    pwOld.type = 'password';
    pwOld.placeholder = 'Current password';
    pwOld.autocomplete = 'current-password';
    pwOld.dataset.vaultPwOld = '1';
    const pwNew = document.createElement('input');
    pwNew.type = 'password';
    pwNew.placeholder = 'New password';
    pwNew.autocomplete = 'new-password';
    pwNew.dataset.vaultPwNew = '1';
    const pwBtn = el('button', 'btn-secondary', 'Update Password');
    pwBtn.type = 'button';
    pwBtn.dataset.vaultPwSubmit = '1';
    pwForm.append(pwOld, pwNew, pwBtn);
    pwDetails.append(pwForm);
    card.append(pwDetails);

    // 2-Step Signed Recovery form (available signed-in or signed-out)
    const recDetails = el('details', 'vault-details');
    recDetails.dataset.vaultRecSection = '1';
    const recSummary = el('summary', 'vault-summary');
    recSummary.append(el('span', null, 'Recover Account with Recovery Key'));
    recDetails.append(recSummary);
    const recForm = el('div', 'iam-inline-form');
    const recUser = document.createElement('input');
    recUser.type = 'text';
    recUser.placeholder = 'Cloud username';
    recUser.autocomplete = 'username';
    recUser.dataset.vaultRecUser = '1';
    const recKey = document.createElement('input');
    recKey.type = 'text';
    recKey.placeholder = 'Recovery key (XXXXXXXX-XXXXXXXX-…)';
    recKey.autocomplete = 'off';
    recKey.dataset.vaultRecKey = '1';
    const recNewPw = document.createElement('input');
    recNewPw.type = 'password';
    recNewPw.placeholder = 'New password';
    recNewPw.autocomplete = 'new-password';
    recNewPw.dataset.vaultRecNewpw = '1';
    const recBtn = el('button', 'btn-danger', 'Recover Password');
    recBtn.type = 'button';
    recBtn.dataset.vaultRecSubmit = '1';
    recForm.append(recUser, recKey, recNewPw, recBtn);
    recDetails.append(recForm);
    card.append(recDetails);

    // Identity Key Rotation form
    const rotDetails = el('details', 'vault-details');
    rotDetails.dataset.vaultRotSection = '1';
    const rotSummary = el('summary', 'vault-summary');
    rotSummary.append(el('span', null, 'Rotate Identity Keys (ML-KEM-1024 + ML-DSA-87)'));
    rotDetails.append(rotSummary);
    const rotForm = el('div', 'iam-inline-form');
    const rotPass = document.createElement('input');
    rotPass.type = 'password';
    rotPass.placeholder = 'Current password';
    rotPass.autocomplete = 'current-password';
    rotPass.dataset.vaultRotPass = '1';
    const rotRk = document.createElement('input');
    rotRk.type = 'text';
    rotRk.placeholder = 'Recovery key';
    rotRk.autocomplete = 'off';
    rotRk.dataset.vaultRotRk = '1';
    const rotBtn = el('button', 'btn-secondary', 'Rotate Identity');
    rotBtn.type = 'button';
    rotBtn.dataset.vaultRotSubmit = '1';
    rotForm.append(rotPass, rotRk, rotBtn);
    rotDetails.append(rotForm);
    card.append(rotDetails);

    const sysrootsCard = accountsPane.querySelector('[data-sysroots-card]');
    if (sysrootsCard) accountsPane.insertBefore(card, sysrootsCard);
    else accountsPane.append(card);
    return card;
  }

  function renderVaultCard(cloud, signedIn, busy) {
    const card = ensureVaultCard();
    if (!card) return;
    const keyless = Boolean(cloud?.keyless);
    const unlocked = Boolean(cloud?.vault_unlocked);
    const strictVolatile = Boolean(cloud?.strict_volatile);
    const statusError = typeof cloud?.vault_status_error === 'string' && cloud.vault_status_error.trim()
      ? cloud.vault_status_error.trim()
      : '';
    const statusCode = typeof cloud?.vault_status_code === 'string' ? cloud.vault_status_code.trim() : '';
    const isIntegrityError = statusCode === 'vault_storage_integrity_error';

    // Codex L1: Surface non-2xx `/api/cloud-auth/status` errors (especially HTTP 500
    // `vault_storage_integrity_error`) explicitly instead of silently claiming "Unlocked in Kernel"!
    const statusErrBanner = card.querySelector('[data-vault-status-error]');
    if (statusErrBanner) {
      if (signedIn && statusError) {
        statusErrBanner.hidden = false;
        statusErrBanner.textContent = isIntegrityError
          ? `Vault storage integrity error (${statusCode}): ${statusError}`
          : `Vault status error${statusCode ? ` (${statusCode})` : ''}: ${statusError}`;
      } else {
        statusErrBanner.hidden = true;
        statusErrBanner.textContent = '';
      }
    }

    const badge = card.querySelector('[data-vault-badge]');
    if (badge) {
      if (!signedIn) {
        badge.textContent = 'Signed out';
        badge.className = 'badge';
      } else if (statusError) {
        badge.textContent = isIntegrityError ? 'Storage Integrity Error' : 'Vault Status Error';
        badge.className = 'badge badge-danger';
      } else if (keyless) {
        badge.textContent = 'Keyless — Enroll Required';
        badge.className = 'badge badge-accent';
      } else if (unlocked) {
        badge.textContent = 'Unlocked in Kernel';
        badge.className = 'badge badge-online';
      } else {
        badge.textContent = 'Locked';
        badge.className = 'badge';
      }
    }

    const meta = card.querySelector('[data-vault-meta]');
    if (meta) {
      const rows = [
        ['Vault User ID', cloud?.user_id || '—'],
        ['Key Version', cloud?.key_version ? `v${cloud.key_version}` : '—'],
        ['Reload Custody', strictVolatile ? 'Strict volatile-only (re-enter passphrase on reload)' : 'Split-share IDB wrap (30 min idle auto-lock)'],
      ];
      if (signedIn && statusError) {
        rows.push(['Server Vault Status', statusCode || 'error']);
        if (unlocked) {
          rows.push(['Kernel Worker Custody', 'Unlocked in RAM (server vault status check failed)']);
        }
      }
      renderMeta(meta, rows);
    }

    const reminderRow = card.querySelector('[data-vault-recovery-reminder]');
    if (reminderRow) {
      const hasEnrolled = signedIn && !keyless && Boolean(cloud?.user_id) && Number(cloud?.key_version) >= 1;
      const verifiedAt = hasEnrolled ? readRecoveryVerifiedAt(cloud) : null;
      reminderRow.hidden = !(hasEnrolled && !verifiedAt);
    }

    const enrollBox = card.querySelector('[data-vault-enroll-box]');
    const unlockBox = card.querySelector('[data-vault-unlock-box]');
    const lockBox = card.querySelector('[data-vault-lock-box]');
    const pwSection = card.querySelector('[data-vault-pw-section]');
    const rotSection = card.querySelector('[data-vault-rot-section]');
    if (enrollBox) enrollBox.hidden = !(signedIn && keyless);
    if (unlockBox) unlockBox.hidden = !(signedIn && !keyless && !unlocked);
    if (lockBox) lockBox.hidden = !(signedIn && !keyless && unlocked);
    if (pwSection) pwSection.hidden = !(signedIn && !keyless);
    if (rotSection) rotSection.hidden = !(signedIn && !keyless);

    const volSwitch = card.querySelector('[data-vault-strict-volatile]');
    if (volSwitch) {
      volSwitch.setAttribute('aria-checked', String(strictVolatile));
      volSwitch.disabled = busy;
    }
    for (const btn of card.querySelectorAll('button')) {
      if (btn !== volSwitch) btn.disabled = busy;
    }
  }

  function renderSecuritySection(cloud, signedIn, busy) {
    const keyless = Boolean(cloud?.keyless);
    const hasEnrolled = signedIn && !keyless && Boolean(cloud?.user_id) && Number(cloud?.key_version) >= 1;
    const verifiedAt = hasEnrolled ? readRecoveryVerifiedAt(cloud) : null;
    const needsReminder = hasEnrolled && !verifiedAt;

    const navBadge = root.querySelector('[data-security-nav-badge]');
    if (navBadge) navBadge.hidden = !needsReminder;

    const signedOutCard = root.querySelector('[data-security-signed-out]');
    const keylessCard = root.querySelector('[data-security-keyless]');
    const statusCard = root.querySelector('[data-security-recovery-card]');
    const verifyPanel = root.querySelector('[data-recovery-verify-panel]');
    const rotatePanel = root.querySelector('[data-recovery-rotate-panel]');
    if (signedOutCard) signedOutCard.hidden = signedIn;
    if (keylessCard) keylessCard.hidden = !(signedIn && keyless);
    if (statusCard) statusCard.hidden = !hasEnrolled;
    if (verifyPanel) verifyPanel.hidden = !hasEnrolled;
    if (rotatePanel) rotatePanel.hidden = !hasEnrolled;

    if (!hasEnrolled) return;

    const remBadge = root.querySelector('[data-recovery-reminder-badge]');
    if (remBadge) {
      if (verifiedAt) {
        remBadge.textContent = 'Verified locally';
        remBadge.className = 'badge badge-online';
        remBadge.title = `Verified on this device at ${verifiedAt}`;
      } else {
        remBadge.textContent = 'Not yet verified locally';
        remBadge.className = 'badge badge-accent';
        remBadge.title = 'Run a client-side dry-run check to confirm your saved recovery key.';
      }
    }

    const remNote = root.querySelector('[data-recovery-reminder-note]');
    if (remNote) {
      remNote.hidden = Boolean(verifiedAt);
    }

    const meta = root.querySelector('[data-recovery-meta]');
    if (meta) {
      renderMeta(meta, [
        ['Cloud account', cloud.cloud_user || '—'],
        ['Vault User ID', cloud.user_id || '—'],
        ['Key Version', cloud.key_version ? `v${cloud.key_version}` : '—'],
        ['Local Verification', verifiedAt ? `Verified (${verifiedAt.slice(0, 10)})` : 'Pending dry-run check', verifiedAt || ''],
      ]);
    }

    const statusEl = root.querySelector('[data-recovery-verify-status]');
    if (statusEl) {
      if (recoveryVerifyFeedback && recoveryVerifyFeedback.text) {
        statusEl.hidden = false;
        statusEl.textContent = recoveryVerifyFeedback.text;
        statusEl.style.color = recoveryVerifyFeedback.ok ? 'var(--success)' : 'var(--danger)';
      } else {
        statusEl.hidden = true;
        statusEl.textContent = '';
      }
    }

    const verifyBtn = root.querySelector('[data-recovery-verify-btn]');
    const verifyInp = root.querySelector('[data-recovery-verify-input]');
    if (verifyBtn) {
      verifyBtn.disabled = busy;
      verifyBtn.textContent = busy && pendingRecoveryVerify ? 'Verifying…' : 'Verify my recovery key';
    }
    if (verifyInp) verifyInp.disabled = busy;

    const rotBtn = root.querySelector('[data-recovery-rotate-btn]');
    const rotPass = root.querySelector('[data-recovery-rotate-pass]');
    const rotRk = root.querySelector('[data-recovery-rotate-rk]');
    if (rotBtn) {
      rotBtn.disabled = busy;
      rotBtn.textContent = busy && pendingRecoveryRotate ? 'Rotating…' : 'Rotate identity keys';
    }
    if (rotPass) rotPass.disabled = busy;
    if (rotRk) rotRk.disabled = busy;
  }

  function ensureOidcCreateForm() {
    const oidcList = root.querySelector('[data-iam-oidc-list]');
    if (!oidcList || root.querySelector('[data-iam-oidc-form]')) return;
    const form = el('div', 'iam-grant-panel iam-inline-form');
    form.dataset.iamOidcForm = '1';
    const slugInp = document.createElement('input');
    slugInp.type = 'text';
    slugInp.placeholder = 'Provider slug (e.g. corp-idp)';
    slugInp.autocomplete = 'off';
    slugInp.dataset.iamOidcSlug = '1';
    const issInp = document.createElement('input');
    issInp.type = 'text';
    issInp.placeholder = 'Issuer URL (https://idp.example)';
    issInp.autocomplete = 'off';
    issInp.dataset.iamOidcIssuer = '1';
    const cidInp = document.createElement('input');
    cidInp.type = 'text';
    cidInp.placeholder = 'Client ID';
    cidInp.autocomplete = 'off';
    cidInp.dataset.iamOidcClientId = '1';
    const jwksInp = document.createElement('input');
    jwksInp.type = 'text';
    jwksInp.placeholder = 'JWKS URL (provide JWKS URL or Static JWKS JSON below)';
    jwksInp.autocomplete = 'off';
    jwksInp.dataset.iamOidcJwksUri = '1';
    const staticJwksInp = document.createElement('textarea');
    staticJwksInp.rows = 3;
    staticJwksInp.spellcheck = false;
    staticJwksInp.placeholder = 'Static JWKS JSON (e.g. {"keys":[...]} — required if JWKS URL is blank)';
    staticJwksInp.dataset.iamOidcStaticJwks = '1';
    const rsaLabel = el('label', 'check-row');
    const rsaChk = document.createElement('input');
    rsaChk.type = 'checkbox';
    rsaChk.checked = false;
    rsaChk.dataset.iamOidcAllowRsa = '1';
    rsaLabel.append(rsaChk, el('span', null, 'Allow classical RSA (PS384/RS384/RS256 opt-in; default ML-DSA-87 only)'));
    const saveBtn = el('button', 'btn-primary', '+ Save OIDC Provider');
    saveBtn.type = 'button';
    saveBtn.dataset.iamOidcSave = '1';
    form.append(slugInp, issInp, cidInp, jwksInp, staticJwksInp, rsaLabel, saveBtn);
    oidcList.parentNode.insertBefore(form, oidcList);
  }

  function getSelectedSysrootRecord(ctx) {
    if (!ctx) return null;
    const orgs = Array.isArray(ctx.orgs) ? ctx.orgs : [];
    const org = orgs.find(o => o.slug === selectedOrgSlug) || orgs[0] || null;
    if (!org) return null;
    selectedOrgSlug = org.slug;
    const nss = (Array.isArray(ctx.namespaces) ? ctx.namespaces : []).filter(n => n.org_id === org.id);
    const ns = nss.find(n => n.slug === selectedNsSlug) || nss[0] || null;
    if (!ns) return null;
    selectedNsSlug = ns.slug;
    const srs = (Array.isArray(ctx.sysroots) ? ctx.sysroots : []).filter(s => s.namespace_id === ns.id);
    if (pendingSelectSrSlug && srs.some(s => s.slug === pendingSelectSrSlug)) {
      selectedSrSlug = pendingSelectSrSlug;
      pendingSelectSrSlug = null;
    }
    const sr = srs.find(s => s.slug === selectedSrSlug) || srs[0] || null;
    selectedSrSlug = sr ? sr.slug : null;
    return { org, ns, sr, orgs, nss, srs };
  }

  function renderSysrootsCard(cloud, signedIn, busy) {
    const card = root.querySelector('[data-sysroots-card]');
    if (!card) return;
    const ctx = signedIn ? cloud.context : null;
    card.hidden = !ctx;
    if (!ctx) return;

    const sel = getSelectedSysrootRecord(ctx);
    const orgSel = root.querySelector('[data-sr-org]');
    const nsSel = root.querySelector('[data-sr-ns]');
    const srSel = root.querySelector('[data-sr-select]');

    if (orgSel && sel) {
      orgSel.replaceChildren();
      for (const o of sel.orgs) {
        const opt = document.createElement('option');
        opt.value = o.slug;
        opt.textContent = o.display_name && o.display_name !== o.slug ? `${o.display_name} (${o.slug})` : o.slug;
        opt.selected = o.slug === sel.org.slug;
        orgSel.append(opt);
      }
      orgSel.disabled = busy;
    }
    if (nsSel && sel) {
      nsSel.replaceChildren();
      for (const n of sel.nss) {
        const opt = document.createElement('option');
        opt.value = n.slug;
        opt.textContent = n.slug;
        opt.selected = n.slug === sel.ns.slug;
        nsSel.append(opt);
      }
      nsSel.disabled = busy;
    }
    if (srSel && sel) {
      srSel.replaceChildren();
      if (!sel.srs.length) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = 'No sysroots in namespace';
        srSel.append(opt);
        srSel.disabled = true;
      } else {
        for (const s of sel.srs) {
          const opt = document.createElement('option');
          const bootFlag = s.labels?.['os.bootable'];
          const isBoot = typeof bootFlag === 'string' && (bootFlag.toLowerCase() === 'true' || bootFlag === '1');
          opt.value = s.slug;
          opt.textContent = `${s.slug} [${s.backing} · ${isBoot ? 'Bootable OS' : 'Data'}]`;
          opt.selected = sel.sr && s.slug === sel.sr.slug;
          srSel.append(opt);
        }
        srSel.disabled = busy;
      }
    }

    const membership = sel && Array.isArray(ctx.memberships)
      ? ctx.memberships.find(m => m.org_id === sel.org.id)
      : null;
    const roleBadge = root.querySelector('[data-sr-role-badge]');
    if (roleBadge) {
      roleBadge.textContent = membership ? `Role: ${membership.role}` : 'member';
    }

    const selectedBootFlag = sel?.sr?.labels?.['os.bootable'];
    const selectedIsBootable = typeof selectedBootFlag === 'string'
      && (selectedBootFlag.toLowerCase() === 'true' || selectedBootFlag === '1');

    const metaChips = root.querySelector('[data-sr-meta-chips]');
    if (metaChips) {
      metaChips.replaceChildren();
      if (sel?.sr) {
        const sr = sel.sr;
        metaChips.append(el('span', selectedIsBootable ? 'chip chip-ok' : 'chip', selectedIsBootable ? 'Bootable OS' : 'Data Volume'));
        metaChips.append(el('span', 'chip', `engine: ${sr.backing}`));
        metaChips.append(el('span', 'chip', sr.id));
        const mp = sr.id === ctx.default_sysroot_id
          ? '/mnt/cloud'
          : `/mnt/sysroots/${sr.org_slug}/${sr.namespace_slug}/${sr.slug}`;
        metaChips.append(el('span', 'chip', `attach: ${mp}`));
        if (sr.image_ref) metaChips.append(el('span', 'chip', `image: ${sr.image_ref}`));
        if (sr.labels && typeof sr.labels === 'object') {
          for (const [k, v] of Object.entries(sr.labels)) {
            metaChips.append(el('span', 'chip', `${k}=${v}`));
          }
        }
      } else {
        metaChips.append(el('span', 'chip', 'Create a sysroot in this namespace to attach it.'));
      }
    }

    const loaderDefault = state?.boot?.loader_default || '';
    const cloudDefaultActive = typeof loaderDefault === 'string' && loaderDefault.startsWith('os-cloud-');
    const bootBanner = root.querySelector('[data-sr-boot-banner]');
    if (bootBanner) {
      bootBanner.hidden = !cloudDefaultActive;
      if (cloudDefaultActive) {
        bootBanner.textContent = `Default /boot entry: ${loaderDefault} — reboot to boot into this Cloud sysroot as /.`;
      }
    }

    const canWrite = !membership || membership.role !== 'viewer';
    const attachBtn = root.querySelector('[data-sr-attach]');
    const bootstrapBtn = root.querySelector('[data-sr-bootstrap]');
    const addBootBtn = root.querySelector('[data-sr-add-boot]');
    const resetLocalBootBtn = root.querySelector('[data-sr-reset-local-boot]');
    const toggleCreateBtn = root.querySelector('[data-sr-toggle-create]');
    if (attachBtn) attachBtn.disabled = busy || !sel?.sr;
    if (bootstrapBtn) {
      bootstrapBtn.hidden = !sel?.sr || selectedIsBootable || !canWrite || sel.sr.backing === 'oci';
      bootstrapBtn.disabled = busy || !sel?.sr;
    }
    if (addBootBtn) {
      addBootBtn.hidden = !sel?.sr || !selectedIsBootable;
      addBootBtn.disabled = busy || !sel?.sr;
    }
    if (resetLocalBootBtn) {
      resetLocalBootBtn.hidden = !cloudDefaultActive;
      resetLocalBootBtn.disabled = busy;
    }
    if (toggleCreateBtn) {
      toggleCreateBtn.disabled = busy || !canWrite;
    }

    const createForm = root.querySelector('[data-sr-create-form]');
    if (createForm) createForm.hidden = !showCreateForm;

    const bgRow = root.querySelector('[data-break-glass-row]');
    if (bgRow) {
      bgRow.hidden = !ctx.can_manage_break_glass;
      const bgStatus = root.querySelector('[data-break-glass-status]');
      const bgBtn = root.querySelector('[data-break-glass-toggle]');
      if (bgStatus) {
        bgStatus.textContent = ctx.break_glass_disabled
          ? 'Disabled — root cloud sign-in is locked out'
          : 'Enabled — bootstrap root cloud sign-in allowed';
      }
      if (bgBtn) {
        bgBtn.disabled = busy;
        bgBtn.textContent = ctx.break_glass_disabled ? 'Re-enable break-glass' : 'Disable break-glass';
      }
    }
  }

  function triggerSignIn() {
    if (!signinForm) return;
    const userInput = signinForm.querySelector('#cloud-auth-user');
    const passInput = signinForm.querySelector('#cloud-auth-pass');
    const username = (userInput?.value || '').trim();
    const password = passInput?.value || '';
    if (!username || !password) return;
    if (passInput) passInput.value = '';
    send({
      t: 'cloud_sign_in',
      username,
      password,
      scope: buildScopeFromForm(signinForm),
    });
  }

  function triggerRegister() {
    if (!signinForm) return;
    const cloud = state?.cloud || {};
    const regMode = normalizeRegistrationMode(cloud.registration_mode);
    if (!(regMode === 'open' && cloud.registration_enabled === true)) {
      showToast('error', registrationDisabledNote(regMode));
      return;
    }
    const userInput = signinForm.querySelector('#cloud-auth-user');
    const passInput = signinForm.querySelector('#cloud-auth-pass');
    const confirmInput = signinForm.querySelector('#cloud-auth-pass-confirm');
    const username = (userInput?.value || '').trim();
    const password = passInput?.value || '';
    const confirm = confirmInput?.value || '';
    if (!CLOUD_USERNAME_RE.test(username)) {
      showToast('error', 'Username must start with a lowercase letter and use 1–32 lowercase letters, digits, "_" or "-".');
      return;
    }
    if (isReservedCloudUsername(username)) {
      showToast('error', 'Username is reserved.');
      return;
    }
    if (!password) {
      showToast('error', 'Enter a Cloud password.');
      return;
    }
    if (password.includes('\0') || new TextEncoder().encode(password).length > 512) {
      showToast('error', 'Cloud password must be at most 512 UTF-8 bytes and contain no NUL characters.');
      return;
    }
    if (password !== confirm) {
      showToast('error', 'Passwords do not match.');
      return;
    }
    if (passInput) passInput.value = '';
    if (confirmInput) confirmInput.value = '';
    send({
      t: 'cloud_register',
      username,
      password,
      scope: buildScopeFromForm(signinForm),
    });
  }

  root.addEventListener('click', e => {
    const closeBtn = e.target.closest('[data-toast-close]');
    if (closeBtn) {
      const which = closeBtn.dataset.toastClose;
      if (which === 'error') {
        const el = root.querySelector('[data-error-toast]');
        if (el) el.hidden = true;
      } else if (which === 'notice') {
        const el = root.querySelector('[data-notice-toast]');
        if (el) el.hidden = true;
        if (noticeTimer) { clearTimeout(noticeTimer); noticeTimer = null; }
      }
      return;
    }
    const tab = e.target.closest('.settings-nav [role="tab"]');
    if (tab && tab.dataset.section) {
      if (tab.dataset.section === 'security') {
        localSection = 'security';
        render();
      } else {
        localSection = null;
        send({ t: 'select_section', section: tab.dataset.section });
      }
      return;
    }
    if (e.target.closest('[data-security-go-accounts]')) {
      localSection = null;
      send({ t: 'select_section', section: 'accounts' });
      return;
    }
    if (e.target.closest('[data-vault-open-security]')) {
      localSection = 'security';
      render();
      return;
    }
    const actionBtn = e.target.closest('[data-action]');
    if (actionBtn) {
      const action = actionBtn.dataset.action;
      if (action === 'refresh') send({ t: 'refresh' });
      else if (action === 'switch-user') send({ t: 'switch_local_user' });
      else if (action === 'open-mounts') send({ t: 'open_mounts', tab: 'mounted' });
      return;
    }
    const authTabBtn = e.target.closest('[data-cloud-tab]');
    if (authTabBtn && (authTabBtn.dataset.cloudTab === 'signin' || authTabBtn.dataset.cloudTab === 'register')) {
      const nextTab = authTabBtn.dataset.cloudTab;
      if (cloudAuthTab !== nextTab) {
        cloudAuthTab = nextTab;
        const confirmInput = root.querySelector('#cloud-auth-pass-confirm');
        if (confirmInput) confirmInput.value = '';
        render();
      }
      return;
    }
    if (e.target.closest('[data-signin-btn]')) {
      triggerSignIn();
      return;
    }
    if (e.target.closest('[data-register-btn]')) {
      triggerRegister();
      return;
    }
    if (e.target.closest('[data-signout-btn]')) {
      showCreateForm = false;
      send({ t: 'cloud_sign_out' });
      return;
    }
    if (e.target.closest('[data-sr-toggle-create]')) {
      showCreateForm = !showCreateForm;
      render();
      return;
    }
    if (e.target.closest('[data-sr-cancel-create]')) {
      showCreateForm = false;
      render();
      return;
    }
    if (e.target.closest('[data-sr-create-btn]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(state.cloud.context);
      const slugInput = root.querySelector('#cloud-sr-new-slug');
      const backingSel = root.querySelector('#cloud-sr-new-backing');
      const imgInput = root.querySelector('#cloud-sr-new-image');
      const bootableChk = root.querySelector('#cloud-sr-new-bootable');
      const slug = (slugInput?.value || '').trim();
      const backing = backingSel?.value || 'cloudfs';
      const image_ref = backing === 'oci' ? (imgInput?.value || '').trim() : null;
      const bootable = Boolean(bootableChk?.checked);
      if (!sel || !slug) return;
      pendingSelectSrSlug = slug;
      showCreateForm = false;
      if (slugInput) slugInput.value = '';
      if (imgInput) imgInput.value = '';
      if (bootableChk) bootableChk.checked = false;
      send({
        t: 'create_sysroot',
        org_slug: sel.org.slug,
        namespace_slug: sel.ns.slug,
        slug,
        backing,
        bootable,
        ...(image_ref ? { image_ref } : {}),
      });
      return;
    }
    if (e.target.closest('[data-sr-attach]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(state.cloud.context);
      if (!sel?.sr) return;
      const ro = Boolean(root.querySelector('[data-sr-ro]')?.checked);
      send({
        t: 'attach_sysroot',
        org_slug: sel.sr.org_slug,
        namespace_slug: sel.sr.namespace_slug,
        slug: sel.sr.slug,
        sysroot_id: sel.sr.id,
        backing: sel.sr.backing,
        tenant: sel.sr.tenant ?? null,
        volume_id: sel.sr.volume_id ?? null,
        read_only: ro,
      });
      return;
    }
    if (e.target.closest('[data-sr-bootstrap]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(state.cloud.context);
      if (!sel?.sr) return;
      send({
        t: 'bootstrap_sysroot',
        org_slug: sel.sr.org_slug,
        namespace_slug: sel.sr.namespace_slug,
        slug: sel.sr.slug,
        sysroot_id: sel.sr.id,
        backing: sel.sr.backing,
        tenant: sel.sr.tenant ?? null,
        volume_id: sel.sr.volume_id ?? null,
      });
      return;
    }
    if (e.target.closest('[data-sr-add-boot]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(state.cloud.context);
      if (!sel?.sr) return;
      const ro = Boolean(root.querySelector('[data-sr-ro]')?.checked);
      send({
        t: 'set_cloud_boot_pref',
        pref: {
          org_slug: sel.sr.org_slug,
          namespace_slug: sel.sr.namespace_slug,
          sysroot_slug: sel.sr.slug,
          sysroot_id: sel.sr.id,
          backing: sel.sr.backing,
          mode: 'root',
          read_only: ro,
          pin_default: true,
        },
      });
      return;
    }
    if (e.target.closest('[data-sr-reset-local-boot]')) {
      send({ t: 'set_cloud_boot_pref', pref: null });
      return;
    }
    if (e.target.closest('[data-break-glass-toggle]') && state?.cloud?.context) {
      send({
        t: 'set_break_glass',
        disabled: !state.cloud.context.break_glass_disabled,
      });
      return;
    }
    const themeBtn = e.target.closest('[data-theme-choice]');
    if (themeBtn && state) {
      send({
        t: 'set_preferences',
        theme: themeBtn.dataset.themeChoice === 'dark' ? 'dark' : 'light',
        dock_autohide: Boolean(state.dock_autohide),
      });
      return;
    }
    if (e.target.closest('[data-pref-autohide]') && state) {
      send({
        t: 'set_preferences',
        theme: state.theme === 'dark' ? 'dark' : 'light',
        dock_autohide: !state.dock_autohide,
      });
      return;
    }
    if (e.target.closest('[data-pref-fullscreen]') && state) {
      send({ t: 'set_fullscreen', active: !state.fullscreen });
      return;
    }
    const bootDefBtn = e.target.closest('[data-boot-set-default]');
    if (bootDefBtn) {
      send({ t: 'set_boot_default', entry_id: bootDefBtn.dataset.bootSetDefault || '' });
      return;
    }
    const bootOneBtn = e.target.closest('[data-boot-set-oneshot]');
    if (bootOneBtn) {
      send({ t: 'set_boot_oneshot', entry_id: bootOneBtn.dataset.bootSetOneshot || '' });
      return;
    }
    if (e.target.closest('[data-boot-timeout-apply]')) {
      const val = root.querySelector('[data-boot-timeout-select]')?.value || '0';
      send({ t: 'set_boot_timeout', timeout: val });
      return;
    }
    if (e.target.closest('[data-vault-enroll-btn]')) {
      const inp = root.querySelector('[data-vault-enroll-pass]');
      const password = inp?.value || '';
      if (!password) { showToast('error', 'Enter a vault passphrase to enroll.'); return; }
      if (inp) inp.value = '';
      send({
        t: 'vault_action',
        op: 'enroll_vault',
        password,
        username: state?.cloud?.cloud_user || undefined,
        user_id: state?.cloud?.user_id || undefined,
      });
      return;
    }
    if (e.target.closest('[data-vault-unlock-btn]')) {
      const inp = root.querySelector('[data-vault-unlock-pass]');
      const password = inp?.value || '';
      if (!password) { showToast('error', 'Enter your vault passphrase.'); return; }
      if (inp) inp.value = '';
      send({ t: 'vault_action', op: 'unlock', password, username: state?.cloud?.cloud_user || undefined });
      return;
    }
    if (e.target.closest('[data-vault-lock-btn]')) {
      send({ t: 'vault_action', op: 'lock' });
      return;
    }
    if (e.target.closest('[data-vault-strict-volatile]')) {
      const next = !Boolean(state?.cloud?.strict_volatile);
      send({ t: 'vault_action', op: 'set_strict_volatile', enabled: next });
      return;
    }
    if (e.target.closest('[data-vault-pw-submit]')) {
      const oldInp = root.querySelector('[data-vault-pw-old]');
      const newInp = root.querySelector('[data-vault-pw-new]');
      const password = oldInp?.value || '';
      const new_password = newInp?.value || '';
      if (!password || !new_password) { showToast('error', 'Enter both current and new passwords.'); return; }
      if (oldInp) oldInp.value = '';
      if (newInp) newInp.value = '';
      send({ t: 'vault_action', op: 'change_password', password, new_password, username: state?.cloud?.cloud_user || undefined });
      return;
    }
    if (e.target.closest('[data-vault-rec-submit]')) {
      const uInp = root.querySelector('[data-vault-rec-user]');
      const kInp = root.querySelector('[data-vault-rec-key]');
      const pInp = root.querySelector('[data-vault-rec-newpw]');
      const username = (uInp?.value || '').trim();
      const recovery_key = (kInp?.value || '').trim();
      const new_password = pInp?.value || '';
      if (!username || !recovery_key || !new_password) { showToast('error', 'Enter username, recovery key, and new password.'); return; }
      if (kInp) kInp.value = '';
      if (pInp) pInp.value = '';
      send({ t: 'vault_action', op: 'recover', username, recovery_key, new_password });
      return;
    }
    if (e.target.closest('[data-vault-rot-submit]')) {
      const pInp = root.querySelector('[data-vault-rot-pass]');
      const kInp = root.querySelector('[data-vault-rot-rk]');
      const password = pInp?.value || '';
      const recovery_key = (kInp?.value || '').trim();
      if (!password || !recovery_key) { showToast('error', 'Enter current password and recovery key.'); return; }
      if (pInp) pInp.value = '';
      if (kInp) kInp.value = '';
      pendingRecoveryRotate = {
        userId: state?.cloud?.user_id || null,
        oldKeyVersion: state?.cloud?.key_version ?? null,
      };
      send({ t: 'vault_action', op: 'rotate_identity', password, recovery_key, username: state?.cloud?.cloud_user || undefined });
      return;
    }
    if (e.target.closest('[data-recovery-verify-btn]')) {
      const inp = root.querySelector('[data-recovery-verify-input]');
      const recovery_key = (inp?.value || '').trim();
      if (!recovery_key) {
        recoveryVerifyFeedback = { ok: false, text: 'Enter your saved recovery key to verify locally.' };
        showToast('error', recoveryVerifyFeedback.text);
        render();
        return;
      }
      if (inp) inp.value = '';
      recoveryVerifyFeedback = null;
      pendingRecoveryVerify = {
        userId: state?.cloud?.user_id || null,
        keyVersion: state?.cloud?.key_version ?? null,
      };
      send({
        t: 'vault_action',
        op: 'verify_recovery_key',
        recovery_key,
        username: state?.cloud?.cloud_user || undefined,
        user_id: state?.cloud?.user_id || undefined,
      });
      render();
      return;
    }
    if (e.target.closest('[data-recovery-rotate-btn]')) {
      const pInp = root.querySelector('[data-recovery-rotate-pass]');
      const kInp = root.querySelector('[data-recovery-rotate-rk]');
      const password = pInp?.value || '';
      const recovery_key = (kInp?.value || '').trim();
      if (!password || !recovery_key) {
        showToast('error', 'Enter your current Cloud password and recovery key to rotate.');
        return;
      }
      if (pInp) pInp.value = '';
      if (kInp) kInp.value = '';
      recoveryVerifyFeedback = null;
      pendingRecoveryRotate = {
        userId: state?.cloud?.user_id || null,
        oldKeyVersion: state?.cloud?.key_version ?? null,
      };
      send({
        t: 'vault_action',
        op: 'rotate_identity',
        password,
        recovery_key,
        username: state?.cloud?.cloud_user || undefined,
      });
      render();
      return;
    }
  });

  const signinForm = root.querySelector('[data-signin-form]');
  if (signinForm) {
    const volToggle = signinForm.querySelector('input[name="volumes"]');
    const volExtra = signinForm.querySelector('[data-volume-extra]');
    volToggle?.addEventListener('change', () => {
      if (volExtra) volExtra.hidden = !volToggle.checked;
    });
    signinForm.addEventListener('keydown', e => {
      if (e.key === 'Enter' && e.target.matches('input[type="text"], input[type="password"], input:not([type])')) {
        e.preventDefault();
        if (cloudAuthTab === 'register') triggerRegister();
        else triggerSignIn();
      }
    });
    signinForm.addEventListener('submit', e => {
      e.preventDefault();
      if (cloudAuthTab === 'register') triggerRegister();
      else triggerSignIn();
    });
  }

  root.addEventListener('change', e => {
    if (e.target.matches('[data-sr-org]')) {
      selectedOrgSlug = e.target.value;
      selectedNsSlug = null;
      selectedSrSlug = null;
      render();
    } else if (e.target.matches('[data-sr-ns]')) {
      selectedNsSlug = e.target.value;
      selectedSrSlug = null;
      render();
    } else if (e.target.matches('[data-sr-select]')) {
      selectedSrSlug = e.target.value;
      render();
    } else if (e.target.matches('#cloud-sr-new-backing')) {
      const wrap = root.querySelector('[data-sr-image-wrap]');
      if (wrap) wrap.hidden = e.target.value !== 'oci';
    } else if (e.target.matches('[data-iam-org]')) {
      iamOrgSlug = e.target.value;
      iamNsSlug = '';
      iamSrSlug = '';
      iamLoadedOrg = null;
      syncIamScopeInputs(currentIamResourceId(), true);
      renderIamSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in));
      loadIamOrgData(iamOrgSlug);
    } else if (e.target.matches('[data-iam-ns]')) {
      iamNsSlug = e.target.value;
      iamSrSlug = '';
      syncIamScopeInputs(currentIamResourceId(), true);
      renderIamSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in));
    } else if (e.target.matches('[data-iam-sr]')) {
      iamSrSlug = e.target.value;
      syncIamScopeInputs(currentIamResourceId(), true);
      renderIamSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in));
    } else if (e.target.matches('[data-iam-bind-role]')) {
      updateRolePreview();
    } else if (e.target.matches('[data-iam-bind-ptype]')) {
      const inp = root.querySelector('[data-iam-bind-principal]');
      if (inp) {
        if (e.target.value === 'allUsers') {
          inp.value = 'allUsers';
          inp.disabled = true;
        } else {
          if (inp.value === 'allUsers') inp.value = '';
          inp.disabled = false;
        }
      }
    } else if (e.target.matches('[data-iam-tag-bind-key]')) {
      updateTagAttachValues();
    }
  });

  root.addEventListener('input', e => {
    if (e.target.matches('[data-iam-audit-filter]')) {
      iamAuditQuery = e.target.value;
      renderIamData();
    }
  });

  root.addEventListener('keydown', e => {
    if (e.key !== 'Enter' || e.isComposing || e.keyCode === 229) return;
    if (!(e.target instanceof HTMLInputElement)) return;
    const inline = e.target.closest('.iam-inline-form, .sysroot-create-form');
    if (!inline) return;
    const btn = inline.querySelector('button.btn-primary, button.btn-danger, button.btn-secondary');
    if (btn && !btn.disabled) {
      e.preventDefault();
      btn.click();
    }
  });

  root.addEventListener('click', async e => {
    const tabBtn = e.target.closest('[data-iam-tab]');
    if (tabBtn) {
      iamActiveTab = tabBtn.dataset.iamTab;
      renderIamSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in));
      return;
    }
    const filterBtn = e.target.closest('[data-iam-bind-filter]');
    if (filterBtn) {
      iamBindFilter = filterBtn.dataset.iamBindFilter || 'scope';
      renderIamSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in));
      return;
    }
    if (e.target.closest('[data-iam-copy-scope]')) {
      const id = currentIamResourceId();
      if (id) {
        send({ t: 'copy_text', text: id });
        showToast('notice', `Copied ${id}`);
      }
      return;
    }
    const expPreset = e.target.closest('[data-iam-exp-preset]');
    if (expPreset) {
      const permInp = root.querySelector('[data-iam-exp-perm]');
      if (permInp) permInp.value = expPreset.dataset.iamExpPreset || '';
      return;
    }
    const condPreset = e.target.closest('[data-iam-cond-preset]');
    if (condPreset) {
      const condInp = root.querySelector('[data-iam-bind-cond]');
      if (condInp) condInp.value = condPreset.dataset.iamCondPreset || '';
      return;
    }
    if (e.target.closest('[data-iam-go-accounts]')) {
      send({ t: 'select_section', section: 'accounts' });
      return;
    }
    if (e.target.closest('[data-iam-refresh]')) {
      if (iamOrgSlug) loadIamOrgData(iamOrgSlug);
      return;
    }
    if (e.target.closest('[data-iam-member-add]')) {
      const u = root.querySelector('[data-iam-member-user]')?.value?.trim();
      const role = root.querySelector('[data-iam-member-role]')?.value || 'member';
      if (!u || !iamOrgSlug) return;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/members`, { username: u, role });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Updated member ${u} (${role})`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    if (e.target.closest('[data-iam-exp-run]')) {
      const resource_id = root.querySelector('[data-iam-exp-res]')?.value?.trim() || currentIamResourceId();
      const permission = root.querySelector('[data-iam-exp-perm]')?.value?.trim();
      const principal = root.querySelector('[data-iam-exp-principal]')?.value?.trim() || null;
      if (!resource_id || !permission || !iamOrgSlug) return;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/iam/test`, {
        resource_id, permission, principal,
      });
      const box = root.querySelector('[data-iam-explain-result]');
      if (resp.status === 200 && box) {
        renderExplainResult(box, resp.body);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    if (e.target.closest('[data-iam-bind-add]')) {
      const resource_id = root.querySelector('[data-iam-bind-res]')?.value?.trim() || currentIamResourceId();
      const ptype = root.querySelector('[data-iam-bind-ptype]')?.value || 'user';
      const rawPrincipal = root.querySelector('[data-iam-bind-principal]')?.value?.trim();
      const principal = normalizePrincipalInput(ptype, rawPrincipal);
      const role = root.querySelector('[data-iam-bind-role]')?.value;
      const condExpr = root.querySelector('[data-iam-bind-cond]')?.value?.trim();
      if (!resource_id || !principal || !role || !iamOrgSlug) return;
      const condition = condExpr ? { expression: condExpr } : null;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/iam/bindings`, {
        resource_id, principal, role, condition,
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Granted ${role} to ${principal} on ${resource_id}`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    const unbindBtn = e.target.closest('[data-iam-unbind-id]');
    if (unbindBtn && iamOrgSlug) {
      const resp = await cloudApiCall('DELETE', `/api/cloud/orgs/${iamOrgSlug}/iam/bindings/${unbindBtn.dataset.iamUnbindId}`);
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', 'Revoked IAM binding');
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    if (e.target.closest('[data-iam-deny-add]')) {
      const display_name = root.querySelector('[data-iam-deny-name]')?.value?.trim() || 'deny-guardrail';
      const resource_id = root.querySelector('[data-iam-deny-res]')?.value?.trim() || currentIamResourceId();
      const rawDenied = root.querySelector('[data-iam-deny-principal]')?.value?.trim();
      const rawPerm = root.querySelector('[data-iam-deny-perm]')?.value?.trim();
      const rawExcept = root.querySelector('[data-iam-deny-except]')?.value?.trim();
      if (!resource_id || !rawDenied || !rawPerm || !iamOrgSlug) return;
      const splitList = s => s.split(/[,\s]+/).map(x => x.trim()).filter(Boolean);
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/iam/deny`, {
        resource_id,
        display_name,
        rules: [{
          denied_principals: splitList(rawDenied),
          exception_principals: rawExcept ? splitList(rawExcept) : [],
          denied_permissions: splitList(rawPerm),
          condition: null,
        }],
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Created Explicit Deny policy "${display_name}"`);
        const nameInp = root.querySelector('[data-iam-deny-name]');
        if (nameInp) nameInp.value = '';
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    const denyDel = e.target.closest('[data-iam-deny-del]');
    if (denyDel && iamOrgSlug) {
      const resp = await cloudApiCall('DELETE', `/api/cloud/orgs/${iamOrgSlug}/iam/deny/${denyDel.dataset.iamDenyDel}`);
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', 'Deleted Deny policy');
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    if (e.target.closest('[data-iam-tag-bind-add]')) {
      const resource_id = currentIamResourceId();
      const key = root.querySelector('[data-iam-tag-bind-key]')?.value?.trim();
      const value = root.querySelector('[data-iam-tag-bind-val]')?.value?.trim();
      if (!resource_id || !key || !value || !iamOrgSlug) return;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/tags/bindings`, {
        resource_id, key, value,
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Attached ${key}=${value} to ${resource_id}`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    const tagUnbind = e.target.closest('[data-iam-tag-unbind-key]');
    if (tagUnbind && iamOrgSlug) {
      const key = tagUnbind.dataset.iamTagUnbindKey;
      const resource = tagUnbind.dataset.iamTagUnbindRes || currentIamResourceId();
      const resp = await cloudApiCall(
        'DELETE',
        `/api/cloud/orgs/${iamOrgSlug}/tags/bindings?resource=${encodeURIComponent(resource)}&key=${encodeURIComponent(key)}`,
      );
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Detached tag ${key} from ${resource}`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    if (e.target.closest('[data-iam-tag-create]')) {
      const k = root.querySelector('[data-iam-tag-key]')?.value?.trim();
      const v = root.querySelector('[data-iam-tag-val]')?.value?.trim();
      if (!k || !iamOrgSlug) return;
      const kr = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/tags/keys`, { short_name: k });
      if (kr.status >= 400 && kr.status !== 409) {
        showToast('error', kr.body?.error || `HTTP ${kr.status}`);
        return;
      }
      if (v) {
        const vr = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/tags/keys/${k}/values`, { short_name: v });
        if (vr.status >= 400 && vr.status !== 409) {
          showToast('error', vr.body?.error || `HTTP ${vr.status}`);
          return;
        }
      }
      showToast('notice', v ? `Created tag ${k}=${v}` : `Created tag key ${k}`);
      loadIamOrgData(iamOrgSlug);
      return;
    }
    if (e.target.closest('[data-iam-sa-create]')) {
      const slug = root.querySelector('[data-iam-sa-slug]')?.value?.trim();
      const display_name = root.querySelector('[data-iam-sa-name]')?.value?.trim() || '';
      if (!slug || !iamOrgSlug) return;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/service-accounts`, { slug, display_name });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Created Service Account ${slug}`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    const saKeygen = e.target.closest('[data-iam-sa-keygen]');
    if (saKeygen && iamOrgSlug) {
      const saId = saKeygen.dataset.iamSaKeygen;
      send({ t: 'create_sa_key', org_slug: iamOrgSlug, sa_id: saId });
      return;
    }
    if (e.target.closest('[data-iam-oidc-save]') && iamOrgSlug) {
      const slug = root.querySelector('[data-iam-oidc-slug]')?.value?.trim();
      const issuer = root.querySelector('[data-iam-oidc-issuer]')?.value?.trim();
      const client_id = root.querySelector('[data-iam-oidc-client-id]')?.value?.trim();
      const jwks_url = root.querySelector('[data-iam-oidc-jwks-uri]')?.value?.trim() || null;
      const staticJwksRaw = root.querySelector('[data-iam-oidc-static-jwks]')?.value?.trim() || '';
      const allow_classical_rsa = Boolean(root.querySelector('[data-iam-oidc-allow-rsa]')?.checked);
      if (!slug || !issuer || !client_id) {
        showToast('error', 'Enter OIDC provider slug, issuer, and client ID.');
        return;
      }
      if (!jwks_url && !staticJwksRaw) {
        showToast('error', 'Provide either a JWKS URL or Static JWKS JSON.');
        return;
      }
      let static_jwks = null;
      if (staticJwksRaw) {
        try {
          // Codex M6: Reject duplicate JSON object keys BEFORE `JSON.parse()` can silently collapse them!
          const dupKey = findDuplicateJsonObjectKey(staticJwksRaw);
          if (dupKey !== null) {
            showToast('error', `Static JWKS JSON contains duplicate object key "${dupKey}".`);
            return;
          }
          const parsed = JSON.parse(staticJwksRaw);
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray(parsed.keys)) {
            showToast('error', 'Static JWKS JSON must be a JSON object with a "keys" array.');
            return;
          }
          static_jwks = parsed;
        } catch {
          showToast('error', 'Static JWKS must be valid JSON (e.g. {"keys":[...]}).');
          return;
        }
      }
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/oidc/providers`, {
        slug,
        issuer,
        client_id,
        ...(jwks_url ? { jwks_url } : {}),
        ...(static_jwks ? { static_jwks } : {}),
        allow_classical_rsa,
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Saved OIDC provider ${slug} (${allow_classical_rsa ? 'ML-DSA-87 + RSA opt-in' : 'Pure ML-DSA-87'})`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    const oidcRsaBtn = e.target.closest('[data-iam-oidc-toggle-rsa]');
    if (oidcRsaBtn && iamOrgSlug) {
      const slug = oidcRsaBtn.dataset.iamOidcToggleRsa;
      const existing = iamData.oidcProviders.find(p => p.slug === slug);
      if (!existing) return;
      const nextRsa = !Boolean(existing.allow_classical_rsa);
      // Codex M7: Field-specific PATCH preserves static_jwks_json, jwks_url, and custom audience.
      const resp = await cloudApiCall(
        'PATCH',
        `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/oidc/providers/${encodeURIComponent(slug)}`,
        { allow_classical_rsa: nextRsa },
      );
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `OIDC provider ${slug}: ${nextRsa ? 'Classical RSA opt-in enabled' : 'Enforcing pure ML-DSA-87 only'}`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    const saTok = e.target.closest('[data-iam-sa-token]');
    if (saTok && iamOrgSlug) {
      const slug = saTok.dataset.iamSaToken;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/service-accounts/${slug}/token`, {});
      const box = root.querySelector('[data-iam-sa-token-box]');
      if (resp.status === 200 && box) {
        box.hidden = false;
        box.textContent = `Minted actAs token for ${resp.body.principal} (expires in ${resp.body.expires_in}s, instance=${resp.body.instance_id}): ${resp.body.access_token}`;
        showToast('notice', `Minted short-lived token for ${slug}`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    const saTog = e.target.closest('[data-iam-sa-toggle]');
    if (saTog && iamOrgSlug) {
      const slug = saTog.dataset.iamSaToggle;
      const nextDisabled = saTog.dataset.iamSaDisabled !== 'true';
      const resp = await cloudApiCall('PATCH', `/api/cloud/orgs/${iamOrgSlug}/service-accounts/${slug}`, { disabled: nextDisabled });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `${nextDisabled ? 'Disabled' : 'Enabled'} ${slug}`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    if (e.target.closest('[data-iam-sec-nokeys]') && iamOrgSlug) {
      const next = !Boolean(iamData.secPolicy?.disable_sa_key_creation);
      const resp = await cloudApiCall('PUT', `/api/cloud/orgs/${iamOrgSlug}/security-policy`, { disable_sa_key_creation: next });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Static SA keys ${next ? 'disabled' : 'enabled'}`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    if (e.target.closest('[data-iam-sec-sso]') && iamOrgSlug) {
      const next = !Boolean(iamData.secPolicy?.sso_only);
      const resp = await cloudApiCall('PUT', `/api/cloud/orgs/${iamOrgSlug}/security-policy`, { sso_only: next });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `SSO-only policy ${next ? 'enabled' : 'disabled'}`);
        loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
    }
  });

  function applyMsg(msg) {
    if (!msg || typeof msg !== 'object') return;
    if (msg.t === 'chunk') {
      let entry = chunks.get(msg.id);
      if (!entry) {
        entry = { parts: new Array(msg.n).fill(null), bytes: 0 };
        chunks.set(msg.id, entry);
      }
      if (msg.i >= 0 && msg.i < entry.parts.length && entry.parts[msg.i] === null) {
        entry.parts[msg.i] = msg.d;
        entry.bytes += msg.d.length;
      }
      if (entry.bytes > MAX_ASSEMBLED_BYTES) {
        chunks.delete(msg.id);
        return;
      }
      if (entry.parts.every(p => typeof p === 'string')) {
        chunks.delete(msg.id);
        try { applyMsg(JSON.parse(entry.parts.join(''))); } catch {}
      }
      return;
    }
    if (msg.t === 'snapshot') {
      state = msg;
      const cloudSnap = msg.cloud || {};
      if (!cloudSnap.signed_in) {
        recoveryVerifyFeedback = null;
        pendingRecoveryVerify = null;
        pendingRecoveryRotate = null;
      } else if (!msg.busy) {
        const noticeStr = typeof msg.notice === 'string' ? msg.notice : '';
        const errStr = typeof msg.error === 'string' ? msg.error : '';
        if (pendingRecoveryVerify) {
          if (noticeStr.includes('Recovery key verified locally')) {
            const uid = cloudSnap.user_id || pendingRecoveryVerify.userId;
            const ver = cloudSnap.key_version ?? pendingRecoveryVerify.keyVersion;
            writeRecoveryVerifiedAt(uid, ver);
            recoveryVerifyFeedback = { ok: true, text: noticeStr };
            pendingRecoveryVerify = null;
          } else if (errStr) {
            recoveryVerifyFeedback = { ok: false, text: errStr };
            pendingRecoveryVerify = null;
          }
        }
        if (pendingRecoveryRotate) {
          const oldUid = pendingRecoveryRotate.userId || cloudSnap.user_id;
          const oldVer = Number(pendingRecoveryRotate.oldKeyVersion);
          const newVer = Number(cloudSnap.key_version);
          if (oldUid && Number.isInteger(oldVer) && Number.isInteger(newVer) && newVer > oldVer) {
            removeRecoveryVerifiedAt(oldUid, oldVer);
            if (noticeStr.includes('recovery key verified')) {
              writeRecoveryVerifiedAt(oldUid, newVer);
              recoveryVerifyFeedback = { ok: true, text: `Recovery key confirmed for key version v${newVer}.` };
            }
            pendingRecoveryRotate = null;
          } else if (errStr) {
            pendingRecoveryRotate = null;
          }
        }
      }
      render();
    } else if (msg.t === 'cloud_api_reply') {
      const pending = pendingCloudApi.get(msg.req_id);
      if (pending) {
        pendingCloudApi.delete(msg.req_id);
        pending.resolve({ status: msg.status, body: msg.body });
      }
    } else if (msg.t === 'paste' && typeof msg.text === 'string' && msg.text) {
      const el = document.activeElement;
      if ((el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) && !el.disabled && !el.readOnly) {
        const clean = el instanceof HTMLInputElement ? msg.text.replace(/[\r\n]+/g, '') : msg.text;
        const start = el.selectionStart ?? el.value.length;
        const end = el.selectionEnd ?? el.value.length;
        const insert = el.maxLength > 0
          ? clean.slice(0, Math.max(0, el.maxLength - (el.value.length - (end - start))))
          : clean;
        el.setRangeText(insert, start, end, 'end');
        el.dispatchEvent(new Event('input', { bubbles: true }));
      }
    }
  }

  document.addEventListener('keydown', e => {
    if (e.isComposing || e.keyCode === 229 || e.altKey || !(e.metaKey || e.ctrlKey)) return;
    const k = e.key.toLowerCase();
    if (k !== 'c' && k !== 'x') return;
    const el = document.activeElement;
    let text = '';
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      if (el.type === 'password') return;
      const start = el.selectionStart ?? 0;
      const end = el.selectionEnd ?? 0;
      if (end > start) {
        text = el.value.slice(start, end);
        if (k === 'x' && !el.disabled && !el.readOnly) {
          el.setRangeText('', start, end, 'start');
          el.dispatchEvent(new Event('input', { bubbles: true }));
        }
      }
    } else if (k === 'c') {
      text = window.getSelection()?.toString() || '';
    }
    if (text) send({ t: 'copy_text', text });
  });

  if (window.gui) {
    window.gui.onmessage = text => {
      try { applyMsg(JSON.parse(text)); } catch {}
    };
    send({ t: 'ready' });
  }
})();
