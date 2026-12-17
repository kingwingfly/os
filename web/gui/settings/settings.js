(() => {
  'use strict';

  const MAX_ASSEMBLED_BYTES = 520 * 1024;
  const root = document.getElementById('settings-app');
  if (!root) return;

  const chunks = new Map();
  let state = null;
  let noticeTimer = null;
  let lastNoticeText = '';
  let lastErrorText = '';
  let lastFeedbackSeq = -1;
  let selectedOrgSlug = null;
  let selectedNsSlug = null;
  let selectedSrSlug = null;
  let pendingSelectSrSlug = null;
  let showCreateForm = false;
  let showForkForm = false;
  let pendingDeleteClaimId = null;
  let pendingDeleteOrgSlug = null;
  let pendingRevokePkId = null;
  let richContext = null;
  let richContextKey = null;
  let richContextLoading = false;
  let pendingVaultRefresh = null; // 'pubkeys' | 'dek' | null
  let lastCreatedInviteToken = '';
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
  let iamLoadingOrg = null;
  let iamLoadSeq = 0;
  function emptyIamData() {
    return {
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
      inboxInvites: [],
      orgInvites: [],
      inviteLinks: [],
      discoverableOrgs: [],
      joinRequests: [],
      publisherKeys: [],
      publisherPins: [],
      errors: {},
    };
  }
  function currentCloudAccountKey(cloud = state?.cloud) {
    if (!cloud?.signed_in) return null;
    const snapCtx = cloud.context;
    return `${snapCtx?.uid ?? ''}:${cloud.user_id ?? ''}:${cloud.cloud_user ?? ''}`;
  }
  // H18: Reset every IAM cache & selection field and advance `iamLoadSeq` on sign-out / account switch.
  function resetIamSessionState() {
    iamLoadSeq += 1;
    iamOrgSlug = null;
    iamNsSlug = '';
    iamSrSlug = '';
    iamLoadedOrg = null;
    iamLoading = false;
    iamLoadingOrg = null;
    iamData = emptyIamData();
  }
  let iamData = emptyIamData();
  let lastSignedInCloudKey = null;

  // Phase 3 (#134): Catalog Browser UI state (monotonically fenced by `catalogLoadSeq`).
  let catalogLoadSeq = 0;
  let catalogPubKeysSeq = 0;
  let catalogScopeFilter = ''; // '' | 'official_public' | 'private' | 'org'
  let catalogKindFilter = ''; // '' | 'rootfs' | 'boot' | 'sysext' | 'confext' | 'home'
  let catalogOrgFilter = '';
  let catalogTargetOrg = '';
  let catalogIncludeRevoked = false;
  let catalogItems = [];
  let catalogLoaded = false;
  let catalogLoading = false;
  let catalogError = null;
  let catalogMeta = null;
  let catalogPublishOpen = false;
  let catalogPubKeysOrg = null;
  let catalogPubKeys = [];
  let catalogPubKeysLoading = false;
  let catalogTarState = null; // { ok, name, entries, elfCount, totalBytes, sha384, message }
  let activeClaimItemId = null;
  let activePullItemId = null;
  let activeBootItemId = null;
  let pendingRevokeCatalogId = null;
  let pendingPinConfirm = null; // { itemId, scopeOrg, subjectOrgId, publisherKeyId, label, ml_dsa_87_pk_b64, slh_dsa_sha2_256s_pk_b64, dsa_kid_hex, slh_kid_hex }
  let showBootAddForm = false;

  function clearCatalogTransientActions() {
    activeClaimItemId = null;
    activePullItemId = null;
    activeBootItemId = null;
    pendingRevokeCatalogId = null;
    pendingPinConfirm = null;
  }

  const CATALOG_TAR_IDLE_HINT =
    'No archive selected. Optional pre-check validates archive safety before importing.';

  function resetCatalogSessionState() {
    catalogLoadSeq += 1;
    catalogPubKeysSeq += 1;
    catalogScopeFilter = '';
    catalogKindFilter = '';
    catalogOrgFilter = '';
    catalogTargetOrg = '';
    catalogIncludeRevoked = false;
    catalogItems = [];
    catalogLoaded = false;
    catalogLoading = false;
    catalogError = null;
    catalogMeta = null;
    catalogPublishOpen = false;
    catalogPubKeysOrg = null;
    catalogPubKeys = [];
    catalogPubKeysLoading = false;
    catalogTarState = null;
    clearCatalogTransientActions();
    const tarInp = root.querySelector('[data-catalog-tar-input]');
    if (tarInp) tarInp.value = '';
    const tarStatus = root.querySelector('[data-catalog-tar-status]');
    if (tarStatus) {
      delete tarStatus.dataset.archiveSha384;
      tarStatus.className = 'catalog-tar-status card-sub';
      tarStatus.textContent = CATALOG_TAR_IDLE_HINT;
    }
    const digestInp = root.querySelector('[data-catalog-pub-digest]');
    if (digestInp) digestInp.value = '';
    const slugInp = root.querySelector('[data-catalog-pub-slug]');
    if (slugInp) slugInp.value = '';
    const verInp = root.querySelector('[data-catalog-pub-version]');
    if (verInp) verInp.value = '';
    const delInp = root.querySelector('[data-catalog-pub-delegation]');
    if (delInp) delInp.value = '';
    const descInp = root.querySelector('[data-catalog-pub-desc]');
    if (descInp) descInp.value = '';
    const tenInp = root.querySelector('[data-catalog-pub-tenant]');
    if (tenInp) tenInp.value = '';
    const volInp = root.querySelector('[data-catalog-pub-vol]');
    if (volInp) volInp.value = '';
    const ociInp = root.querySelector('[data-catalog-pub-oci]');
    if (ociInp) ociInp.value = '';
  }
  let inviteScopeEpoch = 0;
  function clearTransientInviteSecret() {
    inviteScopeEpoch += 1;
    lastCreatedInviteToken = '';
    const tokBox = root.querySelector('[data-iam-link-token-box]');
    const tokVal = root.querySelector('[data-iam-link-token-val]');
    if (tokBox) tokBox.hidden = true;
    if (tokVal) tokVal.textContent = '';
  }
  let dekState = {
    volumeId: '',
    tenant: '',
    loading: false,
    data: null,
    approvedCount: null,
  };

  function isPersonalOrg(org) {
    if (!org) return false;
    return org.is_personal === true || org.is_personal === 1 || String(org.slug || '').startsWith('personal-');
  }

  function effectiveCloudContext(cloud) {
    const base = cloud?.context || null;
    if (!base) return richContext && cloud?.signed_in ? richContext : null;
    if (!richContext || richContext.uid !== base.uid) return base;
    const richOrgById = new Map((Array.isArray(richContext.orgs) ? richContext.orgs : []).map(o => [o.id, o]));
    const richSrById = new Map((Array.isArray(richContext.sysroots) ? richContext.sysroots : []).map(s => [s.id, s]));
    const orgs = (Array.isArray(base.orgs) ? base.orgs : []).map(o => {
      const r = richOrgById.get(o.id);
      return r ? { ...o, is_personal: r.is_personal, owner_uid: r.owner_uid, discoverable: r.discoverable } : o;
    });
    const sysroots = (Array.isArray(base.sysroots) ? base.sysroots : []).map(s => {
      const r = richSrById.get(s.id);
      return r
        ? {
            ...s,
            storage_class: r.storage_class,
            zk_encrypted: r.zk_encrypted,
            claim_generation: r.claim_generation,
            catalog_id: r.catalog_id ?? s.catalog_id ?? null,
            expected_root_sha384: r.expected_root_sha384 ?? s.expected_root_sha384 ?? null,
          }
        : s;
    });
    return { ...base, orgs, sysroots };
  }

  function defaultWorkspaceResourceId(ctx) {
    if (ctx?.default_org_id) return ctx.default_org_id;
    const orgs = Array.isArray(ctx?.orgs) ? ctx.orgs : [];
    const personal = orgs.find(isPersonalOrg) || orgs[0];
    if (personal?.id) return personal.id;
    if (typeof ctx?.uid === 'number') return `org:personal-${ctx.uid}`;
    return 'org:personal';
  }

  async function refreshRichContext() {
    if (!state?.cloud?.signed_in || richContextLoading) return;
    richContextLoading = true;
    try {
      const resp = await cloudApiCall('GET', '/api/cloud/context');
      if (resp.status === 200 && resp.body && resp.body.signed_in) {
        richContext = resp.body;
        const orgN = Array.isArray(resp.body.orgs) ? resp.body.orgs.length : 0;
        const srN = Array.isArray(resp.body.sysroots) ? resp.body.sysroots.length : 0;
        richContextKey = `${resp.body.uid ?? ''}:${orgN}:${srN}`;
        render();
      }
    } catch { /* fallback cleanly to snapshot context */ } finally {
      richContextLoading = false;
    }
  }

  function formatEpochTs(sec) {
    const n = Number(sec);
    if (!Number.isFinite(n) || n <= 0) return '—';
    const ms = n > 1e12 ? n : n * 1000;
    try { return new Date(ms).toLocaleString(); } catch { return String(sec); }
  }

  function shortHex(hex, head = 12) {
    const s = String(hex || '');
    return s.length > head ? `${s.slice(0, head)}…` : (s || '—');
  }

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

  function verifyCatalogCall({ scope = '', kind = '', org = '', target_scope_org = '', include_revoked = false } = {}) {
    return new Promise((resolve, reject) => {
      const req_id = ++cloudApiReqSeq;
      const timer = setTimeout(() => {
        pendingCloudApi.delete(req_id);
        reject(new Error('Catalog verification request timed out'));
      }, 30000);
      pendingCloudApi.set(req_id, {
        resolve: resp => { clearTimeout(timer); resolve(resp); },
        reject: err => { clearTimeout(timer); reject(err); },
      });
      const msg = {
        t: 'verify_catalog',
        req_id,
        scope: scope || null,
        kind: kind || null,
        org: org || null,
        include_revoked: Boolean(include_revoked),
      };
      if (target_scope_org) msg.target_scope_org = target_scope_org;
      send(msg);
    });
  }

  const utf8 = new TextEncoder();
  const guiSender = globalThis.__osGuiTransport?.createJsonSender({
    onError: msg => showToast('error', msg),
  }) ?? null;

  function send(msg) {
    if (guiSender) {
      guiSender.send(msg);
      return;
    }
    const raw = JSON.stringify(msg);
    const err = window.gui?.send(raw);
    if (err) showToast('error', `Could not send request (${err}).`);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }

  function setTooltip(node, text, pos, align) {
    if (!node) return node;
    if (text) {
      node.setAttribute('data-tooltip', text);
      if (pos) node.setAttribute('data-tooltip-pos', pos);
      if (align) node.setAttribute('data-tooltip-align', align);
    } else {
      node.removeAttribute('data-tooltip');
      node.removeAttribute('data-tooltip-pos');
      node.removeAttribute('data-tooltip-align');
    }
    return node;
  }

  function makePqcBadge(label, tooltip) {
    const b = el('span', 'pqc-badge', label);
    b.tabIndex = 0;
    if (tooltip) setTooltip(b, tooltip);
    return b;
  }

  function makeInfoTip(tooltip, ariaLabel = 'More info') {
    const tip = el('span', 'info-tip', 'i');
    tip.tabIndex = 0;
    tip.setAttribute('role', 'img');
    tip.setAttribute('aria-label', ariaLabel);
    if (tooltip) setTooltip(tip, tooltip);
    return tip;
  }

  function renderMeta(dl, rows) {
    dl.replaceChildren();
    for (const [label, value, tip] of rows) {
      const wrap = el('div', 'meta-item');
      wrap.append(el('dt', null, label));
      const dd = el('dd', null, value);
      if (tip) {
        dd.tabIndex = 0;
        setTooltip(dd, tip);
      }
      wrap.append(dd);
      dl.append(wrap);
    }
  }

  function shortUuid(id) {
    return typeof id === 'string' && id.length > 8 ? id.slice(0, 8) : (id || '—');
  }

  function isSysrootForcedRo(sr, scope) {
    if (!sr || !scope || typeof scope !== 'object') return false;
    if (scope.sysroot_ro) return true;
    const vol = typeof sr.volume_id === 'string' ? sr.volume_id.trim() : '';
    if (!vol) return false;
    if (scope.volumes_ro) return true;
    return Array.isArray(scope.ro_volume_ids) && scope.ro_volume_ids.includes(vol);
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
    for (const pane of root.querySelectorAll('[role="tabpanel"][data-view]')) {
      pane.hidden = pane.dataset.view !== section;
    }

    const nextFeedbackSeq = Number.isFinite(Number(state.feedback_seq)) ? Number(state.feedback_seq) : -1;
    const feedbackFresh = nextFeedbackSeq !== lastFeedbackSeq;
    lastFeedbackSeq = nextFeedbackSeq;

    const errToast = root.querySelector('[data-error-toast]');
    const errEl = root.querySelector('[data-error]');
    const nextErr = state.error ? String(state.error) : '';
    if (nextErr) {
      if (nextErr !== lastErrorText || feedbackFresh) {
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
      if (nextNotice !== lastNoticeText || feedbackFresh) {
        lastNoticeText = nextNotice;
        noticeEl.textContent = nextNotice;
        if (noticeToast) noticeToast.hidden = false;
        if (noticeTimer) clearTimeout(noticeTimer);
        noticeTimer = setTimeout(() => {
          if (noticeToast) noticeToast.hidden = true;
          lastNoticeText = '';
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
        : `Local: ${local.username || 'root'} · Offline`;
      sidebarStatus.classList.toggle('online', signedIn);
    }

    const cloudBadge = root.querySelector('[data-cloud-badge]');
    if (cloudBadge) {
      cloudBadge.textContent = signedIn ? 'Signed in' : 'Offline / Signed out';
      cloudBadge.classList.toggle('badge-online', signedIn);
      setTooltip(cloudBadge, signedIn ? 'Authenticated Cloud session' : '');
      if (signedIn) cloudBadge.tabIndex = 0;
      else cloudBadge.removeAttribute('tabindex');
    }

    if (signedIn && cloudAuthTab !== 'signin') cloudAuthTab = 'signin';
    const isRegisterTab = !signedIn && cloudAuthTab === 'register';
    const regMode = normalizeRegistrationMode(cloud.registration_mode);
    const regEnabled = regMode === 'open' && cloud.registration_enabled === true;

    const signinForm = root.querySelector('[data-signin-form]');
    const connectedBox = root.querySelector('[data-connected-box]');
    if (signinForm) {
      signinForm.hidden = signedIn;
      signinForm.dataset.authMode = isRegisterTab ? 'register' : 'signin';
    }
    if (connectedBox) connectedBox.hidden = !signedIn;

    for (const tabBtn of root.querySelectorAll('[data-cloud-tab]')) {
      const active = tabBtn.dataset.cloudTab === cloudAuthTab;
      tabBtn.classList.toggle('active', active);
      tabBtn.setAttribute('aria-selected', String(active));
      tabBtn.tabIndex = active ? 0 : -1;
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
        forkBadge.tabIndex = 0;
        setTooltip(
          forkBadge,
          local.ephemeral_if_unmodified
            ? `Copy-on-write fork of ${local.forked_from} (pruned on clean shutdown if unmodified)`
            : `Modified copy-on-write fork of ${local.forked_from} (retained)`,
        );
      } else {
        setTooltip(forkBadge, '');
        forkBadge.removeAttribute('tabindex');
      }
    }

    const localSummary = root.querySelector('[data-local-summary]');
    if (localSummary) {
      const rows = [
        ['Account', `${local.username || 'root'} (uid=${local.uid ?? 0}, gid=${local.gid ?? 0})`],
        ['Home', local.home || '/root'],
      ];
      if (local.root_volume_uuid) {
        rows.push(['Root volume', shortUuid(local.root_volume_uuid), local.root_volume_uuid]);
      }
      renderMeta(localSummary, rows);
    }

    const systemDetails = root.querySelector('[data-system-details]');
    if (systemDetails) {
      renderMeta(systemDetails, [
        ['Local account', `${local.username || 'root'} (uid=${local.uid ?? 0}, gid=${local.gid ?? 0})`],
        ['Home directory', local.home || '/root'],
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
    renderCatalogSection(cloud, signedIn, busy);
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

    const addBootForm = root.querySelector('[data-boot-add-form]');
    if (addBootForm) addBootForm.hidden = !showBootAddForm;

    const entriesList = root.querySelector('[data-boot-entries-list]');
    if (entriesList) {
      entriesList.replaceChildren();
      const entries = Array.isArray(boot.entries) ? boot.entries : [];
      if (!entries.length) {
        entriesList.append(el('div', 'iam-empty', 'No BLS entries found in /boot/loader/entries/. Run sudo bootctl install.'));
      } else {
        const activeQid = boot.active_entry?.qualified_id || null;
        const activeIsLocal = boot.active_entry?.source?.kind !== 'cloud';
        const activeBare = activeIsLocal ? (boot.active_entry?.entry_id || null) : null;
        for (const entry of entries) {
          const isCloud = entry?.source?.kind === 'cloud';
          const qid = entry.qualified_id || (isCloud
            ? `cloud:${entry.source.tenant}/${entry.source.volume_id}/${entry.id}`
            : `local:${entry.id}`);
          const isDefault = !isCloud && (boot.loader_default === entry.id || boot.loader_default === qid);
          const isOneshot = !isCloud && (boot.oneshot === entry.id || boot.oneshot === qid);
          const isBooted = activeQid ? activeQid === qid : (!isCloud && entry.id === activeBare);
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('strong', null, entry.title || entry.id),
            el('span', isCloud ? 'badge badge-accent' : 'badge', isCloud ? 'Cloud' : 'Local'),
            el('code', null, qid),
          );
          if (isDefault) title.append(el('span', 'badge badge-accent', 'Default'));
          if (isOneshot) title.append(el('span', 'badge badge-online', 'One-Shot'));
          if (isBooted) title.append(el('span', 'badge badge-online', 'Booted'));
          main.append(title);
          const optsStr = Array.isArray(entry.options) ? entry.options.join(' ') : '';
          main.append(el('span', 'iam-row-sub', `linux=${entry.linux}${entry.version ? ` · ver=${entry.version}` : ''}${optsStr ? ` · ${optsStr}` : ''}`));
          const acts = el('div', 'iam-row-actions');
          if (!isCloud && !isDefault) {
            const defBtn = el('button', 'btn-secondary', 'Set Default');
            defBtn.type = 'button';
            defBtn.disabled = busy;
            defBtn.dataset.bootSetDefault = qid;
            acts.append(defBtn);
          }
          if (!isCloud) {
            const oneBtn = el('button', 'btn-secondary', isOneshot ? 'Clear One-Shot' : 'Boot Once');
            oneBtn.type = 'button';
            oneBtn.disabled = busy;
            oneBtn.dataset.bootSetOneshot = isOneshot ? '' : qid;
            acts.append(oneBtn);
          }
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
    const fallbackPlaceholder = resId || defaultWorkspaceResourceId(effectiveCloudContext(state?.cloud));
    for (const sel of ['[data-iam-exp-res]', '[data-iam-bind-res]', '[data-iam-deny-res]']) {
      const inp = root.querySelector(sel);
      if (!inp) continue;
      if (fallbackPlaceholder) inp.placeholder = fallbackPlaceholder;
      if (resId && (force || !inp.value)) inp.value = resId;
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

  // -------------------------------------------------------------------------
  // Phase 3 (#134): Catalog Browser UI (independent client-side dual-sig
  // verification via Worker `portal_verify_catalog` + `pqc_verify_bg.wasm`)
  // -------------------------------------------------------------------------
  const MAX_BROWSER_TAR_BYTES = 64 * 1024 * 1024;
  const MAX_BROWSER_TAR_INODES = 8192;
  const MAX_TAR_SYMLINK_LEN = 4096;

  function formatCatalogBytes(n) {
    const v = Number(n);
    if (!Number.isFinite(v) || v < 0) return '—';
    if (v < 1024) return `${v} B`;
    if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KiB`;
    return `${(v / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function bytesToLowerHex(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
    return out;
  }

  function decodeTarCString(buf, offset, length) {
    let end = offset;
    const limit = offset + length;
    while (end < limit && buf[end] !== 0) end += 1;
    // Check for interior NUL after trimming trailing NUL padding? Standard tar stops at first NUL.
    return new TextDecoder('utf-8', { fatal: true }).decode(buf.subarray(offset, end));
  }

  function parseTarOctal(buf, offset, length) {
    let raw = '';
    for (let i = offset; i < offset + length; i++) {
      const b = buf[i];
      if (b === 0) break;
      raw += String.fromCharCode(b);
    }
    const trimmed = raw.trim();
    if (!trimmed) return 0;
    if (!/^[0-7]+$/.test(trimmed)) return NaN;
    const val = parseInt(trimmed, 8);
    return Number.isSafeInteger(val) && val >= 0 ? val : NaN;
  }

  function validateTarPathSafety(rawPath, label) {
    if (rawPath.includes('\0')) throw new Error(`${label} contains a NUL byte.`);
    if (rawPath.includes('\\')) throw new Error(`${label} contains an invalid backslash.`);
    const clean = rawPath.replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
    const parts = clean.split('/');
    for (const seg of parts) {
      if (seg === '..') throw new Error(`${label} contains forbidden '..' path traversal: ${rawPath}`);
    }
    return clean;
  }

  /**
   * Linux-faithful `.tar` / `.tar.gz` safety validator:
   * - Hard-rejects ONLY archive safety issues (malformed/truncated tar headers, bad checksums,
   *   `..` path traversal, NUL bytes, oversized symlinks, byte/inode quotas).
   * - NEVER rejects ELF binaries (`\x7fELF`), `.so`/`.a` libs, scripts, or arbitrary files!
   */
  async function inspectTarArchiveFile(file) {
    if (!file) return null;
    const name = String(file.name || 'archive.tar');
    const lower = name.toLowerCase();
    const isGzip = lower.endsWith('.tar.gz') || lower.endsWith('.tgz') || file.type === 'application/gzip';
    if (file.size === 0) throw new Error('Archive file is empty.');
    if (!isGzip && file.size > MAX_BROWSER_TAR_BYTES) {
      throw new Error(`Archive exceeds browser byte quota (${formatCatalogBytes(MAX_BROWSER_TAR_BYTES)}). Use importctl import-tar for larger images.`);
    }
    let tarBytes;
    if (isGzip) {
      if (typeof DecompressionStream !== 'function') {
        throw new Error('Browser DecompressionStream("gzip") is unavailable; upload an uncompressed .tar or use importctl.');
      }
      const stream = file.stream().pipeThrough(new DecompressionStream('gzip'));
      const reader = stream.getReader();
      const chunks = [];
      let total = 0;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.byteLength) {
            total += value.byteLength;
            if (total > MAX_BROWSER_TAR_BYTES) {
              await reader.cancel().catch(() => {});
              throw new Error(`Decompressed archive exceeds byte quota (${formatCatalogBytes(MAX_BROWSER_TAR_BYTES)} — zip-bomb defense).`);
            }
            chunks.push(value);
          }
        }
      } finally {
        try { reader.releaseLock(); } catch {}
      }
      tarBytes = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { tarBytes.set(c, off); off += c.byteLength; }
    } else {
      tarBytes = new Uint8Array(await file.arrayBuffer());
    }
    if (tarBytes.byteLength < 512 || (tarBytes.byteLength % 512) !== 0) {
      throw new Error('Truncated or unaligned tar archive (size must be a non-zero multiple of 512 bytes).');
    }
    let pos = 0;
    let entries = 0;
    let totalFileBytes = 0;
    let elfCount = 0;
    let zeroBlocks = 0;
    let pendingLongName = null;
    let pendingLongLink = null;
    while (pos + 512 <= tarBytes.byteLength) {
      const hdr = tarBytes.subarray(pos, pos + 512);
      let allZero = true;
      for (let i = 0; i < 512; i++) {
        if (hdr[i] !== 0) { allZero = false; break; }
      }
      if (allZero) {
        zeroBlocks += 1;
        pos += 512;
        if (zeroBlocks >= 2) break;
        continue;
      }
      zeroBlocks = 0;
      const declaredSum = parseTarOctal(hdr, 148, 8);
      if (!Number.isFinite(declaredSum)) throw new Error(`Malformed tar header checksum at offset ${pos}.`);
      let unsignedSum = 0;
      for (let i = 0; i < 512; i++) {
        unsignedSum += (i >= 148 && i < 156) ? 0x20 : hdr[i];
      }
      if (unsignedSum !== declaredSum) {
        throw new Error(`Invalid tar header checksum at offset ${pos}.`);
      }
      const typeFlag = hdr[156];
      const size = (hdr[124] & 0x80) !== 0 ? NaN : parseTarOctal(hdr, 124, 12);
      if (!Number.isFinite(size)) throw new Error(`Invalid or unsupported tar entry size at offset ${pos}.`);
      const dataStart = pos + 512;
      const paddedSize = Math.ceil(size / 512) * 512;
      if (dataStart + size > tarBytes.byteLength || dataStart + paddedSize > tarBytes.byteLength) {
        throw new Error(`Truncated tar entry payload at offset ${pos}.`);
      }
      let entryName;
      let linkName;
      try {
        const baseName = decodeTarCString(hdr, 0, 100);
        const prefix = decodeTarCString(hdr, 345, 155);
        entryName = pendingLongName !== null ? pendingLongName : (prefix ? `${prefix}/${baseName}` : baseName);
        linkName = pendingLongLink !== null ? pendingLongLink : decodeTarCString(hdr, 157, 100);
      } catch {
        throw new Error(`Non-UTF-8 path or linkname in tar header at offset ${pos}.`);
      }
      pendingLongName = null;
      pendingLongLink = null;
      if (typeFlag === 0x4c /* 'L' GNU longname */) {
        if (size > MAX_TAR_SYMLINK_LEN) throw new Error('GNU LongLink path exceeds length quota.');
        pendingLongName = decodeTarCString(tarBytes, dataStart, size);
        pos = dataStart + paddedSize;
        continue;
      }
      if (typeFlag === 0x4b /* 'K' GNU longlink */) {
        if (size > MAX_TAR_SYMLINK_LEN) throw new Error('GNU LongLink target exceeds length quota.');
        pendingLongLink = decodeTarCString(tarBytes, dataStart, size);
        pos = dataStart + paddedSize;
        continue;
      }
      if (typeFlag === 0x78 /* 'x' */ || typeFlag === 0x67 /* 'g' */) {
        pos = dataStart + paddedSize;
        continue;
      }
      entries += 1;
      if (entries > MAX_BROWSER_TAR_INODES) {
        throw new Error(`Archive exceeds inode quota (${MAX_BROWSER_TAR_INODES} entries).`);
      }
      totalFileBytes += size;
      if (totalFileBytes > MAX_BROWSER_TAR_BYTES) {
        throw new Error(`Archive total file size exceeds byte quota (${formatCatalogBytes(MAX_BROWSER_TAR_BYTES)}).`);
      }
      validateTarPathSafety(entryName, 'Archive entry path');
      if (typeFlag === 0x31 /* '1' hardlink */ || typeFlag === 0x32 /* '2' symlink */) {
        if (linkName.includes('\0')) throw new Error('Symlink/hardlink target contains NUL byte.');
        if (linkName.length === 0 || linkName.length > MAX_TAR_SYMLINK_LEN) {
          throw new Error(`Invalid symlink/hardlink target length (${linkName.length}).`);
        }
        if (typeFlag === 0x31) validateTarPathSafety(linkName, 'Hardlink target');
      }
      // Explicitly preserve ELF binaries (\x7fELF) & arbitrary data blobs without rejecting!
      if ((typeFlag === 0 || typeFlag === 0x30 /* '0' */) && size >= 4) {
        if (
          tarBytes[dataStart] === 0x7f
          && tarBytes[dataStart + 1] === 0x45
          && tarBytes[dataStart + 2] === 0x4c
          && tarBytes[dataStart + 3] === 0x46
        ) {
          elfCount += 1;
        }
      }
      pos = dataStart + paddedSize;
    }
    if (entries === 0) throw new Error('Archive contains zero entries.');
    // Phase 3 R2 H9: Hash of raw `.tar` archive bytes is strictly a safety pre-check digest
    // (`archive_sha384`), NEVER an `os-cowfs` cowtree Merkle head (`root_digest_sha384`)!
    const digestBuf = await crypto.subtle.digest('SHA-384', tarBytes);
    const archive_sha384 = bytesToLowerHex(new Uint8Array(digestBuf));
    return {
      ok: true,
      name,
      entries,
      elfCount,
      totalBytes: totalFileBytes,
      archiveBytes: tarBytes.byteLength,
      archive_sha384,
    };
  }

  function canonicalCatalogItemId(item) {
    if (!item || typeof item !== 'object' || !item.slug || !item.version) return null;
    if (item.scope === 'official_public') {
      return item.publisher === 'root' ? `ddi:official_public:${item.slug}:${item.version}` : null;
    }
    if ((item.scope === 'private' || item.scope === 'org') && typeof item.publisher === 'string' && item.publisher.startsWith('org:')) {
      const seg = item.publisher.slice(4);
      return /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(seg)
        ? `ddi:${seg}:${item.slug}:${item.version}`
        : null;
    }
    return null;
  }

  function isActionableVerifiedCatalogItem(item) {
    if (!item || item.revoked || item.verification?.status !== 'verified') return false;
    const canon = canonicalCatalogItemId(item);
    return canon !== null
      && item.id === canon
      && /^[a-f0-9]{96}$/.test(String(item.root_digest_sha384 || ''));
  }

  // Phase 3 R3 H11: Match Worker `parse_digest_pinned_oci_ref` (`[oci:]<repo>@sha256:<64hex>`).
  // Rejects tag-only OCI refs, uppercase digests, `..`, backslashes, and bare `ddi:` identifiers.
  function isDigestPinnedOciRef(raw) {
    if (typeof raw !== 'string') return false;
    const trimmed = raw.trim();
    const noPrefix = trimmed.startsWith('oci:') ? trimmed.slice(4).trim() : trimmed;
    if (!noPrefix || noPrefix.length > 256 || noPrefix.startsWith('ddi:') || noPrefix.includes('..')) {
      return false;
    }
    if (!/^[\x21-\x7e]+$/.test(noPrefix) || noPrefix.includes('\\')) return false;
    const idx = noPrefix.lastIndexOf('@sha256:');
    if (idx <= 0) return false;
    const repoPart = noPrefix.slice(0, idx);
    const digestHex = noPrefix.slice(idx + 8);
    if (!/^[0-9a-f]{64}$/.test(digestHex)) return false;
    if (repoPart.includes('@') || repoPart.includes(':')) return false;
    return repoPart.split('/').every(
      seg => seg.length >= 1 && seg.length <= 128 && /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/.test(seg),
    );
  }

  function validateCatalogPublishBacking({ tenant = null, volume_id = null, oci_ref = null } = {}) {
    const cleanTenant = typeof tenant === 'string' ? tenant.trim() : '';
    const cleanVol = typeof volume_id === 'string' ? volume_id.trim() : '';
    const cleanOci = typeof oci_ref === 'string' ? oci_ref.trim() : '';
    if (Boolean(cleanTenant) !== Boolean(cleanVol)) {
      return { ok: false, error: 'Specify both tenant and volume ID, or leave both blank (never volume_id without tenant).' };
    }
    if (cleanTenant && !/^[a-z0-9-]{1,64}$/.test(cleanTenant)) {
      return { ok: false, error: 'Invalid tenant format (expected 1-64 lowercase alphanumeric or hyphen characters).' };
    }
    if (cleanVol && (!/^[A-Za-z0-9._-]{1,128}$/.test(cleanVol) || cleanVol === '.' || cleanVol === '..')) {
      return { ok: false, error: 'Invalid volume ID format.' };
    }
    if (!cleanVol && !cleanOci) {
      return { ok: false, error: 'Specify a materialized backing target (paired tenant + volume ID, or a digest-pinned <repo>@sha256:<64hex> OCI ref) before publishing.' };
    }
    if (cleanOci && !isDigestPinnedOciRef(cleanOci)) {
      return { ok: false, error: 'OCI ref must be digest-pinned as <repo>@sha256:<64 lowercase hex> (tag-only references are rejected).' };
    }
    return { ok: true };
  }

  async function handleCatalogTarSelected(file) {
    const statusEl = root.querySelector('[data-catalog-tar-status]');
    const slugInp = root.querySelector('[data-catalog-pub-slug]');
    if (!file) {
      catalogTarState = null;
      if (statusEl) {
        delete statusEl.dataset.archiveSha384;
        statusEl.className = 'catalog-tar-status card-sub';
        statusEl.textContent = CATALOG_TAR_IDLE_HINT;
      }
      return;
    }
    const startSeq = catalogLoadSeq;
    if (statusEl) {
      delete statusEl.dataset.archiveSha384;
      statusEl.className = 'catalog-tar-status card-sub';
      statusEl.textContent = `Checking archive safety & computing archive_sha384 for ${file.name}…`;
    }
    try {
      const info = await inspectTarArchiveFile(file);
      if (catalogLoadSeq !== startSeq) return;
      catalogTarState = info;
      // Phase 3 R2 H9: NEVER populate `[data-catalog-pub-digest]` with raw `.tar` archive_sha384!
      // `root_digest_sha384` MUST be the committed `os-cowfs` cowtree Merkle head after pack upload.
      if (slugInp && !slugInp.value.trim()) {
        const guessed = info.name
          .replace(/\.(?:tar\.gz|tgz|tar)$/i, '')
          .toLowerCase()
          .replace(/[^a-z0-9-]+/g, '-')
          .replace(/^-+|-+$/g, '')
          .slice(0, 64);
        if (guessed) slugInp.value = guessed;
      }
      if (statusEl) {
        statusEl.dataset.archiveSha384 = info.archive_sha384;
        statusEl.className = 'catalog-tar-status card-sub is-ok';
        const elfNote = info.elfCount > 0 ? ` (${info.elfCount} ELF preserved)` : '';
        statusEl.textContent = `Archive OK: ${info.entries} entr${info.entries === 1 ? 'y' : 'ies'}${elfNote}, ${formatCatalogBytes(info.totalBytes)} · archive ${info.archive_sha384.slice(0, 16)}…`;
        setTooltip(
          statusEl,
          'Raw archive_sha384 is NOT the committed cowtree root_digest_sha384 — import into os-cowfs via importctl and paste the committed Merkle root SHA-384 below.',
        );
      }
    } catch (err) {
      if (catalogLoadSeq !== startSeq) return;
      catalogTarState = { ok: false, name: file.name, message: String(err?.message ?? err) };
      if (statusEl) {
        delete statusEl.dataset.archiveSha384;
        statusEl.className = 'catalog-tar-status card-sub is-err';
        statusEl.textContent = `Rejected unsafe archive: ${catalogTarState.message}`;
      }
    }
  }

  function populateSrCatalogSelect() {
    const sel = root.querySelector('[data-sr-catalog-select]');
    if (!sel) return;
    const prev = sel.value;
    sel.replaceChildren();
    const blank = document.createElement('option');
    blank.value = '';
    const verified = catalogItems.filter(isActionableVerifiedCatalogItem);
    blank.textContent = catalogLoading
      ? 'Verifying catalog DDIs…'
      : (verified.length > 0
          ? 'Select a verified dual-signed DDI or enter manually below…'
          : (catalogLoaded
              ? 'No pinned verified DDIs yet — pin a publisher key in Image Catalog or enter catalog_id below'
              : 'Open Image Catalog or select oci to load verified DDIs…'));
    sel.append(blank);
    for (const it of verified) {
      const opt = document.createElement('option');
      opt.value = it.id;
      opt.textContent = `${it.id} [${it.kind} · ${it.scope} · Verified]`;
      sel.append(opt);
    }
    if (prev && [...sel.options].some(o => o.value === prev)) sel.value = prev;
  }

  async function loadCatalogData() {
    if (!state?.cloud?.signed_in) return;
    const reqSeq = ++catalogLoadSeq;
    const reqAcctKey = currentCloudAccountKey();
    catalogLoading = true;
    catalogError = null;
    renderCatalogList();
    try {
      const resp = await verifyCatalogCall({
        scope: catalogScopeFilter,
        kind: catalogKindFilter,
        org: catalogOrgFilter,
        target_scope_org: catalogTargetOrg,
        include_revoked: catalogIncludeRevoked,
      });
      if (catalogLoadSeq !== reqSeq || !state?.cloud?.signed_in || currentCloudAccountKey() !== reqAcctKey) {
        return;
      }
      if (resp.status >= 200 && resp.status < 300) {
        catalogItems = Array.isArray(resp.body?.items) ? resp.body.items : [];
        if (activeClaimItemId && !isActionableVerifiedCatalogItem(catalogItems.find(it => it.id === activeClaimItemId))) {
          activeClaimItemId = null;
        }
        catalogMeta = {
          pins_count: Number(resp.body?.pins_count || 0),
          target_scope_org: resp.body?.target_scope_org || catalogTargetOrg || null,
          trust_scope_org_id: resp.body?.trust_scope_org_id || null,
          local_trust_sha384: resp.body?.local_trust_sha384 || null,
          effective_trust_sha384: resp.body?.effective_trust_sha384 || null,
          pinned_trust_sha384: resp.body?.pinned_trust_sha384 || null,
          trust_sha384: resp.body?.trust_sha384 || null,
          trust_epoch: resp.body?.trust_epoch ?? null,
          min_delegation_revocation_seq: resp.body?.min_delegation_revocation_seq ?? null,
          delegations_error: resp.body?.delegations_error || null,
        };
        catalogLoaded = true;
        catalogError = null;
      } else {
        catalogError = resp.body?.error || `Failed to load & verify catalog (HTTP ${resp.status}).`;
      }
    } catch (err) {
      if (catalogLoadSeq !== reqSeq) return;
      catalogError = String(err?.message ?? err ?? 'Catalog verification failed.');
    } finally {
      if (catalogLoadSeq === reqSeq) {
        catalogLoading = false;
        renderCatalogList();
        populateSrCatalogSelect();
      }
    }
  }

  async function loadCatalogPublisherKeys(orgSlug) {
    if (!orgSlug || !state?.cloud?.signed_in) {
      catalogPubKeys = [];
      catalogPubKeysOrg = null;
      renderCatalogPublishKeySelect();
      return;
    }
    const reqSeq = ++catalogPubKeysSeq;
    const reqAcctKey = currentCloudAccountKey();
    catalogPubKeysOrg = orgSlug;
    catalogPubKeysLoading = true;
    renderCatalogPublishKeySelect();
    try {
      const resp = await cloudApiCall('GET', `/api/cloud/orgs/${encodeURIComponent(orgSlug)}/publisher-keys`);
      if (catalogPubKeysSeq !== reqSeq || !state?.cloud?.signed_in || currentCloudAccountKey() !== reqAcctKey) {
        return;
      }
      catalogPubKeys = resp.status >= 200 && resp.status < 300 && Array.isArray(resp.body?.publisher_keys)
        ? resp.body.publisher_keys
        : [];
    } catch {
      if (catalogPubKeysSeq === reqSeq) catalogPubKeys = [];
    } finally {
      if (catalogPubKeysSeq === reqSeq) {
        catalogPubKeysLoading = false;
        renderCatalogPublishKeySelect();
      }
    }
  }

  function renderCatalogPublishKeySelect() {
    const keySel = root.querySelector('[data-catalog-pub-key]');
    if (!keySel) return;
    const prev = keySel.value;
    keySel.replaceChildren();
    if (catalogPubKeysLoading) {
      const o = document.createElement('option');
      o.value = '';
      o.textContent = 'Loading publisher keys…';
      keySel.append(o);
      return;
    }
    const active = catalogPubKeys.filter(k => k && k.status === 'active' && !k.revoked_at);
    const wrapped = active.filter(k => k.custody_mode === 'wrapped');
    if (wrapped.length === 0) {
      const o = document.createElement('option');
      o.value = '';
      o.textContent = active.length > 0
        ? 'No wrapped keys (offline_ci keys sign via importctl --sign-key)'
        : 'No active publisher keys in this org (create one in Cloud IAM)';
      keySel.append(o);
      return;
    }
    for (const k of wrapped) {
      const o = document.createElement('option');
      o.value = k.id;
      const rotTag = k.rotation_required ? ' · Rotation required' : '';
      o.textContent = `${k.slug || k.id} (${k.id} · v${k.key_version}${rotTag})`;
      if (k.rotation_required) o.disabled = true;
      keySel.append(o);
    }
    if (prev && [...keySel.options].some(o => o.value === prev && !o.disabled)) {
      keySel.value = prev;
    }
  }

  function syncCatalogPublishScopeFields() {
    const ctx = state?.cloud?.signed_in ? effectiveCloudContext(state.cloud) : null;
    const scopeSel = root.querySelector('[data-catalog-pub-scope]');
    const orgSel = root.querySelector('[data-catalog-pub-org]');
    const delWrap = root.querySelector('[data-catalog-pub-delegation-wrap]');
    const optOfficial = root.querySelector('[data-catalog-opt-official]');
    const isRoot = Number(ctx?.uid) === 0;
    if (optOfficial) {
      optOfficial.hidden = !isRoot;
      optOfficial.disabled = !isRoot;
    }
    if (scopeSel && !isRoot && scopeSel.value === 'official_public') {
      scopeSel.value = 'private';
    }
    const scope = scopeSel?.value || 'private';
    if (delWrap) delWrap.hidden = scope !== 'official_public';
    if (orgSel && ctx) {
      const orgs = Array.isArray(ctx.orgs) ? ctx.orgs : [];
      const candidates = scope === 'official_public'
        ? orgs.filter(o => o.slug === 'personal-0' || isPersonalOrg(o))
        : (scope === 'private'
            ? orgs.filter(o => isPersonalOrg(o))
            : orgs.filter(o => !isPersonalOrg(o)));
      const prev = orgSel.value;
      orgSel.replaceChildren();
      if (candidates.length === 0) {
        const o = document.createElement('option');
        o.value = '';
        o.textContent = scope === 'org' ? 'No organizations available' : 'Personal workspace unavailable';
        orgSel.append(o);
      } else {
        for (const org of candidates) {
          const o = document.createElement('option');
          o.value = org.slug;
          o.textContent = org.display_name ? `${org.display_name} (${org.slug})` : org.slug;
          orgSel.append(o);
        }
        if (prev && candidates.some(o => o.slug === prev)) orgSel.value = prev;
      }
      const chosenOrg = orgSel.value || '';
      if (chosenOrg && chosenOrg !== catalogPubKeysOrg && !catalogPubKeysLoading) {
        void loadCatalogPublisherKeys(chosenOrg);
      } else if (!chosenOrg) {
        catalogPubKeys = [];
        catalogPubKeysOrg = null;
        renderCatalogPublishKeySelect();
      }
    }
  }

  function syncCatalogClaimNamespaces(itemId, orgSlug) {
    const nsSel = root.querySelector(`[data-catalog-claim-ns="${CSS.escape(itemId)}"]`);
    if (!nsSel) return;
    const ctx = state?.cloud?.signed_in ? effectiveCloudContext(state.cloud) : null;
    const org = (ctx?.orgs || []).find(o => o.slug === orgSlug);
    const nss = (ctx?.namespaces || []).filter(n => n.org_slug === orgSlug || (org && n.org_id === org.id));
    nsSel.replaceChildren();
    if (nss.length === 0) {
      const o = document.createElement('option');
      o.value = 'default';
      o.textContent = 'default';
      nsSel.append(o);
      return;
    }
    for (const ns of nss) {
      const o = document.createElement('option');
      o.value = ns.slug;
      o.textContent = ns.slug;
      nsSel.append(o);
    }
  }

  function renderCatalogSection(cloud, signedIn, busy) {
    const outCard = root.querySelector('[data-catalog-signedout]');
    const inWrap = root.querySelector('[data-catalog-signedin]');
    const togglePubBtn = root.querySelector('[data-catalog-toggle-publish]');
    const refreshBtn = root.querySelector('[data-catalog-refresh]');
    if (!outCard || !inWrap) return;
    outCard.hidden = signedIn;
    inWrap.hidden = !signedIn;
    if (togglePubBtn) {
      togglePubBtn.hidden = !signedIn;
      togglePubBtn.disabled = busy;
      togglePubBtn.textContent = catalogPublishOpen ? 'Hide Publish' : 'Import & Publish';
    }
    if (refreshBtn) refreshBtn.disabled = busy || !signedIn || catalogLoading;
    if (!signedIn) return;

    const drawer = root.querySelector('[data-catalog-publish-drawer]');
    if (drawer) drawer.hidden = !catalogPublishOpen;
    const digestInp = root.querySelector('[data-catalog-pub-digest]');
    if (digestInp) {
      digestInp.placeholder = '96-char SHA-384 Merkle root';
      setTooltip(digestInp, 'Committed os-cowfs cowtree Merkle root SHA-384 (from imported volume or COWP snapshot — NOT raw .tar archive_sha384)');
    }
    const ociPubInp = root.querySelector('[data-catalog-pub-oci]');
    if (ociPubInp) {
      ociPubInp.placeholder = 'org/image@sha256:<64 hex>';
      setTooltip(ociPubInp, 'Digest-pinned OCI reference (tag-only references are rejected)');
    }

    const vaultNote = root.querySelector('[data-catalog-pub-vault-note]');
    if (vaultNote) {
      if (!cloud.vault_unlocked) {
        vaultNote.hidden = false;
        vaultNote.textContent = 'Vault is locked — unlock your Key Vault in Accounts & Cloud before signing.';
      } else {
        vaultNote.hidden = true;
        vaultNote.textContent = '';
      }
    }
    const pubSubmitBtn = root.querySelector('[data-catalog-pub-submit]');
    if (pubSubmitBtn) pubSubmitBtn.disabled = busy || !cloud.vault_unlocked;

    for (const pill of root.querySelectorAll('[data-catalog-scope]')) {
      pill.classList.toggle('active', (pill.dataset.catalogScope || '') === catalogScopeFilter);
    }
    for (const pill of root.querySelectorAll('[data-catalog-kind]')) {
      pill.classList.toggle('active', (pill.dataset.catalogKind || '') === catalogKindFilter);
    }
    const ctx = effectiveCloudContext(cloud);
    const orgFilterSel = root.querySelector('[data-catalog-org-filter]');
    if (orgFilterSel && ctx) {
      const orgs = Array.isArray(ctx.orgs) ? ctx.orgs : [];
      const prev = catalogOrgFilter;
      orgFilterSel.replaceChildren();
      const allOpt = document.createElement('option');
      allOpt.value = '';
      allOpt.textContent = 'All accessible organizations';
      orgFilterSel.append(allOpt);
      for (const o of orgs) {
        const opt = document.createElement('option');
        opt.value = o.slug;
        opt.textContent = isPersonalOrg(o) ? `My Workspace (${o.slug})` : (o.display_name ? `${o.display_name} (${o.slug})` : o.slug);
        orgFilterSel.append(opt);
      }
      orgFilterSel.value = [...orgFilterSel.options].some(o => o.value === prev) ? prev : '';
      // Phase 3 R3 H15: Separate consuming destination workspace selector (`target_scope_org`)
      // from browse filter `org` so Verified/Unpinned badges always reflect the claim target org.
      let targetOrgSel = root.querySelector('[data-catalog-target-org]');
      if (!targetOrgSel && orgFilterSel.parentElement) {
        targetOrgSel = document.createElement('select');
        targetOrgSel.dataset.catalogTargetOrg = '';
        targetOrgSel.setAttribute('aria-label', 'Verify pins for claim target organization');
        orgFilterSel.insertAdjacentElement('afterend', targetOrgSel);
      }
      if (targetOrgSel) {
        const prevTarget = catalogTargetOrg;
        targetOrgSel.replaceChildren();
        const defOpt = document.createElement('option');
        defOpt.value = '';
        defOpt.textContent = 'Verify for: Publisher / Filter org';
        targetOrgSel.append(defOpt);
        for (const o of orgs) {
          const opt = document.createElement('option');
          opt.value = o.slug;
          opt.textContent = isPersonalOrg(o)
            ? `Verify for: My Workspace (${o.slug})`
            : `Verify for: ${o.display_name ? `${o.display_name} (${o.slug})` : o.slug}`;
          targetOrgSel.append(opt);
        }
        const nextVal = [...targetOrgSel.options].some(o => o.value === prevTarget) ? prevTarget : '';
        targetOrgSel.value = nextVal;
        catalogTargetOrg = nextVal;
      }
    }
    const incRevChk = root.querySelector('[data-catalog-include-revoked]');
    if (incRevChk) incRevChk.checked = catalogIncludeRevoked;

    if (catalogPublishOpen) {
      syncCatalogPublishScopeFields();
    }

    const activeSec = localSection || state?.section || 'accounts';
    if (activeSec === 'catalog' && !catalogLoaded && !catalogLoading) {
      void loadCatalogData();
    }
    renderCatalogList();
  }

  function renderCatalogList() {
    const listEl = root.querySelector('[data-catalog-list]');
    const countBadge = root.querySelector('[data-catalog-count-badge]');
    const summaryEl = root.querySelector('[data-catalog-trust-summary]');
    const refreshBtn = root.querySelector('[data-catalog-refresh]');
    if (!listEl) return;
    const busy = Boolean(state?.busy);
    if (refreshBtn) refreshBtn.disabled = busy || !state?.cloud?.signed_in || catalogLoading;
    const ctx = state?.cloud?.signed_in ? effectiveCloudContext(state.cloud) : null;
    if (countBadge) {
      const vCount = catalogItems.filter(isActionableVerifiedCatalogItem).length;
      countBadge.textContent = catalogLoading
        ? 'Verifying…'
        : `${catalogItems.length} DDI${catalogItems.length === 1 ? '' : 's'} (${vCount} verified)`;
    }
    if (summaryEl && catalogMeta) {
      const activeSha = catalogMeta.effective_trust_sha384 || catalogMeta.local_trust_sha384;
      const epochNote = Number.isInteger(catalogMeta.trust_epoch) ? ` (epoch ${catalogMeta.trust_epoch})` : '';
      const trustTag = activeSha
        ? `trust ${activeSha.slice(0, 12)}…${epochNote}`
        : 'no local root trust pin loaded';
      const scopeNote = catalogMeta.target_scope_org
        ? ` · scope org:${catalogMeta.target_scope_org}`
        : '';
      const delWarn = catalogMeta.delegations_error
        ? ` · revocation check failed closed (${catalogMeta.delegations_error})`
        : '';
      summaryEl.textContent = `Verified locally · ${catalogMeta.pins_count} pin${catalogMeta.pins_count === 1 ? '' : 's'}${scopeNote}${delWarn}`;
      setTooltip(
        summaryEl,
        `ML-DSA-87 + SLH-DSA-SHA2-256s · ${trustTag}. Verified independently against publisher pins; raw metadata pubkeys are never trusted.`,
      );
    }
    listEl.replaceChildren();
    if (catalogLoading) {
      listEl.append(el('div', 'iam-empty', 'Loading and verifying catalog…'));
      return;
    }
    if (catalogError) {
      listEl.append(el('div', 'iam-empty', catalogError));
      return;
    }
    if (!catalogItems.length) {
      listEl.append(el('div', 'iam-empty', 'No catalog DDIs match the current Scope / Kind filters.'));
      return;
    }
    for (const item of catalogItems) {
      const v = item.verification || { status: 'invalid', badge: 'Invalid Signature / Tampered', reason: 'Missing verification status.' };
      const isVerified = isActionableVerifiedCatalogItem(item);
      const isUnpinned = v.status === 'unpinned' && !item.revoked;
      const isBootableKind = item.kind === 'rootfs' || item.kind === 'boot';
      const card = el('div', 'catalog-item');
      card.dataset.catalogItemId = item.id;

      const head = el('div', 'catalog-item-head');
      const titleBox = el('div', 'catalog-item-title');
      titleBox.append(el('strong', null, `${item.slug}:${item.version}`));
      titleBox.append(el('span', 'badge', item.kind));
      const scopeLabel = item.scope === 'official_public'
        ? 'Official · Public'
        : (item.scope === 'private' ? 'Private · ZK' : 'Org · ZK');
      titleBox.append(el('span', item.scope === 'official_public' ? 'badge badge-accent' : 'badge', scopeLabel));

      const vBadgeClass = v.status === 'verified'
        ? 'badge badge-verified'
        : (v.status === 'unpinned' ? 'badge badge-unpinned' : 'badge badge-tampered');
      const vBadgeText = v.status === 'verified'
        ? (v.badge && /dual/i.test(v.badge) ? 'Dual-Signed' : 'Verified')
        : (v.status === 'unpinned' ? 'Unpinned' : 'Invalid');
      const vBadge = el('span', vBadgeClass, vBadgeText);
      vBadge.tabIndex = 0;
      const vTip = v.status === 'verified'
        ? `${v.reason || v.badge || 'Verified locally'} · ML-DSA-87 + SLH-DSA-SHA2-256s`
        : (v.reason || v.badge || 'Invalid signature or tampered image');
      setTooltip(vBadge, vTip);
      vBadge.dataset.catalogVerifyStatus = v.status;
      titleBox.append(vBadge);

      const acts = el('div', 'catalog-item-actions');
      if (isVerified) {
        const claimBtn = el('button', 'btn-primary', activeClaimItemId === item.id ? 'Close Claim' : 'Claim volume');
        claimBtn.type = 'button';
        claimBtn.disabled = busy;
        claimBtn.dataset.catalogOpenClaim = item.id;
        acts.append(claimBtn);

        const pullBtn = el('button', 'btn-secondary', 'Pull DDI');
        pullBtn.type = 'button';
        pullBtn.disabled = busy;
        pullBtn.dataset.catalogOpenPull = item.id;
        acts.append(pullBtn);

        if (isBootableKind) {
          const bootBtn = el('button', 'btn-secondary', 'Add boot entry');
          bootBtn.type = 'button';
          bootBtn.disabled = busy;
          bootBtn.dataset.catalogOpenBoot = item.id;
          acts.append(bootBtn);
        }
      }
      if (isUnpinned && (item.scope === 'org' || item.scope === 'private')) {
        const isConfirming = pendingPinConfirm?.itemId === item.id;
        const pinBtn = el('button', isConfirming ? 'btn-primary' : 'btn-secondary', isConfirming ? 'Confirm Pin Key' : 'Pin org publisher key');
        pinBtn.type = 'button';
        pinBtn.disabled = busy;
        pinBtn.dataset.catalogPinKey = item.id;
        acts.append(pinBtn);
        if (isConfirming) {
          const cancelPin = el('button', 'btn-secondary', 'Cancel');
          cancelPin.type = 'button';
          cancelPin.dataset.catalogPinCancel = item.id;
          acts.append(cancelPin);
        }
      }
      if (!item.revoked && (item.scope !== 'official_public' || Number(ctx?.uid) === 0)) {
        const revBtn = el('button', 'btn-secondary', pendingRevokeCatalogId === item.id ? 'Confirm Revoke' : 'Revoke');
        revBtn.type = 'button';
        revBtn.disabled = busy;
        revBtn.dataset.catalogRevoke = item.id;
        acts.append(revBtn);
      }
      head.append(titleBox, acts);
      card.append(head);

      const meta = el('div', 'catalog-item-meta');
      meta.append(el('code', null, item.id));
      meta.append(el('span', null, `publisher=${item.publisher || item.publisher_org_id}`));
      meta.append(el('span', null, `key=${item.publisher_key_id} (v${item.key_epoch})`));
      meta.append(el('span', null, `sha384=${String(item.root_digest_sha384 || '').slice(0, 16)}…`));
      if (item.delegation_id) meta.append(el('span', null, `delegation=${item.delegation_id}`));
      if (item.architecture) meta.append(el('span', null, `arch=${item.architecture}`));
      if (item.size_bytes != null) meta.append(el('span', null, formatCatalogBytes(item.size_bytes)));
      card.append(meta);

      if (item.description) {
        card.append(el('div', 'card-sub', item.description));
      }
      if (v.reason && v.status !== 'verified') {
        card.append(el('div', 'card-sub', v.reason));
      }

      if (pendingPinConfirm?.itemId === item.id) {
        const box = el('div', 'catalog-inline-drawer');
        box.append(el('strong', null, 'Verify dual public key fingerprints before pinning independently:'));
        box.append(el('div', 'catalog-pin-fp', `Trust scope: org:${pendingPinConfirm.scopeOrg} · Subject: ${pendingPinConfirm.subjectOrgId} · Key: ${pendingPinConfirm.publisherKeyId}`));
        box.append(el('div', 'catalog-pin-fp', `ML-DSA-87 KID: ${pendingPinConfirm.dsa_kid_hex}`));
        box.append(el('div', 'catalog-pin-fp', `SLH-DSA-256s KID: ${pendingPinConfirm.slh_kid_hex}`));
        box.append(el('div', 'card-sub', 'Click "Confirm Pin Key" above to store this key in /api/cloud/trust/publisher-pins and re-verify dual signatures.'));
        card.append(box);
      }

      if (activeClaimItemId === item.id && isVerified) {
        const box = el('div', 'catalog-inline-drawer');
        box.append(el('strong', null, `Claim image-backed os-cowfs volume from ${item.slug}:${item.version}`));
        const grid = el('div', 'iam-form-grid-3');
        const orgLbl = el('label', 'field-stack');
        orgLbl.append(el('span', null, 'Target org'));
        const orgSel = document.createElement('select');
        orgSel.dataset.catalogClaimOrg = item.id;
        const orgs = Array.isArray(ctx?.orgs) ? ctx.orgs : [];
        for (const o of orgs) {
          const opt = document.createElement('option');
          opt.value = o.slug;
          opt.textContent = isPersonalOrg(o) ? `My Workspace (${o.slug})` : o.slug;
          orgSel.append(opt);
        }
        const verifiedScopeSlug = String(v.scope_org_id || '').startsWith('org:')
          ? String(v.scope_org_id).slice(4)
          : '';
        const pubOrgSlug = String(item.publisher_org_id || '').startsWith('org:')
          ? String(item.publisher_org_id).slice(4)
          : '';
        const preferredClaimOrg = [catalogTargetOrg, verifiedScopeSlug, catalogOrgFilter, pubOrgSlug]
          .find(slug => slug && [...orgSel.options].some(o => o.value === slug));
        if (preferredClaimOrg) orgSel.value = preferredClaimOrg;
        orgLbl.append(orgSel);

        const nsLbl = el('label', 'field-stack');
        nsLbl.append(el('span', null, 'Namespace'));
        const nsSel = document.createElement('select');
        nsSel.dataset.catalogClaimNs = item.id;
        const defaultOrgSlug = orgSel.value || '';
        const nss = (ctx?.namespaces || []).filter(n => n.org_slug === defaultOrgSlug);
        if (nss.length === 0) {
          const o = document.createElement('option');
          o.value = 'default';
          o.textContent = 'default';
          nsSel.append(o);
        } else {
          for (const ns of nss) {
            const o = document.createElement('option');
            o.value = ns.slug;
            o.textContent = ns.slug;
            nsSel.append(o);
          }
        }
        nsLbl.append(nsSel);

        const slugLbl = el('label', 'field-stack');
        slugLbl.append(el('span', null, 'Claim slug'));
        const slugInp = document.createElement('input');
        slugInp.type = 'text';
        slugInp.maxLength = 32;
        slugInp.value = String(item.slug || 'ddi').slice(0, 32);
        slugInp.dataset.catalogClaimSlug = item.id;
        slugLbl.append(slugInp);
        grid.append(orgLbl, nsLbl, slugLbl);
        box.append(grid);

        const bootLbl = el('label', 'check-row');
        const bootChk = document.createElement('input');
        bootChk.type = 'checkbox';
        bootChk.checked = item.kind === 'rootfs';
        bootChk.dataset.catalogClaimBootable = item.id;
        bootLbl.append(bootChk, el('span', null, 'Mark claim bootable (os.bootable=true)'));
        box.append(bootLbl);

        const cActs = el('div', 'card-actions');
        const subBtn = el('button', 'btn-primary', 'Create Claim');
        subBtn.type = 'button';
        subBtn.dataset.catalogClaimSubmit = item.id;
        const canBtn = el('button', 'btn-secondary', 'Cancel');
        canBtn.type = 'button';
        canBtn.dataset.catalogDrawerClose = item.id;
        cActs.append(subBtn, canBtn);
        box.append(cActs);
        card.append(box);
      }

      if (activePullItemId === item.id && isVerified) {
        const box = el('div', 'catalog-inline-drawer');
        const cmd = `importctl pull-oci ${item.id} --verify-pins`;
        box.append(el('strong', null, 'Pull verified DDI via CLI or attach an existing claim'));
        const cmdRow = el('div', 'catalog-cmd-box');
        cmdRow.append(el('code', null, cmd));
        const copyBtn = el('button', 'btn-secondary', 'Copy');
        copyBtn.type = 'button';
        copyBtn.dataset.catalogCopyCmd = cmd;
        cmdRow.append(copyBtn);
        box.append(cmdRow);
        const matchingSr = (ctx?.sysroots || []).find(s => s.catalog_id === item.id);
        if (matchingSr) {
          const attRow = el('div', 'card-actions');
          const attBtn = el('button', 'btn-primary', `Attach Claim (${matchingSr.org_slug}/${matchingSr.namespace_slug}/${matchingSr.slug} · RO)`);
          attBtn.type = 'button';
          attBtn.dataset.catalogAttachSr = matchingSr.id;
          attRow.append(attBtn);
          box.append(attRow);
        }
        card.append(box);
      }

      if (activeBootItemId === item.id && isVerified && isBootableKind) {
        const matchingSr = (ctx?.sysroots || []).find(
          s => s.catalog_id === item.id
            && (!s.expected_root_sha384 || s.expected_root_sha384 === item.root_digest_sha384),
        );
        const defaultRoot = matchingSr
          ? `root=oci:sr:${matchingSr.org_slug}:${matchingSr.namespace_slug}:${matchingSr.slug} ro init=/usr/bin/init`
          : '';
        const box = el('div', 'catalog-inline-drawer');
        box.append(el('strong', null, `Add local /boot BLS entry for ${item.slug}:${item.version}`));
        if (!matchingSr) {
          box.append(el(
            'div',
            'card-sub',
            'Claim this verified DDI into a workspace first so a valid root=oci:sr:<org>:<ns>:<slug> boot entry can be generated from the verified claim.',
          ));
        }
        const grid = el('div', 'iam-form-grid-3');
        const idLbl = el('label', 'field-stack');
        idLbl.append(el('span', null, 'Entry filename'));
        const idInp = document.createElement('input');
        idInp.type = 'text';
        idInp.maxLength = 128;
        idInp.value = `os-ddi-${String(item.slug || 'img').replace(/[^a-z0-9-]/g, '')}.conf`;
        idInp.dataset.catalogBootId = item.id;
        idLbl.append(idInp);

        const tLbl = el('label', 'field-stack');
        tLbl.append(el('span', null, 'Title'));
        const tInp = document.createElement('input');
        tInp.type = 'text';
        tInp.maxLength = 128;
        tInp.value = `OS DDI ${item.slug} (${item.version})`;
        tInp.dataset.catalogBootTitle = item.id;
        tLbl.append(tInp);

        const vLbl = el('label', 'field-stack');
        vLbl.append(el('span', null, 'Version'));
        const vInp = document.createElement('input');
        vInp.type = 'text';
        vInp.maxLength = 128;
        vInp.value = item.version || '1.0.0-os';
        vInp.dataset.catalogBootVersion = item.id;
        vLbl.append(vInp);
        grid.append(idLbl, tLbl, vLbl);
        box.append(grid);

        const oLbl = el('label', 'field-stack');
        oLbl.append(el('span', null, 'Kernel options'));
        const oInp = document.createElement('input');
        oInp.type = 'text';
        oInp.maxLength = 1024;
        oInp.value = defaultRoot;
        oInp.dataset.catalogBootOpts = item.id;
        oLbl.append(oInp);
        box.append(oLbl);

        const dLbl = el('label', 'check-row');
        const dChk = document.createElement('input');
        dChk.type = 'checkbox';
        dChk.dataset.catalogBootDefault = item.id;
        dLbl.append(dChk, el('span', null, 'Set as default boot entry'));
        box.append(dLbl);

        const bActs = el('div', 'card-actions');
        const saveBtn = el('button', 'btn-primary', 'Write BLS Entry');
        saveBtn.type = 'button';
        saveBtn.disabled = busy || !matchingSr;
        saveBtn.dataset.catalogBootSubmit = item.id;
        const canBtn = el('button', 'btn-secondary', 'Cancel');
        canBtn.type = 'button';
        canBtn.dataset.catalogDrawerClose = item.id;
        bActs.append(saveBtn, canBtn);
        box.append(bActs);
        card.append(box);
      }

      listEl.append(card);
    }
  }

  async function handleCatalogClick(e) {
    if (e.target.closest('[data-catalog-refresh]')) {
      clearCatalogTransientActions();
      void loadCatalogData();
      return true;
    }
    if (e.target.closest('[data-catalog-toggle-publish]')) {
      catalogPublishOpen = !catalogPublishOpen;
      renderCatalogSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in), Boolean(state?.busy));
      return true;
    }
    if (e.target.closest('[data-catalog-close-publish]')) {
      catalogPublishOpen = false;
      renderCatalogSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in), Boolean(state?.busy));
      return true;
    }
    if (e.target.closest('[data-catalog-pub-reset]')) {
      catalogTarState = null;
      const tarInp = root.querySelector('[data-catalog-tar-input]');
      if (tarInp) tarInp.value = '';
      for (const sel of ['[data-catalog-pub-slug]', '[data-catalog-pub-version]', '[data-catalog-pub-digest]', '[data-catalog-pub-tenant]', '[data-catalog-pub-vol]', '[data-catalog-pub-oci]', '[data-catalog-pub-delegation]', '[data-catalog-pub-desc]']) {
        const inp = root.querySelector(sel);
        if (inp) inp.value = '';
      }
      const statusEl = root.querySelector('[data-catalog-tar-status]');
      if (statusEl) {
        delete statusEl.dataset.archiveSha384;
        statusEl.className = 'catalog-tar-status card-sub';
        statusEl.textContent = CATALOG_TAR_IDLE_HINT;
      }
      return true;
    }
    if (e.target.closest('[data-catalog-pub-submit]')) {
      const scope = (root.querySelector('[data-catalog-pub-scope]')?.value || '').trim();
      const kind = (root.querySelector('[data-catalog-pub-kind]')?.value || '').trim();
      const org_slug = (root.querySelector('[data-catalog-pub-org]')?.value || '').trim();
      const slug = (root.querySelector('[data-catalog-pub-slug]')?.value || '').trim();
      const version = (root.querySelector('[data-catalog-pub-version]')?.value || '').trim();
      const publisher_key_id = (root.querySelector('[data-catalog-pub-key]')?.value || '').trim();
      const root_digest_sha384 = (root.querySelector('[data-catalog-pub-digest]')?.value || '').trim().toLowerCase();
      const tenant = (root.querySelector('[data-catalog-pub-tenant]')?.value || '').trim() || null;
      const volume_id = (root.querySelector('[data-catalog-pub-vol]')?.value || '').trim() || null;
      const oci_ref = (root.querySelector('[data-catalog-pub-oci]')?.value || '').trim() || null;
      const delegation_id = scope === 'official_public'
        ? ((root.querySelector('[data-catalog-pub-delegation]')?.value || '').trim() || null)
        : null;
      const architecture = (root.querySelector('[data-catalog-pub-arch]')?.value || '').trim() || null;
      const description = (root.querySelector('[data-catalog-pub-desc]')?.value || '').trim() || null;
      if (catalogTarState && catalogTarState.ok === false) {
        showToast('error', `Fix or clear rejected archive before publishing: ${catalogTarState.message}`);
        return true;
      }
      if (!org_slug || !publisher_key_id || !slug || !version || !/^[a-f0-9]{96}$/.test(root_digest_sha384)) {
        showToast('error', 'Select an org and wrapped publisher key, and enter slug, version, and 96-hex os-cowfs Merkle root SHA-384 digest.');
        return true;
      }
      if (catalogTarState?.ok && root_digest_sha384 === catalogTarState.archive_sha384) {
        showToast('error', 'root_digest_sha384 cannot be the raw .tar archive_sha384. Import the archive into os-cowfs, push its COWP packs, and enter the committed cowtree Merkle root SHA-384.');
        return true;
      }
      if (Boolean(tenant) !== Boolean(volume_id)) {
        showToast('error', 'Specify both tenant and volume ID, or leave both blank (never volume_id without tenant).');
        return true;
      }
      if (!volume_id && !oci_ref) {
        showToast('error', 'Specify a materialized backing target (paired tenant + volume ID, or a digest-pinned <repo>@sha256:<64hex> OCI ref) before publishing.');
        return true;
      }
      const backingCheck = validateCatalogPublishBacking({ tenant, volume_id, oci_ref });
      if (!backingCheck.ok) {
        showToast('error', backingCheck.error);
        return true;
      }
      pendingVaultRefresh = 'catalog';
      send({
        t: 'publish_catalog_ddi',
        org_slug,
        publisher_key_id,
        scope,
        kind,
        slug,
        version,
        root_digest_sha384,
        tenant,
        volume_id,
        oci_ref,
        delegation_id,
        description,
        architecture,
        size_bytes: catalogTarState?.ok ? catalogTarState.totalBytes : null,
      });
      return true;
    }
    const scopeBtn = e.target.closest('[data-catalog-scope]');
    if (scopeBtn) {
      catalogScopeFilter = scopeBtn.dataset.catalogScope || '';
      clearCatalogTransientActions();
      renderCatalogSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in), Boolean(state?.busy));
      void loadCatalogData();
      return true;
    }
    const kindBtn = e.target.closest('[data-catalog-kind]');
    if (kindBtn) {
      catalogKindFilter = kindBtn.dataset.catalogKind || '';
      clearCatalogTransientActions();
      renderCatalogSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in), Boolean(state?.busy));
      void loadCatalogData();
      return true;
    }
    if (e.target.closest('[data-catalog-drawer-close]')) {
      clearCatalogTransientActions();
      renderCatalogList();
      return true;
    }
    const openClaim = e.target.closest('[data-catalog-open-claim]');
    if (openClaim) {
      const id = openClaim.dataset.catalogOpenClaim;
      activeClaimItemId = activeClaimItemId === id ? null : id;
      activePullItemId = null;
      activeBootItemId = null;
      renderCatalogList();
      return true;
    }
    const openPull = e.target.closest('[data-catalog-open-pull]');
    if (openPull) {
      const id = openPull.dataset.catalogOpenPull;
      activePullItemId = activePullItemId === id ? null : id;
      activeClaimItemId = null;
      activeBootItemId = null;
      renderCatalogList();
      return true;
    }
    const openBoot = e.target.closest('[data-catalog-open-boot]');
    if (openBoot) {
      const id = openBoot.dataset.catalogOpenBoot;
      activeBootItemId = activeBootItemId === id ? null : id;
      activeClaimItemId = null;
      activePullItemId = null;
      renderCatalogList();
      return true;
    }
    const copyCmd = e.target.closest('[data-catalog-copy-cmd]');
    if (copyCmd) {
      send({ t: 'copy_text', text: copyCmd.dataset.catalogCopyCmd || '' });
      showToast('notice', 'Copied importctl command.');
      return true;
    }
    const attSr = e.target.closest('[data-catalog-attach-sr]');
    if (attSr) {
      const ctx = state?.cloud?.signed_in ? effectiveCloudContext(state.cloud) : null;
      const sr = (ctx?.sysroots || []).find(s => s.id === attSr.dataset.catalogAttachSr);
      if (!sr) return true;
      send({
        t: 'attach_sysroot',
        org_slug: sr.org_slug,
        namespace_slug: sr.namespace_slug,
        slug: sr.slug,
        sysroot_id: sr.id,
        backing: sr.backing,
        tenant: sr.tenant ?? null,
        volume_id: sr.volume_id ?? null,
        read_only: true,
        claim_generation: Number(sr.claim_generation || 0),
      });
      return true;
    }
    const claimSub = e.target.closest('[data-catalog-claim-submit]');
    if (claimSub) {
      const itemId = claimSub.dataset.catalogClaimSubmit;
      const item = catalogItems.find(it => it.id === itemId);
      if (!isActionableVerifiedCatalogItem(item)) {
        showToast('error', 'Refusing to claim: catalog DDI is not verified with a canonical signed ID.');
        return true;
      }
      const esc = CSS.escape(item.id);
      const org = (root.querySelector(`[data-catalog-claim-org="${esc}"]`)?.value || '').trim();
      const namespace = (root.querySelector(`[data-catalog-claim-ns="${esc}"]`)?.value || '').trim();
      const slug = (root.querySelector(`[data-catalog-claim-slug="${esc}"]`)?.value || '').trim();
      const bootable = Boolean(root.querySelector(`[data-catalog-claim-bootable="${esc}"]`)?.checked);
      if (!org || !namespace || !slug) {
        showToast('error', 'Select org, namespace, and claim slug.');
        return true;
      }
      if (item.scope !== 'official_public') {
        const expectedScopeId = `org:${org}`;
        const verifiedScopeId = item.verification?.scope_org_id || null;
        if (verifiedScopeId !== expectedScopeId) {
          catalogTargetOrg = org;
          const targetSel = root.querySelector('[data-catalog-target-org]');
          if (targetSel && [...targetSel.options].some(o => o.value === org)) targetSel.value = org;
          showToast('error', `Re-verifying publisher pin in consuming workspace "${expectedScopeId}" before claiming.`);
          void loadCatalogData();
          return true;
        }
      }
      const reqSeq = catalogLoadSeq;
      const resp = await cloudApiCall('POST', `/api/cloud/catalog/${encodeURIComponent(item.id)}/claim`, {
        org,
        namespace,
        slug,
        bootable,
      });
      if (catalogLoadSeq !== reqSeq) return true;
      if (resp.status >= 200 && resp.status < 300) {
        activeClaimItemId = null;
        showToast('notice', `Claimed image-backed volume "${org}/${namespace}/${slug}" from ${item.id}.`);
        send({ t: 'refresh' });
        void refreshRichContext();
        renderCatalogList();
      } else {
        showToast('error', resp.body?.error || `Claim failed (HTTP ${resp.status}).`);
      }
      return true;
    }
    const bootSub = e.target.closest('[data-catalog-boot-submit]');
    if (bootSub) {
      const itemId = bootSub.dataset.catalogBootSubmit;
      const item = catalogItems.find(it => it.id === itemId);
      if (!isActionableVerifiedCatalogItem(item)) {
        showToast('error', 'Refusing to write boot entry: catalog DDI is not verified with a canonical signed ID.');
        return true;
      }
      const esc = CSS.escape(item.id);
      const entry_id = (root.querySelector(`[data-catalog-boot-id="${esc}"]`)?.value || '').trim();
      const title = (root.querySelector(`[data-catalog-boot-title="${esc}"]`)?.value || '').trim();
      const version = (root.querySelector(`[data-catalog-boot-version="${esc}"]`)?.value || '').trim() || '1.0.0-os';
      const options = (root.querySelector(`[data-catalog-boot-opts="${esc}"]`)?.value || '').trim();
      const set_default = Boolean(root.querySelector(`[data-catalog-boot-default="${esc}"]`)?.checked);
      if (!entry_id || !title || !options) {
        showToast('error', 'Enter entry filename, title, and kernel options.');
        return true;
      }
      activeBootItemId = null;
      send({ t: 'add_boot_entry', entry_id, title, version, options, set_default });
      renderCatalogList();
      return true;
    }
    if (e.target.closest('[data-catalog-pin-cancel]')) {
      pendingPinConfirm = null;
      renderCatalogList();
      return true;
    }
    const pinBtn = e.target.closest('[data-catalog-pin-key]');
    if (pinBtn) {
      const itemId = pinBtn.dataset.catalogPinKey;
      const item = catalogItems.find(it => it.id === itemId);
      if (!item) return true;
      const reqSeq = catalogLoadSeq;
      if (pendingPinConfirm?.itemId === itemId) {
        const p = pendingPinConfirm;
        pendingPinConfirm = null;
        const resp = await cloudApiCall('POST', '/api/cloud/trust/publisher-pins', {
          scope_org: p.scopeOrg,
          subject_org_id: p.subjectOrgId,
          publisher_key_id: p.publisherKeyId,
          label: p.label,
          ml_dsa_87_pk_b64: p.ml_dsa_87_pk_b64,
          slh_dsa_sha2_256s_pk_b64: p.slh_dsa_sha2_256s_pk_b64,
          dsa_kid_hex: p.dsa_kid_hex,
          slh_kid_hex: p.slh_kid_hex,
        });
        if (catalogLoadSeq !== reqSeq) return true;
        if (resp.status >= 200 && resp.status < 300) {
          showToast('notice', `Pinned publisher key "${p.publisherKeyId}" independently; re-verifying dual signatures.`);
          void loadCatalogData();
        } else {
          showToast('error', resp.body?.error || `Failed to pin publisher key (HTTP ${resp.status}).`);
          renderCatalogList();
        }
        return true;
      }
      const orgSlug = String(item.publisher_org_id || '').startsWith('org:')
        ? String(item.publisher_org_id).slice(4)
        : '';
      if (!orgSlug) {
        showToast('error', 'Cannot resolve owning org slug to inspect publisher key.');
        return true;
      }
      const kResp = await cloudApiCall('GET', `/api/cloud/orgs/${encodeURIComponent(orgSlug)}/publisher-keys`);
      if (catalogLoadSeq !== reqSeq) return true;
      const keys = kResp.status >= 200 && kResp.status < 300 && Array.isArray(kResp.body?.publisher_keys)
        ? kResp.body.publisher_keys
        : [];
      const found = keys.find(k => k?.id === item.publisher_key_id && k.status === 'active' && !k.revoked_at);
      if (!found) {
        showToast('error', `Could not load active publisher key "${item.publisher_key_id}" from ${orgSlug}. Pin manually in Cloud IAM.`);
        return true;
      }
      pendingPinConfirm = {
        itemId,
        scopeOrg: catalogTargetOrg || catalogOrgFilter || orgSlug,
        subjectOrgId: found.owner_id || item.publisher_org_id,
        publisherKeyId: found.id,
        label: found.slug || found.id,
        ml_dsa_87_pk_b64: found.ml_dsa_87_pk_b64,
        slh_dsa_sha2_256s_pk_b64: found.slh_dsa_sha2_256s_pk_b64,
        dsa_kid_hex: found.dsa_kid_hex,
        slh_kid_hex: found.slh_kid_hex,
      };
      renderCatalogList();
      return true;
    }
    const revBtn = e.target.closest('[data-catalog-revoke]');
    if (revBtn) {
      const itemId = revBtn.dataset.catalogRevoke;
      if (pendingRevokeCatalogId !== itemId) {
        pendingRevokeCatalogId = itemId;
        renderCatalogList();
        return true;
      }
      pendingRevokeCatalogId = null;
      const reqSeq = catalogLoadSeq;
      const resp = await cloudApiCall('DELETE', `/api/cloud/catalog/${encodeURIComponent(itemId)}`);
      if (catalogLoadSeq !== reqSeq) return true;
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Revoked catalog DDI "${itemId}".`);
        void loadCatalogData();
      } else {
        showToast('error', resp.body?.error || `Revoke failed (HTTP ${resp.status}).`);
        renderCatalogList();
      }
      return true;
    }
    return false;
  }

  function renderIamSection(cloud, signedIn) {
    const outCard = root.querySelector('[data-iam-signed-out]');
    const adminWrap = root.querySelector('[data-iam-admin-wrap]');
    if (!outCard || !adminWrap) return;
    const ctx = signedIn ? effectiveCloudContext(cloud) : null;
    const orgs = ctx && Array.isArray(ctx.orgs) ? ctx.orgs : [];
    if (!signedIn || !orgs.length) {
      outCard.hidden = false;
      adminWrap.hidden = true;
      iamLoadedOrg = null;
      pendingDeleteOrgSlug = null;
      pendingRevokePkId = null;
      clearTransientInviteSecret();
      return;
    }
    outCard.hidden = true;
    adminWrap.hidden = false;

    const org = orgs.find(o => o.slug === iamOrgSlug)
      || orgs.find(o => o.slug === selectedOrgSlug)
      || orgs.find(o => o.id === ctx.default_org_id)
      || orgs[0];
    const orgChanged = iamOrgSlug !== org.slug;
    iamOrgSlug = org.slug;
    if (orgChanged) {
      iamNsSlug = '';
      iamSrSlug = '';
      pendingDeleteOrgSlug = null;
      pendingRevokePkId = null;
      clearTransientInviteSecret();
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
    const kindBadge = root.querySelector('[data-iam-org-kind-badge]');
    if (kindBadge) {
      const personal = isPersonalOrg(org);
      kindBadge.hidden = false;
      kindBadge.textContent = personal ? 'Personal Workspace' : (org.discoverable ? 'Org · Discoverable' : 'Organization');
      kindBadge.className = personal ? 'badge' : 'badge badge-accent';
    }

    syncIamScopeInputs(scopeId, orgChanged);
    populateIamDatalists(ctx, org);

    for (const pill of root.querySelectorAll('[data-iam-tab]')) {
      const active = pill.dataset.iamTab === iamActiveTab;
      pill.classList.toggle('active', active);
      pill.setAttribute('aria-selected', String(active));
      pill.tabIndex = active ? 0 : -1;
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

  async function safeCloudGet(path) {
    try {
      return await cloudApiCall('GET', path);
    } catch (err) {
      return { status: 0, body: { error: err?.message || 'Request failed' } };
    }
  }

  function readRespError(resp, label) {
    if (resp && resp.status >= 200 && resp.status < 300) return null;
    const msg = typeof resp?.body?.error === 'string' && resp.body.error.trim()
      ? resp.body.error.trim()
      : (resp?.status ? `HTTP ${resp.status}` : 'network/transport error');
    return `Failed loading ${label}: ${msg}`;
  }

  async function loadIamOrgData(orgSlug) {
    if (!orgSlug) return;
    const reqSeq = ++iamLoadSeq;
    const reqAcctKey = currentCloudAccountKey();
    iamLoading = true;
    iamLoadingOrg = orgSlug;
    try {
      const ctx = effectiveCloudContext(state?.cloud);
      const activeOrg = Array.isArray(ctx?.orgs) ? ctx.orgs.find(o => o.slug === orgSlug) : null;
      const personal = isPersonalOrg(activeOrg);
      const encOrg = encodeURIComponent(orgSlug);
      const [
        mR, gR, rR, bR, dR, tR, tbR, saR, spR, oidcR, audR,
        inboxR, discR, orgInvR, linksR, joinsR, pkR, pinsR,
      ] = await Promise.all([
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/members`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/groups`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/iam/roles`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/iam/bindings`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/iam/deny`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/tags/keys`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/tags/bindings`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/service-accounts`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/security-policy`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/oidc/providers`),
        cloudApiCall('GET', `/api/cloud/orgs/${encOrg}/audit?limit=40`),
        safeCloudGet('/api/cloud/invites'),
        safeCloudGet('/api/cloud/orgs/discoverable'),
        personal ? Promise.resolve({ status: 200, body: { invites: [] } }) : safeCloudGet(`/api/cloud/orgs/${encOrg}/invites`),
        personal ? Promise.resolve({ status: 200, body: { invite_links: [] } }) : safeCloudGet(`/api/cloud/orgs/${encOrg}/invite-links`),
        personal ? Promise.resolve({ status: 200, body: { join_requests: [] } }) : safeCloudGet(`/api/cloud/orgs/${encOrg}/join-requests`),
        safeCloudGet(`/api/cloud/orgs/${encOrg}/publisher-keys`),
        safeCloudGet(`/api/cloud/trust/publisher-pins?scope_org=${encOrg}`),
      ]);
      if (
        !state?.cloud?.signed_in
        || currentCloudAccountKey() !== reqAcctKey
        || iamOrgSlug !== orgSlug
        || iamLoadSeq !== reqSeq
      ) {
        return;
      }
      const errors = {
        members: readRespError(mR, 'members'),
        inboxInvites: readRespError(inboxR, 'invitations'),
        discoverableOrgs: readRespError(discR, 'discoverable organizations'),
        orgInvites: personal ? null : readRespError(orgInvR, 'organization invitations'),
        inviteLinks: personal ? null : readRespError(linksR, 'invite links'),
        joinRequests: personal ? null : readRespError(joinsR, 'join requests'),
        publisherKeys: readRespError(pkR, 'publisher keys'),
        publisherPins: readRespError(pinsR, 'pinned publisher keys'),
      };
      // Only keep `iamLoadedOrg` unset on transient transport errors (never loop-retry HTTP 403/404).
      const hasTransient = [mR, inboxR, discR, orgInvR, linksR, joinsR, pkR, pinsR].some(
        r => !r || r.status === 0 || r.status >= 500,
      );
      iamLoadedOrg = orgSlug;
      if (hasTransient) {
        const firstErr = Object.values(errors).find(Boolean);
        if (firstErr) showToast('error', firstErr);
      }
      iamData = {
        epoch: bR.body?.policy_epoch || rR.body?.policy_epoch || 1,
        members: mR.status >= 200 && mR.status < 300 && Array.isArray(mR.body?.members) ? mR.body.members : [],
        groups: gR.status >= 200 && gR.status < 300 && Array.isArray(gR.body?.groups) ? gR.body.groups : [],
        roles: rR.status >= 200 && rR.status < 300 && Array.isArray(rR.body?.roles) ? rR.body.roles : [],
        bindings: bR.status >= 200 && bR.status < 300 && Array.isArray(bR.body?.bindings) ? bR.body.bindings : [],
        denies: dR.status >= 200 && dR.status < 300 && Array.isArray(dR.body?.policies) ? dR.body.policies : [],
        tagKeys: tR.status >= 200 && tR.status < 300 && Array.isArray(tR.body?.keys) ? tR.body.keys : [],
        tagValues: tR.status >= 200 && tR.status < 300 && Array.isArray(tR.body?.values) ? tR.body.values : [],
        tagBindings: tbR.status >= 200 && tbR.status < 300 && Array.isArray(tbR.body?.bindings) ? tbR.body.bindings : [],
        serviceAccounts: saR.status >= 200 && saR.status < 300 && Array.isArray(saR.body?.service_accounts) ? saR.body.service_accounts : [],
        secPolicy: spR.body?.security_policy || { disable_sa_key_creation: false, sso_only: false },
        oidcProviders: oidcR.status >= 200 && oidcR.status < 300 && Array.isArray(oidcR.body?.providers) ? oidcR.body.providers : [],
        auditEvents: audR.status >= 200 && audR.status < 300 && Array.isArray(audR.body?.events) ? audR.body.events : [],
        inboxInvites: inboxR.status >= 200 && inboxR.status < 300 && Array.isArray(inboxR.body?.invites) ? inboxR.body.invites : [],
        discoverableOrgs: discR.status >= 200 && discR.status < 300 && Array.isArray(discR.body?.orgs) ? discR.body.orgs : [],
        orgInvites: orgInvR.status >= 200 && orgInvR.status < 300 && Array.isArray(orgInvR.body?.invites) ? orgInvR.body.invites : [],
        inviteLinks: linksR.status >= 200 && linksR.status < 300 && Array.isArray(linksR.body?.invite_links) ? linksR.body.invite_links : [],
        joinRequests: joinsR.status >= 200 && joinsR.status < 300 && Array.isArray(joinsR.body?.join_requests) ? joinsR.body.join_requests : [],
        publisherKeys: pkR.status >= 200 && pkR.status < 300 && Array.isArray(pkR.body?.publisher_keys) ? pkR.body.publisher_keys : [],
        publisherPins: pinsR.status >= 200 && pinsR.status < 300 && Array.isArray(pinsR.body?.pins) ? pinsR.body.pins : [],
        errors,
      };
      const org = Array.isArray(ctx?.orgs) ? ctx.orgs.find(o => o.slug === orgSlug) : null;
      populateIamDatalists(ctx, org);
      renderIamData();
    } catch (err) {
      if (state?.cloud?.signed_in && currentCloudAccountKey() === reqAcctKey && iamOrgSlug === orgSlug && iamLoadSeq === reqSeq) {
        showToast('error', err?.message || 'Failed loading Cloud IAM data');
      }
    } finally {
      if (iamLoadSeq === reqSeq) {
        iamLoading = false;
        iamLoadingOrg = null;
        if (state?.section === 'iam' && iamOrgSlug && iamOrgSlug !== orgSlug && iamLoadedOrg !== iamOrgSlug) {
          void loadIamOrgData(iamOrgSlug);
        }
      }
    }
  }

  async function loadDekRequests(volumeId, tenant) {
    const vol = String(volumeId || '').trim();
    const ten = String(tenant || '').trim();
    if (!vol) {
      dekState = { volumeId: '', tenant: ten, loading: false, data: null, approvedCount: null };
      renderDekPanel();
      return;
    }
    dekState = { ...dekState, volumeId: vol, tenant: ten, loading: true };
    renderDekPanel();
    try {
      const qs = ten ? `?tenant=${encodeURIComponent(ten)}` : '';
      const mkQs = ten ? `&tenant=${encodeURIComponent(ten)}` : '';
      const [reqR, mkR] = await Promise.all([
        cloudApiCall('GET', `/api/volumes/${encodeURIComponent(vol)}/dek-requests${qs}`),
        safeCloudGet(`/api/volumes/members-keys?volume=${encodeURIComponent(vol)}${mkQs}`),
      ]);
      if (reqR.status >= 200 && reqR.status < 300) {
        dekState = {
          volumeId: vol,
          tenant: reqR.body?.tenant || ten,
          loading: false,
          data: reqR.body,
          approvedCount: Array.isArray(mkR.body?.members) ? mkR.body.members.length : null,
        };
      } else {
        dekState = { volumeId: vol, tenant: ten, loading: false, data: null, approvedCount: null };
        showToast('error', reqR.body?.error || `Failed loading DEK requests (HTTP ${reqR.status})`);
      }
    } catch (err) {
      dekState = { volumeId: vol, tenant: ten, loading: false, data: null, approvedCount: null };
      showToast('error', err?.message || 'Failed loading DEK requests');
    }
    renderDekPanel();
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
          const algBadge = makePqcBadge(
            p.allow_classical_rsa ? 'PQC + RSA' : 'PQC Only',
            p.allow_classical_rsa
              ? 'ML-DSA-87 + classical RSA fallback (PS384 / RS384 / RS256)'
              : 'ML-DSA-87 only (classical RSA disabled)',
          );
          if (!p.allow_classical_rsa) algBadge.classList.add('pqc-badge-strong');
          title.append(
            el('strong', null, `${p.display_name || p.slug} (${p.slug})`),
            algBadge,
          );
          main.append(title);
          main.append(el('span', 'iam-row-sub', `${p.issuer}${p.verified_domain ? ` · domain=${p.verified_domain}` : ''}`));
          const acts = el('div', 'iam-row-actions');
          const rsaBtn = el('button', 'btn-secondary', p.allow_classical_rsa ? 'Enforce PQC Only' : 'Allow RSA Fallback');
          rsaBtn.type = 'button';
          rsaBtn.dataset.iamOidcToggleRsa = p.slug;
          setTooltip(
            rsaBtn,
            p.allow_classical_rsa
              ? 'Restrict provider tokens to ML-DSA-87 signatures only'
              : 'Allow classical RSA (PS384/RS384/RS256) fallback alongside ML-DSA-87',
          );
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

    renderOrgLifecycle();
    renderInvitesPanel();
    renderPublisherKeysPanel();
    renderDekPanel();
  }

  function renderOrgLifecycle() {
    const ctx = effectiveCloudContext(state?.cloud);
    const org = Array.isArray(ctx?.orgs) ? ctx.orgs.find(o => o.slug === iamOrgSlug) : null;
    if (!org) return;
    const personal = isPersonalOrg(org);
    const membership = Array.isArray(ctx?.memberships)
      ? ctx.memberships.find(m => m.org_id === org.id)
      : null;
    const isOwner = membership?.role === 'owner';

    const discBadge = root.querySelector('[data-iam-org-discoverable-badge]');
    if (discBadge) {
      discBadge.hidden = personal || !org.discoverable;
      discBadge.className = 'badge badge-online';
    }
    const personalNote = root.querySelector('[data-iam-org-personal-note]');
    if (personalNote) personalNote.hidden = !personal;
    const manageWrap = root.querySelector('[data-iam-org-manage-wrap]');
    if (manageWrap) manageWrap.hidden = personal;
    if (personal) return;

    const slugEl = root.querySelector('[data-iam-org-manage-slug]');
    if (slugEl) slugEl.textContent = org.slug;
    const nameInp = root.querySelector('[data-iam-org-edit-name]');
    if (nameInp && document.activeElement !== nameInp) {
      nameInp.value = org.display_name || '';
    }
    const discChk = root.querySelector('[data-iam-org-edit-discoverable]');
    if (discChk && document.activeElement !== discChk) {
      discChk.checked = Boolean(org.discoverable);
    }

    const transferRow = root.querySelector('[data-iam-org-transfer-row]');
    const transferSel = root.querySelector('[data-iam-org-transfer-target]');
    const transferBtn = root.querySelector('[data-iam-org-transfer-btn]');
    if (transferRow) transferRow.hidden = !isOwner;
    if (transferSel) {
      const prev = transferSel.value;
      transferSel.replaceChildren();
      const others = iamData.members.filter(m => m.uid !== ctx?.uid);
      if (!others.length) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = 'No other active org members';
        transferSel.append(opt);
        transferSel.disabled = true;
        if (transferBtn) transferBtn.disabled = true;
      } else {
        for (const m of others) {
          const opt = document.createElement('option');
          opt.value = String(m.uid);
          opt.textContent = `${m.username} (uid=${m.uid} · ${m.role})`;
          if (String(m.uid) === prev) opt.selected = true;
          transferSel.append(opt);
        }
        transferSel.disabled = false;
        if (transferBtn) transferBtn.disabled = false;
      }
    }

    const delBtn = root.querySelector('[data-iam-org-delete-btn]');
    if (delBtn) {
      delBtn.hidden = !isOwner;
      delBtn.textContent = pendingDeleteOrgSlug === org.slug
        ? `Confirm Delete "${org.slug}"`
        : 'Delete Org';
    }
  }

  function renderInvitesPanel() {
    const ctx = effectiveCloudContext(state?.cloud);
    const org = Array.isArray(ctx?.orgs) ? ctx.orgs.find(o => o.slug === iamOrgSlug) : null;
    const personal = isPersonalOrg(org);
    const pendingInbox = iamData.inboxInvites.filter(inv => !inv.status || inv.status === 'pending');

    const tabCount = root.querySelector('[data-iam-inbox-count]');
    if (tabCount) {
      tabCount.hidden = pendingInbox.length === 0;
      tabCount.textContent = String(pendingInbox.length);
    }
    const inboxBadge = root.querySelector('[data-iam-inbox-badge]');
    if (inboxBadge) {
      inboxBadge.textContent = `${pendingInbox.length} pending`;
    }

    const inboxList = root.querySelector('[data-iam-inbox-list]');
    if (inboxList) {
      inboxList.replaceChildren();
      if (!pendingInbox.length) {
        inboxList.append(el('div', 'iam-empty', 'No pending organization invitations.'));
      } else {
        for (const inv of pendingInbox) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('strong', null, inv.org_display_name || inv.org_slug || inv.org_id),
            el('code', null, inv.org_id || `org:${inv.org_slug}`),
            el('span', 'badge badge-accent', inv.role || 'member'),
          );
          main.append(title);
          const by = inv.invited_by_username ? `Invited by ${inv.invited_by_username}` : `Invited by uid=${inv.invited_by ?? '?'}`;
          main.append(el('span', 'iam-row-sub', `${by} · expires ${formatEpochTs(inv.expires_at)}`));
          const acts = el('div', 'iam-row-actions');
          const acc = el('button', 'btn-primary', 'Accept');
          acc.type = 'button';
          acc.dataset.iamInviteAccept = inv.id;
          const dec = el('button', 'btn-secondary', 'Decline');
          dec.type = 'button';
          dec.dataset.iamInviteDecline = inv.id;
          acts.append(acc, dec);
          row.append(main, acts);
          inboxList.append(row);
        }
      }
    }

    const invOrgLbl = root.querySelector('[data-iam-invites-org-label]');
    if (invOrgLbl) invOrgLbl.textContent = iamOrgSlug || '—';
    const linksOrgLbl = root.querySelector('[data-iam-links-org-label]');
    if (linksOrgLbl) linksOrgLbl.textContent = iamOrgSlug || '—';
    const joinOrgLbl = root.querySelector('[data-iam-join-org-label]');
    if (joinOrgLbl) joinOrgLbl.textContent = iamOrgSlug || '—';

    const invPersNote = root.querySelector('[data-iam-invites-personal-note]');
    if (invPersNote) invPersNote.hidden = !personal;
    const invOrgBody = root.querySelector('[data-iam-invites-org-body]');
    if (invOrgBody) invOrgBody.hidden = personal;
    const linksCard = root.querySelector('[data-iam-links-card]');
    if (linksCard) linksCard.hidden = personal;
    const joinReqsWrap = root.querySelector('[data-iam-join-reqs-wrap]');
    if (joinReqsWrap) joinReqsWrap.hidden = personal;

    const orgInvList = root.querySelector('[data-iam-org-invites-list]');
    if (orgInvList && !personal) {
      orgInvList.replaceChildren();
      if (!iamData.orgInvites.length) {
        orgInvList.append(el('div', 'iam-empty', 'No direct invites for this organization.'));
      } else {
        for (const inv of iamData.orgInvites) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          const st = inv.status || 'pending';
          title.append(
            el('strong', null, inv.invitee_username || `uid=${inv.invitee_uid}`),
            el('span', 'badge badge-accent', inv.role || 'member'),
            el('span', st === 'pending' ? 'badge badge-warn' : 'badge', st),
          );
          main.append(title);
          main.append(el('span', 'iam-row-sub', `expires ${formatEpochTs(inv.expires_at)} · id=${inv.id}`));
          const acts = el('div', 'iam-row-actions');
          if (st === 'pending') {
            const rev = el('button', 'btn-danger', 'Revoke');
            rev.type = 'button';
            rev.dataset.iamInviteRevoke = inv.id;
            acts.append(rev);
          }
          row.append(main, acts);
          orgInvList.append(row);
        }
      }
    }

    const tokBox = root.querySelector('[data-iam-link-token-box]');
    const tokVal = root.querySelector('[data-iam-link-token-val]');
    if (tokBox && tokVal) {
      tokBox.hidden = !lastCreatedInviteToken;
      tokVal.textContent = lastCreatedInviteToken;
    }

    const linksList = root.querySelector('[data-iam-links-list]');
    if (linksList && !personal) {
      linksList.replaceChildren();
      if (iamData.errors?.inviteLinks) {
        linksList.append(el('div', 'iam-empty iam-error', iamData.errors.inviteLinks));
      } else if (!iamData.inviteLinks.length) {
        linksList.append(el('div', 'iam-empty', 'No invite links created yet.'));
      } else {
        for (const lnk of iamData.inviteLinks) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          const maxLabel = lnk.max_uses ? `${lnk.uses_count ?? 0}/${lnk.max_uses} uses` : `${lnk.uses_count ?? 0} uses`;
          title.append(
            el('code', null, lnk.id),
            el('span', 'badge badge-accent', lnk.role || 'member'),
            el('span', 'badge', maxLabel),
          );
          if (lnk.revoked) title.append(el('span', 'badge badge-danger', 'Revoked'));
          else if (lnk.expired) title.append(el('span', 'badge badge-warn', 'Expired'));
          else title.append(el('span', 'badge badge-online', 'Active'));
          main.append(title);
          main.append(el('span', 'iam-row-sub', `Created by ${lnk.created_by_username || `uid=${lnk.created_by ?? '?'}`} · expires ${formatEpochTs(lnk.expires_at)}`));
          const acts = el('div', 'iam-row-actions');
          if (!lnk.revoked) {
            const rev = el('button', 'btn-danger', 'Revoke');
            rev.type = 'button';
            rev.dataset.iamLinkRevoke = lnk.id;
            acts.append(rev);
          }
          row.append(main, acts);
          linksList.append(row);
        }
      }
    }

    const discList = root.querySelector('[data-iam-discover-list]');
    if (discList) {
      discList.replaceChildren();
      if (!iamData.discoverableOrgs.length) {
        discList.append(el('div', 'iam-empty', 'No discoverable organizations right now.'));
      } else {
        for (const d of iamData.discoverableOrgs) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('strong', null, d.display_name || d.slug),
            el('code', null, d.id || `org:${d.slug}`),
          );
          if (d.is_member) title.append(el('span', 'badge badge-online', 'Member'));
          else if (d.pending_join_request) title.append(el('span', 'badge badge-warn', 'Request pending'));
          main.append(title);
          const acts = el('div', 'iam-row-actions');
          if (!d.is_member && !d.pending_join_request) {
            const applyBtn = el('button', 'btn-secondary', 'Request to Join');
            applyBtn.type = 'button';
            applyBtn.dataset.iamJoinApply = d.slug;
            acts.append(applyBtn);
          }
          row.append(main, acts);
          discList.append(row);
        }
      }
    }

    const joinList = root.querySelector('[data-iam-join-reqs-list]');
    if (joinList && !personal) {
      joinList.replaceChildren();
      if (!iamData.joinRequests.length) {
        joinList.append(el('div', 'iam-empty', 'No join requests for this organization.'));
      } else {
        for (const jr of iamData.joinRequests) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          const st = jr.status || 'pending';
          title.append(
            el('strong', null, jr.requester_username || `uid=${jr.requester_uid}`),
            el('span', 'badge badge-accent', jr.requested_role || 'member'),
            el('span', st === 'pending' ? 'badge badge-warn' : (st === 'approved' ? 'badge badge-online' : 'badge badge-danger'), st),
          );
          main.append(title);
          const notePart = jr.note ? ` · "${jr.note}"` : '';
          main.append(el('span', 'iam-row-sub', `Requested ${formatEpochTs(jr.created_at)}${notePart}`));
          const acts = el('div', 'iam-row-actions');
          if (st === 'pending') {
            const appBtn = el('button', 'btn-primary', 'Approve');
            appBtn.type = 'button';
            appBtn.dataset.iamJoinApprove = jr.id;
            const denyBtn = el('button', 'btn-secondary', 'Deny');
            denyBtn.type = 'button';
            denyBtn.dataset.iamJoinDeny = jr.id;
            acts.append(appBtn, denyBtn);
          }
          row.append(main, acts);
          joinList.append(row);
        }
      }
    }
  }

  function renderPublisherKeysPanel() {
    const busy = Boolean(state?.busy);
    const pkList = root.querySelector('[data-iam-pk-list]');
    if (pkList) {
      pkList.replaceChildren();
      if (iamData.errors?.publisherKeys) {
        pkList.append(el('div', 'iam-empty iam-error', iamData.errors.publisherKeys));
      } else if (!iamData.publisherKeys.length) {
        pkList.append(el('div', 'iam-empty', 'No publisher keys registered for this workspace yet.'));
      } else {
        for (const k of iamData.publisherKeys) {
          const isRevoked = k.status === 'revoked' || Boolean(k.revoked_at);
          const isOffline = k.custody_mode === 'offline_ci';
          const needsRot = Boolean(k.rotation_required) && !isRevoked;
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          const custodyBadge = el('span', isOffline ? 'badge' : 'badge badge-online', isOffline ? 'Offline CI' : 'Wrapped');
          custodyBadge.tabIndex = 0;
          setTooltip(
            custodyBadge,
            isOffline
              ? 'Public keys only · 0 server wraps · signs offline in CI'
              : 'Private seed wrapped to active org owners\' ML-KEM-1024 keys',
          );
          title.append(
            el('strong', null, k.slug || k.id),
            custodyBadge,
            el('span', 'badge badge-accent', `v${k.key_version || 1}`),
          );
          if (needsRot) {
            const rotBadge = el('span', 'badge badge-warn', 'Rotation required');
            rotBadge.tabIndex = 0;
            setTooltip(rotBadge, 'Key requires rotation before signing new images');
            title.append(rotBadge);
          }
          if (isRevoked) {
            title.append(el('span', 'badge badge-danger', 'revoked'));
          }
          main.append(title);
          const sub = el('div', 'iam-row-sub iam-row-sub-inline');
          sub.append(el('span', null, `${k.id} · ${isOffline ? '0 server wraps' : `${k.wrap_count ?? 0} owner wrap${k.wrap_count === 1 ? '' : 's'}`}`));
          const fpChip = el('span', 'chip chip-mono', `fp ${shortHex(k.dsa_kid_hex, 8)}`);
          fpChip.tabIndex = 0;
          setTooltip(
            fpChip,
            `ML-DSA-87 KID: ${k.dsa_kid_hex || '—'} · SLH-DSA-SHA2-256s KID: ${k.slh_kid_hex || '—'}`,
          );
          sub.append(fpChip);
          main.append(sub);
          const acts = el('div', 'iam-row-actions');
          if (!isRevoked) {
            const rotBtn = el('button', 'btn-secondary', 'Rotate / Re-wrap');
            rotBtn.type = 'button';
            rotBtn.disabled = busy;
            rotBtn.dataset.iamPkRotate = k.id;
            const pinBtn = el('button', 'iam-mini-btn', 'Pin');
            pinBtn.type = 'button';
            pinBtn.dataset.iamPkPin = k.id;
            const revBtn = el('button', 'btn-danger', pendingRevokePkId === k.id ? 'Confirm Revoke' : 'Revoke');
            revBtn.type = 'button';
            revBtn.disabled = busy;
            revBtn.dataset.iamPkRevoke = k.id;
            acts.append(rotBtn, pinBtn, revBtn);
          }
          row.append(main, acts);
          pkList.append(row);
        }
      }
    }

    const pinsList = root.querySelector('[data-iam-pins-list]');
    if (pinsList) {
      pinsList.replaceChildren();
      if (iamData.errors?.publisherPins) {
        pinsList.append(el('div', 'iam-empty iam-error', iamData.errors.publisherPins));
      } else if (!iamData.publisherPins.length) {
        pinsList.append(el('div', 'iam-empty', 'No pinned publisher keys yet. Pin keys here independently of catalog metadata.'));
      } else {
        for (const p of iamData.publisherPins) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          const title = el('div', 'iam-row-title');
          title.append(
            el('strong', null, p.label || p.publisher_key_id),
            el('code', null, p.subject_org_id || '—'),
            el('span', 'badge badge-online', 'Pinned'),
          );
          if (p.revoked_at) title.append(el('span', 'badge badge-danger', 'revoked'));
          main.append(title);
          const sub = el('div', 'iam-row-sub iam-row-sub-inline');
          sub.append(el('span', null, `${p.publisher_key_id} · pinned by ${p.pinned_by_username || `uid=${p.pinned_by ?? '?'}`}`));
          const fpChip = el('span', 'chip chip-mono', `fp ${shortHex(p.dsa_kid_hex, 8)}`);
          fpChip.tabIndex = 0;
          setTooltip(
            fpChip,
            `ML-DSA-87 KID: ${p.dsa_kid_hex || '—'} · SLH-DSA-SHA2-256s KID: ${p.slh_kid_hex || '—'}`,
          );
          sub.append(fpChip);
          main.append(sub);
          const acts = el('div', 'iam-row-actions');
          const rmBtn = el('button', 'btn-danger', 'Unpin');
          rmBtn.type = 'button';
          rmBtn.dataset.iamPinDel = p.id;
          acts.append(rmBtn);
          row.append(main, acts);
          pinsList.append(row);
        }
      }
    }
  }

  function renderDekPanel() {
    const ctx = effectiveCloudContext(state?.cloud);
    const busy = Boolean(state?.busy);
    const volSel = root.querySelector('[data-iam-dek-vol-select]');
    const volInp = root.querySelector('[data-iam-dek-vol-id]');
    const tenInp = root.querySelector('[data-iam-dek-tenant]');
    const cowfsClaims = (Array.isArray(ctx?.sysroots) ? ctx.sysroots : []).filter(
      s => s.backing === 'cowfs' && s.volume_id,
    );
    if (volSel) {
      volSel.replaceChildren();
      const blank = document.createElement('option');
      blank.value = '';
      blank.textContent = cowfsClaims.length ? 'Select encrypted os-cowfs claim…' : 'No os-cowfs claims in context (enter manually)';
      volSel.append(blank);
      for (const s of cowfsClaims) {
        const opt = document.createElement('option');
        opt.value = s.volume_id;
        opt.dataset.tenant = s.tenant || `org-${s.org_slug}`;
        opt.textContent = `${s.org_slug}/${s.namespace_slug}/${s.slug} (${s.volume_id})`;
        if (s.volume_id === dekState.volumeId) opt.selected = true;
        volSel.append(opt);
      }
    }
    if (volInp && !volInp.value && dekState.volumeId) volInp.value = dekState.volumeId;
    if (tenInp && !tenInp.value && dekState.tenant) tenInp.value = dekState.tenant;

    const data = dekState.data;
    const epochBadge = root.querySelector('[data-iam-dek-epoch-badge]');
    if (epochBadge) {
      epochBadge.textContent = data && data.key_epoch != null ? `Epoch ${data.key_epoch}` : 'Epoch —';
    }
    const holderBadge = root.querySelector('[data-iam-dek-holder-badge]');
    if (holderBadge) {
      holderBadge.hidden = !data;
      if (data) {
        holderBadge.textContent = data.caller_has_active_wrap ? 'Active DEK holder' : 'No active DEK wrap';
        holderBadge.className = data.caller_has_active_wrap ? 'badge badge-online' : 'badge';
      }
    }
    const appCount = root.querySelector('[data-iam-dek-approved-count]');
    if (appCount) {
      appCount.hidden = dekState.approvedCount === null;
      if (dekState.approvedCount !== null) {
        appCount.textContent = `${dekState.approvedCount} approved holder${dekState.approvedCount === 1 ? '' : 's'}`;
      }
    }
    const rekeyBanner = root.querySelector('[data-iam-dek-rekey-banner]');
    if (rekeyBanner) rekeyBanner.hidden = !data?.rekey_required;

    const rotBtn = root.querySelector('[data-iam-dek-rotate]');
    if (rotBtn) {
      rotBtn.disabled = busy || dekState.loading || !data?.caller_has_active_wrap;
    }

    const list = root.querySelector('[data-iam-dek-list]');
    if (list) {
      list.replaceChildren();
      if (dekState.loading) {
        list.append(el('div', 'iam-empty', 'Loading DEK access requests…'));
      } else if (!data) {
        list.append(el('div', 'iam-empty', 'Select an encrypted os-cowfs volume (or enter a volume ID) and click Load Requests.'));
      } else {
        const reqs = Array.isArray(data.requests) ? data.requests : [];
        if (!reqs.length) {
          list.append(el('div', 'iam-empty', 'No DEK access requests for this volume.'));
        } else {
          for (const r of reqs) {
            const st = r.status || 'pending';
            const row = el('div', 'iam-row');
            const main = el('div', 'iam-row-main');
            const title = el('div', 'iam-row-title');
            title.append(
              el('strong', null, r.username || `uid=${r.requester_uid}`),
              el('span', 'badge badge-accent', r.requested_role || 'reader'),
              el('span', st === 'pending' ? 'badge badge-warn' : (st === 'approved' ? 'badge badge-online' : 'badge badge-danger'), st),
            );
            if (r.key_stale) {
              title.append(el('span', 'badge badge-warn', 'Key stale — re-apply required'));
            }
            main.append(title);
            main.append(el('span', 'iam-row-sub', `KEM ${shortHex(r.requester_kem_kid_hex)} · requested ${formatEpochTs(r.created_at)} · id=${r.id}`));
            const acts = el('div', 'iam-row-actions');
            if (st === 'pending' && data.caller_can_approve) {
              const appBtn = el('button', 'btn-primary', 'Approve');
              appBtn.type = 'button';
              appBtn.disabled = busy || Boolean(data.rekey_required) || Boolean(r.key_stale) || !r.requester_kem_pk_b64;
              if (data.rekey_required) setTooltip(appBtn, 'Rotate DEK before approving new requests.');
              else if (r.key_stale || !r.requester_kem_pk_b64) setTooltip(appBtn, 'Requester active KEM key does not match request.');
              else setTooltip(appBtn, 'Wraps volume DEK in local vault');
              appBtn.dataset.iamDekApprove = r.id;
              appBtn.dataset.iamDekKid = r.requester_kem_kid_hex || '';
              appBtn.dataset.iamDekPk = r.requester_kem_pk_b64 || '';
              const denyBtn = el('button', 'btn-secondary', 'Deny');
              denyBtn.type = 'button';
              denyBtn.disabled = busy;
              denyBtn.dataset.iamDekDeny = r.id;
              acts.append(appBtn, denyBtn);
            }
            row.append(main, acts);
            list.append(row);
          }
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
    const titleH2 = el('h2', 'title-with-meta');
    titleH2.append(
      document.createTextNode('Key Vault '),
      makePqcBadge('PQC Encrypted', 'Post-quantum keys · ML-KEM-1024 + ML-DSA-87 held in isolated Worker memory'),
    );
    titleWrap.append(
      titleH2,
      el('p', 'card-sub', 'User secrets stay isolated in memory with optional reload unlock wrapping.'),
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
    const remText = el('div', 'vault-rem-text');
    const remBadge = el('span', 'badge badge-accent', 'Recovery key unverified');
    remText.append(
      remBadge,
      el('span', 'card-sub', 'Confirm your saved offline recovery key locally.'),
    );
    const remBtn = el('button', 'btn-secondary', 'Verify in Security…');
    remBtn.type = 'button';
    remBtn.dataset.vaultOpenSecurity = '1';
    reminderRow.append(remText, remBtn);
    card.append(reminderRow);

    // Enroll vault (shown when signedIn && keyless)
    const enrollBox = el('div', 'iam-inline-form mt-10');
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
    const unlockBox = el('div', 'iam-inline-form mt-10');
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
    const lockBtn = el('button', 'btn-secondary', 'Lock Vault');
    lockBtn.type = 'button';
    lockBtn.dataset.vaultLockBtn = '1';
    setTooltip(lockBtn, 'Zeroizes secret key material from Worker memory');
    lockBox.append(lockBtn);
    card.append(lockBox);

    // Strict volatile-only reload toggle (Decision 3)
    const prefList = el('div', 'pref-list');
    const prefRow = el('div', 'pref-row');
    const prefText = el('div');
    prefText.append(
      el('strong', null, 'Strict volatile-only custody'),
      el('p', 'pref-desc', 'Clears cached unlock share immediately; requires vault passphrase after every reload.'),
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
    pwSummary.append(el('span', null, 'Change Cloud Password'));
    setTooltip(pwSummary, 'Signed re-authentication');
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
    recKey.className = 'input-mono';
    recKey.placeholder = 'Recovery key';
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

    // Single link to Security tab for recovery verification & identity key rotation
    const secRow = el('div', 'vault-security-row');
    secRow.dataset.vaultSecurityLinkRow = '1';
    secRow.hidden = true;
    secRow.append(el('span', null, 'Recovery key verification & identity key rotation'));
    const secLinkBtn = el('button', 'link-btn', 'Open Security →');
    secLinkBtn.type = 'button';
    secLinkBtn.dataset.vaultOpenSecurity = '1';
    secRow.append(secLinkBtn);
    card.append(secRow);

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
        setTooltip(badge, '');
        badge.removeAttribute('tabindex');
      } else if (statusError) {
        badge.textContent = isIntegrityError ? 'Storage Integrity Error' : 'Vault Status Error';
        badge.className = 'badge badge-danger';
        setTooltip(badge, statusError);
        badge.tabIndex = 0;
      } else if (keyless) {
        badge.textContent = 'Keyless — Enroll Required';
        badge.className = 'badge badge-accent';
        setTooltip(badge, '');
        badge.removeAttribute('tabindex');
      } else if (unlocked) {
        badge.textContent = 'Unlocked';
        badge.className = 'badge badge-online';
        setTooltip(badge, 'Unlocked in isolated kernel Worker memory');
        badge.tabIndex = 0;
      } else {
        badge.textContent = 'Locked';
        badge.className = 'badge';
        setTooltip(badge, '');
        badge.removeAttribute('tabindex');
      }
    }

    const meta = card.querySelector('[data-vault-meta]');
    if (meta) {
      const rows = [
        ['Vault User ID', cloud?.user_id || '—'],
        ['Key Version', cloud?.key_version ? `v${cloud.key_version}` : '—'],
        [
          'Reload Custody',
          strictVolatile ? 'Volatile only' : 'Auto-unlock across reloads',
          strictVolatile
            ? 'Strict volatile-only: re-enter passphrase on every reload'
            : 'Split-share IndexedDB wrap · 30 min idle auto-lock',
        ],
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
    const secLinkRow = card.querySelector('[data-vault-security-link-row]');
    if (enrollBox) enrollBox.hidden = !(signedIn && keyless);
    if (unlockBox) unlockBox.hidden = !(signedIn && !keyless && !unlocked);
    if (lockBox) lockBox.hidden = !(signedIn && !keyless && unlocked);
    if (pwSection) pwSection.hidden = !(signedIn && !keyless);
    if (secLinkRow) secLinkRow.hidden = !(signedIn && !keyless);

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
    const sudoPanel = root.querySelector('[data-cloud-sudo-panel]');
    if (signedOutCard) signedOutCard.hidden = signedIn;
    if (keylessCard) keylessCard.hidden = !(signedIn && keyless);
    if (statusCard) statusCard.hidden = !hasEnrolled;
    if (verifyPanel) verifyPanel.hidden = !hasEnrolled;
    if (rotatePanel) rotatePanel.hidden = !hasEnrolled;
    if (sudoPanel) sudoPanel.hidden = !hasEnrolled;
    const sudoBtn = root.querySelector('[data-cloud-sudo-btn]');
    const sudoInp = root.querySelector('[data-cloud-sudo-pass]');
    if (sudoBtn) sudoBtn.disabled = busy;
    if (sudoInp) sudoInp.disabled = busy;

    if (!hasEnrolled) return;

    const remBadge = root.querySelector('[data-recovery-reminder-badge]');
    if (remBadge) {
      remBadge.tabIndex = 0;
      if (verifiedAt) {
        remBadge.textContent = 'Verified locally';
        remBadge.className = 'badge badge-online';
        setTooltip(remBadge, `Verified on this device at ${verifiedAt}`);
      } else {
        remBadge.textContent = 'Not yet verified locally';
        remBadge.className = 'badge badge-accent';
        setTooltip(remBadge, 'Run a client-side dry-run check to confirm your saved recovery key.');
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
        statusEl.classList.toggle('recovery-status-ok', Boolean(recoveryVerifyFeedback.ok));
        statusEl.classList.toggle('recovery-status-err', !recoveryVerifyFeedback.ok);
      } else {
        statusEl.hidden = true;
        statusEl.textContent = '';
        statusEl.classList.remove('recovery-status-ok', 'recovery-status-err');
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
    rsaLabel.append(
      rsaChk,
      el('span', null, 'Allow RSA fallback'),
      makeInfoTip('Allow classical RSA (PS384/RS384/RS256) opt-in; default is ML-DSA-87 only.'),
    );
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
    const ctx = signedIn ? effectiveCloudContext(cloud) : null;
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
        const baseName = o.display_name && o.display_name !== o.slug ? `${o.display_name} (${o.slug})` : o.slug;
        opt.textContent = isPersonalOrg(o) ? `${baseName} · Personal` : baseName;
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
        opt.textContent = 'No storage claims in namespace';
        srSel.append(opt);
        srSel.disabled = true;
      } else {
        for (const s of sel.srs) {
          const opt = document.createElement('option');
          const bootFlag = s.labels?.['os.bootable'];
          const isBoot = typeof bootFlag === 'string' && (bootFlag.toLowerCase() === 'true' || bootFlag === '1');
          const gen = Number(s.claim_generation || 0);
          const genTag = s.backing === 'cloudfs' && gen > 0 ? ` gen #${gen}` : '';
          opt.value = s.slug;
          opt.textContent = `${s.slug} [${s.backing}${genTag} · ${isBoot ? 'Bootable OS' : 'Data'}]`;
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
        const claimGen = Number(sr.claim_generation || 0);
        metaChips.append(el('span', selectedIsBootable ? 'chip chip-ok' : 'chip', selectedIsBootable ? 'Bootable OS' : 'Data Volume'));

        if (sr.backing === 'cowfs') {
          const engChip = el('span', 'chip chip-ok', 'os-cowfs · Encrypted');
          engChip.tabIndex = 0;
          setTooltip(engChip, 'Client-side zero-knowledge encrypted os-cowfs volume (RWO/ROX)');
          metaChips.append(engChip);
        } else if (sr.backing === 'cloudfs') {
          const engChip = el(
            'span',
            claimGen > 0 ? 'chip chip-gen' : 'chip chip-warn',
            claimGen > 0 ? `cloudfs · gen #${claimGen}` : 'cloudfs · gen unavailable',
          );
          engChip.tabIndex = 0;
          setTooltip(engChip, 'Non-ZK server-mediated concurrent RWX filestore / NFS claim');
          metaChips.append(engChip);
        } else if (sr.backing === 'oci') {
          const pub = sr.storage_class === 'os-cowfs-ddi-public' || sr.zk_encrypted === false;
          const engChip = el('span', 'chip chip-ok', pub ? 'DDI · Official' : 'DDI · Encrypted');
          engChip.tabIndex = 0;
          setTooltip(engChip, pub ? 'os-cowfs DDI · Official Public · RO · dual-signed' : 'os-cowfs DDI · ZK Encrypted · RO · dual-signed');
          metaChips.append(engChip);
        } else {
          metaChips.append(el('span', 'chip', `engine: ${sr.backing}`));
        }

        const mp = `/mnt/sysroots/${sr.org_slug}/${sr.namespace_slug}/${sr.slug}`;
        const mountedMode = state?.mounted_sysroots && typeof state.mounted_sysroots === 'object'
          ? state.mounted_sysroots[mp] || null
          : null;
        if (mountedMode) {
          const mountedChip = el('span', 'chip chip-ok', `Mounted (${mountedMode})`);
          mountedChip.tabIndex = 0;
          setTooltip(mountedChip, `Currently mounted at ${mp}`);
          metaChips.append(mountedChip);
        }
        const activeScope = state?.cloud?.scope || {};
        if (sr.backing === 'cowfs' && !activeScope.volumes) {
          const warnChip = el('span', 'chip chip-warn', 'Volumes scope off');
          warnChip.tabIndex = 0;
          const pinNote = sr.volume_id ? ` (optional volume ID pin: ${sr.volume_id})` : '';
          setTooltip(warnChip, `Sign out of Cloud and sign back in with "Volumes" checked${pinNote} to attach or bootstrap os-cowfs claims.`);
          metaChips.append(warnChip);
        } else if (
          sr.backing === 'cowfs'
          && activeScope.volumes
          && Array.isArray(activeScope.volume_ids)
          && activeScope.volume_ids.length > 0
          && sr.volume_id
          && !activeScope.volume_ids.includes(sr.volume_id)
        ) {
          const pinChip = el('span', 'chip chip-warn', 'Volume not in scope');
          pinChip.tabIndex = 0;
          setTooltip(pinChip, `This session is pinned to specific volume IDs. Sign back in with Volume IDs blank or including "${sr.volume_id}".`);
          metaChips.append(pinChip);
        } else if (sr.backing === 'cloudfs' && !activeScope.cloud_fs) {
          const warnChip = el('span', 'chip chip-warn', 'Cloud FS scope off');
          warnChip.tabIndex = 0;
          setTooltip(warnChip, 'Sign out of Cloud and sign back in with "Cloud filesystem (cloudfs)" checked to attach or bootstrap cloudfs claims.');
          metaChips.append(warnChip);
        } else if (isSysrootForcedRo(sr, activeScope)) {
          const roChip = el('span', 'chip chip-warn', 'Session read-only');
          roChip.tabIndex = 0;
          setTooltip(roChip, 'This Cloud session is pinned read-only for this claim. Sign out and sign back in with write access to modify or delete it.');
          metaChips.append(roChip);
        }
        const detailLines = [`ID: ${sr.id}`];
        if (sr.volume_id) detailLines.push(`Volume: ${sr.volume_id}`);
        if (sr.catalog_id) detailLines.push(`Catalog: ${sr.catalog_id}`);
        if (sr.expected_root_sha384) detailLines.push(`SHA-384: ${String(sr.expected_root_sha384).slice(0, 24)}…`);
        if (sr.image_ref) detailLines.push(`Image: ${sr.image_ref}`);
        if (sr.labels && typeof sr.labels === 'object') {
          const labelPairs = Object.entries(sr.labels).map(([k, v]) => `${k}=${v}`);
          if (labelPairs.length) detailLines.push(`Labels: ${labelPairs.join(', ')}`);
        }
        const mpChip = el('span', 'chip chip-mono', mp);
        mpChip.tabIndex = 0;
        setTooltip(mpChip, detailLines.join(' · '));
        metaChips.append(mpChip);
      } else {
        metaChips.append(el('span', 'chip', 'Create an explicit os-cowfs volume or cloudfs filestore claim in this namespace.'));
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
    const unmountBtn = root.querySelector('[data-sr-unmount]');
    const forkToggleBtn = root.querySelector('[data-sr-toggle-fork]');
    const deleteBtn = root.querySelector('[data-sr-delete]');
    const bootstrapBtn = root.querySelector('[data-sr-bootstrap]');
    const addBootBtn = root.querySelector('[data-sr-add-boot]');
    const resetLocalBootBtn = root.querySelector('[data-sr-reset-local-boot]');
    const toggleCreateBtn = root.querySelector('[data-sr-toggle-create]');
    const selectedIsOci = sel?.sr?.backing === 'oci';
    const selectedForcedRo = isSysrootForcedRo(sel?.sr, state?.cloud?.scope);
    const selectedCloudfsMissingGen = sel?.sr?.backing === 'cloudfs' && !(Number(sel.sr.claim_generation) >= 1);
    const selectedMountpoint = sel?.sr
      ? `/mnt/sysroots/${sel.sr.org_slug}/${sel.sr.namespace_slug}/${sel.sr.slug}`
      : null;
    const selectedMountedMode = selectedMountpoint && state?.mounted_sysroots && typeof state.mounted_sysroots === 'object'
      ? state.mounted_sysroots[selectedMountpoint] || null
      : null;
    if (attachBtn) {
      attachBtn.disabled = busy || !sel?.sr || selectedCloudfsMissingGen;
    }
    if (unmountBtn) {
      unmountBtn.hidden = !selectedMountedMode;
      unmountBtn.disabled = busy || !selectedMountedMode;
    }
    if (forkToggleBtn) {
      forkToggleBtn.hidden = !sel?.sr || !canWrite || (sel.sr.backing !== 'cowfs' && sel.sr.backing !== 'oci');
      forkToggleBtn.disabled = busy || !sel?.sr;
    }
    if (deleteBtn) {
      deleteBtn.hidden = !sel?.sr || !canWrite;
      deleteBtn.disabled = busy || !sel?.sr || selectedForcedRo;
      setTooltip(deleteBtn, selectedForcedRo ? 'Volume is pinned read-only in this Cloud session.' : '');
      deleteBtn.textContent = sel?.sr && pendingDeleteClaimId === sel.sr.id ? 'Confirm Delete' : 'Delete Claim';
    }
    if (bootstrapBtn) {
      bootstrapBtn.hidden = !sel?.sr || selectedIsBootable || !canWrite || selectedIsOci;
      bootstrapBtn.disabled = busy || !sel?.sr || selectedIsOci || selectedCloudfsMissingGen;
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
    const forkForm = root.querySelector('[data-sr-fork-form]');
    if (forkForm) forkForm.hidden = !showForkForm || !sel?.sr || (sel.sr.backing !== 'cowfs' && sel.sr.backing !== 'oci');
    const backingSel = root.querySelector('#cloud-sr-new-backing');
    const cfsWarn = root.querySelector('[data-sr-cloudfs-warn]');
    if (cfsWarn && backingSel) cfsWarn.hidden = backingSel.value !== 'cloudfs';
    const imgWrap = root.querySelector('[data-sr-image-wrap]');
    if (imgWrap && backingSel) imgWrap.hidden = backingSel.value !== 'oci';
    populateSrCatalogSelect();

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

  function setSignInInlineError(message) {
    const elErr = signinForm?.querySelector('[data-signin-inline-error]');
    if (!elErr) return;
    const text = typeof message === 'string' ? message.trim() : '';
    elErr.textContent = text;
    elErr.hidden = text.length === 0;
  }

  function triggerSignIn() {
    if (!signinForm) return;
    const userInput = signinForm.querySelector('#cloud-auth-user');
    const passInput = signinForm.querySelector('#cloud-auth-pass');
    const username = (userInput?.value || '').trim();
    const password = passInput?.value || '';
    if (!username) {
      const msg = 'Enter your Cloud username.';
      setSignInInlineError(msg);
      showToast('error', msg);
      userInput?.focus();
      return;
    }
    if (!password) {
      const msg = 'Enter your Cloud password.';
      setSignInInlineError(msg);
      showToast('error', msg);
      passInput?.focus();
      return;
    }
    setSignInInlineError('');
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
      const msg = registrationDisabledNote(regMode);
      setSignInInlineError(msg);
      showToast('error', msg);
      return;
    }
    const userInput = signinForm.querySelector('#cloud-auth-user');
    const passInput = signinForm.querySelector('#cloud-auth-pass');
    const confirmInput = signinForm.querySelector('#cloud-auth-pass-confirm');
    const username = (userInput?.value || '').trim();
    const password = passInput?.value || '';
    const confirm = confirmInput?.value || '';
    if (!CLOUD_USERNAME_RE.test(username)) {
      const msg = 'Username must start with a lowercase letter and use 1–32 lowercase letters, digits, "_" or "-".';
      setSignInInlineError(msg);
      showToast('error', msg);
      userInput?.focus();
      return;
    }
    if (isReservedCloudUsername(username)) {
      const msg = 'Username is reserved.';
      setSignInInlineError(msg);
      showToast('error', msg);
      userInput?.focus();
      return;
    }
    if (!password) {
      const msg = 'Enter a Cloud password.';
      setSignInInlineError(msg);
      showToast('error', msg);
      passInput?.focus();
      return;
    }
    if (password.includes('\0') || new TextEncoder().encode(password).length > 512) {
      const msg = 'Cloud password must be at most 512 UTF-8 bytes and contain no NUL characters.';
      setSignInInlineError(msg);
      showToast('error', msg);
      passInput?.focus();
      return;
    }
    if (password !== confirm) {
      const msg = 'Passwords do not match.';
      setSignInInlineError(msg);
      showToast('error', msg);
      confirmInput?.focus();
      return;
    }
    setSignInInlineError('');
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
        lastErrorText = '';
      } else if (which === 'notice') {
        const el = root.querySelector('[data-notice-toast]');
        if (el) el.hidden = true;
        lastNoticeText = '';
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
      if (action === 'refresh') {
        send({ t: 'refresh' });
        if (state?.cloud?.signed_in) void refreshRichContext();
      }
      else if (action === 'go-accounts') {
        localSection = null;
        send({ t: 'select_section', section: 'accounts' });
      }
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
      showForkForm = false;
      pendingDeleteClaimId = null;
      resetIamSessionState();
      resetCatalogSessionState();
      clearTransientInviteSecret();
      richContext = null;
      richContextKey = null;
      send({ t: 'cloud_sign_out' });
      return;
    }
    if (e.target.closest('[data-sr-toggle-create]')) {
      showCreateForm = !showCreateForm;
      if (showCreateForm) showForkForm = false;
      render();
      return;
    }
    if (e.target.closest('[data-sr-cancel-create]')) {
      showCreateForm = false;
      render();
      return;
    }
    if (e.target.closest('[data-sr-toggle-fork]')) {
      showForkForm = !showForkForm;
      if (showForkForm) showCreateForm = false;
      render();
      return;
    }
    if (e.target.closest('[data-sr-cancel-fork]')) {
      showForkForm = false;
      render();
      return;
    }
    if (e.target.closest('[data-sr-create-btn]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(effectiveCloudContext(state.cloud));
      const slugInput = root.querySelector('#cloud-sr-new-slug');
      const backingSel = root.querySelector('#cloud-sr-new-backing');
      const imgInput = root.querySelector('#cloud-sr-new-image');
      const catSel = root.querySelector('[data-sr-catalog-select]');
      const catManual = root.querySelector('[data-sr-catalog-manual]');
      const bootableChk = root.querySelector('#cloud-sr-new-bootable');
      const slug = (slugInput?.value || '').trim();
      const backing = backingSel?.value || 'cowfs';
      const catalogId = ((catManual?.value || '').trim() || (catSel?.value || '').trim()) || null;
      const imageRef = (imgInput?.value || '').trim() || null;
      if (backing === 'oci' && !catalogId && !imageRef) {
        showToast('error', 'Select a verified catalog_id or enter an image_ref for an image-backed (oci) claim.');
        return;
      }
      const bootable = Boolean(bootableChk?.checked);
      if (!sel) return;
      if (!slug) {
        showToast('error', 'Enter a slug for the new storage claim.');
        slugInput?.focus();
        return;
      }
      pendingSelectSrSlug = slug;
      showCreateForm = false;
      if (slugInput) slugInput.value = '';
      if (imgInput) imgInput.value = '';
      if (catSel) catSel.value = '';
      if (catManual) catManual.value = '';
      if (bootableChk) bootableChk.checked = false;
      send({
        t: 'create_sysroot',
        org_slug: sel.org.slug,
        namespace_slug: sel.ns.slug,
        slug,
        backing,
        ...(backing === 'oci' && catalogId ? { catalog_id: catalogId } : {}),
        ...(backing === 'oci' && imageRef ? { image_ref: imageRef } : {}),
        bootable,
      });
      return;
    }
    if (e.target.closest('[data-sr-attach]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(effectiveCloudContext(state.cloud));
      if (!sel?.sr) return;
      const claimGen = Number(sel.sr.claim_generation || 0);
      if (sel.sr.backing === 'cloudfs' && (!Number.isInteger(claimGen) || claimGen < 1)) {
        showToast('error', 'CloudFS claim generation is unavailable; refresh claims before attaching.');
        return;
      }
      const ro = sel.sr.backing === 'oci' ? true : Boolean(root.querySelector('[data-sr-ro]')?.checked);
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
        claim_generation: claimGen,
      });
      return;
    }
    if (e.target.closest('[data-sr-unmount]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(effectiveCloudContext(state.cloud));
      if (!sel?.sr) return;
      send({
        t: 'unmount_sysroot',
        org_slug: sel.sr.org_slug,
        namespace_slug: sel.sr.namespace_slug,
        slug: sel.sr.slug,
      });
      return;
    }
    if (e.target.closest('[data-sr-bootstrap]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(effectiveCloudContext(state.cloud));
      if (!sel?.sr) return;
      if (sel.sr.backing === 'oci') {
        showToast('error', 'Cannot initialize a bootable sysroot on an immutable OCI image claim.');
        return;
      }
      const claimGen = Number(sel.sr.claim_generation || 0);
      if (sel.sr.backing === 'cloudfs' && (!Number.isInteger(claimGen) || claimGen < 1)) {
        showToast('error', 'CloudFS claim generation is unavailable; refresh claims before bootstrapping.');
        return;
      }
      send({
        t: 'bootstrap_sysroot',
        org_slug: sel.sr.org_slug,
        namespace_slug: sel.sr.namespace_slug,
        slug: sel.sr.slug,
        sysroot_id: sel.sr.id,
        backing: sel.sr.backing,
        tenant: sel.sr.tenant ?? null,
        volume_id: sel.sr.volume_id ?? null,
        claim_generation: claimGen,
      });
      return;
    }
    if (e.target.closest('[data-sr-add-boot]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(effectiveCloudContext(state.cloud));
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
    if (e.target.closest('[data-boot-toggle-add]')) {
      showBootAddForm = !showBootAddForm;
      renderBootSection(state?.boot || {}, Boolean(state?.busy));
      return;
    }
    if (e.target.closest('[data-boot-add-cancel]')) {
      showBootAddForm = false;
      renderBootSection(state?.boot || {}, Boolean(state?.busy));
      return;
    }
    if (e.target.closest('[data-boot-add-submit]')) {
      const entryId = (root.querySelector('[data-boot-add-id]')?.value || '').trim();
      const title = (root.querySelector('[data-boot-add-title]')?.value || '').trim();
      const version = (root.querySelector('[data-boot-add-version]')?.value || '').trim() || '1.0.0-os';
      const options = (root.querySelector('[data-boot-add-options]')?.value || '').trim();
      const setDefault = Boolean(root.querySelector('[data-boot-add-default]')?.checked);
      if (!entryId || !title || !options) {
        showToast('error', 'Enter BLS entry filename, title, and kernel options (including root=...).');
        return;
      }
      showBootAddForm = false;
      send({
        t: 'add_boot_entry',
        entry_id: entryId,
        title,
        version,
        options,
        set_default: setDefault,
      });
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
    if (e.target.closest('[data-cloud-sudo-btn]')) {
      const pInp = root.querySelector('[data-cloud-sudo-pass]');
      const password = pInp?.value || '';
      if (!password) {
        showToast('error', 'Enter your Cloud password for step-up re-authentication.');
        return;
      }
      if (pInp) pInp.value = '';
      send({ t: 'cloud_sudo', password });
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
      pendingDeleteClaimId = null;
      showForkForm = false;
      render();
    } else if (e.target.matches('#cloud-sr-new-backing')) {
      const wrap = root.querySelector('[data-sr-image-wrap]');
      if (wrap) wrap.hidden = e.target.value !== 'oci';
      const warn = root.querySelector('[data-sr-cloudfs-warn]');
      if (warn) warn.hidden = e.target.value !== 'cloudfs';
      if (e.target.value === 'oci' && state?.cloud?.signed_in && !catalogLoaded && !catalogLoading) {
        void loadCatalogData();
      }
    } else if (e.target.matches('[data-sr-catalog-select]')) {
      const manual = root.querySelector('[data-sr-catalog-manual]');
      if (manual && e.target.value) manual.value = e.target.value;
    } else if (e.target.matches('[data-catalog-org-filter]')) {
      catalogOrgFilter = e.target.value || '';
      clearCatalogTransientActions();
      void loadCatalogData();
    } else if (e.target.matches('[data-catalog-target-org]')) {
      catalogTargetOrg = e.target.value || '';
      pendingPinConfirm = null;
      pendingRevokeCatalogId = null;
      void loadCatalogData();
    } else if (e.target.matches('[data-catalog-include-revoked]')) {
      catalogIncludeRevoked = Boolean(e.target.checked);
      clearCatalogTransientActions();
      void loadCatalogData();
    } else if (e.target.matches('[data-catalog-pub-scope]')) {
      syncCatalogPublishScopeFields();
    } else if (e.target.matches('[data-catalog-pub-org]')) {
      const orgSlug = e.target.value || '';
      if (orgSlug) void loadCatalogPublisherKeys(orgSlug);
    } else if (e.target.matches('[data-catalog-tar-input]')) {
      const file = e.target.files?.[0] || null;
      void handleCatalogTarSelected(file);
    } else if (e.target.matches('[data-catalog-claim-org]')) {
      const itemId = e.target.dataset.catalogClaimOrg || '';
      const nextOrg = e.target.value || '';
      syncCatalogClaimNamespaces(itemId, nextOrg);
      const claimItem = catalogItems.find(it => it.id === itemId);
      if (nextOrg && claimItem && claimItem.scope !== 'official_public') {
        const curScope = claimItem.verification?.scope_org_id || (catalogTargetOrg ? `org:${catalogTargetOrg}` : null);
        if (catalogTargetOrg !== nextOrg || curScope !== `org:${nextOrg}`) {
          catalogTargetOrg = nextOrg;
          const targetSel = root.querySelector('[data-catalog-target-org]');
          if (targetSel && [...targetSel.options].some(o => o.value === nextOrg)) {
            targetSel.value = nextOrg;
          }
          pendingPinConfirm = null;
          void loadCatalogData();
        }
      }
    } else if (e.target.matches('[data-iam-dek-vol-select]')) {
      const opt = e.target.selectedOptions?.[0];
      const vol = e.target.value || '';
      const ten = opt?.dataset?.tenant || '';
      const volInp = root.querySelector('[data-iam-dek-vol-id]');
      const tenInp = root.querySelector('[data-iam-dek-tenant]');
      if (volInp) volInp.value = vol;
      if (tenInp && ten) tenInp.value = ten;
      if (vol) void loadDekRequests(vol, ten);
    } else if (e.target.matches('[data-iam-org]')) {
      const nextOrg = e.target.value;
      if (nextOrg !== iamOrgSlug) {
        pendingDeleteOrgSlug = null;
        pendingRevokePkId = null;
        clearTransientInviteSecret();
      }
      iamOrgSlug = nextOrg;
      iamNsSlug = '';
      iamSrSlug = '';
      iamLoadedOrg = null;
      syncIamScopeInputs(currentIamResourceId(), true);
      renderIamSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in));
      if (iamOrgSlug && iamLoadingOrg !== iamOrgSlug) {
        void loadIamOrgData(iamOrgSlug);
      }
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

  function handleTablistKeydown(e, selector, vertical, onActivate) {
    const tab = e.target.closest(selector);
    if (!tab) return false;
    const tabs = [...root.querySelectorAll(selector)].filter(t => !t.hidden && !t.disabled);
    const idx = tabs.indexOf(tab);
    if (idx < 0 || tabs.length === 0) return false;
    const nextKeys = vertical ? ['ArrowDown', 'ArrowRight'] : ['ArrowRight', 'ArrowDown'];
    const prevKeys = vertical ? ['ArrowUp', 'ArrowLeft'] : ['ArrowLeft', 'ArrowUp'];
    let next = null;
    if (nextKeys.includes(e.key)) next = (idx + 1) % tabs.length;
    else if (prevKeys.includes(e.key)) next = (idx + tabs.length - 1) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    if (next === null) return false;
    e.preventDefault();
    const target = tabs[next];
    onActivate(target);
    target.focus();
    return true;
  }

  root.addEventListener('keydown', e => {
    if (e.isComposing || e.keyCode === 229) return;
    if (handleTablistKeydown(e, '.settings-nav [role="tab"]', true, target => {
      const sec = target.dataset.section;
      if (!sec) return;
      if (sec === 'security') {
        localSection = 'security';
        render();
      } else {
        localSection = null;
        if (state) state.section = sec;
        render();
        send({ t: 'select_section', section: sec });
      }
    })) return;
    if (handleTablistKeydown(e, '.cloud-auth-tabs [role="tab"][data-cloud-tab]', false, target => {
      const nextTab = target.dataset.cloudTab;
      if ((nextTab === 'signin' || nextTab === 'register') && cloudAuthTab !== nextTab) {
        cloudAuthTab = nextTab;
        const confirmInput = root.querySelector('#cloud-auth-pass-confirm');
        if (confirmInput) confirmInput.value = '';
        render();
      }
    })) return;
    if (handleTablistKeydown(e, '.iam-pill-tabs [role="tab"][data-iam-tab]', false, target => {
      const nextTab = target.dataset.iamTab;
      if (nextTab && iamActiveTab !== nextTab) {
        iamActiveTab = nextTab;
        renderIamSection(state?.cloud || {}, Boolean(state?.cloud?.signed_in));
      }
    })) return;
    if (e.key !== 'Enter') return;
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
    if (await handleCatalogClick(e)) {
      return;
    }
    if (e.target.closest('[data-sr-fork-btn]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(effectiveCloudContext(state.cloud));
      if (!sel?.sr) return;
      const slugInp = root.querySelector('[data-sr-fork-slug]');
      const snapInp = root.querySelector('[data-sr-fork-snap]');
      const newSlug = (slugInp?.value || '').trim();
      const source_snapshot = (snapInp?.value || '').trim();
      if (!newSlug) {
        showToast('error', 'Enter a slug for the cloned os-cowfs volume.');
        return;
      }
      const path = `/api/cloud/orgs/${encodeURIComponent(sel.sr.org_slug)}/namespaces/${encodeURIComponent(sel.sr.namespace_slug)}/sysroots/${encodeURIComponent(sel.sr.slug)}/fork`;
      const resp = await cloudApiCall('POST', path, {
        target_slug: newSlug,
        ...(source_snapshot ? { source_snapshot } : {}),
      });
      if (resp.status >= 200 && resp.status < 300) {
        pendingSelectSrSlug = newSlug;
        showForkForm = false;
        if (slugInp) slugInp.value = '';
        if (snapInp) snapInp.value = '';
        showToast('notice', `Cloned os-cowfs volume "${newSlug}"${source_snapshot ? ` from snapshot ${source_snapshot}` : ' from HEAD'}.`);
        send({ t: 'refresh' });
        void refreshRichContext();
      } else {
        showToast('error', resp.body?.error || `Fork failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-sr-delete]') && state?.cloud?.context) {
      const sel = getSelectedSysrootRecord(effectiveCloudContext(state.cloud));
      if (!sel?.sr) return;
      if (isSysrootForcedRo(sel.sr, state.cloud?.scope)) {
        pendingDeleteClaimId = null;
        showToast('error', `Cannot delete "${sel.sr.slug}": volume is pinned read-only in this Cloud session.`);
        render();
        return;
      }
      if (pendingDeleteClaimId !== sel.sr.id) {
        pendingDeleteClaimId = sel.sr.id;
        render();
        return;
      }
      pendingDeleteClaimId = null;
      const path = `/api/cloud/orgs/${encodeURIComponent(sel.sr.org_slug)}/namespaces/${encodeURIComponent(sel.sr.namespace_slug)}/sysroots/${encodeURIComponent(sel.sr.slug)}`;
      const resp = await cloudApiCall('DELETE', path);
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Deleted storage claim "${sel.sr.slug}".`);
        selectedSrSlug = null;
        send({ t: 'refresh' });
        void refreshRichContext();
      } else {
        showToast('error', resp.body?.error || `Delete failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-org-create-btn]')) {
      const slugInp = root.querySelector('[data-iam-org-create-slug]');
      const nameInp = root.querySelector('[data-iam-org-create-name]');
      const slug = (slugInp?.value || '').trim().toLowerCase();
      const display_name = (nameInp?.value || '').trim();
      if (!slug) {
        showToast('error', 'Enter an organization slug.');
        return;
      }
      if (slug === 'default' || slug.startsWith('personal-')) {
        showToast('error', 'Organization slugs "default" and "personal-*" are reserved.');
        return;
      }
      const resp = await cloudApiCall('POST', '/api/cloud/orgs', {
        slug,
        ...(display_name ? { display_name } : {}),
      });
      if (resp.status >= 200 && resp.status < 300) {
        if (slugInp) slugInp.value = '';
        if (nameInp) nameInp.value = '';
        pendingDeleteOrgSlug = null;
        pendingRevokePkId = null;
        clearTransientInviteSecret();
        iamOrgSlug = slug;
        selectedOrgSlug = slug;
        iamLoadedOrg = null;
        showToast('notice', `Created organization "${slug}".`);
        send({ t: 'refresh' });
        void refreshRichContext();
      } else {
        showToast('error', resp.body?.error || `Create org failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-org-save-btn]') && iamOrgSlug) {
      const display_name = (root.querySelector('[data-iam-org-edit-name]')?.value || '').trim();
      const discoverable = Boolean(root.querySelector('[data-iam-org-edit-discoverable]')?.checked);
      const resp = await cloudApiCall('PATCH', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}`, {
        ...(display_name ? { display_name } : {}),
        discoverable,
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Updated organization "${iamOrgSlug}".`);
        send({ t: 'refresh' });
        void refreshRichContext();
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Update org failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-org-transfer-btn]') && iamOrgSlug) {
      const rawTarget = (root.querySelector('[data-iam-org-transfer-target]')?.value || '').trim();
      const targetUid = rawTarget !== '' ? Number(rawTarget) : NaN;
      if (!Number.isInteger(targetUid) || targetUid < 0) {
        showToast('error', 'Select an active member to receive ownership.');
        return;
      }
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/transfer-owner`, {
        target_uid: targetUid,
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Transferred ownership of "${iamOrgSlug}" to ${resp.body?.new_owner_username || `uid=${targetUid}`}.`);
        send({ t: 'refresh' });
        void refreshRichContext();
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Transfer ownership failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-org-leave-btn]') && iamOrgSlug) {
      const leaving = iamOrgSlug;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${encodeURIComponent(leaving)}/leave`, {});
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Left organization "${leaving}".`);
        pendingDeleteOrgSlug = null;
        pendingRevokePkId = null;
        clearTransientInviteSecret();
        iamOrgSlug = null;
        iamLoadedOrg = null;
        send({ t: 'refresh' });
        void refreshRichContext();
      } else if (resp.status === 409) {
        showToast('error', resp.body?.error || 'You are the last owner of this organization. Transfer ownership to another active member or delete the organization first.');
      } else {
        showToast('error', resp.body?.error || `Leave org failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-org-delete-btn]') && iamOrgSlug) {
      const slug = iamOrgSlug;
      if (pendingDeleteOrgSlug !== slug) {
        pendingDeleteOrgSlug = slug;
        renderOrgLifecycle();
        return;
      }
      pendingDeleteOrgSlug = null;
      const resp = await cloudApiCall('DELETE', `/api/cloud/orgs/${encodeURIComponent(slug)}`);
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Deleted organization "${slug}".`);
        pendingDeleteOrgSlug = null;
        pendingRevokePkId = null;
        clearTransientInviteSecret();
        iamOrgSlug = null;
        selectedOrgSlug = null;
        iamLoadedOrg = null;
        send({ t: 'refresh' });
        void refreshRichContext();
      } else {
        showToast('error', resp.body?.error || `Delete org failed (HTTP ${resp.status})`);
      }
      return;
    }
    const invAccept = e.target.closest('[data-iam-invite-accept]');
    if (invAccept) {
      const id = invAccept.dataset.iamInviteAccept;
      const resp = await cloudApiCall('POST', `/api/cloud/invites/${encodeURIComponent(id)}/accept`, {});
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Joined "${resp.body?.org_slug || 'organization'}" (${resp.body?.role || 'member'}). Zero encrypted volume DEKs exchanged.`);
        send({ t: 'refresh' });
        void refreshRichContext();
        if (iamOrgSlug) void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Accept failed (HTTP ${resp.status})`);
      }
      return;
    }
    const invDecline = e.target.closest('[data-iam-invite-decline]');
    if (invDecline) {
      const id = invDecline.dataset.iamInviteDecline;
      const resp = await cloudApiCall('POST', `/api/cloud/invites/${encodeURIComponent(id)}/decline`, {});
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', 'Declined invitation.');
        if (iamOrgSlug) void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Decline failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-redeem-btn]')) {
      const inp = root.querySelector('[data-iam-redeem-token]');
      const token = (inp?.value || '').trim();
      if (!token) {
        showToast('error', 'Paste an invite token to redeem.');
        return;
      }
      const resp = await cloudApiCall('POST', '/api/cloud/invites/redeem', { token });
      if (resp.status >= 200 && resp.status < 300) {
        if (inp) inp.value = '';
        showToast('notice', `Redeemed invite token for "${resp.body?.org_slug || 'organization'}" (${resp.body?.role || 'member'}). Zero volume DEKs exchanged.`);
        send({ t: 'refresh' });
        void refreshRichContext();
        if (iamOrgSlug) void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Redeem failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-invite-send]') && iamOrgSlug) {
      const userInp = root.querySelector('[data-iam-invite-user]');
      const username = (userInp?.value || '').trim();
      const role = root.querySelector('[data-iam-invite-role]')?.value || 'member';
      const ttl_secs = Number(root.querySelector('[data-iam-invite-ttl]')?.value || 604800);
      if (!username) {
        showToast('error', 'Enter a Cloud username to invite.');
        return;
      }
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/invites`, {
        username, role, ttl_secs,
      });
      if (resp.status >= 200 && resp.status < 300) {
        if (userInp) userInp.value = '';
        showToast('notice', `Sent invite to ${username} (${role}). Zero volume DEKs exchanged.`);
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Invite failed (HTTP ${resp.status})`);
      }
      return;
    }
    const invRevoke = e.target.closest('[data-iam-invite-revoke]');
    if (invRevoke && iamOrgSlug) {
      const id = invRevoke.dataset.iamInviteRevoke;
      const resp = await cloudApiCall('DELETE', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/invites/${encodeURIComponent(id)}`);
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', 'Revoked direct invite.');
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Revoke failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-link-create]') && iamOrgSlug) {
      const reqOrg = iamOrgSlug;
      const reqAcct = lastSignedInCloudKey;
      const reqEpoch = inviteScopeEpoch;
      const role = root.querySelector('[data-iam-link-role]')?.value || 'member';
      const ttl_secs = Number(root.querySelector('[data-iam-link-ttl]')?.value || 86400);
      const max_uses = Math.max(1, Number(root.querySelector('[data-iam-link-max-uses]')?.value || 5));
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${encodeURIComponent(reqOrg)}/invite-links`, {
        role, ttl_secs, max_uses,
      });
      // H22: Reject late in-flight invite-link responses if org, account, or sign-in scope changed!
      if (
        inviteScopeEpoch !== reqEpoch
        || iamOrgSlug !== reqOrg
        || lastSignedInCloudKey !== reqAcct
        || !state?.cloud?.signed_in
      ) {
        return;
      }
      if (resp.status >= 200 && resp.status < 300) {
        lastCreatedInviteToken = String(resp.body?.token || '');
        showToast('notice', `Created revocable invite link (${role}, max ${max_uses} uses). Copy the one-time token now.`);
        void loadIamOrgData(reqOrg);
      } else {
        showToast('error', resp.body?.error || `Create invite link failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-link-token-copy]') && lastCreatedInviteToken) {
      send({ t: 'copy_text', text: lastCreatedInviteToken });
      showToast('notice', 'Copied invite token to clipboard.');
      return;
    }
    if (e.target.closest('[data-iam-link-token-dismiss]')) {
      lastCreatedInviteToken = '';
      renderInvitesPanel();
      return;
    }
    const linkRevoke = e.target.closest('[data-iam-link-revoke]');
    if (linkRevoke && iamOrgSlug) {
      const id = linkRevoke.dataset.iamLinkRevoke;
      const resp = await cloudApiCall('DELETE', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/invite-links/${encodeURIComponent(id)}`);
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', 'Revoked invite link.');
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Revoke link failed (HTTP ${resp.status})`);
      }
      return;
    }
    const joinApply = e.target.closest('[data-iam-join-apply]');
    if (joinApply) {
      const targetOrg = joinApply.dataset.iamJoinApply;
      const note = (root.querySelector('[data-iam-discover-note]')?.value || '').trim();
      const requested_role = root.querySelector('[data-iam-discover-role]')?.value || 'member';
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${encodeURIComponent(targetOrg)}/join-requests`, {
        requested_role,
        ...(note ? { note } : {}),
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Submitted join request to "${targetOrg}".`);
        if (iamOrgSlug) void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Join request failed (HTTP ${resp.status})`);
      }
      return;
    }
    const joinApprove = e.target.closest('[data-iam-join-approve]');
    if (joinApprove && iamOrgSlug) {
      const id = joinApprove.dataset.iamJoinApprove;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/join-requests/${encodeURIComponent(id)}/approve`, {});
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Approved join request for ${resp.body?.username || 'user'}. Zero volume DEKs exchanged.`);
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Approve failed (HTTP ${resp.status})`);
      }
      return;
    }
    const joinDeny = e.target.closest('[data-iam-join-deny]');
    if (joinDeny && iamOrgSlug) {
      const id = joinDeny.dataset.iamJoinDeny;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/join-requests/${encodeURIComponent(id)}/deny`, {});
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', 'Denied join request.');
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Deny failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-pk-gen-wrapped]') && iamOrgSlug) {
      const lblInp = root.querySelector('[data-iam-pk-label]');
      const label = (lblInp?.value || '').trim() || undefined;
      if (lblInp) lblInp.value = '';
      pendingVaultRefresh = 'pubkeys';
      send({ t: 'generate_publisher_key', org_slug: iamOrgSlug, custody_mode: 'wrapped', ...(label ? { label } : {}) });
      return;
    }
    if (e.target.closest('[data-iam-pk-gen-offline]') && iamOrgSlug) {
      const lblInp = root.querySelector('[data-iam-pk-label]');
      const label = (lblInp?.value || '').trim() || undefined;
      if (lblInp) lblInp.value = '';
      pendingVaultRefresh = 'pubkeys';
      send({ t: 'generate_publisher_key', org_slug: iamOrgSlug, custody_mode: 'offline_ci', ...(label ? { label } : {}) });
      return;
    }
    if (e.target.closest('[data-iam-pk-reg-btn]') && iamOrgSlug) {
      const slugInp = root.querySelector('[data-iam-pk-reg-slug]');
      const dsaInp = root.querySelector('[data-iam-pk-reg-dsa]');
      const slhInp = root.querySelector('[data-iam-pk-reg-slh]');
      const slug = (slugInp?.value || '').trim();
      const ml_dsa_87_pk_b64 = (dsaInp?.value || '').trim();
      const slh_dsa_sha2_256s_pk_b64 = (slhInp?.value || '').trim();
      if (!slug || !ml_dsa_87_pk_b64 || !slh_dsa_sha2_256s_pk_b64) {
        showToast('error', 'Enter key slug, ML-DSA-87 public key, and SLH-DSA-SHA2-256s public key.');
        return;
      }
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/publisher-keys`, {
        slug,
        custody_mode: 'offline_ci',
        ml_dsa_87_pk_b64,
        slh_dsa_sha2_256s_pk_b64,
      });
      if (resp.status >= 200 && resp.status < 300) {
        if (slugInp) slugInp.value = '';
        if (dsaInp) dsaInp.value = '';
        if (slhInp) slhInp.value = '';
        showToast('notice', `Registered Offline CI publisher key "${slug}" (pubkeys only).`);
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Register key failed (HTTP ${resp.status})`);
      }
      return;
    }
    const pkRotate = e.target.closest('[data-iam-pk-rotate]');
    if (pkRotate && iamOrgSlug) {
      pendingVaultRefresh = 'pubkeys';
      send({ t: 'rewrap_publisher_key', org_slug: iamOrgSlug, publisher_key_id: pkRotate.dataset.iamPkRotate });
      return;
    }
    const pkPin = e.target.closest('[data-iam-pk-pin]');
    if (pkPin && iamOrgSlug) {
      const k = iamData.publisherKeys.find(x => x.id === pkPin.dataset.iamPkPin);
      if (!k) return;
      const resp = await cloudApiCall('POST', '/api/cloud/trust/publisher-pins', {
        scope_org: iamOrgSlug,
        subject_org_id: k.owner_id || `org:${iamOrgSlug}`,
        publisher_key_id: k.id,
        label: k.slug || k.id,
        ml_dsa_87_pk_b64: k.ml_dsa_87_pk_b64,
        slh_dsa_sha2_256s_pk_b64: k.slh_dsa_sha2_256s_pk_b64,
        dsa_kid_hex: k.dsa_kid_hex,
        slh_kid_hex: k.slh_kid_hex,
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Pinned publisher key "${k.slug || k.id}" independently of catalog metadata.`);
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Pin failed (HTTP ${resp.status})`);
      }
      return;
    }
    const pkRevoke = e.target.closest('[data-iam-pk-revoke]');
    if (pkRevoke && iamOrgSlug) {
      const id = pkRevoke.dataset.iamPkRevoke;
      if (pendingRevokePkId !== id) {
        pendingRevokePkId = id;
        renderPublisherKeysPanel();
        return;
      }
      pendingRevokePkId = null;
      const resp = await cloudApiCall('DELETE', `/api/cloud/orgs/${encodeURIComponent(iamOrgSlug)}/publisher-keys/${encodeURIComponent(id)}`);
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', 'Revoked publisher key.');
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Revoke failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-pin-add]') && iamOrgSlug) {
      const subjInp = root.querySelector('[data-iam-pin-subject]');
      const keyIdInp = root.querySelector('[data-iam-pin-key-id]');
      const lblInp = root.querySelector('[data-iam-pin-label]');
      const dsaInp = root.querySelector('[data-iam-pin-dsa]');
      const slhInp = root.querySelector('[data-iam-pin-slh]');
      const subject_org_id = (subjInp?.value || '').trim();
      const publisher_key_id = (keyIdInp?.value || '').trim();
      const label = (lblInp?.value || '').trim();
      const ml_dsa_87_pk_b64 = (dsaInp?.value || '').trim();
      const slh_dsa_sha2_256s_pk_b64 = (slhInp?.value || '').trim();
      if (!subject_org_id || !publisher_key_id || !ml_dsa_87_pk_b64 || !slh_dsa_sha2_256s_pk_b64) {
        showToast('error', 'Enter subject org ID, publisher key ID, and both public keys.');
        return;
      }
      const resp = await cloudApiCall('POST', '/api/cloud/trust/publisher-pins', {
        scope_org: iamOrgSlug,
        subject_org_id,
        publisher_key_id,
        ...(label ? { label } : {}),
        ml_dsa_87_pk_b64,
        slh_dsa_sha2_256s_pk_b64,
      });
      if (resp.status >= 200 && resp.status < 300) {
        if (subjInp) subjInp.value = '';
        if (keyIdInp) keyIdInp.value = '';
        if (lblInp) lblInp.value = '';
        if (dsaInp) dsaInp.value = '';
        if (slhInp) slhInp.value = '';
        showToast('notice', `Pinned publisher key "${publisher_key_id}" independently of catalog metadata.`);
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Pin failed (HTTP ${resp.status})`);
      }
      return;
    }
    const pinDel = e.target.closest('[data-iam-pin-del]');
    if (pinDel && iamOrgSlug) {
      const id = pinDel.dataset.iamPinDel;
      const resp = await cloudApiCall('DELETE', `/api/cloud/trust/publisher-pins/${encodeURIComponent(id)}`);
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', 'Removed pinned publisher key.');
        void loadIamOrgData(iamOrgSlug);
      } else {
        showToast('error', resp.body?.error || `Unpin failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-dek-load]')) {
      const vol = (root.querySelector('[data-iam-dek-vol-id]')?.value || '').trim();
      const ten = (root.querySelector('[data-iam-dek-tenant]')?.value || '').trim();
      if (!vol) {
        showToast('error', 'Select or enter a volume ID.');
        return;
      }
      await loadDekRequests(vol, ten);
      return;
    }
    if (e.target.closest('[data-iam-dek-apply]')) {
      const vol = (root.querySelector('[data-iam-dek-vol-id]')?.value || '').trim();
      const ten = (root.querySelector('[data-iam-dek-tenant]')?.value || '').trim();
      const requested_role = root.querySelector('[data-iam-dek-req-role]')?.value || 'reader';
      if (!vol) {
        showToast('error', 'Select or enter a volume ID to request DEK access.');
        return;
      }
      const resp = await cloudApiCall('POST', `/api/volumes/${encodeURIComponent(vol)}/dek-requests`, {
        ...(ten ? { tenant: ten } : {}),
        requested_role,
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Submitted DEK access request for ${vol} (${requested_role}).`);
        await loadDekRequests(vol, ten);
      } else {
        showToast('error', resp.body?.error || `Request DEK failed (HTTP ${resp.status})`);
      }
      return;
    }
    const dekApprove = e.target.closest('[data-iam-dek-approve]');
    if (dekApprove) {
      const vol = dekState.volumeId || (root.querySelector('[data-iam-dek-vol-id]')?.value || '').trim();
      const ten = dekState.tenant || (root.querySelector('[data-iam-dek-tenant]')?.value || '').trim();
      if (!vol) return;
      pendingVaultRefresh = 'dek';
      send({
        t: 'approve_dek_request',
        volume_id: vol,
        request_id: dekApprove.dataset.iamDekApprove,
        ...(ten ? { tenant: ten } : {}),
        requester_kem_kid_hex: dekApprove.dataset.iamDekKid || '',
        requester_kem_pk_b64: dekApprove.dataset.iamDekPk || '',
      });
      return;
    }
    const dekDeny = e.target.closest('[data-iam-dek-deny]');
    if (dekDeny) {
      const vol = dekState.volumeId || (root.querySelector('[data-iam-dek-vol-id]')?.value || '').trim();
      const ten = dekState.tenant || (root.querySelector('[data-iam-dek-tenant]')?.value || '').trim();
      const id = dekDeny.dataset.iamDekDeny;
      if (!vol || !id) return;
      const resp = await cloudApiCall('POST', `/api/volumes/${encodeURIComponent(vol)}/dek-requests/${encodeURIComponent(id)}/deny`, {
        ...(ten ? { tenant: ten } : {}),
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', 'Denied DEK access request.');
        await loadDekRequests(vol, ten);
      } else {
        showToast('error', resp.body?.error || `Deny DEK request failed (HTTP ${resp.status})`);
      }
      return;
    }
    if (e.target.closest('[data-iam-dek-rotate]')) {
      const vol = dekState.volumeId || (root.querySelector('[data-iam-dek-vol-id]')?.value || '').trim();
      const ten = dekState.tenant || (root.querySelector('[data-iam-dek-tenant]')?.value || '').trim();
      if (!vol) return;
      pendingVaultRefresh = 'dek';
      send({
        t: 'rotate_volume_dek',
        volume_id: vol,
        ...(ten ? { tenant: ten } : {}),
      });
      return;
    }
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
        showToast('notice', `Saved OIDC provider ${slug} (${allow_classical_rsa ? 'PQC + RSA' : 'PQC Only'})`);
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
        showToast('notice', `OIDC provider ${slug}: ${nextRsa ? 'RSA fallback enabled (PQC + RSA)' : 'Enforcing PQC Only (ML-DSA-87)'}`);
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
        const piece = typeof msg.d === 'string' ? msg.d : '';
        entry.parts[msg.i] = piece;
        entry.bytes += utf8.encode(piece).byteLength;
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
        lastSignedInCloudKey = null;
        recoveryVerifyFeedback = null;
        pendingRecoveryVerify = null;
        pendingRecoveryRotate = null;
        pendingVaultRefresh = null;
        pendingDeleteOrgSlug = null;
        pendingRevokePkId = null;
        resetIamSessionState();
        resetCatalogSessionState();
        clearTransientInviteSecret();
        richContext = null;
        richContextKey = null;
        dekState = { volumeId: '', tenant: '', loading: false, data: null, approvedCount: null };
      } else {
        const snapCtx = cloudSnap.context;
        const curAcctKey = currentCloudAccountKey(cloudSnap);
        if (lastSignedInCloudKey !== null && lastSignedInCloudKey !== curAcctKey) {
          pendingDeleteOrgSlug = null;
          pendingRevokePkId = null;
          resetIamSessionState();
          resetCatalogSessionState();
          clearTransientInviteSecret();
          richContext = null;
          richContextKey = null;
          dekState = { volumeId: '', tenant: '', loading: false, data: null, approvedCount: null };
        }
        lastSignedInCloudKey = curAcctKey;
        const nextKey = snapCtx
          ? `${snapCtx.uid ?? ''}:${(snapCtx.orgs || []).length}:${(snapCtx.sysroots || []).length}`
          : null;
        if (nextKey !== null && richContextKey !== nextKey && !richContextLoading) {
          void refreshRichContext();
        }
        if (!msg.busy && pendingVaultRefresh) {
          const which = pendingVaultRefresh;
          pendingVaultRefresh = null;
          if (!msg.error) {
            if (which === 'pubkeys' && iamOrgSlug) void loadIamOrgData(iamOrgSlug);
            else if (which === 'dek' && dekState.volumeId) void loadDekRequests(dekState.volumeId, dekState.tenant);
            else if (which === 'catalog') {
              catalogPublishOpen = false;
              catalogTarState = null;
              const tarInp = root.querySelector('[data-catalog-tar-input]');
              if (tarInp) tarInp.value = '';
              const statusEl = root.querySelector('[data-catalog-tar-status]');
              if (statusEl) {
                delete statusEl.dataset.archiveSha384;
                statusEl.className = 'catalog-tar-status card-sub';
                statusEl.textContent = CATALOG_TAR_IDLE_HINT;
              }
              void loadCatalogData();
            }
          }
        }
      }
      if (cloudSnap.signed_in && !msg.busy) {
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
