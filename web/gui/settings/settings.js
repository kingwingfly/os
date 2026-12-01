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

  // Phase B3 Cloud IAM Admin state
  let cloudApiReqSeq = 0;
  const pendingCloudApi = new Map();
  let iamOrgSlug = null;
  let iamActiveTab = 'members';
  let iamLoadedOrg = null;
  let iamLoading = false;
  let iamData = {
    epoch: 1,
    members: [],
    roles: [],
    bindings: [],
    denies: [],
    tagKeys: [],
    tagValues: [],
    serviceAccounts: [],
    secPolicy: { disable_sa_key_creation: false, sso_only: false },
    oidcProviders: [],
    auditEvents: [],
  };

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
    const section = state.section || 'accounts';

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

    const signinForm = root.querySelector('[data-signin-form]');
    const connectedBox = root.querySelector('[data-connected-box]');
    if (signinForm) signinForm.hidden = signedIn;
    if (connectedBox) connectedBox.hidden = !signedIn;

    const signinBtn = root.querySelector('[data-signin-btn]');
    if (signinBtn) {
      signinBtn.disabled = busy;
      signinBtn.textContent = busy ? 'Signing in…' : 'Sign in to Cloud';
    }
    const signoutBtn = root.querySelector('[data-signout-btn]');
    if (signoutBtn) {
      signoutBtn.disabled = busy;
      signoutBtn.textContent = busy ? 'Signing out…' : 'Sign out of Cloud';
    }
    const scopeFieldset = root.querySelector('[data-scope-fieldset]');
    if (scopeFieldset) scopeFieldset.disabled = busy;
    for (const inp of root.querySelectorAll('#cloud-auth-user, #cloud-auth-pass')) {
      inp.disabled = busy;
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
    iamOrgSlug = org.slug;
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
    const expRes = root.querySelector('[data-iam-exp-res]');
    if (expRes && !expRes.value) expRes.value = `org:${iamOrgSlug}`;
    const bindRes = root.querySelector('[data-iam-bind-res]');
    if (bindRes && !bindRes.value) bindRes.value = `org:${iamOrgSlug}`;

    for (const pill of root.querySelectorAll('[data-iam-tab]')) {
      pill.classList.toggle('active', pill.dataset.iamTab === iamActiveTab);
    }
    for (const panel of root.querySelectorAll('[data-iam-panel]')) {
      panel.hidden = panel.dataset.iamPanel !== iamActiveTab;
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
      const [mR, rR, bR, dR, tR, saR, spR, oidcR, audR] = await Promise.all([
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/members`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/iam/roles`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/iam/bindings`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/iam/deny`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/tags/keys`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/service-accounts`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/security-policy`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/oidc/providers`),
        cloudApiCall('GET', `/api/cloud/orgs/${orgSlug}/audit?limit=40`),
      ]);
      iamLoadedOrg = orgSlug;
      iamData = {
        epoch: bR.body?.policy_epoch || rR.body?.policy_epoch || 1,
        members: Array.isArray(mR.body?.members) ? mR.body.members : [],
        roles: Array.isArray(rR.body?.roles) ? rR.body.roles : [],
        bindings: Array.isArray(bR.body?.bindings) ? bR.body.bindings : [],
        denies: Array.isArray(dR.body?.policies) ? dR.body.policies : [],
        tagKeys: Array.isArray(tR.body?.keys) ? tR.body.keys : [],
        tagValues: Array.isArray(tR.body?.values) ? tR.body.values : [],
        serviceAccounts: Array.isArray(saR.body?.service_accounts) ? saR.body.service_accounts : [],
        secPolicy: spR.body?.security_policy || { disable_sa_key_creation: false, sso_only: false },
        oidcProviders: Array.isArray(oidcR.body?.providers) ? oidcR.body.providers : [],
        auditEvents: Array.isArray(audR.body?.events) ? audR.body.events : [],
      };
      renderIamData();
    } catch (err) {
      showToast('error', err?.message || 'Failed loading Cloud IAM data');
    } finally {
      iamLoading = false;
    }
  }

  function renderIamData() {
    const epochBadge = root.querySelector('[data-iam-epoch-badge]');
    if (epochBadge) epochBadge.textContent = `Epoch ${iamData.epoch || 1}`;

    const memList = root.querySelector('[data-iam-members-list]');
    if (memList) {
      memList.replaceChildren();
      if (!iamData.members.length) {
        memList.append(el('div', 'iam-empty', 'No organization members.'));
      } else {
        for (const m of iamData.members) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          main.append(el('strong', null, m.username));
          main.append(el('span', 'iam-row-sub', `uid=${m.uid}`));
          const acts = el('div', 'iam-row-actions');
          acts.append(el('span', 'badge', m.role));
          row.append(main, acts);
          memList.append(row);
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
        opt.textContent = r.id;
        if (r.id === prev) opt.selected = true;
        roleSel.append(opt);
      }
    }

    const bindList = root.querySelector('[data-iam-bindings-list]');
    if (bindList) {
      bindList.replaceChildren();
      if (!iamData.bindings.length) {
        bindList.append(el('div', 'iam-empty', 'No IAM bindings.'));
      } else {
        for (const b of iamData.bindings) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          main.append(el('strong', null, `${b.principal} → ${b.role}`));
          const condTxt = b.condition?.expression ? ` · if ${b.condition.expression}` : '';
          main.append(el('span', 'iam-row-sub', `${b.resource_id}${b.synthetic ? ' (membership)' : ''}${condTxt}`));
          const acts = el('div', 'iam-row-actions');
          if (!b.synthetic) {
            const del = el('button', 'btn-secondary', 'Remove');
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
        denyList.append(el('div', 'iam-empty', 'No Explicit Deny policies.'));
      } else {
        for (const p of iamData.denies) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          main.append(el('strong', null, p.display_name || p.id));
          main.append(el('span', 'iam-row-sub', `${p.resource_id} · ${(p.rules || []).length} rule(s)`));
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
          main.append(el('span', 'iam-row-sub', vals.length ? `Values: ${vals.join(', ')}` : 'No values yet'));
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
          main.append(el('strong', null, `${sa.slug} (${sa.disabled ? 'disabled' : 'active'})`));
          main.append(el('span', 'iam-row-sub', `${sa.email} · posix_uid=${sa.posix_uid}`));
          const acts = el('div', 'iam-row-actions');
          const tokBtn = el('button', 'btn-secondary', 'Mint Token');
          tokBtn.type = 'button';
          tokBtn.dataset.iamSaToken = sa.slug;
          const togBtn = el('button', 'btn-secondary', sa.disabled ? 'Enable' : 'Disable');
          togBtn.type = 'button';
          togBtn.dataset.iamSaToggle = sa.slug;
          togBtn.dataset.iamSaDisabled = String(Boolean(sa.disabled));
          acts.append(tokBtn, togBtn);
          row.append(main, acts);
          saList.append(row);
        }
      }
    }

    const noKeysBtn = root.querySelector('[data-iam-sec-nokeys]');
    if (noKeysBtn) noKeysBtn.setAttribute('aria-checked', String(Boolean(iamData.secPolicy?.disable_sa_key_creation)));
    const ssoBtn = root.querySelector('[data-iam-sec-sso]');
    if (ssoBtn) ssoBtn.setAttribute('aria-checked', String(Boolean(iamData.secPolicy?.sso_only)));

    const oidcList = root.querySelector('[data-iam-oidc-list]');
    if (oidcList) {
      oidcList.replaceChildren();
      if (!iamData.oidcProviders.length) {
        oidcList.append(el('div', 'iam-empty', 'No organization OIDC providers configured.'));
      } else {
        for (const p of iamData.oidcProviders) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          main.append(el('strong', null, `${p.display_name || p.slug} (${p.slug})`));
          main.append(el('span', 'iam-row-sub', `${p.issuer}${p.verified_domain ? ` · domain=${p.verified_domain}` : ''}`));
          row.append(main, el('span', 'badge', p.enabled ? 'enabled' : 'disabled'));
          oidcList.append(row);
        }
      }
    }

    const auditList = root.querySelector('[data-iam-audit-list]');
    if (auditList) {
      auditList.replaceChildren();
      if (!iamData.auditEvents.length) {
        auditList.append(el('div', 'iam-empty', 'No audit events recorded yet.'));
      } else {
        for (const ev of iamData.auditEvents) {
          const row = el('div', 'iam-row');
          const main = el('div', 'iam-row-main');
          main.append(el('strong', null, `#${ev.seq} ${ev.action}`));
          main.append(el('span', 'iam-row-sub', `${ev.actor_principal} → ${ev.resource_id}${ev.detail ? ` · ${ev.detail}` : ''}`));
          row.append(main, el('span', 'badge', ev.decision));
          auditList.append(row);
        }
      }
    }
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
          opt.value = s.slug;
          opt.textContent = `${s.slug} [${s.backing}]`;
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

    const metaChips = root.querySelector('[data-sr-meta-chips]');
    if (metaChips) {
      metaChips.replaceChildren();
      if (sel?.sr) {
        const sr = sel.sr;
        metaChips.append(el('span', 'chip', `engine: ${sr.backing}`));
        metaChips.append(el('span', 'chip', sr.id));
        const mp = sr.id === ctx.default_sysroot_id
          ? '/mnt/cloud'
          : `/mnt/sysroots/${sr.org_slug}/${sr.namespace_slug}/${sr.slug}`;
        metaChips.append(el('span', 'chip', `mount: ${mp}`));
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

    const bootPref = cloud.boot_pref || null;
    const pinnedActive = Boolean(bootPref && bootPref.pin_default);
    const bootBanner = root.querySelector('[data-sr-boot-banner]');
    if (bootBanner) {
      bootBanner.hidden = !pinnedActive;
      if (pinnedActive) {
        bootBanner.textContent = `Pinned Cloud Boot default: ${bootPref.org_slug}/${bootPref.namespace_slug}/${bootPref.sysroot_slug} (${bootPref.backing}${bootPref.read_only ? ', ro' : ''})`;
      }
    }

    const attachBtn = root.querySelector('[data-sr-attach]');
    const pinBtn = root.querySelector('[data-sr-pin-boot]');
    const unpinBtn = root.querySelector('[data-sr-unpin-boot]');
    const toggleCreateBtn = root.querySelector('[data-sr-toggle-create]');
    if (attachBtn) attachBtn.disabled = busy || !sel?.sr;
    if (pinBtn) pinBtn.disabled = busy || !sel?.sr;
    if (unpinBtn) {
      unpinBtn.hidden = !pinnedActive;
      unpinBtn.disabled = busy;
    }
    const canWrite = !membership || membership.role !== 'viewer';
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
      send({ t: 'select_section', section: tab.dataset.section });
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
    if (e.target.closest('[data-signin-btn]')) {
      triggerSignIn();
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
      const slug = (slugInput?.value || '').trim();
      const backing = backingSel?.value || 'cloudfs';
      const image_ref = backing === 'oci' ? (imgInput?.value || '').trim() : null;
      if (!sel || !slug) return;
      pendingSelectSrSlug = slug;
      showCreateForm = false;
      if (slugInput) slugInput.value = '';
      if (imgInput) imgInput.value = '';
      send({
        t: 'create_sysroot',
        org_slug: sel.org.slug,
        namespace_slug: sel.ns.slug,
        slug,
        backing,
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
    if (e.target.closest('[data-sr-pin-boot]') && state?.cloud?.context) {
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
          mode: 'attach',
          read_only: ro,
          pin_default: true,
        },
      });
      return;
    }
    if (e.target.closest('[data-sr-unpin-boot]')) {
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
        triggerSignIn();
      }
    });
    signinForm.addEventListener('submit', e => {
      e.preventDefault();
      triggerSignIn();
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
      iamLoadedOrg = null;
      const expRes = root.querySelector('[data-iam-exp-res]');
      if (expRes) expRes.value = `org:${iamOrgSlug}`;
      const bindRes = root.querySelector('[data-iam-bind-res]');
      if (bindRes) bindRes.value = `org:${iamOrgSlug}`;
      loadIamOrgData(iamOrgSlug);
    }
  });

  root.addEventListener('keydown', e => {
    if (e.key !== 'Enter' || e.isComposing || e.keyCode === 229) return;
    if (!(e.target instanceof HTMLInputElement)) return;
    const inline = e.target.closest('.iam-inline-form, .sysroot-create-form');
    if (!inline) return;
    const btn = inline.querySelector('button.btn-primary, button.btn-secondary');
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
      const resource_id = root.querySelector('[data-iam-exp-res]')?.value?.trim();
      const permission = root.querySelector('[data-iam-exp-perm]')?.value?.trim();
      const principal = root.querySelector('[data-iam-exp-principal]')?.value?.trim() || null;
      if (!resource_id || !permission || !iamOrgSlug) return;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/iam/test`, {
        resource_id, permission, principal,
      });
      const box = root.querySelector('[data-iam-explain-result]');
      if (resp.status === 200 && box) {
        const r = resp.body;
        box.hidden = false;
        box.className = `iam-explain-box ${r.allowed ? 'allow' : 'deny'}`;
        box.textContent = `${r.allowed ? 'ALLOW' : 'DENY'} (${r.effect}) — ${r.reason}`;
      } else {
        showToast('error', resp.body?.error || `HTTP ${resp.status}`);
      }
      return;
    }
    if (e.target.closest('[data-iam-bind-add]')) {
      const resource_id = root.querySelector('[data-iam-bind-res]')?.value?.trim();
      const principal = root.querySelector('[data-iam-bind-principal]')?.value?.trim();
      const role = root.querySelector('[data-iam-bind-role]')?.value;
      const condExpr = root.querySelector('[data-iam-bind-cond]')?.value?.trim();
      if (!resource_id || !principal || !role || !iamOrgSlug) return;
      const condition = condExpr ? { expression: condExpr } : null;
      const resp = await cloudApiCall('POST', `/api/cloud/orgs/${iamOrgSlug}/iam/bindings`, {
        resource_id, principal, role, condition,
      });
      if (resp.status >= 200 && resp.status < 300) {
        showToast('notice', `Bound ${principal} → ${role}`);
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
        showToast('notice', 'Removed IAM binding');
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
