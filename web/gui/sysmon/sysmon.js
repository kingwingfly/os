(() => {
  'use strict';

  const MAX_ASSEMBLED_BYTES = 520 * 1024;
  const MAX_TOTAL_CHUNK_BYTES = 1024 * 1024;
  const SELF_CRITICAL_UNITS = new Set([
    'compositor.service',
    'varlinkd.service',
    'desktop-shell.service',
    'desktop-shell-root.service',
  ]);
  const TABS = ['overview', 'services', 'updates', 'storage', 'api'];

  const root = document.getElementById('sysmon-app');
  if (!root) return;

  const chunks = new Map();
  let totalChunkBytes = 0;

  let state = null;
  let activeTab = 'overview';
  let servicesQuery = '';
  let servicesFilter = 'all';
  let pendingCriticalStopUnit = null;
  let criticalStopTimer = null;
  let toastTimer = null;
  let lastSnapNotice = '';
  let lastSnapError = '';

  let softRebootResult = null; // { ok, result, error }
  let softRebootPending = false;

  let updateCheckResult = null; // { ok, result, error_code, error }
  let updateCheckPending = false;

  const volumeDetails = new Map(); // volume -> { loading, partition, error }
  let openVolume = null;
  const homeDetails = new Map(); // user -> { loading, record, error }
  let openHome = null;

  let selectedApiInterface = null; // null = All 8 Interfaces
  let apiMode = 'methods'; // 'methods' | 'openapi' | 'idl'
  let apiMethodQuery = '';
  let apiSchemaQuery = '';
  let schemaDoc = null; // { interface, format, text, byte_len, path_count, schema_count }
  let schemaLoading = false;
  let requestedSchemaKey = '';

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
    if (text != null) node.textContent = String(text);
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

  function shortHex(hex, head = 16) {
    const s = String(hex || '').trim();
    if (!s) return '—';
    return s.length > head ? `${s.slice(0, head)}…` : s;
  }

  function formatBytes(n) {
    const num = Number(n);
    if (!Number.isFinite(num) || num < 0) return '—';
    if (num < 1024) return `${num} B`;
    const units = ['KiB', 'MiB', 'GiB', 'TiB'];
    let v = num / 1024;
    let idx = 0;
    while (v >= 1024 && idx < units.length - 1) {
      v /= 1024;
      idx += 1;
    }
    return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[idx]}`;
  }

  function formatEpoch(val) {
    if (val == null || val === '') return '—';
    if (typeof val === 'string' && !/^\d+$/.test(val)) return val;
    const n = Number(val);
    if (!Number.isFinite(n) || n <= 0) return '—';
    const ms = n > 1e12 ? n : n * 1000;
    try { return new Date(ms).toLocaleString(); } catch { return String(val); }
  }

  function formatUpdatedLabel(epochMs) {
    const n = Number(epochMs);
    if (!Number.isFinite(n) || n <= 0) return 'Updated just now';
    const diffSec = Math.floor((Date.now() - n) / 1000);
    if (diffSec < 10) return 'Updated just now';
    try {
      return `Updated ${new Date(n).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}`;
    } catch {
      return 'Updated';
    }
  }

  function showToast(level, message) {
    const toast = root.querySelector('[data-toast]');
    const textEl = root.querySelector('[data-toast-text]');
    if (!toast || !textEl) return;
    const msg = String(message || '').trim();
    if (!msg) {
      toast.hidden = true;
      return;
    }
    const normLevel = level === 'error' || level === 'success' ? level : 'info';
    toast.dataset.toastLevel = normLevel;
    textEl.setAttribute('role', normLevel === 'error' ? 'alert' : 'status');
    textEl.textContent = msg;
    toast.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    if (normLevel !== 'error') {
      toastTimer = setTimeout(() => {
        toast.hidden = true;
        toastTimer = null;
      }, 4500);
    }
  }

  function clearPendingCriticalStop() {
    pendingCriticalStopUnit = null;
    if (criticalStopTimer) {
      clearTimeout(criticalStopTimer);
      criticalStopTimer = null;
    }
  }

  function selectTab(tab, notifyHost = true) {
    if (!TABS.includes(tab)) return;
    activeTab = tab;
    root.dataset.activeTab = tab;
    renderChromeTabs();
    if (notifyHost) send({ t: 'select_tab', tab });
    if (tab === 'api' && apiMode !== 'methods') {
      ensureSchemaLoaded(selectedApiInterface, apiMode);
    }
  }

  function renderChromeTabs() {
    for (const btn of root.querySelectorAll('.sysmon-nav [role="tab"]')) {
      const selected = btn.dataset.tab === activeTab;
      btn.setAttribute('aria-selected', String(selected));
      btn.tabIndex = selected ? 0 : -1;
    }
    for (const pane of root.querySelectorAll('.sysmon-main > [role="tabpanel"][data-view]')) {
      pane.hidden = pane.dataset.view !== activeTab;
    }
  }

  function renderMetaRows(dl, rows) {
    dl.replaceChildren();
    for (const row of rows) {
      const wrap = el('div', 'meta-item');
      wrap.append(el('dt', null, row.label));
      const dd = el('dd');
      if (row.node) {
        dd.append(row.node);
      } else {
        dd.textContent = row.value ?? '—';
      }
      if (row.tooltip) {
        dd.tabIndex = 0;
        setTooltip(dd, row.tooltip);
      }
      if (row.copyText) {
        const copyBtn = el('button', 'btn-mini', 'Copy');
        copyBtn.type = 'button';
        if (row.copyAttr) copyBtn.setAttribute(row.copyAttr, '');
        copyBtn.dataset.copyValue = row.copyText;
        copyBtn.dataset.copyLabel = row.copyLabel || `Copied ${row.label}`;
        dd.append(copyBtn);
      }
      wrap.append(dd);
      dl.append(wrap);
    }
  }

  function renderSidebar() {
    const callerPill = root.querySelector('[data-caller-pill]');
    const callerLabel = root.querySelector('[data-caller-label]');
    const callerTip = root.querySelector('[data-caller-tip]');
    const varlinkPill = root.querySelector('[data-varlink-pill]');
    const navBadge = root.querySelector('[data-services-nav-badge]');

    const isRoot = Boolean(state.is_root);
    const uid = state.caller_uid ?? 0;
    const user = state.caller_user || (isRoot ? 'root' : `uid ${uid}`);

    if (callerPill && callerLabel) {
      callerPill.classList.toggle('is-root', isRoot);
      callerLabel.textContent = isRoot
        ? `${user} · Full control`
        : `${user} (uid ${uid}) · Read-only`;
      if (callerTip) callerTip.hidden = isRoot;
    }

    const online = Number(state.varlink_online ?? 0);
    const total = Number(state.varlink_total ?? 8);
    if (varlinkPill) {
      varlinkPill.textContent = `Varlink · ${online}/${total} online`;
      varlinkPill.classList.toggle('is-online', online === total && total > 0);
      varlinkPill.classList.toggle('is-warn', online < total);
    }

    const failed = Number(state.services?.failed_count ?? 0);
    const totalUnits = Number(state.services?.total_count ?? 0);
    if (navBadge) {
      if (failed > 0) {
        navBadge.hidden = false;
        navBadge.textContent = `${failed} failed`;
        navBadge.className = 'badge badge-danger nav-badge';
      } else if (totalUnits > 0) {
        navBadge.hidden = false;
        navBadge.textContent = String(totalUnits);
        navBadge.className = 'badge nav-badge';
      } else {
        navBadge.hidden = true;
      }
    }

    const updatedText = formatUpdatedLabel(state.updated_epoch_ms);
    for (const node of root.querySelectorAll('[data-updated-at]')) {
      node.textContent = updatedText;
    }
  }

  function formatBootStatusLabel(status) {
    const s = String(status || '').toLowerCase();
    if (s === 'good') return { label: 'Verified', cls: 'is-ok' };
    if (s === 'unblessed') return { label: 'Unblessed', cls: 'is-warn' };
    if (s === 'indeterminate') return { label: 'Indeterminate', cls: 'is-warn' };
    if (s === 'bad') return { label: 'Bad', cls: 'is-danger' };
    return { label: status ? String(status) : 'Unavailable', cls: '' };
  }

  function renderOverview() {
    const ov = state.overview || {};
    const health = ov.health === 'healthy' || ov.health === 'attention' ? ov.health : 'degraded';
    const healthLabel = health === 'healthy' ? 'Healthy' : health === 'attention' ? 'Attention' : 'Degraded';

    const banner = root.querySelector('[data-health-banner]');
    const pill = root.querySelector('[data-health-pill]');
    const summary = root.querySelector('[data-health-summary]');
    if (banner) banner.dataset.health = health;
    if (pill) {
      pill.dataset.health = health;
      pill.textContent = healthLabel;
    }
    if (summary) {
      summary.textContent = ov.health_summary || (
        health === 'healthy'
          ? 'All control-plane sockets and system services are operating normally.'
          : 'Review subsystem status below.'
      );
    }

    const errBox = root.querySelector('[data-overview-errors]');
    if (errBox) {
      const errs = [
        ['Manager', ov.manager_error],
        ['Boot', ov.boot_error],
        ['Security', ov.security_error],
        ['Credentials / TPM2', ov.tpm2_error],
      ].filter(([, e]) => e && (e.message || e.code));
      errBox.replaceChildren();
      errBox.hidden = errs.length === 0;
      for (const [label, err] of errs) {
        const msg = err.code ? `${label}: ${err.message || err.code} (${err.code})` : `${label}: ${err.message}`;
        errBox.append(el('div', 'error-item', msg));
      }
    }

    // KPI 1: Services
    const mgr = ov.manager;
    const svcVal = root.querySelector('[data-kpi-services-val]');
    const svcSub = root.querySelector('[data-kpi-services-sub]');
    if (svcVal && svcSub) {
      const active = mgr?.active_units ?? state.services?.active_count;
      const total = mgr?.unit_count ?? state.services?.total_count;
      const failed = mgr?.failed_units ?? state.services?.failed_count ?? 0;
      svcVal.textContent = (active != null && total != null) ? `${active} / ${total}` : '—';
      svcVal.className = `kpi-val${failed > 0 ? ' is-danger' : ' is-ok'}`;
      svcSub.textContent = failed > 0 ? `${failed} failed · Open Services` : 'No failed units · Open Services';
    }

    // KPI 2: Boot Status
    const boot = ov.boot;
    const bootVal = root.querySelector('[data-kpi-boot-val]');
    const bootSub = root.querySelector('[data-kpi-boot-sub]');
    if (bootVal && bootSub) {
      const st = formatBootStatusLabel(boot?.active_status);
      bootVal.textContent = st.label;
      bootVal.className = `kpi-val ${st.cls}`.trim();
      bootSub.textContent = boot?.active_attempt_id != null
        ? `Attempt #${boot.active_attempt_id}`
        : 'Boot status unavailable';
    }

    // KPI 3: Trust Epoch
    const sec = ov.security;
    const epochVal = root.querySelector('[data-kpi-epoch-val]');
    const epochSub = root.querySelector('[data-kpi-epoch-sub]');
    if (epochVal && epochSub) {
      epochVal.textContent = sec?.trust_epoch != null ? `Epoch ${sec.trust_epoch}` : '—';
      epochSub.textContent = sec?.min_release_seq != null
        ? `Min release #${sec.min_release_seq}`
        : 'Security floor unavailable';
    }

    // KPI 4: Hardware Trust (honest Software Vault vs TPM 2.0)
    const tpm = ov.tpm2;
    const hwVal = root.querySelector('[data-kpi-hardware-val]');
    const hwSub = root.querySelector('[data-kpi-hardware-sub]');
    const hwTip = root.querySelector('[data-hardware-tip]');
    if (hwVal && hwSub) {
      const hasTpm = Boolean(tpm?.has_tpm2);
      hwVal.dataset.hasTpm2 = String(hasTpm);
      if (tpm == null) {
        hwVal.textContent = 'Unavailable';
        hwVal.className = 'kpi-val is-warn';
        hwSub.textContent = 'Attestation check offline';
      } else if (hasTpm) {
        hwVal.textContent = 'TPM 2.0 Active';
        hwVal.className = 'kpi-val is-ok';
        const bank = tpm.active_bank || 'sha256';
        const pcrs = Array.isArray(tpm.pre_unlock_pcrs) && tpm.pre_unlock_pcrs.length
          ? `PCRs ${tpm.pre_unlock_pcrs.join(', ')}`
          : 'Hardware PCR sealing';
        hwSub.textContent = `${bank} · ${pcrs}`;
        if (hwTip) {
          setTooltip(hwTip, `Hardware TPM 2.0 (${tpm.backend || '/dev/tpmrm0'}) active with ${bank} PCR bank.`);
        }
      } else {
        hwVal.textContent = 'Software Vault';
        hwVal.className = 'kpi-val is-warn';
        hwSub.textContent = 'No hardware TPM';
        if (hwTip) {
          setTooltip(
            hwTip,
            'Browser sessions use SoftwareVault without hardware PCR attestation. Hardware TPM2 sealing and PCR-bound LUKS2 unlock require native Linux with /dev/tpmrm0.',
          );
        }
      }
    }

    // Boot & Active Slot Card
    const bootBadge = root.querySelector('[data-boot-slot-badge]');
    if (bootBadge) {
      bootBadge.textContent = boot?.active_entry_id || 'No active slot';
      bootBadge.className = `badge ${boot?.active_status === 'good' ? 'badge-ok' : boot?.active_status === 'bad' ? 'badge-danger' : 'badge-warn'}`;
    }
    const bootMeta = root.querySelector('[data-boot-meta]');
    if (bootMeta) {
      renderMetaRows(bootMeta, [
        { label: 'Active Slot', value: boot?.active_entry_id || '—' },
        { label: 'Attempt', value: boot?.active_attempt_id != null ? `#${boot.active_attempt_id} (${boot.active_status || 'unknown'})` : '—' },
        { label: 'Soft Reboots', value: String(boot?.soft_reboot_count ?? mgr?.soft_reboot_count ?? 0) },
        { label: 'Factory Reset', value: boot?.factory_reset_pending ? 'Pending' : 'No' },
      ]);
    }

    const srBtn = root.querySelector('[data-soft-reboot-check]');
    if (srBtn) {
      srBtn.setAttribute('aria-busy', String(softRebootPending));
      srBtn.textContent = softRebootPending ? 'Checking…' : 'Check Soft-Reboot Eligibility';
    }
    renderSoftRebootCallout();

    // Security Floor & Attestation Card
    const secMeta = root.querySelector('[data-security-meta]');
    if (secMeta) {
      const anchor = sec?.committed_trust_sha384 || '';
      const revoked = Array.isArray(sec?.revoked_key_ids) ? sec.revoked_key_ids : [];
      const backend = tpm?.backend || (tpm?.has_tpm2 ? 'tpm2' : 'software-vault');
      const bankDetail = tpm?.active_bank ? `${backend} (${tpm.active_bank})` : backend;
      const rows = [
        {
          label: 'Committed Trust Anchor',
          value: anchor ? shortHex(anchor, 16) : '—',
          tooltip: anchor || undefined,
          copyText: anchor || undefined,
          copyAttr: 'data-copy-trust-anchor',
          copyLabel: 'Copied committed trust anchor SHA-384',
        },
        {
          label: 'Revoked Publisher Keys',
          value: revoked.length === 0 ? 'None' : `${revoked.length} revoked (${revoked.slice(0, 3).join(', ')})`,
          tooltip: revoked.length > 0 ? revoked.join(', ') : undefined,
        },
        {
          label: 'Attestation Backend',
          value: bankDetail,
          tooltip: tpm?.diagnostic || undefined,
        },
        {
          label: 'Floor Updated',
          value: formatEpoch(sec?.updated_at),
        },
      ];
      if (tpm?.diagnostic) {
        rows.push({ label: 'Attestation Note', value: tpm.diagnostic });
      }
      renderMetaRows(secMeta, rows);
    }

    renderCgroupsOverview(ov.cgroups);
  }

  function formatCpuMs(usec) {
    const ms = Number(usec || 0) / 1000;
    if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
    return `${ms.toFixed(1)} ms`;
  }

  function renderCgroupsOverview(cg) {
    const countBadge = root.querySelector('[data-cgroups-count]');
    const summaryDl = root.querySelector('[data-cgroups-summary]');
    const list = root.querySelector('[data-cgroups-list]');
    if (!summaryDl || !list) return;
    if (!cg || !cg.available) {
      if (countBadge) countBadge.textContent = 'Unavailable';
      renderMetaRows(summaryDl, [{ label: 'Status', value: '/sys/fs/cgroup not mounted' }]);
      list.replaceChildren();
      return;
    }
    const total = Number(cg.total_groups ?? 0);
    const frozen = Number(cg.frozen_groups ?? 0);
    if (countBadge) {
      countBadge.textContent = frozen > 0 ? `${total} groups · ${frozen} frozen` : `${total} groups`;
      countBadge.className = frozen > 0 ? 'badge badge-warn' : 'badge';
    }
    const memStr = cg.root_memory_max != null
      ? `${formatBytes(cg.root_memory_current)} / ${formatBytes(cg.root_memory_max)}`
      : formatBytes(cg.root_memory_current);
    const pidsStr = cg.root_pids_max != null
      ? `${cg.root_pids_current} / ${cg.root_pids_max}`
      : String(cg.root_pids_current ?? 0);
    renderMetaRows(summaryDl, [
      { label: 'Root Memory', value: memStr },
      { label: 'Root PIDs', value: pidsStr },
      { label: 'Root CPU Usage', value: formatCpuMs(cg.root_cpu_usage_usec) },
      { label: 'Root I/O (R / W)', value: `${formatBytes(cg.root_io_rbytes)} / ${formatBytes(cg.root_io_wbytes)}` },
    ]);
    list.replaceChildren();
    const nodes = Array.isArray(cg.nodes) ? cg.nodes : [];
    for (const node of nodes) {
      const row = el('div', 'item-row');
      row.dataset.cgroupPath = node.path || '/';
      const left = el('div', 'item-main');
      const head = el('div', 'item-title');
      head.append(el('code', null, node.path || '/'));
      if (node.frozen) head.append(el('span', 'badge badge-warn', 'Frozen'));
      if (node.memory_oom_kills > 0) head.append(el('span', 'badge badge-danger', `OOM×${node.memory_oom_kills}`));
      if (node.cpu_nr_throttled > 0) head.append(el('span', 'badge badge-warn', `Throttled×${node.cpu_nr_throttled}`));
      left.append(head);
      const memPart = node.memory_max != null
        ? `Mem ${formatBytes(node.memory_current)}/${formatBytes(node.memory_max)} (peak ${formatBytes(node.memory_peak)})`
        : `Mem ${formatBytes(node.memory_current)} (peak ${formatBytes(node.memory_peak)})`;
      const pidsPart = node.pids_max != null
        ? `PIDs ${node.pids_current}/${node.pids_max}`
        : `PIDs ${node.pids_current}`;
      const cpuPart = `CPU ${formatCpuMs(node.cpu_usage_usec)} (w=${node.cpu_weight}, max=${node.cpu_max})`;
      const ioPart = `I/O R:${formatBytes(node.io_rbytes)} W:${formatBytes(node.io_wbytes)}`;
      left.append(el('div', 'item-sub', `${memPart} · ${pidsPart} · ${cpuPart} · ${ioPart}`));
      row.append(left);
      list.append(row);
    }
  }

  function renderSoftRebootCallout() {
    const box = root.querySelector('[data-soft-reboot-result]');
    if (!box) return;
    const effective = softRebootResult || (
      state?.overview?.last_soft_reboot_check
        ? { ok: true, result: state.overview.last_soft_reboot_check, error: null }
        : null
    );
    if (!effective) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.replaceChildren();
    if (!effective.ok || !effective.result) {
      box.className = 'callout is-danger';
      box.append(el('strong', null, 'Soft-Reboot Check Failed'));
      box.append(el('div', null, effective.error || 'Could not query io.systemd.Boot.SoftRebootCheck.'));
      return;
    }
    const r = effective.result;
    const eligible = Boolean(r.eligible);
    box.className = `callout ${eligible ? 'is-ok' : 'is-warn'}`;
    const head = el('div', 'callout-head');
    const badge = el('span', `badge ${eligible ? 'badge-ok' : 'badge-warn'}`, eligible ? 'Eligible' : 'Not eligible');
    badge.dataset.softRebootBadge = '';
    badge.dataset.eligible = String(eligible);
    head.append(badge);
    head.append(el('span', null, r.candidate_entry ? `Candidate: ${r.candidate_entry}` : 'Candidate: None staged'));
    box.append(head);

    const chips = el('div', 'chip-row');
    chips.append(el('span', `badge ${r.kernel_digest_matches ? 'badge-ok' : 'badge-warn'}`, `Kernel digest: ${r.kernel_digest_matches ? 'Match' : 'Mismatch'}`));
    chips.append(el('span', `badge ${r.initrd_digest_matches ? 'badge-ok' : 'badge-warn'}`, `Initrd digest: ${r.initrd_digest_matches ? 'Match' : 'Mismatch'}`));
    box.append(chips);

    if (r.reason) {
      box.append(el('div', 'item-sub', r.reason));
    }
  }

  function statePillClass(unitState) {
    const s = String(unitState || '').toLowerCase();
    if (s === 'active' || s === 'running' || s === 'mounted') return 'badge badge-ok';
    if (s === 'failed') return 'badge badge-danger';
    if (s === 'activating' || s === 'restarting' || s === 'deactivating' || s === 'reloading') return 'badge badge-warn';
    return 'badge';
  }

  function renderServices() {
    const svc = state.services || {};
    const units = Array.isArray(svc.units) ? svc.units : [];
    const isRoot = Boolean(state.is_root);

    const roBanner = root.querySelector('[data-readonly-banner]');
    const roText = root.querySelector('[data-readonly-text]');
    if (roBanner) {
      roBanner.hidden = isRoot;
      if (!isRoot && roText) {
        const user = state.caller_user || `uid ${state.caller_uid ?? ''}`;
        roText.textContent = `Viewing as ${user} (uid ${state.caller_uid ?? '?'}) · Read-only. Service actions require administrator privileges.`;
      }
    }

    const errBanner = root.querySelector('[data-services-error]');
    if (errBanner) {
      const msg = svc.error?.message || svc.error?.code || '';
      errBanner.hidden = !msg;
      errBanner.textContent = msg ? `Service manager error: ${msg}` : '';
    }

    // Update filter pill counts
    const counts = {
      all: svc.total_count ?? units.length,
      active: svc.active_count ?? units.filter(u => u.state === 'active').length,
      inactive: svc.inactive_count ?? units.filter(u => u.state === 'inactive').length,
      failed: svc.failed_count ?? units.filter(u => u.state === 'failed').length,
    };
    for (const pill of root.querySelectorAll('[data-services-filter]')) {
      const f = pill.dataset.servicesFilter;
      const active = f === servicesFilter;
      pill.classList.toggle('active', active);
      pill.setAttribute('aria-pressed', String(active));
      if (f === 'all') pill.textContent = `All (${counts.all})`;
      else if (f === 'active') pill.textContent = `Active (${counts.active})`;
      else if (f === 'inactive') pill.textContent = `Inactive (${counts.inactive})`;
      else if (f === 'failed') pill.textContent = `Failed (${counts.failed})`;
    }

    const q = servicesQuery.trim().toLowerCase();
    const filtered = units.filter(u => {
      if (servicesFilter === 'active' && u.state !== 'active') return false;
      if (servicesFilter === 'inactive' && u.state !== 'inactive') return false;
      if (servicesFilter === 'failed' && u.state !== 'failed') return false;
      if (servicesFilter === 'service' && u.kind !== 'service') return false;
      if (servicesFilter === 'target' && u.kind !== 'target') return false;
      if (q) {
        const hay = `${u.name || ''} ${u.state || ''} ${u.kind || ''} ${u.status_text || ''} ${u.last_error || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    const list = root.querySelector('[data-services-list]');
    if (!list) return;
    list.replaceChildren();
    if (filtered.length === 0) {
      list.append(el('div', 'empty-state', units.length === 0 ? 'No units reported by service manager.' : 'No units match the current filter.'));
      return;
    }

    const busyUnit = state.busy_unit || null;
    const actions = [
      ['start', 'Start'],
      ['stop', 'Stop'],
      ['restart', 'Restart'],
      ['reload', 'Reload'],
    ];
    const nonRootTooltip = 'Administrator access required (uid 0) to start, stop, restart, or reload system services.';

    for (const unit of filtered) {
      const row = el('div', 'unit-row');
      row.dataset.unitRow = unit.name || '';
      row.dataset.unitState = unit.state || '';
      row.dataset.unitKind = unit.kind || '';
      const isRowBusy = busyUnit === unit.name;
      if (isRowBusy) row.setAttribute('aria-busy', 'true');

      const main = el('div', 'unit-main');
      const title = el('div', 'unit-title');
      const nameSpan = el('span', 'unit-name', unit.name || 'unknown');
      nameSpan.dataset.unitName = unit.name || '';
      title.append(nameSpan);
      if (unit.kind) title.append(el('span', 'chip', unit.kind));
      if (unit.enabled) {
        const dot = el('span', 'enabled-dot');
        setTooltip(dot, 'Enabled at boot');
        title.append(dot);
      }
      main.append(title);

      if (unit.status_text) {
        main.append(el('div', 'unit-sub', unit.status_text));
      }
      if (unit.resources) {
        const r = unit.resources;
        const memTxt = r.memory_max != null
          ? `${formatBytes(r.memory_current)}/${formatBytes(r.memory_max)}`
          : formatBytes(r.memory_current);
        const pidTxt = r.pids_max != null ? `${r.pids_current}/${r.pids_max}` : String(r.pids_current ?? 0);
        const chips = el('div', 'chip-row');
        chips.dataset.unitResources = '';
        chips.append(el('span', 'chip', `MEM ${memTxt}`));
        chips.append(el('span', 'chip', `CPU ${formatCpuMs(r.cpu_usage_usec)}`));
        chips.append(el('span', 'chip', `PIDs ${pidTxt}`));
        if (r.frozen) chips.append(el('span', 'badge badge-warn', 'Frozen'));
        if (unit.cgroup) chips.append(el('code', 'chip', unit.cgroup));
        main.append(chips);
      }
      if (unit.last_error) {
        main.append(el('div', 'unit-err', unit.last_error));
      }

      const meta = el('div', 'unit-meta');
      const pill = el('span', statePillClass(unit.state), unit.state || 'unknown');
      pill.dataset.unitStatePill = '';
      meta.append(pill);
      const pidEl = el('span', 'unit-pid', unit.pid != null ? `PID ${unit.pid}` : '—');
      pidEl.dataset.unitPid = '';
      meta.append(pidEl);

      const actBox = el('div', 'unit-actions');
      const isCriticalStop = Boolean(unit.critical_stop) || SELF_CRITICAL_UNITS.has(unit.name);
      for (const [actKey, actLabel] of actions) {
        const confirming = isRoot && actKey === 'stop' && isCriticalStop && pendingCriticalStopUnit === unit.name;
        const btn = el('button', confirming ? 'btn-mini btn-danger-confirm' : 'btn-mini', confirming ? 'Confirm stop?' : actLabel);
        btn.type = 'button';
        btn.dataset.unitAction = actKey;
        btn.dataset.unitName = unit.name || '';
        if (confirming) btn.dataset.confirmStop = '1';
        if (isRowBusy) btn.setAttribute('aria-busy', 'true');

        if (!isRoot) {
          btn.setAttribute('aria-disabled', 'true');
          btn.classList.add('btn-gated');
          setTooltip(btn, nonRootTooltip);
        } else if (actKey === 'stop' && isCriticalStop) {
          setTooltip(btn, confirming
            ? `Click again to confirm stopping critical service ${unit.name}.`
            : `${unit.name} is critical to the live session (requires 2-click confirm).`);
        }
        actBox.append(btn);
      }

      row.append(main, meta, actBox);
      list.append(row);
    }
  }

  function renderExtCard(ext, statusSel, metaSel, listSel, emptyMsg) {
    const statusEl = root.querySelector(statusSel);
    const metaEl = root.querySelector(metaSel);
    const listEl = root.querySelector(listSel);
    if (!statusEl || !metaEl || !listEl) return;

    const merged = Boolean(ext?.merged);
    statusEl.textContent = merged ? 'Merged' : 'Base image only';
    statusEl.className = `badge ${merged ? 'badge-ok' : ''}`.trim();

    metaEl.replaceChildren();
    const hierarchies = Array.isArray(ext?.hierarchies) ? ext.hierarchies : [];
    for (const h of hierarchies) {
      metaEl.append(el('span', 'chip chip-mono', h));
    }
    const pcr14 = el(
      'span',
      `badge ${ext?.pcr14_extended ? 'badge-ok' : ''}`.trim(),
      ext?.pcr14_extended ? 'PCR 14 · Measured' : 'PCR 14 · Not measured',
    );
    pcr14.tabIndex = 0;
    setTooltip(pcr14, 'TPM2 PCR 14 records active system/configuration extension layers during merge.');
    metaEl.append(pcr14);

    listEl.replaceChildren();
    if (ext?.error?.message) {
      listEl.append(el('div', 'error-item', ext.error.message));
      return;
    }
    const entries = Array.isArray(ext?.entries) ? ext.entries : [];
    if (entries.length === 0) {
      listEl.append(el('div', 'empty-state', emptyMsg));
      return;
    }
    for (const entry of entries) {
      const row = el('div', 'item-row');
      const main = el('div', 'item-main');
      const title = el('div', 'item-title');
      title.append(el('strong', null, entry.name || 'unnamed'));
      if (entry.version) title.append(el('span', 'chip', entry.version));
      if (entry.active) title.append(el('span', 'badge badge-ok', 'Active'));
      if (entry.verified) {
        title.append(makePqcBadge(
          'Verified',
          'Verified against dual post-quantum publisher signatures (ML-DSA-87 + SLH-DSA-SHA2-256s).',
        ));
      }
      main.append(title);

      const subParts = [];
      if (Array.isArray(entry.scopes) && entry.scopes.length) subParts.push(`Scopes: ${entry.scopes.join(', ')}`);
      if (entry.architecture) subParts.push(entry.architecture);
      if (entry.path) subParts.push(entry.path);
      if (subParts.length) main.append(el('div', 'item-sub', subParts.join(' · ')));

      row.append(main);
      if (entry.sha384) {
        const digestChip = el('span', 'chip chip-mono', shortHex(entry.sha384, 14));
        digestChip.tabIndex = 0;
        setTooltip(digestChip, `SHA-384: ${entry.sha384}`);
        row.append(digestChip);
      }
      listEl.append(row);
    }
  }

  function renderUpdates() {
    const ext = state.extensions || {};
    renderExtCard(
      ext.sysext,
      '[data-sysext-status]',
      '[data-sysext-meta]',
      '[data-sysext-list]',
      'No system extensions installed in /var/lib/extensions.',
    );
    renderExtCard(
      ext.confext,
      '[data-confext-status]',
      '[data-confext-meta]',
      '[data-confext-list]',
      'No configuration extensions installed in /var/lib/confexts.',
    );

    const su = ext.sysupdate || {};
    const freshEl = root.querySelector('[data-sysupdate-freshness]');
    if (freshEl) {
      const label = su.status_label || (
        su.metadata_expired
          ? 'Metadata expired'
          : su.offline
            ? 'Offline · No cached feed'
            : su.cache_fresh === true
              ? 'Feed fresh'
              : 'Offline · No cached feed'
      );
      freshEl.textContent = label;
      freshEl.className = `badge ${su.cache_fresh === true && !su.metadata_expired ? 'badge-ok' : su.metadata_expired ? 'badge-danger' : 'badge-warn'}`;
    }

    const chkBtn = root.querySelector('[data-check-updates]');
    if (chkBtn) {
      chkBtn.setAttribute('aria-busy', String(updateCheckPending));
      chkBtn.textContent = updateCheckPending ? 'Checking…' : 'Check for Updates';
    }

    renderUpdateCheckCallout();

    const compList = root.querySelector('[data-sysupdate-components]');
    if (compList) {
      compList.replaceChildren();
      const comps = Array.isArray(su.components) ? su.components : [];
      if (su.error?.message && comps.length === 0) {
        compList.append(el('div', 'empty-state', su.error.message));
      } else if (comps.length === 0) {
        compList.append(el('div', 'empty-state', 'No managed update components reported.'));
      } else {
        for (const c of comps) {
          const row = el('div', 'item-row');
          const main = el('div', 'item-main');
          const title = el('div', 'item-title');
          title.append(el('strong', null, c.name || 'component'));
          if (c.active) title.append(el('span', 'badge badge-ok', 'Active'));
          if (c.verified) {
            title.append(makePqcBadge('Verified', 'Verified dual post-quantum update manifest signature.'));
          }
          main.append(title);
          const sub = [
            `Installed: ${c.installed_version || '—'}`,
            `Available: ${c.available_version || '—'}`,
            c.release_seq != null ? `Release #${c.release_seq}` : null,
          ].filter(Boolean).join(' · ');
          main.append(el('div', 'item-sub', sub));
          row.append(main);
          compList.append(row);
        }
      }
    }

    // A/B Boot Slots from overview.boot.entries
    const boot = state.overview?.boot;
    const entries = Array.isArray(boot?.entries) ? boot.entries : [];
    const countEl = root.querySelector('[data-boot-slots-count]');
    if (countEl) countEl.textContent = `${entries.length} ${entries.length === 1 ? 'slot' : 'slots'}`;
    const slotsList = root.querySelector('[data-boot-slots-list]');
    if (slotsList) {
      slotsList.replaceChildren();
      if (entries.length === 0) {
        slotsList.append(el('div', 'empty-state', 'No tracked A/B boot slots reported.'));
      } else {
        for (const entry of entries) {
          const row = el('div', 'item-row');
          row.dataset.bootSlot = entry.entry_id || '';
          const main = el('div', 'item-main');
          const title = el('div', 'item-title');
          title.append(el('code', null, entry.entry_id || 'unknown'));
          if (boot?.active_entry_id && entry.entry_id === boot.active_entry_id) {
            title.append(el('span', 'badge badge-ok', 'Active'));
          }
          const st = formatBootStatusLabel(entry.status);
          const stCls = st.cls === 'is-ok' ? 'badge-ok' : st.cls === 'is-danger' ? 'badge-danger' : 'badge-warn';
          title.append(el('span', `badge ${stCls}`, entry.status || st.label));
          main.append(title);
          main.append(el(
            'div',
            'item-sub',
            `Tries left: ${entry.tries_left ?? '—'} · Attempts completed: ${entry.tries_done ?? '—'}`,
          ));
          row.append(main);
          slotsList.append(row);
        }
      }
    }
  }

  function renderUpdateCheckCallout() {
    const box = root.querySelector('[data-update-check-result]');
    if (!box) return;
    const effective = updateCheckResult || (
      state?.extensions?.sysupdate?.last_check
        ? { ok: true, result: state.extensions.sysupdate.last_check, error_code: null, error: null }
        : null
    );
    if (!effective) {
      box.hidden = true;
      return;
    }
    box.hidden = false;
    box.replaceChildren();
    if (!effective.ok) {
      const expired = effective.error_code === 'io.systemd.SysUpdate.MetadataExpired';
      box.className = `callout ${expired ? 'is-danger' : 'is-warn'}`;
      const head = el('div', 'callout-head');
      head.append(el('span', `badge ${expired ? 'badge-danger' : 'badge-warn'}`, expired ? 'Metadata expired' : 'Offline / Unavailable'));
      if (effective.error_code) head.append(el('code', null, effective.error_code));
      box.append(head);
      box.append(el('div', null, effective.error || 'No fresh signed update feed is currently cached.'));
      return;
    }
    const r = effective.result || {};
    const hasUpdate = Boolean(r.update_available);
    box.className = `callout ${hasUpdate ? 'is-warn' : 'is-ok'}`;
    const head = el('div', 'callout-head');
    head.append(el(
      'span',
      `badge ${hasUpdate ? 'badge-warn' : 'badge-ok'}`,
      hasUpdate ? 'Update available' : 'Up to date',
    ));
    if (hasUpdate && r.target_version) {
      const seqLabel = r.target_release_seq != null ? ` (seq #${r.target_release_seq})` : '';
      head.append(el('strong', null, `${r.target_version}${seqLabel}`));
    } else if (r.current_version) {
      head.append(el('span', null, `Current version: ${r.current_version}`));
    }
    box.append(head);
    const metaParts = [];
    if (r.source) metaParts.push(`Source: ${r.source}`);
    if (r.metadata_expires_at) metaParts.push(`Metadata expires: ${formatEpoch(r.metadata_expires_at)}`);
    if (metaParts.length) box.append(el('div', 'item-sub', metaParts.join(' · ')));
  }

  function formatEncryptBadge(encrypt) {
    const e = String(encrypt || 'off').toLowerCase();
    if (e === 'off' || e === 'none' || !e) return { label: 'Unencrypted', cls: 'badge', tip: 'Volume is not LUKS2 encrypted.' };
    if (e === 'key_file' || e === 'key-file') return { label: 'Key file', cls: 'badge badge-blue', tip: 'LUKS2 encrypted with local key file.' };
    if (e === 'pqc') return { label: 'PQC', cls: 'pqc-badge', tip: 'LUKS2 encrypted with post-quantum ML-KEM-1024 key protection.' };
    if (e === 'tpm2') return { label: 'TPM2', cls: 'badge badge-ok', tip: 'LUKS2 sealed to TPM 2.0 PCR policy.' };
    if (e.includes('tpm2') && e.includes('pqc')) return { label: 'TPM2 + PQC', cls: 'pqc-badge', tip: 'LUKS2 hybrid TPM 2.0 + post-quantum ML-KEM-1024 sealing.' };
    return { label: String(encrypt), cls: 'badge badge-blue', tip: `Encryption mode: ${encrypt}` };
  }

  function renderStorage() {
    const st = state.storage || {};
    const vols = Array.isArray(st.volumes) ? st.volumes : [];
    const homes = Array.isArray(st.homes) ? st.homes : [];
    const isRoot = Boolean(state.is_root);

    const repartCount = root.querySelector('[data-repart-count]');
    if (repartCount) repartCount.textContent = `${vols.length} ${vols.length === 1 ? 'volume' : 'volumes'}`;
    const repartErr = root.querySelector('[data-repart-error]');
    if (repartErr) {
      const msg = st.repart_error?.message || st.repart_error?.code || '';
      repartErr.hidden = !msg;
      repartErr.textContent = msg ? `Storage inspection error: ${msg}` : '';
    }

    const repartList = root.querySelector('[data-repart-list]');
    if (repartList) {
      repartList.replaceChildren();
      if (vols.length === 0) {
        repartList.append(el('div', 'empty-state', 'No provisioned partitions or volumes reported.'));
      } else {
        for (const v of vols) {
          const block = el('div', 'item-row-block');
          block.dataset.volumeRow = v.volume || '';
          const head = el('div', 'item-row-head');

          const main = el('div', 'item-main');
          const title = el('div', 'item-title');
          title.append(el('strong', null, v.volume || 'volume'));
          if (v.label && v.label !== v.volume) title.append(el('span', 'chip', v.label));
          if (v.partition_type) title.append(el('span', 'badge badge-blue', v.partition_type));
          const enc = formatEncryptBadge(v.encrypt);
          const encEl = el('span', enc.cls, enc.label);
          encEl.tabIndex = 0;
          setTooltip(encEl, enc.tip);
          title.append(encEl);
          if (v.factory_reset) title.append(el('span', 'badge badge-warn', 'Factory-resettable'));
          main.append(title);

          const sub = el('div', 'item-sub');
          const sizeSpan = el('span', null, formatBytes(v.size_bytes));
          if (v.size_bytes != null) {
            sizeSpan.tabIndex = 0;
            setTooltip(sizeSpan, `${Number(v.size_bytes).toLocaleString()} bytes`);
          }
          const mountLabel = v.mounted === true
            ? (v.read_only ? 'Mounted · RO' : 'Mounted · RW')
            : v.mounted === false
              ? 'Unmounted'
              : (v.role || 'State unknown');
          sub.append(sizeSpan, document.createTextNode(` · ${mountLabel}`));
          main.append(sub);

          const actions = el('div', 'item-actions');
          const isOpen = openVolume === v.volume;
          const inspectBtn = el('button', 'btn-mini', isOpen ? 'Hide' : 'Inspect');
          inspectBtn.type = 'button';
          inspectBtn.dataset.inspectVolume = v.volume || '';
          inspectBtn.setAttribute('aria-expanded', String(isOpen));
          actions.append(inspectBtn);

          head.append(main, actions);
          block.append(head);

          if (isOpen) {
            const drawer = el('div', 'detail-drawer');
            drawer.dataset.volumeDetail = v.volume || '';
            const det = volumeDetails.get(v.volume);
            if (!det || det.loading) {
              drawer.append(el('div', 'item-sub', 'Loading volume details…'));
            } else if (det.error) {
              drawer.append(el('div', 'unit-err', det.error));
            } else {
              const p = det.partition || v;
              const typeGuid = p.type_guid || p.typeGuid || v.type_guid || '';
              const partUuid = p.partition_uuid || p.partitionUuid || v.partition_uuid || '';
              const dl = el('dl', 'meta-grid');
              renderMetaRows(dl, [
                {
                  label: 'Type GUID',
                  value: typeGuid || '—',
                  copyText: typeGuid || undefined,
                  copyLabel: `Copied type GUID for ${v.volume}`,
                },
                {
                  label: 'Partition UUID',
                  value: partUuid || '—',
                  copyText: partUuid || undefined,
                  copyLabel: `Copied partition UUID for ${v.volume}`,
                },
                { label: 'Min Size', value: formatBytes(p.min_bytes ?? p.minBytes ?? v.min_bytes) },
                { label: 'Max Size', value: formatBytes(p.max_bytes ?? p.maxBytes ?? v.max_bytes) },
              ]);
              drawer.append(dl);
            }
            block.append(drawer);
          }

          repartList.append(block);
        }
      }
    }

    // Portable Home Directories
    const homesCount = root.querySelector('[data-homes-count]');
    if (homesCount) homesCount.textContent = `${homes.length} ${homes.length === 1 ? 'home' : 'homes'}`;
    const homesErr = root.querySelector('[data-homes-error]');
    if (homesErr) {
      const msg = st.home_error?.message || st.home_error?.code || '';
      homesErr.hidden = !msg;
      homesErr.textContent = msg ? `Home directory error: ${msg}` : '';
    }

    const homesList = root.querySelector('[data-homes-list]');
    if (homesList) {
      homesList.replaceChildren();
      if (homes.length === 0) {
        homesList.append(el('div', 'empty-state', 'No portable homed users provisioned yet. Create one with homectl create.'));
      } else {
        for (const h of homes) {
          const block = el('div', 'item-row-block');
          block.dataset.homeRow = h.user || '';
          const head = el('div', 'item-row-head');

          const main = el('div', 'item-main');
          const title = el('div', 'item-title');
          title.append(el('strong', null, h.user || 'user'));
          title.append(el('span', 'chip chip-mono', `${h.uid ?? '?'}:${h.gid ?? '?'}`));
          const hState = String(h.state || 'inactive').toLowerCase();
          const hCls = hState === 'active' ? 'badge-ok' : (hState === 'absent' || hState === 'dirty') ? 'badge-warn' : '';
          title.append(el('span', `badge ${hCls}`.trim(), h.state || 'unknown'));
          main.append(title);
          main.append(el('div', 'item-sub', `${h.home_directory || `/home/${h.user}`} · ${h.shell || '/bin/sh'}`));

          const actions = el('div', 'item-actions');
          const canInspect = typeof h.can_inspect === 'boolean'
            ? h.can_inspect
            : (isRoot || h.uid === state.caller_uid);
          const isOpen = openHome === h.user;
          const btn = el('button', 'btn-mini', isOpen ? 'Hide' : 'Inspect');
          btn.type = 'button';
          btn.dataset.inspectHome = h.user || '';
          btn.setAttribute('aria-expanded', String(isOpen));
          if (!canInspect) {
            btn.setAttribute('aria-disabled', 'true');
            btn.classList.add('btn-gated');
            setTooltip(btn, `Only root or this user (uid ${h.uid ?? '?'}) can inspect full portable home metadata.`);
          }
          actions.append(btn);

          head.append(main, actions);
          block.append(head);

          if (isOpen && canInspect) {
            const drawer = el('div', 'detail-drawer');
            drawer.dataset.homeDetail = h.user || '';
            const det = homeDetails.get(h.user);
            if (!det || det.loading) {
              drawer.append(el('div', 'item-sub', 'Loading signed home metadata…'));
            } else if (det.error) {
              drawer.append(el('div', 'unit-err', det.error));
            } else {
              const rec = det.record || {};
              const memberOf = Array.isArray(rec.member_of) ? rec.member_of : (Array.isArray(rec.memberOf) ? rec.memberOf : []);
              const groups = memberOf.length ? memberOf.join(', ') : 'None';
              const envObj = rec.environment && typeof rec.environment === 'object' ? rec.environment : null;
              const envKeys = envObj ? Object.keys(envObj) : (Array.isArray(rec.environment_keys) ? rec.environment_keys : []);
              const badgeNode = makePqcBadge('ML-DSA-87 Signed', 'Signed public HomeRecord metadata — zero secret or password hash fields ever cross Varlink.');
              const dl = el('dl', 'meta-grid');
              renderMetaRows(dl, [
                { label: 'Real Name', value: rec.real_name || rec.realName || '—' },
                { label: 'Storage', value: rec.storage || '—' },
                { label: 'Revision', value: rec.revision != null ? String(rec.revision) : '—' },
                { label: 'Groups', value: groups },
                { label: 'Environment Keys', value: envKeys.length ? envKeys.join(', ') : 'None' },
                { label: 'Signature', node: badgeNode },
              ]);
              drawer.append(dl);
            }
            block.append(drawer);
          }

          homesList.append(block);
        }
      }
    }
  }

  function ruleBadgeClass(rule) {
    if (rule === 'any_uid') return 'badge badge-ok';
    if (rule === 'root_only') return 'badge badge-warn';
    if (rule === 'root_or_target_user') return 'badge badge-blue';
    return 'badge badge-danger';
  }

  function ensureSchemaLoaded(iface, format) {
    const key = `${iface || '*'}::${format}`;
    if (schemaDoc && schemaDoc.interface === (iface || null) && schemaDoc.format === format) {
      return;
    }
    if (schemaLoading && requestedSchemaKey === key) return;
    schemaLoading = true;
    requestedSchemaKey = key;
    renderApiSchemaView();
    send({ t: 'load_schema', interface: iface || null, format });
  }

  function renderApi() {
    const api = state.api || {};
    const ifaces = Array.isArray(api.interfaces) ? api.interfaces : [];
    const online = Number(state.varlink_online ?? ifaces.filter(i => i.online).length);
    const total = Number(state.varlink_total ?? (ifaces.length || 8));

    const onlineBadge = root.querySelector('[data-api-online-badge]');
    if (onlineBadge) {
      onlineBadge.textContent = `${online}/${total} online`;
      onlineBadge.className = `badge ${online === total && total > 0 ? 'badge-ok' : 'badge-warn'}`;
    }

    // Interface selector strip
    const strip = root.querySelector('[data-api-interfaces]');
    if (strip) {
      strip.replaceChildren();
      const allBtn = el('button', `iface-pill${selectedApiInterface === null ? ' active' : ''}`);
      allBtn.type = 'button';
      allBtn.dataset.apiIface = '';
      allBtn.setAttribute('aria-pressed', String(selectedApiInterface === null));
      const allDot = el('span', `iface-dot${online > 0 ? ' is-online' : ''}`);
      allBtn.append(allDot, el('span', null, `All ${total} Interfaces (${api.total_methods ?? 0})`));
      strip.append(allBtn);

      for (const iface of ifaces) {
        const isSel = selectedApiInterface === iface.name;
        const shortName = String(iface.name || '').replace(/^io\.systemd\./, '');
        const btn = el('button', `iface-pill${isSel ? ' active' : ''}`);
        btn.type = 'button';
        btn.dataset.apiIface = iface.name || '';
        btn.dataset.online = String(Boolean(iface.online));
        btn.setAttribute('aria-pressed', String(isSel));
        const dot = el('span', `iface-dot${iface.online ? ' is-online' : ''}`);
        btn.append(dot, el('span', null, `${shortName} (${iface.method_count ?? 0})`));
        const tipParts = [iface.socket_path || iface.name];
        if (iface.vendor || iface.version) tipParts.push(`${iface.vendor || ''} ${iface.version || ''}`.trim());
        if (iface.error) tipParts.push(`Error: ${iface.error}`);
        setTooltip(btn, tipParts.join(' · '));
        strip.append(btn);
      }
    }

    // Mode tabs & view visibility
    for (const tabBtn of root.querySelectorAll('[data-api-mode]')) {
      const active = tabBtn.dataset.apiMode === apiMode;
      tabBtn.classList.toggle('active', active);
      tabBtn.setAttribute('aria-selected', String(active));
      tabBtn.tabIndex = active ? 0 : -1;
    }

    const methodsView = root.querySelector('[data-api-methods-view]');
    const schemaView = root.querySelector('[data-api-schema-view]');
    if (methodsView) methodsView.hidden = apiMode !== 'methods';
    if (schemaView) {
      schemaView.hidden = apiMode === 'methods';
      schemaView.setAttribute('aria-labelledby', apiMode === 'idl' ? 'api-tab-idl' : 'api-tab-openapi');
    }

    const ifaceMeta = root.querySelector('[data-api-iface-meta]');
    if (ifaceMeta) {
      if (selectedApiInterface) {
        const sel = ifaces.find(i => i.name === selectedApiInterface);
        ifaceMeta.textContent = sel
          ? `${sel.socket_path || sel.name} · ${sel.online ? 'Online' : 'Offline'}${sel.version ? ` · v${sel.version}` : ''}`
          : selectedApiInterface;
      } else {
        ifaceMeta.textContent = `${online}/${total} sockets online · ${api.total_methods ?? 0} total methods`;
      }
    }

    // Methods view
    const list = root.querySelector('[data-api-methods-list]');
    if (list) {
      list.replaceChildren();
      const targetIfaces = selectedApiInterface
        ? ifaces.filter(i => i.name === selectedApiInterface)
        : ifaces;
      const q = apiMethodQuery.trim().toLowerCase();
      const methods = [];
      for (const iface of targetIfaces) {
        for (const m of (Array.isArray(iface.methods) ? iface.methods : [])) {
          if (q) {
            const hay = `${m.interface || ''} ${m.name || ''} ${m.qualified || ''} ${m.summary || ''} ${m.remote_permission || ''} ${m.local_rule_label || ''}`.toLowerCase();
            if (!hay.includes(q)) continue;
          }
          methods.push(m);
        }
      }
      if (methods.length === 0) {
        list.append(el('div', 'empty-state', 'No Varlink methods match the current selection.'));
      } else {
        for (const m of methods) {
          const row = el('div', 'item-row');
          row.dataset.apiMethod = m.qualified || `${m.interface}.${m.name}`;
          const main = el('div', 'item-main');
          const title = el('div', 'item-title');
          title.append(el('code', null, selectedApiInterface ? m.name : (m.qualified || `${m.interface}.${m.name}`)));
          title.append(el('span', ruleBadgeClass(m.local_rule), m.local_rule_label || m.local_rule || 'Policy'));
          title.append(el('span', `badge ${m.mutating ? 'badge-warn' : ''}`.trim(), m.mutating ? 'Write' : 'Read'));
          if (m.remote_permission || m.target_kind) {
            const tipText = [
              m.remote_permission ? `Cloud IAM: ${m.remote_permission}` : null,
              m.target_kind ? `Target: ${m.target_kind}${m.target_param ? ` (${m.target_param})` : ''}` : null,
            ].filter(Boolean).join(' · ');
            title.append(makeInfoTip(tipText, 'Remote IAM policy details'));
          }
          main.append(title);
          if (m.summary) main.append(el('div', 'item-sub', m.summary));
          row.append(main);
          list.append(row);
        }
      }
    }

    renderApiSchemaView();
  }

  function renderApiSchemaView() {
    const metaEl = root.querySelector('[data-api-schema-meta]');
    const preEl = root.querySelector('[data-api-schema-preview]');
    const codeEl = root.querySelector('[data-api-schema-code]');
    const copyBtn = root.querySelector('[data-copy-schema]');
    if (!metaEl || !preEl || !codeEl) return;

    const wantFormat = apiMode === 'idl' ? 'idl' : 'openapi';
    if (copyBtn) copyBtn.textContent = wantFormat === 'idl' ? 'Copy .varlink IDL' : 'Copy OpenAPI 3.1.0';
    preEl.dataset.schemaFormat = wantFormat;

    if (schemaLoading) {
      metaEl.textContent = wantFormat === 'idl' ? 'Loading .varlink IDL…' : 'Generating OpenAPI 3.1.0 specification…';
      preEl.dataset.schemaLoaded = '0';
      codeEl.textContent = 'Loading…';
      return;
    }

    if (!schemaDoc || schemaDoc.format !== wantFormat) {
      metaEl.textContent = wantFormat === 'idl' ? 'Select an interface or reload IDL.' : 'Click View OpenAPI 3.1.0 to load.';
      preEl.dataset.schemaLoaded = '0';
      codeEl.textContent = '';
      return;
    }

    const sizeLabel = formatBytes(schemaDoc.byte_len ?? schemaDoc.text.length);
    if (wantFormat === 'openapi') {
      metaEl.textContent = `OpenAPI 3.1.0 · ${schemaDoc.path_count ?? 0} paths · ${schemaDoc.schema_count ?? 0} schemas · ${sizeLabel}`;
    } else {
      const scope = schemaDoc.interface || 'All interfaces';
      metaEl.textContent = `.varlink IDL · ${scope} · ${sizeLabel}`;
    }

    const q = apiSchemaQuery.trim().toLowerCase();
    if (q) {
      const lines = String(schemaDoc.text || '').split('\n').filter(l => l.toLowerCase().includes(q));
      codeEl.textContent = lines.length ? lines.join('\n') : '(No matching lines)';
    } else {
      codeEl.textContent = String(schemaDoc.text || '');
    }
    preEl.dataset.schemaLoaded = '1';
  }

  function render() {
    if (!state) return;
    root.dataset.ready = '1';
    root.dataset.varlinkOnline = String(state.varlink_online ?? 0);
    root.dataset.varlinkTotal = String(state.varlink_total ?? 8);
    root.dataset.isRoot = state.is_root ? '1' : '0';
    root.dataset.callerUid = String(state.caller_uid ?? '');
    root.dataset.activeTab = activeTab;

    renderChromeTabs();
    renderSidebar();
    renderOverview();
    renderServices();
    renderUpdates();
    renderStorage();
    renderApi();
  }

  function applyMsg(msg) {
    if (!msg || typeof msg !== 'object') return;
    if (msg.t === 'chunk') {
      const id = msg.id;
      const n = Number(msg.n);
      const i = Number(msg.i);
      const d = typeof msg.d === 'string' ? msg.d : '';
      if (!Number.isInteger(n) || n <= 0 || n > 1024 || !Number.isInteger(i) || i < 0 || i >= n) return;
      let entry = chunks.get(id);
      if (!entry) {
        if (chunks.size >= 16) {
          const oldestKey = chunks.keys().next().value;
          const oldest = chunks.get(oldestKey);
          if (oldest) totalChunkBytes = Math.max(0, totalChunkBytes - oldest.bytes);
          chunks.delete(oldestKey);
        }
        entry = { parts: new Array(n).fill(null), received: 0, bytes: 0 };
        chunks.set(id, entry);
      }
      if (entry.parts[i] === null) {
        const dBytes = utf8.encode(d).byteLength;
        entry.parts[i] = d;
        entry.received += 1;
        entry.bytes += dBytes;
        totalChunkBytes += dBytes;
      }
      if (entry.bytes > MAX_ASSEMBLED_BYTES || totalChunkBytes > MAX_TOTAL_CHUNK_BYTES) {
        totalChunkBytes = Math.max(0, totalChunkBytes - entry.bytes);
        chunks.delete(id);
        return;
      }
      if (entry.received === n) {
        totalChunkBytes = Math.max(0, totalChunkBytes - entry.bytes);
        chunks.delete(id);
        try { applyMsg(JSON.parse(entry.parts.join(''))); } catch {}
      }
      return;
    }

    if (msg.t === 'snapshot') {
      state = msg;
      if (typeof msg.tab === 'string' && TABS.includes(msg.tab)) {
        activeTab = msg.tab;
      }
      if (msg.error && msg.error !== lastSnapError) {
        lastSnapError = msg.error;
        showToast('error', msg.error);
      } else if (!msg.error) {
        lastSnapError = '';
      }
      if (msg.notice && msg.notice !== lastSnapNotice) {
        lastSnapNotice = msg.notice;
        showToast('info', msg.notice);
      } else if (!msg.notice) {
        lastSnapNotice = '';
      }
      render();
      return;
    }

    if (msg.t === 'soft_reboot_result') {
      softRebootPending = false;
      softRebootResult = { ok: Boolean(msg.ok), result: msg.result ?? null, error: msg.error ?? null };
      renderOverview();
      return;
    }

    if (msg.t === 'update_check_result') {
      updateCheckPending = false;
      updateCheckResult = {
        ok: Boolean(msg.ok),
        result: msg.result ?? null,
        error_code: msg.error_code ?? null,
        error: msg.error ?? null,
      };
      renderUpdates();
      return;
    }

    if (msg.t === 'volume_detail') {
      const vol = String(msg.volume || '');
      if (vol) {
        volumeDetails.set(vol, { loading: false, partition: msg.partition ?? null, error: msg.error ?? null });
        openVolume = vol;
        renderStorage();
      }
      return;
    }

    if (msg.t === 'home_detail') {
      const user = String(msg.user || '');
      if (user) {
        homeDetails.set(user, { loading: false, record: msg.record ?? null, error: msg.error ?? null });
        openHome = user;
        renderStorage();
      }
      return;
    }

    if (msg.t === 'schema_doc') {
      const fmt = msg.format === 'idl' ? 'idl' : 'openapi';
      const key = `${msg.interface || '*'}::${fmt}`;
      if (!requestedSchemaKey || requestedSchemaKey === key) {
        schemaLoading = false;
      }
      schemaDoc = {
        interface: msg.interface ?? null,
        format: fmt,
        text: String(msg.text || ''),
        byte_len: Number(msg.byte_len ?? 0),
        path_count: Number(msg.path_count ?? 0),
        schema_count: Number(msg.schema_count ?? 0),
      };
      if (apiMode === 'methods') apiMode = fmt;
      renderApi();
      return;
    }

    if (msg.t === 'toast') {
      if (msg.level === 'error' && state && state.busy_unit) {
        state.busy_unit = null;
        renderServices();
      }
      showToast(msg.level || 'info', msg.message || '');
    }
  }

  // Event delegation
  root.addEventListener('click', e => {
    const gated = e.target.closest('[aria-disabled="true"]');
    if (gated) {
      e.preventDefault();
      return;
    }

    if (e.target.closest('[data-toast-close]')) {
      const toast = root.querySelector('[data-toast]');
      if (toast) toast.hidden = true;
      if (toastTimer) { clearTimeout(toastTimer); toastTimer = null; }
      return;
    }

    const tabBtn = e.target.closest('.sysmon-nav [role="tab"]');
    if (tabBtn && tabBtn.dataset.tab) {
      clearPendingCriticalStop();
      selectTab(tabBtn.dataset.tab, true);
      return;
    }

    if (e.target.closest('[data-kpi="services"]')) {
      selectTab('services', true);
      return;
    }

    if (e.target.closest('[data-action="refresh"]')) {
      clearPendingCriticalStop();
      send({ t: 'refresh' });
      return;
    }

    if (e.target.closest('[data-soft-reboot-check]')) {
      if (softRebootPending) return;
      softRebootPending = true;
      renderOverview();
      send({ t: 'soft_reboot_check', entry: null });
      return;
    }

    if (e.target.closest('[data-check-updates]')) {
      if (updateCheckPending) return;
      updateCheckPending = true;
      renderUpdates();
      send({ t: 'check_updates' });
      return;
    }

    const filterBtn = e.target.closest('[data-services-filter]');
    if (filterBtn && filterBtn.dataset.servicesFilter) {
      servicesFilter = filterBtn.dataset.servicesFilter;
      clearPendingCriticalStop();
      renderServices();
      return;
    }

    const unitActBtn = e.target.closest('[data-unit-action]');
    if (unitActBtn) {
      if (unitActBtn.getAttribute('aria-busy') === 'true') return;
      if (!state?.is_root) return;
      const unitName = unitActBtn.dataset.unitName || '';
      const action = unitActBtn.dataset.unitAction || '';
      if (!unitName || !['start', 'stop', 'restart', 'reload'].includes(action)) return;
      const unitObj = (state.services?.units || []).find(u => u.name === unitName);
      const isCriticalStop = action === 'stop' && (Boolean(unitObj?.critical_stop) || SELF_CRITICAL_UNITS.has(unitName));
      if (isCriticalStop && pendingCriticalStopUnit !== unitName) {
        clearPendingCriticalStop();
        pendingCriticalStopUnit = unitName;
        criticalStopTimer = setTimeout(() => {
          pendingCriticalStopUnit = null;
          criticalStopTimer = null;
          renderServices();
        }, 8000);
        renderServices();
        return;
      }
      clearPendingCriticalStop();
      state.busy_unit = unitName;
      renderServices();
      send({ t: 'unit_action', unit: unitName, action });
      return;
    }

    if (pendingCriticalStopUnit) {
      clearPendingCriticalStop();
      renderServices();
    }

    const copyBtn = e.target.closest('[data-copy-value]');
    if (copyBtn) {
      const text = copyBtn.dataset.copyValue || '';
      if (text) {
        send({ t: 'copy_text', text, label: copyBtn.dataset.copyLabel || 'Copied to clipboard' });
      }
      return;
    }

    const volBtn = e.target.closest('[data-inspect-volume]');
    const volRowHead = !volBtn && !e.target.closest('.info-tip, .pqc-badge, button')
      ? e.target.closest('[data-volume-row] > .item-row-head')
      : null;
    if (volBtn || volRowHead) {
      const vol = volBtn
        ? (volBtn.dataset.inspectVolume || '')
        : (volRowHead.parentElement?.dataset.volumeRow || '');
      if (!vol) return;
      if (openVolume === vol) {
        openVolume = null;
        renderStorage();
        return;
      }
      openVolume = vol;
      volumeDetails.set(vol, { loading: true, partition: null, error: null });
      renderStorage();
      send({ t: 'inspect_volume', volume: vol });
      return;
    }

    const homeBtn = e.target.closest('[data-inspect-home]');
    if (homeBtn) {
      const user = homeBtn.dataset.inspectHome || '';
      if (!user) return;
      if (openHome === user) {
        openHome = null;
        renderStorage();
        return;
      }
      openHome = user;
      homeDetails.set(user, { loading: true, record: null, error: null });
      renderStorage();
      send({ t: 'inspect_home', user });
      return;
    }

    if (e.target.closest('[data-view-openapi]')) {
      apiMode = 'openapi';
      renderApi();
      ensureSchemaLoaded(selectedApiInterface, 'openapi');
      return;
    }

    if (e.target.closest('[data-copy-openapi]')) {
      send({ t: 'copy_schema', interface: selectedApiInterface, format: 'openapi' });
      return;
    }

    if (e.target.closest('[data-copy-schema]')) {
      const fmt = apiMode === 'idl' ? 'idl' : 'openapi';
      send({ t: 'copy_schema', interface: selectedApiInterface, format: fmt });
      return;
    }

    const ifaceBtn = e.target.closest('[data-api-iface]');
    if (ifaceBtn) {
      const nextIface = ifaceBtn.dataset.apiIface || null;
      if (selectedApiInterface !== nextIface) {
        selectedApiInterface = nextIface;
        schemaDoc = null;
        renderApi();
        if (apiMode !== 'methods') {
          ensureSchemaLoaded(selectedApiInterface, apiMode);
        }
      }
      return;
    }

    const modeBtn = e.target.closest('[data-api-mode]');
    if (modeBtn && modeBtn.dataset.apiMode) {
      const nextMode = modeBtn.dataset.apiMode;
      if (['methods', 'openapi', 'idl'].includes(nextMode)) {
        apiMode = nextMode;
        renderApi();
        if (apiMode !== 'methods') {
          ensureSchemaLoaded(selectedApiInterface, apiMode);
        }
      }
    }
  });

  root.addEventListener('input', e => {
    if (e.target.matches('[data-services-search]')) {
      servicesQuery = e.target.value;
      renderServices();
    } else if (e.target.matches('[data-api-method-search]')) {
      apiMethodQuery = e.target.value;
      renderApi();
    } else if (e.target.matches('[data-api-schema-search]')) {
      apiSchemaQuery = e.target.value;
      renderApiSchemaView();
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
    if ((e.key === 'Enter' || e.key === ' ') && e.target.closest('[aria-disabled="true"]')) {
      e.preventDefault();
      return;
    }
    if (handleTablistKeydown(e, '.sysmon-nav [role="tab"]', true, target => {
      if (target.dataset.tab) {
        clearPendingCriticalStop();
        selectTab(target.dataset.tab, true);
      }
    })) return;
    if (handleTablistKeydown(e, '.api-mode-tabs [role="tab"]', false, target => {
      const nextMode = target.dataset.apiMode;
      if (['methods', 'openapi', 'idl'].includes(nextMode)) {
        apiMode = nextMode;
        renderApi();
        if (apiMode !== 'methods') {
          ensureSchemaLoaded(selectedApiInterface, apiMode);
        }
      }
    })) return;
  });

  document.addEventListener('keydown', e => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'F5' || ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'r')) {
      e.preventDefault();
      send({ t: 'refresh' });
      return;
    }
    if (!e.altKey && (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'c') {
      const elNode = document.activeElement;
      let text = '';
      if (elNode instanceof HTMLInputElement || elNode instanceof HTMLTextAreaElement) {
        const start = elNode.selectionStart ?? 0;
        const end = elNode.selectionEnd ?? 0;
        if (end > start) text = elNode.value.slice(start, end);
      } else {
        text = window.getSelection()?.toString() || '';
      }
      if (text) send({ t: 'copy_text', text });
    }
  });

  if (window.gui) {
    window.gui.onmessage = text => {
      try { applyMsg(JSON.parse(text)); } catch {}
    };
    send({ t: 'ready' });
  }
})();
