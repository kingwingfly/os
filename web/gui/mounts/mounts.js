(() => {
  'use strict';

  const MAX_ASSEMBLED_BYTES = 256 * 1024;
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const root = document.getElementById('mount-manager');
  if (!root) return;

  // Inline accessible custom select combobox (matching web/select-menu.js) so
  // native <select> elements inside the sealed opaque iframe share OS styling.
  function installSelectMenus() {
    let sequence = 0;
    let active;
    const controls = new Map();
    const setAttr = (node, name, value) => {
      if (node.getAttribute(name) !== String(value)) node.setAttribute(name, value);
    };
    function enhance(select) {
      if (controls.has(select) || select.multiple || select.size > 1) return;
      const controller = new AbortController();
      const listen = (node, event, fn) => node.addEventListener(event, fn, { signal: controller.signal });
      const button = document.createElement('button');
      const caption = document.createElement('span');
      const arrow = document.createElement('span');
      const menu = document.createElement('div');
      const id = `os-select-${++sequence}`;
      button.type = 'button';
      button.className = 'os-select';
      button.setAttribute('role', 'combobox');
      button.setAttribute('aria-haspopup', 'listbox');
      button.setAttribute('aria-expanded', 'false');
      caption.id = id + '-value';
      button.setAttribute('aria-describedby', caption.id);
      arrow.textContent = '⌄';
      arrow.setAttribute('aria-hidden', 'true');
      button.append(caption, arrow);
      menu.className = 'os-select-menu';
      menu.id = id;
      menu.setAttribute('role', 'listbox');
      select.classList.add('os-select-native');
      select.tabIndex = -1;
      select.setAttribute('aria-hidden', 'true');
      select.after(button);
      let options = [];
      let rows = [];
      let cursor = -1;
      let search = '';
      let searched = 0;
      const isDisabled = opt => opt.disabled || opt.parentElement?.disabled;
      function label() {
        if (select.getAttribute('aria-label')) return select.getAttribute('aria-label');
        if (select.hasAttribute('aria-labelledby')) {
          return select.getAttribute('aria-labelledby')
            .split(/\s+/)
            .map(ref => document.getElementById(ref)?.textContent ?? '')
            .join(' ')
            .trim();
        }
        return [...(select.labels ?? [])]
          .map(lbl => {
            const copy = lbl.cloneNode(true);
            copy.querySelectorAll('select,.os-select,small').forEach(node => node.remove());
            return copy.textContent.trim();
          })
          .join(' ') || 'Choose an option';
      }
      function sync() {
        const text = select.selectedOptions[0]?.label || '—';
        if (caption.textContent !== text) caption.textContent = text;
        button.disabled = select.matches(':disabled') || ![...select.options].some(opt => !isDisabled(opt));
        setAttr(button, 'aria-label', label());
        setAttr(button, 'aria-required', select.required);
        if (select.validity.valid) button.removeAttribute('aria-invalid');
        if (active === control) {
          if (button.disabled) close();
          else { render(); position(); }
        }
      }
      function highlight(index) {
        cursor = index;
        rows.forEach((row, i) => row.classList.toggle('active', i === index));
        if (rows[index]) {
          button.setAttribute('aria-activedescendant', rows[index].id);
          rows[index].scrollIntoView({ block: 'nearest' });
        } else {
          button.removeAttribute('aria-activedescendant');
        }
      }
      function render() {
        options = [...select.options];
        rows = [];
        menu.replaceChildren();
        menu.setAttribute('aria-label', label());
        for (const [index, option] of options.entries()) {
          const row = document.createElement('div');
          row.id = `${id}-${index}`;
          row.setAttribute('role', 'option');
          row.setAttribute('aria-label', option.label);
          row.setAttribute('aria-selected', String(option.selected));
          row.setAttribute('aria-disabled', String(!!isDisabled(option)));
          row.textContent = option.label;
          row.onpointerdown = event => event.preventDefault();
          row.onpointermove = () => { if (!isDisabled(option) && cursor !== index) highlight(index); };
          row.onclick = () => choose(index);
          rows.push(row);
          menu.append(row);
        }
        highlight(options[cursor] && !isDisabled(options[cursor]) ? cursor : select.selectedIndex);
      }
      function position() {
        if (active !== control) return;
        const bounds = button.getBoundingClientRect();
        const viewport = window.visualViewport;
        if (!bounds.width || !bounds.height || !button.isConnected) { close(); return; }
        const left = viewport?.offsetLeft ?? 0;
        const top = viewport?.offsetTop ?? 0;
        const width = viewport?.width ?? innerWidth;
        const height = viewport?.height ?? innerHeight;
        const menuWidth = Math.min(Math.max(bounds.width, 180), width - 16);
        menu.style.width = `${menuWidth}px`;
        menu.style.left = `${Math.max(left + 8, Math.min(bounds.left, left + width - menuWidth - 8))}px`;
        const below = top + height - bounds.bottom - 12;
        const above = bounds.top - top - 12;
        const up = below < Math.min(menu.scrollHeight, 220) && above > below;
        const available = Math.max(40, Math.min(320, up ? above : below));
        menu.style.maxHeight = `${available}px`;
        menu.style.top = `${up ? bounds.top - Math.min(menu.scrollHeight, available) - 4 : bounds.bottom + 4}px`;
      }
      function close() {
        if (active !== control) return;
        active = undefined;
        button.setAttribute('aria-expanded', 'false');
        button.removeAttribute('aria-activedescendant');
        button.removeAttribute('aria-controls');
        if (menu.hidePopover) { try { menu.hidePopover(); } catch {} }
        menu.remove();
        search = '';
      }
      function open() {
        if (button.disabled) return;
        active?.close();
        active = control;
        cursor = select.selectedIndex;
        search = '';
        document.body.append(menu);
        if (menu.showPopover) {
          try { menu.popover = 'manual'; menu.showPopover(); } catch {}
        }
        button.setAttribute('aria-expanded', 'true');
        button.setAttribute('aria-controls', id);
        render();
        position();
        highlight(cursor);
      }
      function choose(index) {
        if (!options[index] || isDisabled(options[index])) return;
        const changed = select.selectedIndex !== index;
        select.selectedIndex = index;
        close();
        sync();
        button.focus({ preventScroll: true });
        if (changed) {
          select.dispatchEvent(new Event('input', { bubbles: true }));
          select.dispatchEvent(new Event('change', { bubbles: true }));
        }
      }
      function step(delta) {
        let index = cursor;
        for (let count = 0; count < options.length; count++) {
          index = (index + delta + options.length) % options.length;
          if (!isDisabled(options[index])) { highlight(index); break; }
        }
      }
      listen(button, 'click', () => (active === control ? close() : open()));
      listen(button, 'keydown', event => {
        if (event.isComposing || event.ctrlKey || event.metaKey) return;
        const opened = active === control;
        if (event.key === 'Escape') {
          if (opened) { event.preventDefault(); event.stopPropagation(); close(); }
          return;
        }
        if (event.key === 'Tab') { if (opened) choose(cursor); return; }
        if (['Enter', ' ', 'ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) {
          event.preventDefault();
          event.stopPropagation();
          if (!opened) open();
          if (event.key === 'Home') { cursor = -1; step(1); }
          else if (event.key === 'End') { cursor = 0; step(-1); }
          else if (opened && event.key === 'ArrowDown') step(1);
          else if (opened && event.key === 'ArrowUp') step(-1);
          else if (opened && (event.key === 'Enter' || event.key === ' ')) choose(cursor);
        } else if (event.key.length === 1 && !event.altKey) {
          event.preventDefault();
          const now = performance.now();
          search = now - searched > 700 ? event.key : search + event.key;
          searched = now;
          options = [...select.options];
          const repeated = [...search].every(ch => ch === search[0]);
          const prefix = (repeated ? search[0] : search).toLocaleLowerCase();
          const start = repeated ? (opened ? cursor : select.selectedIndex) + 1 : 0;
          for (let offset = 0; offset < options.length; offset++) {
            const index = (start + offset) % options.length;
            if (!isDisabled(options[index]) && options[index].label.toLocaleLowerCase().startsWith(prefix)) {
              if (opened) highlight(index);
              else { const typed = search; choose(index); search = typed; }
              break;
            }
          }
        }
      });
      listen(select, 'change', sync);
      listen(select, 'focus', () => button.focus({ preventScroll: true }));
      listen(select, 'invalid', event => {
        event.preventDefault();
        button.setAttribute('aria-invalid', 'true');
        button.focus();
      });
      if (select.form) listen(select.form, 'reset', () => queueMicrotask(sync));
      const observer = new MutationObserver(sync);
      observer.observe(select, { childList: true, subtree: true, attributes: true, characterData: true });
      const resize = new ResizeObserver(position);
      resize.observe(button);
      let scheduled = false;
      for (const prop of ['value', 'selectedIndex']) {
        const own = Object.getOwnPropertyDescriptor(select, prop);
        const desc = own ?? Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, prop);
        if (!desc?.get || !desc?.set || own?.configurable === false) continue;
        Object.defineProperty(select, prop, {
          configurable: true,
          enumerable: desc.enumerable,
          get() { return desc.get.call(this); },
          set(value) {
            desc.set.call(this, value);
            if (!scheduled) {
              scheduled = true;
              queueMicrotask(() => { scheduled = false; if (!controller.signal.aborted) sync(); });
            }
          },
        });
      }
      const control = { button, menu, close, position, sync };
      controls.set(select, control);
      sync();
    }
    root.querySelectorAll('select').forEach(enhance);
    document.addEventListener('pointerdown', event => {
      if (active && !active.button.contains(event.target) && !active.menu.contains(event.target)) active.close();
    }, true);
    document.addEventListener('focusin', event => {
      if (active && event.target !== active.button && !active.menu.contains(event.target)) active.close();
    });
    document.addEventListener('scroll', event => {
      if (active && !active.menu.contains(event.target)) active.position();
    }, true);
    window.addEventListener('resize', () => active?.position());
  }

  installSelectMenus();

  const query = sel => root.querySelector(sel);
  const addForm = query('[data-add-form]');
  const exportForm = query('[data-export-form]');
  const sharedForm = query('[data-shared-form]');
  const toastEl = query('[data-toast]');
  const toastTitleEl = query('[data-toast-title]');
  const toastDetailEl = query('[data-toast-detail]');
  const toastActionsEl = query('[data-toast-actions]');
  const toastCloseBtn = query('[data-toast-close]');
  const connectBtn = query('[data-connect]');
  const shareBtn = query('[data-share]');
  const connectShareBtn = query('[data-connect-share]');

  let state = {
    tab: 'mounted',
    add_mode: '',
    uid: 0,
    selected: null,
    helper_mode: false,
    helper_reason: 'This browser does not expose the directory picker API that OS uses for direct host-folder mounts.',
    origin: '',
    relay_ready: false,
    user_allow_other: false,
    submitting: false,
    ready_for_consent: false,
    notice: '',
    notice_kind: '',
    notice_detail: '',
    notice_action: null,
    notice_target: null,
    notice_seq: 0,
    attachments: [],
    sources: [],
    filesystems: [],
    exports: [],
  };

  let activeSubview = 'user'; // 'user' | 'system' | 'saved'
  let addMode = 'host'; // 'host' | 'storage' | 'share'
  let preferLocalHelper = false; // user-selected os-local-helper opt-in even when showDirectoryPicker exists
  let extensionNameDraft = 'tools';
  let lastExportSourcesKey = '';
  let lastNoticeSeq = 0;
  let toastTimer = null;
  let outSeq = 0;
  const utf8Encoder = new TextEncoder();
  const dirtyTabs = { mounted: true, add: true, publish: true };
  const dirtySubviews = { user: true, system: true, saved: true };

  const chunks = new Map();
  let chunkBytes = 0;

  const guiSender = globalThis.__osGuiTransport?.createJsonSender({
    onError: msg => showToast({ text: msg, kind: 'error' }),
  }) ?? null;

  function send(msg) {
    if (guiSender) {
      guiSender.send(msg);
      return;
    }
    const raw = JSON.stringify(msg);
    if (utf8Encoder.encode(raw).byteLength <= 4096) {
      const err = window.gui?.send(raw);
      if (err) showToast({ text: `Could not send request (${err}).`, kind: 'error' });
      return;
    }
    const id = ++outSeq;
    const frames = globalThis.__osGuiTransport?.splitChunkFrames(id, raw) ?? [raw];
    for (const frame of frames) {
      const err = window.gui?.send(frame);
      if (err) {
        showToast({ text: `Could not send request (${err}).`, kind: 'error' });
        return;
      }
    }
  }

  function makeIcon(kind) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '1.8');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS(SVG_NS, 'path');
    if (kind === 'sharefs' || kind === 'shared' || kind === 'osfs') {
      path.setAttribute('d', 'M18 5a2.5 2.5 0 1 0 0 .01M6 12a2.5 2.5 0 1 0 0 .01M18 19a2.5 2.5 0 1 0 0 .01M8.3 10.9l7.4-4.8M8.3 13.1l7.4 4.8');
    } else if (kind === 'cloud' || kind === 'cloudfs') {
      path.setAttribute('d', 'M6.5 18.5h10.8a4.2 4.2 0 0 0 .8-8.3A5.8 5.8 0 0 0 6.9 8.4a3.8 3.8 0 0 0-.4 10.1Z');
    } else if (kind === 'opfs' || kind === 'browser-storage' || kind === 'cowfs' || kind === 'os-cowfs') {
      path.setAttribute('d', 'M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3Zm0 5c0 1.7 3.6 3 8 3s8-1.3 8-3M4 7v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7');
    } else {
      path.setAttribute('d', 'M3 7V5h6l2 2h10v12H3Z');
    }
    svg.appendChild(path);
    return svg;
  }

  function hideToast() {
    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }
    toastEl.hidden = true;
    toastTitleEl.textContent = '';
    toastDetailEl.textContent = '';
    toastDetailEl.hidden = true;
    toastActionsEl.replaceChildren();
    toastActionsEl.hidden = true;
  }

  function showToast({ text, kind = 'info', detail = '', action = null, target = null, seq = 0 }) {
    const cleanText = typeof text === 'string' ? text.trim() : '';
    if (!cleanText) {
      hideToast();
      return;
    }
    if (seq && seq === lastNoticeSeq && !toastEl.hidden && toastTitleEl.textContent === cleanText) {
      return;
    }
    if (seq) lastNoticeSeq = seq;

    if (toastTimer) {
      clearTimeout(toastTimer);
      toastTimer = null;
    }

    const resolvedKind = kind || 'info';
    toastEl.dataset.kind = resolvedKind;
    toastTitleEl.textContent = cleanText;

    const cleanDetail = typeof detail === 'string' ? detail.trim() : '';
    if (cleanDetail) {
      toastDetailEl.textContent = cleanDetail;
      toastDetailEl.hidden = false;
    } else {
      toastDetailEl.textContent = '';
      toastDetailEl.hidden = true;
    }

    toastActionsEl.replaceChildren();
    if (action === 'lazy_unmount' && target) {
      const btn = makeButton('Lazy unmount', () => {
        hideToast();
        send({ t: 'unmount', target, lazy: true });
      });
      toastActionsEl.append(btn);
      toastActionsEl.hidden = false;
    } else {
      toastActionsEl.hidden = true;
    }

    toastEl.hidden = false;

    if (resolvedKind === 'info' || resolvedKind === 'success') {
      toastTimer = setTimeout(() => {
        hideToast();
      }, 4200);
    }
  }

  toastCloseBtn.addEventListener('click', hideToast);

  function insertPastedText(text) {
    if (typeof text !== 'string' || !text) return;
    const el = document.activeElement;
    if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) return;
    if (el.disabled || el.readOnly) return;
    const clean = el instanceof HTMLInputElement ? text.replace(/[\r\n]+/g, '') : text;
    const start = el.selectionStart ?? el.value.length;
    const end = el.selectionEnd ?? el.value.length;
    let insert = clean;
    if (el.maxLength > 0) {
      const room = Math.max(0, el.maxLength - (el.value.length - (end - start)));
      insert = clean.slice(0, room);
    }
    el.setRangeText(insert, start, end, 'end');
    el.dispatchEvent(new Event('input', { bubbles: true }));
  }

  function copyOrCutSelection(cut) {
    const el = document.activeElement;
    let text = '';
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      if (el.type === 'password') return;
      const start = el.selectionStart ?? 0;
      const end = el.selectionEnd ?? 0;
      if (end > start) {
        text = el.value.slice(start, end);
        if (cut && !el.disabled && !el.readOnly) {
          el.setRangeText('', start, end, 'start');
          el.dispatchEvent(new Event('input', { bubbles: true }));
        }
      }
    } else if (!cut) {
      text = window.getSelection()?.toString() || '';
    }
    if (text) send({ t: 'copy_text', text });
  }

  function makeButton(label, onClick, className, tooltip) {
    const el = document.createElement('button');
    el.type = 'button';
    el.textContent = label;
    if (className) el.className = className;
    if (tooltip) el.setAttribute('data-tooltip', tooltip);
    el.addEventListener('click', onClick);
    return el;
  }

  function makePill(label, className, tooltip) {
    const el = document.createElement('span');
    el.className = className ? `pill ${className}` : 'pill';
    el.textContent = label;
    if (tooltip) {
      el.setAttribute('data-tooltip', tooltip);
      el.tabIndex = 0;
    }
    return el;
  }

  function setAddMode(nextMode) {
    const mode = ['host', 'storage', 'share'].includes(nextMode) ? nextMode : 'host';
    addMode = mode;
    for (const pill of root.querySelectorAll('[data-add-mode]')) {
      const active = pill.dataset.addMode === mode;
      pill.classList.toggle('active', active);
      pill.setAttribute('aria-pressed', String(active));
    }
    addForm.hidden = mode === 'share';
    sharedForm.hidden = mode !== 'share';
    syncAddSourceUi();
  }

  function syncAllowOtherInputs() {
    const allowed = Boolean(state.user_allow_other);
    const localInput = addForm.elements.allow_other;
    const sharedInput = sharedForm.elements.allow_other;
    if (localInput) {
      localInput.disabled = !allowed;
      if (!allowed) localInput.checked = false;
    }
    if (sharedInput) {
      sharedInput.disabled = !allowed;
      if (!allowed) sharedInput.checked = false;
    }
    const hintText = allowed
      ? 'Visible to other local accounts (governed by chmod/setfacl)'
      : 'Requires user_allow_other in /etc/fuse.conf';
    const localHint = query('[data-allow-other-hint]');
    const sharedHint = query('[data-shared-allow-other-hint]');
    if (localHint) localHint.textContent = hintText;
    if (sharedHint) sharedHint.textContent = hintText;
  }

  function syncAddSourceUi() {
    const kind = addMode;
    const forcedHelper = Boolean(state.helper_mode);
    const helper = forcedHelper || preferLocalHelper;
    for (const item of root.querySelectorAll('[data-source]')) {
      item.hidden = item.dataset.source !== kind;
    }
    const methodBar = query('[data-host-method-bar]');
    if (methodBar) {
      methodBar.hidden = forcedHelper || kind !== 'host';
      for (const pill of root.querySelectorAll('[data-host-method]')) {
        const active = pill.dataset.hostMethod === (helper ? 'helper' : 'picker');
        pill.classList.toggle('active', active);
        pill.setAttribute('aria-pressed', String(active));
      }
    }
    query('[data-helper]').hidden = !helper;
    const unsupportedCopy = query('[data-helper-unsupported-copy]');
    if (unsupportedCopy) unsupportedCopy.hidden = !forcedHelper;
    const manualCopy = query('[data-helper-manual-copy]');
    if (manualCopy) manualCopy.hidden = forcedHelper || !helper;
    const directNote = query('[data-direct-note]');
    if (directNote) directNote.hidden = helper;
    query('[data-save]').hidden = helper || kind !== 'host';
    query('[data-browser-limitation]').textContent = state.helper_reason || '';
    for (const field of ['url', 'token']) {
      addForm.elements[field].disabled = kind !== 'host' || !helper;
    }
    connectBtn.textContent = kind === 'storage' ? 'Mount storage' : helper ? 'Connect folder' : 'Choose folder…';
    connectBtn.disabled = !state.ready_for_consent || Boolean(state.submitting);
    connectShareBtn.disabled = Boolean(state.submitting);
    const origin = state.origin || 'http://127.0.0.1:8787';
    const flags = `${addForm.elements.writable.checked ? ' --write' : ''}${addForm.elements.execute.checked ? ' --execute' : ''}`;
    query('[data-helper-command]').textContent = `os-local-helper --root /path/to/folder --origin ${origin}${flags}`;
    syncAllowOtherInputs();
  }

  function flushActiveTab() {
    const activeTab = state.tab || 'mounted';
    if (activeTab === 'mounted') {
      if (dirtyTabs.mounted) {
        dirtyTabs.mounted = false;
        renderMountedHeader();
      }
      renderSubviews();
    } else if (activeTab === 'add') {
      if (dirtyTabs.add) {
        dirtyTabs.add = false;
        syncAddSourceUi();
      }
    } else if (activeTab === 'publish') {
      if (dirtyTabs.publish) {
        dirtyTabs.publish = false;
        renderPublish();
      }
    }
  }

  function renderTabs() {
    const activeTab = state.tab || 'mounted';
    for (const tab of root.querySelectorAll('[data-pane]')) {
      const active = tab.dataset.pane === activeTab;
      tab.setAttribute('aria-selected', String(active));
      tab.tabIndex = active ? 0 : -1;
    }
    for (const view of root.querySelectorAll('[data-view]')) {
      view.hidden = view.dataset.view !== activeTab;
    }
    flushActiveTab();
  }

  function renderSubviews() {
    for (const pill of root.querySelectorAll('[data-subview]')) {
      const active = pill.dataset.subview === activeSubview;
      pill.classList.toggle('active', active);
      pill.setAttribute('aria-pressed', String(active));
    }
    for (const pane of root.querySelectorAll('[data-subpane]')) {
      pane.hidden = pane.dataset.subpane !== activeSubview;
    }
    if ((state.tab || 'mounted') === 'mounted' && dirtySubviews[activeSubview]) {
      dirtySubviews[activeSubview] = false;
      if (activeSubview === 'user') renderMountedUser();
      else if (activeSubview === 'system') renderMountedSystem();
      else if (activeSubview === 'saved') renderMountedSaved();
    }
    const addTopBtn = query('[data-action="add-top"]');
    if (addTopBtn) {
      const emptyVisible = activeSubview === 'user' && !query('[data-empty]')?.hidden;
      addTopBtn.hidden = emptyVisible;
    }
  }

  function basename(path) {
    const trimmed = String(path || '').replace(/\/+$/, '');
    if (!trimmed) return '/';
    const idx = trimmed.lastIndexOf('/');
    return idx >= 0 ? trimmed.slice(idx + 1) : trimmed;
  }

  function extractClaimGeneration(m) {
    const direct = Number(m?.claim_generation ?? m?.generation ?? 0);
    if (Number.isInteger(direct) && direct > 0) return direct;
    const opts = Array.isArray(m?.options) ? m.options : [];
    for (const opt of opts) {
      const match = String(opt || '').match(/^(?:claim_generation|generation|gen)=(\d+)$/i);
      if (match) {
        const n = Number(match[1]);
        if (Number.isInteger(n) && n > 0) return n;
      }
    }
    return 0;
  }

  function classifyStorageClass(fstype, m = null) {
    const t = String(fstype || '').toLowerCase();
    if (t === 'cowfs' || t === 'os-cowfs') {
      return {
        label: 'Encrypted',
        cls: 'pill-encrypted',
        gen: 0,
        tooltip: 'os-cowfs · ZK RWO/ROX — Client-side zero-knowledge encrypted volume',
      };
    }
    if (t === 'cloudfs' || t === 'cloud') {
      const gen = extractClaimGeneration(m);
      const genText = gen > 0 ? ` · gen #${gen}` : '';
      return {
        label: 'CloudFS RWX',
        cls: 'pill-warn',
        gen,
        tooltip: `cloudfs · Non-ZK RWX${genText} — Server-mediated concurrent Filestore / NFS claim`,
      };
    }
    if (t === 'sharefs' || t === 'shared' || t === 'osfs') {
      return {
        label: 'ShareFs · E2EE',
        cls: 'pill-accent',
        gen: 0,
        tooltip: 'ShareFs (osfs:) · P2P E2EE RWX — Live-host peer-to-peer encrypted folder mount',
      };
    }
    return null;
  }

  function getUserMounts() {
    const attachments = Array.isArray(state.attachments) ? state.attachments : [];
    return attachments.filter(
      m => m.user_mount
        || m.target === '/mnt/cloud'
        || m.target.startsWith('/mnt/cloud/')
        || m.target.startsWith('/mnt/sysroots/'),
    );
  }

  function renderMountedHeader() {
    const attachments = Array.isArray(state.attachments) ? state.attachments : [];
    const sources = Array.isArray(state.sources) ? state.sources : [];
    const userMounts = getUserMounts();

    query('[data-count-user]').textContent = String(userMounts.length);
    query('[data-count-system]').textContent = String(attachments.length);
    query('[data-count-saved]').textContent = String(sources.length);
    query('[data-selected]').textContent = state.selected || '';
  }

  function renderMountedUser() {
    const userMounts = getUserMounts();

    // 1. Your mounts (clean card list)
    const cardsHost = query('[data-user-mounts]');
    const existingExt = cardsHost.querySelector('input[aria-label="Extension name"]');
    if (existingExt) extensionNameDraft = existingExt.value;
    cardsHost.replaceChildren();
    query('[data-empty]').hidden = userMounts.length > 0;
    cardsHost.hidden = userMounts.length === 0;
    const addTopBtn = query('[data-action="add-top"]');
    if (addTopBtn) {
      addTopBtn.hidden = activeSubview === 'user' && userMounts.length === 0;
    }

    for (const m of userMounts) {
      const card = document.createElement('article');
      card.className = 'mount-card';
      card.dataset.path = m.target;
      card.classList.toggle('selected', m.target === state.selected);

      const top = document.createElement('div');
      top.className = 'mount-card-top';

      const idWrap = document.createElement('div');
      idWrap.className = 'mount-card-id';
      const ico = document.createElement('div');
      ico.className = 'mount-card-ico';
      ico.append(makeIcon(m.fstype));

      const titles = document.createElement('div');
      titles.className = 'mount-card-titles';
      const titleEl = document.createElement('div');
      titleEl.className = 'mount-card-name';
      titleEl.textContent = basename(m.target);
      const pathBtn = makeButton(m.target, () => send({ t: 'select_mount', target: m.target }), 'mount-card-path');
      titles.append(titleEl, pathBtn);
      idWrap.append(ico, titles);

      const pills = document.createElement('div');
      pills.className = 'mount-pills';
      const storageClass = classifyStorageClass(m.fstype, m);
      if (storageClass) {
        pills.append(makePill(storageClass.label, storageClass.cls, storageClass.tooltip));
      }
      pills.append(makePill(m.read_only ? 'RO' : 'RW', m.read_only ? 'pill-ro' : 'pill-rw'));
      if (m.allow_other) pills.append(makePill('allow_other', 'pill-accent'));
      if (m.noexec) pills.append(makePill('noexec'));
      if (m.health && m.health !== 'connected') {
        pills.append(makePill(m.health, m.health === 'revoked' ? 'pill-danger' : 'pill-warn'));
      }
      if (m.uncertain_writes) {
        pills.append(makePill('uncertain writes', 'pill-warn'));
      }
      top.append(idWrap, pills);

      const meta = document.createElement('div');
      meta.className = 'mount-card-meta';
      const kindSpan = document.createElement('span');
      kindSpan.textContent = m.kind_label || m.fstype;
      meta.append(kindSpan);
      if (m.mode_str && m.mode_str !== '—') {
        meta.append(makePill(m.mode_str, 'pill-mono', 'POSIX directory mode'));
      }
      if (m.busy_summary) {
        meta.append(makePill(`busy: ${m.busy_summary}`, 'pill-warn', m.busy_summary));
      }

      const actions = document.createElement('div');
      actions.className = 'mount-card-actions';
      actions.append(makeButton('Open in Files', () => send({ t: 'open_in_files', target: m.target })));

      if (m.can_remount_rw) {
        const nextWritable = Boolean(m.read_only);
        actions.append(makeButton(
          nextWritable ? 'Remount RW' : 'Remount RO',
          () => send({ t: 'remount', target: m.target, writable: nextWritable }),
          '',
          nextWritable ? 'Switch mount to read-write' : 'Switch mount to read-only',
        ));
      }

      if (m.publishable) {
        actions.append(makeButton('Publish', () => {
          state.tab = 'publish';
          renderTabs();
          send({ t: 'select_tab', tab: 'publish' });
          if ([...exportForm.elements.source.options].some(o => o.value === m.target)) {
            exportForm.elements.source.value = m.target;
          }
        }));
      }

      if (m.can_unmount) {
        actions.append(makeButton(
          m.is_private_ext ? 'Deactivate' : 'Unmount',
          () => send({ t: 'unmount', target: m.target, lazy: false }),
          'danger-btn',
        ));
        if (m.busy_summary) {
          actions.append(makeButton(
            'Lazy unmount',
            () => send({ t: 'unmount', target: m.target, lazy: true }),
          ));
        }
      }

      card.append(top, meta, actions);

      if (m.can_activate_package && m.source_id) {
        const pkgRow = document.createElement('div');
        pkgRow.className = 'mount-pkg-row';
        const label = document.createElement('label');
        label.textContent = 'Extension name';
        const input = document.createElement('input');
        input.value = extensionNameDraft || 'tools';
        input.maxLength = 80;
        input.setAttribute('aria-label', 'Extension name');
        input.addEventListener('input', () => { extensionNameDraft = input.value; });
        label.append(input);
        pkgRow.append(label, makeButton('Activate package', () => {
          send({ t: 'activate_package', source_id: m.source_id, name: input.value });
        }));
        card.append(pkgRow);
      }

      cardsHost.append(card);
    }
  }

  function renderMountedSystem() {
    const attachments = Array.isArray(state.attachments) ? state.attachments : [];

    // 2. System view (full findmnt-style attachments table + Filesystems)
    const tbody = query('[data-mounts]');
    tbody.replaceChildren();
    for (const m of attachments) {
      const row = tbody.insertRow();
      row.dataset.path = m.target;
      row.classList.toggle('selected', m.target === state.selected);
      row.insertCell().append(makeButton(m.target, () => send({ t: 'select_mount', target: m.target })));
      const srcCell = row.insertCell();
      srcCell.append(document.createTextNode(m.kind_label || m.fstype));
      const rowClass = classifyStorageClass(m.fstype, m);
      if (rowClass) {
        srcCell.append(document.createTextNode(' '), makePill(rowClass.label, rowClass.cls, rowClass.tooltip));
      }
      row.insertCell().textContent = (m.options || []).join(',');
      row.insertCell().textContent = m.mode_str || '—';
      const busyCell = row.insertCell();
      busyCell.textContent = m.busy_summary || '';
      if (m.busy_summary) busyCell.setAttribute('data-tooltip', m.busy_summary);
    }

    const fsList = query('[data-filesystems]');
    fsList.replaceChildren();
    for (const f of (state.filesystems || [])) {
      const li = document.createElement('li');
      li.className = 'fs-item';
      const meta = document.createElement('div');
      meta.className = 'fs-meta';
      const fsHead = document.createElement('div');
      fsHead.className = 'fs-head';
      const strong = document.createElement('strong');
      strong.textContent = f.label || f.fstype;
      fsHead.append(strong);
      const fsClass = classifyStorageClass(f.fstype, f);
      if (fsClass) {
        fsHead.append(makePill(fsClass.label, fsClass.cls, fsClass.tooltip));
      }
      const sub = document.createElement('small');
      sub.textContent = `${f.fstype} · ${f.bfree} of ${f.blocks} blocks free`;
      meta.append(fsHead, sub);

      const barWrap = document.createElement('div');
      barWrap.className = 'fs-bar-wrap';
      const pct = f.blocks > 0 ? Math.min(100, Math.max(0, Math.round(((f.blocks - f.bfree) / f.blocks) * 100))) : 0;
      const bar = document.createElement('div');
      bar.className = 'fs-bar';
      const fill = document.createElement('span');
      fill.style.width = `${pct}%`;
      bar.append(fill);
      const pctLabel = document.createElement('small');
      pctLabel.textContent = `${pct}% used`;
      barWrap.append(bar, pctLabel);

      li.append(meta, barWrap);
      fsList.append(li);
    }
  }

  function renderMountedSaved() {
    const sources = Array.isArray(state.sources) ? state.sources : [];

    // 3. Saved sources view
    const srcList = query('[data-sources]');
    srcList.replaceChildren();
    query('[data-sources-empty]').hidden = sources.length > 0;
    for (const s of sources) {
      const li = document.createElement('li');
      li.className = 'source-item';

      const meta = document.createElement('div');
      meta.className = 'source-meta';
      const head = document.createElement('div');
      head.className = 'mount-share-head';
      const strong = document.createElement('strong');
      strong.textContent = s.label || s.kind;
      const stateClass = s.state === 'granted' ? 'pill-rw' : s.state === 'needs_renewal' ? 'pill-warn' : 'pill-ro';
      head.append(strong, makePill(s.state.replace(/_/g, ' '), stateClass));
      const sub = document.createElement('small');
      sub.textContent = `${s.kind} · ${s.id}`;
      meta.append(head, sub);

      const actions = document.createElement('div');
      actions.className = 'mount-actions';
      if (s.can_mount) {
        actions.append(makeButton('Mount', () => send({
          t: 'mount_existing_source',
          source_id: s.id,
          kind: s.kind,
          name: addForm.elements.name.value,
          writable: Boolean(s.writable),
          execute: Boolean(s.execute),
          allow_other: Boolean(addForm.elements.allow_other?.checked),
        }), 'primary'));
      }
      if (s.can_renew) {
        actions.append(makeButton('Renew & Mount', () => send({
          t: 'renew_and_mount',
          source_id: s.id,
          kind: s.kind,
          name: addForm.elements.name.value,
          writable: Boolean(s.writable),
          execute: Boolean(s.execute),
          allow_other: Boolean(addForm.elements.allow_other?.checked),
        }), 'primary'));
      }
      if (s.can_manage) {
        actions.append(makeButton('Forget', () => send({ t: 'forget_source', source_id: s.id })));
      }
      li.append(meta, actions);
      srcList.append(li);
    }
  }

  function renderPublish() {
    const publishable = (state.attachments || []).filter(a => a.publishable);
    const key = publishable.map(a => a.target).join('\0');
    const sourceSelect = exportForm.elements.source;
    if (key !== lastExportSourcesKey) {
      lastExportSourcesKey = key;
      const prev = sourceSelect.value;
      sourceSelect.replaceChildren();
      for (const m of publishable) {
        sourceSelect.add(new Option(m.target, m.target));
      }
      if ([...sourceSelect.options].some(opt => opt.value === prev)) {
        sourceSelect.value = prev;
      }
    }
    shareBtn.disabled = !sourceSelect.length || Boolean(state.submitting);

    const shares = query('[data-shares]');
    shares.replaceChildren();
    const exports = Array.isArray(state.exports) ? state.exports : [];
    for (const grant of exports) {
      const row = document.createElement('li');
      const info = document.createElement('div');
      const head = document.createElement('div');
      head.className = 'mount-share-head';
      const name = document.createElement('strong');
      name.textContent = grant.name;
      const transports = Array.isArray(grant.transports) ? grant.transports : [];
      const crossTab = transports.includes('relay') || transports.includes('p2p');
      const scopeLabel = crossTab ? 'cross-tab' : 'this tab only';
      head.append(name, makePill(scopeLabel, crossTab ? 'pill-rw' : 'pill-warn'));
      if (grant.active_clients > 0) {
        head.append(makePill(`${grant.active_clients} active`));
      }
      const detail = document.createElement('small');
      detail.textContent = `OS permissions${grant.password_protected ? ' or password' : ''} · until ${new Date(grant.expires_at).toLocaleTimeString()}`;
      const address = document.createElement('input');
      address.value = grant.address;
      address.readOnly = true;
      address.setAttribute('aria-label', 'Export address');
      address.addEventListener('click', () => address.select());
      const actions = document.createElement('div');
      actions.className = 'mount-actions';
      actions.append(
        makeButton('Copy address', () => send({ t: 'copy_address', address: address.value })),
        makeButton('Stop publishing', () => send({ t: 'revoke_export', id: grant.id })),
      );
      info.append(head, detail, address);
      row.append(info, actions);
      shares.append(row);
    }
    if (!shares.children.length) {
      shares.textContent = 'No directories published.';
    }
  }

  function applySnapshot(msg) {
    state = msg;
    if (msg.reset_forms) {
      addForm.reset();
      exportForm.reset();
      sharedForm.reset();
      query('[data-mount-path]').textContent = '/mnt/local/project';
      query('[data-shared-path]').textContent = '/mnt/shared/shared';
      setAddMode('host');
    }
    if (msg.add_mode && ['host', 'storage', 'share'].includes(msg.add_mode)) {
      setAddMode(msg.add_mode);
    }
    if (Array.isArray(msg.clear_fields)) {
      if (msg.clear_fields.includes('token')) addForm.elements.token.value = '';
      if (msg.clear_fields.includes('password')) sharedForm.elements.password.value = '';
      if (msg.clear_fields.includes('export_password')) exportForm.elements.password.value = '';
    }
    if (typeof msg.notice === 'string' && msg.notice.trim()) {
      showToast({
        text: msg.notice,
        kind: msg.notice_kind || 'info',
        detail: msg.notice_detail || '',
        action: msg.notice_action || null,
        target: msg.notice_target || null,
        seq: msg.notice_seq || 0,
      });
    } else {
      hideToast();
    }
    query('[data-selected]').textContent = state.selected || '';
    dirtyTabs.mounted = true;
    dirtyTabs.add = false;
    dirtyTabs.publish = true;
    dirtySubviews.user = true;
    dirtySubviews.system = true;
    dirtySubviews.saved = true;
    renderTabs();
    syncAddSourceUi();
  }

  function dispatch(msg) {
    if (!msg || typeof msg !== 'object') return;
    if (msg.t === 'chunk') {
      const { id, i, n, d } = msg;
      if (typeof id !== 'number' || typeof i !== 'number' || typeof n !== 'number' || typeof d !== 'string') return;
      if (n <= 0 || n > 256 || i < 0 || i >= n) return;
      let bucket = chunks.get(id);
      if (!bucket || bucket.parts.length !== n) {
        if (bucket) chunkBytes = Math.max(0, chunkBytes - bucket.bytes);
        bucket = { parts: new Array(n).fill(null), received: 0, bytes: 0 };
        chunks.set(id, bucket);
      }
      if (bucket.parts[i] !== null) return;
      const dBytes = utf8Encoder.encode(d).byteLength;
      if (chunkBytes + dBytes > MAX_ASSEMBLED_BYTES) {
        chunks.clear();
        chunkBytes = 0;
        return;
      }
      bucket.parts[i] = d;
      bucket.received += 1;
      bucket.bytes += dBytes;
      chunkBytes += dBytes;
      if (bucket.received === n) {
        chunks.delete(id);
        chunkBytes = Math.max(0, chunkBytes - bucket.bytes);
        try { dispatch(JSON.parse(bucket.parts.join(''))); } catch {}
      }
      return;
    }
    if (msg.t === 'snapshot') {
      applySnapshot(msg);
    } else if (msg.t === 'notice') {
      showToast({
        text: typeof msg.text === 'string' ? msg.text : '',
        kind: msg.kind || 'info',
        detail: msg.detail || '',
        seq: msg.seq || 0,
      });
      state.submitting = Boolean(msg.submitting);
      dirtyTabs.publish = true;
      syncAddSourceUi();
      flushActiveTab();
    } else if (msg.t === 'paste') {
      insertPastedText(msg.text);
    }
  }

  // Primary 3-tab bar + ARIA roving tabindex keyboard navigation.
  const tabs = [...root.querySelectorAll('[data-pane]')];
  for (const tab of tabs) {
    tab.addEventListener('click', () => {
      state.tab = tab.dataset.pane;
      renderTabs();
      send({ t: 'select_tab', tab: tab.dataset.pane });
    });
    tab.addEventListener('keydown', event => {
      const index = tabs.indexOf(tab);
      const next = ['ArrowRight', 'ArrowDown'].includes(event.key)
        ? (index + 1) % tabs.length
        : ['ArrowLeft', 'ArrowUp'].includes(event.key)
        ? (index + tabs.length - 1) % tabs.length
        : event.key === 'Home' ? 0
        : event.key === 'End' ? tabs.length - 1
        : null;
      if (next !== null) {
        event.preventDefault();
        tabs[next].focus();
        state.tab = tabs[next].dataset.pane;
        renderTabs();
        send({ t: 'select_tab', tab: tabs[next].dataset.pane });
      }
    });
  }

  // Sub-view pills (Your mounts | System | Saved)
  for (const pill of root.querySelectorAll('[data-subview]')) {
    pill.addEventListener('click', () => {
      activeSubview = pill.dataset.subview;
      renderSubviews();
    });
  }

  // Add / Connect mode pills
  for (const pill of root.querySelectorAll('[data-add-mode]')) {
    pill.addEventListener('click', () => {
      setAddMode(pill.dataset.addMode);
    });
  }

  // Host folder connection method toggle (Browser picker vs Local helper)
  for (const pill of root.querySelectorAll('[data-host-method]')) {
    pill.addEventListener('click', () => {
      preferLocalHelper = pill.dataset.hostMethod === 'helper';
      syncAddSourceUi();
    });
  }
  const copyHelperCmdBtn = query('[data-copy-helper-cmd]');
  if (copyHelperCmdBtn) {
    copyHelperCmdBtn.addEventListener('click', () => {
      const text = query('[data-helper-command]')?.textContent?.trim() || '';
      if (text) send({ t: 'copy_text', text });
    });
  }

  function openAddTab() {
    state.tab = 'add';
    renderTabs();
    send({ t: 'select_tab', tab: 'add' });
  }
  query('[data-action="add"]').addEventListener('click', openAddTab);
  query('[data-action="add-top"]').addEventListener('click', openAddTab);
  query('[data-action="refresh"]').addEventListener('click', () => send({ t: 'refresh' }));
  query('[data-action="sharing-refresh"]').addEventListener('click', () => send({ t: 'refresh' }));

  addForm.elements.writable.addEventListener('change', syncAddSourceUi);
  addForm.elements.execute.addEventListener('change', syncAddSourceUi);

  document.addEventListener('keydown', e => {
    if (e.isComposing || e.keyCode === 229 || e.altKey || !(e.metaKey || e.ctrlKey)) return;
    const k = e.key.toLowerCase();
    if (k === 'c' || k === 'x') {
      copyOrCutSelection(k === 'x');
    }
  });
  addForm.elements.name.addEventListener('input', () => {
    query('[data-mount-path]').textContent = '/mnt/local/' + addForm.elements.name.value;
  });

  function submitAdd(event) {
    event?.preventDefault?.();
    if (connectBtn.disabled || !state.ready_for_consent || !addForm.reportValidity() || state.submitting) return;
    const kind = addMode;
    const name = addForm.elements.name.value;
    const writable = addForm.elements.writable.checked;
    const execute = addForm.elements.execute.checked;
    const cloud = addForm.elements.cloud.checked;
    const allow_other = Boolean(addForm.elements.allow_other?.checked);
    hideToast();
    const useHelper = Boolean(state.helper_mode) || preferLocalHelper;
    if (kind === 'storage') {
      send({ t: 'mount_opfs', name, writable, execute, cloud, allow_other });
    } else if (useHelper) {
      send({
        t: 'mount_helper',
        name,
        url: addForm.elements.url.value,
        token: addForm.elements.token.value,
        writable,
        execute,
        cloud,
        allow_other,
      });
    } else {
      send({
        t: 'pick_host_folder',
        name,
        writable,
        execute,
        cloud,
        save: addForm.elements.save.checked,
        allow_other,
      });
    }
  }
  connectBtn.addEventListener('click', submitAdd);
  addForm.addEventListener('keydown', event => {
    if (event.key === 'Enter' && event.target instanceof HTMLInputElement) {
      event.preventDefault();
      submitAdd();
    }
  });

  function submitExport(event) {
    event?.preventDefault?.();
    if (!exportForm.reportValidity() || !exportForm.elements.source.value) return;
    hideToast();
    send({
      t: 'publish_export',
      source: exportForm.elements.source.value,
      subpath: exportForm.elements.path.value,
      name: exportForm.elements.name.value,
      seconds: Number(exportForm.elements.seconds.value) || 900,
      password: exportForm.elements.password.value,
    });
  }
  shareBtn.addEventListener('click', submitExport);
  exportForm.addEventListener('keydown', event => {
    if (event.key === 'Enter' && event.target instanceof HTMLInputElement) {
      event.preventDefault();
      submitExport();
    }
  });

  sharedForm.elements.name.addEventListener('input', () => {
    query('[data-shared-path]').textContent = '/mnt/shared/' + sharedForm.elements.name.value;
  });
  function submitShared(event) {
    event?.preventDefault?.();
    if (!sharedForm.reportValidity() || state.submitting) return;
    hideToast();
    send({
      t: 'connect_share',
      name: sharedForm.elements.name.value,
      address: sharedForm.elements.address.value.trim(),
      password: sharedForm.elements.password.value,
      writable: sharedForm.elements.writable.checked,
      execute: sharedForm.elements.execute.checked,
      allow_other: Boolean(sharedForm.elements.allow_other?.checked),
    });
  }
  connectShareBtn.addEventListener('click', submitShared);
  sharedForm.addEventListener('keydown', event => {
    if (event.key === 'Enter' && event.target instanceof HTMLInputElement) {
      event.preventDefault();
      submitShared();
    }
  });

  if (typeof ResizeObserver !== 'undefined') {
    const nav = query('.mount-nav');
    new ResizeObserver(entries => {
      nav.setAttribute('aria-orientation', entries[0].contentRect.width <= 720 ? 'horizontal' : 'vertical');
    }).observe(root);
  }

  window.gui.onmessage = raw => {
    try { dispatch(JSON.parse(raw)); } catch {}
  };

  setAddMode('host');
  send({ t: 'ready' });
})();
