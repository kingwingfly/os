(() => {
  'use strict';

  const MAX_ASSEMBLED_BYTES = 256 * 1024;
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const ICONS = {
    directory: ['directory', 'M3 7V5h6l2 2h10v13H3Z'],
    image: ['Image', 'M3 3h18v18H3ZM3 17l5-6 4 5 3-3 6 6M15 7h.01'],
    video: ['Video', 'M3 5h14v14H3ZM17 9l4-3v12l-4-3M8 9l4 3-4 3Z'],
    audio: ['Audio', 'M9 18V5l11-2v13M9 8l11-2M9 18a3 3 0 1 1-3-3h3M20 16a3 3 0 1 1-3-3h3'],
    game: ['Game', 'M6 7h12l3 11-3 1-4-4h-4l-4 4-3-1ZM6 11h6M9 8v6M16 10h.01M18 13h.01'],
    slides: ['Slides', 'M3 4h18v13H3ZM12 17v4M7 21h10M7 9h10M7 12h6'],
    markdown: ['Markdown', 'M3 4h18v16H3ZM6 15V9l3 3 3-3v6M17 9v6l-2-2M17 15l2-2'],
    pdf: ['PDF', 'M5 3h10l4 4v14H5ZM14 3v5h5M8 12h8M8 16h6'],
    archive: ['Archive', 'M4 4h16v4H4ZM5 8v12h14V8M10 12h4M12 3v1M12 9v2M12 13v2'],
    text: ['Text file', 'M5 3h10l4 4v14H5ZM14 3v5h5M8 12h8M8 16h6'],
  };

  const iconTemplates = new Map();
  function makeIcon(kind, directory) {
    const key = directory ? 'directory' : (ICONS[kind] ? kind : 'text');
    let template = iconTemplates.get(key);
    if (!template) {
      const [label, d] = ICONS[key];
      const svg = document.createElementNS(SVG_NS, 'svg');
      svg.setAttribute('class', 'file-icon');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '1.5');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('stroke-linejoin', 'round');
      svg.setAttribute('role', 'img');
      svg.setAttribute('aria-label', label);
      const path = document.createElementNS(SVG_NS, 'path');
      path.setAttribute('d', d);
      svg.appendChild(path);
      if (typeof svg.cloneNode === 'function') {
        iconTemplates.set(key, svg);
        template = svg;
      } else {
        return svg;
      }
    }
    return template.cloneNode(true);
  }

  const upBtn = document.querySelector('.files-up');
  const homeBtn = document.querySelector('.files-home');
  const locationInput = document.querySelector('.location');
  const refreshBtn = document.querySelector('.files-refresh');
  const uploadBtn = document.querySelector('.files-upload');
  const mountsBtn = document.querySelector('.files-mounts');
  const noticeEl = document.querySelector('.file-notice');
  const toastEl = document.querySelector('[data-toast]');
  const toastCloseBtn = document.querySelector('[data-toast-close]');
  const progressBox = document.querySelector('.file-progress');
  const progressPre = progressBox.querySelector('pre');
  const progressActionBtn = progressBox.querySelector('.progress-action');
  const filesEl = document.querySelector('.files');

  function setNotice(text) {
    const clean = typeof text === 'string' ? text.trim() : '';
    noticeEl.textContent = clean;
    if (toastEl) toastEl.hidden = clean.length === 0;
  }
  toastCloseBtn?.addEventListener('click', () => setNotice(''));

  let currentCwd = '/';
  let editing = false;
  let uploading = false;
  let renderSeq = 0;
  let measureRaf = 0;
  let lastRenderState = null;
  const scrollPositions = new Map();
  const rowActions = new WeakMap();

  filesEl.addEventListener('click', e => {
    const btn = e.target?.closest?.('button.file');
    if (!btn || (typeof filesEl.contains === 'function' && !filesEl.contains(btn))) return;
    const action = rowActions.get(btn);
    if (!action) return;
    if (action.denied || btn.getAttribute('aria-disabled') === 'true') {
      setNotice(action.refusal || action.title || `Permission denied: ${action.name || ''}`.trim());
      return;
    }
    if (action.up) send({ t: 'up' });
    else send({ t: 'open', name: action.name });
  });

  // Bounded chunk reassembler matching gui_doc::chunk_document_message.
  const chunks = new Map();
  let chunkBytes = 0;
  const utf8 = new TextEncoder();

  function formatByteSize(bytes) {
    const n = Number(bytes);
    if (!Number.isFinite(n) || n < 0) return '';
    if (n < 1024) return `${Math.round(n)} B`;
    const units = ['KiB', 'MiB', 'GiB', 'TiB'];
    let v = n / 1024;
    let idx = 0;
    while (v >= 1024 && idx < units.length - 1) {
      v /= 1024;
      idx += 1;
    }
    return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[idx]}`;
  }

  function formatDecimalKbLabel(kb) {
    const units = ['KB', 'MB', 'GB', 'TB'];
    let v = kb;
    let idx = 0;
    while (v >= 1000 && idx < units.length - 1) {
      v /= 1000;
      idx += 1;
    }
    return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[idx]}`;
  }

  function formatEntrySize(entry) {
    if (!entry || entry.directory) return '';
    if (typeof entry.size === 'number' && Number.isFinite(entry.size) && entry.size >= 0) {
      return formatByteSize(entry.size);
    }
    const raw = typeof entry.size_label === 'string' ? entry.size_label.trim() : '';
    if (!raw) return '';
    const kbMatch = /^(\d+(?:\.\d+)?)\s*KB$/i.exec(raw);
    if (kbMatch) {
      const kb = Number(kbMatch[1]);
      // Only upscale >= 1000 KB; keep sub-1000 KB labels verbatim so rounded "0.0 KB"
      // (e.g. a 49-byte file from Rust) is never fabricated as "0 B".
      if (Number.isFinite(kb) && kb >= 1000) {
        return formatDecimalKbLabel(kb);
      }
      return raw;
    }
    return raw;
  }

  function isLikelyReadOnlyPath(path) {
    const p = typeof path === 'string' ? path.replace(/\/+$/, '') || '/' : '/';
    return p === '/usr' || p.startsWith('/usr/')
      || p === '/etc' || p.startsWith('/etc/')
      || p === '/opt' || p.startsWith('/opt/')
      || p === '/proc' || p.startsWith('/proc/')
      || p === '/sys' || p.startsWith('/sys/')
      || p === '/dev' || p.startsWith('/dev/');
  }

  const guiSender = globalThis.__osGuiTransport?.createJsonSender({
    onError: msg => setNotice(msg),
  }) ?? null;

  function send(msg) {
    if (guiSender) {
      guiSender.send(msg);
      return;
    }
    const raw = JSON.stringify(msg);
    const err = window.gui?.send(raw);
    if (err) setNotice(`Could not send request (${err}).`);
  }

  function measureNames() {
    const nodes = filesEl.querySelectorAll('.filename');
    const len = nodes.length;
    if (len === 0) return;
    // Pass 1 (read-only): read all layout widths in a single forced layout.
    const extras = new Int32Array(len);
    for (let i = 0; i < len; i++) {
      const el = nodes[i];
      extras[i] = Math.ceil(el.scrollWidth - el.clientWidth);
    }
    // Pass 2 (write-only): batch all DOM/style mutations without layout reads.
    for (let i = 0; i < len; i++) {
      const el = nodes[i];
      const extra = extras[i];
      if (extra > 2) {
        if (el.dataset.overflow !== '') el.dataset.overflow = '';
        el.style.setProperty('--overflow', `-${extra}px`);
        el.style.setProperty('--duration', `${Math.min(18, Math.max(4, extra / 28 + 2.5)).toFixed(1)}s`);
      } else if ('overflow' in el.dataset) {
        delete el.dataset.overflow;
        el.style.removeProperty('--overflow');
        el.style.removeProperty('--duration');
      }
    }
  }

  function scheduleMeasureNames() {
    if (measureRaf) return;
    measureRaf = requestAnimationFrame(() => {
      measureRaf = 0;
      measureNames();
    });
  }

  function sameEntries(prev, next) {
    if (!prev || prev.length !== next.length) return false;
    for (let i = 0; i < next.length; i++) {
      const a = prev[i];
      const b = next[i];
      if (
        a.name !== b.name
        || Boolean(a.directory) !== Boolean(b.directory)
        || (a.kind || 'text') !== (b.kind || 'text')
        || (a.link ?? null) !== (b.link ?? null)
        || Boolean(a.denied) !== Boolean(b.denied)
        || (a.refusal || '') !== (b.refusal || '')
        || (a.title || '') !== (b.title || '')
        || (a.size_label || '') !== (b.size_label || '')
      ) {
        return false;
      }
    }
    return true;
  }

  function updateProgress(text, isUploading) {
    uploading = Boolean(isUploading);
    uploadBtn.disabled = uploading;
    const str = typeof text === 'string' ? text : '';
    progressPre.textContent = str;
    progressBox.hidden = str.length === 0;
    if (uploading) {
      progressActionBtn.textContent = 'Cancel';
      progressActionBtn.removeAttribute('aria-label');
    } else {
      progressActionBtn.textContent = '×';
      progressActionBtn.setAttribute('aria-label', 'Dismiss');
    }
  }

  function renderState(msg) {
    const prevCwd = currentCwd;
    if (filesEl.clientHeight > 0 && prevCwd) {
      scrollPositions.set(prevCwd, {
        top: filesEl.scrollTop,
        left: filesEl.scrollLeft,
      });
    }

    const nextCwd = typeof msg.cwd === 'string' ? msg.cwd : '/';
    const targetScroll = msg.keep_scroll && nextCwd === prevCwd
      ? { top: filesEl.scrollTop, left: filesEl.scrollLeft }
      : (scrollPositions.get(nextCwd) || { top: 0, left: 0 });
    if (msg.keep_scroll && nextCwd === prevCwd) {
      scrollPositions.set(nextCwd, targetScroll);
    }

    currentCwd = nextCwd;
    if (upBtn) upBtn.disabled = nextCwd === '/';
    if (!editing || nextCwd !== prevCwd) {
      editing = false;
      locationInput.value = nextCwd;
    }

    if (typeof msg.notice === 'string') {
      setNotice(msg.notice);
    }

    const entries = Array.isArray(msg.entries) ? msg.entries : [];
    const errText = typeof msg.error === 'string' ? msg.error : '';
    const canUp = Boolean(msg.can_up);

    if (
      lastRenderState
      && lastRenderState.cwd === nextCwd
      && lastRenderState.canUp === canUp
      && lastRenderState.errText === errText
      && sameEntries(lastRenderState.entries, entries)
    ) {
      return;
    }
    lastRenderState = {
      cwd: nextCwd,
      canUp,
      errText,
      entries: entries.map(e => ({
        name: e.name,
        directory: Boolean(e.directory),
        kind: e.kind || 'text',
        link: e.link ?? null,
        denied: Boolean(e.denied),
        refusal: typeof e.refusal === 'string' ? e.refusal : '',
        title: e.title || '',
        size_label: e.size_label || '',
      })),
    };

    const frag = document.createDocumentFragment();
    if (canUp) {
      const upRow = document.createElement('button');
      upRow.type = 'button';
      upRow.className = 'file';
      upRow.dataset.kind = 'directory';
      const iconWrap = document.createElement('span');
      iconWrap.className = 'file-kind';
      iconWrap.appendChild(makeIcon('directory', true));
      const label = document.createElement('span');
      label.textContent = '../';
      upRow.append(iconWrap, label);
      rowActions.set(upRow, { up: true });
      frag.appendChild(upRow);
    }

    for (const entry of entries) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'file';
      if (entry.link != null) btn.classList.add('link');
      if (entry.denied) {
        btn.classList.add('denied');
        btn.setAttribute('aria-disabled', 'true');
      }
      btn.dataset.kind = entry.directory ? 'directory' : (entry.kind || 'text');
      if (entry.title) btn.setAttribute('data-tooltip', entry.title);

      const iconWrap = document.createElement('span');
      iconWrap.className = 'file-kind';
      iconWrap.appendChild(makeIcon(entry.kind, entry.directory));

      const nameWrap = document.createElement('span');
      nameWrap.className = 'filename';
      const nameText = document.createElement('span');
      nameText.className = 'filename-text';
      nameText.textContent = entry.directory ? `${entry.name}/` : entry.name;
      nameWrap.appendChild(nameText);

      const sizeEl = document.createElement('span');
      sizeEl.className = 'file-size';
      sizeEl.textContent = formatEntrySize(entry);

      btn.append(iconWrap, nameWrap, sizeEl);
      rowActions.set(btn, {
        up: false,
        name: entry.name,
        denied: Boolean(entry.denied),
        refusal: typeof entry.refusal === 'string' ? entry.refusal : '',
        title: entry.title || '',
      });
      frag.appendChild(btn);
    }

    const errEl = document.createElement('p');
    errEl.className = 'directory-error';
    errEl.setAttribute('role', 'status');
    errEl.textContent = errText;
    frag.appendChild(errEl);

    if (entries.length === 0 && !errText) {
      const emptyEl = document.createElement('p');
      emptyEl.className = 'empty';
      emptyEl.textContent = isLikelyReadOnlyPath(nextCwd)
        ? 'This directory is empty.'
        : 'This directory is empty. Drop files here, or upload some.';
      frag.appendChild(emptyEl);
    }

    filesEl.replaceChildren(frag);
    const seq = ++renderSeq;
    requestAnimationFrame(() => {
      if (renderSeq !== seq) return;
      filesEl.scrollLeft = targetScroll.left;
      filesEl.scrollTop = targetScroll.top;
      measureNames();
    });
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
      const dBytes = utf8.encode(d).byteLength;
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
        try {
          dispatch(JSON.parse(bucket.parts.join('')));
        } catch {
          // Ignore malformed reassembled payload.
        }
      }
      return;
    }
    switch (msg.t) {
      case 'state':
        renderState(msg);
        break;
      case 'notice':
        setNotice(typeof msg.text === 'string' ? msg.text : '');
        if (!editing) {
          locationInput.value = currentCwd;
        }
        break;
      case 'progress':
        updateProgress(msg.text, msg.uploading);
        break;
      case 'focus':
        break;
      case 'paste':
        if (typeof msg.text === 'string' && msg.text) {
          const el = document.activeElement;
          if ((el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) && !el.disabled && !el.readOnly) {
            const clean = el instanceof HTMLInputElement ? msg.text.replace(/[\r\n]+/g, '') : msg.text;
            const start = el.selectionStart ?? el.value.length;
            const end = el.selectionEnd ?? el.value.length;
            el.setRangeText(clean, start, end, 'end');
            el.dispatchEvent(new Event('input', { bubbles: true }));
          }
        }
        break;
      default:
        break;
    }
  }

  locationInput.addEventListener('input', () => {
    editing = true;
  });
  locationInput.addEventListener('keydown', e => {
    if (e.isComposing) return;
    if (e.key === 'Enter') {
      e.preventDefault();
      editing = false;
      const typed = locationInput.value.trim();
      if (typed) send({ t: 'nav', path: typed });
      else locationInput.value = currentCwd;
    } else if (e.key === 'Escape') {
      e.preventDefault();
      editing = false;
      locationInput.value = currentCwd;
    }
  });
  locationInput.addEventListener('blur', () => {
    editing = false;
    locationInput.value = currentCwd;
  });

  upBtn?.addEventListener('click', () => {
    if (currentCwd === '/') return;
    editing = false;
    send({ t: 'up' });
  });
  homeBtn?.addEventListener('click', () => {
    editing = false;
    send({ t: 'nav', path: '~' });
  });
  refreshBtn.addEventListener('click', () => {
    editing = false;
    locationInput.value = currentCwd;
    send({ t: 'refresh' });
  });
  uploadBtn.addEventListener('click', () => {
    send({ t: 'upload' });
  });
  mountsBtn.addEventListener('click', () => {
    send({ t: 'open_mounts' });
  });
  progressActionBtn.addEventListener('click', () => {
    if (uploading) send({ t: 'cancel_upload' });
    else send({ t: 'dismiss_progress' });
  });

  document.addEventListener('keydown', e => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === 'F5' && !e.ctrlKey && !e.metaKey && !e.altKey) {
      e.preventDefault();
      editing = false;
      locationInput.value = currentCwd;
      send({ t: 'refresh' });
      return;
    }
    if (!e.altKey && (e.metaKey || e.ctrlKey)) {
      const k = e.key.toLowerCase();
      if (k === 'c' || k === 'x') {
        const el = document.activeElement;
        let text = '';
        if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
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
      }
    }
  });

  if (typeof ResizeObserver !== 'undefined') {
    new ResizeObserver(() => scheduleMeasureNames()).observe(filesEl);
  }

  let receivedState = false;
  let readyRetries = 0;
  let readyRetryTimer = null;

  window.gui.onmessage = raw => {
    if (raw === 'EACCES') {
      if (!receivedState && readyRetries < 30 && readyRetryTimer === null) {
        readyRetries++;
        readyRetryTimer = setTimeout(() => {
          readyRetryTimer = null;
          if (!receivedState) send({ t: 'ready' });
        }, 150);
      } else if (!receivedState && readyRetries >= 30) {
        setNotice('Could not connect to Files service. Click Refresh to retry.');
        if (filesEl.childNodes.length === 0) {
          const wrap = document.createElement('div');
          wrap.className = 'directory-error';
          wrap.setAttribute('role', 'alert');
          const p = document.createElement('p');
          p.textContent = 'Could not load directory listing.';
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.textContent = 'Retry';
          btn.addEventListener('click', () => {
            readyRetries = 0;
            setNotice('');
            send({ t: 'ready' });
          });
          wrap.append(p, btn);
          filesEl.replaceChildren(wrap);
        }
      }
      return;
    }
    try {
      const msg = JSON.parse(raw);
      if (msg?.t === 'state' || msg?.t === 'chunk') {
        receivedState = true;
        if (readyRetryTimer !== null) {
          clearTimeout(readyRetryTimer);
          readyRetryTimer = null;
        }
      }
      dispatch(msg);
    } catch {
      // Ignore invalid host message.
    }
  };

  send({ t: 'ready' });
})();
