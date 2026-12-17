// Delegated viewport-clamped hover & focus tooltip portal + shared UTF-8 chunked GUI transport.
// Pure DOM (createElement/textContent only), classic-script & ES-module safe.
(function () {
  if (typeof globalThis !== 'undefined' && !globalThis.__osGuiTransport) {
    const utf8 = new TextEncoder();
    const MAX_FRAME_BYTES = 4096;

    function utf8ByteLength(str) {
      return utf8.encode(String(str ?? '')).byteLength;
    }

    function jsonEscapedCodePointBytes(cp) {
      if (cp === 0x22 || cp === 0x5c || cp === 0x08 || cp === 0x0c || cp === 0x0a || cp === 0x0d || cp === 0x09) return 2;
      if (cp < 0x20 || (cp >= 0xd800 && cp <= 0xdfff)) return 6;
      if (cp < 0x80) return 1;
      if (cp < 0x800) return 2;
      if (cp < 0x10000) return 3;
      return 4;
    }

    function splitChunkFrames(seq, payload, maxFrameBytes = MAX_FRAME_BYTES) {
      const cap = Number.isInteger(maxFrameBytes) && maxFrameBytes >= 256 ? maxFrameBytes : MAX_FRAME_BYTES;
      const text = String(payload ?? '');
      if (utf8.encode(text).byteLength <= cap) {
        return [text];
      }
      const id = Number.isSafeInteger(seq) && seq >= 0 ? seq : 1;
      const targetSliceBytes = Math.max(64, cap - 96);
      const slices = [];
      let start = 0;
      while (start < text.length) {
        let end = start;
        let est = 0;
        while (end < text.length) {
          const cp = text.codePointAt(end);
          const step = cp > 0xffff ? 2 : 1;
          const b = jsonEscapedCodePointBytes(cp);
          if (est + b > targetSliceBytes && end > start) break;
          est += b;
          end += step;
        }
        // Verify exact serialized UTF-8 byte length including envelope overhead.
        while (end > start) {
          const candidate = text.slice(start, end);
          const probe = JSON.stringify({ t: 'chunk', id, i: slices.length, n: 999999, d: candidate });
          if (utf8.encode(probe).byteLength <= cap) break;
          // Back up by whole code point (never split a valid surrogate pair).
          end -= 1;
          if (end > start) {
            const hi = text.charCodeAt(end - 1);
            const lo = text.charCodeAt(end);
            if (hi >= 0xd800 && hi <= 0xdbff && lo >= 0xdc00 && lo <= 0xdfff) end -= 1;
          }
        }
        if (end <= start) {
          // Always make forward progress by at least one code point.
          const cp = text.codePointAt(start);
          end = start + (cp > 0xffff ? 2 : 1);
        }
        slices.push(text.slice(start, end));
        start = end;
      }
      const n = slices.length;
      return slices.map((d, i) => JSON.stringify({ t: 'chunk', id, i, n, d }));
    }

    function createJsonSender({
      sendFn = null,
      onError = null,
      maxFrameBytes = MAX_FRAME_BYTES,
      maxQueue = 1024,
      maxRetries = 250,
      retryDelayMs = 8,
    } = {}) {
      let outSeq = 0;
      const queue = [];
      let timer = null;
      let retryCount = 0;

      const deliverFrame = frame => {
        if (typeof sendFn === 'function') return sendFn(frame);
        if (typeof window !== 'undefined' && typeof window.gui?.send === 'function') {
          return window.gui.send(frame);
        }
        return 'ENOTCONN';
      };

      const dropBatch = batchId => {
        while (queue.length > 0 && queue[0].batchId === batchId) {
          queue.shift();
        }
      };

      const flush = () => {
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        while (queue.length > 0) {
          const entry = queue[0];
          const err = deliverFrame(entry.frame);
          if (err === 'EAGAIN') {
            retryCount += 1;
            if (retryCount > maxRetries) {
              retryCount = 0;
              dropBatch(entry.batchId);
              onError?.('Application transport busy — please try again.', 'EAGAIN');
              continue;
            }
            timer = setTimeout(flush, retryDelayMs);
            return;
          }
          retryCount = 0;
          if (err) {
            dropBatch(entry.batchId);
            const msg = err === 'E2BIG'
              ? 'Message exceeded the 4096-byte transport frame limit.'
              : `Could not deliver request to application (${err}).`;
            onError?.(msg, err);
            continue;
          }
          queue.shift();
        }
      };

      const send = msg => {
        let raw;
        try {
          raw = JSON.stringify(msg);
        } catch {
          onError?.('Could not serialize request payload.', 'EINVAL');
          return 'EINVAL';
        }
        if (typeof raw !== 'string') {
          onError?.('Could not serialize request payload.', 'EINVAL');
          return 'EINVAL';
        }
        const batchId = ++outSeq;
        const frames = splitChunkFrames(batchId, raw, maxFrameBytes);
        if (queue.length + frames.length > maxQueue) {
          onError?.('Too many pending requests — please wait a moment and retry.', 'EAGAIN');
          return 'EAGAIN';
        }
        for (const frame of frames) {
          queue.push({ batchId, frame });
        }
        if (timer === null) flush();
        return null;
      };

      return Object.freeze({
        send,
        flush,
        pendingCount: () => queue.length,
      });
    }

    globalThis.__osGuiTransport = Object.freeze({
      MAX_FRAME_BYTES,
      utf8ByteLength,
      splitChunkFrames,
      createJsonSender,
    });
  }

  if (typeof document === 'undefined' || !document.documentElement) return;
  if (document.documentElement.dataset.osTooltipsJs === '1') return;
  document.documentElement.dataset.osTooltipsJs = '1';

  const PORTAL_ID = 'os-tooltip-portal';
  let portal = null;
  let active = null;
  let describedEl = null;

  function ensurePortal(anchor) {
    if (!portal) {
      portal = document.createElement('div');
      portal.id = PORTAL_ID;
      portal.className = 'os-tooltip-portal';
      portal.setAttribute('role', 'tooltip');
      portal.setAttribute('aria-hidden', 'true');
    }
    const host = (anchor && typeof anchor.closest === 'function' && anchor.closest('dialog[open]'))
      || document.body
      || document.documentElement;
    if (host && portal.parentNode !== host) host.appendChild(portal);
    return portal;
  }

  function detachDescribedBy(el) {
    if (!el) return;
    const cur = (el.getAttribute('aria-describedby') || '').trim();
    if (!cur) return;
    const tokens = cur.split(/\s+/).filter(t => t && t !== PORTAL_ID);
    if (tokens.length > 0) el.setAttribute('aria-describedby', tokens.join(' '));
    else el.removeAttribute('aria-describedby');
  }

  function attachDescribedBy(el) {
    if (describedEl && describedEl !== el) detachDescribedBy(describedEl);
    describedEl = el || null;
    if (!el) return;
    const cur = (el.getAttribute('aria-describedby') || '').trim();
    const tokens = cur ? cur.split(/\s+/).filter(Boolean) : [];
    if (!tokens.includes(PORTAL_ID)) {
      tokens.push(PORTAL_ID);
      el.setAttribute('aria-describedby', tokens.join(' '));
    }
  }

  function findTrigger(node) {
    if (!node) return null;
    const el = node.nodeType === 1 ? node : node.parentElement;
    return el && typeof el.closest === 'function' ? el.closest('[data-tooltip]') : null;
  }

  function hide() {
    if (describedEl) {
      detachDescribedBy(describedEl);
      describedEl = null;
    }
    active = null;
    if (!portal) return;
    portal.classList.remove('is-visible');
    portal.setAttribute('aria-hidden', 'true');
  }

  function show(el) {
    if (!el || !el.isConnected) { hide(); return; }
    const text = (el.getAttribute('data-tooltip') || '').trim();
    if (!text) { hide(); return; }
    const tip = ensurePortal(el);
    active = el;
    attachDescribedBy(el);
    tip.textContent = text;
    tip.setAttribute('aria-hidden', 'false');
    tip.style.left = '0px';
    tip.style.top = '0px';

    const r = el.getBoundingClientRect();
    const tr = tip.getBoundingClientRect();
    const vw = window.innerWidth || document.documentElement.clientWidth || 0;
    const vh = window.innerHeight || document.documentElement.clientHeight || 0;
    const pad = 8;
    const gap = 8;

    let pos = el.getAttribute('data-tooltip-pos') === 'bottom' ? 'bottom' : 'top';
    if (pos === 'top' && r.top - gap - tr.height < pad && vh - r.bottom > r.top) pos = 'bottom';
    else if (pos === 'bottom' && r.bottom + gap + tr.height > vh - pad && r.top > vh - r.bottom) pos = 'top';

    const align = el.getAttribute('data-tooltip-align') || 'center';
    let left = align === 'start' ? r.left : align === 'end' ? r.right - tr.width : r.left + (r.width - tr.width) / 2;
    left = Math.max(pad, Math.min(left, Math.max(pad, vw - tr.width - pad)));
    let top = pos === 'bottom' ? r.bottom + gap : r.top - gap - tr.height;
    top = Math.max(pad, Math.min(top, Math.max(pad, vh - tr.height - pad)));

    tip.dataset.placement = pos;
    tip.style.left = Math.round(left) + 'px';
    tip.style.top = Math.round(top) + 'px';
    tip.classList.add('is-visible');
  }

  document.addEventListener('pointerenter', e => {
    const el = findTrigger(e.target);
    if (el) show(el);
  }, true);

  document.addEventListener('pointerleave', e => {
    if (active && e.target === active) hide();
  }, true);

  document.addEventListener('pointerover', e => {
    if (!active) return;
    if (!active.isConnected) { hide(); return; }
    const el = findTrigger(e.target);
    if (el !== active && active !== document.activeElement) {
      if (el) show(el);
      else hide();
    }
  }, true);

  document.addEventListener('focusin', e => {
    const el = findTrigger(e.target);
    if (el) show(el);
  }, true);

  document.addEventListener('focusout', e => {
    if (active && (e.target === active || !e.relatedTarget || !active.contains(e.relatedTarget))) hide();
  }, true);

  document.addEventListener('pointerdown', e => {
    const el = findTrigger(e.target);
    if (el && el.getAttribute('aria-disabled') === 'true') {
      show(el);
      return;
    }
    if (active && (!e.target || typeof active.contains !== 'function' || !active.contains(e.target))) hide();
  }, true);

  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && active) hide();
  }, true);

  document.addEventListener('scroll', () => { if (active) hide(); }, { capture: true, passive: true });
  window.addEventListener('resize', () => { if (active) hide(); }, { passive: true });
  window.addEventListener('blur', hide);
})();
