// Delegated viewport-clamped hover & focus tooltip portal.
// Pure DOM (createElement/textContent only), classic-script & ES-module safe.
(function () {
  if (typeof document === 'undefined' || !document.documentElement) return;
  if (document.documentElement.dataset.osTooltipsJs === '1') return;
  document.documentElement.dataset.osTooltipsJs = '1';

  let portal = null;
  let active = null;

  function ensurePortal(anchor) {
    if (!portal) {
      portal = document.createElement('div');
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

  function findTrigger(node) {
    if (!node) return null;
    const el = node.nodeType === 1 ? node : node.parentElement;
    return el && typeof el.closest === 'function' ? el.closest('[data-tooltip]') : null;
  }

  function hide() {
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
    if (active && (!e.target || typeof active.contains !== 'function' || !active.contains(e.target))) hide();
  }, true);

  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && active) hide();
  }, true);

  document.addEventListener('scroll', () => { if (active) hide(); }, { capture: true, passive: true });
  window.addEventListener('resize', () => { if (active) hide(); }, { passive: true });
  window.addEventListener('blur', hide);
})();
