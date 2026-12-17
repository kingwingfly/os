(() => {
  'use strict';

  const MAX_ASSEMBLED_BYTES = 512 * 1024;
  const MAX_CACHED_PDF_FRAMES = 16;
  const root = document.getElementById('present-app');
  if (!root) return;

  const chunks = new Map();
  const pdfFrames = new Map(); // `${docId}:${pageIdx}` -> { width, height, imageData }
  let activePdfDocId = 0;
  let snapshot = null;
  let peopleOpen = false;
  let notesOpen = false;
  let liveMenuOpen = false;
  let liveTimer = null;
  let noticeTimer = null;

  const q = sel => root.querySelector(sel);

  function formatElapsed(ms) {
    const secs = Math.max(0, Math.floor(ms / 1000));
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }

  function syncLiveClock() {
    const ls = snapshot?.room?.live_sound;
    const stopBtn = q('[data-stop-live]');
    if (!ls?.active || !stopBtn) {
      if (liveTimer) {
        clearInterval(liveTimer);
        liveTimer = null;
      }
      return;
    }
    const elapsed = ls.since_ms > 0 ? Math.max(0, Date.now() - ls.since_ms) : 0;
    stopBtn.textContent = `● ${formatElapsed(elapsed)}`;
    if (!liveTimer) {
      liveTimer = setInterval(syncLiveClock, 500);
    }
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

  function showToast(kind, text) {
    const isErr = kind === 'error';
    const box = q(isErr ? '[data-error-toast]' : '[data-notice-toast]');
    const span = q(isErr ? '[data-error]' : '[data-notice]');
    if (!box || !span) return;
    span.textContent = text ? String(text) : '';
    box.hidden = !text;
    if (!isErr && text) {
      if (noticeTimer) clearTimeout(noticeTimer);
      noticeTimer = setTimeout(() => { box.hidden = true; }, 4000);
    }
  }

  function el(tag, className, text) {
    const n = document.createElement(tag);
    if (className) n.className = className;
    if (text != null) n.textContent = String(text);
    return n;
  }

  function deckKindLabel(path) {
    const lower = String(path || '').toLowerCase();
    if (lower.endsWith('.pdf')) return { tag: 'PDF', cls: 'deck-kind-pdf' };
    if (lower.endsWith('.slides.md') || lower.endsWith('.slides')) return { tag: 'SLIDES', cls: 'deck-kind-slides' };
    return { tag: 'MD', cls: 'deck-kind-md' };
  }

  function shortDeckName(path) {
    const parts = String(path || '').split('/');
    return parts[parts.length - 1] || path;
  }

  function paintCurrentPdfPage() {
    const room = snapshot?.room;
    const pdfStage = q('[data-pdf-stage]');
    const pdfCanvas = q('[data-pdf-canvas]');
    const pdfLoading = q('[data-pdf-loading]');
    if (!pdfStage || !pdfCanvas || !pdfLoading) return;
    if (!room || room.format !== 'pdf') {
      pdfStage.hidden = true;
      return;
    }
    pdfStage.hidden = false;
    const totalPages = room.pdf_pages || 0;
    const pageIdx = totalPages > 0 ? Math.max(0, Math.min(totalPages - 1, room.column || 0)) : 0;
    const docId = room.pdf_doc_id || 0;
    const frame = docId ? pdfFrames.get(`${docId}:${pageIdx}`) : null;
    if (frame) {
      if (pdfCanvas.width !== frame.width || pdfCanvas.height !== frame.height) {
        pdfCanvas.width = frame.width;
        pdfCanvas.height = frame.height;
      }
      const ctx = pdfCanvas.getContext('2d');
      if (ctx) {
        ctx.putImageData(frame.imageData, 0, 0);
      }
      pdfCanvas.setAttribute('aria-label', `PDF page ${pageIdx + 1} of ${totalPages || 1}`);
      pdfCanvas.hidden = false;
      pdfLoading.hidden = true;
    } else {
      pdfCanvas.hidden = true;
      pdfLoading.textContent = docId ? `Rendering page ${pageIdx + 1}…` : 'Opening PDF…';
      pdfLoading.hidden = !room.pdf_loading && docId > 0 && totalPages === 0;
      if (room.pdf_loading || !docId) pdfLoading.hidden = false;
    }
  }

  function renderLobby(snap) {
    const rooms = snap.rooms || [];
    const decks = snap.decks || [];
    const authenticated = Boolean(snap.authenticated);
    const cloudUser = snap.cloud_user || '';

    const authBadge = q('[data-auth-badge]');
    const authHint = q('[data-auth-hint]');
    if (authBadge) {
      authBadge.textContent = authenticated ? `Cloud: ${cloudUser || 'signed in'}` : 'Guest · Sign in to host';
      authBadge.dataset.state = authenticated ? 'authed' : 'guest';
    }
    if (authHint) {
      authHint.hidden = authenticated;
    }
    const hostBtn = q('[data-host-btn]');
    if (hostBtn) {
      hostBtn.disabled = !authenticated;
      hostBtn.textContent = authenticated ? 'Start Presentation' : 'Sign in to Host';
    }

    const deckPicker = q('[data-deck-picker]');
    const deckChips = q('[data-deck-chips]');
    const pathInput = q('[data-host-form] input[name="path"]');
    if (deckPicker && deckChips) {
      deckChips.replaceChildren();
      deckPicker.hidden = decks.length === 0;
      const currentVal = (pathInput?.value || '').trim();
      for (const p of decks) {
        const chip = el('button', 'deck-chip');
        chip.type = 'button';
        chip.dataset.deckPath = p;
        chip.setAttribute('data-tooltip', p);
        if (currentVal && currentVal === p) chip.classList.add('selected');
        const kind = deckKindLabel(p);
        chip.append(
          el('span', `deck-kind ${kind.cls}`, kind.tag),
          el('span', 'deck-chip-name', shortDeckName(p)),
        );
        chip.addEventListener('click', () => {
          if (pathInput) {
            pathInput.value = p;
            pathInput.focus();
          }
          for (const c of deckChips.querySelectorAll('.deck-chip')) {
            c.classList.toggle('selected', c.dataset.deckPath === p);
          }
          showToast('error', '');
        });
        deckChips.append(chip);
      }
    }

    const list = q('[data-room-list]');
    const empty = q('[data-rooms-empty]');
    const count = q('[data-room-count]');
    count.textContent = String(rooms.length);
    list.replaceChildren();
    empty.hidden = rooms.length > 0;
    for (const r of rooms) {
      const li = el('li', 'room-item');
      const meta = el('div', 'room-meta');
      meta.append(
        el('div', 'room-title', `${r.name} — ${r.title}`),
        el('div', 'room-details', `Host: ${r.owner} · ${r.access} · ${r.peers} online`),
      );
      const btn = el('button', 'btn btn-sm btn-primary', 'Join');
      btn.type = 'button';
      btn.dataset.joinRoom = r.name;
      btn.addEventListener('click', () => send({ t: 'join_room', room: r.name }));
      li.append(meta, btn);
      list.append(li);
    }
  }

  function renderStage(room) {
    const badge = q('[data-room-badge]');
    const role = q('[data-role-badge]');
    const counter = q('[data-slide-counter]');
    const prevBtn = q('[data-prev-slide]');
    const nextBtn = q('[data-next-slide]');
    const upBtn = q('[data-up-slide]');
    const downBtn = q('[data-down-slide]');
    const ownerControls = q('[data-owner-controls]');
    const audienceControls = q('[data-audience-controls]');
    const accessSelect = q('[data-access-select]');
    const peerCount = q('[data-peer-count]');
    const reqBadge = q('[data-req-badge]');
    const askBtn = q('[data-ask-speak]');
    const endedBanner = q('[data-ended-banner]');
    const endedText = q('[data-ended-text]');
    const canvas = q('[data-slide-canvas]');
    const pdfStage = q('[data-pdf-stage]');
    const notesBtn = q('[data-toggle-notes]');
    const notesDrawer = q('[data-notes-drawer]');
    const notesBody = q('[data-notes-body]');
    const peopleBtn = q('[data-toggle-people]');
    const peopleDrawer = q('[data-people-drawer]');

    const isPdf = room.format === 'pdf';
    if (!isPdf) {
      pdfFrames.clear();
      activePdfDocId = 0;
    } else if (room.pdf_doc_id && room.pdf_doc_id !== activePdfDocId) {
      const keepPrefix = `${room.pdf_doc_id}:`;
      for (const key of Array.from(pdfFrames.keys())) {
        if (!key.startsWith(keepPrefix)) pdfFrames.delete(key);
      }
      activePdfDocId = room.pdf_doc_id;
    }

    badge.textContent = `Room: ${room.name} (${room.access})`;
    const isFollowing = room.following !== false;
    if (room.is_owner) {
      role.textContent = 'Host';
    } else if (room.writable) {
      role.textContent = `Co-presenting · ${room.owner}`;
    } else if (isFollowing) {
      role.textContent = `Following ${room.owner}`;
    } else {
      role.textContent = `Browsing · ${room.owner}`;
    }

    let totalCols = 1;
    let col = 0;
    let totalRows = 1;
    let row = 0;
    let slide = null;

    if (isPdf) {
      totalCols = room.pdf_pages || 1;
      col = Math.max(0, Math.min(totalCols - 1, room.column || 0));
      counter.textContent = room.pdf_pages > 0 ? `${col + 1} / ${totalCols}` : '…';
    } else {
      totalCols = room.slides.length || 1;
      col = Math.max(0, Math.min(totalCols - 1, room.column || 0));
      const colSlides = room.slides[col] || [];
      totalRows = colSlides.length || 1;
      row = Math.max(0, Math.min(totalRows - 1, room.row || 0));
      slide = colSlides[row] || { html: '<p>Empty deck</p>', notes: '' };
      counter.textContent = totalRows > 1
        ? `${col + 1}.${row + 1} / ${totalCols}`
        : `${col + 1} / ${totalCols}`;
    }

    // All connected peers can step through slides/pages (presenters broadcast; viewers browse freely).
    const canNav = !room.ended;
    prevBtn.hidden = !canNav;
    nextBtn.hidden = !canNav;
    prevBtn.disabled = col <= 0;
    nextBtn.disabled = col >= totalCols - 1 || (isPdf && room.pdf_pages === 0);
    upBtn.hidden = isPdf || !canNav || totalRows <= 1;
    downBtn.hidden = isPdf || !canNav || totalRows <= 1;
    upBtn.disabled = row <= 0;
    downBtn.disabled = row >= totalRows - 1;

    const followBtn = q('[data-follow-host]');
    if (followBtn) {
      const showFollow = !room.writable && !isFollowing && !room.ended;
      followBtn.hidden = !showFollow;
      if (showFollow) {
        const hc = (room.host_column || 0) + 1;
        const hr = room.host_row || 0;
        const pos = !isPdf && hr > 0 ? `${hc}.${hr + 1}` : `${hc}`;
        followBtn.textContent = `Back to host (${pos})`;
      }
    }

    ownerControls.hidden = !room.is_owner;
    if (room.is_owner) {
      accessSelect.value = room.access;
      peerCount.textContent = String(room.peers.length || 1);
      const nReq = room.requests.length;
      reqBadge.hidden = nReq === 0;
      reqBadge.textContent = String(nReq);
      peopleBtn?.classList.toggle('btn-active', peopleOpen);
    }

    audienceControls.hidden = room.is_owner || room.writable || Boolean(room.ended);
    if (!audienceControls.hidden && askBtn) {
      const asked = Boolean(room.asked);
      askBtn.textContent = asked ? 'Cancel request' : 'Ask to speak';
      askBtn.setAttribute('aria-pressed', String(asked));
      askBtn.classList.toggle('btn-primary', !asked);
      askBtn.classList.toggle('btn-pending', asked);
    }

    const liveWrap = q('[data-live-audio-wrap]');
    const goLiveBtn = q('[data-go-live-btn]');
    const liveMenu = q('[data-live-menu]');
    const stopLiveBtn = q('[data-stop-live]');
    const liveNote = q('[data-live-note]');
    const ls = room.live_sound || null;
    const canGoLive = Boolean(room.writable && !room.ended);
    if (liveWrap) {
      liveWrap.hidden = !canGoLive && !(ls && ls.note);
      const active = Boolean(ls?.active);
      if (active) liveMenuOpen = false;
      goLiveBtn.hidden = !canGoLive || active;
      goLiveBtn.setAttribute('aria-expanded', String(liveMenuOpen && !goLiveBtn.hidden));
      liveMenu.hidden = !liveMenuOpen || goLiveBtn.hidden;
      stopLiveBtn.hidden = !active;
      const noteText = ls?.note ? String(ls.note) : '';
      liveNote.textContent = noteText;
      liveNote.hidden = !noteText;
      syncLiveClock();
    }

    const listenBtn = q('[data-listen-btn]');
    if (listenBtn) {
      const canListen = Boolean(!ls?.active && room.room_audio && !room.ended);
      listenBtn.hidden = !canListen;
      listenBtn.textContent = room.listening ? 'Stop listening' : 'Listen live';
      listenBtn.classList.toggle('btn-primary', !room.listening);
      listenBtn.classList.toggle('btn-active', Boolean(room.listening));
    }

    endedBanner.hidden = !room.ended;
    if (room.ended) {
      endedText.textContent = room.ended;
    }

    if (isPdf) {
      canvas.hidden = true;
      pdfStage.hidden = false;
      paintCurrentPdfPage();
      notesBtn.hidden = true;
      notesDrawer.hidden = true;
    } else {
      pdfStage.hidden = true;
      canvas.hidden = false;
      // Slide HTML is strictly sanitized in Rust (`ammonia` + Mermaid SVG allowlist) before emission.
      canvas.innerHTML = slide.html || '';
      const hasNotes = Boolean(slide.notes && slide.notes.trim());
      notesBtn.hidden = !hasNotes;
      notesBtn.classList.toggle('btn-active', hasNotes && notesOpen);
      notesDrawer.hidden = !(hasNotes && notesOpen);
      notesBody.textContent = slide.notes || '';
    }

    peopleDrawer.hidden = !(room.is_owner && peopleOpen);
    if (room.is_owner) {
      renderPeople(room);
    }
  }

  function renderPeople(room) {
    const cohostList = q('[data-cohost-list]');
    cohostList.replaceChildren();
    for (const w of room.writers) {
      const li = el('li', 'chip-row');
      li.append(el('span', null, w.username));
      const rm = el('button', 'btn btn-sm btn-danger', 'Remove');
      rm.type = 'button';
      rm.addEventListener('click', () => send({ t: 'remove_cohost', username: w.username }));
      li.append(rm);
      cohostList.append(li);
    }

    const reqSec = q('[data-requests-section]');
    const reqList = q('[data-requests-list]');
    reqSec.hidden = room.requests.length === 0;
    reqList.replaceChildren();
    for (const r of room.requests) {
      const li = el('li', 'peer-row');
      li.append(el('span', null, r.name));
      const actions = el('div', 'peer-actions');
      const allow = el('button', 'btn btn-sm btn-primary', 'Allow');
      allow.type = 'button';
      allow.addEventListener('click', () => send({ t: 'allow_peer', peer_id: r.peer_id }));
      const dismiss = el('button', 'btn btn-sm', 'Dismiss');
      dismiss.type = 'button';
      dismiss.addEventListener('click', () => send({ t: 'dismiss_peer', peer_id: r.peer_id }));
      actions.append(allow, dismiss);
      li.append(actions);
      reqList.append(li);
    }

    const peersList = q('[data-peers-list]');
    peersList.replaceChildren();
    for (const p of room.peers) {
      const li = el('li', 'peer-row');
      const label = p.is_owner ? `${p.name} (host)` : p.writable ? `${p.name} (presenter)` : p.name;
      li.append(el('span', null, label));
      if (!p.is_owner) {
        const btn = el('button', 'btn btn-sm', p.writable ? 'Revoke' : 'Allow');
        btn.type = 'button';
        btn.addEventListener('click', () => send({
          t: p.writable ? 'dismiss_peer' : 'allow_peer',
          peer_id: p.peer_id,
        }));
        li.append(btn);
      }
      peersList.append(li);
    }
  }

  function render() {
    if (!snapshot) return;
    const isStage = snapshot.view === 'stage' && snapshot.room;
    root.dataset.view = isStage ? 'stage' : 'lobby';
    q('[data-lobby]').hidden = Boolean(isStage);
    q('[data-stage]').hidden = !isStage;
    showToast('error', snapshot.error || '');
    if (snapshot.notice) showToast('notice', snapshot.notice);
    if (isStage) {
      renderStage(snapshot.room);
    } else {
      peopleOpen = false;
      notesOpen = false;
      liveMenuOpen = false;
      pdfFrames.clear();
      activePdfDocId = 0;
      if (liveTimer) { clearInterval(liveTimer); liveTimer = null; }
      renderLobby(snapshot);
    }
  }

  function dispatch(msg) {
    if (!msg || typeof msg !== 'object') return;
    if (msg.t === 'chunk') {
      const id = msg.id;
      let entry = chunks.get(id);
      if (!entry) {
        entry = { parts: new Array(msg.n), got: 0, bytes: 0 };
        chunks.set(id, entry);
      }
      if (msg.i >= 0 && msg.i < entry.parts.length && entry.parts[msg.i] === undefined) {
        const piece = String(msg.d || '');
        entry.bytes += utf8.encode(piece).byteLength;
        if (entry.bytes > MAX_ASSEMBLED_BYTES) {
          chunks.delete(id);
          return;
        }
        entry.parts[msg.i] = piece;
        entry.got += 1;
      }
      if (entry.got === entry.parts.length) {
        chunks.delete(id);
        try { dispatch(JSON.parse(entry.parts.join(''))); } catch {}
      }
      return;
    }
    if (msg.t === 'snapshot') {
      snapshot = msg;
      render();
    } else if (msg.t === 'pdf_rendered') {
      paintCurrentPdfPage();
    } else if (msg.t === 'paste' && typeof msg.text === 'string' && msg.text) {
      const target = document.activeElement;
      if ((target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) && !target.disabled && !target.readOnly) {
        const clean = target instanceof HTMLInputElement ? msg.text.replace(/[\r\n]+/g, '') : msg.text;
        const start = target.selectionStart ?? target.value.length;
        const end = target.selectionEnd ?? target.value.length;
        const insert = target.maxLength > 0
          ? clean.slice(0, Math.max(0, target.maxLength - (target.value.length - (end - start))))
          : clean;
        target.setRangeText(insert, start, end, 'end');
        target.dispatchEvent(new Event('input', { bubbles: true }));
      }
    }
  }

  function handleBinaryMsg(msg) {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'pdf-frame') {
      const key = `${msg.doc_id}:${msg.page}`;
      const imageData = new ImageData(new Uint8ClampedArray(msg.pixels), msg.width, msg.height);
      if (pdfFrames.size >= MAX_CACHED_PDF_FRAMES && !pdfFrames.has(key)) {
        const oldestKey = pdfFrames.keys().next().value;
        if (oldestKey !== undefined) pdfFrames.delete(oldestKey);
      }
      pdfFrames.set(key, { width: msg.width, height: msg.height, imageData });
      paintCurrentPdfPage();
    }
  }

  function stepSlide(dCol, dRow) {
    const room = snapshot?.room;
    if (!room || room.ended) return;
    if (room.format === 'pdf') {
      const totalPages = room.pdf_pages || 1;
      const col = Math.max(0, Math.min(totalPages - 1, (room.column || 0) + dCol));
      if (col !== room.column) {
        send({ t: 'go_slide', column: col, row: 0 });
      }
      return;
    }
    const col = Math.max(0, Math.min((room.slides.length || 1) - 1, (room.column || 0) + dCol));
    const colLen = (room.slides[col] || []).length || 1;
    const row = dCol !== 0 ? 0 : Math.max(0, Math.min(colLen - 1, (room.row || 0) + dRow));
    if (col !== room.column || row !== room.row) {
      send({ t: 'go_slide', column: col, row });
    }
  }

  // Form actions — wired explicitly via button click + Enter key because sealed GUI frames run
  // under `sandbox="allow-scripts"` (without `allow-forms`), where native form submission is blocked.
  const joinForm = q('[data-join-form]');
  const hostForm = q('[data-host-form]');
  const cohostForm = q('[data-cohost-form]');

  function triggerJoin() {
    const input = joinForm?.elements?.room;
    const room = (input?.value || '').trim();
    if (!room) {
      showToast('error', 'Enter a room name to join.');
      input?.focus();
      return;
    }
    showToast('error', '');
    send({ t: 'join_room', room });
  }

  function triggerHost() {
    if (!snapshot?.authenticated) {
      showToast('error', 'Sign in to Cloud in Settings → Accounts & Cloud to host a presentation.');
      return;
    }
    const fd = hostForm?.elements;
    const pathInput = fd?.path;
    const path = (pathInput?.value || '').trim();
    if (!path) {
      showToast('error', 'Enter a path to a PDF or Markdown deck (e.g. ~/DINO.pdf or ~/talk.slides.md).');
      pathInput?.focus();
      return;
    }
    const room = (fd?.room?.value || '').trim() || null;
    const access = fd?.access?.value || 'private';
    showToast('error', '');
    send({ t: 'host_deck', path, room, access });
  }

  function triggerAddCohost() {
    const input = cohostForm?.elements?.username;
    const username = (input?.value || '').trim();
    if (!username) {
      showToast('error', 'Enter a username to add as co-host.');
      input?.focus();
      return;
    }
    showToast('error', '');
    send({ t: 'add_cohost', username });
    input.value = '';
  }

  // Event bindings
  q('[data-dismiss-error]').addEventListener('click', () => showToast('error', ''));
  q('[data-refresh-lobby]').addEventListener('click', () => send({ t: 'refresh_lobby' }));
  q('[data-join-btn]')?.addEventListener('click', triggerJoin);
  joinForm?.addEventListener('submit', ev => { ev.preventDefault(); triggerJoin(); });
  joinForm?.addEventListener('keydown', ev => {
    if (ev.key === 'Enter' && ev.target?.tagName === 'INPUT') {
      ev.preventDefault();
      triggerJoin();
    }
  });
  q('[data-host-btn]')?.addEventListener('click', triggerHost);
  hostForm?.addEventListener('submit', ev => { ev.preventDefault(); triggerHost(); });
  hostForm?.addEventListener('keydown', ev => {
    if (ev.key === 'Enter' && ev.target?.tagName === 'INPUT') {
      ev.preventDefault();
      triggerHost();
    }
  });
  q('[data-leave-room]').addEventListener('click', () => send({ t: 'leave_room' }));
  q('[data-ended-back]').addEventListener('click', () => send({ t: 'leave_room' }));
  q('[data-prev-slide]').addEventListener('click', () => stepSlide(-1, 0));
  q('[data-next-slide]').addEventListener('click', () => stepSlide(1, 0));
  q('[data-up-slide]').addEventListener('click', () => stepSlide(0, -1));
  q('[data-down-slide]').addEventListener('click', () => stepSlide(0, 1));
  q('[data-follow-host]')?.addEventListener('click', () => send({ t: 'follow_host' }));
  q('[data-access-select]').addEventListener('change', ev => {
    send({ t: 'set_access', access: ev.currentTarget.value });
  });
  q('[data-toggle-people]').addEventListener('click', () => {
    peopleOpen = !peopleOpen;
    render();
  });
  q('[data-toggle-notes]').addEventListener('click', () => {
    notesOpen = !notesOpen;
    render();
  });
  q('[data-stop-room]').addEventListener('click', () => send({ t: 'stop_room' }));
  q('[data-go-live-btn]')?.addEventListener('click', ev => {
    ev.stopPropagation();
    liveMenuOpen = !liveMenuOpen;
    render();
  });
  q('[data-live-only]')?.addEventListener('click', () => {
    liveMenuOpen = false;
    render();
    send({ t: 'go_live', keep: false });
  });
  q('[data-live-record]')?.addEventListener('click', () => {
    liveMenuOpen = false;
    render();
    send({ t: 'go_live', keep: true });
  });
  q('[data-stop-live]')?.addEventListener('click', () => send({ t: 'stop_live_sound' }));
  q('[data-listen-btn]')?.addEventListener('click', () => {
    if (snapshot?.room?.listening) send({ t: 'stop_listen_audio' });
    else send({ t: 'listen_audio' });
  });
  document.addEventListener('click', ev => {
    if (liveMenuOpen && !ev.target?.closest?.('[data-live-audio-wrap]')) {
      liveMenuOpen = false;
      render();
    }
  });
  q('[data-ask-speak]').addEventListener('click', () => {
    if (snapshot?.room?.asked) send({ t: 'withdraw_ask' });
    else send({ t: 'ask_to_speak' });
  });
  q('[data-cohost-btn]')?.addEventListener('click', triggerAddCohost);
  cohostForm?.addEventListener('submit', ev => { ev.preventDefault(); triggerAddCohost(); });
  cohostForm?.addEventListener('keydown', ev => {
    if (ev.key === 'Enter' && ev.target?.tagName === 'INPUT') {
      ev.preventDefault();
      triggerAddCohost();
    }
  });

  document.addEventListener('keydown', ev => {
    if (ev.key === 'Escape' && liveMenuOpen) {
      liveMenuOpen = false;
      render();
      return;
    }
    if (!ev.isComposing && ev.keyCode !== 229 && !ev.altKey && (ev.metaKey || ev.ctrlKey)) {
      const k = ev.key.toLowerCase();
      if (k === 'c' || k === 'x') {
        const target = document.activeElement;
        let text = '';
        if (target instanceof HTMLInputElement || target instanceof HTMLTextAreaElement) {
          const start = target.selectionStart ?? 0;
          const end = target.selectionEnd ?? 0;
          if (end > start) {
            text = target.value.slice(start, end);
            if (k === 'x' && !target.disabled && !target.readOnly) {
              target.setRangeText('', start, end, 'start');
              target.dispatchEvent(new Event('input', { bubbles: true }));
            }
          }
        } else if (k === 'c') {
          text = window.getSelection()?.toString() || '';
        }
        if (text) send({ t: 'copy_text', text });
        return;
      }
    }
    if (ev.target && ['INPUT', 'TEXTAREA', 'SELECT'].includes(ev.target.tagName)) return;
    if (!snapshot || snapshot.view !== 'stage') return;
    if (ev.key === ' ' && ev.target?.closest?.('button, a, [role="button"], [role="menuitem"]')) return;
    if (ev.key === 'ArrowRight' || ev.key === ' ' || ev.key === 'PageDown') {
      ev.preventDefault();
      stepSlide(1, 0);
    } else if (ev.key === 'ArrowLeft' || ev.key === 'PageUp') {
      ev.preventDefault();
      stepSlide(-1, 0);
    } else if (ev.key === 'ArrowDown') {
      ev.preventDefault();
      stepSlide(0, 1);
    } else if (ev.key === 'ArrowUp') {
      ev.preventDefault();
      stepSlide(0, -1);
    }
  });

  window.gui.onmessage = raw => {
    try { dispatch(JSON.parse(raw)); } catch {}
  };
  window.gui.onbinary = handleBinaryMsg;

  send({ t: 'ready' });
})();
