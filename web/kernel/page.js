// The page is a terminal/compositor for its dedicated kernel. Only messages cross this
// boundary; the kernel Worker owns process Workers, pipe buffers and the process table.
import { kernelCall, kernelPort, onKernelPort } from './protocol.js';
import { requireExecutionSupport } from './capabilities.js';
import { KEY_ID_HEX_RE, mountConnector, mountListener } from '../mount-transport.js';

const pendingMountSasQueue = [];
const activeMountSasBanners = new Map();
let activeMountSasPrompt = null;
let defaultMountSasInstalled = false;

function matchesMountSasFilter(entry, filter) {
  if (!filter) return true;
  if (filter.shareId && entry.shareId !== filter.shareId) return false;
  if (filter.sessionId && entry.sessionId !== filter.sessionId) return false;
  if (filter.role && entry.role !== filter.role) return false;
  return true;
}

function bannerKeyFor(detail) {
  return `${detail.role}:${detail.shareId}:${detail.sessionId ?? ''}`;
}

export function dismissMountSasBanners(filter = null) {
  for (const [key, entry] of [...activeMountSasBanners.entries()]) {
    if (matchesMountSasFilter(entry, filter)) {
      activeMountSasBanners.delete(key);
      if (entry.timer !== null) clearTimeout(entry.timer);
      try { entry.el.remove(); } catch {}
    }
  }
}

export function showMountSasBanner(detail) {
  if (!detail || typeof detail !== 'object'
    || (detail.role !== 'owner' && detail.role !== 'target')
    || typeof detail.shareId !== 'string' || !detail.shareId
    || typeof detail.sasFingerprint !== 'string' || !detail.sasFingerprint
    || typeof detail.peerKeyIdHex !== 'string' || !KEY_ID_HEX_RE.test(detail.peerKeyIdHex)
    || typeof document === 'undefined' || !document.body) {
    return null;
  }
  const sessionId = typeof detail.sessionId === 'string' ? detail.sessionId : '';
  // Avoid duplicating a blocking interactive confirmation dialog already showing the same SAS.
  if (activeMountSasPrompt && matchesMountSasFilter(activeMountSasPrompt, {
    shareId: detail.shareId,
    sessionId,
    role: detail.role,
  })) {
    return null;
  }
  const key = bannerKeyFor({ role: detail.role, shareId: detail.shareId, sessionId });
  dismissMountSasBanners({ shareId: detail.shareId, sessionId, role: detail.role });

  const aside = document.createElement('aside');
  aside.dataset.mountSasBanner = '1';
  aside.dataset.shareId = detail.shareId;
  if (sessionId) aside.dataset.sessionId = sessionId;
  aside.dataset.role = detail.role;
  aside.dataset.sasFingerprint = detail.sasFingerprint;
  aside.dataset.peerKeyId = detail.peerKeyIdHex;
  aside.setAttribute('role', 'status');
  aside.setAttribute('aria-live', 'polite');
  aside.setAttribute('aria-label', 'Remote Mount SAS Fingerprint');
  aside.style.cssText = 'position:fixed;right:16px;bottom:16px;z-index:2147483050;max-width:420px;width:calc(100vw - 32px);padding:12px 14px;border:1px solid #3f4451;border-radius:10px;background:#181a1f;color:#f3f4f6;box-shadow:0 12px 32px rgba(0,0,0,0.45);font-family:system-ui,sans-serif;font-size:12px;';

  const top = document.createElement('div');
  top.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;';
  const title = document.createElement('strong');
  title.textContent = detail.role === 'target' ? 'Remote Share SAS (Compare with Owner)' : 'Remote Mount SAS';
  title.style.cssText = 'font-size:12px;color:#e5e7eb;';
  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.dataset.mountSasBannerClose = '1';
  closeBtn.setAttribute('aria-label', 'Dismiss SAS notice');
  closeBtn.textContent = '\u00d7';
  closeBtn.style.cssText = 'border:0;background:none;color:#9ca3af;font-size:16px;line-height:1;cursor:pointer;padding:0 4px;';
  top.append(title, closeBtn);

  const sas = document.createElement('pre');
  sas.dataset.mountSasBannerValue = '1';
  sas.textContent = detail.sasFingerprint;
  sas.style.cssText = 'margin:0 0 6px;padding:7px 10px;background:#0e1014;color:#fef08a;border:1px solid #3f4451;border-radius:6px;font-size:14px;font-weight:700;letter-spacing:0.06em;text-align:center;user-select:all;';

  const meta = document.createElement('div');
  meta.style.cssText = 'color:#9ca3af;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:10px;word-break:break-all;user-select:all;';
  meta.textContent = `share ${detail.shareId} · peer ${detail.peerKeyIdHex}`;

  const remove = () => {
    const cur = activeMountSasBanners.get(key);
    if (cur?.el === aside) {
      activeMountSasBanners.delete(key);
      if (cur.timer !== null) clearTimeout(cur.timer);
    }
    try { aside.remove(); } catch {}
  };
  closeBtn.onclick = remove;
  aside.append(top, sas, meta);
  document.body.appendChild(aside);
  const timer = setTimeout(remove, 120_000);
  timer?.unref?.();
  activeMountSasBanners.set(key, {
    shareId: detail.shareId,
    sessionId,
    role: detail.role,
    el: aside,
    timer,
  });
  return aside;
}

function showNextMountSasPrompt() {
  if (activeMountSasPrompt || pendingMountSasQueue.length === 0) return;
  if (typeof document === 'undefined' || !document.body) {
    while (pendingMountSasQueue.length > 0) {
      pendingMountSasQueue.shift().settle(false);
    }
    return;
  }
  const entry = pendingMountSasQueue.shift();
  if (entry.settled) {
    showNextMountSasPrompt();
    return;
  }
  const { detail } = entry;
  const dialog = document.createElement('dialog');
  dialog.dataset.mountSasDialog = '1';
  dialog.dataset.shareId = String(detail.shareId);
  if (detail.sessionId) dialog.dataset.sessionId = String(detail.sessionId);
  dialog.dataset.role = String(detail.role);
  dialog.dataset.sasFingerprint = String(detail.sasFingerprint);
  dialog.dataset.peerKeyId = String(detail.peerKeyIdHex);
  if (Number.isSafeInteger(detail.peerUid)) dialog.dataset.peerUid = String(detail.peerUid);
  if (Number.isSafeInteger(detail.relayUid)) dialog.dataset.relayUid = String(detail.relayUid);
  if (typeof detail.mounterId === 'string' && detail.mounterId) dialog.dataset.mounterId = detail.mounterId;
  if (typeof detail.peerUser === 'string' && detail.peerUser) dialog.dataset.peerUser = detail.peerUser;
  dialog.setAttribute('aria-label', 'Confirm Remote Mount SAS Fingerprint');
  dialog.style.cssText = 'position:fixed;inset:0;margin:auto;z-index:2147483100;max-width:540px;width:calc(100vw - 40px);padding:18px 20px;border:1px solid #444;border-radius:10px;background:#181a1f;color:#f3f4f6;box-shadow:0 20px 50px rgba(0,0,0,0.6);font-family:system-ui,sans-serif;';

  const isTarget = detail.role === 'target';
  const heading = document.createElement('h3');
  heading.textContent = isTarget ? 'Confirm Remote Share SAS' : 'Confirm Remote Mount Connection';
  heading.style.cssText = 'margin:0 0 6px;font-size:16px;';

  const subtitle = document.createElement('p');
  subtitle.textContent = isTarget
    ? 'This share address does not pin the exporter ML-DSA-87 key. Compare the Short Authentication String (SAS) out-of-band with the share owner before mounting.'
    : 'An unpinned remote peer completed a post-quantum tunnel handshake. Verify the client identity and compare the Short Authentication String (SAS) out-of-band with the peer before allowing access.';
  subtitle.style.cssText = 'margin:0 0 12px;font-size:12px;line-height:1.45;color:#b8c0cc;';

  const sasLabel = document.createElement('div');
  sasLabel.textContent = 'SAS Fingerprint (SHA-384)';
  sasLabel.style.cssText = 'font-size:11px;text-transform:uppercase;letter-spacing:0.05em;color:#9ca3af;margin-bottom:4px;';

  const sasValue = document.createElement('pre');
  sasValue.dataset.mountSasValue = '1';
  sasValue.textContent = String(detail.sasFingerprint);
  sasValue.style.cssText = 'margin:0 0 12px;padding:10px 12px;background:#0e1014;color:#fef08a;border:1px solid #3f4451;border-radius:6px;font-size:15px;font-weight:700;letter-spacing:0.06em;text-align:center;user-select:all;';

  const meta = document.createElement('dl');
  meta.style.cssText = 'margin:0 0 14px;display:grid;grid-template-columns:max-content 1fr;gap:6px 12px;font-size:12px;';
  const addRow = (label, value, mono = false) => {
    const dt = document.createElement('dt');
    dt.textContent = label;
    dt.style.cssText = 'color:#9ca3af;font-weight:600;';
    const dd = document.createElement('dd');
    dd.textContent = value;
    dd.style.cssText = mono
      ? 'margin:0;color:#e5e7eb;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;word-break:break-all;user-select:all;'
      : 'margin:0;color:#e5e7eb;word-break:break-word;';
    meta.append(dt, dd);
  };
  addRow('Share ID', String(detail.shareId), true);
  addRow('Role', String(detail.role));
  if (typeof detail.peerUser === 'string' && detail.peerUser) {
    addRow('Client User', detail.peerUser);
  }
  if (Number.isSafeInteger(detail.peerUid)) {
    const uidText = Number.isSafeInteger(detail.relayUid)
      ? `${detail.peerUid} (relay UID ${detail.relayUid})`
      : String(detail.peerUid);
    addRow('Client UID', uidText, true);
  }
  if (typeof detail.mounterId === 'string' && detail.mounterId) {
    addRow('Client Identity', detail.mounterId, true);
  }
  addRow('Peer Key ID', String(detail.peerKeyIdHex), true);

  const actions = document.createElement('div');
  actions.style.cssText = 'display:flex;gap:8px;justify-content:flex-end;';

  const rejectBtn = document.createElement('button');
  rejectBtn.type = 'button';
  rejectBtn.dataset.mountSasReject = '1';
  rejectBtn.textContent = 'Reject';
  rejectBtn.style.cssText = 'padding:7px 14px;border-radius:6px;border:1px solid #4b5563;background:#262932;color:#e5e7eb;cursor:pointer;';

  const confirmBtn = document.createElement('button');
  confirmBtn.type = 'button';
  confirmBtn.dataset.mountSasConfirm = '1';
  confirmBtn.textContent = isTarget ? 'Confirm & Mount' : 'Confirm & Allow';
  confirmBtn.style.cssText = 'padding:7px 14px;border-radius:6px;border:1px solid #3b82f6;background:#2563eb;color:#ffffff;font-weight:600;cursor:pointer;';

  entry.dialog = dialog;
  activeMountSasPrompt = entry;

  const finish = approved => {
    if (activeMountSasPrompt === entry) activeMountSasPrompt = null;
    try { if (dialog.open) dialog.close(); } catch {}
    dialog.remove();
    entry.settle(approved === true);
    showNextMountSasPrompt();
  };
  entry.dismiss = () => finish(false);

  rejectBtn.onclick = () => finish(false);
  confirmBtn.onclick = () => finish(true);
  dialog.addEventListener('cancel', ev => {
    ev.preventDefault();
    finish(false);
  });

  actions.append(rejectBtn, confirmBtn);
  dialog.append(heading, subtitle, sasLabel, sasValue, meta, actions);
  document.body.appendChild(dialog);
  if (typeof dialog.showModal === 'function') {
    try { dialog.showModal(); } catch { dialog.show(); }
  } else {
    dialog.show();
  }
  // Default focus on Reject so accidental Enter fails closed.
  rejectBtn.focus();
}

export function dismissMountSasDialogs(filter = null) {
  dismissMountSasBanners(filter);
  if (filter?.bannerOnly === true) return;
  for (let i = pendingMountSasQueue.length - 1; i >= 0; i--) {
    const entry = pendingMountSasQueue[i];
    if (matchesMountSasFilter(entry, filter)) {
      pendingMountSasQueue.splice(i, 1);
      entry.settle(false);
    }
  }
  if (activeMountSasPrompt && matchesMountSasFilter(activeMountSasPrompt, filter)) {
    activeMountSasPrompt.dismiss?.();
  }
}

export function promptMountSasConfirmation(detail) {
  if (!detail || typeof detail !== 'object'
    || (detail.role !== 'owner' && detail.role !== 'target')
    || typeof detail.shareId !== 'string' || !detail.shareId
    || typeof detail.sasFingerprint !== 'string' || !detail.sasFingerprint
    || typeof detail.peerKeyIdHex !== 'string' || !KEY_ID_HEX_RE.test(detail.peerKeyIdHex)
    || (detail.role === 'owner' && !Number.isSafeInteger(detail.peerUid) && (typeof detail.mounterId !== 'string' || !detail.mounterId))
    || typeof document === 'undefined' || !document.body) {
    return Promise.resolve(false);
  }
  return new Promise(resolve => {
    const entry = {
      shareId: detail.shareId,
      sessionId: detail.sessionId ?? '',
      role: detail.role,
      detail,
      dialog: null,
      dismiss: null,
      settled: false,
      settle(value) {
        if (this.settled) return;
        this.settled = true;
        resolve(value === true);
      },
    };
    pendingMountSasQueue.push(entry);
    showNextMountSasPrompt();
  });
}

export function confirmMountSasOnPage(detail) {
  if (!detail || typeof detail !== 'object') return Promise.resolve(false);
  if (typeof globalThis.dispatchEvent === 'function' && typeof globalThis.CustomEvent === 'function') {
    let claimed = false;
    let responsePromise = null;
    let activeEvent = null;
    const eventDetail = {
      ...detail,
      get claimed() { return claimed; },
      respond(value) {
        if (claimed) return;
        claimed = true;
        try { activeEvent?.preventDefault?.(); } catch {}
        responsePromise = Promise.resolve(value);
      },
    };
    try {
      activeEvent = new globalThis.CustomEvent('os:mount-sas-confirm', { detail: eventDetail, cancelable: true });
      globalThis.dispatchEvent(activeEvent);
    } catch {
      return Promise.resolve(false);
    }
    if (claimed && responsePromise) {
      return responsePromise.then(ok => ok === true, () => false);
    }
    if (activeEvent.defaultPrevented) {
      return Promise.resolve(false);
    }
  }
  if (detail.role === 'owner' || detail.role === 'target') {
    return promptMountSasConfirmation(detail);
  }
  return Promise.resolve(false);
}

export function installDefaultMountSasConfirm() {
  if (defaultMountSasInstalled || typeof window === 'undefined' || typeof document === 'undefined') {
    return;
  }
  defaultMountSasInstalled = true;
  // Invoked by `mountTransport` strictly AFTER cancelable `os:mount-sas-confirm`
  // completes without any higher-priority handler calling `detail.respond(...)`
  // or `event.preventDefault()`. Never auto-accepts silently.
  window.addEventListener('os:mount-sas-confirm-default', event => {
    if (!event || event.defaultPrevented || event.detail?.claimed || typeof event.detail?.respond !== 'function') {
      return;
    }
    if (event.detail.role !== 'owner' && event.detail.role !== 'target') return;
    event.detail.respond(promptMountSasConfirmation(event.detail));
  });
  window.addEventListener('os:mount-sas', event => {
    if (!event || event.defaultPrevented || !event.detail) return;
    // Show non-blocking read-only SAS banner so a mounter connecting to a pinned
    // `osfs:<uuid>.<96hex>` address can compare its SAS out-of-band with the owner modal (NH1).
    showMountSasBanner(event.detail);
  });
  window.addEventListener('os:mount-sas-dismiss', event => {
    dismissMountSasDialogs(event?.detail ?? null);
  });
  window.addEventListener('os:mount-sas-banner-dismiss', event => {
    dismissMountSasBanners(event?.detail ?? null);
  });
}

function createSasConfirmBridge() {
  const { port1, port2 } = new MessageChannel();
  let closed = false;
  let activeFilter = null;
  const close = () => {
    if (closed) return;
    closed = true;
    if (activeFilter) {
      dismissMountSasDialogs(activeFilter);
      activeFilter = null;
    }
    try { port1.close(); } catch {}
  };
  port1.onmessage = ({ data }) => {
    if (closed || !data || typeof data !== 'object') return;
    if (data.type === 'dismiss' || data.type === 'close') {
      if (data.shareId || data.sessionId) {
        dismissMountSasDialogs({ shareId: data.shareId, sessionId: data.sessionId, role: data.role });
      }
      close();
      return;
    }
    if (data.type === 'confirm-sas') {
      const { requestId, type: _t, ...detail } = data;
      activeFilter = { shareId: detail.shareId, sessionId: detail.sessionId, role: detail.role };
      void confirmMountSasOnPage(detail).then(
        confirmed => {
          activeFilter = null;
          if (!closed) {
            try { port1.postMessage({ type: 'sas-decision', requestId, confirmed: confirmed === true }); } catch {}
          }
          close();
        },
        () => {
          activeFilter = null;
          if (!closed) {
            try { port1.postMessage({ type: 'sas-decision', requestId, confirmed: false }); } catch {}
          }
          close();
        },
      );
    }
  };
  port1.onmessageerror = close;
  port1.addEventListener?.('close', close);
  port1.start?.();
  return { port: port2, close };
}

globalThis.loaderStats = { compiled: 0 };
if (typeof window !== 'undefined' && typeof document !== 'undefined' && typeof globalThis.Worker === 'function') {
  installDefaultMountSasConfirm();
  // Lazily register the blind Window WebRTC broker only when a Window page actually opens a
  // client-kernel Worker (active on both `/` and `/shell.html`, never during `/console.html?standalone=1`
  // offline boot or inside nested Workers).
  onKernelPort(kport => {
    kport.on('mount-transport-open', ({ id, kind, p2p }) => {
      try {
        const handle = kind === 'sas-confirm'
          ? createSasConfirmBridge()
          : kind === 'listener'
            ? mountListener({
              p2p: p2p !== false,
              defaultConfirmSas: detail => (detail?.role === 'owner' ? promptMountSasConfirmation(detail) : null),
            })
            : mountConnector({
              p2p: p2p !== false,
              defaultConfirmSas: detail => (detail?.role === 'target' ? promptMountSasConfirmation(detail) : null),
            });
        void kport.request('gui_mount_transport_port', { id, port: handle.port }, [handle.port]).catch(() => {
          handle.close();
        });
      } catch (err) {
        void kport.request('gui_mount_transport_port', { id, error: err?.errno || 'ENOTCONN' }).catch(() => {});
      }
    });
    kport.on('overlay-webrtc-open', ({ id, role }) => {
      try {
        const handle = createOverlayWebRtcPeer(role);
        void kport.request('overlay_webrtc_port', { id, port: handle.port }, [handle.port]).catch(() => {
          handle.close();
        });
      } catch (err) {
        void kport.request('overlay_webrtc_port', { id, error: err?.errno || 'ENOTCONN' }).catch(() => {});
      }
    });
    void kport.request('gui_mount_transport_ready').catch(() => {});
  });
}

function createOverlayWebRtcPeer(role) {
  if (typeof RTCPeerConnection !== 'function') {
    throw Object.assign(new Error('RTCPeerConnection unavailable'), { errno: 'ENOSYS' });
  }
  const { port1, port2 } = new MessageChannel();
  const pc = new RTCPeerConnection({ iceServers: [] });
  let dc = null;
  let closed = false;

  const close = () => {
    if (closed) return;
    closed = true;
    try { dc?.close(); } catch {}
    try { pc.close(); } catch {}
    try { port1.close(); } catch {}
  };

  const wireDc = channel => {
    dc = channel;
    dc.binaryType = 'arraybuffer';
    port1.postMessage({
      type: 'dc-config',
      config: {
        label: dc.label,
        ordered: dc.ordered,
        maxRetransmits: dc.maxRetransmits,
      },
    });
    dc.onopen = () => { if (!closed) port1.postMessage({ type: 'open' }); };
    dc.onmessage = ev => {
      if (closed) return;
      const bytes = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : null;
      if (bytes) port1.postMessage({ type: 'packet', bytes }, [bytes.buffer]);
    };
    dc.onclose = () => {
      if (!closed) port1.postMessage({ type: 'closed' });
      close();
    };
  };

  pc.onicecandidate = ev => {
    if (!closed && ev.candidate) {
      port1.postMessage({ type: 'signal', payload: { candidate: ev.candidate.toJSON() } });
    }
  };
  pc.oniceconnectionstatechange = () => {
    if (!closed && (pc.iceConnectionState === 'failed' || pc.iceConnectionState === 'closed')) {
      port1.postMessage({ type: 'failed' });
      close();
    }
  };

  if (role === 'offerer') {
    const channel = pc.createDataChannel('os-overlay-l3', { ordered: false, maxRetransmits: 0 });
    wireDc(channel);
    void pc.createOffer().then(async offer => {
      if (closed) return;
      await pc.setLocalDescription(offer);
      port1.postMessage({ type: 'signal', payload: { sdp: pc.localDescription.toJSON() } });
    }).catch(() => {
      if (!closed) port1.postMessage({ type: 'failed' });
      close();
    });
  } else {
    pc.ondatachannel = ev => { if (!closed) wireDc(ev.channel); };
  }

  let sigChain = Promise.resolve();
  const pendingCandidates = [];

  port1.onmessage = ({ data }) => {
    if (closed || !data) return;
    if (data.type === 'close') {
      pendingCandidates.length = 0;
      close();
      return;
    }
    if (data.type === 'packet' && data.bytes) {
      if (dc && dc.readyState === 'open') {
        try { dc.send(data.bytes); } catch {}
      }
      return;
    }
    if (data.type === 'signal' && data.payload) {
      const payload = data.payload;
      sigChain = sigChain.then(async () => {
        if (closed) return;
        try {
          if (payload.sdp) {
            await pc.setRemoteDescription(new RTCSessionDescription(payload.sdp));
            while (pendingCandidates.length > 0 && !closed) {
              const cand = pendingCandidates.shift();
              await pc.addIceCandidate(new RTCIceCandidate(cand));
            }
            if (payload.sdp.type === 'offer' && !closed) {
              const answer = await pc.createAnswer();
              await pc.setLocalDescription(answer);
              if (!closed) {
                port1.postMessage({ type: 'signal', payload: { sdp: pc.localDescription.toJSON() } });
              }
            }
          } else if (payload.candidate) {
            if (!pc.remoteDescription) {
              pendingCandidates.push(payload.candidate);
            } else {
              await pc.addIceCandidate(new RTCIceCandidate(payload.candidate));
            }
          }
        } catch {
          if (!closed) port1.postMessage({ type: 'failed' });
        }
      });
    }
  };
  port1.start?.();
  return { port: port2, close };
}
globalThis.addEventListener('os:signal', ({ detail }) => { void kernelCall('deliver_signal', detail).catch(() => {}); });
globalThis.addEventListener('os:changed', () => { void kernelCall('reconcile').catch(() => {}); });
globalThis.addEventListener('os:login-changed', event => {
  dismissMountSasDialogs();
  if (event?.detail?.skipKernelRefresh) return;
  void kernelCall('login_refresh').catch(() => {});
});
globalThis.addEventListener('pagehide', event => {
  dismissMountSasDialogs();
  // Preserve the mounted `os-cowfs` root across bfcache suspension (Codex Finding #16):
  // flush dirty writes without releasing the writer lock or closing the filesystem when
  // `event.persisted` is true; only close & prune on non-persisted page teardown.
  if (event.persisted) {
    void kernelCall('flush_root').catch(() => {});
  } else {
    void kernelCall('close_clean_root').catch(() => {});
  }
  void kernelCall('login_leave').catch(() => {});
  void changeSeat(false).catch(() => {});
});
globalThis.addEventListener('pageshow', event => { if (event.persisted) {
  void kernelCall('login_refresh').catch(() => {});
  void changeSeat(desiredSeatActive).catch(() => {});
} });
let localSeat = { active: true }, watchingSeat = false, desiredSeatActive = true;
let seatChanges = Promise.resolve();
const rememberSeat = value => {
  // An older status reply must not undo an activation event already received.
  if (value.id === localSeat.id && value.generation < localSeat.generation) return localSeat;
  localSeat = value;
  globalThis.dispatchEvent(new CustomEvent('os:seat', { detail: value }));
  return value;
};
export const currentSeat = () => localSeat;
export function seatStatus() {
  if (!watchingSeat) { watchingSeat = true; kernelPort().on('seat', rememberSeat); }
  return kernelCall('seat_status').then(rememberSeat);
}
function changeSeat(active) {
  const change = seatChanges.then(async () => {
    const expected = await seatStatus();
    return rememberSeat(await kernelCall('seat_set_active', { active, expected: { id: expected.id, generation: expected.generation } }));
  });
  seatChanges = change.catch(() => {});
  return change;
}
export function setSeatActive(active) {
  if (typeof active !== 'boolean') return Promise.reject(Object.assign(new Error('seat activity must be boolean'), { errno: 'EINVAL' }));
  desiredSeatActive = active;
  return changeSeat(active);
}
let watchingInit = false;
export function machineInit() {
  if (!watchingInit) {
    watchingInit = true;
    kernelPort().on('machine_init', detail => globalThis.dispatchEvent(new CustomEvent('os:machine-init', { detail })));
  }
  return kernelCall('machine_init_status');
}
export function bootStatus() {
  return kernelCall('boot_status');
}
export function bootMenuInspect() {
  return kernelCall('boot_menu_inspect');
}
export function closeCleanRoot() {
  return kernelCall('close_clean_root');
}
export function flushRoot() {
  return kernelCall('flush_root');
}
export function cloudStatus() {
  return kernelCall('cloud_status');
}
export function cloudSignInKernel(args) {
  return kernelCall('cloud_sign_in', args);
}
export function cloudSignOutKernel(args = undefined) {
  return kernelCall('cloud_sign_out', args);
}
export function revokeCloudTokensOnly() {
  return kernelCall('revoke_cloud_tokens_only');
}
export function attachCloudSysroot(req) {
  return kernelCall('attach_cloud_sysroot', req);
}
export function overlayDebugState() {
  return kernelCall('overlay_debug_state');
}
// Explicit lifecycle operations preserve ordinary cookie sign-out semantics. They target
// a retained public expectation; the server authenticates the current account each time.
export async function endLoginSession(expected) {
  const session = expected ?? (await loginSession()).session;
  if (!session?.id) throw Object.assign(new Error('No current login session.'), { errno: 'ESTALE' });
  return kernelCall('login_lifecycle', { op: 'end', session: session.id });
}
export async function restartLoginSession(expected) {
  const session = expected ?? (await loginSession()).session;
  if (!session?.id) throw Object.assign(new Error('No current login session.'), { errno: 'ESTALE' });
  return kernelCall('login_lifecycle', { op: 'restart', session: session.id });
}
export async function rebootMachine(expected) {
  const init = expected ?? (await machineInit()).init;
  if (!init?.boot) throw Object.assign(new Error('No current Machine boot.'), { errno: 'ESTALE' });
  return kernelCall('machine_reboot', { boot: init.boot });
}
let watchingLogin = false;
export function loginSession() {
  if (!watchingLogin) {
    watchingLogin = true;
    kernelPort().on('login', detail => globalThis.dispatchEvent(new CustomEvent('os:login-session', { detail })));
  }
  return kernelCall('login_status');
}
export async function configureSeatSharing(sharing, expected) {
  if (!['none','view','control'].includes(sharing)) throw new TypeError('sharing must be none, view or control');
  const session = expected ?? (await loginSession()).session;
  return kernelCall('login_seat_policy', { sharing, session: session?.id, expected: session?.seat_policy?.revision });
}
// Opt into one managed supervisor for the current login. The public expectation
// fences delayed UI actions; private membership and process proofs stay in the kernel.
export async function startLoginServices(file, options = {}) {
  if (typeof file !== 'string' || !file.startsWith('/') || file.includes('\0')) throw new TypeError('an absolute unit-file path is required');
  const value = await loginSession();
  if (!value.coordinator) throw Object.assign(new Error('this tab does not own login service management'), { errno: 'EACCES' });
  return exec([{ path: '/usr/bin/supervise', argv: ['supervise', file] }], {
    ...options, stdin: '', sudo: false,
    managedLogin: { session: value.session.id, generation: value.session.generation },
  });
}
// Configuration belongs to this account on this Machine and applies to future logins too.
export async function configureLoginServices(file, expected) {
  if (file !== null && (typeof file !== 'string' || !file.startsWith('/') || file.includes('\0'))) throw new TypeError('an absolute unit-file path or null is required');
  const value = expected ?? (await loginSession()).session;
  return kernelCall('login_configure', { file, expected: { session: value?.id, generation: value?.generation } });
}
export function signalLoginServices(expected, signal = 15) {
  return kernelCall('login_service_signal', { expected: { session: expected?.id, generation: expected?.generation }, pid: expected?.managed?.pid, signal });
}
const localRuns = new Map(), foregroundRuns = new Map();
export function consoleStatus(terminalId) {
  const record = localRuns.get(foregroundRuns.get(String(terminalId)));
  return record ? { run: record.run, ready: record.ready, ...record.sharing } : null;
}
const consoleChanged = terminalId => globalThis.dispatchEvent(new CustomEvent('os:console-state', { detail: { terminalId } }));
export function stopConsoleSharing(run) { return kernelCall('console_unshare', { run }); }

export function closeConsole(terminalId) {
  void kernelCall('console_close', { terminalId: String(terminalId) }).catch(() => {});
}

// The owner explicitly transfers one end of a channel; the receiving page
// transfers the other to its own execution host. Neither side discovers peers
// or authorizes them using public tab, console or process names.
export function grantConsole(terminalId, port, { access = 'view', run } = {}) {
  return kernelCall('console_grant', { terminalId: String(terminalId), port, access, expectedRun: run }, [port]);
}
export function revokeConsole(grant) { return kernelCall('console_revoke', { grant }); }

function displayed(acknowledge) {
  let frame, timer, done = false;
  const finish = () => {
    if (done) return;
    done = true; cancelAnimationFrame(frame); clearTimeout(timer); acknowledge();
  };
  frame = requestAnimationFrame(finish); timer = setTimeout(finish, 50);
}

export async function attachConsole(port, options = {}) {
  const attachment = crypto.randomUUID(), queued = [];
  let initialized = false, ended = false, access, tty = false, foreground = false, finish, active = false, stamp;
  const closed = new Promise(resolve => { finish = resolve; });
  const command = (type, args = {}) => kernelCall(type, { attachment, ...args });
  const makeInput = stamp => {
    const operation = (operation, value) => command('attachment_input', { operation, value, stamp });
    return { raw: false, echo: true, write: text => operation('input', text), reply: text => operation('reply', text),
      resize: size => operation('resize', size), eof: () => operation('eof') };
  };
  let input = makeInput();
  const terminal = () => options.onTty?.(!ended && active && access === 'control' && tty && foreground ? input : null);
  const apply = event => {
    switch (event.type) {
      case 'output': options.onOutput?.(event.fd, event.text); break;
      case 'mode': input.raw = event.raw; input.echo = event.echo; options.onMode?.(event); break;
      case 'size': options.onSize?.(event.size); break;
      case 'state': options.onState?.(event.state); break;
      case 'reading': options.onReading?.(); break;
      case 'tty': tty = event.active; terminal(); break;
      case 'foreground': foreground = event.active; terminal(); break;
    }
  };
  const receive = message => {
    if (message.type === 'closed') {
      ended = true; off(); terminal(); finish(message.err); options.onClose?.(message.err); return;
    }
    if (message.type === 'device') {
      const previous = input; stamp = message.stamp; active = message.active;
      input = Object.assign(makeInput(stamp), { raw: previous.raw, echo: previous.echo }); terminal(); return;
    }
    try { apply(message.event); }
    finally { displayed(() => { void command('attachment_ack', { sequence: message.sequence }).catch(() => {}); }); }
  };
  const off = kernelPort().on('attachment', message => {
    if (message.attachment !== attachment) return;
    if (!initialized) queued.push(message); else receive(message);
  });
  try {
    const ready = await kernelCall('attachment_connect', { attachment, port }, [port]);
    access = ready.access;
    for (const event of ready.snapshot) apply(event);
    initialized = true;
    for (const message of queued) receive(message);
    return { access, get input() { return input; }, closed, detach: () => ended ? Promise.resolve() : command('attachment_close') };
  } catch (error) {
    off(); void command('attachment_close').catch(() => {}); throw error;
  }
}

export function dimensions(element) {
  const transcript = element ?? document.querySelector('.terminal-panel:not([hidden]) .transcript') ?? document.body;
  const probe = document.createElement('pre');
  probe.textContent = '0'.repeat(10);
  probe.style.cssText = 'position:absolute;visibility:hidden;white-space:pre;width:auto';
  transcript.append(probe);
  const width = probe.getBoundingClientRect().width / 10 || 12;
  const lineHeight = parseFloat(getComputedStyle(probe).lineHeight) || 34;
  probe.remove();
  const style = getComputedStyle(transcript);
  const inner = transcript.clientWidth - parseFloat(style.paddingLeft || 0) - parseFloat(style.paddingRight || 0);
  const height = (transcript.clientHeight || 480) - parseFloat(style.paddingTop || 0) - parseFloat(style.paddingBottom || 0);
  return { columns: Math.max(2, Math.min(500, Math.floor((inner || 800) / width))), rows: Math.max(2, Math.min(200, Math.floor(height / lineHeight))), width: Math.max(0, Math.round(inner || 800)), height: Math.max(0, Math.round(height)) };
}

export async function exec(stages, options = {}) {
  // A pane may close while the shell is still resolving its command. Do not
  // create a new run after cancellation already reached that launch.
  if (options.cancelled?.()) return { status: 130, stdout: '', truncated: false, truncatedBy: [] };
  requireExecutionSupport();
  const run = crypto.randomUUID();
  const terminalId = String(options.terminalId ?? run);
  const record = { run, ready: false, sharing: { count: 0, control: false } };
  localRuns.set(run, record); foregroundRuns.set(terminalId, run); consoleChanged(terminalId);
  const command = (type, args = {}) => { void kernelCall(type, { run, ...args }).catch(() => {}); };
  const select = active => {
    if (active) foregroundRuns.set(terminalId, run);
    else if (foregroundRuns.get(terminalId) === run) foregroundRuns.delete(terminalId);
    consoleChanged(terminalId);
  };
  const group = { foreground: active => { select(active); command('run_foreground', { active }); }, pids: [], stoppable: !!globalThis.crossOriginIsolated, signal: signal => command('run_signal', { signal }) };
  // The shell captures this object while launching, before the first Worker reply arrives.
  // Its fields update in place as processes start and end.
  options.onJob?.(group);
  const makeInput = stamp => ({ raw: false, echo: true,
    reply: text => command('run_input', { reply: text, stamp }), resize: size => command('run_resize', { size, stamp }),
    write: text => command('run_input', { text, stamp }), eof: () => command('run_input', { eof: true, stamp }),
    close: () => command('run_input', { close: true, stamp }) });
  let input = makeInput(), deviceActive = false, tty = false, reading = false;
  const terminal = () => {
    options.onTty?.(tty && deviceActive ? input : null);
    if (tty && deviceActive && reading) options.onReading?.();
  };
  const off = kernelPort().on('run', event => {
    if (event.run !== run) return;
    switch (event.type) {
      case 'output': {
        try { options.onOutput?.(event.fd, event.text); }
        finally {
          // Acknowledge after the DOM has had a chance to render and handle input. The timer
          // also drains background tabs, where animation frames may be suspended.
          displayed(() => command('run_output_ack', { sequence: event.sequence }));
        }
        break;
      }
      case 'mode': input.raw = event.raw; input.echo = event.echo; options.onMode?.(event); break;
      case 'size': options.onSize?.(event.size); break;
      case 'reading': reading = true; if (deviceActive) options.onReading?.(); break;
      case 'state': options.onState?.(event.state); break;
      case 'tty': record.ready = tty = event.active; consoleChanged(terminalId); terminal(); break;
      case 'device': {
        const previous = input; deviceActive = event.active;
        input = Object.assign(makeInput(event.stamp), { raw: previous.raw, echo: previous.echo }); terminal();
        if (deviceActive && transcript?.clientWidth) input.resize(dimensions(transcript));
        break;
      }
      case 'foreground': select(event.active); break;
      case 'sharing': record.sharing = { count: event.count, control: event.control }; consoleChanged(terminalId); break;
      case 'job': group.pids = event.pids; group.stoppable = event.stoppable; break;
      case 'stats': Object.assign(globalThis.loaderStats, event.stats); break;
    }
  });
  const transcript = options.terminalId != null
    ? document.querySelector(`.terminal-panel[data-terminal="${CSS.escape(String(options.terminalId))}"] .transcript`)
    : document.querySelector('.terminal-panel:not([hidden]) .transcript');
  const plain = dimensions(transcript);
  for (const key of ['terminalId', 'cwd', 'home', 'user', 'environment', 'stdin', 'sudo', 'umask', 'tty', 'streamOutput', 'enough', 'managedLogin', 'expectedSession']) {
    if (options[key] !== undefined) plain[key] = options[key];
  }
  const observer = new ResizeObserver(() => {
    if (transcript?.clientWidth) input.resize(dimensions(transcript));
  });
  if (transcript) observer.observe(transcript);
  const timer = setInterval(() => { if (options.cancelled?.()) command('run_cancel'); }, 100);
  try { return await kernelCall('run', { run, stages, options: plain }); }
  finally {
    clearInterval(timer); observer.disconnect(); off(); localRuns.delete(run);
    if (foregroundRuns.get(terminalId) === run) foregroundRuns.delete(terminalId);
    consoleChanged(terminalId);
  }
}
