import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { Worker } from 'node:worker_threads';
import { defaultDistDir } from '../scripts/paths.mjs';
import { reservedShortcut, documentSource, documentFrame } from '../web/gui/document-frame.js';
import { HostPresentationAdapter, gestureRect, dragStatistics } from '../web/gui/host-adapter.js';
import { enqueueSeat } from '../web/gui/seat-queue.js';
import { PixelSurface, decodePixelSceneV1 } from '../web/gui/pixel-surface.js';
import { createMockStorage, loadEsbuild } from './support/browser-mocks.mjs';
import { readClientKernelSource } from './support/client-kernel-source.mjs';
import { REPO_ROOT } from '../scripts/paths.mjs';

const sha = s => createHash('sha384').update(s).digest('hex');
test('G-05 sealed source pins each script and the verified stylesheet', async () => {
  const bundle = { html: '<h1>Notes</h1>', css: 'h1{color:teal}', js: 'window.gui.send("ready")' };
  const doc = { bundle, script_sha384: sha(bundle.js), style_sha384: sha(bundle.css) };
  const html = await documentSource(doc, '31'.repeat(16));
  for (const rule of ["default-src 'none'", "connect-src 'none'", "form-action 'none'", "object-src 'none'", "frame-src 'none'"]) assert.ok(html.includes(rule));
  const boot = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  assert.ok(html.includes("'sha384-" + createHash('sha384').update(boot).digest('base64') + "'"));
  assert.ok(html.includes("'sha384-" + Buffer.from(doc.script_sha384, 'hex').toString('base64') + "'"));
  await assert.rejects(documentSource({ ...doc, bundle: { ...bundle, js: 'changed()' } }, 'nonce'), /digest/);
});
test('G-06 move and all eight resize handles clamp at the viewport and size limits', () => {
  const start = { x: 50, y: 70, width: 180, height: 120 };
  const lease = { op: 'move', bounds: { x: 0, y: 0, width: 600, height: 400 }, min_size: { width: 120, height: 60 }, max_size: { width: 220, height: 160 } };
  assert.deepEqual(gestureRect(start, 1000, -900, lease), { ...start, x: 420, y: 0 });
  for (const edge of ['n','s','e','w','ne','nw','se','sw']) for (const delta of [-999,999]) {
    const r = gestureRect(start, delta, delta, { ...lease, op: { resize: { edge } } });
    assert.ok(r.x >= 0 && r.y >= 0 && r.x+r.width <= 600 && r.y+r.height <= 400);
    assert.ok(r.width >= 120 && r.width <= 220 && r.height >= 60 && r.height <= 160);
  }
  assert.deepEqual(dragStatistics([2,25,1,3], 12, 2000), { samples: 4, p50: 2, p95: 25, p99: 25, max: 25, late: 1, missed: 0, messages: 12, messagesPerSecond: 6 });
});
test('G-05 the private port requires the exact frame, opaque origin and one-use nonce', async t => {
  const parent = new EventTarget(), channel = [], owner = [];
  const child = { postMessage: (_, target, ports) => channel.push(...ports) };
  globalThis.window = parent;
  globalThis.document = { createElement: () => Object.assign(new EventTarget(), { contentWindow: child, setAttribute() {} }) };
  t.after(() => { delete globalThis.window; delete globalThis.document; for (const port of [...channel, ...owner]) port.close(); });
  const bundle = { html: '', css: '', js: '' };
  let revocations = 0, controls = [];
  const adapter = Object.create(HostPresentationAdapter.prototype);
  adapter.hostControlFocus = -Infinity;
  const frame = await documentFrame({ bundle, script_sha384: sha(''), style_sha384: sha('') }, 'Document', { port: p => owner.push(p), revoke: () => { revocations++; owner[0].close(); }, control: data => controls.push(data), canPress: at => adapter.canPress(at), error: assert.fail }, new AbortController().signal);
  const nonce = frame.srcdoc.match(/\)\("([0-9a-f]{32})",/)[1];
  const ready = (source, origin, bootNonce) => parent.dispatchEvent(Object.assign(new Event('message'), {
    source, origin, data: { type: 'gui-frame-ready', bootNonce },
  }));
  ready({}, 'null', nonce); ready(child, 'https://host.invalid', nonce); ready(child, 'null', 'incorrect');
  assert.equal(owner.length, 0); ready(child, 'null', nonce); ready(child, 'null', nonce);
  assert.equal(owner.length, 0); frame.dispatchEvent(new Event('load'));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(owner.length, 1); assert.equal(channel.length, 2);
  const received = new Promise(resolve => owner[0].once('message', resolve));
  channel[0].postMessage('private endpoint'); assert.equal(await received, 'private endpoint');
  const control = async (serial, data = { op: 'focus_request' }, expectedAccepted = true) => {
    const ack = new Promise(resolve => channel[1].once('message', resolve));
    channel[1].postMessage({ serial, data });
    assert.deepEqual(await ack, { type: 'control-result', serial, accepted: expectedAccepted });
  };
  await control(1, { op: 'focus_request' }, false); assert.deepEqual(controls, []);
  document.activeElement = frame; await control(2, { op: 'focus_request' }, true);
  assert.deepEqual(controls, [{ op: 'focus_request' }]);
  const press = { op: 'pointer_down', pressedAt: 12 };
  adapter.hostControlFocus = 13;
  document.activeElement = { closest: () => ({}) }; // Host toolbar or chooser.
  await control(3, press, false);
  document.activeElement = frame;
  await control(4, press, false);
  assert.equal(controls.length, 1);
  document.activeElement = { closest: () => null }; // A different surface.
  await control(5, { ...press, pressedAt: 14 }, true);
  assert.equal(controls.at(-1).op, 'pointer_down');
  // A fresher trusted OOPIF press succeeds even if parent activeElement is still on a non-modal
  // chrome control (e.g. clicking a titlebar Close button on a dirty Editor, then Discard changes),
  // whereas an open modal picker/popover still blocks presses.
  document.activeElement = { closest: sel => (sel.includes('.titlebar button') ? {} : null) };
  await control(6, { ...press, pressedAt: 15 }, true);
  document.activeElement = { closest: sel => (sel.includes('.picker') ? {} : null) };
  await control(7, { ...press, pressedAt: 16 }, false);
  frame.dispatchEvent(new Event('load')); assert.equal(revocations, 1);
});
test('WEB-R2-P2-04 host-side control drops return accepted:false and child discards queued app actions', async t => {
  const parent = new EventTarget(), channel = [], owner = [];
  const child = { postMessage: (_, target, ports) => channel.push(...ports) };
  globalThis.window = parent;
  globalThis.document = { createElement: () => Object.assign(new EventTarget(), { contentWindow: child, setAttribute() {} }) };
  t.after(() => { delete globalThis.window; delete globalThis.document; for (const port of [...channel, ...owner]) port.close(); });
  const inputs = [];
  const adapter = Object.create(HostPresentationAdapter.prototype);
  adapter.hostControlFocus = -Infinity;
  adapter.drag = { pointer: 1 };
  adapter.press = null;
  adapter.tracking = null;
  adapter.input = e => { inputs.push(e); return Promise.resolve(); };
  const surface = { id: 9, frame: { getBoundingClientRect: () => ({ left: 0, top: 0 }) } };
  const bundle = { html: '', css: '', js: '' };
  const frame = await documentFrame(
    { bundle, script_sha384: sha(''), style_sha384: sha('') },
    'DropCheck',
    {
      port: p => owner.push(p),
      revoke: () => owner[0]?.close(),
      control: data => adapter.control(surface, data),
      canPress: at => adapter.canPress(at),
      error: assert.fail,
    },
    new AbortController().signal,
  );
  const nonce = frame.srcdoc.match(/\)\("([0-9a-f]{32})",/)[1];
  parent.dispatchEvent(Object.assign(new Event('message'), { source: child, origin: 'null', data: { type: 'gui-frame-ready', bootNonce: nonce } }));
  frame.dispatchEvent(new Event('load'));
  await new Promise(resolve => setImmediate(resolve));
  document.activeElement = frame;
  // 1. Host drag drops non-pointer_up control -> explicit accepted: false.
  const sendCtrl = async (serial, data) => {
    const ack = new Promise(resolve => channel[1].once('message', resolve));
    channel[1].postMessage({ serial, data });
    return await ack;
  };
  assert.deepEqual(
    await sendCtrl(1, { op: 'pointer_down', pointer_id: 2, button: 0, pressedAt: 100 }),
    { type: 'control-result', serial: 1, accepted: false },
  );
  assert.equal(inputs.length, 0);
  // 2. End drag, accept pointer_down for pointer 2, then reject conflicting pointer 3.
  adapter.drag = null;
  assert.deepEqual(
    await sendCtrl(2, { op: 'pointer_down', pointer_id: 2, button: 0, pressedAt: 101 }),
    { type: 'control-result', serial: 2, accepted: true },
  );
  assert.equal(inputs.length, 1);
  assert.deepEqual(
    await sendCtrl(3, { op: 'pointer_down', pointer_id: 3, button: 0, pressedAt: 102 }),
    { type: 'control-result', serial: 3, accepted: false },
  );
  assert.equal(inputs.length, 1);
  // 3. Verify child bootstrap discards queued app-port messages on rejected serials
  //    and forwards only messages belonging to accepted serials.
  const bootMatch = frame.srcdoc.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(bootMatch, 'bootstrap script present');
  assert.match(bootMatch[1], /payload\.type !== 'control-result'/);
  assert.match(bootMatch[1], /accepted && head\.serial === ack/);
});
test('WEB-R2-P1-08 registered game embeds use opaque sandbox and postMessage disposal', async t => {
  const attrs = new Map();
  const posted = [];
  let removed = false;
  const fakeIframe = {
    className: '',
    src: '',
    title: '',
    allow: '',
    credentialless: false,
    contentWindow: {
      postMessage: (msg, origin) => posted.push({ msg, origin }),
      signal: { dispose: () => assert.fail('must never directly invoke contentWindow.signal.dispose') },
    },
    setAttribute: (k, v) => attrs.set(k, v),
    focus() {},
    remove() { removed = true; },
  };
  globalThis.window = { addEventListener() {}, dispatchEvent() {} };
  globalThis.document = {
    createElement: tag => tag === 'iframe' ? fakeIframe : { setAttribute() {}, className: '' },
  };
  t.after(() => { delete globalThis.window; delete globalThis.document; });
  const adapter = new HostPresentationAdapter(
    { append() {} },
    { input() {}, resolveGameUrl: entry => entry === 'demo' ? '/content/demo.html' : null },
  );
  const appended = [];
  const surface = { id: 1, content: { append: el => appended.push(el) }, gameFrame: null };
  adapter.surfaces.set(1, surface);
  await adapter.display({ op: 'set_game_embed', surface_id: 1, entry: 'demo', title: 'Demo Game' });
  assert.equal(appended.length, 1);
  assert.equal(attrs.get('sandbox'), 'allow-scripts');
  assert.equal(attrs.get('referrerpolicy'), 'no-referrer');
  assert.equal(fakeIframe.credentialless, true);
  assert.equal(fakeIframe.src, '/content/demo.html');
  adapter.unmountGame(surface);
  assert.equal(removed, true);
  assert.deepEqual(posted, [{ msg: { type: 'os-game-dispose' }, origin: '*' }]);
});
test('delayed document iframe load does not steal focus from another focused surface', async t => {
  const parent = new EventTarget();
  const makeEl = tag => {
    const el = Object.assign(new EventTarget(), {
      tagName: tag.toUpperCase(),
      className: '',
      style: {},
      dataset: {},
      hidden: false,
      inert: false,
      children: [],
      setAttribute(k, v) { this[k] = v; },
      append(...nodes) {
        for (const n of nodes) {
          if (n && typeof n === 'object') n.parentElement = this;
          this.children.push(n);
        }
      },
      prepend(...nodes) {
        for (const n of nodes) {
          if (n && typeof n === 'object') n.parentElement = this;
        }
        this.children.unshift(...nodes);
      },
      contains(node) {
        let cur = node;
        while (cur) {
          if (cur === this) return true;
          cur = cur.parentElement ?? null;
        }
        return false;
      },
      classList: { add() {}, remove() {}, toggle() {} },
      remove() {},
      closest(sel) {
        let cur = this;
        while (cur) {
          if (sel === '.surface' && cur.dataset?.surfaceId) return cur;
          cur = cur.parentElement ?? null;
        }
        return null;
      },
      focus() { document.activeElement = this; this.focusCount = (this.focusCount || 0) + 1; },
      contentWindow: { focus() { this.focusCount = (this.focusCount || 0) + 1; }, postMessage() {} },
    });
    return el;
  };
  const body = makeEl('body');
  globalThis.window = parent;
  globalThis.document = {
    body,
    activeElement: body,
    documentElement: { dataset: { theme: 'light' } },
    createElement: makeEl,
  };
  t.after(() => { delete globalThis.window; delete globalThis.document; });
  const root = makeEl('div');
  const adapter = new HostPresentationAdapter(root, {
    input() {},
    port() {},
    revoke() {},
    error: assert.fail,
  });
  const bundle = { html: '', css: '', js: '' };
  const doc = { bundle, script_sha384: sha(''), style_sha384: sha('') };
  const mapCmd = (surface_id, app_id) => ({
    op: 'map',
    surface_id,
    app_id,
    role: 'window',
    title: app_id,
    rect: { x: 0, y: 0, width: 400, height: 300 },
    state: 'normal',
    visible: true,
    document: doc,
  });

  // Map surface 2 (files) first and focus its frame.
  await adapter.display(mapCmd(2, 'files'));
  const filesSurf = adapter.surfaces.get(2);
  filesSurf.frame.focus();
  assert.equal(document.activeElement, filesSurf.frame);

  // Map surface 1 (terminal) with active=1, simulating terminal finishing load while user is in files.
  adapter.active = 1;
  await adapter.display(mapCmd(1, 'terminal'));
  const termSurf = adapter.surfaces.get(1);
  // Post-await auto-focus must NOT steal focus from filesSurf.frame.
  assert.equal(document.activeElement, filesSurf.frame);
  assert.equal(termSurf.frame.focusCount ?? 0, 0);

  // Delayed `load` event on terminal iframe must ALSO NOT steal focus from filesSurf.frame.
  termSurf.frame.dispatchEvent(new Event('load'));
  assert.equal(document.activeElement, filesSurf.frame);
  assert.equal(termSurf.frame.focusCount ?? 0, 0);

  // When focus is back on document.body (unclaimed), delayed load DOES focus the active surface.
  document.activeElement = body;
  await adapter.display(mapCmd(3, 'editor'));
  adapter.active = 3;
  const editorSurf = adapter.surfaces.get(3);
  editorSurf.frame.dispatchEvent(new Event('load'));
  assert.equal(document.activeElement, editorSurf.frame);

  for (const id of [...adapter.surfaces.keys()]) adapter.remove(id);
});
test('mandatory seat transitions retry queue pressure and stop on a retired seat', async () => {
  let attempts = 0, wakes = 0, delivered = 0;
  await enqueueSeat(() => {
    if (++attempts <= 2) throw Object.assign(new Error('seat full'), { errno: 'EAGAIN' });
    delivered++;
  }, () => { wakes++; });
  assert.deepEqual([attempts, wakes, delivered], [3, 3, 1]);
  await assert.rejects(enqueueSeat(() => { throw Object.assign(new Error('retired'), { errno: 'ESTALE' }); }, assert.fail),
    e => e.errno === 'ESTALE');
});
test('G-07 composition and keyCode 229 suppress every reserved shortcut', () => {
  for (const event of [{ key: 'F4', altKey: true },{ code: 'Backquote', altKey: true },{ key: 'ArrowLeft', altKey: true, ctrlKey: true }]) {
    assert.ok(reservedShortcut(event)); assert.equal(reservedShortcut({ ...event, isComposing: true }), null);
    assert.equal(reservedShortcut({ ...event, keyCode: 229 }), null);
  }
});
test('Pixel key and native paste delivery requires trusted input on the focused canvas', t => {
  const handlers = new Map(), inputs = [];
  globalThis.window = { addEventListener: (event, fn) => handlers.set(event, fn) };
  globalThis.document = { createElement: () => ({ setAttribute() {} }) };
  t.after(() => { delete globalThis.window; delete globalThis.document; });
  const adapter = new HostPresentationAdapter({ append() {} }, { input: e => inputs.push(e) });
  const surface = { dataset: { surfaceId: '7' } };
  const canvas = { closest: selector => selector === '.surface' ? surface : null };
  const minimize = { closest: selector => selector === '.surface' ? surface : minimize };
  adapter.surfaces.set(7, { id: 7, canvas });
  const key = { key: 'Delete', code: 'Delete', isTrusted: true };
  let prevented = 0;
  const paste = text => ({ isTrusted: true, clipboardData: { types: ['text/plain'], getData: () => text }, preventDefault: () => prevented++ });
  document.activeElement = minimize;
  handlers.get('keydown')({ ...key, target: minimize });
  handlers.get('paste')(paste('toolbar'));
  assert.deepEqual(inputs, []);
  assert.equal(prevented, 0);
  document.activeElement = canvas;
  handlers.get('paste')({ ...paste('synthetic'), isTrusted: false });
  handlers.get('paste')(paste('界'.repeat(350000)));
  handlers.get('paste')(paste('system clipboard'));
  handlers.get('keydown')({ ...key, target: canvas });
  assert.equal(prevented, 2);
  assert.deepEqual(inputs.map(e => [e.op, e.surface_id, e.text ?? e.key]), [['paste', 7, 'system clipboard'], ['key', 7, 'Delete']]);
});
test('Phase 4 R6 (E2E #7): fullscreen Alt+F4 routes reserved shortcut when focus falls on BODY', t => {
  const handlers = new Map(), inputs = [];
  globalThis.window = {
    addEventListener: (event, fn) => handlers.set(event, fn),
    dispatchEvent() {},
  };
  globalThis.document = {
    createElement: () => ({ setAttribute() {} }),
    fullscreenElement: null,
  };
  t.after(() => { delete globalThis.window; delete globalThis.document; });
  const adapter = new HostPresentationAdapter({ append() {} }, { input: e => inputs.push(e) });
  const body = { tagName: 'BODY', closest: () => null };
  const topbarBtn = { tagName: 'BUTTON', closest: sel => sel.includes('.topbar') ? topbarBtn : null };
  adapter.surfaces.set(9, { id: 9 });
  adapter.active = 9;
  document.activeElement = body;

  let prevented = 0;
  const mkKey = (key, extra = {}) => ({
    key, code: key, isTrusted: true, target: document.activeElement,
    preventDefault: () => { prevented += 1; },
    ...extra,
  });

  // Not fullscreen: Alt+F4 on BODY sends host_focus and does NOT route shortcut.
  handlers.get('keydown')(mkKey('F4', { altKey: true }));
  assert.equal(prevented, 0);
  assert.deepEqual(inputs.splice(0), [{ op: 'host_focus' }]);

  // Fullscreen active: Alt+F4 on BODY routes reserved 'close' shortcut to fullscreenSurfaceId.
  adapter.fullscreenSurfaceId = 9;
  handlers.get('keydown')(mkKey('F4', { altKey: true }));
  assert.equal(prevented, 1);
  assert.deepEqual(inputs.splice(0), [{ op: 'shortcut', surface_id: 9, key: 'close' }]);

  // Fullscreen active: ordinary non-reserved key on BODY does NOT leak into surface.
  handlers.get('keydown')(mkKey('f'));
  assert.equal(prevented, 1);
  assert.deepEqual(inputs.splice(0), [{ op: 'host_focus' }]);

  // Fullscreen active: host control focus still wins (never routes to surface).
  document.activeElement = topbarBtn;
  handlers.get('keydown')(mkKey('F4', { altKey: true }));
  assert.equal(prevented, 1);
  assert.deepEqual(inputs.splice(0), [{ op: 'host_focus' }]);

  // Phase 4 R7 (R6-M23): host modal/greeter/menu controls (`dialog[open]`,
  // `.greeter-modal-overlay`, `[role="menu"]`) MUST also suppress fullscreen shortcut routing.
  for (const selector of ['dialog[open]', '.greeter-modal-overlay', '[role="menu"]']) {
    const modalEl = { tagName: 'BUTTON', closest: sel => sel.includes(selector) ? modalEl : null };
    document.activeElement = modalEl;
    handlers.get('keydown')(mkKey('F4', { altKey: true }));
    assert.equal(prevented, 1, `R6-M23: Alt+F4 inside ${selector} must not preventDefault`);
    assert.deepEqual(inputs.splice(0), [{ op: 'host_focus' }], `R6-M23: Alt+F4 inside ${selector} must not route to fullscreen surface`);
  }
});
test('G-08 a lost GPU context receives a fresh software canvas and stale loss is fenced', async () => {
  const events = [], contexts = [], gpu = Object.getOwnPropertyDescriptor(navigator, 'gpu');
  let lose;
  let destroyed = 0;
  const device = { lost: new Promise(resolve => { lose = resolve; }), destroy() { destroyed++; } };
  Object.defineProperty(navigator, 'gpu', { configurable: true, value: { requestAdapter: async () => ({ requestDevice: async () => device }), getPreferredCanvasFormat: () => 'bgra8unorm' } });
  try {
    const renderer = new PixelSurface(e => events.push(e));
    const canvas = label => ({ width: 320, height: 240, getContext(type) { contexts.push([label,type]); return { configure() {}, fillRect() {}, beginPath() {}, arc() {}, fill() {} }; } });
    const initial = canvas('first');
    renderer.resize(5, 420, 300);
    await renderer.bind({ surface_id: 5, generation: 1, canvas: initial });
    assert.deepEqual([initial.width, initial.height], [420, 300]);
    assert.deepEqual([events[0].width, events[0].height], [420, 300]);
    lose({ reason: 'destroyed' }); await Promise.resolve();
    assert.deepEqual(events.map(e => e.op), ['surface_ready','surface_device_lost']);
    renderer.resize(5, 480, 310);
    renderer.dispose({ surface_id: 5, generation: 1, retainSize: true });
    assert.equal(destroyed, 1);
    assert.equal(renderer.current.size, 0);
    assert.deepEqual(renderer.desiredSizes.get(5), { width: 480, height: 310 });
    const replacement = Object.assign(new EventTarget(), canvas('replacement'));
    await renderer.bind({ surface_id: 5, generation: 2, canvas: replacement, backend: 'software2d' });
    assert.deepEqual([replacement.width, replacement.height], [480, 310]);
    assert.equal(destroyed, 1);
    renderer.paint(5, 2, 0x297268); await renderer.bind({ surface_id: 5, generation: 1, canvas: canvas('stale') });
    assert.deepEqual(contexts, [['first','webgpu'],['replacement','2d']]);
    assert.equal(events.at(-1).generation, 2);
    replacement.dispatchEvent(new Event('contextlost', { cancelable: true }));
    assert.equal(events.at(-1).op, 'surface_device_lost');
    renderer.dispose({ surface_id: 5, generation: 1 }); assert.equal(renderer.current.size, 1);
    renderer.dispose({ surface_id: 5, generation: 2 }); assert.equal(renderer.current.size, 0);
    assert.equal(renderer.desiredSizes.size, 0);
  } finally { if (gpu) Object.defineProperty(navigator, 'gpu', gpu); else delete navigator.gpu; }
});

test('pixel-scene-v1 decoder, generation-pinned resize, and Canvas2D submit parity', async () => {
  const events = [];
  const draws = [];
  const renderer = new PixelSurface(e => events.push(e));
  const canvas = {
    width: 320,
    height: 240,
    getContext() {
      return {
        fillStyle: '',
        strokeStyle: '',
        lineWidth: 1,
        fillRect(x, y, w, h) { draws.push(['rect', x, y, w, h, this.fillStyle]); },
        beginPath() {},
        moveTo() {},
        lineTo() {},
        closePath() {},
        fill() { draws.push(['tri', this.fillStyle]); },
        stroke() { draws.push(['stroke', this.strokeStyle]); },
      };
    },
  };
  await renderer.bind({ surface_id: 9, generation: 2, canvas, backend: 'software2d' });
  assert.equal(events.at(-1).op, 'surface_ready');

  // Stale generation resize MUST be ignored; matching generation resize MUST apply!
  renderer.resize(9, 640, 480, 1);
  assert.deepEqual([canvas.width, canvas.height], [320, 240]);
  renderer.resize(9, 640, 480, 2);
  assert.deepEqual([canvas.width, canvas.height], [640, 480]);

  // Build valid minimal pixel-scene-v1 payload: BeginFrame + DrawMesh(Cube, Lit) + DrawRect + EndFrame
  const buf = new ArrayBuffer(20 + 32 + 16 + 36 + 4);
  const bytes = new Uint8Array(buf);
  const dv = new DataView(buf);
  bytes.set([0x4f, 0x53, 0x50, 0x53], 0); // "OSPS"
  dv.setUint16(4, 1, true); // version 1
  dv.setUint16(6, 0, true); // flags 0
  dv.setUint32(8, 4, true); // 4 commands
  dv.setUint32(12, 0, true); // 0 vertices
  dv.setUint32(16, 0, true); // reserved 0
  let pos = 20;
  bytes[pos] = 1; pos += 4; // BeginFrame
  dv.setUint32(pos, 7, true); dv.setUint32(pos + 4, 640, true); dv.setUint32(pos + 8, 480, true);
  dv.setFloat32(pos + 12, 41 / 255, true); dv.setFloat32(pos + 16, 114 / 255, true);
  dv.setFloat32(pos + 20, 104 / 255, true); dv.setFloat32(pos + 24, 1.0, true);
  pos += 28;
  bytes[pos] = 4; pos += 4; // DrawMesh
  dv.setUint32(pos, 1, true); dv.setUint32(pos + 4, 0, true); dv.setFloat32(pos + 8, 0.5, true);
  pos += 12;
  bytes[pos] = 6; pos += 4; // DrawRect
  dv.setFloat32(pos, 12, true); dv.setFloat32(pos + 4, 420, true);
  dv.setFloat32(pos + 8, 120, true); dv.setFloat32(pos + 12, 24, true);
  dv.setFloat32(pos + 16, 0.1, true); dv.setFloat32(pos + 20, 0.2, true);
  dv.setFloat32(pos + 24, 0.3, true); dv.setFloat32(pos + 28, 0.9, true);
  pos += 32;
  bytes[pos] = 8; pos += 4; // EndFrame
  assert.equal(pos, bytes.length);

  assert.ok(decodePixelSceneV1(bytes, 7).frame);
  // Stale generation submit rejected (-ESTALE = -72)
  assert.equal(renderer.submit(9, 1, 7, bytes), -72);
  // Matching generation succeeds & emits frame_presented
  assert.equal(renderer.submit(9, 2, 7, bytes), 0);
  assert.deepEqual(events.at(-1), { op: 'frame_presented', surface_id: 9, generation: 2, frame_id: 7 });
  assert.equal(draws[0][0], 'rect');
  assert.equal(draws[0][5], 'rgb(41,114,104)');
  assert.ok(draws.some(d => d[0] === 'tri'));

  // Oversized payload rejected (-E2BIG = -1)
  assert.equal(renderer.submit(9, 2, 7, new Uint8Array(256 * 1024 + 1)), -1);
  // NaN float in clear color rejected (-EINVAL = -28)
  const badNan = bytes.slice();
  new DataView(badNan.buffer).setFloat32(36, Number.NaN, true);
  assert.equal(renderer.submit(9, 2, 7, badNan), -28);

  // Aggregate triangle budget exceeded (8 torus draws = 18,432 tris > 16,384 -> -E2BIG = -1)
  const heavyBuf = new ArrayBuffer(20 + 32 + 8 * 16 + 4);
  const heavyBytes = new Uint8Array(heavyBuf);
  const hdv = new DataView(heavyBuf);
  heavyBytes.set([0x4f, 0x53, 0x50, 0x53], 0);
  hdv.setUint16(4, 1, true); hdv.setUint16(6, 0, true);
  hdv.setUint32(8, 10, true); hdv.setUint32(12, 0, true); hdv.setUint32(16, 0, true);
  let hp = 20;
  heavyBytes[hp] = 1; hp += 4;
  hdv.setUint32(hp, 8, true); hdv.setUint32(hp + 4, 320, true); hdv.setUint32(hp + 8, 240, true);
  hdv.setFloat32(hp + 12, 0, true); hdv.setFloat32(hp + 16, 0, true);
  hdv.setFloat32(hp + 20, 0, true); hdv.setFloat32(hp + 24, 1, true);
  hp += 28;
  for (let k = 0; k < 8; k++) {
    heavyBytes[hp] = 4; hp += 4;
    hdv.setUint32(hp, 0, true); hdv.setUint32(hp + 4, 0, true); hdv.setFloat32(hp + 8, 0, true);
    hp += 12;
  }
  heavyBytes[hp] = 8;
  assert.equal(renderer.submit(9, 2, 8, heavyBytes), -1);

  // Stale generation resize after dispose MUST NOT poison desiredSizes for the replacement canvas!
  renderer.dispose({ surface_id: 9, generation: 2, retainSize: true });
  renderer.resize(9, 123, 123, 2);
  assert.deepEqual(renderer.desiredSizes.get(9), { width: 640, height: 480 });
  const replCanvas = { width: 100, height: 100, getContext: canvas.getContext };
  await renderer.bind({ surface_id: 9, generation: 3, canvas: replCanvas, backend: 'software2d' });
  assert.deepEqual([replCanvas.width, replCanvas.height], [640, 480]);
});

test('pixel-scene-v1 async WebGPU queue.onSubmittedWorkDone enforces max 2 in-flight frames', async () => {
  const events = [], gpu = Object.getOwnPropertyDescriptor(navigator, 'gpu');
  const pendingResolvers = [];
  const device = {
    lost: new Promise(() => {}),
    destroy() {},
    createCommandEncoder() {
      return {
        beginRenderPass() { return { end() {} }; },
        finish() { return {}; },
      };
    },
    queue: {
      submit() {},
      onSubmittedWorkDone() {
        return new Promise(resolve => { pendingResolvers.push(resolve); });
      },
    },
  };
  Object.defineProperty(navigator, 'gpu', {
    configurable: true,
    value: {
      requestAdapter: async () => ({ requestDevice: async () => device }),
      getPreferredCanvasFormat: () => 'bgra8unorm',
    },
  });
  try {
    const renderer = new PixelSurface(e => events.push(e));
    const canvas = {
      width: 320, height: 240,
      getContext(type) {
        if (type === 'webgpu') {
          return {
            configure() {},
            getCurrentTexture() { return { createView() { return {}; } }; },
          };
        }
        return null;
      },
    };
    await renderer.bind({ surface_id: 11, generation: 1, canvas, backend: 'web_gpu' });
    events.length = 0;

    const makeFrame = fid => {
      const b = new ArrayBuffer(20 + 32 + 4);
      const u = new Uint8Array(b);
      const d = new DataView(b);
      u.set([0x4f, 0x53, 0x50, 0x53], 0);
      d.setUint16(4, 1, true); d.setUint32(8, 2, true);
      u[20] = 1; d.setUint32(24, fid, true); d.setUint32(28, 320, true); d.setUint32(32, 240, true);
      d.setFloat32(48, 1.0, true);
      u[52] = 8;
      return u;
    };

    assert.equal(renderer.submit(11, 1, 1, makeFrame(1)), 0);
    assert.equal(renderer.submit(11, 1, 2, makeFrame(2)), 0);
    // 2 frames still pending on GPU -> 3rd submission MUST fail with -EAGAIN (-6) + frame_dropped!
    assert.equal(renderer.submit(11, 1, 3, makeFrame(3)), -6);
    assert.deepEqual(events.at(-1), {
      op: 'frame_dropped', surface_id: 11, generation: 1, frame_id: 3, reason: 'in_flight_limit',
    });
    assert.equal(pendingResolvers.length, 2);

    // Completing GPU work #1 frees a slot and reports frame_presented #1!
    pendingResolvers.shift()();
    await Promise.resolve();
    await Promise.resolve();
    assert.deepEqual(events.at(-1), { op: 'frame_presented', surface_id: 11, generation: 1, frame_id: 1 });

    // Frame 3 is now admitted!
    assert.equal(renderer.submit(11, 1, 3, makeFrame(3)), 0);
    assert.equal(pendingResolvers.length, 2);

    // Disposing surface fences any late GPU completions so zero stale events leak!
    const countBeforeDispose = events.length;
    renderer.dispose({ surface_id: 11, generation: 1 });
    while (pendingResolvers.length) pendingResolvers.shift()();
    await Promise.resolve();
    await Promise.resolve();
    assert.equal(events.length, countBeforeDispose);
  } finally {
    if (gpu) Object.defineProperty(navigator, 'gpu', gpu); else delete navigator.gpu;
  }
});

test('packaged service modules expose only their own GUI entry points', async () => {
  const distDir = defaultDistDir();
  const guests = (await readdir(join(distDir, 'usr/bin'))).filter(name => name.endsWith('.wasm')).map(name => name.slice(0, -5));
  for (const required of ['init','supervise','mountd','exportd','compositor','desktop-shell','greeter','terminal','files','mounts','settings','sysmon','editor','preview','present-app','osh','gui-sample-doc','gui-sample-pixel']) assert.ok(guests.includes(required), required);
  for (const name of guests) {
    const module = await WebAssembly.compile(await readFile(join(distDir, 'usr/bin', name + '.wasm')));
    const imports = WebAssembly.Module.imports(module).filter(i => i.name.startsWith('gui_') || i.module.startsWith('gui')).map(i => i.module + '.' + i.name).sort();
    const exports = WebAssembly.Module.exports(module).filter(e => e.name.startsWith('gui_')).map(e => e.name);
    assert.deepEqual(imports, name === 'gui-sample-pixel' ? ['os.gui_dispatch','os.gui_paint','os.gui_resize_gen','os.gui_submit'] : name === 'gui-sample-doc' ? ['os.gui_dispatch'] : [], name);
    assert.deepEqual(exports, name.startsWith('gui-sample-') ? ['gui_client_tick'] : [], name);
  }
  const bundleRaw = await readFile(join(distDir, 'usr/share/gui/terminal/terminal.json'));
  const bundle = JSON.parse(bundleRaw.toString('utf8'));
  assert.equal(typeof bundle.html, 'string');
  assert.equal(typeof bundle.css, 'string');
  assert.equal(typeof bundle.js, 'string');
  const html = await documentSource({ bundle, script_sha384: sha(bundle.js), style_sha384: sha(bundle.css) }, '42'.repeat(16));
  assert.ok(html.includes('term-input'));
  const filesBundleRaw = await readFile(join(distDir, 'usr/share/gui/files/files.json'));
  const filesBundle = JSON.parse(filesBundleRaw.toString('utf8'));
  assert.equal(typeof filesBundle.html, 'string');
  assert.equal(typeof filesBundle.css, 'string');
  assert.equal(typeof filesBundle.js, 'string');
  const filesHtml = await documentSource({ bundle: filesBundle, script_sha384: sha(filesBundle.js), style_sha384: sha(filesBundle.css) }, '43'.repeat(16));
  assert.ok(filesHtml.includes('files-refresh'));
  const mountsBundleRaw = await readFile(join(distDir, 'usr/share/gui/mounts/mounts.json'));
  const mountsBundle = JSON.parse(mountsBundleRaw.toString('utf8'));
  assert.equal(typeof mountsBundle.html, 'string');
  assert.equal(typeof mountsBundle.css, 'string');
  assert.equal(typeof mountsBundle.js, 'string');
  const mountsHtml = await documentSource({ bundle: mountsBundle, script_sha384: sha(mountsBundle.js), style_sha384: sha(mountsBundle.css) }, '44'.repeat(16));
  assert.ok(mountsHtml.includes('mount-manager'));
  const settingsBundleRaw = await readFile(join(distDir, 'usr/share/gui/settings/settings.json'));
  const settingsBundle = JSON.parse(settingsBundleRaw.toString('utf8'));
  assert.equal(typeof settingsBundle.html, 'string');
  assert.equal(typeof settingsBundle.css, 'string');
  assert.equal(typeof settingsBundle.js, 'string');
  const settingsHtml = await documentSource({ bundle: settingsBundle, script_sha384: sha(settingsBundle.js), style_sha384: sha(settingsBundle.css) }, '47'.repeat(16));
  assert.ok(settingsHtml.includes('settings-app'));
  const editorBundleRaw = await readFile(join(distDir, 'usr/share/gui/editor/editor.json'));
  const editorBundle = JSON.parse(editorBundleRaw.toString('utf8'));
  assert.equal(typeof editorBundle.html, 'string');
  assert.equal(typeof editorBundle.css, 'string');
  assert.equal(typeof editorBundle.js, 'string');
  const editorHtml = await documentSource({ bundle: editorBundle, script_sha384: sha(editorBundle.js), style_sha384: sha(editorBundle.css) }, '45'.repeat(16));
  assert.ok(editorHtml.includes('editor-save'));
  const previewBundleRaw = await readFile(join(distDir, 'usr/share/gui/preview/preview.json'));
  const previewBundle = JSON.parse(previewBundleRaw.toString('utf8'));
  assert.equal(typeof previewBundle.html, 'string');
  assert.equal(typeof previewBundle.css, 'string');
  assert.equal(typeof previewBundle.js, 'string');
  const previewHtml = await documentSource({ bundle: previewBundle, script_sha384: sha(previewBundle.js), style_sha384: sha(previewBundle.css) }, '46'.repeat(16));
  assert.ok(previewHtml.includes('viewer-surface'));
  const presentBundleRaw = await readFile(join(distDir, 'usr/share/gui/present/present.json'));
  const presentBundle = JSON.parse(presentBundleRaw.toString('utf8'));
  assert.equal(typeof presentBundle.html, 'string');
  assert.equal(typeof presentBundle.css, 'string');
  assert.equal(typeof presentBundle.js, 'string');
  const presentHtml = await documentSource({ bundle: presentBundle, script_sha384: sha(presentBundle.js), style_sha384: sha(presentBundle.css) }, '48'.repeat(16));
  assert.ok(presentHtml.includes('present-app'));
  const sysmonBundleRaw = await readFile(join(distDir, 'usr/share/gui/sysmon/sysmon.json'));
  const sysmonBundle = JSON.parse(sysmonBundleRaw.toString('utf8'));
  assert.equal(typeof sysmonBundle.html, 'string');
  assert.equal(typeof sysmonBundle.css, 'string');
  assert.equal(typeof sysmonBundle.js, 'string');
  const sysmonHtml = await documentSource({ bundle: sysmonBundle, script_sha384: sha(sysmonBundle.js), style_sha384: sha(sysmonBundle.css) }, '49'.repeat(16));
  assert.ok(sysmonHtml.includes('sysmon-app'));
});

test('G-01..05, G-09..10 packaged WASI processes bind the seat, exchange private events and recover', { timeout: 60000 }, async t => {
  const fixture = new URL('./gui-kernel-worker.mjs', import.meta.url);
  const worker = new Worker(fixture, { workerData: { path: '/client-kernel.js', fixture: fixture.href } });
  t.after(() => worker.terminate());
  const pending = new Map(), events = []; let sequence = 0, packets = 0, wake;
  worker.on('message', m => {
    packets++;
    if (m.event) { m.at = performance.now(); events.push(m); wake?.(); return; }
    const waiter = pending.get(m.id); if (!waiter) return;
    pending.delete(m.id); if (m.err) waiter.reject(Object.assign(new Error(m.err.detail || m.err.errno), m.err)); else waiter.resolve(m.ok);
  });
  function call(type, args, handles = []) {
    packets++;
    return new Promise((resolve, reject) => { pending.set(++sequence, { resolve, reject }); worker.postMessage({ v: 2, id: sequence, tab: 'gui-test', type, args }, handles); });
  }
  async function until(event, predicate, after = 0) {
    const deadline = Date.now() + 12000;
    for (;;) {
      const value = events.slice(after).find(m => m.event === event && predicate(m.value))?.value;
      if (value) return value;
      if (Date.now() > deadline) assert.fail('Waiting for ' + event + ': ' + JSON.stringify(events.filter(m => m.event.startsWith('gui')).slice(-8)).slice(-2500));
      await new Promise(resolve => { const timer = setTimeout(resolve, 100); wake = () => { clearTimeout(timer); resolve(); }; });
    }
  }
  const launch = (program, argv = []) => call('gui_start', { program, argv });
  const display = (op, f = () => true, after = 0) => until('gui-display', c => c.op === op && f(c), after);
  const kill = pid => call('gui_stop', { pid });
  await t.test('batched OpenAt and Open route poll_oneoff through the seat devices', async () => {
    const { default: binaryen } = await import('binaryen');
    const source = await readFile(new URL('./fixtures/gui-device-poll.wat', import.meta.url), 'utf8');
    const probe = binaryen.parseText(source);
    try {
      await call('test_gui_poll_probe', { module: await WebAssembly.compile(probe.emitBinary()) });
    } finally { probe.dispose(); }
    const pid = await launch('compositor');
    const result = await until('gui-exit', e => e.pid === pid);
    assert.equal(result.status, 0, result.stderr);
  });
  const comp = await launch('compositor');
  await display('set_drag_mode');
  await assert.rejects(call('proc_openat', { pid: comp, dirfd: -100, path: '/dev/null', oflags: 0 }), e => e.errno === 'EPERM');
  const duplicate = await launch('compositor');
  assert.match((await until('gui-exit', v => v.pid === duplicate)).stderr, /EBUSY/);
  await call('test_gui_bundle', { hold: true });
  const stalled = await launch('gui-sample-doc');
  await until('test-bundle-pending', v => v);
  const bundle = '/usr/share/gui/samples/doc-view.json';
  const stalledFd = await launch('gui-sample-doc', ['--request', JSON.stringify({
    op: 'create_surface', spec: { role: 'window', title: 'Pending fd', rect: { x: 0, y: 0, width: 100, height: 100 },
      min_size: { width: 1, height: 1 }, max_size: null, resizable: false,
      kind: { document: { bundle_path: '/unopened', expected_sha384: '0'.repeat(96) } } },
  }), '--fd', bundle]);
  const pixel = await launch('gui-sample-pixel');
  const live = await display('map', c => c.owner_pid === pixel);
  await call('gui_host_event', { event: { op: 'key', surface_id: live.surface_id, key: 'x', code: 'KeyX', paste: false } });
  await display('set_a11y', c => c.surface_id === live.surface_id && c.a11y.live_announcement === 'Key x');
  assert.match((await until('gui-exit', v => v.pid === stalled)).stderr, /ETIMEDOUT/);
  assert.deepEqual(JSON.parse((await until('gui-exit', v => v.pid === stalledFd)).stdout), { op: 'error', errno: 'ETIMEDOUT' });
  await call('test_gui_bundle', { hold: false });
  const doc = await launch('gui-sample-doc');
  const a = await display('map', c => c.owner_pid === doc), b = await display('map', c => c.owner_pid === pixel);
  assert.equal(a.document.content_sha384, sha(await readFile(join(defaultDistDir(), 'usr/share/gui/samples/doc-view.json'))));
  assert.equal(b.document, null); assert.notEqual(a.surface_id, b.surface_id);
  await t.test('G-06 packaged Worker drag latency in both modes', async () => {
    const bounds = { x: 0, y: 0, width: 1280, height: 800 }, id = a.surface_id;
    const input = event => call('gui_host_event', { event });
    let origin = a.rect;
    for (const mode of ['local_lease', 'roundtrip']) {
      let at = events.length;
      await call('gui_viewport', { bounds, mode }); await display('geometry', c => c.surface_id === id, at);
      await call('gui_worker_metrics', { pid: comp, start: true });
      const start = performance.now(), before = packets, samples = [];
      at = events.length;
      await input({ op: 'pointer_down', surface_id: id, hit_region: 'titlebar', pointer_id: 7, x: 40, y: 40, timestamp_ms: Date.now() });
      const { lease } = await display('begin_interactive_op', c => c.lease.surface_id === id, at);
      let lastProgress = -Infinity;
      const dispatches = new Map(), count = 120, cadence = performance.now();
      await Promise.all(Array.from({ length: count }, (_, index) => {
        const serial = index + 1;
        return new Promise(resolve => setTimeout(resolve, Math.max(0, cadence + serial * 1000 / 60 - performance.now()))).then(() => {
          const time = performance.now(), rect = gestureRect(origin, serial, 0, lease);
          dispatches.set(serial, time);
          if (mode === 'local_lease') {
            samples.push(performance.now() - time);
            if (time - lastProgress < 100) return;
            lastProgress = time;
          }
          return input({ op: 'interactive_op_progress', serial, surface_id: id, lease_id: lease.lease_id, rect, snap_hint: null });
        });
      }));
      const rect = gestureRect(origin, count, 0, lease);
      const firstProgress = at;
      at = events.length;
      await input({ op: 'interactive_op_end', surface_id: id, lease_id: lease.lease_id, rect, snap_hint: null, canceled: false });
      origin = (await display('geometry', c => c.surface_id === id, at)).rect;
      assert.deepEqual(origin, rect);
      if (mode === 'roundtrip') for (const m of events.slice(firstProgress)) {
        if (m.event === 'gui-display' && m.value.op === 'drag_frame' && m.value.lease_id === lease.lease_id) {
          samples.push(m.at - dispatches.get(m.value.serial));
        }
      }
      assert.ok(samples.length > 0 && samples.length <= count);
      const pageMessages = packets - before, elapsed = performance.now() - start;
      const processMessages = await call('gui_worker_metrics', { pid: comp, start: false });
      assert.ok(processMessages > 0);
      t.diagnostic('Worker drag ' + JSON.stringify({ mode, ...dragStatistics(samples, pageMessages + processMessages, elapsed, count), pageMessages, processMessages }));
    }
  });
  const sys = async (op, sudo = false) => (await call('mount_sys', { calls: [op], sudo }))[0];
  const seatSession = await call('source_session');
  for (const path of ['/dev/display', '/dev/input']) {
    const stat = (await sys({ stat: { path } })).ok;
    assert.deepEqual([stat.uid, stat.gid, stat.mode & 0o777], [0, 0, 0o600]);
    assert.equal((await sys({ open: { path, flags: 0 } })).err.errno, seatSession.uid === 0 ? 'EPERM' : 'EACCES');
    assert.equal((await sys({ open: { path, flags: 0 } }, true)).err.errno, 'EPERM');
    const handle = (await sys({ open: { path, flags: 0o10000000 } })).ok;
    assert.ok(handle.fd >= 0);
    assert.ok('ok' in await sys({ close: { fd: handle.fd } }));
  }
  const probe = async req => {
    const pid = await launch('gui-sample-doc',['--request', JSON.stringify(req)]);
    return JSON.parse((await until('gui-exit', v => v.pid === pid)).stdout);
  };
  for (const [request, errno] of [
    [{ op: 'hello', versions: [42], required: [] }, 'EPROTONOSUPPORT'],
    [{ op: 'hello', versions: [1], required: ['unknown'] }, 'EOPNOTSUPP'],
    [{ op: 'destroy', surface_id: a.surface_id }, 'EACCES'],
    [{ op: 'create_surface', spec: { role: 'lock', kind: 'pixel', title: '', rect: a.rect, min_size: { width: 1, height: 1 }, max_size: null, resizable: false } }, 'EPERM'],
    [{ op: 'create_surface', spec: { role: 'window', kind: { host: { component: 'terminal' } }, title: 'Terminal', rect: a.rect, min_size: { width: 280, height: 180 }, max_size: null, resizable: true, app_id: 'terminal' } }, 'EPERM'],
    [{ op: 'create_surface', spec: { role: 'window', kind: { host: { component: 'files' } }, title: 'Files', rect: a.rect, min_size: { width: 280, height: 180 }, max_size: null, resizable: true, app_id: 'files' } }, 'EPERM'],
    [{ op: 'create_surface', spec: { role: 'window', kind: { host: { component: 'mounts' } }, title: 'Mounts', rect: a.rect, min_size: { width: 280, height: 180 }, max_size: null, resizable: true, app_id: 'mounts' } }, 'EPERM'],
    [{ op: 'create_surface', spec: { role: 'window', kind: { host: { component: 'editor' } }, title: 'Editor', rect: a.rect, min_size: { width: 280, height: 180 }, max_size: null, resizable: true, app_id: 'editor' } }, 'EPERM'],
    [{ op: 'create_surface', spec: { role: 'window', kind: { host: { component: 'viewer' } }, title: 'Preview', rect: a.rect, min_size: { width: 280, height: 180 }, max_size: null, resizable: true, app_id: 'preview' } }, 'EPERM'],
  ]) assert.deepEqual(await probe(request), { op: 'error', errno });
  const { port1, port2 } = new MessageChannel();
  t.after(() => port1.close());
  await call('gui_surface_port', { surface_id: a.surface_id, port: port2 }, [port2]);
  const message = new Promise(resolve => port1.once('message', resolve));
  port1.postMessage({ type: 'message', text: JSON.stringify({ action: 'edit', text: '日本語' }) });
  assert.deepEqual(await message, { text: '3 characters' });
  const command = (action, extra) => port1.postMessage({ type: 'message', text: JSON.stringify({ action, ...extra }) });
  const response = () => new Promise(resolve => port1.once('message', m => resolve(m.text)));
  const sendInput = event => call('gui_host_event', { event });
  await sendInput({ op: 'focus_request', surface_id: a.surface_id });
  await sendInput({ op: 'host_focus' });
  for (const spoof of [{ type: 'pointerdown', pointer_id: 1 }, { type: 'key', paste: true }, { type: 'shortcut', key: 'next' }]) port1.postMessage(spoof);
  for (const [action, errno] of [['copy','EACCES'],['pick','EACCES'],['paste','EACCES'],['drag','EPERM']]) {
    const denied = response(); command(action, ['copy','drag'].includes(action) ? { text: 'sample' } : {});
    assert.equal(await denied, errno);
  }
  await sendInput({ op: 'focus_request', surface_id: b.surface_id });
  let reply = response(); command('pick'); assert.equal(await reply, 'EACCES');
  await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: a.surface_id, pointer_id: 1, x: 0, y: 0, timestamp_ms: Date.now() });
  command('copy', { text: 'seat clipboard' });
  await display('clipboard_write');
  reply = response(); command('paste'); assert.equal(await reply, 'EACCES');
  await sendInput({ op: 'key', surface_id: a.surface_id, paste: true });
  await sendInput({ op: 'key', surface_id: a.surface_id, paste: false });
  reply = response(); command('paste'); assert.equal(await reply, 'seat clipboard');
  reply = response(); await sendInput({ op: 'paste', surface_id: a.surface_id, text: 'from the host' }); assert.equal(await reply, 'from the host');
  await call('test_gui_dequeue_errors');
  reply = response();
  await sendInput({ op: 'paste', surface_id: a.surface_id, text: '\u0000'.repeat(1 << 20) });
  assert.equal(await reply, 'Pasted 1048576 bytes');
  command('pick');
  const pick = await display('pick_file');
  reply = response();
  await call('gui_picker_result', { surface_id: a.surface_id, request_id: pick.request_id, file: null });
  assert.equal(await reply, 'ECANCELED');
  const beforePick = events.length;
  await sendInput({ op: 'key', surface_id: a.surface_id, paste: false });
  command('pick');
  const chosen = await display('pick_file', () => true, beforePick);
  reply = response();
  await call('gui_picker_result', { surface_id: a.surface_id, request_id: chosen.request_id, file: new File(['hello'], 'chosen.txt') });
  assert.equal(await reply, 'Selected 5 bytes');
  for (const expected of ['Notification sent','Notification sent','Notification sent','EAGAIN']) {
    reply = response(); command('notify'); assert.equal(await reply, expected);
  }
  const bad = await launch('gui-sample-doc', ['--sha384', '0'.repeat(96)]);
  assert.match((await until('gui-exit', v => v.pid === bad)).stderr, /EIO/);
  const req = { op: 'create_surface', spec: { role: 'window', title: 'Passed file', rect: a.rect,
    min_size: { width: 1, height: 1 }, max_size: null, resizable: false,
    kind: { document: { bundle_path: '/unopened', expected_sha384: a.document.content_sha384 } } } };
  const passed = await launch('gui-sample-doc', ['--request', JSON.stringify(req), '--fd', bundle]);
  assert.equal(JSON.parse((await until('gui-exit', v => v.pid === passed)).stdout).op, 'created');
  await t.test('G-09 an unfocused Document starts a drag and only the drop delivers its text', async () => {
    const targetPid = await launch('gui-sample-doc');
    const target = (await display('map', c => c.owner_pid === targetPid)).surface_id;
    const ports = new MessageChannel();
    t.after(() => ports.port1.close());
    await call('gui_surface_port', { surface_id: target, port: ports.port2 }, [ports.port2]);
    const nextText = () => new Promise(resolve => ports.port1.once('message', m => resolve(m.text)));
    const after = events.length;
    await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: a.surface_id, pointer_id: 7, x: 0, y: 0, timestamp_ms: Date.now() });
    await display('focus', c => c.surface_id === a.surface_id, after);
    command('drag', { text: 'only on drop' });
    await display('dnd_tracking', c => c.active && c.pointer_id === 7, after);
    const offer = nextText();
    await sendInput({ op: 'dnd_hover', surface_id: target, pointer_id: 7, x: 10, y: 15 });
    assert.equal(await offer, 'Offered text/plain');
    const dropped = nextText();
    await sendInput({ op: 'dnd_drop', surface_id: target, pointer_id: 7, button: 0 });
    assert.equal(await dropped, 'only on drop');
    await kill(targetPid);
    await display('unmap', c => c.surface_id === target, after);
  });
  await t.test('L6a packaged /usr/bin/terminal spawns /usr/bin/osh on a PTY, streams frames and handles exit', async () => {
    const after = events.length;
    const termPid = await launch('terminal');
    const termMap = await display('map', c => c.owner_pid === termPid, after);
    assert.equal(termMap.app_id, 'terminal');
    assert.equal('compat_app' in termMap, false);
    assert.equal(
      termMap.document.content_sha384,
      sha(await readFile(join(defaultDistDir(), 'usr/share/gui/terminal/terminal.json'))),
    );
    const ports = new MessageChannel();
    t.after(() => ports.port1.close());
    await call('gui_surface_port', { surface_id: termMap.surface_id, port: ports.port2 }, [ports.port2]);
    const chunks = new Map();
    const rows = [];
    let lastState = null;
    let lastExited = null;
    let onFrame;
    const screenText = () => rows.map(r => (r || []).map(run => run[0] || '').join('')).join('\n');
    const applyDoc = msg => {
      if (msg.t === 'chunk') {
        let bucket = chunks.get(msg.id);
        if (!bucket) { bucket = new Array(msg.n).fill(null); chunks.set(msg.id, bucket); }
        bucket[msg.i] = msg.d;
        if (bucket.every(s => typeof s === 'string')) {
          chunks.delete(msg.id);
          applyDoc(JSON.parse(bucket.join('')));
        }
        return;
      }
      if (msg.t === 'frame') {
        if (msg.full) rows.length = 0;
        for (const [idx, runs] of msg.lines || []) rows[idx] = runs;
        if (rows.length > (msg.total || 0)) rows.length = msg.total || 0;
        lastState = msg.state;
        lastExited = msg.exited;
        onFrame?.();
      }
    };
    ports.port1.on('message', m => {
      if (typeof m?.text === 'string') {
        assert.ok(Buffer.byteLength(m.text, 'utf8') <= 4096);
        applyDoc(JSON.parse(m.text));
      }
    });
    const waitFrame = async (predicate, label) => {
      const deadline = Date.now() + 12000;
      while (!predicate()) {
        if (Date.now() > deadline) {
          assert.fail(`Timeout waiting for ${label}; state=${lastState} exited=${lastExited} screen=${JSON.stringify(screenText().slice(-500))}`);
        }
        await new Promise(resolve => {
          const timer = setTimeout(resolve, 100);
          onFrame = () => { clearTimeout(timer); resolve(); };
        });
      }
    };
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'ready', cols: 80, rows: 24 }) });
    await waitFrame(() => lastState === 'idle', 'initial osh prompt');
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'in', d: 'echo L6A_LIVE_OK && tty\r' }) });
    await waitFrame(() => screenText().includes('L6A_LIVE_OK') && /\/dev\/pts\/\d+/.test(screenText()), 'echo and tty output');
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'in', d: 'exit 5\r' }) });
    await waitFrame(() => lastExited === 5 && screenText().includes('[Process exited with status 5]'), 'shell exit 5 banner');
    assert.ok(!events.some(m => m.event === 'gui-exit' && m.value.pid === termPid));
    await kill(termPid);
    await display('unmap', c => c.surface_id === termMap.surface_id, after);
  });
  await t.test('L6b-1 packaged /usr/bin/files lists directories, navigates, and handles multi-file SCM_RIGHTS upload', async st => {
    const dir = '/tmp/l6b-proto-' + Date.now().toString(36);
    assert.ok('ok' in await sys({ mkdir: { path: dir, mode: 0o755 } }));
    const after = events.length;
    const filesPid = await launch('files', ['--dir', dir]);
    st.after(async () => { await kill(filesPid).catch(() => {}); });
    const filesMap = await display('map', c => c.owner_pid === filesPid, after);
    assert.equal(filesMap.app_id, 'files');
    assert.equal(
      filesMap.document.content_sha384,
      sha(await readFile(join(defaultDistDir(), 'usr/share/gui/files/files.json'))),
    );
    const ports = new MessageChannel();
    st.after(() => ports.port1.close());
    await call('gui_surface_port', { surface_id: filesMap.surface_id, port: ports.port2 }, [ports.port2]);
    const chunks = new Map();
    let lastState = null;
    let lastProgress = null;
    let onMsg;
    const applyDoc = msg => {
      if (msg.t === 'chunk') {
        let bucket = chunks.get(msg.id);
        if (!bucket) { bucket = new Array(msg.n).fill(null); chunks.set(msg.id, bucket); }
        bucket[msg.i] = msg.d;
        if (bucket.every(s => typeof s === 'string')) {
          chunks.delete(msg.id);
          applyDoc(JSON.parse(bucket.join('')));
        }
        return;
      }
      if (msg.t === 'state') lastState = msg;
      else if (msg.t === 'progress') lastProgress = msg;
      onMsg?.();
    };
    ports.port1.on('message', m => {
      if (typeof m?.text === 'string') {
        assert.ok(Buffer.byteLength(m.text, 'utf8') <= 4096);
        applyDoc(JSON.parse(m.text));
      }
    });
    const waitDoc = async (predicate, label) => {
      const deadline = Date.now() + 12000;
      while (!predicate()) {
        if (Date.now() > deadline) {
          assert.fail(`Timeout waiting for ${label}; state=${JSON.stringify(lastState)} progress=${JSON.stringify(lastProgress)}`);
        }
        await new Promise(resolve => {
          const timer = setTimeout(resolve, 100);
          onMsg = () => { clearTimeout(timer); resolve(); };
        });
      }
    };
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'ready' }) });
    await waitDoc(() => lastState?.cwd === dir, 'initial files state');
    const beforePick = events.length;
    await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: filesMap.surface_id, pointer_id: 9, x: 10, y: 10, timestamp_ms: Date.now() });
    await sendInput({ op: 'pointer_up', surface_id: filesMap.surface_id, pointer_id: 9, button: 0, x: 10, y: 10, canceled: false });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'upload' }) });
    const pick = await display('pick_file', c => c.surface_id === filesMap.surface_id, beforePick);
    assert.equal(pick.multiple, true);
    assert.equal(pick.cloud_dest ?? null, null);
    await call('gui_picker_result', {
      surface_id: filesMap.surface_id,
      request_id: pick.request_id,
      files: [new File(['alpha'], 'a.txt'), new File(['bravo!'], 'b.txt')],
    });
    await waitDoc(
      () => lastProgress && !lastProgress.uploading && lastProgress.text.includes('✓ a.txt') && lastProgress.text.includes('✓ b.txt'),
      'multi-file upload completion',
    );
    await waitDoc(
      () => lastState?.entries?.map(e => e.name).includes('a.txt') && lastState.entries.map(e => e.name).includes('b.txt'),
      'uploaded entries listed',
    );
    // Conflict on duplicate upload reports exact refusal message.
    const beforeConflict = events.length;
    await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: filesMap.surface_id, pointer_id: 10, x: 10, y: 10, timestamp_ms: Date.now() });
    await sendInput({ op: 'pointer_up', surface_id: filesMap.surface_id, pointer_id: 10, button: 0, x: 10, y: 10, canceled: false });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'upload' }) });
    const conflictPick = await display('pick_file', c => c.surface_id === filesMap.surface_id, beforeConflict);
    await call('gui_picker_result', {
      surface_id: filesMap.surface_id,
      request_id: conflictPick.request_id,
      files: [new File(['overwrite'], 'a.txt')],
    });
    await waitDoc(
      () => lastProgress && !lastProgress.uploading && lastProgress.text.includes('File already exists; rename it before uploading'),
      'duplicate conflict error',
    );
    await kill(filesPid);
    await display('unmap', c => c.surface_id === filesMap.surface_id, after);
  });
  await t.test('L6b-2 packaged /usr/bin/mounts maps a sealed Document surface, fences host mount consent and exits cleanly on close', async st => {
    const after = events.length;
    const mountsPid = await launch('mounts', ['--tab', 'add']);
    st.after(async () => { await kill(mountsPid).catch(() => {}); });
    const mountsMap = await display('map', c => c.owner_pid === mountsPid, after);
    assert.equal(mountsMap.app_id, 'mounts');
    assert.equal(
      mountsMap.document.content_sha384,
      sha(await readFile(join(defaultDistDir(), 'usr/share/gui/mounts/mounts.json'))),
    );
    const ports = new MessageChannel();
    st.after(() => ports.port1.close());
    await call('gui_surface_port', { surface_id: mountsMap.surface_id, port: ports.port2 }, [ports.port2]);
    const chunks = new Map();
    let lastSnap = null;
    let onMsg;
    const applyDoc = msg => {
      if (msg.t === 'chunk') {
        let bucket = chunks.get(msg.id);
        if (!bucket) { bucket = new Array(msg.n).fill(null); chunks.set(msg.id, bucket); }
        bucket[msg.i] = msg.d;
        if (bucket.every(s => typeof s === 'string')) {
          chunks.delete(msg.id);
          applyDoc(JSON.parse(bucket.join('')));
        }
        return;
      }
      if (msg.t === 'snapshot') lastSnap = msg;
      onMsg?.();
    };
    ports.port1.on('message', m => {
      if (typeof m?.text === 'string') {
        assert.ok(Buffer.byteLength(m.text, 'utf8') <= 4096);
        applyDoc(JSON.parse(m.text));
      }
    });
    const waitSnap = async (predicate, label) => {
      const deadline = Date.now() + 12000;
      while (!predicate()) {
        if (Date.now() > deadline) {
          assert.fail(`Timeout waiting for ${label}; snap=${JSON.stringify(lastSnap)}`);
        }
        await new Promise(resolve => {
          const timer = setTimeout(resolve, 100);
          onMsg = () => { clearTimeout(timer); resolve(); };
        });
      }
    };
    const beforeCap = events.length;
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'ready' }) });
    const capReq = await display('portal', c => c.surface_id === mountsMap.surface_id && c.request?.portal === 'mounts' && c.request?.action?.action === 'capabilities', beforeCap);
    // Forged portal_result over gui_host_event must be refused with EACCES.
    await assert.rejects(
      sendInput({ op: 'portal_result', request_id: capReq.request_id, surface_id: mountsMap.surface_id, response: { portal: 'mounts', outcome: { status: 'canceled', errno: 'ECANCELED' } } }),
      e => e.errno === 'EACCES',
    );
    // Forged mount grant over gui_portal_result (bypassing gui_portal_commit) must be refused with EACCES.
    await assert.rejects(
      call('gui_portal_result', {
        request_id: capReq.request_id,
        surface_id: mountsMap.surface_id,
        response: { portal: 'mounts', outcome: { status: 'granted', source_id: 'fake', label: 'x', writable: true } },
      }),
      e => e.errno === 'EACCES',
    );
    await call('gui_portal_result', {
      request_id: capReq.request_id,
      surface_id: mountsMap.surface_id,
      response: {
        portal: 'mounts',
        outcome: {
          status: 'capabilities',
          host_picker: true,
          origin: 'http://127.0.0.1:8788',
          browser_label: 'Chromium',
          relay_ready: false,
          account_user: '',
          signed_in: false,
        },
      },
    });
    await waitSnap(() => lastSnap?.ready_for_consent === true && lastSnap?.tab === 'add' && lastSnap?.helper_mode === false, 'initial mounts snapshot');
    // Without a recent user gesture, mutating Mounts Portal is denied with EACCES and NEVER flips helper_mode.
    await sendInput({ op: 'host_focus' });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'pick_host_folder', name: 'project', writable: false, execute: true, cloud: false, save: false }) });
    await waitSnap(() => /permission denied/i.test(lastSnap?.notice || '') && lastSnap?.submitting === false && lastSnap?.helper_mode === false, 'gesture-denied mount consent');
    // With a fresh pointer gesture, Mounts Portal is forwarded; Canceled must NOT flip helper_mode.
    const beforePick = events.length;
    await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: mountsMap.surface_id, pointer_id: 11, x: 10, y: 10, timestamp_ms: Date.now() });
    await sendInput({ op: 'pointer_up', surface_id: mountsMap.surface_id, pointer_id: 11, button: 0, x: 10, y: 10, canceled: false });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'pick_host_folder', name: 'project', writable: true, execute: true, cloud: false, save: false }) });
    const pickReq = await display('portal', c => c.surface_id === mountsMap.surface_id && c.request?.portal === 'mounts' && c.request?.action?.action === 'pick_host_folder', beforePick);
    assert.equal(pickReq.request.action.writable, true);
    await call('gui_portal_result', {
      request_id: pickReq.request_id,
      surface_id: mountsMap.surface_id,
      response: { portal: 'mounts', outcome: { status: 'canceled', errno: 'ECANCELED' } },
    });
    await waitSnap(() => lastSnap?.notice === 'Cancelled.' && lastSnap?.helper_mode === false && lastSnap?.submitting === false, 'canceled pick keeps helper_mode false');
    // Only Unsupported flips helper_mode = true.
    const beforeUnsup = events.length;
    await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: mountsMap.surface_id, pointer_id: 12, x: 10, y: 10, timestamp_ms: Date.now() });
    await sendInput({ op: 'pointer_up', surface_id: mountsMap.surface_id, pointer_id: 12, button: 0, x: 10, y: 10, canceled: false });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'pick_host_folder', name: 'project', writable: false, execute: true, cloud: false, save: false }) });
    const unsupReq = await display('portal', c => c.surface_id === mountsMap.surface_id && c.request?.portal === 'mounts' && c.request?.action?.action === 'pick_host_folder', beforeUnsup);
    await call('gui_portal_result', {
      request_id: unsupReq.request_id,
      surface_id: mountsMap.surface_id,
      response: { portal: 'mounts', outcome: { status: 'unsupported', origin: 'http://127.0.0.1:8788', detail: 'No host picker.' } },
    });
    await waitSnap(() => lastSnap?.helper_mode === true && lastSnap?.origin === 'http://127.0.0.1:8788', 'unsupported flips helper_mode');
    // CloseRequested exits cleanly with status 0 and unmaps the surface.
    const beforeClose = events.length;
    await sendInput({ op: 'chrome_action', surface_id: mountsMap.surface_id, state: null });
    const exited = await until('gui-exit', e => e.pid === mountsPid, beforeClose);
    assert.equal(exited.status, 0, exited.stderr);
    await display('unmap', c => c.surface_id === mountsMap.surface_id, beforeClose);
  });
  await t.test('Unified Portal IPC: /usr/bin/settings maps sealed Document surface, enforces gestures & cross-app isolation, persists ~/.config/os/settings.json', async st => {
    const after = events.length;
    const settingsPid = await launch('settings', ['--section', 'appearance']);
    st.after(async () => { await kill(settingsPid).catch(() => {}); });
    const settingsMap = await display('map', c => c.owner_pid === settingsPid, after);
    assert.equal(settingsMap.app_id, 'settings');
    assert.equal(
      settingsMap.document.content_sha384,
      sha(await readFile(join(defaultDistDir(), 'usr/share/gui/settings/settings.json'))),
    );
    const ports = new MessageChannel();
    st.after(() => ports.port1.close());
    await call('gui_surface_port', { surface_id: settingsMap.surface_id, port: ports.port2 }, [ports.port2]);
    const chunks = new Map();
    let lastSnap = null;
    let onMsg;
    const applyDoc = msg => {
      if (msg.t === 'chunk') {
        let bucket = chunks.get(msg.id);
        if (!bucket) { bucket = new Array(msg.n).fill(null); chunks.set(msg.id, bucket); }
        bucket[msg.i] = msg.d;
        if (bucket.every(s => typeof s === 'string')) {
          chunks.delete(msg.id);
          applyDoc(JSON.parse(bucket.join('')));
        }
        return;
      }
      if (msg.t === 'snapshot') lastSnap = msg;
      onMsg?.();
    };
    ports.port1.on('message', m => {
      if (typeof m?.text === 'string') {
        assert.ok(Buffer.byteLength(m.text, 'utf8') <= 4096);
        applyDoc(JSON.parse(m.text));
      }
    });
    const waitSnap = async (predicate, label) => {
      const deadline = Date.now() + 12000;
      while (!predicate()) {
        if (Date.now() > deadline) {
          assert.fail(`Timeout waiting for ${label}; snap=${JSON.stringify(lastSnap)}`);
        }
        await new Promise(resolve => {
          const timer = setTimeout(resolve, 100);
          onMsg = () => { clearTimeout(timer); resolve(); };
        });
      }
    };
    const beforeReady = events.length;
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'ready' }) });
    const [acctReq, deskReq] = await Promise.all([
      display('portal', c => c.surface_id === settingsMap.surface_id && c.request?.portal === 'account' && c.request?.action?.action === 'status', beforeReady),
      display('portal', c => c.surface_id === settingsMap.surface_id && c.request?.portal === 'desktop' && c.request?.action?.action === 'get_preferences', beforeReady),
    ]);
    await call('gui_portal_result', {
      request_id: acctReq.request_id,
      surface_id: settingsMap.surface_id,
      response: {
        portal: 'account',
        outcome: {
          status: 'state',
          local: {
            username: 'root',
            uid: 0,
            gid: 0,
            home: '/root',
            root_volume_uuid: '12345678-aaaa',
            forked_from: null,
            ephemeral_if_unmodified: false,
            can_sudo: true,
            root_fstype: 'cowfs',
          },
          cloud: {
            signed_in: false,
            cloud_user: null,
            scope: { cloud_fs: false },
            cloud_mount_active: false,
            attached_devices: [],
          },
          notice: null,
        },
      },
    });
    await call('gui_portal_result', {
      request_id: deskReq.request_id,
      surface_id: settingsMap.surface_id,
      response: {
        portal: 'desktop',
        outcome: { status: 'preferences', theme: 'light', dock_autohide: false, fullscreen: false },
      },
    });
    await waitSnap(() => lastSnap?.ready === true && lastSnap?.section === 'appearance' && lastSnap?.theme === 'light', 'initial settings snapshot');
    // Without a fresh user gesture, mutating Desktop Portal is denied with EACCES.
    await sendInput({ op: 'host_focus' });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'set_preferences', theme: 'dark', dock_autohide: true }) });
    await waitSnap(() => /permission denied/i.test(lastSnap?.error || '') && lastSnap?.busy === false, 'gesture-denied settings portal');
    // With a fresh pointer gesture, Desktop::ApplyPreferences is forwarded and persisted to ~/.config/os/settings.json.
    const beforePref = events.length;
    await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: settingsMap.surface_id, pointer_id: 21, x: 10, y: 10, timestamp_ms: Date.now() });
    await sendInput({ op: 'pointer_up', surface_id: settingsMap.surface_id, pointer_id: 21, button: 0, x: 10, y: 10, canceled: false });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'set_preferences', theme: 'dark', dock_autohide: true }) });
    const prefReq = await display('portal', c => c.surface_id === settingsMap.surface_id && c.request?.portal === 'desktop' && c.request?.action?.action === 'apply_preferences', beforePref);
    assert.deepEqual(prefReq.request.action, { action: 'apply_preferences', theme: 'dark', dock_autohide: true });
    await call('gui_portal_result', {
      request_id: prefReq.request_id,
      surface_id: settingsMap.surface_id,
      response: { portal: 'desktop', outcome: { status: 'preferences', theme: 'dark', dock_autohide: true, fullscreen: false } },
    });
    await waitSnap(() => lastSnap?.theme === 'dark' && lastSnap?.dock_autohide === true && lastSnap?.busy === false, 'applied dark preferences');
    // Security isolation: an unprivileged Document client (`gui-sample-doc`) attempting ANY Portal
    // (`account` or `mounts`) is immediately refused by the kernel broker (never reaches host display).
    const rogueAfter = events.length;
    const roguePid = await launch('gui-sample-doc', [
      '--request',
      JSON.stringify({ op: 'portal', surface_id: 0, request: { portal: 'account', action: { action: 'status' } } }),
    ]);
    st.after(async () => { await kill(roguePid).catch(() => {}); });
    const rogueExit = await until('gui-exit', e => e.pid === roguePid, rogueAfter);
    const leaked = events.slice(rogueAfter).some(m => m.event === 'gui-display' && m.value?.op === 'portal' && m.value?.owner_pid === roguePid);
    assert.equal(leaked, false, `unprivileged client must never reach host portal broker (exit=${JSON.stringify(rogueExit)})`);
    // CloseRequested exits cleanly with status 0 and unmaps.
    const beforeClose = events.length;
    await sendInput({ op: 'chrome_action', surface_id: settingsMap.surface_id, state: null });
    const exited = await until('gui-exit', e => e.pid === settingsPid, beforeClose);
    assert.equal(exited.status, 0, exited.stderr);
    await display('unmap', c => c.surface_id === settingsMap.surface_id, beforeClose);
  });
  await t.test('L6c-1 packaged /usr/bin/editor opens, detects ESTALE conflict, exports with gesture, and saves cleanly', async st => {
    const filePath = '/tmp/l6c-editor-proto.txt';
    const wopen = await sys({ open: { path: filePath, flags: 0o1101, mode: 0o644 } });
    assert.ok(wopen.ok, JSON.stringify(wopen));
    const pw1 = await sys({ pwrite: { fd: wopen.ok.fd, index: 0, data: Buffer.from('v1\n').toString('base64') } });
    assert.ok(pw1.ok, JSON.stringify(pw1));
    await sys({ close: { fd: wopen.ok.fd } });

    const beforeStart = events.length;
    const editorPid = await launch('editor', ['--wait', '--', filePath]);
    st.after(async () => { await kill(editorPid).catch(() => {}); });
    const editorMap = await display('map', c => c.owner_pid === editorPid, beforeStart);
    assert.equal(editorMap.app_id, 'editor');
    assert.equal(editorMap.role, 'window');
    assert.ok(editorMap.document && editorMap.document.bundle?.js);
    await documentSource(editorMap.document, 'l6c-editor-nonce');
    const ports = new MessageChannel(); st.after(() => ports.port1.close());
    await call('gui_surface_port', { surface_id: editorMap.surface_id, port: ports.port2 }, [ports.port2]);

    const chunks = new Map();
    let lastState = null;
    let onMsg = null;
    const applyDoc = msg => {
      if (msg.t === 'chunk') {
        let bucket = chunks.get(msg.id);
        if (!bucket) { bucket = new Array(msg.n); chunks.set(msg.id, bucket); }
        bucket[msg.i] = msg.d;
        if (bucket.every(s => typeof s === 'string')) {
          chunks.delete(msg.id);
          applyDoc(JSON.parse(bucket.join('')));
        }
        return;
      }
      if (msg.t === 'init' || msg.t === 'status' || msg.t === 'replace_content') lastState = msg;
      onMsg?.();
    };
    ports.port1.on('message', m => {
      if (typeof m?.text === 'string') {
        assert.ok(Buffer.byteLength(m.text, 'utf8') <= 4096);
        applyDoc(JSON.parse(m.text));
      }
    });
    const waitState = async (pred, label) => {
      const deadline = Date.now() + 12000;
      while (!pred()) {
        if (Date.now() > deadline) assert.fail(`Timeout waiting for ${label}; state=${JSON.stringify(lastState)}`);
        await new Promise(resolve => {
          const timer = setTimeout(resolve, 100);
          onMsg = () => { clearTimeout(timer); resolve(); };
        });
      }
    };
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'ready' }) });
    await waitState(() => lastState?.t === 'init' && lastState?.content === 'v1\n', 'initial editor open');

    // Externally modify the file so conditional revision save hits ESTALE conflict!
    const w2 = await sys({ open: { path: filePath, flags: 0o1001, mode: 0o644 } });
    assert.ok(w2.ok, JSON.stringify(w2));
    const pw2 = await sys({ pwrite: { fd: w2.ok.fd, index: 0, data: Buffer.from('external-v2\n').toString('base64') } });
    assert.ok(pw2.ok, JSON.stringify(pw2));
    await sys({ close: { fd: w2.ok.fd } });

    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'save', content: 'editor-v2\n', force_overwrite: false }) });
    await waitState(() => lastState?.conflict === 'changed_elsewhere', 'ESTALE conflict banner');

    // Overwrite anyway resolves the conflict and updates disk.
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'save', content: 'editor-v2\n', force_overwrite: true }) });
    await waitState(() => !lastState?.conflict && lastState?.dirty === false && /Saved/i.test(lastState?.status || ''), 'forced save');

    // ExportFile requires a recent gesture; with gesture it emits DisplayCmd::ExportFile.
    const beforeExport = events.length;
    await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: editorMap.surface_id, pointer_id: 21, x: 10, y: 10, timestamp_ms: Date.now() });
    await sendInput({ op: 'pointer_up', surface_id: editorMap.surface_id, pointer_id: 21, button: 0, x: 10, y: 10, canceled: false });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'download', content: 'editor-v2\n' }) });
    const exp = await display('export_file', c => c.surface_id === editorMap.surface_id, beforeExport);
    assert.equal(exp.filename, 'l6c-editor-proto.txt');
    assert.equal(Buffer.from(exp.data, 'base64').toString('utf8'), 'editor-v2\n');

    // Close exits cleanly with status 0 and unmaps.
    const beforeClose = events.length;
    await sendInput({ op: 'chrome_action', surface_id: editorMap.surface_id, state: null });
    const exited = await until('gui-exit', e => e.pid === editorPid, beforeClose);
    assert.equal(exited.status, 0, exited.stderr);
    await display('unmap', c => c.surface_id === editorMap.surface_id, beforeClose);
    await sys({ unlink: { path: filePath } });
  });
  await t.test('L6c-2 packaged /usr/bin/preview maps a sealed Document surface, enforces fullscreen & export gestures, rejects forged host events, and exits cleanly', async st => {
    const filePath = '/tmp/l6c-preview-proto.md';
    const wopen = await sys({ open: { path: filePath, flags: 0o1101, mode: 0o644 } });
    assert.ok(wopen.ok, JSON.stringify(wopen));
    const body = '# Preview Proto\n\nSafe local content.\n';
    const pw = await sys({ pwrite: { fd: wopen.ok.fd, index: 0, data: Buffer.from(body).toString('base64') } });
    assert.ok(pw.ok, JSON.stringify(pw));
    await sys({ close: { fd: wopen.ok.fd } });

    const beforeStart = events.length;
    const previewPid = await launch('preview', ['--', filePath]);
    st.after(async () => { await kill(previewPid).catch(() => {}); });
    const previewMap = await display('map', c => c.owner_pid === previewPid, beforeStart);
    assert.equal(previewMap.app_id, 'preview');
    assert.equal(previewMap.role, 'window');
    assert.ok(previewMap.document && previewMap.document.bundle?.js);
    await documentSource(previewMap.document, 'l6c-preview-nonce');
    const ports = new MessageChannel(); st.after(() => ports.port1.close());
    await call('gui_surface_port', { surface_id: previewMap.surface_id, port: ports.port2 }, [ports.port2]);

    const chunks = new Map();
    let lastShow = null;
    let lastFs = null;
    let lastNotice = null;
    let onMsg = null;
    const applyDoc = msg => {
      if (msg.t === 'chunk') {
        let bucket = chunks.get(msg.id);
        if (!bucket) { bucket = new Array(msg.n); chunks.set(msg.id, bucket); }
        bucket[msg.i] = msg.d;
        if (bucket.every(s => typeof s === 'string')) {
          chunks.delete(msg.id);
          applyDoc(JSON.parse(bucket.join('')));
        }
        return;
      }
      if (msg.t === 'show') lastShow = msg;
      else if (msg.t === 'fullscreen') lastFs = msg;
      else if (msg.t === 'notice') lastNotice = msg;
      onMsg?.();
    };
    ports.port1.on('message', m => {
      if (typeof m?.text === 'string') {
        assert.ok(Buffer.byteLength(m.text, 'utf8') <= 4096);
        applyDoc(JSON.parse(m.text));
      }
    });
    const waitDoc = async (pred, label) => {
      const deadline = Date.now() + 12000;
      while (!pred()) {
        if (Date.now() > deadline) {
          assert.fail(`Timeout waiting for ${label}; show=${JSON.stringify(lastShow)} fs=${JSON.stringify(lastFs)} notice=${JSON.stringify(lastNotice)}`);
        }
        await new Promise(resolve => {
          const timer = setTimeout(resolve, 100);
          onMsg = () => { clearTimeout(timer); resolve(); };
        });
      }
    };
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'ready' }) });
    await waitDoc(() => lastShow?.view === 'markdown' && lastShow?.html?.includes('Preview Proto'), 'initial markdown preview');

    // Forged privileged preview host events over gui_host_event must all be refused with EACCES.
    for (const forged of [
      { op: 'fullscreen_changed', surface_id: previewMap.surface_id, active: true, error: null },
      { op: 'preview_job_result', surface_id: previewMap.surface_id, job_id: 1, output: { kind: 'error', detail: 'forged' } },
      { op: 'media_event', surface_id: previewMap.surface_id, payload: { event: 'speaker_opened', request_id: 1, ok: true } },
      { op: 'session_event', surface_id: previewMap.surface_id, payload_json: '{}' },
    ]) {
      await assert.rejects(sendInput(forged), e => e.errno === 'EACCES');
    }

    // Fullscreen with pointer gesture emits DisplayCmd::SetFullscreen and accepts trusted gui_fullscreen_result.
    const beforeFs = events.length;
    await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: previewMap.surface_id, pointer_id: 31, x: 10, y: 10, timestamp_ms: Date.now() });
    await sendInput({ op: 'pointer_up', surface_id: previewMap.surface_id, pointer_id: 31, button: 0, x: 10, y: 10, canceled: false });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'toggle_fullscreen', active: true }) });
    const fsCmd = await display('set_fullscreen', c => c.surface_id === previewMap.surface_id && c.active === true, beforeFs);
    assert.equal(fsCmd.active, true);
    await call('gui_fullscreen_result', { surface_id: previewMap.surface_id, active: true });
    await waitDoc(() => lastFs?.active === true, 'fullscreen entered');

    // fd-backed ExportFile download with gesture emits DisplayCmd::ExportFile with exact bytes.
    const beforeExport = events.length;
    await sendInput({ op: 'pointer_down', hit_region: 'content', surface_id: previewMap.surface_id, pointer_id: 32, x: 10, y: 10, timestamp_ms: Date.now() });
    await sendInput({ op: 'pointer_up', surface_id: previewMap.surface_id, pointer_id: 32, button: 0, x: 10, y: 10, canceled: false });
    ports.port1.postMessage({ type: 'message', text: JSON.stringify({ t: 'download' }) });
    const exp = await display('export_file', c => c.surface_id === previewMap.surface_id, beforeExport);
    assert.equal(exp.filename, 'l6c-preview-proto.md');
    const expBytes = exp.data instanceof Uint8Array ? Buffer.from(exp.data) : Buffer.from(exp.data, 'base64');
    assert.equal(expBytes.toString('utf8'), body);

    // Close exits cleanly with status 0 and unmaps.
    const beforeClose = events.length;
    await sendInput({ op: 'chrome_action', surface_id: previewMap.surface_id, state: null });
    const exited = await until('gui-exit', e => e.pid === previewPid, beforeClose);
    assert.equal(exited.status, 0, exited.stderr);
    await display('unmap', c => c.surface_id === previewMap.surface_id, beforeClose);
    await sys({ unlink: { path: filePath } });
  });
  const beforeFocus = events.length;
  await call('gui_host_event', { event: { op: 'focus_request', surface_id: b.surface_id } });
  await display('focus', c => c.surface_id === b.surface_id, beforeFocus);
  const bindCanvas = async id => {
    const { port1, port2 } = new MessageChannel(); t.after(() => port1.close());
    await call('gui_pixel_canvas', { surface_id: id, generation: 1, canvas: port2, backend: 'software2d' }, [port2]);
    await display('set_a11y', c => c.surface_id === id && c.a11y.live_announcement === 'Rendered generation 1');
  };
  await bindCanvas(b.surface_id);
  let at = events.length;
  await sendInput({ op: 'key', surface_id: b.surface_id, key: 'Delete', code: 'Delete', paste: false });
  await display('unmap', c => c.surface_id === b.surface_id, at);
  await until('test-canvas-dispose', c => c.surface_id === b.surface_id && c.generation === 1, at);
  assert.ok(!events.some(m => m.event === 'gui-exit' && m.value.pid === pixel));
  await display('focus', c => c.surface_id === a.surface_id, at);
  const survivor = await launch('gui-sample-pixel');
  const canvas = await display('map', c => c.owner_pid === survivor);
  await bindCanvas(canvas.surface_id);
  at = events.length;
  await sendInput({ op: 'focus_request', surface_id: a.surface_id });
  await sendInput({ op: 'key', surface_id: a.surface_id, paste: false });
  command('pick');
  const pendingPick = await display('pick_file', () => true, at);
  const copying = call('test_gui_slow_pick', { request_id: pendingPick.request_id, surface_id: a.surface_id });
  const canceled = assert.rejects(copying, e => e.errno === 'ECANCELED');
  await until('test-copy-pending', v => v, at);
  await kill(comp); await display('seat_reset', () => true, at);
  await until('test-canvas-dispose', c => c.surface_id === canvas.surface_id && c.generation === 1, at);
  assert.ok(!events.some(m => m.event === 'gui-exit' && m.value.pid === survivor));
  await call('test_gui_finish_copy'); await canceled;
  assert.equal((await sys({ stat: { path: '/run/gui/pick-' + pendingPick.request_id } }, true)).err.errno, 'ENOENT');
  const shellPid = await call('gui_start', { program: 'gui-sample-doc', securityRole: 'lock' });
  await call('gui_start', { program: 'compositor', shellPid });
  await display('set_drag_mode', () => true, at);
  const lock = await display('map', c => c.role === 'lock', at);
  assert.equal(lock.owner_pid, shellPid); assert.notEqual(lock.surface_id, a.surface_id);
  await display('focus', c => c.surface_id === lock.surface_id && c.modal, at);
  const shellPort = new MessageChannel(); t.after(() => shellPort.port1.close());
  await call('gui_surface_port', { surface_id: lock.surface_id, port: shellPort.port2 }, [shellPort.port2]);
  await sendInput({ op: 'key', surface_id: lock.surface_id, paste: false });
  shellPort.port1.postMessage({ type: 'message', text: '{"action":"pick"}' });
  const oldLogin = await display('pick_file', c => c.surface_id === lock.surface_id, at);
  const refused = new Promise(resolve => shellPort.port1.once('message', m => resolve(m.text)));
  await call('login_refresh');
  assert.equal(await refused, 'ECANCELED');
  await assert.rejects(call('gui_picker_result', { request_id: oldLogin.request_id, surface_id: lock.surface_id, file: new File(['old'], 'old') }), e => e.errno === 'ECANCELED');

});

test('Phase 2 (#133): AccountPortal CloudApi allowlist, vault actions, #987 nits, and storage class UI parity', async t => {
  const prevAdd = globalThis.addEventListener;
  const prevRemove = globalThis.removeEventListener;
  if (typeof globalThis.addEventListener !== 'function') globalThis.addEventListener = () => {};
  if (typeof globalThis.removeEventListener !== 'function') globalThis.removeEventListener = () => {};
  t.after(() => {
    if (prevAdd === undefined) delete globalThis.addEventListener;
    else globalThis.addEventListener = prevAdd;
    if (prevRemove === undefined) delete globalThis.removeEventListener;
    else globalThis.removeEventListener = prevRemove;
  });
  const { isValidCloudApiPortalPath } = await import('../web/gui/compat-bridge.js');
  for (const ok of [
    '/api/cloud',
    '/api/cloud/context',
    '/api/cloud/orgs/acme/invites',
    '/api/cloud/orgs/acme/invite-links',
    '/api/cloud/orgs/acme/join-requests',
    '/api/cloud/orgs/acme/publisher-keys',
    '/api/cloud/trust/publisher-pins?scope_org=acme',
    '/api/volumes/members-keys?volume=os-vol-1',
    '/api/volumes/os-vol-1/dek-requests',
    '/api/volumes/os-vol-1/dek-requests?tenant=org-acme',
    '/api/volumes/os-vol-1/dek-requests/dr-1/approve',
    '/api/volumes/os-vol-1/dek-requests/dr-1/deny',
  ]) {
    assert.equal(isValidCloudApiPortalPath(ok), true, `expected allowed: ${ok}`);
  }
  for (const bad of [
    '',
    'https://evil.example/api/cloud',
    '//evil.example/api/cloud',
    '/api/cloud-auth/status',
    '/api/fs',
    '/api/cloud/../fs',
    '/api/cloud/%2e%2e/fs',
    '/api/cloud/orgs/a//b',
    '/api/cloud/orgs/a\0b',
    '/api/cloud/orgs/a#frag',
    '/api/cloud/orgs/a\\b',
    '/api/volumes/rpc',
    '/api/volumes/packs/deadbeef',
    '/api/volumes/os-vol-1/dek-requests/dr-1/unknown',
    '/api/volumes/../dek-requests',
  ]) {
    assert.equal(isValidCloudApiPortalPath(bad), false, `expected rejected: ${bad}`);
  }

  const [bridgeSrc, clientSrc, settingsCss, settingsHtml, settingsJs, settingsBinRs, mountsHtml, mountsJs, portalRs] = await Promise.all([
    readFile(new URL('../web/gui/compat-bridge.js', import.meta.url), 'utf8'),
    readClientKernelSource(REPO_ROOT),
    readFile(new URL('../web/gui/settings/settings.css', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/settings/index.html', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/settings/settings.js', import.meta.url), 'utf8'),
    readFile(new URL('../crates/services/src/bin/settings.rs', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/mounts/index.html', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/mounts/mounts.js', import.meta.url), 'utf8'),
    readFile(new URL('../crates/gui-proto/src/portal.rs', import.meta.url), 'utf8'),
  ]);

  // #987 polish nit #1: signed-out regStatus probe omits ambient cookies.
  assert.match(bridgeSrc, /const opts = \{ cache: 'no-store', credentials: 'omit' \};/);
  // CloudApi + vault-brokered portal dispatch present in compat-bridge.js (B2/B3).
  for (const act of ['cloud_api', 'cloud_sudo', 'generate_publisher_key', 'rewrap_publisher_key', 'approve_dek_request', 'rotate_volume_dek']) {
    assert.ok(bridgeSrc.includes(`action.action === '${act}'`), `missing compat-bridge handler for ${act}`);
  }
  assert.ok(bridgeSrc.includes("status: 'cloud_api_result'") && bridgeSrc.includes('http_status: httpStatus'));
  const cloudApiBlockStart = bridgeSrc.indexOf("if (action.action === 'cloud_api')");
  const cloudApiBlockEnd = bridgeSrc.indexOf("if (action.action === 'generate_publisher_key')", cloudApiBlockStart);
  const cloudApiBlock = bridgeSrc.slice(cloudApiBlockStart, cloudApiBlockEnd);
  assert.ok(cloudApiBlock.includes("kernelCall('portal_cloud_api'"), 'CloudApi must dispatch via kernel Worker portal_cloud_api bridge');
  assert.ok(!cloudApiBlock.includes('/api/cloud-auth/status'), 'B3: compat-bridge CloudApi must not rely on split GET /api/cloud-auth/status probe');
  assert.ok(!cloudApiBlock.includes('await fetch('), 'B2: compat-bridge CloudApi must not call uncredentialed page fetch directly');
  assert.ok(bridgeSrc.includes('portalRequest: request_id'), 'compat-bridge must bind portal vault actions to live portalRequest');
  // B2/B3 kernel Worker assertions: scoped X-Process-Token + X-OS-Instance + X-OS-Expected-Uid + cloudAccess on all cloud account actions.
  assert.ok(clientSrc.includes("case 'portal_cloud_api':"));
  assert.ok(clientSrc.includes("'X-Process-Token': minted.token"));
  assert.ok(clientSrc.includes("'X-OS-Instance': minted.instance_id"));
  assert.ok(clientSrc.includes("reqHeaders['X-OS-Expected-Uid'] = String(expectedUid)"));
  assert.ok(clientSrc.includes("credentials: 'same-origin'") && clientSrc.includes("redirect: 'error'"));
  assert.ok(clientSrc.includes('accountActionRequiresCloudAccess(action) && !portal.cloudAccess'));
  assert.ok(clientSrc.includes("'cloud_sign_out'"), 'cloud_sign_out remains allowed after token revocation');
  assert.ok(clientSrc.includes("'portal_cloud_api'"), 'portal_cloud_api must be marked concurrent');
  assert.ok(clientSrc.includes('coalescePortalCloudMint'), 'portal_cloud_api must coalesce concurrent auth mints');
  assert.ok(settingsBinRs.includes('SaKeyProbeStart') && settingsBinRs.includes('initial_expected_uid'));
  // H22: monotonic inviteScopeEpoch rejects late in-flight invite-link responses & org create clears token.
  assert.ok(settingsJs.includes('let inviteScopeEpoch = 0;'));
  assert.ok(settingsJs.includes('inviteScopeEpoch !== reqEpoch'));
  assert.ok(settingsJs.includes('target_slug: newSlug'), 'Settings fork must send target_slug');
  assert.ok(portalRs.includes('expected_uid: Option<u32>'), 'CloudApi portal action must carry optional expected_uid');

  // #987 polish nit #2: active cloud auth tab hover specificity fix.
  assert.ok(settingsCss.includes('.cloud-auth-tab:not(.active):hover:not(:disabled)'));
  assert.ok(!settingsCss.includes('.cloud-auth-tab:hover:not(:disabled)'));

  // Zero hardcoded org:default placeholders in Settings HTML.
  assert.ok(!settingsHtml.includes('org:default'), 'Settings HTML must not hardcode org:default');
  // cloud_fs remains unchecked by default.
  assert.match(settingsHtml, /<input type="checkbox" name="cloud_fs">/);
  // Phase 3 (#134): OCI image-backed DDI option is unlocked with dual-signature verification label.
  assert.match(settingsHtml, /<option value="oci">[^<]*Image-backed DDI[^<]*Dual-Sig Verified/i);
  assert.ok(!/<option value="oci" disabled>/i.test(settingsHtml), 'Phase 3 must unlock oci backing option');
  assert.ok(settingsHtml.includes('id="settings-tab-catalog"'), 'missing #settings-tab-catalog');
  assert.ok(settingsHtml.includes('id="settings-pane-catalog"'), 'missing #settings-pane-catalog');
  assert.match(settingsHtml, /3rd-party public community images are disabled/i);
  assert.match(settingsHtml, /Preserves ELF binaries &amp; arbitrary files; enforces archive safety &amp; quotas only/i);
  assert.ok(settingsJs.includes('let catalogLoadSeq = 0;'), 'missing monotonic catalogLoadSeq');
  assert.ok(settingsJs.includes('resetCatalogSessionState()'), 'missing resetCatalogSessionState()');
  assert.ok(!/\binnerHTML\b|\bouterHTML\b|window\.confirm\(/.test(settingsJs), 'Settings JS must never use innerHTML or window.confirm');
  // All existing + new IAM subtabs present.
  for (const tab of ['members', 'invites', 'pubkeys', 'dek', 'policies', 'sa', 'audit']) {
    assert.ok(settingsHtml.includes(`data-iam-tab="${tab}"`), `missing IAM tab ${tab}`);
    assert.ok(settingsHtml.includes(`data-iam-panel="${tab}"`), `missing IAM panel ${tab}`);
  }
  assert.match(settingsHtml, /Pinned independently of catalog metadata/i);
  assert.match(settingsHtml, /Joining an org exchanges zero encrypted volume DEKs/i);
  assert.match(settingsHtml, /Unapproved org members never receive wraps/i);
  assert.ok(settingsJs.includes('Non-ZK server-mediated concurrent RWX'));
  assert.ok(settingsJs.includes('gen #'));

  // Mounts Manager labels all 3 explicit storage classes.
  assert.ok(mountsHtml.includes('os-cowfs') && mountsHtml.includes('cloudfs') && mountsHtml.includes('ShareFs'));
  assert.ok(mountsJs.includes('os-cowfs · ZK RWO/ROX') && mountsJs.includes('cloudfs · Non-ZK RWX') && mountsJs.includes('ShareFs (osfs:) · P2P E2EE RWX'));
  assert.ok(mountsJs.includes('gen #${'));

  // Rust portal contract matches wire tags.
  for (const variant of ['CloudApi {', 'CloudSudo {', 'GeneratePublisherKey {', 'RewrapPublisherKey {', 'PublishCatalogDdi {', 'VerifyCatalog {', 'ApproveDekRequest {', 'RotateVolumeDek {', 'CloudApiResult {']) {
    assert.ok(portalRs.includes(variant), `missing portal.rs variant ${variant}`);
  }
});

test('Phase 2 (#133) Round-4 behavioral regressions: B1 vault grants, H3 hold(), H8 local-only cloudAccess, H17 mint coalescer, H18 IAM reset', async t => {
  const {
    createVaultHost,
    createPortalCloudMintCoalescer,
    PORTAL_BOUND_VAULT_RPCS,
  } = await import('../web/kernel/vault-host.js');
  const { webcrypto } = await import('node:crypto');

  // --- B1: Single-use Worker-internal portal vault grant binding & custody swap rejection ---
  let fakeNow = 1_000_000;
  let liveUid = 1000;
  const host = createVaultHost({
    cryptoApi: webcrypto,
    requirePortalGrant: true,
    now: () => fakeNow,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'alice', cloud_uid: liveUid }),
  });
  t.after(() => host.close());

  for (const rpc of PORTAL_BOUND_VAULT_RPCS) {
    await assert.rejects(
      () => host.handleRpc(rpc, { orgSlug: 'acme', volumeId: 'v1', requestId: 'r1', custodyMode: 'offline_ci' }),
      err => err?.errno === 'EACCES',
      `B1: ${rpc} must fail closed without a portal grant when requirePortalGrant=true`,
    );
  }

  // Approved `wrapped` generate_publisher_key portal -> swapping to `offline_ci` MUST fail EACCES
  // AND consume the single-use grant immediately so replay with `wrapped` also fails EACCES!
  const wrapTok = host.issuePortalVaultGrant(
    { action: 'generate_publisher_key', org_slug: 'acme', label: 'Release Key', custody_mode: 'wrapped' },
    { pid: 42, expectedUid: 1000, cloudSessionGen: 3 },
  );
  assert.ok(typeof wrapTok === 'string' && wrapTok.startsWith('pvg-'));
  await assert.rejects(
    () => host.handleRpc(
      'vault_generate_publisher_key',
      { orgSlug: 'acme', custodyMode: 'offline_ci' },
      { pid: 42, expectedUid: 1000, cloudSessionGen: 3, portalGrantToken: wrapTok },
    ),
    err => err?.errno === 'EACCES' && /custodyMode/.test(err.message),
  );
  await assert.rejects(
    () => host.handleRpc(
      'vault_generate_publisher_key',
      { orgSlug: 'acme', custodyMode: 'wrapped' },
      { pid: 42, expectedUid: 1000, cloudSessionGen: 3, portalGrantToken: wrapTok },
    ),
    err => err?.errno === 'EACCES' && /already consumed/.test(err.message),
  );

  // Tampering slug, publisherKeyId, orgSlug, rotate, PID, cloudSessionGen, UID, TTL, revoke, or lock all fail closed!
  for (const [label, badArgs, badCtx, mutate] of [
    ['slug swap', { orgSlug: 'acme', custodyMode: 'wrapped', slug: 'evil-slug' }, {}, null],
    ['keyId swap', { orgSlug: 'acme', custodyMode: 'wrapped', publisherKeyId: 'pk-evil' }, {}, null],
    ['org swap', { orgSlug: 'other-org', custodyMode: 'wrapped' }, {}, null],
    ['rotate swap', { orgSlug: 'acme', custodyMode: 'wrapped', rotate: true }, {}, null],
    ['pid mismatch', { orgSlug: 'acme', custodyMode: 'wrapped' }, { pid: 99 }, null],
    ['sessionGen mismatch', { orgSlug: 'acme', custodyMode: 'wrapped' }, { cloudSessionGen: 4 }, null],
    ['uid change', { orgSlug: 'acme', custodyMode: 'wrapped' }, { expectedUid: 1001 }, null],
    ['expired TTL', { orgSlug: 'acme', custodyMode: 'wrapped' }, {}, () => { fakeNow += 6 * 60_000; }],
    ['vault lock clears grants', { orgSlug: 'acme', custodyMode: 'wrapped' }, {}, () => { host.zeroizeCustody({ bumpLockEpoch: true }); }],
    ['portal retire revokes grant', { orgSlug: 'acme', custodyMode: 'wrapped' }, {}, tok => { host.revokePortalVaultGrant(tok); }],
  ]) {
    const tok = host.issuePortalVaultGrant(
      { action: 'generate_publisher_key', org_slug: 'acme', label: 'Release', custody_mode: 'wrapped' },
      { pid: 42, expectedUid: 1000, cloudSessionGen: 3 },
    );
    if (mutate) mutate(tok);
    await assert.rejects(
      () => host.handleRpc(
        'vault_generate_publisher_key',
        badArgs,
        { pid: 42, expectedUid: 1000, cloudSessionGen: 3, portalGrantToken: tok, ...badCtx },
      ),
      err => err?.errno === 'EACCES' || err?.errno === 'ESTALE',
      `B1: ${label} must be rejected`,
    );
  }

  // rewrap_publisher_key rejects `forceFreshKeys` injection and wrong key ID; DEK ops reject target swaps.
  const rwTok = host.issuePortalVaultGrant(
    { action: 'rewrap_publisher_key', org_slug: 'acme', publisher_key_id: 'pk-1' },
    { pid: 42, expectedUid: 1000, cloudSessionGen: 3 },
  );
  await assert.rejects(
    () => host.handleRpc(
      'vault_rewrap_publisher_key',
      { orgSlug: 'acme', publisherKeyId: 'pk-1', forceFreshKeys: true },
      { pid: 42, expectedUid: 1000, cloudSessionGen: 3, portalGrantToken: rwTok },
    ),
    err => err?.errno === 'EACCES',
  );
  const dekTok = host.issuePortalVaultGrant(
    { action: 'approve_dek_request', volume_id: 'vol-a', request_id: 'req-1', tenant: 'org-acme', requester_kem_kid_hex: 'A'.repeat(96) },
    { pid: 42, expectedUid: 1000, cloudSessionGen: 3 },
  );
  await assert.rejects(
    () => host.handleRpc(
      'vault_approve_dek_request',
      { volumeId: 'vol-b', requestId: 'req-1', tenant: 'org-acme' },
      { pid: 42, expectedUid: 1000, cloudSessionGen: 3, portalGrantToken: dekTok },
    ),
    err => err?.errno === 'EACCES',
  );
  const rotTok = host.issuePortalVaultGrant(
    { action: 'rotate_volume_dek', volume_id: 'vol-a', tenant: 'org-acme' },
    { pid: 42, expectedUid: 1000, cloudSessionGen: 3 },
  );
  await assert.rejects(
    () => host.handleRpc(
      'vault_rotate_volume_dek',
      { volumeId: 'vol-a', tenant: 'org-evil' },
      { pid: 42, expectedUid: 1000, cloudSessionGen: 3, portalGrantToken: rotTok },
    ),
    err => err?.errno === 'EACCES',
  );

  // --- H17: Session-generation-scoped portal cloud mint coalescer + invalidation + late-reply fence ---
  let mintCalls = 0;
  let resolveMint1;
  const coalescer = createPortalCloudMintCoalescer({
    mintFn: async ({ forceRefresh }) => {
      mintCalls += 1;
      if (mintCalls === 1) {
        return await new Promise(resolve => { resolveMint1 = resolve; });
      }
      return { ok: true, token: `tok-${mintCalls}`, forceRefresh };
    },
  });
  const gen0 = coalescer.getSessionGen();
  const p1 = coalescer.coalesce(42, 1000, false, null, gen0);
  const p2 = coalescer.coalesce(42, 1000, false, null, gen0);
  assert.equal(mintCalls, 1, 'H17: concurrent portal mints must coalesce into 1 call');
  resolveMint1({ ok: true, token: 'tok-gen0', uid: 1000 });
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.equal(r1.token, 'tok-gen0');
  assert.equal(r2.token, 'tok-gen0');
  assert.equal(coalescer._debugSizes().lastMinted, 1);

  // Invalidate (sign-out / revocation) clears caches and fences late completion from prior gen!
  let resolveStale;
  const fenced = createPortalCloudMintCoalescer({
    mintFn: async () => await new Promise(resolve => { resolveStale = resolve; }),
  });
  const gStart = fenced.getSessionGen();
  const pending = fenced.coalesce(42, 1000, false, null, gStart);
  const gAfter = fenced.invalidate();
  assert.equal(gAfter, gStart + 1);
  assert.deepEqual(fenced._debugSizes(), { inFlight: 0, lastMinted: 0 });
  resolveStale({ ok: true, token: 'stale-tok-after-logout', uid: 1000 });
  const staleRes = await pending;
  assert.equal(staleRes.ok, false);
  assert.equal(staleRes.status, 409);
  assert.equal(staleRes.error, 'cloud_session_changed');
  assert.deepEqual(fenced._debugSizes(), { inFlight: 0, lastMinted: 0 }, 'late completion must not repopulate lastMinted');

  // --- H3 / R4-1: `hold()` subscriber tokens prevent overwriting/canceling concurrent holds on same fd ---
  const origSetInterval = globalThis.setInterval;
  const origClearInterval = globalThis.clearInterval;
  const origFetch = globalThis.fetch;
  let tickFn = null;
  let cleared = 0;
  const sysBatches = [];
  let nextResp = [{ ok: '/mnt/cloud/talk.weba' }];
  globalThis.setInterval = fn => { tickFn = fn; return 777; };
  globalThis.clearInterval = () => { cleared += 1; tickFn = null; };
  globalThis.fetch = async (_url, init) => {
    const parsed = JSON.parse(init.body);
    sysBatches.push(parsed.calls);
    return new Response(JSON.stringify({ results: nextResp }), { status: 200 });
  };
  t.after(() => {
    globalThis.setInterval = origSetInterval;
    globalThis.clearInterval = origClearInterval;
    globalThis.fetch = origFetch;
  });
  const { hold } = await import('../web/http.mjs');
  let gone1 = 0;
  let gone2 = 0;
  const rel1 = hold(3, () => { gone1 += 1; });
  const rel2 = hold(3, () => { gone2 += 1; });
  await tickFn();
  assert.equal(sysBatches.length, 1);
  assert.equal(sysBatches[0].length, 1, 'H3: duplicate held fds must be deduplicated in heartbeat batch');
  assert.equal(sysBatches[0][0].readlink.path, '/proc/self/fd/3');
  // Releasing subscriber 2 must NOT stop heartbeat for subscriber 1!
  rel2();
  assert.equal(cleared, 0, 'H3: releasing second hold(3) must not cancel first hold(3) interval');
  assert.ok(typeof tickFn === 'function');
  nextResp = [{ err: { errno: 'ENOENT' } }];
  await tickFn();
  assert.equal(gone1, 1, 'H3: active subscriber 1 receives ENOENT');
  assert.equal(gone2, 0, 'H3: released subscriber 2 must NOT be notified');
  rel1();
  assert.equal(cleared, 1);

  // --- H8, H17, H18 wiring assertions in client.js, compat-bridge.js, app.js, settings.js ---
  const [clientSrc, bridgeSrc, appSrc, settingsJs] = await Promise.all([
    readClientKernelSource(REPO_ROOT),
    readFile(new URL('../web/gui/compat-bridge.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/app.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/settings/settings.js', import.meta.url), 'utf8'),
  ]);
  assert.ok(clientSrc.includes('requirePortalGrant: true'), 'B1: kernel Worker vaultHost must require portal grants');
  assert.ok(clientSrc.includes('cmd.cloud_access = Boolean(portal.cloudAccess);'), 'H8: portal broadcast must advertise live cloudAccess');
  assert.ok(bridgeSrc.includes('const allowRemoteCloud = cmd.cloud_access === true;'), 'H8: compat-bridge must fail closed to local-only');
  assert.ok(bridgeSrc.includes('if (signedIn && liveCloudOk)'), 'H8/R4-H9: status must gate ambient-cookie fetches on live cloudAccess');
  assert.ok(bridgeSrc.includes('checkRemoteLogout: checkLiveCloudAccess'), 'H8/R4-H9: cloud_sign_out must pass live cloudAccess recheck');
  assert.ok(appSrc.includes('clearServerShare: allowRemote'), 'R4-H8: local-only sign-out must skip server unlock-share DELETE');
  assert.ok(appSrc.includes('if (allowRemote && expectedUid !== null)'), 'H8/R4-H9/R6-M4: cloudSignOut must gate POST /api/cloud-auth/logout on allowRemote and captured expectedUid');
  assert.ok(clientSrc.includes("if (type === 'gui_portal_cloud_access')"), 'R4-H9: client.js must expose concurrent gui_portal_cloud_access RPC');
  assert.ok(clientSrc.includes('(!portal.cloudAccess || !liveCloud)'), 'R4-H9: gui_portal_result must redact using live post-await cloudAccess');
  const localFilesSrc = await readFile(new URL('../web/local-files.js', import.meta.url), 'utf8');
  assert.ok(
    localFilesSrc.includes("request.headers.has('X-OS-Sysroot')")
      && localFilesSrc.includes("request.headers.has('X-OS-Sysroot-Generation')")
      && localFilesSrc.includes('return network(request);'),
    'R4-H7: local-files.js must bypass mount_vfs_sys when X-OS-Sysroot is set',
  );
  // Verify H17 post-mint recheck sits strictly between coalescePortalCloudMint and fetch.
  const mintIdx = clientSrc.indexOf('await kernelCtx.coalescePortalCloudMint(');
  const fetchIdx = clientSrc.indexOf('const resp = await fetch(path, fetchOpts);', mintIdx);
  assert.ok(mintIdx > 0 && fetchIdx > mintIdx);
  assert.ok(
    clientSrc.slice(mintIdx, fetchIdx).includes('if (!portalCloudStillValid())'),
    'H17: portal_cloud_api must re-verify live portal/sessionGen post-mint before fetch',
  );
  // H18: Settings sign-out & account switch call resetIamSessionState() resetting iamData, iamOrgSlug, iamLoadedOrg, iamLoadingOrg, and bumping iamLoadSeq.
  assert.ok(settingsJs.includes('function resetIamSessionState()'));
  assert.ok(settingsJs.includes('iamLoadSeq += 1;') && settingsJs.includes('iamData = emptyIamData();'));
  assert.ok(settingsJs.includes('currentCloudAccountKey() !== reqAcctKey'));
  assert.ok((settingsJs.match(/resetIamSessionState\(\);/g) || []).length >= 3, 'H18: sign-out click, signed-out snapshot, and account switch must all reset IAM state');
});

test('R4 H7/H8: closeOnLeaving routes secondary claims with keepalive fetch and pqcWipeVaultOnLogout skips server DELETE when clearServerShare is false', async () => {
  const { closeOnLeaving } = await import('../web/http.mjs');
  const { pqcWipeVaultOnLogout } = await import('../web/pqc-auth-client.js');

  const fetchCalls = [];
  const beaconCalls = [];
  const origFetch = globalThis.fetch;
  const origNav = globalThis.navigator;
  globalThis.fetch = async (url, init) => {
    fetchCalls.push({ url, init });
    return new Response('[]', { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: { sendBeacon: (url, body) => { beaconCalls.push({ url, body }); return true; } },
  });
  try {
    // Secondary claim fd -> keepalive fetch with explicit claim headers; ZERO sendBeacon.
    closeOnLeaving([3], 'sec-epoch', { sysrootId: 'sr:acme:prod:share', claimGeneration: 2 });
    assert.equal(beaconCalls.length, 0);
    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, '/api/sys');
    assert.equal(fetchCalls[0].init.method, 'POST');
    assert.equal(fetchCalls[0].init.keepalive, true);
    assert.equal(fetchCalls[0].init.credentials, 'same-origin');
    assert.equal(fetchCalls[0].init.headers['X-OS-Sysroot'], 'sr:acme:prod:share');
    assert.equal(fetchCalls[0].init.headers['X-OS-Sysroot-Generation'], '2');
    assert.equal(fetchCalls[0].init.headers['X-Fd-Epoch'], 'sec-epoch');

    // Primary fd -> sendBeacon preserved.
    closeOnLeaving([4], 'pri-epoch', null);
    assert.equal(beaconCalls.length, 1);
    assert.equal(beaconCalls[0].url, '/api/sys?fd_epoch=pri-epoch');

    // R4 H8: local-only wipe skips `DELETE /api/cloud-auth/unlock-share`.
    const wipeFetches = [];
    await pqcWipeVaultOnLogout({
      origin: 'https://os.example',
      clearServerShare: false,
      fetchFn: async (url, init) => {
        wipeFetches.push({ url: String(url), method: init?.method, headers: init?.headers });
        return new Response('{}', { status: 200 });
      },
    });
    assert.equal(wipeFetches.length, 0, 'clearServerShare: false must not call DELETE /api/cloud-auth/unlock-share');

    // R5 H6: mid-flight `shouldClearServerShare` returning false AFTER `vault_lock` skips DELETE.
    let vaultLockedFirst = false;
    await pqcWipeVaultOnLogout({
      origin: 'https://os.example',
      clearServerShare: true,
      expectedUid: 1007,
      kernelPort: {
        request: async (op) => {
          if (op === 'vault_lock') vaultLockedFirst = true;
          return { workerAck: true, workerErased: true, idbWiped: true };
        },
      },
      shouldClearServerShare: async () => {
        assert.equal(vaultLockedFirst, true, 'shouldClearServerShare must run AFTER vault_lock await');
        return false;
      },
      fetchFn: async (url, init) => {
        wipeFetches.push({ url: String(url), method: init?.method, headers: init?.headers });
        return new Response('{}', { status: 200 });
      },
    });
    assert.equal(wipeFetches.length, 0, 'R5 H6: revoked shouldClearServerShare must suppress DELETE unlock-share');

    // R5 H6: authorized `shouldClearServerShare` attaches `X-OS-Expected-Uid`.
    await pqcWipeVaultOnLogout({
      origin: 'https://os.example',
      clearServerShare: true,
      expectedUid: 1007,
      kernelPort: {
        request: async () => ({ workerAck: true, workerErased: true, idbWiped: true }),
      },
      shouldClearServerShare: async () => true,
      fetchFn: async (url, init) => {
        wipeFetches.push({ url: String(url), method: init?.method, headers: init?.headers });
        return new Response('{}', { status: 200 });
      },
    });
    assert.equal(wipeFetches.length, 1);
    assert.equal(wipeFetches[0].method, 'DELETE');
    assert.equal(new Headers(wipeFetches[0].headers).get('X-OS-Expected-Uid'), '1007');

    // R5 H6 / R6 H3 / M4 / M5 / M6 / L3 wiring & coalescer sessionGen checks.
    const { createPortalCloudMintCoalescer } = await import('../web/kernel/vault-host.js');
    const coalescer = createPortalCloudMintCoalescer({ mintFn: async () => ({ ok: true }) });
    // Normal sign-out transition: initial invalidate (G -> G+1), unchanged check, single final
    // invalidate (G+1 -> G+2) returned to caller matches live `getSessionGen()` (no off-by-one!).
    coalescer.invalidate();
    const signOutGen = coalescer.getSessionGen();
    const unchanged = coalescer.getSessionGen() === signOutGen;
    assert.equal(unchanged, true);
    const postGen = coalescer.invalidate();
    assert.equal(postGen, coalescer.getSessionGen(), 'R6 H3: returned postGen must match live sessionGen');
    // Concurrent sign-in mid-teardown invalidates `unchanged` so POST /api/cloud-auth/logout is skipped.
    coalescer.invalidate();
    const genStart = coalescer.getSessionGen();
    coalescer.invalidate(); // simulates concurrent cloud_sign_in during executeKernelCloudSignOut
    assert.equal(coalescer.getSessionGen() === genStart, false);

    const [appSrc, clientSrc] = await Promise.all([
      readFile(new URL('../web/app.js', import.meta.url), 'utf8'),
      readClientKernelSource(REPO_ROOT),
    ]);
    assert.ok(appSrc.includes('shouldClearServerShare: () => (expectedUid !== null ? canRunRemote() : false)'));
    assert.ok(appSrc.includes('pendingCloudLogoutUid'));
    assert.ok(appSrc.includes("'X-OS-Expected-Uid': String(expectedUid)"));
    assert.ok(appSrc.includes("'X-OS-Expected-Uid': String(pendingCloudLogoutUid)"));
    assert.ok(clientSrc.includes('portal.selfSignOutGen === expectedSessionGen'));
    assert.ok(clientSrc.includes('portal.selfSignOutGen = null;'), 'R7 H3: resetPortalCloudSessionState must clear stale selfSignOutGen');
    assert.ok(clientSrc.includes('portalCloudMint.getSessionGen() !== signOutSessionGen) return;'), 'R7 H3: superseded sign-out must skip driveCloudOnlineTarget(stop)');
    assert.ok(clientSrc.includes('if (!invalidated) kernelCtx.portalCloudMint.invalidate();') || clientSrc.includes('if (!invalidated) portalCloudMint.invalidate();'), 'R6 H3: single invalidate on normal sign-out return');
    assert.ok(clientSrc.includes('const isSignInOrRegister ='), 'R6 M5: vault_action must enforce cloudSessionGen check');
    assert.ok(clientSrc.includes('canceledPortalResponse(portal.kind, sessionChanged, portal.action)'), 'R6 M6: stale portal during guiInput backoff must deliver sanitized cancel');
    assert.ok(clientSrc.includes('response: redactAccountPortalResponse(portal, response)'));
    assert.ok(clientSrc.includes('keyless: _kl'));

    // R7 H3 (#1087/#1088): Behavioral test of production `livePortalCloudAccess` from `web/kernel/client.js`.
    const fnMatch = clientSrc.match(/function livePortalCloudAccess\([^)]*\)\s*\{[\s\S]*?\n\}/);
    assert.ok(fnMatch, 'livePortalCloudAccess definition must exist in web/kernel/client.js');
    let portalAlive = true;
    let bindingCloudAccess = false;
    let curSessionGen = 7;
    const livePortalCloudAccess = new Function(
      'currentPortal',
      'bindingFor',
      'portalCloudMint',
      `${fnMatch[0]}\nreturn livePortalCloudAccess;`,
    )(
      () => portalAlive,
      () => ({ cloudAccess: bindingCloudAccess }),
      { getSessionGen: () => curSessionGen },
    );
    const signOutPortal = {
      kind: 'account',
      surface: 1,
      action: { action: 'cloud_sign_out' },
      cloudSessionGen: 5,
      selfSignOutGen: 7,
    };
    assert.equal(
      livePortalCloudAccess(signOutPortal, { requireSameSessionGen: true, expectedSessionGen: 7 }),
      true,
      'R7 H3: completing cloud_sign_out portal must pass after kernel.cloud_sign_out clears binding.cloudAccess',
    );
    assert.equal(
      livePortalCloudAccess(signOutPortal, { requireSameSessionGen: true, expectedSessionGen: 6 }),
      false,
      'R7 H3: mismatched expectedSessionGen must be rejected',
    );
    curSessionGen = 8;
    assert.equal(
      livePortalCloudAccess(signOutPortal, { requireSameSessionGen: true, expectedSessionGen: 7 }),
      false,
      'R7 H3: advanced curGen (concurrent sign-in) must invalidate selfSignOutGen',
    );
    curSessionGen = 7;
    portalAlive = false;
    assert.equal(
      livePortalCloudAccess(signOutPortal, { requireSameSessionGen: true, expectedSessionGen: 7 }),
      false,
      'R7 H3: dead/rebound portal must be rejected even with matching selfSignOutGen',
    );
    portalAlive = true;
    assert.equal(
      livePortalCloudAccess(
        { kind: 'account', surface: 1, action: { action: 'vault_action' }, cloudSessionGen: 7, selfSignOutGen: 7 },
        { requireSameSessionGen: true, expectedSessionGen: 7 },
      ),
      false,
      'R7 H3: non-sign-out account portal must be rejected even with matching selfSignOutGen',
    );
    assert.equal(
      livePortalCloudAccess(signOutPortal, { requireSameSessionGen: false }),
      false,
      'R7 H3: omitted expectedSessionGen must still require live binding.cloudAccess',
    );
    assert.equal(
      livePortalCloudAccess(
        { kind: 'account', surface: 1, action: { action: 'cloud_sign_out' }, cloudSessionGen: 7, selfSignOutGen: null },
        { requireSameSessionGen: true, expectedSessionGen: 7 },
      ),
      false,
      'R8 L1: unstamped portal (selfSignOutGen: null) must be rejected when binding.cloudAccess is false',
    );
    bindingCloudAccess = true;
    assert.equal(
      livePortalCloudAccess({ ...signOutPortal, cloudSessionGen: 7 }, { requireSameSessionGen: true }),
      true,
      'live binding.cloudAccess with matching cloudSessionGen succeeds without expectedSessionGen',
    );
    assert.equal(
      livePortalCloudAccess({ ...signOutPortal, cloudSessionGen: 6 }, { requireSameSessionGen: true }),
      false,
      'stale cloudSessionGen fails when requireSameSessionGen is true',
    );
  } finally {
    globalThis.fetch = origFetch;
    if (origNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, 'navigator', { configurable: true, value: origNav });
  }
});

test('Phase 3 (#134): PublishCatalogDdi portalVaultGrants binding/swap/replay rejection & Stage 1 crypttab zeroization', async t => {
  const {
    createVaultHost,
    createStage1CrypttabBroker,
    PORTAL_BOUND_VAULT_RPCS,
  } = await import('../web/kernel/vault-host.js');
  const { webcrypto } = await import('node:crypto');

  assert.ok(PORTAL_BOUND_VAULT_RPCS.has('vault_sign_publisher_dual'));

  const host = createVaultHost({
    cryptoApi: webcrypto,
    requirePortalGrant: true,
    getKernelCloudIdentity: () => ({ signed_in: true, cloud_user: 'alice', cloud_uid: 1000 }),
  });
  t.after(() => host.close());

  const digestA = 'a'.repeat(96);
  const digestB = 'b'.repeat(96);
  const baseAction = {
    action: 'publish_catalog_ddi',
    org_slug: 'acme',
    publisher_key_id: 'pk:acme:main',
    scope: 'org',
    kind: 'rootfs',
    slug: 'app-base',
    version: '1.0.0',
    root_digest_sha384: digestA,
    tenant: 'org-acme',
    volume_id: 'vol-42',
    oci_ref: 'oci://reg.local/acme/app-base:1.0.0',
  };
  const baseRpcArgs = {
    orgSlug: 'acme',
    publisherKeyId: 'pk:acme:main',
    scope: 'org',
    kind: 'rootfs',
    slug: 'app-base',
    version: '1.0.0',
    rootDigestSha384: digestA,
    tenant: 'org-acme',
    volumeId: 'vol-42',
    ociRef: 'oci://reg.local/acme/app-base:1.0.0',
  };

  // Reject 3rd-party public scope and non-official delegation_id at grant issuance.
  assert.throws(
    () => host.issuePortalVaultGrant({ ...baseAction, scope: 'public' }, { pid: 10, expectedUid: 1000, cloudSessionGen: 1 }),
    err => err?.code === 'forbidden_scope' && err?.status === 403,
  );
  assert.throws(
    () => host.issuePortalVaultGrant({ ...baseAction, delegation_id: 'del-1' }, { pid: 10, expectedUid: 1000, cloudSessionGen: 1 }),
    err => err?.errno === 'EACCES',
  );
  assert.throws(
    () => host.issuePortalVaultGrant({ ...baseAction, volume_id: null }, { pid: 10, expectedUid: 1000, cloudSessionGen: 1 }),
    err => err?.errno === 'EINVAL',
  );

  // Missing grant token fails closed.
  await assert.rejects(
    () => host.handleRpc('vault_sign_publisher_dual', baseRpcArgs, { pid: 10, expectedUid: 1000, cloudSessionGen: 1 }),
    err => err?.code === 'unauthorized_portal' && err?.errno === 'EACCES',
  );

  // Field-swap on every single canonical field must fail closed AND consume the single-use grant!
  for (const [field, badVal] of [
    ['orgSlug', 'evil-org'],
    ['publisherKeyId', 'pk:acme:other'],
    ['scope', 'private'],
    ['kind', 'boot'],
    ['slug', 'other-slug'],
    ['version', '2.0.0'],
    ['rootDigestSha384', digestB],
    ['tenant', 'org-evil'],
    ['volumeId', 'vol-99'],
    ['ociRef', 'oci://evil.local/x:1'],
  ]) {
    const tok = host.issuePortalVaultGrant(baseAction, { pid: 10, expectedUid: 1000, cloudSessionGen: 1 });
    await assert.rejects(
      () => host.handleRpc(
        'vault_sign_publisher_dual',
        { ...baseRpcArgs, [field]: badVal },
        { pid: 10, expectedUid: 1000, cloudSessionGen: 1, portalGrantToken: tok },
      ),
      err => err?.code === 'unauthorized_portal' && err?.errno === 'EACCES',
      `swapping '${field}' must fail closed`,
    );
    // Replay of the exact same token with valid args MUST ALSO fail (consumed synchronously).
    await assert.rejects(
      () => host.handleRpc(
        'vault_sign_publisher_dual',
        baseRpcArgs,
        { pid: 10, expectedUid: 1000, cloudSessionGen: 1, portalGrantToken: tok },
      ),
      err => err?.code === 'unauthorized_portal' && err?.errno === 'EACCES',
      `replaying consumed token after '${field}' swap must fail`,
    );
  }

  // Wrong RPC type, wrong PID, wrong cloudSessionGen, wrong UID, and vault lock all fail closed.
  const tokWrongRpc = host.issuePortalVaultGrant(baseAction, { pid: 10, expectedUid: 1000, cloudSessionGen: 1 });
  await assert.rejects(
    () => host.handleRpc('vault_rewrap_publisher_key', { orgSlug: 'acme', publisherKeyId: 'pk:acme:main' }, { pid: 10, expectedUid: 1000, cloudSessionGen: 1, portalGrantToken: tokWrongRpc }),
    err => err?.code === 'unauthorized_portal',
  );
  const tokWrongGen = host.issuePortalVaultGrant(baseAction, { pid: 10, expectedUid: 1000, cloudSessionGen: 1 });
  await assert.rejects(
    () => host.handleRpc('vault_sign_publisher_dual', baseRpcArgs, { pid: 10, expectedUid: 1000, cloudSessionGen: 2, portalGrantToken: tokWrongGen }),
    err => err?.code === 'cloud_session_changed' && err?.errno === 'ESTALE',
  );
  const tokLocked = host.issuePortalVaultGrant(baseAction, { pid: 10, expectedUid: 1000, cloudSessionGen: 1 });
  host.zeroizeCustody({ bumpLockEpoch: true });
  await assert.rejects(
    () => host.handleRpc('vault_sign_publisher_dual', baseRpcArgs, { pid: 10, expectedUid: 1000, cloudSessionGen: 1, portalGrantToken: tokLocked }),
    err => err?.code === 'vault_locked' || err?.code === 'unauthorized_portal',
  );

  // Valid grant for delegationId on official_public succeeds through grant check (then fails vault_locked since locked).
  const tokOfficial = host.issuePortalVaultGrant(
    {
      action: 'publish_catalog_ddi',
      org_slug: 'personal-0',
      publisher_key_id: 'pk:root:official',
      scope: 'official_public',
      kind: 'rootfs',
      slug: 'os-base',
      version: '3.0.0',
      root_digest_sha384: digestA,
      delegation_id: 'del-root-1',
    },
    { pid: 10, expectedUid: 1000, cloudSessionGen: 1 },
  );
  await assert.rejects(
    () => host.handleRpc(
      'vault_sign_publisher_dual',
      {
        orgSlug: 'personal-0',
        publisherKeyId: 'pk:root:official',
        scope: 'official_public',
        kind: 'rootfs',
        slug: 'os-base',
        version: '3.0.0',
        rootDigestSha384: digestA,
        delegationId: 'del-root-2',
      },
      { pid: 10, expectedUid: 1000, cloudSessionGen: 1, portalGrantToken: tokOfficial },
    ),
    err => err?.code === 'unauthorized_portal',
  );

  // --- Stage 1 interactive crypttab passphrase broker zeroization tests ---
  const events = [];
  let seqId = 0;
  const timers = new Map();
  let nextTimer = 1;
  const broker = createStage1CrypttabBroker({
    broadcast: (event, value) => events.push({ event, value }),
    randomId: () => `req-${++seqId}`,
    timeoutMs: 60_000,
    setTimer: (fn) => { const id = nextTimer++; timers.set(id, fn); return id; },
    clearTimer: (id) => { timers.delete(id); },
  });

  // 1. Valid reply hands off bytes AND zeroizes incoming transferred Uint8Array synchronously.
  const p1 = broker.prompt(JSON.stringify({
    qualifiedEntryId: 'cloud:org-acme/vol-boot/os-prod.conf',
    mapperName: 'var_crypt',
    device: '/var/crypt/var.img',
    attempt: 1,
    maxTries: 3,
    readonly: false,
    error: null,
  }));
  assert.equal(events[0].event, 'stage1-crypttab-prompt');
  assert.equal(events[0].value.qualifiedEntryId, 'cloud:org-acme/vol-boot/os-prod.conf');
  assert.equal(events[0].value.requestId, 'req-1');
  const incoming = new TextEncoder().encode('super-secret-passphrase');
  const r1 = broker.reply({ requestId: 'req-1', cancelled: false, passphrase: incoming });
  assert.deepEqual(r1, { ok: true, accepted: true, cancelled: false });
  assert.ok(incoming.every(b => b === 0), 'incoming passphrase Uint8Array MUST be zeroized in finally');
  const got1 = await p1;
  assert.equal(new TextDecoder().decode(got1), 'super-secret-passphrase');
  got1.fill(0);
  assert.equal(broker.pendingCount(), 0);

  // 2. Stale/replayed requestId still zeroizes incoming buffer!
  const staleBuf = new TextEncoder().encode('late-secret');
  const rStale = broker.reply({ requestId: 'req-1', passphrase: staleBuf });
  assert.deepEqual(rStale, { ok: true, accepted: false, cancelled: true });
  assert.ok(staleBuf.every(b => b === 0), 'stale reply passphrase buffer MUST be zeroized');

  // 3. Explicit cancel with stray buffer resolves null AND zeroizes buffer.
  const p2 = broker.prompt({ qualifiedEntryId: 'local:os-local.conf', mapperName: 'home', device: '/var/h.img', attempt: 2, maxTries: 3 });
  const cancelBuf = new TextEncoder().encode('should-wipe');
  const r2 = broker.reply({ requestId: 'req-2', cancelled: true, passphrase: cancelBuf });
  assert.deepEqual(r2, { ok: true, accepted: true, cancelled: true });
  assert.ok(cancelBuf.every(b => b === 0), 'canceled passphrase buffer MUST be zeroized');
  assert.equal(await p2, null);

  // 4. Timeout resolves null & emits closed event.
  const p3 = broker.prompt({ qualifiedEntryId: 'local:os-local.conf', mapperName: 'data', device: '/var/d.img', attempt: 1, maxTries: 1 });
  const [tid, tfn] = [...timers.entries()][0];
  timers.delete(tid);
  tfn();
  assert.equal(await p3, null);
  assert.equal(events.at(-1).event, 'stage1-crypttab-prompt-closed');
  assert.equal(events.at(-1).value.reason, 'timeout');

  // 5. cancelAll on vault lock resolves null immediately.
  const p4 = broker.prompt({ qualifiedEntryId: 'local:os-local.conf', mapperName: 'logs', device: '/var/l.img', attempt: 1, maxTries: 2 });
  broker.cancelAll('vault_locked');
  assert.equal(await p4, null);
  assert.equal(broker.pendingCount(), 0);
});

test('Phase 3 R2 H9/H12/H13: Settings tar pre-check keeps archive_sha384 separate from root_digest_sha384 and enforces verified canonical catalog items', async () => {
  const [settingsSrc, vaultWorkerSrc, bridgeSrc] = await Promise.all([
    readFile(new URL('../web/gui/settings/settings.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/kernel/vault-worker.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/compat-bridge.js', import.meta.url), 'utf8'),
  ]);

  // H9: Raw `.tar` digest MUST be returned as `archive_sha384`, NEVER written into `[data-catalog-pub-digest]`.
  assert.equal(
    /digestInp\.value\s*=\s*info\./.test(settingsSrc),
    false,
    'H9: handleCatalogTarSelected must NEVER write raw tar SHA-384 into root_digest_sha384 input',
  );
  assert.ok(settingsSrc.includes('archive_sha384'), 'H9: inspectTarArchiveFile must name raw tar digest archive_sha384');
  assert.ok(
    settingsSrc.includes('statusEl.dataset.archiveSha384 = info.archive_sha384'),
    'H9: Settings must record archive_sha384 strictly as pre-check status metadata',
  );
  assert.ok(
    settingsSrc.includes('root_digest_sha384 === catalogTarState.archive_sha384'),
    'H9: Publish handler must reject submitting raw tar archive_sha384 as root_digest_sha384',
  );
  assert.ok(
    settingsSrc.includes('if (!volume_id && !oci_ref)'),
    'H9: Publish handler must require a materialized backing target (tenant+volume_id or oci_ref)',
  );

  // H13: Behavioral check on canonicalCatalogItemId & isActionableVerifiedCatalogItem extracted from settings.js.
  const helperStart = settingsSrc.indexOf('function canonicalCatalogItemId(item)');
  const helperEnd = settingsSrc.indexOf('async function handleCatalogTarSelected(file)');
  assert.ok(helperStart > 0 && helperEnd > helperStart, 'canonical catalog helpers must exist in settings.js');
  const {
    canonicalCatalogItemId,
    isActionableVerifiedCatalogItem,
    isDigestPinnedOciRef,
    validateCatalogPublishBacking,
  } = new Function(
    `${settingsSrc.slice(helperStart, helperEnd)}; return { canonicalCatalogItemId, isActionableVerifiedCatalogItem, isDigestPinnedOciRef, validateCatalogPublishBacking };`,
  )();
  const goodDigest = 'a'.repeat(96);
  const validOrg = {
    id: 'ddi:acme:rootfs:1.0.0',
    scope: 'org',
    publisher: 'org:acme',
    slug: 'rootfs',
    version: '1.0.0',
    root_digest_sha384: goodDigest,
    revoked: false,
    verification: { status: 'verified' },
  };
  const validOfficial = {
    id: 'ddi:official_public:os-base:4.0.0',
    scope: 'official_public',
    publisher: 'root',
    slug: 'os-base',
    version: '4.0.0',
    root_digest_sha384: goodDigest,
    revoked: false,
    verification: { status: 'verified' },
  };
  assert.equal(canonicalCatalogItemId(validOrg), 'ddi:acme:rootfs:1.0.0');
  assert.equal(canonicalCatalogItemId(validOfficial), 'ddi:official_public:os-base:4.0.0');
  assert.equal(isActionableVerifiedCatalogItem(validOrg), true);
  assert.equal(isActionableVerifiedCatalogItem(validOfficial), true);
  assert.equal(isActionableVerifiedCatalogItem({ ...validOrg, id: 'ddi:evil:rootfs:1.0.0' }), false);
  assert.equal(isActionableVerifiedCatalogItem({ ...validOrg, publisher: 'root' }), false);
  assert.equal(isActionableVerifiedCatalogItem({ ...validOfficial, publisher: 'org:acme' }), false);
  assert.equal(isActionableVerifiedCatalogItem({ ...validOrg, verification: { status: 'invalid' } }), false);
  assert.equal(isActionableVerifiedCatalogItem({ ...validOrg, revoked: true }), false);

  // R2-H11 [UI]: Reject tag-only OCI refs, uppercase digests, `ddi:`, `oci://`, and unpaired volume_id/tenant!
  const sha256Good = '0123456789abcdef'.repeat(4);
  assert.equal(isDigestPinnedOciRef(`acme/rootfs@sha256:${sha256Good}`), true);
  assert.equal(isDigestPinnedOciRef(`oci:registry.example.com/acme/rootfs@sha256:${sha256Good}`), true);
  for (const badRef of [
    'acme/rootfs:1.0.0',
    'oci:acme/rootfs:latest',
    `oci://registry.local/acme/rootfs@sha256:${sha256Good}`,
    `acme/rootfs:1.0.0@sha256:${sha256Good}`,
    `acme/rootfs@sha256:${sha256Good.toUpperCase()}`,
    `acme/rootfs@sha256:${'a'.repeat(63)}`,
    'ddi:acme:rootfs:1.0.0',
    `acme/../evil@sha256:${sha256Good}`,
    '',
  ]) {
    assert.equal(isDigestPinnedOciRef(badRef), false, `R2-H11: must reject oci_ref "${badRef}"`);
  }
  assert.equal(validateCatalogPublishBacking({ tenant: 'org-acme', volume_id: 'vol-1', oci_ref: null }).ok, true);
  assert.equal(validateCatalogPublishBacking({ tenant: null, volume_id: null, oci_ref: `acme/rootfs@sha256:${sha256Good}` }).ok, true);
  assert.equal(validateCatalogPublishBacking({ tenant: 'org-acme', volume_id: 'vol-1', oci_ref: `acme/rootfs@sha256:${sha256Good}` }).ok, true);
  assert.equal(validateCatalogPublishBacking({ tenant: null, volume_id: 'vol-1', oci_ref: null }).ok, false, 'R2-H11: volume_id without tenant must be rejected');
  assert.equal(validateCatalogPublishBacking({ tenant: null, volume_id: 'vol-1', oci_ref: `acme/rootfs@sha256:${sha256Good}` }).ok, false, 'R2-H11: volume_id without tenant with oci_ref must be rejected');
  assert.equal(validateCatalogPublishBacking({ tenant: 'org-acme', volume_id: null, oci_ref: null }).ok, false, 'R2-H11: tenant without volume_id must be rejected');
  assert.equal(validateCatalogPublishBacking({ tenant: null, volume_id: null, oci_ref: 'acme/rootfs:1.0.0' }).ok, false, 'R2-H11: tag-only oci_ref must be rejected');
  assert.equal(validateCatalogPublishBacking({ tenant: 'org-acme', volume_id: 'vol-1', oci_ref: 'acme/rootfs:latest' }).ok, false, 'R2-H11: tag-only oci_ref alongside volume must be rejected');
  assert.equal(validateCatalogPublishBacking({ tenant: null, volume_id: null, oci_ref: null }).ok, false, 'R2-H11: empty backing must be rejected');
  assert.ok(settingsSrc.includes('validateCatalogPublishBacking({ tenant, volume_id, oci_ref })'));

  assert.equal(
    settingsSrc.includes('root=cowfs:remote:') || settingsSrc.includes('root=oci:catalog:'),
    false,
    'H13: Add boot entry drawer must not synthesize unsupported root strings from raw locators without a claim',
  );
  assert.ok(
    settingsSrc.includes('saveBtn.disabled = busy || !matchingSr;'),
    'H13: Write BLS Entry button must remain disabled until a verified claim matches',
  );
  // R2-H15: Separate consuming workspace `target_scope_org` wired across settings.js + compat-bridge.js!
  assert.ok(
    settingsSrc.includes('scopeOrg: catalogTargetOrg || catalogOrgFilter || orgSlug'),
    'R2-H15: Pin button must store pins in consuming target org scope before browse filter',
  );
  assert.ok(
    settingsSrc.includes('if (target_scope_org) msg.target_scope_org = target_scope_org;'),
    'R2-H15: verifyCatalogCall must forward explicit target_scope_org separately from org filter',
  );
  assert.ok(
    settingsSrc.includes("targetOrgSel.dataset.catalogTargetOrg = ''")
    && settingsSrc.includes("e.target.matches('[data-catalog-target-org]')"),
    'R2-H15: Settings UI must expose consuming destination org selector and re-verify on change',
  );
  assert.ok(
    settingsSrc.includes('verifiedScopeId !== expectedScopeId'),
    'R2-H15: Claim submit must guard against claiming into an org whose pin scope was not verified',
  );
  assert.ok(
    bridgeSrc.includes('targetScopeOrg: action.target_scope_org ?? null'),
    'R2-H15: compat-bridge must forward target_scope_org into portal_verify_catalog',
  );

  // H12 static parity check: vault-worker excludes PORTAL_BOUND_VAULT_RPCS.
  assert.ok(vaultWorkerSrc.includes('PORTAL_BOUND_VAULT_RPCS'));
  assert.ok(vaultWorkerSrc.includes('requirePortalGrant: true'));
});

test('Phase 3 R3-H19 & R3-H20: portal_cloud_api routes /api/volumes/* to volumes mint kind without cross-coalescing and prepareCloudForCmdline rejects conflicting cloudImageRef', async () => {
  const vm = await import('node:vm');
  const { webcrypto } = await import('node:crypto');
  const { fileURLToPath } = await import('node:url');
  const esbuild = await loadEsbuild();
  const { createPortalCloudMintCoalescer } = await import('../web/kernel/vault-host.js');

  // 1. Coalescer separates concurrent `cloud_control` and `volumes` mints for the same PID.
  const calls = [];
  const gates = new Map();
  const coalescer = createPortalCloudMintCoalescer({
    mintFn: async ({ kind, pid, expectedUid, forceRefresh }) => {
      calls.push({ kind, pid, expectedUid, forceRefresh });
      return await new Promise(resolve => { gates.set(kind, resolve); });
    },
  });
  const g0 = coalescer.getSessionGen();
  const pCc1 = coalescer.coalesce(42, 1000, false, null, g0, 'cloud_control');
  const pCc2 = coalescer.coalesce(42, 1000, false, null, g0); // defaults to cloud_control
  const pVol1 = coalescer.coalesce(42, 1000, false, null, g0, 'volumes');
  const pVol2 = coalescer.coalesce(42, 1000, false, null, g0, 'volumes');
  assert.equal(calls.length, 2, 'R3-H19: distinct mint kinds must not coalesce onto one another');
  assert.deepEqual(calls.map(c => c.kind).sort(), ['cloud_control', 'volumes']);
  gates.get('cloud_control')({ ok: true, token: 'tok-cc', uid: 1000 });
  gates.get('volumes')({ ok: true, token: 'tok-vol', uid: 1000 });
  const [rCc1, rCc2, rVol1, rVol2] = await Promise.all([pCc1, pCc2, pVol1, pVol2]);
  assert.equal(rCc1.token, 'tok-cc');
  assert.equal(rCc2.token, 'tok-cc');
  assert.equal(rVol1.token, 'tok-vol');
  assert.equal(rVol2.token, 'tok-vol');

  // 2. Live compiled `web/kernel/client.js` VM verification of `portal_cloud_api` (R3-H19)
  //    and `prepareCloudForCmdline` (R3-H20).
  const rootDir = fileURLToPath(new URL('..', import.meta.url));
  const built = await esbuild.build({
    absWorkingDir: rootDir,
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    format: 'iife',
    minify: false,
    write: false,
    define: {
      __OS_BUILD_ASSET_SIZES__: JSON.stringify({}),
      __OS_CLIENT_KERNEL_JS_V__: JSON.stringify(''),
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_EXECUTOR_HOST_V__: JSON.stringify(''),
      __OS_WS_HOST_V__: JSON.stringify(''),
      __OS_LOGIN_SESSION_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
      'import.meta.url': 'self.location.href',
    },
  });
  const rawIife = built.outputFiles[0].text.replaceAll('import(', '__vmDynamicImport(');
  const closeIdx = rawIife.lastIndexOf('})();');
  assert.ok(closeIdx > 0);
  const instrumented = `${rawIife.slice(0, closeIdx)}
self.__r4Test = {
  setKernel: k => { kernelCtx.kernel = k; self.kernel = k; kernelCtx.starting = Promise.resolve(); kernelCtx.stage0ReadyResolve(); },
  prepareCloudForCmdline: (c, ch, e) => kernelCtx.prepareCloudForCmdline(c, ch, e),
  invokePortalCloudApi: async (reqId, method, path, bodyJson = null, expectedUid = 1000) => {
    kernelCtx.login = {
      epoch: 1,
      current: () => ({ connected: true, session: { id: 'sess-r4', uid: 1000, generation: 1 } }),
    };
    const sess = kernelCtx.guiSession();
    const binding = {
      pid: 77,
      endpoint: 1,
      uid: 1000,
      session: 'sess-r4',
      loginGeneration: 1,
      isSettings: true,
      isMounts: false,
      cloudAccess: true,
    };
    kernelCtx.guiPortals.set(reqId, {
      request: reqId,
      surface: 1,
      pid: 77,
      endpoint: 1,
      kind: 'account',
      action: { action: 'cloud_api', method, path, body_json: bodyJson, expected_uid: expectedUid },
      session: sess,
      isSettings: true,
      isMounts: false,
      cloudAccess: true,
      cloudSessionGen: kernelCtx.portalCloudMint.getSessionGen(),
      selfSignOutGen: null,
    });
    kernelCtx.kernel.gui_surface_binding = () => JSON.stringify(binding);
    try {
      return await kernelCtx.dispatch({
        type: 'portal_cloud_api',
        args: { portalRequest: reqId, method, path, bodyJson, expectedUid },
      }, 1, 1);
    } finally {
      kernelCtx.guiPortals.delete(reqId);
    }
  },
};
})();`;

  const mintedKinds = [];
  const fetchTokens = [];
  const signInScopes = [];
  let cloudState = { signed_in: true, cloud_user: 'alice', cloud_uid: 1000, scope: {} };
  let fetchImpl = async (url, init) => {
    fetchTokens.push({ url, method: init?.method, token: init?.headers?.['X-Process-Token'] });
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  let mintGate = null;
  const mockKernel = {
    cloud_status: () => JSON.stringify(cloudState),
    cloud_sign_in: async (user, uid, _gid, _groups, scopeJson) => {
      const parsedScope = JSON.parse(scopeJson);
      signInScopes.push(parsedScope);
      cloudState = { signed_in: true, cloud_user: user, cloud_uid: uid, scope: parsedScope };
      return JSON.stringify(cloudState);
    },
    cloud_mint_portal_auth: async (kind, pid, expectedUid) => {
      mintedKinds.push({ kind, pid, expectedUid });
      if (mintGate) await mintGate(kind);
      return JSON.stringify({
        ok: true,
        token: `tok-${kind}-${pid}`,
        instance_id: 'inst-r4',
        uid: 1000,
      });
    },
    gui_session_id: () => 1,
    gui_endpoint_live: () => true,
    clear_volume_key_material: () => {},
  };
  const sandbox = {
    location: new URL('http://localhost/assets/client-kernel.js'),
    crypto: webcrypto,
    WebAssembly,
    TextEncoder,
    TextDecoder,
    Headers,
    Request,
    Response,
    URL,
    URLSearchParams,
    AbortController,
    Blob,
    Uint8Array,
    Int8Array,
    ArrayBuffer,
    DataView,
    FinalizationRegistry,
    BroadcastChannel: undefined,
    console,
    setTimeout,
    clearTimeout,
    setInterval: () => 0,
    clearInterval() {},
    addEventListener() {},
    removeEventListener() {},
    navigator: { onLine: true },
    importScripts() {},
    fetch: async (url, init) => await fetchImpl(String(url), init),
    postMessage() {},
    __vmDynamicImport: async spec => {
      const s = String(spec);
      if (s.includes('executor-host.js')) return { async resetMountHost() {}, async reconcile() {} };
      if (s.includes('login-session.js')) {
        return {
          LoginCoordinator: class MockLoginCoordinator {
            async reset() {}
            async tick() {}
            async call() { return {}; }
            current() { return null; }
          },
        };
      }
      throw new Error(`unexpected dynamic import: ${spec}`);
    },
  };
  sandbox.self = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(instrumented, sandbox);
  sandbox.__r4Test.setKernel(mockKernel);

  // R3-H19: portal_cloud_api routes /api/volumes/* through `volumes` and /api/cloud/* through `cloud_control`.
  const routes = [
    ['GET', '/api/cloud/orgs', null, 'cloud_control'],
    ['GET', '/api/volumes/vol-1/dek-requests?tenant=org-acme', null, 'volumes'],
    ['POST', '/api/volumes/vol-1/dek-requests/dr-1/deny', '{}', 'volumes'],
    ['POST', '/api/volumes/vol-1/dek-requests/dr-1/approve', '{}', 'volumes'],
    ['GET', '/api/volumes/members-keys?volume=vol-1', null, 'volumes'],
  ];
  for (let i = 0; i < routes.length; i++) {
    const [method, path, body, wantKind] = routes[i];
    const res = await sandbox.__r4Test.invokePortalCloudApi(9100 + i, method, path, body, 1000);
    assert.equal(res.http_status, 200, `R3-H19: expected 200 for ${method} ${path}, got ${JSON.stringify(res)}`);
    assert.equal(mintedKinds[i].kind, wantKind, `R3-H19: ${method} ${path} must mint ${wantKind}`);
    assert.equal(fetchTokens[i].token, `tok-${wantKind}-77`, `R3-H19: ${method} ${path} must send ${wantKind} token`);
  }

  // R3-H19: Concurrent /api/cloud/* + /api/volumes/* calls on same PID do not share stripped token!
  mintedKinds.length = 0;
  fetchTokens.length = 0;
  const kindResolvers = new Map();
  mintGate = kind => new Promise(resolve => { kindResolvers.set(kind, resolve); });
  const concCloud = sandbox.__r4Test.invokePortalCloudApi(9201, 'GET', '/api/cloud/orgs', null, 1000);
  const concVol = sandbox.__r4Test.invokePortalCloudApi(9202, 'GET', '/api/volumes/vol-1/dek-requests', null, 1000);
  await Promise.resolve();
  assert.deepEqual(mintedKinds.map(m => m.kind).sort(), ['cloud_control', 'volumes']);
  kindResolvers.get('cloud_control')();
  kindResolvers.get('volumes')();
  await Promise.all([concCloud, concVol]);
  mintGate = null;
  const byUrl = new Map(fetchTokens.map(e => [e.url, e.token]));
  assert.equal(byUrl.get('/api/cloud/orgs'), 'tok-cloud_control-77');
  assert.equal(byUrl.get('/api/volumes/vol-1/dek-requests'), 'tok-volumes-77');

  // R3-H20: Explicit conflicting or absent cloudImageRef fails closed (`not_bootable`) without cloud_sign_in!
  const digA = 'a'.repeat(64);
  const digB = 'b'.repeat(64);
  const refA = `acme/app@sha256:${digA}`;
  const refB = `acme/app@sha256:${digB}`;
  let ctxImageRef = refB;
  cloudState = { signed_in: false };
  signInScopes.length = 0;
  fetchImpl = async url => {
    if (url === '/api/cloud/context') {
      return new Response(JSON.stringify({
        signed_in: true,
        username: 'alice',
        uid: 1000,
        gid: 1000,
        groups: [],
        sysroots: [{
          backing: 'oci',
          org_slug: 'acme',
          namespace_slug: 'default',
          slug: 'app',
          tenant: null,
          volume_id: null,
          image_ref: ctxImageRef,
          catalog_id: null,
        }],
      }), { status: 200 });
    }
    return new Response('{}', { status: 404 });
  };
  const conflictRes = await sandbox.__r4Test.prepareCloudForCmdline(
    'root=oci:sr:acme:default:app ro',
    { cloudImageRef: refA },
    null,
  );
  assert.equal(conflictRes.failure?.kind, 'not_bootable', 'R3-H20: conflicting explicit cloudImageRef must reject as not_bootable');
  assert.match(conflictRes.failure?.message ?? '', /image reference conflicts/i);
  assert.equal(signInScopes.length, 0, 'R3-H20: conflicting cloudImageRef must not call cloud_sign_in');

  ctxImageRef = null;
  const missingRefRes = await sandbox.__r4Test.prepareCloudForCmdline(
    'root=oci:sr:acme:default:app ro',
    { cloudImageRef: refA },
    null,
  );
  assert.equal(missingRefRes.failure?.kind, 'not_bootable', 'R3-H20: explicit cloudImageRef with null sr.image_ref must reject as not_bootable');
  assert.equal(signInScopes.length, 0);

  // Matching explicit cloudImageRef succeeds and preserves refB.
  ctxImageRef = refB;
  const matchRes = await sandbox.__r4Test.prepareCloudForCmdline(
    'root=oci:sr:acme:default:app ro',
    { cloudImageRef: refB },
    null,
  );
  assert.equal(matchRes.failure, undefined);
  assert.equal(matchRes.cloudImageRef, refB);
  assert.equal(signInScopes.length, 1);

  // Absent cloudImageRef fills from /api/cloud/context.
  const filledRes = await sandbox.__r4Test.prepareCloudForCmdline(
    'root=oci:sr:acme:default:app ro',
    {},
    null,
  );
  assert.equal(filledRes.failure, undefined);
  assert.equal(filledRes.cloudImageRef, refB);
});

test('Phase 3 R4-H11 & R4-H24: sysroot mutations preserve volume_ids/ro_volume_ids scope and unattended stored one-shot preserves explicit cloudImageRef pin', async () => {
  const vm = await import('node:vm');
  const { webcrypto } = await import('node:crypto');
  const esbuild = await loadEsbuild();
  const { readBootOverride } = await import('../web/kernel/protocol.js');
  const { isBootOverrideRootReplaced } = await import('../web/kernel/boot-target.js');
  const { defaultBootProfile } = await import('../web/kernel/boot-profile.js');

  const refA = `acme/app@sha256:${'a'.repeat(64)}`;
  const refB = `acme/app@sha256:${'b'.repeat(64)}`;
  const refOther = `acme/other@sha256:${'d'.repeat(64)}`;

  const makeStorage = initial => createMockStorage({ initial });

  // --- R4-H24: readBootOverride provenance & isBootOverrideRootReplaced ---
  // 1. Saved one-shot combining bootEntry + cmdlineOverride + cloudImageRef (no URL cmdline):
  //    MUST NOT mark cmdlineFromUrl (even if spoofed inside sessionStorage!) and MUST NOT replace root.
  const savedOnly = readBootOverride({
    search: '',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-default.conf',
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cmdlineFromUrl: true, // spoofed in storage — MUST be ignored!
        cloudImageRef: refA,
        cloudCatalogId: 'cat-a',
      }),
    }),
  });
  assert.equal(savedOnly.cmdlineFromUrl, undefined, 'R4-H24: spoofed stored cmdlineFromUrl must be ignored');
  assert.equal(savedOnly.cmdlineOverride, 'root=oci:sr:acme:default:app ro');
  assert.equal(savedOnly.cloudImageRef, refA);
  assert.equal(
    isBootOverrideRootReplaced(savedOnly, 'root=UUID=auto rw'),
    false,
    'R4-H24: stored cmdlineOverride saved alongside cloudImageRef must NOT discard its own pin',
  );

  // 2. Same saved one-shot superseded by URL ?cmdline= selecting a DIFFERENT root:
  const urlReplaced = readBootOverride({
    search: `?cmdline=${encodeURIComponent('root=oci:sr:acme:default:other ro')}`,
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-default.conf',
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cloudImageRef: refA,
        cloudCatalogId: 'cat-a',
      }),
    }),
  });
  assert.equal(urlReplaced.cmdlineFromUrl, true);
  assert.equal(urlReplaced.storedCmdlineOverride, 'root=oci:sr:acme:default:app ro');
  assert.equal(isBootOverrideRootReplaced(urlReplaced, 'root=UUID=auto rw'), true);

  // 3. URL ?cmdline= targeting the SAME root as stored.cmdlineOverride (e.g. adding `quiet`) keeps pin!
  const urlSameRoot = readBootOverride({
    search: `?cmdline=${encodeURIComponent('root=oci:sr:acme:default:app ro quiet')}`,
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-default.conf',
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(urlSameRoot.cmdlineFromUrl, true);
  assert.equal(
    isBootOverrideRootReplaced(urlSameRoot, 'root=UUID=auto rw'),
    false,
    'R4-H24: URL cmdline keeping stored root must retain stored cloudImageRef pin',
  );

  // 4. URL ?cmdline= switching back to entryCmdline's root (`UUID=auto`) differs from storedCmdlineOverride -> replaced!
  const urlBackToEntry = readBootOverride({
    search: `?cmdline=${encodeURIComponent('root=UUID=auto rw')}`,
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-default.conf',
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(isBootOverrideRootReplaced(urlBackToEntry, 'root=UUID=auto rw'), true);

  // 5. Saved one-shot WITHOUT stored.cmdlineOverride + URL ?cmdline= switching root -> replaced vs entryCmdline.
  const urlVsEntry = readBootOverride({
    search: `?cmdline=${encodeURIComponent('root=oci:sr:acme:default:other ro')}`,
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-cloud-app.conf',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(isBootOverrideRootReplaced(urlVsEntry, 'root=oci:sr:acme:default:app ro'), true);
  assert.equal(isBootOverrideRootReplaced(urlVsEntry, 'root=oci:sr:acme:default:app ro', { interactive: true }), false);

  // 6. URL ?boot_entry= superseding (or malformed) drops stale stored cloud pins & ESP metadata.
  const urlNewEntry = readBootOverride({
    search: '?boot_entry=local:os-other.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-cloud-app.conf',
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cloudImageRef: refA,
        cloudEspVolumeId: 'vol-esp',
      }),
    }),
  });
  assert.equal(urlNewEntry.bootEntry, 'local:os-other.conf');
  assert.equal(urlNewEntry.bootEntryFromUrl, true);
  assert.equal(urlNewEntry.cloudImageRef, undefined);
  assert.equal(urlNewEntry.cmdlineOverride, undefined);
  assert.equal(urlNewEntry.cloudEspVolumeId, undefined);

  const urlBadEntry = readBootOverride({
    search: '?boot_entry=../evil.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-cloud-app.conf',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(urlBadEntry.bootEntry, undefined);
  assert.equal(urlBadEntry.cloudImageRef, undefined);

  // --- Compile real web/kernel/client.js to test live R4-H11 portal routing AND live R4-H24 unattended boot() ---
  const built = await esbuild.build({
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    define: {
      __OS_RELEASE_ID__: JSON.stringify('legacy'),
      __OS_RELEASE_PUBLIC__: 'false',
      __OS_RELEASE_PATH_PREFIX__: JSON.stringify(''),
      __OS_RELEASE_MANIFEST_URL__: JSON.stringify('/release.json'),
      __OS_RELEASE_SIG_URL__: JSON.stringify('/release.json.sig'),
      __OS_RELEASE_TRUST_URL__: JSON.stringify('/os.trust'),
      __OS_RELEASE_ASSET_SIZES__: 'null',
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_CLIENT_KERNEL_WORKER_V__: JSON.stringify(''),
      __OS_LOGIN_SESSION_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
      'import.meta.url': 'self.location.href',
    },
  });
  const rawIife = built.outputFiles[0].text.replaceAll('import(', '__vmDynamicImport(');
  const closeIdx = rawIife.lastIndexOf('})();');
  const instrumented = `${rawIife.slice(0, closeIdx)}
self.__r5GuiTest = {
  setKernel: k => { kernelCtx.kernel = k; self.kernel = k; kernelCtx.starting = Promise.resolve(); kernelCtx.stage0ReadyResolve(); },
  addPort: p => { kernelCtx.ports.add(p); },
  boot: override => { kernelCtx.starting = null; return kernelCtx.boot(override); },
  resolveStage0Choice: ch => { kernelCtx.stage0SelectionWait?.resolve(ch); },
  invokePortalCloudApi: async (reqId, method, path, bodyJson = null, expectedUid = 1000) => {
    kernelCtx.login = {
      epoch: 1,
      current: () => ({ connected: true, session: { id: 'sess-r5', uid: 1000, generation: 1 } }),
    };
    const sess = kernelCtx.guiSession();
    kernelCtx.guiPortals.set(reqId, {
      request: reqId,
      surface: 1,
      pid: 77,
      endpoint: 1,
      kind: 'account',
      action: { action: 'cloud_api', method, path, body_json: bodyJson, expected_uid: expectedUid },
      session: sess,
      isSettings: true,
      isMounts: false,
      cloudAccess: true,
      cloudSessionGen: kernelCtx.portalCloudMint.getSessionGen(),
      selfSignOutGen: null,
    });
    kernelCtx.kernel.gui_surface_binding = () => JSON.stringify({
      pid: 77, endpoint: 1, uid: 1000, session: 'sess-r5', loginGeneration: 1,
      isSettings: true, isMounts: false, cloudAccess: true,
    });
    try {
      return await kernelCtx.dispatch({
        type: 'portal_cloud_api',
        args: { portalRequest: reqId, method, path, bodyJson, expectedUid },
      }, 1, 1);
    } finally {
      kernelCtx.guiPortals.delete(reqId);
    }
  },
};
})();`;

  // R4-H11 + R5-L11: Mixed desktop session (volumes: true + ro_volume_ids: ['vol-esp']) keeps
  // `/api/cloud/*` sysroot mutations on `cloud_control` (matching `/dev/cloud-ctl`: kernel/Worker
  // preserve standalone `ro_volume_ids` to block RO ESP mutations while still allowing scratch
  // sysroot management outside `ro_volume_ids`) and routes `/api/volumes/*` strictly to `volumes`.
  const mintedKinds = [];
  const tokenScopes = new Map();
  let tokenSeq = 0;
  const sysrootVolumeMap = new Map([
    ['sr2', 'vol-rw'],
    ['esp', 'vol-esp'],
    ['cfs', null],
  ]);
  let cloudState = {
    signed_in: true,
    cloud_user: 'alice',
    cloud_uid: 1000,
    scope: {
      cloud_fs: true,
      volumes: true,
      volume_ids: ['vol-rw', 'vol-esp'],
      ro_volume_ids: ['vol-esp'],
      volumes_ro: false,
    },
  };
  const h11Sb = {
    location: new URL('http://localhost/assets/client-kernel.js'),
    crypto: webcrypto,
    WebAssembly, TextEncoder, TextDecoder, Headers, Request, Response, URL, URLSearchParams,
    AbortController, Blob, Uint8Array, Int8Array, ArrayBuffer, DataView, FinalizationRegistry,
    BroadcastChannel: undefined,
    console, setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
    addEventListener() {}, removeEventListener() {},
    navigator: { onLine: true }, importScripts() {},
    fetch: async (url, init) => {
      const method = String(init?.method ?? 'GET').toUpperCase();
      const pathname = new URL(String(url), 'http://localhost').pathname;
      const hdrs = new Headers(init?.headers ?? {});
      const tok = hdrs.get('X-Process-Token') ?? '';
      const mintedScope = tokenScopes.get(tok) ?? {};
      const roVols = Array.isArray(mintedScope.ro_volume_ids) ? mintedScope.ro_volume_ids : [];
      const srMutMatch = /^\/api\/cloud\/orgs\/acme\/namespaces\/default\/sysroots\/([^/]+)(?:\/posix)?$/.exec(pathname);
      if (srMutMatch && (method === 'DELETE' || method === 'PATCH' || method === 'PUT')) {
        const mappedVol = sysrootVolumeMap.get(srMutMatch[1]) ?? null;
        if (mappedVol && (mintedScope.volumes_ro === true || roVols.includes(mappedVol))) {
          return new Response(
            JSON.stringify({ error: `Sysroot volume ${mappedVol} is forced read-only by session scope.` }),
            { status: 403 },
          );
        }
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
    postMessage() {},
    __vmDynamicImport: async spec => {
      const s = String(spec);
      if (s.includes('executor-host.js')) return { async resetMountHost() {}, async reconcile() {} };
      if (s.includes('login-session.js')) {
        return {
          LoginCoordinator: class MockLoginCoordinator {
            async reset() {}
            async tick() {}
            async call() { return {}; }
            current() { return null; }
          },
        };
      }
      throw new Error(`unexpected dynamic import: ${spec}`);
    },
  };
  h11Sb.self = h11Sb;
  vm.runInNewContext(instrumented, h11Sb, { filename: 'client-r5-h11.js' });
  h11Sb.__r5GuiTest.setKernel({
    cloud_status: () => JSON.stringify(cloudState),
    cloud_mint_portal_auth: async (kind, pid, expectedUid) => {
      mintedKinds.push({ kind, pid, expectedUid });
      const tok = `tok-${kind}-${++tokenSeq}`;
      // Model lib.rs:473 + R5-H5: cloud_control strips volume_ids while preserving ro_volume_ids.
      const base = cloudState.scope;
      tokenScopes.set(tok, kind === 'cloud_control'
        ? { ...base, volumes: false, volume_ids: [], ro_volume_ids: [...(base.ro_volume_ids ?? [])] }
        : { ...base, volume_ids: [...(base.volume_ids ?? [])], ro_volume_ids: [...(base.ro_volume_ids ?? [])] });
      return JSON.stringify({ ok: true, token: tok, instance_id: 'inst-r5', uid: 1000 });
    },
    gui_session_id: () => 1,
    gui_endpoint_live: () => true,
    clear_volume_key_material: () => {},
  });
  const mixedCases = [
    ['DELETE', '/api/cloud/orgs/acme/namespaces/default/sysroots/sr2', null, 'cloud_control', 200],
    ['PATCH', '/api/cloud/orgs/acme/namespaces/default/sysroots/sr2', '{"display_name":"x"}', 'cloud_control', 200],
    ['PUT', '/api/cloud/orgs/acme/namespaces/default/sysroots/sr2/posix', '{"root_squash":false}', 'cloud_control', 200],
    ['PUT', '/api/cloud/orgs/acme/namespaces/default/sysroots/esp/posix', '{"root_squash":false}', 'cloud_control', 403],
    ['DELETE', '/api/cloud/orgs/acme/namespaces/default/sysroots/esp', null, 'cloud_control', 403],
    ['PATCH', '/api/cloud/orgs/acme/namespaces/default/sysroots/esp', '{"display_name":"y"}', 'cloud_control', 403],
    ['GET', '/api/cloud/orgs/acme/namespaces/default/sysroots', null, 'cloud_control', 200],
    ['POST', '/api/cloud/orgs/acme/namespaces/default/sysroots', '{}', 'cloud_control', 200],
    ['POST', '/api/cloud/orgs/acme/namespaces/default/sysroots/esp/fork', '{"target_slug":"clone"}', 'cloud_control', 200],
    ['GET', '/api/volumes/vol-esp/dek-requests', null, 'volumes', 200],
  ];
  for (let i = 0; i < mixedCases.length; i++) {
    const [method, path, body, wantKind, wantStatus] = mixedCases[i];
    const r = await h11Sb.__r5GuiTest.invokePortalCloudApi(9500 + i, method, path, body, 1000);
    assert.equal(r.http_status, wantStatus, `R4-H11/R5-L11 ${method} ${path} expected ${wantStatus}, got ${JSON.stringify(r)}`);
    assert.equal(mintedKinds[i].kind, wantKind, `R4-H11 mixed session ${method} ${path} must mint ${wantKind}`);
  }
  // CloudFS-only session (`volumes: false` with standalone `ro_volume_ids`) allows CloudFS mutation
  // while still returning 403 on protected mapped RO ESP POSIX write.
  mintedKinds.length = 0;
  cloudState = {
    signed_in: true,
    cloud_user: 'alice',
    cloud_uid: 1000,
    scope: { cloud_fs: true, volumes: false, volume_ids: [], ro_volume_ids: ['vol-esp'], volumes_ro: false },
  };
  const cfsDel = await h11Sb.__r5GuiTest.invokePortalCloudApi(
    9600,
    'DELETE',
    '/api/cloud/orgs/acme/namespaces/default/sysroots/cfs',
    null,
    1000,
  );
  assert.equal(cfsDel.http_status, 200);
  assert.equal(mintedKinds[0].kind, 'cloud_control');
  const cfsEspPosix = await h11Sb.__r5GuiTest.invokePortalCloudApi(
    9601,
    'PUT',
    '/api/cloud/orgs/acme/namespaces/default/sysroots/esp/posix',
    '{"root_squash":false}',
    1000,
  );
  assert.equal(cfsEspPosix.http_status, 403, 'R5-L11: standalone ro_volume_ids must deny mapped RO ESP POSIX write');
  assert.equal(mintedKinds[1].kind, 'cloud_control');

  // R4-H11 UI & scope-plumbing parity: compat-bridge, greeter, and settings preserve ro_volume_ids without innerHTML/window.confirm.
  const bridgeSrc = await readFile(new URL('../web/gui/compat-bridge.js', import.meta.url), 'utf8');
  const greeterSrc = await readFile(new URL('../web/greeter.js', import.meta.url), 'utf8');
  const settingsSrc = await readFile(new URL('../web/gui/settings/settings.js', import.meta.url), 'utf8');
  assert.ok(bridgeSrc.includes('rawScope.ro_volume_ids'), 'R4-H11: compat-bridge must preserve ro_volume_ids');
  assert.ok(greeterSrc.includes("'ro_volume_ids'"), 'R4-H11: greeter parseScope must permit ro_volume_ids');
  assert.ok(settingsSrc.includes('function isSysrootForcedRo(sr, scope)') && settingsSrc.includes('isSysrootForcedRo(sel.sr, state.cloud?.scope)'));
  assert.ok(!settingsSrc.includes('window.confirm('), 'Settings iframe must never call window.confirm');

  // R4-H24 live unattended boot() in client.js:
  // (a) Saved one-shot `{ bootEntry, cmdlineOverride, cloudImageRef: refA }` vs recreated `sr.image_ref = refB`
  //     MUST fail closed into `stage0_menu` (`not_bootable`) with ZERO `cloud_sign_in` calls!
  const bootAttempts = [];
  const signInCalls = [];
  const stage0Events = [];
  let stage0BootCloud = { signed_in: false };
  class UnattendedBootKernel {
    async boot_vfs() { return JSON.stringify({ ok: true }); }
    async stage0_inspect() {
      return JSON.stringify({
        should_show_menu: false,
        entries: [{ id: 'os-default.conf', qualified_id: 'local:os-default.conf', options: ['root=UUID=auto', 'rw'] }],
        selected: { id: 'os-default.conf', qualified_id: 'local:os-default.conf', options: ['root=UUID=auto', 'rw'] },
        loader: { timeout: { seconds: 0 } },
      });
    }
    async boot_cowfs_root(_store, _prof, optsJson) {
      const parsed = optsJson ? JSON.parse(optsJson) : {};
      bootAttempts.push(parsed);
      return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-ok' } });
    }
    cloud_status() { return JSON.stringify(stage0BootCloud); }
    async cloud_sign_in(user, uid, _gid, _groups, scopeJson) {
      const sc = JSON.parse(scopeJson);
      signInCalls.push(sc);
      stage0BootCloud = { signed_in: true, cloud_user: user, cloud_uid: uid, scope: sc };
      return JSON.stringify(stage0BootCloud);
    }
    clear_volume_key_material() {}
    async init() { return JSON.stringify({ ok: true }); }
    boot_status() { return JSON.stringify({ stage: 'stage2' }); }
    async machine_init_action() { return JSON.stringify({ boot: 'b-1', services: [] }); }
    async login_session_action() { return JSON.stringify({ sessions: [] }); }
    workspace_credentials() { return JSON.stringify({ uid: 0 }); }
  }
  const wb = async () => {};
  wb.Kernel = UnattendedBootKernel;
  const h24Sb = {
    location: new URL('http://localhost/assets/client-kernel.js'),
    crypto: webcrypto,
    WebAssembly, TextEncoder, TextDecoder, Headers, Request, Response, URL, URLSearchParams,
    AbortController, Blob, Uint8Array, Int8Array, ArrayBuffer, DataView, FinalizationRegistry,
    BroadcastChannel: undefined,
    structuredClone: v => JSON.parse(JSON.stringify(v)),
    console, setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
    addEventListener() {}, removeEventListener() {},
    navigator: { onLine: true }, importScripts() {},
    wasm_bindgen: wb,
    fetch: async url => {
      if (String(url) === '/api/cloud/context') {
        return new Response(JSON.stringify({
          signed_in: true, username: 'alice', uid: 1000, gid: 1000, groups: [],
          sysroots: [
            { id: 'sr:acme:default:app', org_id: 'org:acme', backing: 'oci', org_slug: 'acme', namespace_slug: 'default', slug: 'app', tenant: null, volume_id: null, image_ref: refB, catalog_id: 'cat-a' },
            { id: 'sr:acme:default:other', org_id: 'org:acme', backing: 'oci', org_slug: 'acme', namespace_slug: 'default', slug: 'other', tenant: null, volume_id: null, image_ref: refOther, catalog_id: 'cat-other' },
          ],
        }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    },
    postMessage: msg => {
      if (msg?.type === 'event' && msg.event === 'stage0-menu') {
        stage0Events.push(msg.value);
        // Unblock boot loop cleanly by selecting local default root after observing the failure.
        queueMicrotask(() => h24Sb.__r5GuiTest.resolveStage0Choice({ bootEntry: 'local:os-default.conf', onAttemptResult: () => {} }));
      }
    },
    __vmDynamicImport: async spec => {
      const s = String(spec);
      if (s.includes('executor-host.js')) return { async resetMountHost() {}, async reconcile() {} };
      if (s.includes('login-session.js')) {
        return {
          LoginCoordinator: class MockLoginCoordinator {
            async reset() {}
            async tick() {}
            async call() { return {}; }
            current() { return null; }
          },
        };
      }
      throw new Error(`unexpected dynamic import: ${spec}`);
    },
  };
  h24Sb.self = h24Sb;
  vm.runInNewContext(instrumented, h24Sb, { filename: 'client-r5-h24.js' });
  h24Sb.__r5GuiTest.addPort({ postMessage: h24Sb.postMessage });
  const testStores = {
    bootProfileStore: {
      async load() { return { ...defaultBootProfile(), root: { cow_fs: { volume_uuid: 'v-existing', writer_mode: 'fork_on_busy' } } }; },
      async withProvisionLock(fn) { return fn(); },
      async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
    },
    cowfsStore: { async listVolumes() { return []; } },
  };
  await h24Sb.__r5GuiTest.boot({ ...savedOnly, testStores });
  assert.equal(stage0Events.length, 1, 'R4-H24: conflicting saved one-shot pin must drop to stage0_menu');
  assert.equal(stage0Events[0]?.failure?.kind, 'not_bootable');
  assert.match(stage0Events[0]?.failure?.message ?? '', /image reference conflicts/i);
  assert.equal(signInCalls.length, 0, 'R4-H24: conflicting saved one-shot pin must NOT sign in');

  // (b) Higher-precedence URL ?cmdline= targeting `other` discards stale `refA` and boots `other` with `refOther`!
  stage0Events.length = 0;
  bootAttempts.length = 0;
  await h24Sb.__r5GuiTest.boot({ ...urlReplaced, testStores });
  assert.equal(stage0Events.length, 0, 'R4-H24: URL cmdline overriding root should not trip stale refA conflict');
  assert.equal(signInCalls.length, 1);
  assert.equal(signInCalls[0].sysroot_id, 'sr:acme:default:other');
  assert.equal(bootAttempts[0].cloudImageRef, refOther);
});

test('Phase 3 R6 (#1205, R5-H21, R5-M25): verify_catalog non-mutating portal parity, canonical boot entry/root pins, malformed selection errors, and throwing sessionStorage getter', async () => {
  const vm = await import('node:vm');
  const { webcrypto } = await import('node:crypto');
  const esbuild = await loadEsbuild();
  const { canonicalizeBootEntryId, readBootOverride } = await import('../web/kernel/protocol.js');
  const { isBootOverrideRootReplaced, parseCanonicalBootRoot } = await import('../web/kernel/boot-target.js');
  const { defaultBootProfile } = await import('../web/kernel/boot-profile.js');

  const refA = `acme/app@sha256:${'a'.repeat(64)}`;
  const refB = `acme/app@sha256:${'b'.repeat(64)}`;
  const pubPin = 'c'.repeat(96);
  const makeStorage = initial => createMockStorage({ initial });

  // --- 1. R5-H21: Canonical BLS entry ID comparison & Cloud ESP source isolation ---
  assert.equal(canonicalizeBootEntryId('os-app.conf'), 'local:os-app.conf');
  assert.equal(canonicalizeBootEntryId('local:os-app.conf'), 'local:os-app.conf');
  assert.equal(canonicalizeBootEntryId('cloud:org-acme/vol-esp/os-app.conf'), 'cloud:org-acme/vol-esp/os-app.conf');
  for (const bad of ['', 'notconf', '.hidden.conf', '../evil.conf', 'a/b.conf', 'foo:os.conf', 'local:../x.conf', 'cloud:acme/onlytwo.conf', 'cloud:a..b/v/os.conf', 'a'.repeat(125) + '.conf']) {
    assert.equal(canonicalizeBootEntryId(bad), null, `expected invalid BLS entry ID: ${bad}`);
  }

  // Bare stored `os-app.conf` vs URL `local:os-app.conf` retains stored cloudImageRef & cmdlineOverride.
  const bareToLocal = readBootOverride({
    search: '?boot_entry=local:os-app.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'os-app.conf',
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cloudImageRef: refA,
        cloudCatalogId: 'cat-a',
      }),
    }),
  });
  assert.equal(bareToLocal.bootEntry, 'local:os-app.conf');
  assert.equal(bareToLocal.bootEntryFromUrl, true);
  assert.equal(bareToLocal.cloudImageRef, refA, 'R5-H21: os-app.conf === local:os-app.conf must retain cloudImageRef');
  assert.equal(bareToLocal.cloudCatalogId, 'cat-a');
  assert.equal(bareToLocal.cmdlineOverride, 'root=oci:sr:acme:default:app ro');
  assert.equal(bareToLocal.bootOverrideError, undefined);

  // Reverse direction: stored `local:os-app.conf` vs URL bare `os-app.conf` retains pin and canonicalizes.
  const localToBare = readBootOverride({
    search: '?boot_entry=os-app.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-app.conf',
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(localToBare.bootEntry, 'local:os-app.conf');
  assert.equal(localToBare.cloudImageRef, refA, 'R5-H21: local:os-app.conf === os-app.conf must retain cloudImageRef');
  assert.equal(localToBare.bootOverrideError, undefined);

  // Distinct `cloud:` vs `local:` (or bare) with identical filename MUST NOT alias!
  for (const urlParam of ['os-app.conf', 'local:os-app.conf']) {
    const cloudToLocal = readBootOverride({
      search: `?boot_entry=${encodeURIComponent(urlParam)}`,
      pathname: '/',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({
          bootEntry: 'cloud:org-acme/vol-esp/os-app.conf',
          cloudEspTenant: 'org-acme',
          cloudEspVolumeId: 'vol-esp',
          cloudEspExpectedPublicRoot: pubPin,
          cmdlineOverride: 'root=oci:sr:acme:default:app ro',
          cloudImageRef: refA,
        }),
      }),
    });
    assert.equal(cloudToLocal.bootEntry, 'local:os-app.conf');
    assert.equal(cloudToLocal.cloudImageRef, undefined, `cloud: vs ${urlParam} must drop stored cloud pin`);
    assert.equal(cloudToLocal.cloudEspTenant, undefined);
    assert.equal(cloudToLocal.cloudEspVolumeId, undefined);
    assert.equal(cloudToLocal.cloudEspExpectedPublicRoot, undefined);
    assert.equal(cloudToLocal.bootOverrideError, undefined);
  }

  // Same `cloud:` entry preserves Cloud ESP source identity, public root pin, and cloudImageRef.
  const sameCloud = readBootOverride({
    search: '?boot_entry=cloud:org-acme/vol-esp/os-app.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'cloud:org-acme/vol-esp/os-app.conf',
        cloudEspTenant: 'org-acme',
        cloudEspVolumeId: 'vol-esp',
        cloudEspExpectedPublicRoot: pubPin,
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(sameCloud.bootEntry, 'cloud:org-acme/vol-esp/os-app.conf');
  assert.equal(sameCloud.cloudEspTenant, 'org-acme');
  assert.equal(sameCloud.cloudEspVolumeId, 'vol-esp');
  assert.equal(sameCloud.cloudEspExpectedPublicRoot, pubPin);
  assert.equal(sameCloud.cloudImageRef, refA);
  assert.equal(sameCloud.bootOverrideError, undefined);

  // Distinct Cloud ESP volume drops stored pin & ESP metadata.
  const diffCloudVol = readBootOverride({
    search: '?boot_entry=cloud:org-acme/vol-esp-2/os-app.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'cloud:org-acme/vol-esp-1/os-app.conf',
        cloudEspTenant: 'org-acme',
        cloudEspVolumeId: 'vol-esp-1',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(diffCloudVol.bootEntry, 'cloud:org-acme/vol-esp-2/os-app.conf');
  assert.equal(diffCloudVol.cloudImageRef, undefined);
  assert.equal(diffCloudVol.cloudEspVolumeId, undefined);

  // Contradictory Cloud ESP coordinates on a `local:` entry surface a typed error.
  const conflictEsp = readBootOverride({
    search: '?boot_entry=local:os-app.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'os-app.conf',
        cloudEspTenant: 'org-acme',
        cloudEspVolumeId: 'vol-esp',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(conflictEsp.bootOverrideError?.kind, 'not_bootable');
  assert.equal(conflictEsp.bootOverrideError?.errno, 'EINVAL');
  assert.match(conflictEsp.bootOverrideError?.message ?? '', /Conflicting Cloud \/boot ESP/i);

  // --- 2. R5-H21: Canonical root= coordinate equivalence matching abi::boot::parse_root_target_from_cmdline ---
  const equivPairs = [
    ['root=oci:sr:acme:default:app ro', 'root=oci:sr:sr:acme:default:app ro quiet'],
    ['root=oci:sr:default ro', 'root=oci:sr:default:default:default ro'],
    ['root=oci:sr:default ro', 'root=oci:sr:sr:default:default:default ro rootflags=subvol=@alt'],
    ['root=cowfs:sr:default ro', 'root=cowfs:sr:sr:default:default:default ro'],
    ['root=cowfs:sr:acme:prod:base ro', 'root=cowfs:sr:sr:acme:prod:base ro'],
    ['root=cloudfs:default rw', 'root=cloudfs:sr:default:default:default rw'],
    ['root=cloudfs:acme:default:app rw', 'root=cloudfs:sr:acme:default:app rw'],
    ['root=UUID=auto rw', 'root=cowfs:UUID=auto rw'],
    ['root=ephemeral', 'root=tmpfs:ephemeral'],
  ];
  for (const [savedCmd, urlCmd] of equivPairs) {
    const ov = readBootOverride({
      search: `?boot_entry=local:os-app.conf&cmdline=${encodeURIComponent(urlCmd)}`,
      pathname: '/',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({
          bootEntry: 'os-app.conf',
          cmdlineOverride: savedCmd,
          cloudImageRef: refA,
        }),
      }),
    });
    assert.equal(ov.bootOverrideError, undefined, `unexpected error for ${urlCmd}: ${JSON.stringify(ov.bootOverrideError)}`);
    assert.equal(ov.cloudImageRef, refA);
    assert.equal(
      isBootOverrideRootReplaced(ov, 'root=UUID=auto rw'),
      false,
      `R5-H21: equivalent root spellings must keep pin (${savedCmd} vs ${urlCmd})`,
    );
  }
  // Distinct backing on same triplet IS replaced.
  const diffBacking = readBootOverride({
    search: `?cmdline=${encodeURIComponent('root=cowfs:sr:acme:default:app ro')}`,
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-app.conf',
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(isBootOverrideRootReplaced(diffBacking, 'root=UUID=auto rw'), true);

  // Unknown base cmdline (e.g. uncached Cloud ESP entry) fails closed and retains pin.
  const uncachedCloudEsp = readBootOverride({
    search: `?boot_entry=cloud:org-acme/vol-esp/os-app.conf&cmdline=${encodeURIComponent('root=oci:sr:acme:default:app ro')}`,
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'cloud:org-acme/vol-esp/os-app.conf',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(isBootOverrideRootReplaced(uncachedCloudEsp, ''), false, 'R5-H21: unknown base cmdline must not drop pin');

  // Malformed root= spellings match Rust rejection (including sr:default, triple sr:, rw+public_unencrypted).
  for (const badCmd of [
    'quiet',
    'root=',
    'root=UUID=',
    'root=cowfs:UUID=',
    'root=cloudfs:sr:default',
    'root=oci:sr:BAD',
    'root=oci:sr:sr:sr:acme:default:app ro',
    'root=cowfs:sr:a:b ro',
    'root=cowfs:sr:acme:default:app rw rootflags=public_unencrypted',
    'root=unknown:foo',
  ]) {
    assert.equal(parseCanonicalBootRoot(badCmd).valid, false, `expected malformed cmdline: ${badCmd}`);
  }
  const badUrlCmd = readBootOverride({
    search: `?cmdline=${encodeURIComponent('root=oci:sr:BAD ro')}`,
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'local:os-app.conf',
        cmdlineOverride: 'root=oci:sr:acme:default:app ro',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(badUrlCmd.bootOverrideError?.kind, 'not_bootable');
  assert.equal(badUrlCmd.bootOverrideError?.errno, 'EINVAL');
  assert.equal(badUrlCmd.cloudImageRef, refA, 'malformed URL cmdline must not silently clear cloudImageRef');
  assert.equal(isBootOverrideRootReplaced(badUrlCmd, 'root=UUID=auto rw'), false);

  const badUrlEntry = readBootOverride({ search: '?boot_entry=../evil.conf', pathname: '/' });
  assert.equal(badUrlEntry.bootEntry, undefined);
  assert.equal(badUrlEntry.bootOverrideError?.kind, 'not_bootable');
  assert.equal(badUrlEntry.bootOverrideError?.errno, 'EINVAL');

  const emptyUrlEntry = readBootOverride({ search: '?boot_entry=', pathname: '/' });
  assert.equal(emptyUrlEntry.bootOverrideError?.kind, 'not_bootable');
  assert.equal(emptyUrlEntry.bootOverrideError?.errno, 'EINVAL');

  const dupConflictEntry = readBootOverride({ search: '?boot_entry=os-a.conf&boot_entry=os-b.conf', pathname: '/' });
  assert.equal(dupConflictEntry.bootOverrideError?.kind, 'not_bootable');
  assert.equal(dupConflictEntry.bootOverrideError?.errno, 'EINVAL');

  const dupEquivEntry = readBootOverride({ search: '?boot_entry=os-a.conf&boot_entry=local:os-a.conf', pathname: '/' });
  assert.equal(dupEquivEntry.bootEntry, 'local:os-a.conf');
  assert.equal(dupEquivEntry.bootOverrideError, undefined);

  // --- 3. R5-M25: Throwing globalThis.sessionStorage getter still preserves URL-only boot controls ---
  const protoBuilt = await esbuild.build({
    entryPoints: ['web/kernel/protocol.js'],
    bundle: true,
    write: false,
    format: 'iife',
    globalName: '__protoMod',
    platform: 'browser',
    define: {
      __OS_RELEASE_ID__: JSON.stringify('legacy'),
      __OS_RELEASE_PUBLIC__: 'false',
      __OS_RELEASE_PATH_PREFIX__: JSON.stringify(''),
      __OS_RELEASE_MANIFEST_URL__: JSON.stringify('/release.json'),
      __OS_RELEASE_SIG_URL__: JSON.stringify('/release.json.sig'),
      __OS_RELEASE_TRUST_URL__: JSON.stringify('/os.trust'),
      __OS_RELEASE_ASSET_SIZES__: 'null',
      __OS_CLIENT_KERNEL_WORKER_V__: JSON.stringify(''),
      'import.meta.url': '"http://localhost/kernel/protocol.js"',
    },
  });
  const postedMsgs = [];
  const protoSb = {
    location: new URL('http://localhost/?boot_menu=1&boot_entry=os-app.conf&cmdline=root%3Doci%3Asr%3Adefault%20ro'),
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    URL,
    URLSearchParams,
    Worker: class MockWorker {
      postMessage(msg) {
        postedMsgs.push(msg);
        queueMicrotask(() => this.onmessage?.({ data: { v: 2, id: msg.id, ok: true } }));
      }
    },
    console,
    setTimeout,
    clearTimeout,
  };
  Object.defineProperty(protoSb, 'sessionStorage', {
    configurable: true,
    enumerable: true,
    get() { throw new Error('SecurityError: sessionStorage is blocked'); },
  });
  protoSb.globalThis = protoSb;
  protoSb.self = protoSb;
  vm.runInNewContext(protoBuilt.outputFiles[0].text, protoSb, { filename: 'protocol-r5-m25.js' });
  await protoSb.__protoMod.kernelCall('ping', {});
  assert.equal(postedMsgs.length, 1);
  assert.equal(postedMsgs[0].bootOverride?.forceBootMenu, true, 'R5-M25: ?boot_menu=1 must survive throwing sessionStorage getter');
  assert.equal(postedMsgs[0].bootOverride?.bootEntry, 'local:os-app.conf');
  assert.equal(postedMsgs[0].bootOverride?.cmdlineOverride, 'root=oci:sr:default ro');

  // --- 4. LIVE client.js tests: #1205 verify_catalog parity + R5-H21 unattended boot() ---
  const built = await esbuild.build({
    entryPoints: ['web/kernel/client.js'],
    bundle: true,
    write: false,
    format: 'iife',
    platform: 'browser',
    define: {
      __OS_RELEASE_ID__: JSON.stringify('legacy'),
      __OS_RELEASE_PUBLIC__: 'false',
      __OS_RELEASE_PATH_PREFIX__: JSON.stringify(''),
      __OS_RELEASE_MANIFEST_URL__: JSON.stringify('/release.json'),
      __OS_RELEASE_SIG_URL__: JSON.stringify('/release.json.sig'),
      __OS_RELEASE_TRUST_URL__: JSON.stringify('/os.trust'),
      __OS_RELEASE_ASSET_SIZES__: 'null',
      __OS_CLIENT_KERNEL_WASM_V__: JSON.stringify(''),
      __OS_CLIENT_KERNEL_WORKER_V__: JSON.stringify(''),
      __OS_LOGIN_SESSION_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_WASM_V__: JSON.stringify(''),
      __OS_PQC_VERIFY_JS_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_PQC_VERIFY_WASM_SHA384__: JSON.stringify('0'.repeat(96)),
      __OS_SW_HAS_BUNDLED_PQC_GLUE__: 'false',
      'import.meta.url': 'self.location.href',
    },
  });
  const rawIife = built.outputFiles[0].text.replaceAll('import(', '__vmDynamicImport(');
  const closeIdx = rawIife.lastIndexOf('})();');
  const instrumented = `${rawIife.slice(0, closeIdx)}
self.__r6Test = {
  setKernel: k => { kernelCtx.kernel = k; self.kernel = k; kernelCtx.starting = Promise.resolve(); kernelCtx.stage0ReadyResolve(); },
  addPort: p => { kernelCtx.ports.add(p); },
  boot: override => { kernelCtx.starting = null; return kernelCtx.boot(override); },
  resolveStage0Choice: ch => { kernelCtx.stage0SelectionWait?.resolve(ch); },
  setupGuiSession: () => {
    kernelCtx.login = {
      epoch: 1,
      current: () => ({ connected: true, session: { id: 'sess-r6', uid: 1000, generation: 1 } }),
    };
  },
  setGuiActivation: surfaceId => { kernelCtx.guiActivation = { surface: surfaceId, session: kernelCtx.guiSession() }; },
  getGuiActivation: () => kernelCtx.guiActivation,
  hasPendingPortal: reqId => kernelCtx.guiPortals.has(reqId),
  deletePendingPortal: reqId => { kernelCtx.guiPortals.delete(reqId); },
};
})();`;

  // 4a. LIVE #1205: Real `self.onGuiDisplayCmd` `cmd.op === 'portal'` parity check!
  // Confirm `POST /api/cloud/trust/publisher-pins` consumes `guiActivation`, and then
  // `verify_catalog` plus EVERY other non-mutating portal action succeeds without fresh activation,
  // while mutating actions fail closed with HTTP 499 / ECANCELED!
  const guiInputs = [];
  const portalSb = {
    location: new URL('http://localhost/assets/client-kernel.js'),
    crypto: webcrypto,
    WebAssembly, TextEncoder, TextDecoder, Headers, Request, Response, URL, URLSearchParams,
    AbortController, Blob, Uint8Array, Int8Array, ArrayBuffer, DataView, FinalizationRegistry,
    BroadcastChannel: undefined,
    structuredClone: v => JSON.parse(JSON.stringify(v)),
    console, setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
    addEventListener() {}, removeEventListener() {},
    navigator: { onLine: true }, importScripts() {},
    fetch: async () => new Response('{}', { status: 200 }),
    postMessage() {},
    __vmDynamicImport: async () => ({ async resetMountHost() {}, async reconcile() {} }),
  };
  portalSb.self = portalSb;
  vm.runInNewContext(instrumented, portalSb, { filename: 'client-r6-portal.js' });
  portalSb.__r6Test.setKernel({
    cloud_status: () => JSON.stringify({ signed_in: true, cloud_user: 'alice', cloud_uid: 1000, scope: { cloud_fs: true } }),
    gui_session_id: () => 1,
    gui_endpoint_live: () => true,
    gui_surface_binding: surfaceId => JSON.stringify(
      Number(surfaceId) === 2
        ? { pid: 88, endpoint: 2, uid: 1000, session: 'sess-r6', loginGeneration: 1, isSettings: false, isMounts: true, cloudAccess: true }
        : { pid: 77, endpoint: 1, uid: 1000, session: 'sess-r6', loginGeneration: 1, isSettings: true, isMounts: false, cloudAccess: true },
    ),
    gui_host_event: json => { guiInputs.push(JSON.parse(json)); },
    clear_volume_key_material: () => {},
  });
  portalSb.__r6Test.setupGuiSession();

  // Step 5 reproduction: activated Confirm Pin Key POST consumes guiActivation.
  portalSb.__r6Test.setGuiActivation(1);
  portalSb.onGuiDisplayCmd(JSON.stringify({
    op: 'portal',
    request_id: 100,
    surface_id: 1,
    owner_pid: 77,
    request: {
      portal: 'account',
      action: { action: 'cloud_api', request_id: 1, method: 'POST', path: '/api/cloud/trust/publisher-pins', body_json: '{}' },
    },
  }));
  assert.equal(portalSb.__r6Test.hasPendingPortal(100), true, 'activated POST publisher-pins must be accepted');
  assert.equal(portalSb.__r6Test.getGuiActivation(), null, 'mutating POST must consume guiActivation');
  portalSb.__r6Test.deletePendingPortal(100);

  // Now with guiActivation === null, ALL non-mutating PortalRequest variants from crates/gui-proto/src/portal.rs:410-429 MUST pass!
  const nonMutatingCases = [
    [101, 1, 'account', { action: 'verify_catalog', request_id: 2, scope: 'org', org: 'acme', include_revoked: false }],
    [102, 1, 'account', { action: 'status' }],
    [103, 1, 'account', { action: 'finalize_sa_key', key_request_id: 'kr-1', committed: true, kid: 'k-1' }],
    [104, 1, 'account', { action: 'cloud_api', request_id: 3, method: 'GET', path: '/api/cloud/catalog' }],
    [105, 2, 'mounts', { action: 'capabilities' }],
    [106, 1, 'desktop', { action: 'get_preferences' }],
  ];
  for (const [reqId, surfaceId, portal, action] of nonMutatingCases) {
    guiInputs.length = 0;
    portalSb.onGuiDisplayCmd(JSON.stringify({
      op: 'portal',
      request_id: reqId,
      surface_id: surfaceId,
      owner_pid: surfaceId === 2 ? 88 : 77,
      request: { portal, action },
    }));
    await new Promise(r => setImmediate(r));
    assert.equal(
      portalSb.__r6Test.hasPendingPortal(reqId),
      true,
      `#1205: non-mutating ${portal}/${action.action} must stay accepted without guiActivation (inputs=${JSON.stringify(guiInputs)})`,
    );
    assert.equal(guiInputs.length, 0, `#1205: non-mutating ${portal}/${action.action} must NOT be cancelled with HTTP 499`);
    portalSb.__r6Test.deletePendingPortal(reqId);
  }

  // Every mutating AccountPortalAction variant MUST still require fresh guiActivation!
  const mutatingAccountActions = [
    { action: 'cloud_sign_in', username: 'a', password: 'p', scope: {} },
    { action: 'cloud_register', username: 'a', password: 'p', scope: {} },
    { action: 'cloud_sign_out' },
    { action: 'cloud_sudo', password: 'p' },
    { action: 'cloud_api', request_id: 4, method: 'POST', path: '/api/cloud/trust/publisher-pins', body_json: '{}' },
    { action: 'switch_local_user' },
    { action: 'open_mounts' },
    { action: 'create_sa_key', org_slug: 'acme', sa_id: 'sa-1' },
    { action: 'generate_publisher_key', org_slug: 'acme', custody_mode: 'vault_e2ee' },
    { action: 'rewrap_publisher_key', org_slug: 'acme', publisher_key_id: 'pk-1' },
    { action: 'publish_catalog_ddi', org_slug: 'acme', publisher_key_id: 'pk-1', scope: 'org', kind: 'rootfs', slug: 's', version: '1.0.0', root_digest_sha384: 'a'.repeat(96) },
    { action: 'approve_dek_request', volume_id: 'v-1', request_id: 'dr-1', requester_kem_kid_hex: '00', requester_kem_pk_b64: 'AA' },
    { action: 'rotate_volume_dek', volume_id: 'v-1' },
    { action: 'vault_action', op: 'lock' },
  ];
  for (let i = 0; i < mutatingAccountActions.length; i++) {
    const action = mutatingAccountActions[i];
    const reqId = 200 + i;
    guiInputs.length = 0;
    portalSb.onGuiDisplayCmd(JSON.stringify({
      op: 'portal',
      request_id: reqId,
      surface_id: 1,
      owner_pid: 77,
      request: { portal: 'account', action },
    }));
    await new Promise(r => setImmediate(r));
    assert.equal(portalSb.__r6Test.hasPendingPortal(reqId), false, `mutating account/${action.action} must reject without guiActivation`);
    assert.equal(guiInputs.length, 1);
    if (action.action === 'cloud_api') {
      assert.equal(guiInputs[0].response?.outcome?.http_status, 499);
    } else {
      assert.equal(guiInputs[0].response?.outcome?.status, 'canceled');
      assert.equal(guiInputs[0].response?.outcome?.errno, 'ECANCELED');
    }
  }
  // Source cross-check against crates/gui-proto/src/portal.rs: ensure no new non-mutating variant drifted.
  const portalRs = await readFile(new URL('../crates/gui-proto/src/portal.rs', import.meta.url), 'utf8');
  const isMutBlock = portalRs.slice(portalRs.indexOf('pub fn is_mutating'), portalRs.indexOf('pub enum PortalResponse'));
  for (const variant of ['Capabilities', 'Status', 'FinalizeSaKey', 'VerifyCatalog', 'GetPreferences', 'CloudApi']) {
    assert.ok(isMutBlock.includes(variant), `expected ${variant} in PortalRequest::is_mutating`);
  }

  // 4b. Live unattended boot() for R5-H21:
  //     (i) Equivalent URL entry + equivalent root= (`os-app.conf` -> `local:os-app.conf`, `sr:` extra prefix)
  //         retains stored `refA`, detects conflict with recreated `refB`, drops to stage0_menu (`not_bootable`), 0 sign-ins!
  //     (ii) Malformed URL `?boot_entry=../evil.conf` and malformed `?cmdline=root=oci:sr:BAD` surface typed
  //          boot-menu errors (`not_bootable` / `EINVAL`) instead of booting unattended default!
  const bootAttempts = [];
  const signInCalls = [];
  const stage0Events = [];
  class R6BootKernel {
    async boot_vfs() { return JSON.stringify({ ok: true }); }
    async stage0_inspect() {
      return JSON.stringify({
        should_show_menu: false,
        entries: [
          { id: 'os-default.conf', qualified_id: 'local:os-default.conf', options: ['root=UUID=auto', 'rw'] },
          { id: 'os-app.conf', qualified_id: 'local:os-app.conf', options: ['root=oci:sr:acme:default:app', 'ro'] },
        ],
        selected: { id: 'os-default.conf', qualified_id: 'local:os-default.conf', options: ['root=UUID=auto', 'rw'] },
        loader: { timeout: { seconds: 0 } },
      });
    }
    async boot_cowfs_root(_store, _prof, optsJson) {
      bootAttempts.push(optsJson ? JSON.parse(optsJson) : {});
      return JSON.stringify({ stage: 'stage2', mounted_root: { volume_uuid: 'v-ok' } });
    }
    cloud_status() { return JSON.stringify({ signed_in: false }); }
    async cloud_sign_in(_u, _uid, _g, _gr, scopeJson) {
      signInCalls.push(JSON.parse(scopeJson));
      return JSON.stringify({ signed_in: true });
    }
    clear_volume_key_material() {}
    async init() { return JSON.stringify({ ok: true }); }
    boot_status() { return JSON.stringify({ stage: 'stage2' }); }
    async machine_init_action() { return JSON.stringify({ boot: 'b-1', services: [] }); }
    async login_session_action() { return JSON.stringify({ sessions: [] }); }
    workspace_credentials() { return JSON.stringify({ uid: 0 }); }
  }
  const wb = async () => {};
  wb.Kernel = R6BootKernel;
  const bootSb = {
    location: new URL('http://localhost/assets/client-kernel.js'),
    crypto: webcrypto,
    WebAssembly, TextEncoder, TextDecoder, Headers, Request, Response, URL, URLSearchParams,
    AbortController, Blob, Uint8Array, Int8Array, ArrayBuffer, DataView, FinalizationRegistry,
    BroadcastChannel: undefined,
    structuredClone: v => JSON.parse(JSON.stringify(v)),
    console, setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
    addEventListener() {}, removeEventListener() {},
    navigator: { onLine: true }, importScripts() {},
    wasm_bindgen: wb,
    fetch: async url => {
      if (String(url) === '/api/cloud/context') {
        return new Response(JSON.stringify({
          signed_in: true, username: 'alice', uid: 1000, gid: 1000, groups: [],
          sysroots: [
            { id: 'sr:acme:default:app', org_id: 'org:acme', backing: 'oci', org_slug: 'acme', namespace_slug: 'default', slug: 'app', tenant: null, volume_id: null, image_ref: refB, catalog_id: 'cat-a' },
          ],
        }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    },
    postMessage: msg => {
      if (msg?.type === 'event' && msg.event === 'stage0-menu') {
        stage0Events.push(msg.value);
        queueMicrotask(() => bootSb.__r6Test.resolveStage0Choice({ bootEntry: 'local:os-default.conf', onAttemptResult: () => {} }));
      }
    },
    __vmDynamicImport: async spec => {
      if (String(spec).includes('login-session.js')) {
        return {
          LoginCoordinator: class MockLoginCoordinator {
            async reset() {}
            async tick() {}
            async call() { return {}; }
            current() { return null; }
          },
        };
      }
      return { async resetMountHost() {}, async reconcile() {} };
    },
  };
  bootSb.self = bootSb;
  vm.runInNewContext(instrumented, bootSb, { filename: 'client-r6-h21.js' });
  bootSb.__r6Test.addPort({ postMessage: bootSb.postMessage });
  const testStores = {
    bootProfileStore: {
      async load() { return { ...defaultBootProfile(), root: { cow_fs: { volume_uuid: 'v-existing', writer_mode: 'fork_on_busy' } } }; },
      async withProvisionLock(fn) { return fn(); },
      async claimVolumeUuid(id) { return { won: true, volumeUuid: id, profile: defaultBootProfile() }; },
    },
    cowfsStore: { async listVolumes() { return []; } },
  };

  // (i) Equivalent entry (`os-app.conf` -> `local:os-app.conf`) + equivalent root (`oci:sr:sr:acme:default:app`).
  const equivBootOv = readBootOverride({
    search: `?boot_entry=local:os-app.conf&cmdline=${encodeURIComponent('root=oci:sr:sr:acme:default:app ro quiet')}`,
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntry: 'os-app.conf',
        cloudImageRef: refA,
        cloudCatalogId: 'cat-a',
      }),
    }),
  });
  await bootSb.__r6Test.boot({ ...equivBootOv, testStores });
  assert.equal(stage0Events.length, 1, 'R5-H21: equivalent URL entry+root must preserve refA and catch recreated refB conflict');
  assert.equal(stage0Events[0]?.failure?.kind, 'not_bootable');
  assert.match(stage0Events[0]?.failure?.message ?? '', /image reference conflicts/i);
  assert.equal(signInCalls.length, 0);
  assert.equal(bootAttempts.length, 1);
  assert.equal(bootAttempts[0].bootEntry, 'local:os-default.conf');

  // (ii) Malformed explicit URL boot_entry and cmdline pause at stage0_menu with typed EINVAL failure.
  for (const [label, ov] of [
    ['malformed boot_entry', badUrlEntry],
    ['malformed cmdline', badUrlCmd],
    ['conflicting cloud ESP coords', conflictEsp],
  ]) {
    stage0Events.length = 0;
    bootAttempts.length = 0;
    signInCalls.length = 0;
    await bootSb.__r6Test.boot({ ...ov, testStores });
    assert.equal(stage0Events.length, 1, `R5-H21 (${label}): must surface boot-menu error instead of unattended default`);
    assert.equal(stage0Events[0]?.failure?.kind, 'not_bootable', label);
    assert.equal(stage0Events[0]?.failure?.errno, 'EINVAL', label);
    assert.equal(signInCalls.length, 0, `${label} must make 0 cloud_sign_in calls`);
    assert.equal(bootAttempts.length, 1, `${label} must only boot after interactive recovery selection`);
    assert.equal(bootAttempts[0].bootEntry, 'local:os-default.conf', label);
  }

  // --- 6. R6-H17: Preset-only stored selection (no bootEntry) + equivalent ?boot_entry= retains pin ---
  const { validateExplicitBootOverride } = await import('../web/kernel/boot-target.js');
  const localPreset = {
    id: 'os-app.conf',
    source: { kind: 'local' },
    qualified_id: 'local:os-app.conf',
    title: 'App Preset',
    linux: '/vmlinuz-os-wasm',
    options: ['root=oci:sr:acme:default:app ro'],
  };
  for (const urlParam of ['os-app.conf', 'local:os-app.conf']) {
    const presetEquiv = readBootOverride({
      search: `?boot_entry=${encodeURIComponent(urlParam)}`,
      pathname: '/',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({
          bootEntryOverride: localPreset,
          cloudImageRef: refA,
          cloudCatalogId: 'cat-a',
        }),
      }),
    });
    assert.equal(presetEquiv.bootOverrideError, undefined, `R6-H17 (${urlParam}): unexpected error`);
    assert.equal(presetEquiv.bootEntry, 'local:os-app.conf');
    assert.equal(presetEquiv.bootEntryFromUrl, true);
    assert.deepEqual(presetEquiv.bootEntryOverride, localPreset);
    assert.equal(presetEquiv.cloudImageRef, refA, `R6-H17 (${urlParam}): must preserve stored cloudImageRef`);
    assert.equal(presetEquiv.cloudCatalogId, 'cat-a');
  }
  // Preset-only with bare `id` (omitting `source` and `qualified_id`) also matches bare and `local:`.
  const minimalPreset = { id: 'os-app.conf', title: 'Minimal', linux: '/vmlinuz-os-wasm', options: ['root=oci:sr:acme:default:app ro'] };
  for (const urlParam of ['os-app.conf', 'local:os-app.conf']) {
    const ov = readBootOverride({
      search: `?boot_entry=${encodeURIComponent(urlParam)}`,
      pathname: '/',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({ bootEntryOverride: minimalPreset, cloudImageRef: refA }),
      }),
    });
    assert.equal(ov.bootOverrideError, undefined);
    assert.deepEqual(ov.bootEntryOverride, minimalPreset);
    assert.equal(ov.cloudImageRef, refA);
  }
  // Without URL ?boot_entry=, preset-only selection preserves override & pin without inventing bootEntry.
  const presetNoUrl = readBootOverride({
    search: '',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({ bootEntryOverride: localPreset, cloudImageRef: refA }),
    }),
  });
  assert.equal(presetNoUrl.bootEntry, undefined);
  assert.deepEqual(presetNoUrl.bootEntryOverride, localPreset);
  assert.equal(presetNoUrl.cloudImageRef, refA);
  assert.equal(presetNoUrl.bootOverrideError, undefined);

  // Different entry ID or distinct `cloud:` source supersedes preset-only stored selection.
  for (const otherParam of ['os-other.conf', 'cloud:org-acme/vol-esp/os-app.conf']) {
    const replaced = readBootOverride({
      search: `?boot_entry=${encodeURIComponent(otherParam)}`,
      pathname: '/',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({ bootEntryOverride: localPreset, cloudImageRef: refA }),
      }),
    });
    assert.equal(replaced.bootOverrideError, undefined);
    assert.equal(replaced.bootEntryOverride, undefined, `R6-H17: ${otherParam} must drop preset`);
    assert.equal(replaced.cloudImageRef, undefined, `R6-H17: ${otherParam} must drop pin`);
  }
  // Cloud preset-only retains pin on matching `cloud:` URL and drops it on bare/`local:`.
  const cloudPreset = {
    id: 'os-app.conf',
    source: { kind: 'cloud', tenant: 'org-acme', volume_id: 'vol-esp' },
    qualified_id: 'cloud:org-acme/vol-esp/os-app.conf',
    title: 'Cloud App',
    linux: '/vmlinuz-os-wasm',
    options: ['root=oci:sr:acme:default:app ro'],
  };
  const cloudPresetMatch = readBootOverride({
    search: '?boot_entry=cloud:org-acme/vol-esp/os-app.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntryOverride: cloudPreset,
        cloudEspTenant: 'org-acme',
        cloudEspVolumeId: 'vol-esp',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(cloudPresetMatch.bootOverrideError, undefined);
  assert.equal(cloudPresetMatch.cloudImageRef, refA);
  assert.deepEqual(cloudPresetMatch.bootEntryOverride, cloudPreset);
  const cloudPresetVsLocal = readBootOverride({
    search: '?boot_entry=os-app.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntryOverride: cloudPreset,
        cloudEspTenant: 'org-acme',
        cloudEspVolumeId: 'vol-esp',
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(cloudPresetVsLocal.bootOverrideError, undefined);
  assert.equal(cloudPresetVsLocal.bootEntryOverride, undefined);
  assert.equal(cloudPresetVsLocal.cloudImageRef, undefined);

  // Mismatched/invalid preset-only overrides reject cleanly with EINVAL (without silently dropping pin
  // when URL targets either conflicted ID, while unrelated recovery URL can still supersede).
  for (const [label, badPreset, search] of [
    ['mismatched qualified_id (no URL)', { id: 'os-app.conf', qualified_id: 'local:os-other.conf' }, ''],
    ['mismatched qualified_id (URL matches id)', { id: 'os-app.conf', qualified_id: 'local:os-other.conf' }, '?boot_entry=os-app.conf'],
    ['mismatched qualified_id (URL matches qid)', { id: 'os-app.conf', qualified_id: 'local:os-other.conf' }, '?boot_entry=local:os-other.conf'],
    ['bare qualified_id', { id: 'os-app.conf', qualified_id: 'os-app.conf' }, '?boot_entry=local:os-app.conf'],
    ['missing id with qualified_id', { qualified_id: 'local:os-app.conf' }, '?boot_entry=local:os-app.conf'],
    ['invalid local source tenant', { id: 'os-app.conf', source: { kind: 'local', tenant: 'org-acme' } }, '?boot_entry=os-app.conf'],
    ['invalid id traversal (no URL)', { id: '../evil.conf' }, ''],
    ['non-object preset (no URL)', 'not-an-object', ''],
  ]) {
    const res = readBootOverride({
      search,
      pathname: '/',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({ bootEntryOverride: badPreset, cloudImageRef: refA }),
      }),
    });
    assert.equal(res.bootOverrideError?.kind, 'not_bootable', `R6-H17 (${label})`);
    assert.equal(res.bootOverrideError?.errno, 'EINVAL', `R6-H17 (${label})`);
  }
  const rescueSupersedesBadPreset = readBootOverride({
    search: '?boot_entry=local:os-rescue.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntryOverride: { id: 'os-app.conf', qualified_id: 'local:os-other.conf' },
        cloudImageRef: refA,
      }),
    }),
  });
  assert.equal(rescueSupersedesBadPreset.bootOverrideError, undefined);
  assert.equal(rescueSupersedesBadPreset.bootEntry, 'local:os-rescue.conf');
  assert.equal(rescueSupersedesBadPreset.bootEntryOverride, undefined);
  assert.equal(rescueSupersedesBadPreset.cloudImageRef, undefined);

  // Live client.js boot() check: preset-only + bare ?boot_entry=os-app.conf catches recreated refB!
  stage0Events.length = 0;
  bootAttempts.length = 0;
  signInCalls.length = 0;
  const livePresetOv = readBootOverride({
    search: '?boot_entry=os-app.conf',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({
        bootEntryOverride: localPreset,
        cloudImageRef: refA,
        cloudCatalogId: 'cat-a',
      }),
    }),
  });
  await bootSb.__r6Test.boot({ ...livePresetOv, testStores });
  assert.equal(stage0Events.length, 1, 'R6-H17: live boot must keep refA and reject recreated refB');
  assert.equal(stage0Events[0]?.failure?.kind, 'not_bootable');
  assert.match(stage0Events[0]?.failure?.message ?? '', /image reference conflicts/i);
  assert.equal(signInCalls.length, 0);

  // --- 7. R6-M27: Allow signed-UKI cmdline edits omitting root= while validating root= strictly ---
  assert.deepEqual(
    { valid: parseCanonicalBootRoot('quiet').valid, hasRoot: parseCanonicalBootRoot('quiet').hasRoot },
    { valid: false, hasRoot: false },
  );
  for (const ukiEdit of ['quiet', 'systemd.volatile=yes', 'quiet loglevel=3 systemd.volatile=yes']) {
    assert.equal(validateExplicitBootOverride({ cmdlineOverride: ukiEdit }), null, `R6-M27: should allow '${ukiEdit}'`);
    const urlUki = readBootOverride({
      search: `?cmdline=${encodeURIComponent(ukiEdit)}`,
      pathname: '/',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({ bootEntry: 'os-app.conf', cloudImageRef: refA }),
      }),
    });
    assert.equal(urlUki.bootOverrideError, undefined, `R6-M27 URL '${ukiEdit}'`);
    assert.equal(urlUki.cmdlineOverride, ukiEdit);
    assert.equal(urlUki.cloudImageRef, refA);
    assert.equal(isBootOverrideRootReplaced(urlUki, 'root=oci:sr:acme:default:app ro'), false);
    const storedUki = readBootOverride({
      search: '',
      pathname: '/',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({ bootEntry: 'os-app.conf', cmdlineOverride: ukiEdit }),
      }),
    });
    assert.equal(storedUki.bootOverrideError, undefined, `R6-M27 stored '${ukiEdit}'`);
    assert.equal(storedUki.cmdlineOverride, ukiEdit);
  }
  for (const badRootEdit of ['quiet root=', 'quiet root=oci:sr:BAD', 'quiet root', 'root=unknown:foo', 'root=cowfs:sr:acme:default:app rw rootflags=public_unencrypted']) {
    assert.equal(validateExplicitBootOverride({ cmdlineOverride: badRootEdit })?.errno, 'EINVAL', `R6-M27 must still reject '${badRootEdit}'`);
    assert.equal(readBootOverride({ search: `?cmdline=${encodeURIComponent(badRootEdit)}`, pathname: '/' }).bootOverrideError?.errno, 'EINVAL');
  }
  assert.equal(validateExplicitBootOverride({ cmdlineOverride: '' })?.errno, 'EINVAL');
  assert.equal(validateExplicitBootOverride({ cmdlineOverride: '   ' })?.errno, 'EINVAL');

  // --- 8. R6-M28: Reject non-string (and blank) stored cmdlineOverride / cloudImageRef ---
  for (const badVal of [123, 0, false, true, {}, [], '', '   ']) {
    const badStoredCmd = readBootOverride({
      search: '',
      pathname: '/terminal.html',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({ bootEntry: 'os-app.conf', cmdlineOverride: badVal }),
      }),
    });
    assert.equal(badStoredCmd?.bootOverrideError?.kind, 'not_bootable', `R6-M28 cmdline=${JSON.stringify(badVal)}`);
    assert.equal(badStoredCmd?.bootOverrideError?.errno, 'EINVAL', `R6-M28 cmdline=${JSON.stringify(badVal)}`);

    const badStoredImg = readBootOverride({
      search: '',
      pathname: '/terminal.html',
      sessionStorage: makeStorage({
        'os-boot-override': JSON.stringify({ bootEntry: 'os-app.conf', cloudImageRef: badVal }),
      }),
    });
    assert.equal(badStoredImg?.bootOverrideError?.kind, 'not_bootable', `R6-M28 cloudImageRef=${JSON.stringify(badVal)}`);
    assert.equal(badStoredImg?.bootOverrideError?.errno, 'EINVAL', `R6-M28 cloudImageRef=${JSON.stringify(badVal)}`);
  }
  // Non-string stored cmdlineOverride is rejected even when a valid URL ?cmdline= is also present.
  const badStoredCmdWithUrl = readBootOverride({
    search: `?cmdline=${encodeURIComponent('root=oci:sr:acme:default:app ro')}`,
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({ bootEntry: 'os-app.conf', cmdlineOverride: 42, cloudImageRef: refA }),
    }),
  });
  assert.equal(badStoredCmdWithUrl.bootOverrideError?.errno, 'EINVAL');
  // Live client.js boot() check: non-string stored cloudImageRef must NOT fall back to sr.image_ref!
  stage0Events.length = 0;
  bootAttempts.length = 0;
  signInCalls.length = 0;
  const liveBadImgOv = readBootOverride({
    search: '',
    pathname: '/',
    sessionStorage: makeStorage({
      'os-boot-override': JSON.stringify({ bootEntry: 'os-app.conf', cloudImageRef: { bad: true } }),
    }),
  });
  await bootSb.__r6Test.boot({ ...liveBadImgOv, testStores });
  assert.equal(stage0Events.length, 1, 'R6-M28: malformed cloudImageRef must pause at stage0_menu');
  assert.equal(stage0Events[0]?.failure?.errno, 'EINVAL');
  assert.equal(signInCalls.length, 0);
});

test('Settings sysroot feedback, unmount action, and Stage 0 RO scope rollback contracts', async () => {
  const settingsHtml = await readFile(new URL('../web/gui/settings/index.html', import.meta.url), 'utf8');
  const settingsJs = await readFile(new URL('../web/gui/settings/settings.js', import.meta.url), 'utf8');
  const clientJs = await readClientKernelSource(REPO_ROOT);

  // 1. Settings exposes Unmount button, tracks mounted_sysroots + feedback_seq, resets toast dedup on dismiss,
  //    warns when Volumes/Cloud FS scope is off, and uses effectiveCloudContext for Set as Boot Default.
  assert.match(settingsHtml, /data-sr-unmount/);
  assert.match(settingsJs, /lastFeedbackSeq/);
  assert.match(settingsJs, /state\.feedback_seq/);
  assert.match(settingsJs, /mounted_sysroots/);
  assert.match(settingsJs, /Volumes scope off/);
  assert.match(settingsJs, /Cloud FS scope off/);
  assert.match(settingsJs, /Session read-only/);
  assert.match(settingsJs, /t:\s*'unmount_sysroot'/);
  assert.match(
    settingsJs,
    /\[data-sr-add-boot\][\s\S]{0,160}getSelectedSysrootRecord\(effectiveCloudContext\(state\.cloud\)\)/,
  );
  assert.match(
    settingsJs,
    /which === 'error'[\s\S]{0,140}lastErrorText = ''/,
  );

  // 2. client.js uses keepalive for small /api/volumes/rpc control calls (e.g. DetachRw on pagehide),
  //    rolls back transient RO sign-in on failed stage0_inspect_cloud_esp, and clears transient Stage 0
  //    narrow scope on purely local boot fallback.
  assert.match(clientJs, /path === '\/api\/volumes\/rpc'[\s\S]{0,260}keepalive:\s*true/);
  assert.match(clientJs, /stage0TransientBootSignInSeq/);
  assert.match(
    clientJs,
    /stage0_inspect_cloud_esp\([\s\S]{0,700}await rollbackStaleEspSignIn\(\);\s*throw err;/,
  );
});

test('Mounts Host folder UI offers opt-in Local helper toggle, copyable command, and blocked-path error', async () => {
  const mountsHtml = await readFile(new URL('../web/gui/mounts/index.html', import.meta.url), 'utf8');
  const mountsJs = await readFile(new URL('../web/gui/mounts/mounts.js', import.meta.url), 'utf8');
  const compatJs = await readFile(new URL('../web/gui/compat-bridge.js', import.meta.url), 'utf8');

  assert.match(mountsHtml, /data-host-method-bar/);
  assert.match(mountsHtml, /data-host-method="picker"/);
  assert.match(mountsHtml, /data-host-method="helper"/);
  assert.match(mountsHtml, /data-copy-helper-cmd/);
  assert.match(mountsJs, /preferLocalHelper/);
  assert.match(mountsJs, /data-copy-helper-cmd/);
  assert.match(mountsJs, /const useHelper = Boolean\(state\.helper_mode\) \|\| preferLocalHelper;/);
  assert.match(compatJs, /err\?\.name === 'SecurityError'[\s\S]{0,220}Local helper/);
});

test('P1 UX: shared UTF-8 byte-aware GUI transport chunks multi-byte & escaped payloads strictly <= 4096 bytes and surfaces errors', async () => {
  const vm = await import('node:vm');
  const tooltipSrc = await readFile(new URL('../web/gui/tooltip.js', import.meta.url), 'utf8');
  const sb = {
    TextEncoder,
    setTimeout,
    clearTimeout,
  };
  sb.globalThis = sb;
  vm.runInNewContext(tooltipSrc, sb);

  const transport = sb.__osGuiTransport;
  assert.ok(transport && transport.MAX_FRAME_BYTES === 4096);

  // Build a payload whose UTF-16 `.length` is < 2600 (would fool a naive UTF-16 `.length <= 3200` check!)
  // yet whose UTF-8 byte length exceeds 4096 bytes, with CJK (3B), emoji surrogate pairs (4B), and JSON escapes.
  const utf8 = new TextEncoder();
  const payloadObj = {
    t: 'create_note',
    title: '中🚀"\\'.repeat(420),
  };
  const rawJson = JSON.stringify(payloadObj);
  assert.ok(rawJson.length < 3200, `expected UTF-16 length < 3200, got ${rawJson.length}`);
  assert.ok(utf8.encode(rawJson).byteLength > 4096, `expected UTF-8 bytes > 4096, got ${utf8.encode(rawJson).byteLength}`);

  const frames = transport.splitChunkFrames(7, rawJson);
  assert.ok(frames.length >= 2, 'multi-byte payload > 4096 UTF-8 bytes must be split into chunks');
  const parts = [];
  for (let idx = 0; idx < frames.length; idx++) {
    const frameBytes = utf8.encode(frames[idx]).byteLength;
    assert.ok(frameBytes <= 4096, `chunk ${idx} exceeded 4096 UTF-8 bytes (${frameBytes})`);
    const parsed = JSON.parse(frames[idx]);
    assert.equal(parsed.t, 'chunk');
    assert.equal(parsed.id, 7);
    assert.equal(parsed.i, idx);
    assert.equal(parsed.n, frames.length);
    // Must never split a UTF-16 surrogate pair across chunk boundaries.
    const lastCode = parsed.d.charCodeAt(parsed.d.length - 1);
    const firstCode = parsed.d.charCodeAt(0);
    assert.ok(!(lastCode >= 0xd800 && lastCode <= 0xdbff), `chunk ${idx} ends with dangling high surrogate`);
    assert.ok(!(firstCode >= 0xdc00 && firstCode <= 0xdfff), `chunk ${idx} starts with dangling low surrogate`);
    parts.push(parsed.d);
  }
  assert.equal(parts.join(''), rawJson);
  assert.deepEqual(JSON.parse(parts.join('')), payloadObj);

  // Test createJsonSender: EAGAIN retry succeeds cleanly without dropping chunks; E2BIG drops torn batch and fires onError.
  const sent = [];
  let eagainBudget = 2;
  const errors = [];
  const sender = transport.createJsonSender({
    retryDelayMs: 1,
    sendFn(frame) {
      if (eagainBudget > 0) {
        eagainBudget -= 1;
        return 'EAGAIN';
      }
      sent.push(frame);
      return null;
    },
    onError(msg, code) {
      errors.push({ msg, code });
    },
  });
  assert.equal(sender.send(payloadObj), null);
  await new Promise(r => setTimeout(r, 25));
  assert.equal(errors.length, 0);
  assert.equal(sent.length, frames.length);
  assert.equal(sender.pendingCount(), 0);
  const reassembled = sent.map(f => JSON.parse(f).d).join('');
  assert.equal(reassembled, rawJson);

  // Permanent transport error drops remaining frames of that batch, notifies onError, and keeps later batches working.
  const deliveredAfterErr = [];
  const errEvents = [];
  let failOnce = true;
  const errSender = transport.createJsonSender({
    sendFn(frame) {
      if (failOnce) {
        failOnce = false;
        return 'E2BIG';
      }
      deliveredAfterErr.push(frame);
      return null;
    },
    onError(msg, code) {
      errEvents.push({ msg, code });
    },
  });
  errSender.send(payloadObj);
  errSender.send({ t: 'ping' });
  assert.equal(errEvents.length, 1);
  assert.equal(errEvents[0].code, 'E2BIG');
  assert.deepEqual(deliveredAfterErr, [JSON.stringify({ t: 'ping' })]);

  // Verify all classic GUI apps wire __osGuiTransport and UTF-8 inbound byte accounting.
  for (const rel of [
    '../web/gui/files/files.js',
    '../web/gui/mounts/mounts.js',
    '../web/gui/settings/settings.js',
    '../web/gui/present/present.js',
    '../web/gui/sysmon/sysmon.js',
  ]) {
    const src = await readFile(new URL(rel, import.meta.url), 'utf8');
    assert.ok(src.includes('__osGuiTransport'), `${rel} must use shared __osGuiTransport`);
    assert.ok(src.includes('utf8ByteLength') || src.includes('TextEncoder'), `${rel} must account chunkBytes in UTF-8 bytes`);
  }
});

test('P1 UX: focus_app 8 apps, sysmon label, editor launcher & Escape guard, Files sizes, Settings validation, Present defaults, and boot recovery', async () => {
  const [
    appSrc,
    compatSrc,
    editorSrc,
    filesSrc,
    settingsHtml,
    settingsJs,
    settingsCss,
    presentHtml,
    presentJs,
    indexHtml,
    greeterSrc,
    shellSrc,
    cloudBindingSrc,
    styleCss,
  ] = await Promise.all([
    readFile(new URL('../web/app.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/compat-bridge.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/editor/editor.mjs', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/files/files.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/settings/index.html', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/settings/settings.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/settings/settings.css', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/present/index.html', import.meta.url), 'utf8'),
    readFile(new URL('../web/gui/present/present.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/index.html', import.meta.url), 'utf8'),
    readFile(new URL('../web/greeter.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/shell-session.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/cloud-session-binding.js', import.meta.url), 'utf8'),
    readFile(new URL('../web/style.css', import.meta.url), 'utf8'),
  ]);

  // 1. focus_app in web/app.js allows all 8 built-in apps.
  const focusIdx = appSrc.indexOf("if (req.op === 'focus_app')");
  assert.ok(focusIdx > 0, 'web/app.js must handle req.op === focus_app');
  const focusSlice = appSrc.slice(focusIdx, focusIdx + 500);
  for (const appId of ['terminal', 'files', 'mounts', 'editor', 'preview', 'settings', 'present', 'present-app', 'sysmon']) {
    assert.ok(focusSlice.includes(`'${appId}'`), `focus_app must accept ${appId}`);
  }

  // 2. compat-bridge.js: sysmon launch label, wired loading_label pill, and editor launcher with user-private path.
  assert.match(compatSrc, /sysmon:\s*'Opening System Monitor/);
  assert.ok(compatSrc.includes('desktop-loading-pill'));
  assert.ok(compatSrc.includes('withEditorLauncherItem'));
  assert.ok(compatSrc.includes('openEditor'));
  assert.ok(compatSrc.includes('~/untitled-'), 'editor launcher must use user-private ~/untitled-... path instead of shared /tmp/untitled.txt');
  assert.ok(!compatSrc.includes('/tmp/untitled.txt'), 'editor launcher must not use shared ephemeral /tmp/untitled.txt');

  // 3. Editor: bare Escape must NOT close the editor window; save has timeout; loadError must NOT send destructive reload_from_disk.
  assert.ok(!/key:\s*'Escape'[\s\S]{0,60}requestClose/.test(editorSrc), 'CodeMirror keymap must not bind bare Escape to requestClose');
  assert.ok(!/e\.key === 'Escape'[\s\S]{0,80}requestClose/.test(editorSrc), 'window keydown must not bind bare Escape to requestClose');
  assert.ok(editorSrc.includes('SAVE_TIMEOUT_MS'));
  const loadErrIdx = editorSrc.indexOf('if (state.loadError)');
  assert.ok(loadErrIdx > 0);
  const loadErrBlock = editorSrc.slice(loadErrIdx, loadErrIdx + 700);
  assert.ok(!loadErrBlock.includes('reload_from_disk'), 'loadError UI must not send destructive reload_from_disk');

  // 4. Files: human-readable byte sizes (B / KiB / MiB / GiB) without fabricating 0 B from rounded 0.0 KB labels.
  assert.ok(filesSrc.includes('formatByteSize'));
  assert.ok(filesSrc.includes("'KiB'") && filesSrc.includes("'MiB'") && filesSrc.includes("'GiB'"));
  assert.ok(filesSrc.includes('kb >= 1000'), 'sub-1000 KB rounded labels must not be converted back into false 0 B byte counts');

  // 5. Settings: non-empty inline sign-in validation, fixed /etc/fstab RO tooltip, bottom toast stack, no os-strap/CNSA 2.0 jargon.
  assert.ok(settingsHtml.includes('data-signin-inline-error'));
  assert.ok(settingsJs.includes('Enter your Cloud username.'));
  assert.ok(settingsJs.includes('Enter your Cloud password.'));
  assert.ok(!settingsHtml.includes('read-only at /etc/fstab and are applied'));
  assert.match(settingsCss, /\.toast-stack\s*\{[^}]*bottom:\s*16px/);
  assert.ok(!settingsHtml.includes('os-strap'));
  assert.ok(!settingsHtml.includes('CNSA 2.0'));

  // 6. Present: no hidden topbar hint and default Room Access is Private (with Public still selectable).
  assert.ok(!presentHtml.includes('top bar or '));
  assert.match(presentHtml, /<option value="private" selected>/);
  assert.match(presentHtml, /<option value="public">/);
  assert.match(presentJs, /fd\?\.access\?\.value \|\| 'private'/);

  // 7. Boot/greeter/shell error recovery offers Boot & Recovery Menu link via shared helper & valid theme tokens.
  assert.ok(indexHtml.includes('boot_menu=1&recovery=1'));
  assert.ok(cloudBindingSrc.includes('boot_menu=1&recovery=1'));
  assert.ok(greeterSrc.includes('renderBootErrorCard('));
  assert.ok(shellSrc.includes('renderBootErrorCard('));
  const bannerCssIdx = styleCss.indexOf('.cloud-attach-banner {');
  const bootErrCssSlice = styleCss.slice(bannerCssIdx, bannerCssIdx + 3600);
  assert.ok(!bootErrCssSlice.includes('var(--ink'), 'new banner/boot-error CSS must use real --text/--muted tokens, not undefined --ink');
  assert.ok(!bootErrCssSlice.includes('var(--surface'), 'new banner/boot-error CSS must use real --panel/--glass-bg-solid tokens, not undefined --surface');
});
