import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { Worker } from 'node:worker_threads';

import {
  CHANNEL_REPLY_JSON,
  CHANNEL_REPLY_BINARY,
  respond,
  decodeVfsWriteData,
} from '../web/wasi/exec.mjs';
import { decodeChannelReply } from '../web/wasi/process.js';
import { createOpfsStore, createDirectoryStore } from '../web/kernel/fs-store.js';
import { documentSource } from '../web/gui/document-frame.js';
import { load, loadLocalBytes, stats as loaderStats } from '../web/kernel/loader.js';
import { LOCAL_FORMAT } from '../web/kernel/transform.js';
import { KubeletAgent } from '../web/kernel/kubelet-agent.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const sha384Hex = data => createHash('sha384').update(data).digest('hex');

// --- Minimal Wasm Binary Builder ---
const uleb = n => {
  const out = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return out;
};
const sleb = n => {
  const out = [];
  let more = true;
  while (more) {
    let b = n & 0x7f;
    n >>= 7;
    if ((n === 0 && !(b & 0x40)) || (n === -1 && (b & 0x40))) more = false;
    else b |= 0x80;
    out.push(b);
  }
  return out;
};
const wstr = s => {
  const b = encoder.encode(s);
  return [...uleb(b.length), ...b];
};
const sec = (id, body) => [id, ...uleb(body.length), ...body];

function buildMinimalWasm({ runtimeImport = false, unknownImport = false } = {}) {
  // Type 0: () -> ()
  // Type 1: (i32, i32) -> i32 (for memory_grow_pre)
  const types = runtimeImport || unknownImport
    ? [2, 0x60, 0, 0, 0x60, 2, 0x7f, 0x7f, 1, 0x7f]
    : [1, 0x60, 0, 0];
  const sections = [
    ...sec(1, types),
  ];
  if (runtimeImport) {
    sections.push(...sec(2, [1, ...wstr('os_runtime'), ...wstr('memory_grow_pre'), 0x00, 0x01]));
  } else if (unknownImport) {
    sections.push(...sec(2, [1, ...wstr('evil'), ...wstr('steal'), 0x00, 0x01]));
  }
  const fnIdx = (runtimeImport || unknownImport) ? 1 : 0;
  sections.push(
    ...sec(3, [1, 0x00]),
    ...sec(5, [1, 0x00, 0x01]),
    ...sec(7, [2, ...wstr('memory'), 0x02, 0x00, ...wstr('_start'), 0x00, fnIdx]),
    ...sec(10, [1, 2, 0x00, 0x0b]),
  );
  return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...sections]);
}

// Builds a real WASI module that opens `file.bin` via `path_open`, calls `fd_write`,
// `fd_pwrite`, `fd_pread`, `fd_read`, and writes the final read payload to stdout (fd 1).
function buildWasiIoProbeWasm() {
  const i32c = v => [0x41, ...sleb(v)];
  const i64c = v => [0x42, ...sleb(v)];
  // Types:
  // 0: path_open (i32,i32,i32,i32,i32,i64,i64,i32,i32)->i32
  // 1: fd_write / fd_read (i32,i32,i32,i32)->i32
  // 2: fd_pwrite / fd_pread (i32,i32,i32,i64,i32)->i32
  // 3: fd_close (i32)->i32
  // 4: _start ()->()
  const types = [
    5,
    0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
    0x60, 5, 0x7f, 0x7f, 0x7f, 0x7e, 0x7f, 1, 0x7f,
    0x60, 1, 0x7f, 1, 0x7f,
    0x60, 0, 0,
  ];
  const imports = [
    6,
    ...wstr('wasi_snapshot_preview1'), ...wstr('path_open'), 0x00, 0x00,
    ...wstr('wasi_snapshot_preview1'), ...wstr('fd_write'), 0x00, 0x01,
    ...wstr('wasi_snapshot_preview1'), ...wstr('fd_read'), 0x00, 0x01,
    ...wstr('wasi_snapshot_preview1'), ...wstr('fd_pwrite'), 0x00, 0x02,
    ...wstr('wasi_snapshot_preview1'), ...wstr('fd_pread'), 0x00, 0x02,
    ...wstr('wasi_snapshot_preview1'), ...wstr('fd_close'), 0x00, 0x03,
  ];
  // Memory layout:
  // 0x100: "file.bin" (8 bytes)
  // 0x120: initial binary payload [0x00, 0xff, 0x41, 0x80, 0xfe, 0x5a] (6 bytes)
  // 0x140: patch payload [0x77, 0x88] (2 bytes)
  // 0x200: fd out (4 bytes)
  // 0x210: nwritten/nread out (4 bytes)
  // 0x220: iovec (8 bytes)
  // 0x300: pread buffer (16 bytes)
  // 0x320: read buffer (16 bytes)
  const payload = new Uint8Array([0x00, 0xff, 0x41, 0x80, 0xfe, 0x5a]);
  const patch = new Uint8Array([0x77, 0x88]);
  const pathBytes = encoder.encode('file.bin');
  const setIovec = (ptr, len) => [
    ...i32c(0x220), ...i32c(ptr), 0x36, 0x02, 0x00,
    ...i32c(0x224), ...i32c(len), 0x36, 0x02, 0x00,
  ];
  const loadFd = [...i32c(0x200), 0x28, 0x02, 0x00];
  const body = [
    0x00, // 0 locals
    // path_open(3, 0, 0x100, 8, 1, -1, -1, 0, 0x200)
    ...i32c(3), ...i32c(0), ...i32c(0x100), ...i32c(pathBytes.length),
    ...i32c(1), ...i64c(-1), ...i64c(-1), ...i32c(0), ...i32c(0x200),
    0x10, 0x00, 0x1a,
    // fd_write(fd, 0x220, 1, 0x210) with 6-byte binary payload
    ...setIovec(0x120, payload.length),
    ...loadFd, ...i32c(0x220), ...i32c(1), ...i32c(0x210),
    0x10, 0x01, 0x1a,
    // fd_pwrite(fd, 0x220, 1, 2n, 0x210) with 2-byte patch at offset 2
    ...setIovec(0x140, patch.length),
    ...loadFd, ...i32c(0x220), ...i32c(1), ...i64c(2), ...i32c(0x210),
    0x10, 0x03, 0x1a,
    // fd_pread(fd, 0x220, 1, 0n, 0x210) -> 6 bytes at 0x300
    ...setIovec(0x300, 6),
    ...loadFd, ...i32c(0x220), ...i32c(1), ...i64c(0), ...i32c(0x210),
    0x10, 0x04, 0x1a,
    // fd_read(fd, 0x220, 1, 0x210) -> 6 bytes at 0x320
    ...setIovec(0x320, 6),
    ...loadFd, ...i32c(0x220), ...i32c(1), ...i32c(0x210),
    0x10, 0x02, 0x1a,
    // fd_close(fd)
    ...loadFd, 0x10, 0x05, 0x1a,
    // fd_write(1, 0x220, 1, 0x210) emitting pread(6) + read(6) = 12 bytes
    ...setIovec(0x300, 6),
    ...i32c(1), ...i32c(0x220), ...i32c(1), ...i32c(0x210),
    0x10, 0x01, 0x1a,
    ...setIovec(0x320, 6),
    ...i32c(1), ...i32c(0x220), ...i32c(1), ...i32c(0x210),
    0x10, 0x01, 0x1a,
    0x0b,
  ];
  const dataSec = [
    3,
    0x00, ...i32c(0x100), 0x0b, ...uleb(pathBytes.length), ...pathBytes,
    0x00, ...i32c(0x120), 0x0b, ...uleb(payload.length), ...payload,
    0x00, ...i32c(0x140), 0x0b, ...uleb(patch.length), ...patch,
  ];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, types),
    ...sec(2, imports),
    ...sec(3, [1, 0x04]),
    ...sec(5, [1, 0x00, 0x01]),
    ...sec(7, [2, ...wstr('memory'), 0x02, 0x00, ...wstr('_start'), 0x00, 0x06]),
    ...sec(10, [1, ...uleb(body.length), ...body]),
    ...sec(11, dataSec),
  ]);
}

// --- In-memory Fake IndexedDB & Web Locks for W10 / W12 tests ---
function createFakeIndexedDB() {
  const databases = new Map();
  const asyncFire = fn => queueMicrotask(fn);

  class FakeRequest {
    constructor() {
      this.result = undefined;
      this.error = null;
      this.onsuccess = null;
      this.onerror = null;
      this.onupgradeneeded = null;
      this.onblocked = null;
    }
    _succeed(val) {
      this.result = val;
      this.onsuccess?.({ target: this });
    }
    _fail(err) {
      this.error = err;
      this.onerror?.({ target: this });
    }
  }

  class FakeStore {
    constructor(def, data, tx) {
      this._def = def;
      this._data = data;
      this._tx = tx;
    }
    _req(fn) {
      const req = new FakeRequest();
      this._tx._pending++;
      asyncFire(() => {
        try {
          const val = fn();
          req._succeed(val);
        } catch (err) {
          req._fail(err);
          this._tx._error(err);
        } finally {
          this._tx._pending--;
          this._tx._maybeComplete();
        }
      });
      return req;
    }
    get(key) { return this._req(() => this._data.get(key)); }
    getAll() { return this._req(() => [...this._data.values()]); }
    put(val, key) {
      const k = this._def.keyPath ? val[this._def.keyPath] : key;
      return this._req(() => { this._data.set(k, val); return k; });
    }
    delete(key) { return this._req(() => { this._data.delete(key); }); }
    clear() { return this._req(() => { this._data.clear(); }); }
    createIndex(name, keyPath) {
      this._def.indexes.set(name, keyPath);
      return { name, keyPath };
    }
    index(name) {
      const keyPath = this._def.indexes.get(name);
      return {
        get: key => this._req(() => {
          for (const row of this._data.values()) {
            if (row && row[keyPath] === key) return row;
          }
          return undefined;
        }),
      };
    }
  }

  class FakeTransaction {
    constructor(db, storeNames, mode, options) {
      this._db = db;
      this.mode = mode;
      this.durability = options?.durability ?? 'default';
      this.error = null;
      this.oncomplete = null;
      this.onerror = null;
      this.onabort = null;
      this._pending = 0;
      this._aborted = false;
      this._done = false;
      this._stores = new Map();
      const list = Array.isArray(storeNames) ? storeNames : [storeNames];
      for (const name of list) {
        this._stores.set(name, new FakeStore(db._defs.get(name), db._stores.get(name), this));
      }
      asyncFire(() => this._maybeComplete());
    }
    objectStore(name) { return this._stores.get(name); }
    abort() {
      if (this._done) return;
      this._aborted = true;
      this._done = true;
      asyncFire(() => this.onabort?.({ target: this }));
    }
    _error(err) {
      if (this._done) return;
      this.error = err;
      this._done = true;
      asyncFire(() => this.onerror?.({ target: this }));
    }
    _maybeComplete() {
      if (this._done || this._aborted || this._pending > 0) return;
      this._done = true;
      asyncFire(() => this.oncomplete?.({ target: this }));
    }
  }

  class FakeDatabase {
    constructor(name) {
      this.name = name;
      this._defs = new Map();
      this._stores = new Map();
      this.objectStoreNames = { contains: n => this._stores.has(n) };
    }
    createObjectStore(name, opts = {}) {
      const def = { keyPath: opts.keyPath ?? null, indexes: new Map() };
      const data = new Map();
      this._defs.set(name, def);
      this._stores.set(name, data);
      return new FakeStore(def, data, { _pending: 0, _error() {}, _maybeComplete() {} });
    }
    transaction(stores, mode = 'readonly', options = {}) {
      return new FakeTransaction(this, stores, mode, options);
    }
    close() {}
  }

  return {
    _databases: databases,
    open(name) {
      const req = new FakeRequest();
      asyncFire(() => {
        let db = databases.get(name);
        const isNew = !db;
        if (!db) {
          db = new FakeDatabase(name);
          databases.set(name, db);
        }
        req.result = db;
        if (isNew) req.onupgradeneeded?.({ target: req });
        req._succeed(db);
      });
      return req;
    },
  };
}

function createFakeLocks() {
  return {
    async request(name, opts, cb) {
      const fn = typeof opts === 'function' ? opts : cb;
      return await fn({ name });
    },
    async query() {
      return { held: [], pending: [] };
    },
  };
}

// --- Lightweight Mock DOM for W11 GUI Script Tests ---
function createMockDom({ onLayoutRead, onLayoutWrite } = {}) {
  class MockClassList {
    constructor(el) { this._el = el; this._set = new Set(); }
    _syncFrom(str) {
      this._set = new Set(String(str || '').split(/\s+/).filter(Boolean));
    }
    _syncTo() { this._el._className = [...this._set].join(' '); }
    add(...names) { for (const n of names) if (n) this._set.add(n); this._syncTo(); }
    remove(...names) { for (const n of names) this._set.delete(n); this._syncTo(); }
    toggle(name, force) {
      const on = force === undefined ? !this._set.has(name) : Boolean(force);
      if (on) this._set.add(name); else this._set.delete(name);
      this._syncTo();
      return on;
    }
    contains(name) { return this._set.has(name); }
  }

  class MockTextNode {
    constructor(text) {
      this.nodeType = 3;
      this.nodeValue = String(text ?? '');
      this.parentNode = null;
    }
    get textContent() { return this.nodeValue; }
    set textContent(v) { this.nodeValue = String(v ?? ''); }
    cloneNode() { return new MockTextNode(this.nodeValue); }
    remove() {
      if (!this.parentNode) return;
      const idx = this.parentNode.childNodes.indexOf(this);
      if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
      this.parentNode = null;
    }
  }

  class MockFragment {
    constructor() {
      this.nodeType = 11;
      this.childNodes = [];
    }
    appendChild(child) {
      if (child.nodeType === 11) {
        const items = [...child.childNodes];
        child.childNodes.length = 0;
        for (const it of items) this.appendChild(it);
        return child;
      }
      if (child.parentNode) child.remove();
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(typeof n === 'string' ? new MockTextNode(n) : n);
    }
    get children() { return this.childNodes.filter(c => c.nodeType === 1); }
  }

  function matchesSelector(el, sel) {
    if (el.nodeType !== 1) return false;
    const s = sel.trim();
    if (s.startsWith('#')) return el.id === s.slice(1);
    if (s.startsWith('.')) return el.classList.contains(s.slice(1));
    const attrEq = /^\[([^=\]]+)="([^"]*)"\]$/.exec(s);
    if (attrEq) return el.getAttribute(attrEq[1]) === attrEq[2];
    const attrHas = /^\[([^\]]+)\]$/.exec(s);
    if (attrHas) return el.hasAttribute(attrHas[1]);
    const tagAttr = /^([a-z0-9-]+)\[([^=\]]+)="([^"]*)"\]$/i.exec(s);
    if (tagAttr) return el.tagName === tagAttr[1].toUpperCase() && el.getAttribute(tagAttr[2]) === tagAttr[3];
    const tagCls = /^([a-z0-9-]+)\.([a-z0-9_-]+)$/i.exec(s);
    if (tagCls) return el.tagName === tagCls[1].toUpperCase() && el.classList.contains(tagCls[2]);
    return el.tagName === s.toUpperCase();
  }

  class MockElement {
    constructor(tagName) {
      this.nodeType = 1;
      this.tagName = String(tagName).toUpperCase();
      this.parentNode = null;
      this.childNodes = [];
      this.attributes = new Map();
      this._listeners = new Map();
      this._className = '';
      this.classList = new MockClassList(this);
      this._styleProps = new Map();
      this.hidden = false;
      this.disabled = false;
      this.readOnly = false;
      this.value = '';
      this.checked = false;
      this.tabIndex = 0;
      this.type = '';
      this.name = '';
      this.scrollTop = 0;
      this.scrollLeft = 0;
      this.clientHeight = 400;
      this._scrollWidth = 100;
      this._clientWidth = 100;
      this._scrollHeight = 400;
      this._replaceChildrenCount = 0;
      this.options = [];
      this.elements = {};
      const self = this;
      this.style = {
        width: '',
        cssText: '',
        setProperty(prop, val) {
          onLayoutWrite?.(self, `style.setProperty:${prop}`);
          self._styleProps.set(prop, String(val));
        },
        removeProperty(prop) {
          onLayoutWrite?.(self, `style.removeProperty:${prop}`);
          self._styleProps.delete(prop);
        },
        getPropertyValue(prop) { return self._styleProps.get(prop) ?? ''; },
      };
      this.dataset = new Proxy({}, {
        get(_t, prop) {
          if (typeof prop !== 'string') return undefined;
          const attr = 'data-' + prop.replace(/[A-Z]/g, m => '-' + m.toLowerCase());
          return self.attributes.has(attr) ? self.attributes.get(attr) : undefined;
        },
        set(_t, prop, val) {
          if (typeof prop === 'string') {
            if (prop === 'overflow') onLayoutWrite?.(self, 'dataset.overflow');
            const attr = 'data-' + prop.replace(/[A-Z]/g, m => '-' + m.toLowerCase());
            self.attributes.set(attr, String(val));
          }
          return true;
        },
        deleteProperty(_t, prop) {
          if (typeof prop === 'string') {
            if (prop === 'overflow') onLayoutWrite?.(self, 'delete:dataset.overflow');
            const attr = 'data-' + prop.replace(/[A-Z]/g, m => '-' + m.toLowerCase());
            self.attributes.delete(attr);
          }
          return true;
        },
        has(_t, prop) {
          if (typeof prop !== 'string') return false;
          const attr = 'data-' + prop.replace(/[A-Z]/g, m => '-' + m.toLowerCase());
          return self.attributes.has(attr);
        },
      });
    }
    get id() { return this.attributes.get('id') || ''; }
    set id(v) { this.attributes.set('id', String(v)); }
    get className() { return this._className; }
    set className(v) { this._className = String(v ?? ''); this.classList._syncFrom(this._className); }
    get scrollWidth() { onLayoutRead?.(this, 'scrollWidth'); return this._scrollWidth; }
    set scrollWidth(v) { this._scrollWidth = v; }
    get clientWidth() { onLayoutRead?.(this, 'clientWidth'); return this._clientWidth; }
    set clientWidth(v) { this._clientWidth = v; }
    get scrollHeight() { onLayoutRead?.(this, 'scrollHeight'); return this._scrollHeight; }
    set scrollHeight(v) { this._scrollHeight = v; }
    get children() { return this.childNodes.filter(c => c.nodeType === 1); }
    get firstChild() { return this.childNodes[0] ?? null; }
    get firstElementChild() { return this.children[0] ?? null; }
    get lastElementChild() { const ch = this.children; return ch[ch.length - 1] ?? null; }
    get length() { return this.options.length; }
    get textContent() {
      return this.childNodes.map(c => c.textContent).join('');
    }
    set textContent(v) {
      for (const c of this.childNodes) c.parentNode = null;
      this.childNodes = [];
      const s = String(v ?? '');
      if (s.length > 0) {
        const tn = new MockTextNode(s);
        tn.parentNode = this;
        this.childNodes.push(tn);
      }
    }
    setAttribute(k, v) {
      this.attributes.set(k, String(v));
      if (k === 'class') this.className = String(v);
    }
    getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }
    hasAttribute(k) { return this.attributes.has(k); }
    removeAttribute(k) { this.attributes.delete(k); }
    appendChild(child) {
      if (child.nodeType === 11) {
        const items = [...child.childNodes];
        child.childNodes.length = 0;
        for (const it of items) this.appendChild(it);
        return child;
      }
      if (child.parentNode) child.remove();
      child.parentNode = this;
      this.childNodes.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(typeof n === 'string' ? new MockTextNode(n) : n);
    }
    replaceChild(next, prev) {
      const idx = this.childNodes.indexOf(prev);
      if (idx < 0) throw new Error('replaceChild target not found');
      prev.parentNode = null;
      next.parentNode = this;
      this.childNodes[idx] = next;
      return prev;
    }
    replaceChildren(...nodes) {
      this._replaceChildrenCount++;
      for (const c of this.childNodes) c.parentNode = null;
      this.childNodes = [];
      this.options = [];
      for (const n of nodes) this.appendChild(typeof n === 'string' ? new MockTextNode(n) : n);
    }
    add(opt) {
      this.options.push(opt);
      if (this.options.length === 1 && !this.value) this.value = opt.value;
    }
    reset() {}
    reportValidity() { return true; }
    insertRow() {
      const tr = new MockElement('tr');
      this.appendChild(tr);
      return tr;
    }
    insertCell() {
      const td = new MockElement('td');
      this.appendChild(td);
      return td;
    }
    remove() {
      if (!this.parentNode) return;
      const idx = this.parentNode.childNodes.indexOf(this);
      if (idx >= 0) this.parentNode.childNodes.splice(idx, 1);
      this.parentNode = null;
    }
    cloneNode(deep = false) {
      const copy = new MockElement(this.tagName);
      for (const [k, v] of this.attributes) copy.attributes.set(k, v);
      copy.className = this._className;
      if (deep) {
        for (const c of this.childNodes) copy.appendChild(c.cloneNode(true));
      }
      return copy;
    }
    contains(node) {
      let cur = node;
      while (cur) {
        if (cur === this) return true;
        cur = cur.parentNode;
      }
      return false;
    }
    closest(sel) {
      let cur = this;
      while (cur && cur.nodeType === 1) {
        if (matchesSelector(cur, sel)) return cur;
        cur = cur.parentNode;
      }
      return null;
    }
    querySelectorAll(sel) {
      const out = [];
      const walk = node => {
        for (const ch of node.childNodes) {
          if (ch.nodeType === 1) {
            if (matchesSelector(ch, sel)) out.push(ch);
            walk(ch);
          }
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel) { return this.querySelectorAll(sel)[0] ?? null; }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }
    dispatchEvent(ev) {
      ev.target ??= this;
      let cur = this;
      let stopped = false;
      ev.stopPropagation ??= () => { stopped = true; };
      ev.preventDefault ??= () => {};
      while (cur) {
        const list = cur._listeners?.get(ev.type) ?? [];
        for (const fn of [...list]) fn(ev);
        if (stopped || ev.bubbles === false) break;
        cur = cur.parentNode;
      }
    }
    click() { this.dispatchEvent({ type: 'click', bubbles: true }); }
    focus() {}
    select() {}
    getBoundingClientRect() { return { width: 800, height: 480, left: 0, top: 0, right: 800, bottom: 480 }; }
  }

  const root = new MockElement('html');
  const body = new MockElement('body');
  root.appendChild(body);
  const docListeners = new Map();
  const document = {
    documentElement: root,
    body,
    activeElement: null,
    createElement: tag => new MockElement(tag),
    createElementNS: (_ns, tag) => new MockElement(tag),
    createDocumentFragment: () => new MockFragment(),
    createTextNode: text => new MockTextNode(text),
    getElementById: id => root.querySelector(`#${id}`),
    querySelector: sel => root.querySelector(sel),
    querySelectorAll: sel => root.querySelectorAll(sel),
    hasFocus: () => false,
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
  };
  return { document, body, MockElement };
}

// ============================================================================
// W6 Tests: SAB Binary Reply Fast-Path + Fallback + Zero-Base64 Direct Writes
// ============================================================================

test('W6: respond() & decodeChannelReply() round-trip binary SAB replies, JSON errors, oversized E2BIG fallback, and write decoding', () => {
  const sab = new SharedArrayBuffer(8 + 64);
  const response = { state: new Int32Array(sab, 0, 2), data: new Uint8Array(sab, 8) };

  // 1. Raw binary reply with arbitrary non-UTF8 bytes (tag 2, zero Base64/JSON)
  const raw = new Uint8Array([0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x42]);
  respond(sab, raw);
  assert.equal(Atomics.load(response.state, 0), CHANNEL_REPLY_BINARY);
  assert.equal(Atomics.load(response.state, 1), raw.byteLength);
  const decoded = decodeChannelReply(response);
  assert.ok(decoded instanceof Uint8Array);
  assert.deepEqual(decoded, raw);

  // 2. Empty binary reply (0-byte EOF)
  respond(sab, new Uint8Array(0));
  assert.equal(Atomics.load(response.state, 0), CHANNEL_REPLY_BINARY);
  assert.equal(Atomics.load(response.state, 1), 0);
  const empty = decodeChannelReply(response);
  assert.ok(empty instanceof Uint8Array);
  assert.equal(empty.byteLength, 0);

  // 3. Error reply falls back cleanly to JSON (tag 1)
  respond(sab, { errno: 'ENOENT' });
  assert.equal(Atomics.load(response.state, 0), CHANNEL_REPLY_JSON);
  assert.deepEqual(decodeChannelReply(response), { errno: 'ENOENT' });

  // 4. Oversized binary reply falls back cleanly to JSON E2BIG (tag 1)
  respond(sab, new Uint8Array(65));
  assert.equal(Atomics.load(response.state, 0), CHANNEL_REPLY_JSON);
  assert.deepEqual(decodeChannelReply(response), { errno: 'E2BIG' });

  // 5. decodeVfsWriteData handles Uint8Array, subarray, ArrayBuffer, and legacy Base64 string
  assert.deepEqual(decodeVfsWriteData(raw), raw);
  assert.deepEqual(decodeVfsWriteData(raw.subarray(2, 5)), raw.subarray(2, 5));
  assert.deepEqual(decodeVfsWriteData(raw.buffer.slice(0)), raw);
  assert.deepEqual(decodeVfsWriteData(Buffer.from(raw).toString('base64')), raw);
});

test('W6: process.js Worker performs zero-Base64 binary SAB kfd_write/pwrite/read/pread and supports legacy JSON fallback', async () => {
  const module = await WebAssembly.compile(buildWasiIoProbeWasm());
  const processUrl = new URL('../web/wasi/process.js', import.meta.url).href;
  const workerCode = `
    import { parentPort, workerData } from 'node:worker_threads';
    const pending = [];
    let handler = null;
    Object.defineProperty(globalThis, 'onmessage', {
      configurable: true,
      get() { return handler; },
      set(fn) {
        handler = fn;
        while (pending.length && handler) handler(pending.shift());
      },
    });
    globalThis.postMessage = (msg, transfer) => parentPort.postMessage(msg, transfer);
    parentPort.on('message', data => {
      const ev = { data };
      if (handler) handler(ev);
      else pending.push(ev);
    });
    await import(workerData.processUrl);
  `;

  async function runProbe({ vfsBinary }) {
    const channelBuf = new SharedArrayBuffer(8 + 65536);
    const worker = new Worker(workerCode, { eval: true, workerData: { processUrl } });
    const file = new Uint8Array(64);
    let fileSize = 0;
    let filePos = 0;
    const observedOps = [];
    const stdoutChunks = [];

    try {
      const exitMsg = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('W6 worker timed out')), 5000);
        const done = fn => v => { clearTimeout(timer); fn(v); };
        worker.on('error', done(reject));
        worker.on('exit', c => done(reject)(new Error(`worker exited early: ${c}`)));
        worker.on('message', msg => {
          if (msg?.out && msg.fd === 1) {
            stdoutChunks.push(new Uint8Array(msg.out));
          } else if (msg?.host?.type === 'vfs') {
            const { op, ...vargs } = msg.host.args;
            observedOps.push({ op, binary: vargs.binary, dataType: vargs.data instanceof Uint8Array ? 'u8' : typeof vargs.data });
            if (op === 'openat') {
              respond(channelBuf, { kfd: 42, isDir: false, read: true, writable: true });
            } else if (op === 'write') {
              const bytes = decodeVfsWriteData(vargs.data);
              file.set(bytes, filePos);
              filePos += bytes.length;
              fileSize = Math.max(fileSize, filePos);
              respond(channelBuf, { written: bytes.length });
            } else if (op === 'pwrite') {
              const bytes = decodeVfsWriteData(vargs.data);
              const off = Number(vargs.offset);
              file.set(bytes, off);
              fileSize = Math.max(fileSize, off + bytes.length);
              respond(channelBuf, { written: bytes.length });
            } else if (op === 'pread') {
              const off = Number(vargs.offset);
              const slice = file.slice(off, Math.min(fileSize, off + vargs.len));
              if (vargs.binary) respond(channelBuf, slice);
              else respond(channelBuf, { data: Buffer.from(slice).toString('base64') });
            } else if (op === 'read') {
              const slice = file.slice(0, Math.min(fileSize, vargs.len));
              if (vargs.binary) respond(channelBuf, slice);
              else respond(channelBuf, { data: Buffer.from(slice).toString('base64') });
            } else if (op === 'close') {
              respond(channelBuf, {});
            } else {
              respond(channelBuf, {});
            }
          } else if (msg?.exit !== undefined) {
            done(resolve)(msg);
          }
        });
        worker.postMessage({
          module,
          argv: ['w6-probe'],
          env: [],
          cwd: '/',
          stdin: { data: new Uint8Array(0) },
          pid: 100,
          ppid: 1,
          umask: 0o022,
          sudo: false,
          channel: channelBuf,
          vfsBinary,
        });
      });
      assert.equal(exitMsg.exit, 0);
      const out = new Uint8Array(stdoutChunks.reduce((n, c) => n + c.length, 0));
      let at = 0;
      for (const c of stdoutChunks) { out.set(c, at); at += c.length; }
      return { out, observedOps };
    } finally {
      await worker.terminate();
    }
  }

  // Expected file after write [0x00,0xff,0x41,0x80,0xfe,0x5a] + pwrite [0x77,0x88] @ 2:
  const expectedFile = [0x00, 0xff, 0x77, 0x88, 0xfe, 0x5a];
  const expectedOut = new Uint8Array([...expectedFile, ...expectedFile]);

  // Fast binary path
  const fast = await runProbe({ vfsBinary: true });
  assert.deepEqual(fast.out, expectedOut);
  assert.equal(fast.observedOps.find(o => o.op === 'write').dataType, 'u8');
  assert.equal(fast.observedOps.find(o => o.op === 'pwrite').dataType, 'u8');
  assert.equal(fast.observedOps.find(o => o.op === 'pread').binary, true);
  assert.equal(fast.observedOps.find(o => o.op === 'read').binary, true);

  // Legacy JSON/Base64 fallback path
  const legacy = await runProbe({ vfsBinary: false });
  assert.deepEqual(legacy.out, expectedOut);
  assert.equal(legacy.observedOps.find(o => o.op === 'write').dataType, 'string');
  assert.equal(legacy.observedOps.find(o => o.op === 'pwrite').dataType, 'string');
  assert.equal(legacy.observedOps.find(o => o.op === 'pread').binary, undefined);
});

// ============================================================================
// W10 Tests: OPFS createSyncAccessHandle Write/Truncate + Fallback + listDir
// ============================================================================

function createMockFsHandles({
  supportSync = true,
  syncOpenError = null,
  syncWriteError = null,
  asyncDelayMs = 0,
  onInspectStart = null,
  onInspectEnd = null,
  escapedName = null,
} = {}) {
  const metrics = {
    syncOpens: 0,
    syncWrites: 0,
    syncTruncates: 0,
    syncCloses: 0,
    writableOpens: 0,
  };

  function makeFileHandle(name, initialBytes = new Uint8Array(0)) {
    let bytes = new Uint8Array(initialBytes);
    let mtime = 1000;
    const fh = {
      kind: 'file',
      name,
      async isSameEntry(other) { return other === fh; },
      async getFile() {
        onInspectStart?.(name);
        try {
          if (asyncDelayMs > 0) await new Promise(r => setTimeout(r, asyncDelayMs));
          const snap = bytes.slice();
          return {
            size: snap.byteLength,
            lastModified: mtime,
            slice: (start = 0, end = snap.byteLength) => ({
              arrayBuffer: async () => snap.slice(start, end).buffer,
            }),
            arrayBuffer: async () => snap.buffer,
          };
        } finally {
          onInspectEnd?.(name);
        }
      },
      async createWritable({ keepExistingData = false } = {}) {
        metrics.writableOpens++;
        let draft = keepExistingData ? bytes.slice() : new Uint8Array(0);
        return {
          async write(chunk) {
            const data = chunk?.data ?? chunk;
            const pos = chunk?.position ?? 0;
            const u8 = data instanceof Uint8Array ? data : new Uint8Array(data);
            const end = pos + u8.byteLength;
            if (end > draft.byteLength) {
              const next = new Uint8Array(end);
              next.set(draft);
              draft = next;
            }
            draft.set(u8, pos);
          },
          async truncate(size) {
            const next = new Uint8Array(size);
            next.set(draft.subarray(0, Math.min(draft.byteLength, size)));
            draft = next;
          },
          async close() {
            bytes = draft;
            mtime += 10;
          },
          async abort() {},
        };
      },
      _getBytes: () => bytes.slice(),
    };
    if (supportSync) {
      fh.createSyncAccessHandle = async () => {
        if (syncOpenError) throw syncOpenError;
        metrics.syncOpens++;
        let closed = false;
        return {
          getSize() { return bytes.byteLength; },
          write(buf, { at = 0 } = {}) {
            if (closed) throw new Error('closed');
            if (syncWriteError) throw syncWriteError;
            metrics.syncWrites++;
            const u8 = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
            const end = at + u8.byteLength;
            if (end > bytes.byteLength) {
              const next = new Uint8Array(end);
              next.set(bytes);
              bytes = next;
            }
            bytes.set(u8, at);
            mtime += 10;
            return u8.byteLength;
          },
          truncate(size) {
            if (closed) throw new Error('closed');
            metrics.syncTruncates++;
            const next = new Uint8Array(size);
            next.set(bytes.subarray(0, Math.min(bytes.byteLength, size)));
            bytes = next;
            mtime += 10;
          },
          flush() {},
          close() {
            if (!closed) {
              closed = true;
              metrics.syncCloses++;
            }
          },
        };
      };
    }
    return fh;
  }

  function makeDirHandle(name) {
    const children = new Map();
    const dh = {
      kind: 'directory',
      name,
      _children: children,
      async isSameEntry(other) { return other === dh; },
      async queryPermission() { return 'granted'; },
      async resolve(target) {
        if (target === dh) return [];
        if (escapedName && target?.name === escapedName) return null;
        for (const [k, v] of children) {
          if (v === target) return [k];
          if (v.kind === 'directory') {
            const sub = await v.resolve(target);
            if (sub !== null) return [k, ...sub];
          }
        }
        return null;
      },
      async *entries() {
        for (const pair of children.entries()) yield pair;
      },
      async getDirectoryHandle(child, opts) {
        const cur = children.get(child);
        if (cur) {
          if (cur.kind !== 'directory') throw Object.assign(new Error('type'), { name: 'TypeMismatchError' });
          return cur;
        }
        if (opts?.create) {
          const d = makeDirHandle(child);
          children.set(child, d);
          return d;
        }
        throw Object.assign(new Error('not found'), { name: 'NotFoundError' });
      },
      async getFileHandle(child, opts) {
        const cur = children.get(child);
        if (cur) {
          if (cur.kind !== 'file') throw Object.assign(new Error('type'), { name: 'TypeMismatchError' });
          return cur;
        }
        if (opts?.create) {
          const f = makeFileHandle(child);
          children.set(child, f);
          return f;
        }
        throw Object.assign(new Error('not found'), { name: 'NotFoundError' });
      },
      async removeEntry(child) {
        children.delete(child);
      },
      _addFile(child, init) {
        const f = makeFileHandle(child, init);
        children.set(child, f);
        return f;
      },
      _addDir(child) {
        const d = makeDirHandle(child);
        children.set(child, d);
        return d;
      },
    };
    return dh;
  }

  return { metrics, makeDirHandle };
}

test('W10: fs-store uses createSyncAccessHandle for OPFS writes/truncates, closes in finally, and falls back cleanly', async t => {
  const prevNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const setNavigator = nav => Object.defineProperty(globalThis, 'navigator', { value: nav, configurable: true });
  t.after(() => {
    if (prevNav) Object.defineProperty(globalThis, 'navigator', prevNav);
    else delete globalThis.navigator;
  });

  // 1. OPFS fast-path: write, patch, append, truncate shrink/extend -> zero createWritable calls!
  {
    const { metrics, makeDirHandle } = createMockFsHandles({ supportSync: true });
    const opfsRoot = makeDirHandle('');
    const wsDir = opfsRoot._addDir('os-workspace');
    const fh = wsDir._addFile('data.bin', new Uint8Array(0));
    setNavigator({ storage: { getDirectory: async () => opfsRoot } });
    const store = await createOpfsStore(null, {
      writable: true,
      indexedDB: createFakeIndexedDB(),
      locks: createFakeLocks(),
    });
    try {
      const w1 = await store.writeFile('path', 'data.bin', 0, encoder.encode('hello world'), false);
      assert.equal(w1.offset, 0);
      assert.equal(w1.size, 11);
      const w2 = await store.writeFile('path', 'data.bin', 6, encoder.encode('OPFS!'), false);
      assert.equal(w2.offset, 6);
      assert.equal(decoder.decode(fh._getBytes()), 'hello OPFS!');
      const w3 = await store.writeFile('path', 'data.bin', 0, encoder.encode('++'), true);
      assert.equal(w3.offset, 11);
      assert.equal(w3.size, 13);
      assert.equal(decoder.decode(fh._getBytes()), 'hello OPFS!++');

      const t1 = await store.setFileLen('path', 'data.bin', 5);
      assert.equal(t1.size, 5);
      assert.equal(decoder.decode(fh._getBytes()), 'hello');
      const t2 = await store.setFileLen('path', 'data.bin', 8);
      assert.equal(t2.size, 8);
      assert.deepEqual(Array.from(fh._getBytes()), [104, 101, 108, 108, 111, 0, 0, 0]);

      assert.equal(metrics.writableOpens, 0);
      assert.equal(metrics.syncWrites, 3);
      assert.equal(metrics.syncTruncates, 2);
      assert.equal(metrics.syncOpens, metrics.syncCloses);
    } finally {
      store.close();
    }
  }

  // 2. Error during sh.write still closes handle in finally and maps QuotaExceededError -> EDQUOT
  {
    const { metrics, makeDirHandle } = createMockFsHandles({
      supportSync: true,
      syncWriteError: Object.assign(new Error('quota'), { name: 'QuotaExceededError' }),
    });
    const opfsRoot = makeDirHandle('');
    opfsRoot._addDir('os-workspace')._addFile('full.bin', new Uint8Array(0));
    setNavigator({ storage: { getDirectory: async () => opfsRoot } });
    const store = await createOpfsStore(null, {
      writable: true,
      indexedDB: createFakeIndexedDB(),
      locks: createFakeLocks(),
    });
    try {
      await assert.rejects(
        store.writeFile('path', 'full.bin', 0, encoder.encode('x'), false),
        { errno: 'EDQUOT' },
      );
      assert.equal(metrics.syncOpens, 1);
      assert.equal(metrics.syncCloses, 1);
      assert.equal(metrics.writableOpens, 0);
    } finally {
      store.close();
    }
  }

  // 3. NoModificationAllowedError from createSyncAccessHandle falls back to createWritable
  {
    const { metrics, makeDirHandle } = createMockFsHandles({
      supportSync: true,
      syncOpenError: Object.assign(new Error('locked'), { name: 'NoModificationAllowedError' }),
    });
    const opfsRoot = makeDirHandle('');
    const fh = opfsRoot._addDir('os-workspace')._addFile('busy.bin', encoder.encode('abc'));
    setNavigator({ storage: { getDirectory: async () => opfsRoot } });
    const store = await createOpfsStore(null, {
      writable: true,
      indexedDB: createFakeIndexedDB(),
      locks: createFakeLocks(),
    });
    try {
      await store.writeFile('path', 'busy.bin', 3, encoder.encode('def'), false);
      assert.equal(decoder.decode(fh._getBytes()), 'abcdef');
      await store.setFileLen('path', 'busy.bin', 4);
      assert.equal(decoder.decode(fh._getBytes()), 'abcd');
      assert.equal(metrics.writableOpens, 2);
      assert.equal(metrics.syncOpens, 0);
    } finally {
      store.close();
    }
  }

  // 4. Non-OPFS createDirectoryStore NEVER calls createSyncAccessHandle even if present
  {
    const { metrics, makeDirHandle } = createMockFsHandles({ supportSync: true });
    const hostDir = makeDirHandle('host');
    const fh = hostDir._addFile('note.txt', encoder.encode('old'));
    setNavigator({});
    const store = await createDirectoryStore(hostDir, {
      writable: true,
      indexedDB: createFakeIndexedDB(),
      locks: createFakeLocks(),
      allowNonCloneableHandlesForTest: true,
    });
    try {
      await store.writeFile('path', 'note.txt', 0, encoder.encode('new'), false);
      assert.equal(decoder.decode(fh._getBytes()), 'new');
      await store.setFileLen('path', 'note.txt', 2);
      assert.equal(decoder.decode(fh._getBytes()), 'ne');
      assert.equal(metrics.syncOpens, 0);
      assert.equal(metrics.writableOpens, 2);
    } finally {
      store.close();
    }
  }
});

test('W10: fs-store listDir runs entry inspection with bounded concurrency (<=16), deterministic order, and confinement', async t => {
  const prevNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const setNavigator = nav => Object.defineProperty(globalThis, 'navigator', { value: nav, configurable: true });
  t.after(() => {
    if (prevNav) Object.defineProperty(globalThis, 'navigator', prevNav);
    else delete globalThis.navigator;
  });

  let inFlight = 0;
  let maxInFlight = 0;
  const { makeDirHandle } = createMockFsHandles({
    asyncDelayMs: 4,
    onInspectStart() {
      inFlight++;
      if (inFlight > maxInFlight) maxInFlight = inFlight;
    },
    onInspectEnd() {
      inFlight--;
    },
  });
  const opfsRoot = makeDirHandle('');
  const wsDir = opfsRoot._addDir('os-workspace');
  const expectedNames = [];
  const wasmMagic = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01]);
  for (let i = 0; i < 40; i++) {
    const name = `entry-${String(i).padStart(2, '0')}`;
    expectedNames.push(name);
    if (i % 10 === 0) wsDir._addDir(name);
    else if (i % 5 === 0) wsDir._addFile(name, wasmMagic);
    else wsDir._addFile(name, encoder.encode(`body-${i}`));
  }
  setNavigator({ storage: { getDirectory: async () => opfsRoot } });
  const store = await createOpfsStore(null, {
    execute: true,
    writable: true,
    indexedDB: createFakeIndexedDB(),
    locks: createFakeLocks(),
  });
  try {
    const listed = await store.listDir('');
    assert.deepEqual(listed.map(([name]) => name), expectedNames);
    assert.ok(maxInFlight > 1, `expected parallel inspection, saw maxInFlight=${maxInFlight}`);
    assert.ok(maxInFlight <= 16, `expected bounded concurrency <= 16, saw maxInFlight=${maxInFlight}`);
    assert.equal(listed[0][1].fileType, 'dir');
    assert.equal(listed[5][1].executable, true);
    assert.equal(listed[1][1].executable, false);
  } finally {
    store.close();
  }

  // Confinement failure on an entry inside listDir must reject with EACCES
  const escaped = createMockFsHandles({ escapedName: 'escape-18', asyncDelayMs: 1 });
  const escRoot = escaped.makeDirHandle('');
  const escWs = escRoot._addDir('os-workspace');
  for (let i = 0; i < 24; i++) escWs._addFile(`escape-${i}`, encoder.encode('x'));
  setNavigator({ storage: { getDirectory: async () => escRoot } });
  const escStore = await createOpfsStore(null, {
    writable: true,
    indexedDB: createFakeIndexedDB(),
    locks: createFakeLocks(),
  });
  try {
    await assert.rejects(escStore.listDir(''), { errno: 'EACCES' });
  } finally {
    escStore.close();
  }
});

// ============================================================================
// W11 Tests: document-frame.js, files.js, terminal.js, mounts.js
// ============================================================================

test('W11: document-frame.js memoizes unchanged bundle digests and dispatches appPort FIFO without setTimeout clamping', async () => {
  const bundle = { html: '<div id="app"></div>', css: 'body{margin:0}', js: 'window.__booted = true;' };
  const doc = { bundle, script_sha384: sha384Hex(bundle.js), style_sha384: sha384Hex(bundle.css) };

  let digestCount = 0;
  const origDigest = crypto.subtle.digest.bind(crypto.subtle);
  crypto.subtle.digest = (...args) => {
    digestCount++;
    return origDigest(...args);
  };
  let html1, html2;
  try {
    html1 = await documentSource(doc, 'aa'.repeat(16), 'light');
    assert.equal(digestCount, 3); // script + style + boot
    html2 = await documentSource(doc, 'bb'.repeat(16), 'dark');
    assert.equal(digestCount, 4); // ONLY boot re-hashed; script/style/serialized memoized!
    // Mismatched expected digest still rejects even on cached bundle
    await assert.rejects(
      documentSource({ ...doc, script_sha384: '0'.repeat(96) }, 'cc'.repeat(16)),
      /Invalid GUI document digest/,
    );
    // In-place bundle mutation invalidates cache and rejects mismatched digest
    const mutated = { ...bundle };
    const mutDoc = { bundle: mutated, script_sha384: sha384Hex(mutated.js), style_sha384: sha384Hex(mutated.css) };
    await documentSource(mutDoc, 'dd'.repeat(16));
    mutated.js = 'tampered()';
    await assert.rejects(documentSource(mutDoc, 'ee'.repeat(16)), /Invalid GUI document digest/);
  } finally {
    crypto.subtle.digest = origDigest;
  }

  // Execute generated bootstrap script in a mock iframe realm to verify:
  // 1) Zero setTimeout calls on incoming appPort messages
  // 2) Strict FIFO ordering across pre-boot buffered messages and live post-boot messages
  const bootCode = html1.match(/<script>([\s\S]*?)<\/script>/)[1];
  const bundleJson = html1.match(/id="gui-application">([\s\S]*?)<\/script>/)[1];
  assert.ok(!bootCode.includes('setTimeout'), 'bootstrap must not clamp app messages through setTimeout');

  const received = [];
  let setTimeoutCalls = 0;
  const microtasks = [];
  const winListeners = new Map();
  const appPort = { onmessage: null, postMessage() {} };
  const controlPort = { onmessage: null, postMessage() {} };
  const parentPosted = [];

  class FakeMessagePort { postMessage() {} }
  class FakeEvent {
    get timeStamp() { return 0; }
    preventDefault() {}
    stopImmediatePropagation() {}
  }
  class FakeMouseEvent extends FakeEvent {
    get buttons() { return 0; }
    get button() { return 0; }
    get clientX() { return 0; }
    get clientY() { return 0; }
  }
  class FakePointerEvent extends FakeMouseEvent {
    get pointerId() { return 1; }
  }
  class FakeKeyboardEvent extends FakeEvent {
    get key() { return ''; } get code() { return ''; } get keyCode() { return 0; }
    get altKey() { return false; } get ctrlKey() { return false; }
    get shiftKey() { return false; } get metaKey() { return false; } get isComposing() { return false; }
  }
  class FakeMessageEvent extends FakeEvent { get data() { return null; } }
  class FakeClipboardEvent extends FakeEvent { get clipboardData() { return null; } }
  class FakeDataTransfer { get types() { return []; } getData() { return ''; } }

  const parentObj = { postMessage: msg => parentPosted.push(msg) };
  const sandbox = {
    origin: 'null',
    parent: parentObj,
    performance: { timeOrigin: 0 },
    TextEncoder,
    Uint8Array,
    MessagePort: FakeMessagePort,
    Event: FakeEvent,
    MouseEvent: FakeMouseEvent,
    PointerEvent: FakePointerEvent,
    KeyboardEvent: FakeKeyboardEvent,
    MessageEvent: FakeMessageEvent,
    ClipboardEvent: FakeClipboardEvent,
    DataTransfer: FakeDataTransfer,
    setTimeout: () => { setTimeoutCalls++; return 1; },
    queueMicrotask: fn => microtasks.push(fn),
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) { winListeners.get(type)?.delete(fn); },
    dispatchEvent() {},
    document: {
      documentElement: { dataset: {} },
      head: { append() {} },
      body: {
        append(node) {
          if (node?.tag === 'script') {
            // App script registers handlers synchronously upon append.
            sandbox.window.gui.onmessage = text => received.push(['text', text]);
            sandbox.window.gui.onbinary = bin => received.push(['bin', bin.seq]);
          }
        },
      },
      getElementById: id => id === 'gui-application' ? { textContent: bundleJson } : null,
      createElement: tag => ({ tag, textContent: '', innerHTML: '', content: {} }),
    },
  };
  sandbox.window = sandbox;
  vm.runInNewContext(bootCode, sandbox);

  assert.equal(parentPosted.length, 1);
  assert.equal(parentPosted[0].type, 'gui-frame-ready');
  const readyHandler = [...winListeners.get('message')][0];
  readyHandler({
    source: parentObj,
    data: { type: 'gui-frame-port', bootNonce: 'aa'.repeat(16) },
    ports: [appPort, controlPort],
    stopImmediatePropagation() {},
  });

  // Deliver 3 messages BEFORE bootstrap microtask mounts app script
  appPort.onmessage({ data: { text: 'msg-1' } });
  appPort.onmessage({ data: { type: 'asset-chunk', seq: 2 } });
  appPort.onmessage({ data: { text: 'msg-3' } });
  assert.deepEqual(received, []); // strictly buffered until <script> executes

  // Run bootstrap microtask -> mounts script and drains buffered FIFO queue
  assert.equal(microtasks.length, 1);
  microtasks.shift()();
  assert.deepEqual(received, [['text', 'msg-1'], ['bin', 2], ['text', 'msg-3']]);

  // Post-boot messages dispatch synchronously with zero setTimeout calls
  appPort.onmessage({ data: { text: 'msg-4' } });
  appPort.onmessage({ data: { type: 'asset-range', seq: 5 } });
  assert.deepEqual(received, [
    ['text', 'msg-1'], ['bin', 2], ['text', 'msg-3'],
    ['text', 'msg-4'], ['bin', 5],
  ]);
  assert.equal(setTimeoutCalls, 0);
});

test('W11: files.js measureNames() runs pure read-all then write-all (0 interleaved layouts) and preserves selectors/delegation', async () => {
  const ops = [];
  const { document, body } = createMockDom({
    onLayoutRead: (el, prop) => { if (el.classList.contains('filename')) ops.push('R:' + prop); },
    onLayoutWrite: (el, prop) => { if (el.classList.contains('filename')) ops.push('W:' + prop); },
  });

  const mk = (tag, cls, attrs = {}) => {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    body.appendChild(el);
    return el;
  };
  mk('button', 'files-up');
  mk('button', 'files-home');
  mk('input', 'location');
  mk('button', 'files-refresh');
  mk('button', 'files-upload');
  mk('button', 'files-mounts');
  mk('span', 'file-notice');
  mk('div', '', { 'data-toast': '' });
  mk('button', '', { 'data-toast-close': '' });
  const progressBox = mk('div', 'file-progress');
  progressBox.appendChild(document.createElement('pre'));
  const progressAction = document.createElement('button');
  progressAction.className = 'progress-action';
  progressBox.appendChild(progressAction);
  const filesEl = mk('div', 'files');

  const sent = [];
  const rafQueue = [];
  const src = await readFile(new URL('../web/gui/files/files.js', import.meta.url), 'utf8');
  const sandbox = {
    document,
    Int32Array,
    Map, Set, WeakMap,
    TextEncoder,
    requestAnimationFrame: fn => { rafQueue.push(fn); return rafQueue.length; },
    setTimeout, clearTimeout,
    Event: class Event { constructor(t, o) { this.type = t; Object.assign(this, o); } },
    HTMLInputElement: class {},
    HTMLTextAreaElement: class {},
    gui: { send: s => sent.push(JSON.parse(s)), onmessage: null },
  };
  sandbox.window = sandbox;
  vm.runInNewContext(src, sandbox);

  const entries = Array.from({ length: 20 }, (_, i) => ({
    name: i % 2 === 0 ? `very-long-filename-overflow-${i}.txt` : `short-${i}.txt`,
    directory: i === 0,
    kind: i === 0 ? 'directory' : 'text',
    denied: i === 3,
    title: `Tooltip ${i}`,
    size_label: `${i * 10} B`,
  }));
  const stateMsg = { t: 'state', cwd: '/home/user', can_up: true, entries, error: '' };
  sandbox.gui.onmessage(JSON.stringify(stateMsg));

  // Assign overflowing widths to even rows and fitting widths to odd rows before rAF measures
  const filenameNodes = filesEl.querySelectorAll('.filename');
  assert.equal(filenameNodes.length, 20);
  filenameNodes.forEach((node, idx) => {
    node.clientWidth = 100;
    node.scrollWidth = idx % 2 === 0 ? 180 : 80;
  });

  // Flush rAF -> runs measureNames()
  assert.equal(rafQueue.length, 1);
  rafQueue.shift()();

  // Verify EVERY read happened strictly before EVERY write (1 layout total, zero thrashing!)
  const firstWriteIdx = ops.findIndex(o => o.startsWith('W:'));
  const lastReadIdx = ops.findLastIndex(o => o.startsWith('R:'));
  assert.ok(firstWriteIdx > 0, 'expected layout writes for overflowing names');
  assert.ok(lastReadIdx < firstWriteIdx, `interleaved layout read after write: lastRead=${lastReadIdx}, firstWrite=${firstWriteIdx}`);

  // Verify attributes, tooltips, a11y, and delegated clicks
  const rows = filesEl.querySelectorAll('button.file');
  assert.equal(rows.length, 21); // '../' + 20 entries
  assert.equal(rows[1].dataset.kind, 'directory');
  assert.equal(rows[4].getAttribute('aria-disabled'), 'true');
  assert.equal(rows[2].getAttribute('data-tooltip'), 'Tooltip 1');
  assert.equal(filenameNodes[0].dataset.overflow, '');
  assert.equal(filenameNodes[0].style.getPropertyValue('--overflow'), '-80px');
  assert.equal(filenameNodes[1].dataset.overflow, undefined);

  sent.length = 0;
  rows[0].click();
  rows[2].click();
  assert.deepEqual(sent, [{ t: 'up' }, { t: 'open', name: 'short-1.txt' }]);

  // Identical state message skips DOM rebuild cleanly
  const prevReplaces = filesEl._replaceChildrenCount;
  sandbox.gui.onmessage(JSON.stringify(stateMsg));
  assert.equal(filesEl._replaceChildrenCount, prevReplaces);
});

test('W11: terminal.js coalesces burst frames via rAF, reuses rows with single-run fast-path, and flushes on tab switch', async () => {
  let scrollHeightReads = 0;
  const { document, body } = createMockDom({
    onLayoutRead: (el, prop) => { if (el.id === 'viewport' && prop === 'scrollHeight') scrollHeightReads++; },
  });
  const addId = (tag, id) => {
    const el = document.createElement(tag);
    el.id = id;
    body.appendChild(el);
    return el;
  };
  addId('div', 'tab-list');
  addId('span', 'term-loading');
  addId('button', 'new-tab');
  addId('button', 'restart-tab');
  const viewportEl = addId('div', 'viewport');
  addId('span', 'prompt-path');
  const screenEl = addId('div', 'screen');
  addId('input', 'term-input');

  const sent = [];
  const rafCallbacks = new Map();
  let nextRafId = 1;
  const src = await readFile(new URL('../web/gui/terminal/terminal.js', import.meta.url), 'utf8');
  const sandbox = {
    document,
    TextEncoder,
    Map, Set, Array,
    requestAnimationFrame: fn => {
      const id = nextRafId++;
      rafCallbacks.set(id, fn);
      return id;
    },
    cancelAnimationFrame: id => { rafCallbacks.delete(id); },
    setTimeout, clearTimeout,
    getSelection: () => null,
    addEventListener() {},
    gui: { send: s => sent.push(JSON.parse(s)), onmessage: null },
  };
  sandbox.window = sandbox;
  vm.runInNewContext(src, sandbox);

  // Flush initial handshake rAF
  for (const [id, fn] of [...rafCallbacks]) { rafCallbacks.delete(id); fn(); }
  scrollHeightReads = 0;

  // Send a burst of 8 frames before rAF fires
  sandbox.gui.onmessage(JSON.stringify({
    t: 'frame', full: true, total: 3, state: 'busy', prompt_seq: 1, cwd: '/tmp',
    cursor: { row: 0, col: 2, visible: true },
    lines: [[0, [['hello']]], [1, [['line-1']]], [2, [['row-2']]]],
  }));
  for (let i = 1; i <= 7; i++) {
    sandbox.gui.onmessage(JSON.stringify({
      t: 'frame', full: false, total: 3, state: i === 7 ? 'idle' : 'busy', prompt_seq: 2, cwd: '/home',
      cursor: { row: 2, col: 3, visible: true },
      lines: [[1, [[`burst-${i}`]]], [2, [['a😀b']]]],
    }));
  }
  // Only ONE rAF scheduled; DOM not touched yet!
  assert.equal(rafCallbacks.size, 1);
  assert.equal(screenEl.children.length, 0);
  assert.equal(scrollHeightReads, 0);

  // Fire single rAF -> applies final coalesced state and scrolls ONCE
  for (const [id, fn] of [...rafCallbacks]) { rafCallbacks.delete(id); fn(); }
  assert.equal(screenEl.children.length, 3);
  assert.equal(scrollHeightReads, 1);
  assert.equal(viewportEl.dataset.state, 'idle');
  assert.equal(viewportEl.dataset.cwd, '/home');
  assert.equal(screenEl.children[1].firstElementChild.textContent, 'burst-7');
  // Surrogate pair cursor rendering on row 2 ('a😀b' with cursor at col 3 after 3 code points)
  assert.ok(screenEl.children[2].querySelector('.term-cursor'));

  // Incremental frame reuses the exact same row <div> elements in place!
  const row1Ref = screenEl.children[1];
  sandbox.gui.onmessage(JSON.stringify({
    t: 'frame', full: false, total: 3, state: 'idle', prompt_seq: 3,
    cursor: { row: 0, col: 1, visible: true },
    lines: [[1, [['updated-in-place']]]],
  }));
  // Tab switch flushes pending frame synchronously before changing activeTabId
  sandbox.gui.onmessage(JSON.stringify({ t: 'tabs', active: 2, tabs: [{ id: 2, title: 'sh' }] }));
  assert.equal(rafCallbacks.size, 0);
  assert.equal(screenEl.children[1], row1Ref);
  assert.equal(row1Ref.firstElementChild.textContent, 'updated-in-place');
});

test('W11: mounts.js defers hidden-tab DOM rebuilds until tab switch and updates Publish source immediately', async () => {
  const { document, body } = createMockDom();
  const root = document.createElement('div');
  root.id = 'mount-manager';
  body.appendChild(root);

  const mk = (parent, tag, attrs = {}) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    parent.appendChild(el);
    return el;
  };
  const tabMounted = mk(root, 'button', { 'data-pane': 'mounted' });
  const tabAdd = mk(root, 'button', { 'data-pane': 'add' });
  const tabPublish = mk(root, 'button', { 'data-pane': 'publish' });
  const viewMounted = mk(root, 'section', { 'data-view': 'mounted' });
  const viewAdd = mk(root, 'section', { 'data-view': 'add' });
  const viewPublish = mk(root, 'section', { 'data-view': 'publish' });
  mk(root, 'span', { 'data-selected': '' });
  mk(root, 'span', { 'data-count-user': '' });
  mk(root, 'span', { 'data-count-system': '' });
  mk(root, 'span', { 'data-count-saved': '' });
  const pillUser = mk(viewMounted, 'button', { 'data-subview': 'user' });
  const pillSystem = mk(viewMounted, 'button', { 'data-subview': 'system' });
  const pillSaved = mk(viewMounted, 'button', { 'data-subview': 'saved' });
  mk(viewMounted, 'div', { 'data-subpane': 'user' });
  mk(viewMounted, 'div', { 'data-subpane': 'system' });
  mk(viewMounted, 'div', { 'data-subpane': 'saved' });
  const userMountsEl = mk(viewMounted, 'div', { 'data-user-mounts': '' });
  mk(viewMounted, 'div', { 'data-empty': '' });
  mk(viewMounted, 'button', { 'data-action': 'add-top' });
  mk(viewMounted, 'button', { 'data-action': 'add' });
  mk(viewMounted, 'button', { 'data-action': 'refresh' });
  const mountsTbody = mk(viewMounted, 'tbody', { 'data-mounts': '' });
  const fsList = mk(viewMounted, 'ul', { 'data-filesystems': '' });
  const sourcesList = mk(viewMounted, 'ul', { 'data-sources': '' });
  mk(viewMounted, 'p', { 'data-sources-empty': '' });

  const addForm = mk(viewAdd, 'form', { 'data-add-form': '' });
  addForm.elements = {
    name: mk(addForm, 'input'),
    url: mk(addForm, 'input'),
    token: mk(addForm, 'input'),
    writable: mk(addForm, 'input'),
    execute: mk(addForm, 'input'),
    cloud: mk(addForm, 'input'),
    save: mk(addForm, 'input'),
    allow_other: mk(addForm, 'input'),
  };
  mk(viewAdd, 'div', { 'data-helper': '' });
  mk(viewAdd, 'p', { 'data-direct-note': '' });
  mk(viewAdd, 'label', { 'data-save': '' });
  mk(viewAdd, 'p', { 'data-browser-limitation': '' });
  mk(viewAdd, 'code', { 'data-helper-command': '' });
  mk(viewAdd, 'small', { 'data-allow-other-hint': '' });
  mk(viewAdd, 'small', { 'data-mount-path': '' });
  mk(viewAdd, 'button', { 'data-connect': '' });
  const sharedForm = mk(viewAdd, 'form', { 'data-shared-form': '' });
  sharedForm.elements = {
    name: mk(sharedForm, 'input'),
    address: mk(sharedForm, 'input'),
    password: mk(sharedForm, 'input'),
    writable: mk(sharedForm, 'input'),
    execute: mk(sharedForm, 'input'),
    allow_other: mk(sharedForm, 'input'),
  };
  mk(viewAdd, 'small', { 'data-shared-allow-other-hint': '' });
  mk(viewAdd, 'small', { 'data-shared-path': '' });
  mk(viewAdd, 'button', { 'data-connect-share': '' });

  const exportForm = mk(viewPublish, 'form', { 'data-export-form': '' });
  const exportSource = document.createElement('select');
  exportForm.elements = {
    source: exportSource,
    path: mk(exportForm, 'input'),
    name: mk(exportForm, 'input'),
    seconds: mk(exportForm, 'input'),
    password: mk(exportForm, 'input'),
  };
  mk(viewPublish, 'button', { 'data-share': '' });
  mk(viewPublish, 'button', { 'data-action': 'sharing-refresh' });
  const sharesList = mk(viewPublish, 'ul', { 'data-shares': '' });

  const toast = mk(root, 'div', { 'data-toast': '' });
  mk(toast, 'div', { 'data-toast-title': '' });
  mk(toast, 'div', { 'data-toast-detail': '' });
  mk(toast, 'div', { 'data-toast-actions': '' });
  mk(toast, 'button', { 'data-toast-close': '' });

  const sent = [];
  const src = await readFile(new URL('../web/gui/mounts/mounts.js', import.meta.url), 'utf8');
  const sandbox = {
    document,
    TextEncoder,
    Map, Set,
    setTimeout, clearTimeout,
    Option: class Option { constructor(text, value) { this.label = text; this.value = value; } },
    HTMLInputElement: class {},
    HTMLTextAreaElement: class {},
    gui: { send: s => sent.push(JSON.parse(s)), onmessage: null },
    addEventListener() {},
  };
  sandbox.window = sandbox;
  vm.runInNewContext(src, sandbox);

  const snap = {
    t: 'snapshot',
    tab: 'mounted',
    selected: '/mnt/local/proj',
    attachments: [
      { target: '/mnt/local/proj', fstype: 'hostfs', user_mount: true, publishable: true, can_unmount: true, options: ['rw'] },
      { target: '/', fstype: 'os-cowfs', user_mount: false, publishable: false, options: ['rw'] },
    ],
    filesystems: [{ fstype: 'os-cowfs', label: 'root', bfree: 50, blocks: 100 }],
    sources: [{ id: 'src-1', kind: 'host', label: 'Projects', state: 'granted', can_mount: true }],
    exports: [{ id: 'exp-1', name: 'shared', transports: ['relay'], active_clients: 0, expires_at: Date.now() + 60_000, address: 'osfs:test' }],
  };
  sandbox.gui.onmessage(JSON.stringify(snap));

  // Visible active tab ('mounted' / 'user') rendered immediately; hidden tabs/subtabs deferred!
  assert.equal(userMountsEl._replaceChildrenCount, 1);
  assert.equal(root.querySelector('[data-count-user]').textContent, '1');
  assert.equal(root.querySelector('[data-count-system]').textContent, '2');
  assert.equal(root.querySelector('[data-count-saved]').textContent, '1');
  assert.equal(mountsTbody._replaceChildrenCount, 0);
  assert.equal(fsList._replaceChildrenCount, 0);
  assert.equal(sourcesList._replaceChildrenCount, 0);
  assert.equal(sharesList._replaceChildrenCount, 0);

  // Switch to 'system' subview -> renders immediately!
  pillSystem.click();
  assert.equal(mountsTbody._replaceChildrenCount, 1);
  assert.equal(fsList._replaceChildrenCount, 1);
  assert.equal(mountsTbody.children.length, 2);
  assert.equal(sourcesList._replaceChildrenCount, 0);

  // Switch to 'saved' subview -> renders immediately!
  pillSaved.click();
  assert.equal(sourcesList._replaceChildrenCount, 1);
  assert.equal(sourcesList.children.length, 1);

  // Switch back to 'user' and click card's 'Publish' button -> flushes publish tab immediately & selects source!
  pillUser.click();
  const publishBtn = userMountsEl.querySelectorAll('button').find(b => b.textContent === 'Publish');
  assert.ok(publishBtn, 'Publish button present on publishable mount card');
  publishBtn.click();
  assert.equal(sharesList._replaceChildrenCount, 1);
  assert.equal(exportSource.options.length, 1);
  assert.equal(exportSource.value, '/mnt/local/proj');
  assert.equal(tabPublish.getAttribute('aria-selected'), 'true');
  assert.equal(tabMounted.getAttribute('aria-selected'), 'false');
  assert.equal(tabAdd.getAttribute('aria-selected'), 'false');
});

// ============================================================================
// W12 Tests: loader.js Cache-Before-Compile, Streaming SHA-384 Gate, Transfers
// ============================================================================

test('W12: loader.js checks transform cache BEFORE WebAssembly.compile(bytes) on local Wasm loads', async t => {
  const prevIdb = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  const origCompile = WebAssembly.compile;
  const fakeIdb = createFakeIndexedDB();
  Object.defineProperty(globalThis, 'indexedDB', { value: fakeIdb, configurable: true });

  const rawWasm = buildMinimalWasm();
  const transformedWasm = buildMinimalWasm({ runtimeImport: true });
  const digest = 'a1'.repeat(48);
  const cacheKey = `${LOCAL_FORMAT}:${digest}`;

  // Pre-seed IDB transform cache
  await new Promise((resolve, reject) => {
    const req = fakeIdb.open('os-wasm-transform-cache-v2', 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains('modules')) {
        req.result.createObjectStore('modules');
      }
    };
    req.onsuccess = () => {
      const tx = req.result.transaction('modules', 'readwrite');
      tx.objectStore('modules').put(transformedWasm, cacheKey);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    };
    req.onerror = () => reject(req.error);
  });

  const compiledInputs = [];
  WebAssembly.compile = async buf => {
    compiledInputs.push(new Uint8Array(buf));
    return origCompile.call(WebAssembly, buf);
  };
  t.after(() => {
    WebAssembly.compile = origCompile;
    if (prevIdb) Object.defineProperty(globalThis, 'indexedDB', prevIdb);
    else delete globalThis.indexedDB;
  });

  const loaded = await loadLocalBytes(digest, rawWasm);
  assert.ok(loaded.module instanceof WebAssembly.Module);
  assert.equal(loaded.memoryBytes, 65536);
  // Crucial W12 invariant: ONLY the cached transformed binary was compiled — NEVER rawWasm!
  assert.equal(compiledInputs.length, 1);
  assert.deepEqual(compiledInputs[0], transformedWasm);

  // Non-Wasm bytes are rejected immediately even if a matching digest exists in IDB
  await assert.rejects(
    loadLocalBytes('b2'.repeat(48), new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])),
    { errno: 'ENOEXEC' },
  );
});

test('W12: loader.js tryLoadPretransformedAsset overlaps compileStreaming with SHA-384 and rejects mismatches before returning', async t => {
  const prevManifest = globalThis.__OS_BUILD_TRANSFORMED__;
  const prevFetch = globalThis.fetch;
  const origCompileStreaming = WebAssembly.compileStreaming;
  const origCompile = WebAssembly.compile;

  const validWasm = buildMinimalWasm({ runtimeImport: true });
  const validDigest = sha384Hex(validWasm);
  const badDigest = 'f'.repeat(96);

  let streamingCalls = 0;
  let bufferedCalls = 0;
  WebAssembly.compileStreaming = async resp => {
    streamingCalls++;
    const buf = new Uint8Array(await resp.arrayBuffer());
    return origCompile.call(WebAssembly, buf);
  };
  WebAssembly.compile = async buf => {
    bufferedCalls++;
    return origCompile.call(WebAssembly, buf);
  };

  globalThis.__OS_BUILD_TRANSFORMED__ = {
    format: LOCAL_FORMAT,
    digests: {
      '/usr/bin/w12-ok.wasm': validDigest,
      '/usr/bin/w12-bad.wasm': badDigest,
    },
  };
  globalThis.fetch = async url => {
    if (url === '/usr/bin/w12-ok.wasm.rv1' || url === '/usr/bin/w12-bad.wasm.rv1') {
      return new Response(validWasm, {
        status: 200,
        headers: { 'Content-Type': 'application/wasm' },
      });
    }
    return new Response(null, { status: 404 });
  };

  t.after(() => {
    globalThis.__OS_BUILD_TRANSFORMED__ = prevManifest;
    globalThis.fetch = prevFetch;
    WebAssembly.compileStreaming = origCompileStreaming;
    WebAssembly.compile = origCompile;
  });

  // 1. Valid digest -> streaming compile succeeds with zero buffered fallback
  const beforeCompiled = loaderStats.compiled;
  const okLoaded = await load({ asset: '/usr/bin/w12-ok.wasm', pid: 2 });
  assert.ok(okLoaded.module instanceof WebAssembly.Module);
  assert.equal(streamingCalls, 1);
  assert.equal(bufferedCalls, 0);
  assert.equal(loaderStats.compiled, beforeCompiled + 1);

  // 2. Mismatched SHA-384 -> strictly rejected BEFORE returning/caching (falls through to 404 -> ENOENT)
  const beforeBad = loaderStats.compiled;
  await assert.rejects(
    load({ asset: '/usr/bin/w12-bad.wasm', pid: 2 }),
    { errno: 'ENOENT' },
  );
  assert.equal(streamingCalls, 2);
  assert.equal(loaderStats.compiled, beforeBad);
});

test('W12: local-files.js and kubelet-agent.js safely transfer owned unshared ArrayBuffers only', async t => {
  // 1. kubelet-agent.js transfers owned Uint8Array buffer and refuses to transfer sliced or SAB-backed views
  async function runKubeletBoot(wasmBytes) {
    let postedTransfer = null;
    const agent = new KubeletAgent({
      baseUrl: 'https://os.example',
      fetchImpl: async () => new Response(JSON.stringify({}), { status: 200 }),
      storage: { load: async () => null, save: async () => {}, clear: async () => {} },
      createSandboxWorker: async () => ({
        postMessage(msg, transfer) {
          postedTransfer = transfer ?? null;
          queueMicrotask(() => this.onmessage?.({ data: { type: 'exit', code: 0 } }));
        },
        async terminate() {},
      }),
      getSandboxKernel: () => ({
        async boot() {
          return {
            executable_bytes: () => wasmBytes,
            memory_max_bytes: () => 16 * 1024 * 1024,
            argv_json: () => '["app"]',
            env_json: () => '[]',
            read_summary: async () => 'ok',
            close: async () => {},
          };
        },
      }),
    });
    agent.enrollment = {
      tenant: 't1',
      node_id: 'n1',
      node_generation: 1,
      instance_id: 'inst-1',
      node_token: 'tok',
    };
    agent.leaseId = 1;
    agent.selfFenceDeadlineMs = Infinity;
    agent._deriveStorageTokens = async () => ({ readToken: 'r', outputToken: null });
    agent._publishResult = async () => ({ succeeded: true });
    agent._revokeTokens = async () => {};
    await agent._executeClaimed({
      workload_id: 'w1',
      image_ref: 'img:latest',
      timeout_secs: 5,
      memory_max_bytes: 16 * 1024 * 1024,
      pids_max: 4,
    }, { attempt: { attempt_generation: 1, node_generation: 1 } });
    return postedTransfer;
  }

  const owned = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const ownedTransfer = await runKubeletBoot(owned);
  assert.deepEqual(ownedTransfer, [owned.buffer]);

  const bigger = new Uint8Array(16);
  bigger.set(owned, 4);
  const sliced = bigger.subarray(4, 12);
  const slicedTransfer = await runKubeletBoot(sliced);
  assert.equal(slicedTransfer, null);

  const sharedBuf = new SharedArrayBuffer(8);
  const sharedView = new Uint8Array(sharedBuf);
  sharedView.set(owned);
  const sharedTransfer = await runKubeletBoot(sharedView);
  assert.equal(sharedTransfer, null);

  // 2. local-files.js PUT /api/pwrite transfers [body.buffer] to kernel Worker
  const prevLocation = globalThis.location;
  const prevFetch = globalThis.fetch;
  const prevWorker = globalThis.Worker;
  let capturedTransfer = null;
  let capturedData = null;

  globalThis.location = { origin: 'https://os.example', href: 'https://os.example/' };
  globalThis.fetch = async () => new Response(null, { status: 404 });
  globalThis.Worker = class MockWorker {
    postMessage(msg, transfer) {
      if (msg.type === 'mount_vfs_pwrite') {
        capturedTransfer = transfer;
        capturedData = msg.args.data;
      }
      queueMicrotask(() => {
        this.onmessage?.({ data: { v: msg.v, id: msg.id, ok: msg.args?.data?.length ?? 0 } });
      });
    }
  };
  t.after(() => {
    globalThis.location = prevLocation;
    globalThis.fetch = prevFetch;
    globalThis.Worker = prevWorker;
  });

  const { CLIENT_PAGE_FD_BASE } = await import('../web/kernel/workspace.js');
  const { installLocalFiles } = await import('../web/local-files.js');
  installLocalFiles();
  const payload = new Uint8Array(4096).fill(0xab);
  const res = await globalThis.fetch(`https://os.example/api/pwrite?fd=${CLIENT_PAGE_FD_BASE}&index=0`, {
    method: 'PUT',
    body: payload,
  });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { written: 4096 });
  assert.ok(Array.isArray(capturedTransfer) && capturedTransfer.length === 1);
  assert.equal(capturedTransfer[0], capturedData.buffer);
  assert.equal(capturedData.byteOffset, 0);
  assert.equal(capturedData.byteLength, capturedData.buffer.byteLength);
});
