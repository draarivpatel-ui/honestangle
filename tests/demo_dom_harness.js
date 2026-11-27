'use strict';
/* Headless harness for demo/index.html. Node runs the real viewer script with a
 * fake document and canvas, then asserts rendering, validation and interaction.
 * usage: node tests/demo_dom_harness.js   (prints a JSON summary line) */
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');

const ROOT = path.join(__dirname, '..');
const HTML = fs.readFileSync(path.join(ROOT, 'demo', 'index.html'), 'utf8');
const SCRIPT = HTML.match(/<script>([\s\S]*?)<\/script>/)[1];

class FakeCtx {
  constructor() { this.calls = []; this.fillStyle = ''; this.strokeStyle = ''; this.globalAlpha = 1; this.lineWidth = 1; }
}
['clearRect', 'drawImage', 'fillRect', 'strokeRect', 'beginPath', 'arc', 'fill', 'stroke',
 'moveTo', 'lineTo', 'fillText', 'setLineDash', 'putImageData'].forEach(function (m) {
  FakeCtx.prototype[m] = function () { this.calls.push([m].concat(Array.from(arguments))); };
});
FakeCtx.prototype.createLinearGradient = function () {
  this.calls.push(['createLinearGradient'].concat(Array.from(arguments)));
  return { addColorStop: function () {} };
};
FakeCtx.prototype.getImageData = function (x, y, w, h) {
  this.calls.push(['getImageData', x, y, w, h]);
  return { data: new Uint8ClampedArray(w * h * 4), width: w, height: h };
};

class FakeElement {
  constructor(id, tag) {
    this.id = id; this.tagName = (tag || 'div').toUpperCase();
    this.innerHTML = ''; this.textContent = ''; this.value = '';
    this.hidden = false; this.disabled = false; this.className = '';
    this.width = 0; this.height = 0; this.attrs = {}; this.dataset = {};
    this.listeners = {}; this.children = []; this.style = {};
    this.naturalWidth = 128; this.complete = true; this.checked = false;
    this.isContentEditable = false; this.files = [];
    this._classes = {};
    this.classList = {
      add: function (c) { this._classes[c] = true; }.bind(this),
      remove: function (c) { delete this._classes[c]; }.bind(this),
      contains: function (c) { return !!this._classes[c]; }.bind(this),
      toggle: function (c) { this._classes[c] = !this._classes[c]; }.bind(this)
    };
    this.ctx = new FakeCtx();
  }
  addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); }
  dispatch(t, e) { (this.listeners[t] || []).forEach(function (fn) { fn(Object.assign({ target: this, preventDefault() {} }, e)); }.bind(this)); }
  removeEventListener(t, fn) { this.listeners[t] = (this.listeners[t] || []).filter(function (f) { return f !== fn; }); }
  setAttribute(k, v) { this.attrs[k] = v; }
  getAttribute(k) { return this.attrs[k]; }
  removeAttribute(k) { delete this.attrs[k]; }
  getContext() { return this.ctx; }
  appendChild(c) { this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter(function (x) { return x !== c; }); }
  remove() { this.removed = true; }
  click() { this.clicked = true; this.dispatch('click', {}); }
  toDataURL() { return 'data:image/png;base64,fake'; }
  querySelector() { return null; }
  getBoundingClientRect() {
    return { left: 0, top: 0, right: this.width || 0, bottom: this.height || 0,
      width: this.width || 0, height: this.height || 0 };
  }
}

function makeStorage() {
  const m = {};
  return {
    getItem: function (k) { return Object.prototype.hasOwnProperty.call(m, k) ? m[k] : null; },
    setItem: function (k, v) { m[k] = String(v); },
    removeItem: function (k) { delete m[k]; },
    _map: m
  };
}

function createContext(opts) {
  const els = {};
  const re = /<([a-z0-9]+)\b[^>]*\bid="([^"]+)"/gi;
  let m;
  while ((m = re.exec(HTML))) els[m[2]] = new FakeElement(m[2], m[1]);
  // Elements created dynamically by the viewer.
  ['heat-cols', 'heat-rows'].forEach(function (k) { els[k] = els[k] || new FakeElement(k); });
  const doc = {
    els: els,
    listeners: {},
    activeElement: null,
    getElementById: function (id) { return els[id] || null; },
    createElement: function (tag) { return new FakeElement('created-' + tag, tag); },
    addEventListener: function (t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); },
    removeEventListener: function (t, fn) { this.listeners[t] = (this.listeners[t] || []).filter(function (f) { return f !== fn; }); },
    dispatch: function (t, e) { (this.listeners[t] || []).forEach(function (fn) { fn(Object.assign({ preventDefault() {} }, e)); }); },
    body: new FakeElement('body', 'body')
  };
  const Image = function () {
    const e = new FakeElement('img', 'img');
    e.width = 128; e.height = 64;
    Object.defineProperty(e, 'src', {
      set: function (v) {
        const dims = win._imgDims && win._imgDims[v];
        if (dims) { e.width = dims.w; e.height = dims.h; }
        setTimeout(function () { if (e.onload) e.onload(); }, 0);
      }
    });
    return e;
  };
  const storage = makeStorage();
  const win = {
    Image: Image, localStorage: storage, _imgDims: {},
    location: { hash: (opts && opts.hash) || '' },
    history: { replaceState: function (a, b, url) { win._lastHash = url; } },
    crypto: {
      subtle: {
        digest: function (alg, buf) {
          const u = new Uint8Array(buf);
          const out = new Uint8Array(32).fill(u.length ? u[0] : 0);
          return Promise.resolve(out.buffer);
        }
      }
    },
    URL: { createObjectURL: function (f) { return 'blob:' + (f && f.name || 'x'); }, revokeObjectURL: function () {} }
  };
  const ctx = {
    window: win, document: doc, Image: Image,
    URL: win.URL, Blob: function (parts) { this.parts = parts; }, setTimeout: setTimeout,
    Promise: Promise, Math: Math, JSON: JSON, Array: Array, Object: Object,
    Set: Set, Number: Number, String: String, isFinite: isFinite, isNaN: isNaN,
    parseInt: parseInt, parseFloat: parseFloat, console: console,
    Uint8ClampedArray: Uint8ClampedArray, Uint8Array: Uint8Array,
    Uint32Array: Uint32Array,
    ImageData: function (data, w, h) { this.data = data; this.width = w; this.height = h; },
    ArrayBuffer: ArrayBuffer, localStorage: storage, crypto: win.crypto
  };
  ctx.self = ctx; ctx.globalThis = ctx;
  vm.runInNewContext(SCRIPT, ctx);
  return ctx;
}

function blocks(rows, cols, changed, size) {
  const out = [];
  const b = size || 16;
  for (let r = 0; r < rows; r += 1) for (let c = 0; c < cols; c += 1) {
    const hit = changed.some(function (k) { return k[0] === r && k[1] === c; });
    out.push({ row: r, col: c, x: c * b, y: r * b, w: b, h: b, matched: !hit });
  }
  return out;
}
function result(rows, cols, changed, opts) {
  const bs = blocks(rows, cols, changed, opts && opts.size);
  const n = changed.length;
  return Object.assign({
    verdict: n === 0 ? 'VERIFIED' : n === rows * cols ? 'REGENERATED' : 'TAMPERED',
    blocks_total: rows * cols, blocks_changed: n, blocks_matched: rows * cols - n,
    tamper_ratio: +(n / (rows * cols)).toFixed(4), localized: true, blocks: bs
  }, opts || {});
}
function fakePng(name, marker) {
  const m = marker === undefined ? 7 : marker;
  return { name: name || 'img.png', type: 'image/png',
    arrayBuffer: function () { return Promise.resolve(new Uint8Array([m]).buffer); } };
}
function fakeJsonFile(obj, size) {
  const text = typeof obj === 'string' ? obj : JSON.stringify(obj);
  return { name: 'results.json', size: size === undefined ? text.length : size,
    text: function () { return Promise.resolve(text); } };
}
function tick() { return new Promise(function (res) { setTimeout(res, 1); }); }

const tests = [];
function test(name, fn) { tests.push([name, fn]); }

let passed = 0;

test('viewer exposes its API', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  assert.ok(v && v.state && v.render && v.validateResult && v.buildReport && v.connectedRegions && v.heatmap);
  assert.ok(v.resetView && v.csvReport && v.onKey && v.setKeys && v.setMode && v.setFactor);
});

test('validateResult accepts a well formed result', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(4, 4, [[1, 1]]);
  assert.equal(v.validateResult(r), r);
});

test('validateResult rejects missing blocks', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.throws(function () { v.validateResult({ verdict: 'VERIFIED', localized: true }); }, /blocks array/);
});

test('validateResult rejects length disagreement', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(4, 4, [[1, 1]]); r.blocks_total = 15;
  assert.throws(function () { v.validateResult(r); }, /blocks array length/);
});

test('validateResult rejects inconsistent changed count', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(4, 4, [[1, 1]]); r.blocks_changed = 4;
  assert.throws(function () { v.validateResult(r); }, /blocks_changed/);
});

test('validateResult rejects bad block geometry', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []); r.blocks[0].w = -1;
  assert.throws(function () { v.validateResult(r); }, /invalid w/);
});

test('validateResult rejects non object verdict', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.throws(function () { v.validateResult([]); }, /must be an object/);
});

test('validateResult rejects an unknown verdict string', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []); r.verdict = 'PARTIALLY_OK';
  assert.throws(function () { v.validateResult(r); }, /unknown verdict/);
});

test('validateResult rejects a non localized payload with blocks', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []); r.localized = false;
  assert.throws(function () { v.validateResult(r); }, /non-localized/);
});

test('validateResult rejects fractional grid coordinates', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []); r.blocks[1].row = 0.5;
  assert.throws(function () { v.validateResult(r); }, /invalid row/);
});

test('validateResult rejects zero sized blocks', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []); r.blocks[2].h = 0;
  assert.throws(function () { v.validateResult(r); }, /invalid h/);
});

test('validateResult rejects duplicate grid positions', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []); r.blocks[1].row = r.blocks[0].row; r.blocks[1].col = r.blocks[0].col;
  assert.throws(function () { v.validateResult(r); }, /duplicates grid position/);
});

test('validateResult rejects an oversized manifest', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []); r.blocks_total = 5000000;
  assert.throws(function () { v.validateResult(r); }, /safety limit/);
});

test('validateResult rejects inconsistent matched count', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(3, 3, [[0, 0]]); r.blocks_matched = 3;
  assert.throws(function () { v.validateResult(r); }, /blocks_matched/);
});

test('validateResult rejects a forged tamper ratio', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(4, 4, [[0, 0]]); r.tamper_ratio = 0.9;
  assert.throws(function () { v.validateResult(r); }, /tamper_ratio/);
});

test('validateResult rejects VERIFIED with changed blocks', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(4, 4, [[0, 0]]); r.verdict = 'VERIFIED';
  assert.throws(function () { v.validateResult(r); }, /VERIFIED/);
});

test('validateResult rejects REGENERATED with matched blocks', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(4, 4, [[0, 0]]); r.verdict = 'REGENERATED';
  assert.throws(function () { v.validateResult(r); }, /REGENERATED/);
});

test('validateResult rejects TAMPERED with no changed blocks', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(4, 4, []); r.verdict = 'TAMPERED';
  assert.throws(function () { v.validateResult(r); }, /TAMPERED/);
});

test('validateResult rejects a prototype verdict name', function () {
  const v = createContext().window.HonestAngleViewer;
  ['toString', 'constructor', 'hasOwnProperty', 'valueOf'].forEach(function (name) {
    const r = result(2, 2, []); r.verdict = name;
    assert.throws(function () { v.validateResult(r); }, /unknown verdict/, name);
  });
});

test('validateResult accepts a non-localized failure verdict', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = { verdict: 'DIMENSIONS_MISMATCH', localized: false, reason: 'dims',
    blocks_total: 4, blocks_changed: 0, blocks_matched: 0 };
  assert.equal(v.validateResult(r), r);
});

test('validateResult rejects a null block', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []); r.blocks[1] = null;
  assert.throws(function () { v.validateResult(r); }, /not an object/);
});

test('validateResult rejects a non contiguous grid', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []);
  r.blocks.forEach(function (b) { b.row += 5; });  // rows 5,6 not 0,1
  assert.throws(function () { v.validateResult(r); }, /contiguous/);
});

test('validateResult rejects a sparse grid', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(2, 2, []);
  r.blocks[1].row = 3;  // 4 unique cells, but rows {0,3}: not 0..1 contiguous
  assert.throws(function () { v.validateResult(r); }, /contiguous/);
});

test('validateResult rejects an empty localized grid', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = { verdict: 'VERIFIED', localized: true, blocks_total: 0,
    blocks_changed: 0, blocks_matched: 0, tamper_ratio: 0, blocks: [] };
  assert.throws(function () { v.validateResult(r); }, /no block count/);
});

test('validateResult rejects overlapping pixel tile geometry', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(1, 2, [[0, 1]]);
  r.blocks[1].x = 4;
  assert.throws(function () { v.validateResult(r); }, /pixel coverage/);
});

test('validateResult rejects a nonzero pixel origin', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = result(1, 2, [[0, 1]]);
  r.blocks[0].x = 2;
  assert.throws(function () { v.validateResult(r); }, /pixel coverage/);
});

test('hidden attribute rule exists so panels stay hidden', function () {
  assert.ok(HTML.indexOf('[hidden]') >= 0);
  assert.ok(HTML.indexOf('display: none !important') >= 0);
});

test('image canvases and heat strips carry accessible roles', function () {
  for (const token of ['id="c-orig" role="img"', 'id="c-check" role="img"',
                       'id="heat-cols" role="img"', 'id="heat-rows" role="img"']) {
    assert.ok(HTML.indexOf(token) >= 0, token);
  }
});

test('connectedRegions merges a horizontal run', function () {
  const v = createContext().window.HonestAngleViewer;
  const g = v.connectedRegions(blocks(4, 6, [[2, 1], [2, 2], [2, 3]]));
  assert.equal(g.length, 1);
  assert.equal(g[0].blocks, 3);
  assert.equal(g[0].w, 48);
});

test('connectedRegions separates diagonal contact', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.connectedRegions(blocks(4, 4, [[0, 0], [1, 1]])).length, 2);
});

test('connectedRegions sorts by area then position', function () {
  const v = createContext().window.HonestAngleViewer;
  const g = v.connectedRegions(blocks(6, 6, [[0, 0], [0, 1], [5, 5], [2, 2]]));
  assert.equal(g[0].blocks, 2);
  assert.equal(g[1].x, 32);
});

test('heatmap factor two merges four blocks with mixed ratio', function () {
  const v = createContext().window.HonestAngleViewer;
  const cells = v.heatmap(blocks(4, 4, [[0, 0], [0, 1], [1, 0]]), 2);
  assert.equal(cells.length, 4);
  assert.equal(cells[0].total, 4);
  assert.equal(cells[0].changed, 3);
});

test('heatmap handles partial edge cells', function () {
  const v = createContext().window.HonestAngleViewer;
  const cells = v.heatmap(blocks(3, 3, [[2, 2]]), 2);
  const last = cells[cells.length - 1];
  assert.equal(last.total, 1);
  assert.equal(last.changed, 1);
});

test('heatmap sorts numerically like analysis.py', function () {
  const v = createContext().window.HonestAngleViewer;
  const cells = v.heatmap(blocks(12, 12, []), 1);
  assert.equal(cells.length, 144);
  assert.equal(cells[2].row, 0);
  assert.equal(cells[2].col, 2);  // lexicographic order would give col 10
  assert.equal(cells[11].col, 11);
  assert.ok(cells.every(function (c) { return 'w' in c && 'h' in c && 'ratio' in c && !('x1' in c); }));
});

test('buildReport computes bounding box and grade', function () {
  const v = createContext().window.HonestAngleViewer;
  const rep = v.buildReport(result(4, 4, [[1, 1], [1, 2]]));
  assert.equal(rep.box.x, 16);
  assert.equal(rep.box.w, 32);
  assert.equal(rep.regions.length, 1);
  assert.equal(rep.grade, 'LOCAL');
});

test('buildReport grades verified as CLEAN', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.buildReport(result(3, 3, [])).grade, 'CLEAN');
});

test('buildReport grades full regeneration as TOTAL', function () {
  const v = createContext().window.HonestAngleViewer;
  const all = [];
  for (let r = 0; r < 3; r += 1) for (let c = 0; c < 3; c += 1) all.push([r, c]);
  assert.equal(v.buildReport(result(3, 3, all)).grade, 'TOTAL');
});

test('buildReport counts row and column activity', function () {
  const v = createContext().window.HonestAngleViewer;
  const rep = v.buildReport(result(3, 4, [[0, 0], [0, 1], [2, 3]]));
  assert.equal(rep.rows[0].changed, 2);
  assert.equal(rep.rows[1].changed, 0);
  assert.equal(rep.cols[3].changed, 1);
});

test('render fills stat tiles and region table', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = result(4, 4, [[1, 1], [1, 2]]);
  v.state.orig = { width: 64, height: 64 };
  v.state.check = { width: 64, height: 64 };
  v.state.result = r;
  v.render();
  assert.equal(c.document.getElementById('v-verdict').textContent, 'TAMPERED');
  assert.equal(c.document.getElementById('v-regions').textContent, 1);
  assert.equal(c.document.getElementById('v-grade').textContent, 'LOCAL');
  assert.ok(c.document.getElementById('regions-body').innerHTML.indexOf('x=16') >= 0);
  assert.equal(c.document.getElementById('stats').hidden, false);
  assert.equal(c.document.getElementById('download').disabled, false);
  assert.equal(c.document.getElementById('download-csv').disabled, false);
  assert.ok(c.document.getElementById('status').textContent.indexOf('2 of 16') >= 0);
});

test('render draws overlay rectangles and bounding box', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(4, 4, [[1, 1]]);
  v.render();
  const calls = c.document.getElementById('c-map').ctx.calls;
  assert.ok(calls.some(function (a) { return a[0] === 'fillRect'; }));
  assert.ok(calls.some(function (a) { return a[0] === 'strokeRect'; }));
});

test('render updates aria label for the map', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(4, 4, [[0, 0], [2, 2]]);
  v.render();
  const label = c.document.getElementById('c-map').getAttribute('aria-label');
  assert.ok(label.indexOf('2 connected regions') >= 0 || label.indexOf('2 connected region') >= 0);
});

test('coarsening selector recomputes heatmap cells', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(4, 4, [[0, 0]]);
  v.render();
  const sel = c.document.getElementById('gran');
  sel.value = '2';
  sel.dispatch('change', { target: sel });
  assert.equal(v.state.factor, 2);
  assert.equal(v.state.report.cells.length, 4);
});

test('view mode selector switches to mask without drawImage', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(4, 4, [[0, 0]]);
  v.render();
  const sel = c.document.getElementById('mode');
  sel.value = 'mask';
  sel.dispatch('change', { target: sel });
  const calls = c.document.getElementById('c-map').ctx.calls;
  assert.ok(calls.some(function (a) { return a[0] === 'fillRect'; }));
  assert.equal(v.state.mode, 'mask');
});

test('opacity selector is clamped to the unit interval', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const sel = c.document.getElementById('opacity');
  sel.value = '3';
  sel.dispatch('change', { target: sel });
  assert.equal(v.state.opacity, 1);
});

test('findings include receipt and current digests when present', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(4, 4, [[0, 0]], { image_sha256_receipt: 'abc', image_sha256_now: 'def' });
  v.render();
  const html = c.document.getElementById('findings').innerHTML;
  assert.ok(html.indexOf('abc') >= 0 && html.indexOf('def') >= 0);
});

test('findings escape injected markup', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(2, 2, [], { reason: '<img src=x onerror=alert(1)>' });
  v.render();
  const html = c.document.getElementById('findings').innerHTML;
  assert.ok(html.indexOf('<img src=x') === -1);
  assert.ok(html.indexOf('&lt;img src=x') >= 0);
});

test('clean result reports no changed blocks', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 48, height: 48 };
  v.state.result = result(3, 3, []);
  v.render();
  assert.ok(c.document.getElementById('regions-empty').textContent.indexOf('No changed blocks') >= 0);
  assert.equal(v.state.report.regions.length, 0);
  assert.equal(v.state.report.box, null);
});

test('csvReport emits a deterministic formula safe grid', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.result = result(2, 3, [[0, 1]]);
  const a = v.csvReport(), b = v.csvReport();
  assert.equal(a, b);
  const lines = a.trim().split('\n');
  assert.equal(lines[0], 'row,col,x,y,w,h,matched');
  assert.equal(lines.length, 7);
  assert.equal(lines[2], '0,1,16,0,16,16,0');
  assert.equal(lines[1], '0,0,0,0,16,16,1');
  lines.slice(1).forEach(function (l) {
    l.split(',').forEach(function (cell) {
      assert.ok(!/^[=+\-@]/.test(cell), 'formula char in ' + cell);
    });
  });
});

test('csvCell neutralizes formula prefixes and quotes commas', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.csvCell('=cmd'), "'=cmd");
  assert.equal(v.csvCell('@run'), "'@run");
  assert.equal(v.csvCell('-2'), "'-2");
  assert.equal(v.csvCell('a,b'), '"a,b"');
  assert.equal(v.csvCell('say "hi"'), '"say ""hi"""');
});

test('keyboard shortcuts switch mode and factor', function () {
  const v = createContext().window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(2, 2, [[0, 0]]);
  v.render();
  v.onKey({ key: 'm', target: { tagName: 'DIV' } });
  assert.equal(v.state.mode, 'mask');
  v.onKey({ key: '2', target: { tagName: 'DIV' } });
  assert.equal(v.state.factor, 2);
  v.onKey({ key: 'o', target: { tagName: 'DIV' } });
  assert.equal(v.state.mode, 'overlay');
});

test('keyboard shortcuts skip form controls and modifiers', function () {
  const v = createContext().window.HonestAngleViewer;
  v.state.result = result(2, 2, []);
  v.state.mode = 'overlay';
  ['INPUT', 'SELECT', 'TEXTAREA', 'BUTTON'].forEach(function (tag) {
    v.onKey({ key: 'm', target: { tagName: tag } });
    assert.equal(v.state.mode, 'overlay', tag);
  });
  v.onKey({ key: 'm', target: { tagName: 'DIV', isContentEditable: true } });
  assert.equal(v.state.mode, 'overlay');
  v.onKey({ key: 'm', target: { tagName: 'DIV' }, ctrlKey: true });
  v.onKey({ key: 'm', target: { tagName: 'DIV' }, metaKey: true });
  assert.equal(v.state.mode, 'overlay');
  v.onKey({ key: 'x', target: { tagName: 'DIV' } });
  assert.equal(v.state.mode, 'overlay');
});

test('keys checkbox disables shortcuts and persists', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const box = c.document.getElementById('keys');
  box.checked = false;
  box.dispatch('change', { target: box });
  v.onKey({ key: 'm', target: { tagName: 'DIV' } });
  assert.equal(v.state.mode, 'overlay');
  assert.equal(c.window.localStorage.getItem('ha-keys'), 'off');
  v.setKeys(true);
  v.onKey({ key: 'h', target: { tagName: 'DIV' } });
  assert.equal(v.state.mode, 'heat');
  assert.equal(c.window.localStorage.getItem('ha-keys'), 'on');
});

test('resetView clears stale proof and disables downloads', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(4, 4, [[0, 0]]);
  v.render();
  v.resetView();
  assert.equal(v.state.result, null);
  assert.equal(c.document.getElementById('stats').hidden, true);
  assert.equal(c.document.getElementById('views').hidden, true);
  assert.equal(c.document.getElementById('download').disabled, true);
  assert.equal(c.document.getElementById('download-csv').disabled, true);
  assert.equal(c.document.getElementById('c-map').width, 0);
});

test('markup has no long dashes or disclosure text', function () {
  assert.ok(HTML.indexOf(String.fromCharCode(8212)) === -1);
  assert.ok(HTML.indexOf(String.fromCharCode(8211)) === -1);
  const lower = HTML.toLowerCase();
  ['cl' + 'aude', 'anthr' + 'opic', 'open' + 'ai', 'chat' + 'gpt', 'co' + 'pilot'].forEach(function (s) {
    assert.ok(lower.indexOf(s) === -1, s);
  });
});

test('markup declares a content security policy', function () {
  const m = HTML.match(/Content-Security-Policy" content="([^"]+)"/);
  assert.ok(m, 'CSP meta present');
  assert.ok(m[1].indexOf("default-src 'none'") >= 0);
  assert.ok(m[1].indexOf("connect-src 'none'") >= 0);
});

test('markup has no smooth scrolling', function () {
  assert.ok(HTML.indexOf('scroll-behavior') === -1);
});

test('loadFiles renders a valid proof', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const p = v.loadFiles(fakePng('o.png'), fakePng('c.png'), fakeJsonFile(result(4, 4, [[1, 1]])));
  await p;
  await tick();
  assert.equal(v.state.result.verdict, 'TAMPERED');
  assert.equal(c.document.getElementById('v-changed').textContent, 1);
  assert.equal(c.document.getElementById('status').dataset.kind, 'ok');
});

test('loadFiles fails closed and clears a stale proof', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(4, 4, [[0, 0]]);
  v.render();
  await v.loadFiles(fakePng('o.png'), fakePng('c.png'), fakeJsonFile('{not json'));
  assert.equal(v.state.result, null);
  assert.equal(c.document.getElementById('stats').hidden, true);
  assert.equal(c.document.getElementById('status').dataset.kind, 'error');
  assert.ok(c.document.getElementById('status').textContent.indexOf('Could not load proof') >= 0);
});

test('loadFiles rejects an invalid manifest without rendering', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const bad = result(2, 2, []); bad.blocks_changed = 99;
  await v.loadFiles(fakePng('o.png'), fakePng('c.png'), fakeJsonFile(bad));
  assert.equal(v.state.result, null);
  assert.equal(c.document.getElementById('status').dataset.kind, 'error');
});

test('a slower older load never overwrites a newer one', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  let release;
  const gate = new Promise(function (res) { release = res; });
  const slow = { name: 'slow.json', text: function () { return gate.then(function () { return JSON.stringify(result(2, 2, [[0, 0]])); }); } };
  const fast = { name: 'fast.json', text: function () { return Promise.resolve(JSON.stringify(result(2, 2, []))); } };
  const p1 = v.loadFiles(fakePng('a.png'), fakePng('b.png'), slow);
  const p2 = v.loadFiles(fakePng('a.png'), fakePng('b.png'), fast);
  await p2;
  release();
  await p1;
  await tick();
  assert.equal(v.state.result.verdict, 'VERIFIED');
  assert.equal(v.state.result.blocks_changed, 0);
});

test('loadFiles rejects blocks outside the image', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = result(1, 4, []);
  r.blocks[3].w = 200;  // grid coords stay contiguous; pixel extent exceeds the 128px image
  await v.loadFiles(fakePng('o.png'), fakePng('c.png'), fakeJsonFile(r));
  assert.equal(v.state.result, null);
  assert.equal(c.document.getElementById('status').dataset.kind, 'error');
  assert.ok(c.document.getElementById('status').textContent.indexOf('outside the') >= 0);
});

test('loadFiles rejects images of different sizes', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  c.window._imgDims['blob:c.png'] = { w: 64, h: 64 };
  await v.loadFiles(fakePng('o.png'), fakePng('c.png'), fakeJsonFile(result(2, 2, [])));
  assert.equal(v.state.result, null);
  assert.equal(c.document.getElementById('status').dataset.kind, 'error');
  assert.ok(c.document.getElementById('status').textContent.indexOf('differ in size') >= 0);
});

test('loadFiles accepts a grid that fits inside the dropped image', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  await v.loadFiles(fakePng('o.png'), fakePng('c.png'), fakeJsonFile(result(2, 2, [])));
  assert.ok(v.state.result, 'fitting proof should load');
});

test('loadFiles swaps PNGs to match the committed digests', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = result(2, 2, []);
  r.image_sha256_receipt = '08'.repeat(32);  // digest of marker byte 8
  r.image_sha256_now = '09'.repeat(32);      // digest of marker byte 9
  // Drop order is checked image first: without digest matching it would swap.
  await v.loadFiles(fakePng('check.png', 9), fakePng('orig.png', 8), fakeJsonFile(r));
  assert.equal(v.state.result.verdict, 'VERIFIED');
  assert.equal(v.state.files.orig.name, 'orig.png');
  assert.equal(v.state.files.check.name, 'check.png');
});

test('render shows a non-localized verdict without a map', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = { verdict: 'IMAGE_UNREADABLE', localized: false, reason: 'bad crc',
    blocks_total: 4, blocks_changed: 0, blocks_matched: 0 };
  await v.loadFiles(fakePng('o.png'), fakePng('c.png'), fakeJsonFile(r));
  assert.equal(c.document.getElementById('v-verdict').textContent, 'IMAGE_UNREADABLE');
  assert.equal(c.document.getElementById('stats').hidden, false);
  assert.equal(c.document.getElementById('views').hidden, true);
  assert.equal(c.document.getElementById('report').hidden, true);
  assert.equal(c.document.getElementById('download').disabled, true);
  assert.ok(c.document.getElementById('status').textContent.indexOf('bad crc') >= 0);
});

test('buildReport survives a large changed list', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const n = 150000;
  const bs = [];
  for (let r = 0; r < 500; r += 1) for (let col = 0; col < 300; col += 1) {
    bs.push({ row: r, col: col, x: col * 2, y: r * 2, w: 2, h: 2, matched: false });
  }
  const rep = v.buildReport({ verdict: 'REGENERATED', localized: true, blocks: bs,
    blocks_total: n, blocks_changed: n, tamper_ratio: 1 });
  assert.equal(rep.changed, n);
  assert.equal(rep.box.w, 600);
  assert.equal(rep.regions.length, 1);
});

test('onKey ignores auto repeat', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.onKey({ key: 'm', repeat: true, target: c.document.body });
  assert.equal(v.state.mode, 'overlay');
});

test('resetView clears the map aria label', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const map = c.document.getElementById('c-map');
  map.setAttribute('aria-label', 'stale');
  v.resetView();
  assert.equal(map.getAttribute('aria-label'), undefined);
});

test('loadFiles rejects an oversized results file', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const big = fakeJsonFile(result(2, 2, []), 70 * 1024 * 1024);
  await v.loadFiles(fakePng('o.png'), fakePng('c.png'), big);
  assert.equal(v.state.result, null);
  assert.equal(c.document.getElementById('status').dataset.kind, 'error');
  assert.ok(c.document.getElementById('status').textContent.indexOf('manifest limit') >= 0);
});

test('synthetic sample renders end to end', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.synthetic();
  await tick();
  await tick();
  assert.equal(v.state.result.verdict, 'TAMPERED');
  assert.equal(v.state.result.blocks_changed, 8);
  assert.equal(c.document.getElementById('stats').hidden, false);
});

test('drop without enough files fails closed', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.orig = { width: 64, height: 64 };
  v.state.result = result(2, 2, []);
  v.render();
  const drop = c.document.getElementById('drop');
  drop.dispatch('drop', { dataTransfer: { files: [fakePng('only.png')] } });
  assert.equal(v.state.result, null);
  assert.equal(c.document.getElementById('status').dataset.kind, 'error');
});

/* ===== workbench tests: pure-JS SHA-256, Merkle-v2, lab, custody, presets ===== */

const nodeCrypto = require('node:crypto');

function hexs(n) { return ('0' + n.toString(16)).slice(-2).repeat(32); }
function katLeaves(n) {
  const out = [];
  for (let i = 0; i < n; i += 1) out.push(hexs(i + 1));
  return out;
}

test('sha256hex matches the FIPS 180-4 empty message KAT', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.sha256hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('sha256hex matches the FIPS 180-4 abc KAT', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.sha256hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('sha256hex matches the FIPS 180-4 448-bit KAT', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.sha256hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
});

test('sha256hex matches the million-a FIPS 180-4 KAT', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.sha256hex(new Array(1000001).join('a')),
    'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0');
});

test('sha256hex encodes multibyte UTF-8 correctly', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.sha256hex('ü'), '607474ca475a9724d7360aba71a56d5df77e61350e3f724cfa1f46e857e2d85f');
});

test('sha256hex accepts a Uint8Array byte input', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.sha256hex(new Uint8Array([97, 98, 99])), v.sha256hex('abc'));
});

test('sha256bytes returns exactly 32 bytes', function () {
  const v = createContext().window.HonestAngleViewer;
  const out = v.sha256bytes('x');
  assert.ok(out instanceof Uint8Array);
  assert.equal(out.length, 32);
});

test('sha256hex agrees with node:crypto on varied inputs', function () {
  const v = createContext().window.HonestAngleViewer;
  ['', 'a', 'HonestAngle', 'x'.repeat(55), 'y'.repeat(64), 'z'.repeat(65), 'q'.repeat(1000)].forEach(function (s) {
    assert.equal(v.sha256hex(s), nodeCrypto.createHash('sha256').update(s, 'utf8').digest('hex'), 'input len ' + s.length);
  });
  const buf = new Uint8Array(300);
  for (let i = 0; i < buf.length; i += 1) buf[i] = (i * 37) & 0xFF;
  assert.equal(v.sha256hex(buf), nodeCrypto.createHash('sha256').update(buf).digest('hex'), 'binary buffer');
});

test('hexToBytes and bytesToHex round-trip 32 byte digests', function () {
  const v = createContext().window.HonestAngleViewer;
  const hex = 'ab'.repeat(32);
  assert.equal(v.bytesToHex(v.hexToBytes(hex)), hex);
  assert.equal(v.hexToBytes(hex).length, 32);
});

test('hexToBytes rejects non-hex and odd-length input', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.throws(function () { v.hexToBytes('zz'.repeat(32)); }, /hexadecimal/);
  assert.throws(function () { v.hexToBytes('abc'); }, /hexadecimal/);
});

test('hexToBytes rejects a wrong digest length', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.throws(function () { v.hexToBytes('ab'.repeat(16)); }, /32 bytes/);
  assert.throws(function () { v.hexToBytes('ab'.repeat(64)); }, /32 bytes/);
});

test('bytesToHex emits lowercase two-digit pairs', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.bytesToHex(new Uint8Array([0, 15, 255, 16])), '000fff10');
});

test('merkleRoot matches the single-leaf v2 KAT', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.merkleRoot(katLeaves(1)), '897021e5a109ff0c5c179124735e3ef308434ab61c62b5efb574cc691508d01b');
});

test('merkleRoot matches the two-leaf v2 KAT', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.merkleRoot(katLeaves(2)), 'f8469ba0a5d4c5e4a0cc397ef6570b30ce87de42b8e415d78013c32895454343');
});

test('merkleRoot matches the odd-promotion v2 KAT (3 leaves)', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.merkleRoot(katLeaves(3)), 'b2c90849dd38eb59925d664f429727e48cf644aec67f1f9030733cf035f99df8');
});

test('merkleRoot matches the double-promotion v2 KAT (5 leaves)', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.merkleRoot(katLeaves(5)), '0cef9e71577493f64e4991b60cf88456d5a112808c0cea62ad1195e2a6eb9779');
});

test('merkleRoot matches the mid-level promotion v2 KAT (7 leaves)', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.merkleRoot(katLeaves(7)), '13bb83909d919b17f2a180b314aedad1ef968a29f2f986d37a5ded6039d66c54');
});

test('merkleRoot matches the balanced v2 KAT (8 leaves)', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.merkleRoot(katLeaves(8)), 'b74a7ffcd6d0220ede2dbc31715a2f93bab4530a9cf6da6d8cc12255ce5ebd4c');
});

test('merkleRoot matches the 13-leaf v2 KAT', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.merkleRoot(katLeaves(13)), '03be79f5646dfc91eaea002c0ed9ac1736ef2354034b8371551f32860a8d3001');
});

test('merkleRoot matches the 16-leaf v2 KAT', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.merkleRoot(katLeaves(16)), 'b3319727b2361235364e2f86c587727e9721cc9131bede049d0e227b000abae5');
});

test('merkleRoot accepts leaf dicts as well as hex strings', function () {
  const v = createContext().window.HonestAngleViewer;
  const hexes = katLeaves(4);
  const dicts = hexes.map(function (d) { return { digest: d }; });
  assert.equal(v.merkleRoot(dicts), v.merkleRoot(hexes));
});

test('leafNode applies the 0x00 domain prefix', function () {
  const v = createContext().window.HonestAngleViewer;
  const d = hexs(7);
  const node = v.leafNode(d);
  assert.equal(node.length, 32);
  assert.notEqual(v.bytesToHex(node), d);
});

test('single-leaf root is the count-wrapped leaf node, never bare', function () {
  const v = createContext().window.HonestAngleViewer;
  const d = hexs(7);
  assert.notEqual(v.merkleRoot([d]), v.bytesToHex(v.leafNode(d)));
  assert.notEqual(v.merkleRoot([d]), d);
});

test('proof length varies by index on an odd tree', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(7);
  assert.ok(v.merkleProof(leaves, 6).length < v.merkleProof(leaves, 4).length);
});

test('auditProof marks promoted levels for the odd tail', function () {
  const v = createContext().window.HonestAngleViewer;
  const trail = v.auditProof(katLeaves(7), 6);
  const promoted = trail.steps.filter(function (s) { return s.sibling_side === 'promoted'; });
  assert.ok(promoted.length >= 1);
  promoted.forEach(function (s) {
    assert.equal(s.sibling, null);
    assert.equal(s.before, s.after);
  });
});

test('every index verifies on an 8 leaf tree', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(8), root = v.merkleRoot(leaves);
  for (let i = 0; i < 8; i += 1) {
    assert.ok(v.verifyProofAt(leaves[i], v.merkleProof(leaves, i), root, i, 8), 'leaf ' + i);
  }
});

test('every index verifies on the lab receipt tree', function () {
  const v = createContext().window.HonestAngleViewer;
  const commit = v.labCommit();
  const leaves = commit.receipt.leaf_digests, root = commit.receipt.merkle_root;
  for (let i = 0; i < leaves.length; i += 1) {
    assert.ok(v.verifyProofAt(leaves[i], v.merkleProof(leaves, i), root, i, leaves.length), 'leaf ' + i);
  }
});

test('auditProof is self-consistent and ends at the committed root', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(9);
  const trail = v.auditProof(leaves, 3);
  assert.equal(trail.valid, true);
  assert.equal(trail.computed_root, trail.expected_root);
  assert.equal(trail.leaf_count, 9);
});

test('auditProof steps form a continuous hash chain', function () {
  const v = createContext().window.HonestAngleViewer;
  const trail = v.auditProof(katLeaves(13), 9);
  for (let i = 1; i < trail.steps.length; i += 1) {
    assert.equal(trail.steps[i].before, trail.steps[i - 1].after, 'level ' + i);
  }
});

test('a swapped sibling digest fails proof verification', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(8), root = v.merkleRoot(leaves);
  const proof = v.merkleProof(leaves, 0);
  proof[0] = 'ff'.repeat(32);
  assert.equal(v.verifyProofAt(leaves[0], proof, root, 0, 8), false);
});

test('a swapped leaf fails proof verification', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(8), root = v.merkleRoot(leaves);
  assert.equal(v.verifyProofAt(leaves[1], v.merkleProof(leaves, 0), root, 0, 8), false);
});

test('a wrong position fails proof verification', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(8), root = v.merkleRoot(leaves);
  assert.equal(v.verifyProofAt(leaves[2], v.merkleProof(leaves, 2), root, 3, 8), false);
});

test('a proof cannot replay under a different count', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(8), root = v.merkleRoot(leaves);
  /* The count-bound root plus the length check refuse every cross-count
     claim: either the walk consumes a different number of siblings and
     throws, or the wrapped root differs. A true return is the only failure. */
  const proof = v.merkleProof(leaves, 0);
  let accepted = true;
  try { accepted = v.verifyProofAt(leaves[0], proof, root, 0, 4); }
  catch (e) { accepted = false; }
  assert.equal(accepted, false);
});

test('a truncated proof is refused as too short', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(8), root = v.merkleRoot(leaves);
  assert.throws(function () {
    v.verifyProofAt(leaves[0], v.merkleProof(leaves, 0).slice(0, -1), root, 0, 8);
  }, /too short/);
});

test('an overlong proof is refused', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(8), root = v.merkleRoot(leaves);
  const proof = v.merkleProof(leaves, 0).concat(['ab'.repeat(32)]);
  assert.throws(function () { v.verifyProofAt(leaves[0], proof, root, 0, 8); }, /entries/);
});

test('an out of range index throws instead of verifying', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(4), root = v.merkleRoot(leaves);
  assert.throws(function () {
    v.verifyProofAt(leaves[3], v.merkleProof(leaves, 3), root, 4, 4);
  }, /out of range/);
});

test('a missing leaf count throws under v2', function () {
  const v = createContext().window.HonestAngleViewer;
  const leaves = katLeaves(4), root = v.merkleRoot(leaves);
  assert.throws(function () { v.verifyProofAt(leaves[0], [], root, 0); }, /leaf_count/);
});

test('merkleRoot refuses an empty leaf list', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.throws(function () { v.merkleRoot([]); }, /no leaves/);
});

test('merkleProof refuses an out of range index', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.throws(function () { v.merkleProof(katLeaves(4), 9); }, /out of range/);
});

test('canonical JSON sorts keys and compacts like Python', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.canonJson({ b: 1, a: [2, 'x'], c: null }), '{"a":[2,"x"],"b":1,"c":null}');
});

test('canonical JSON matches the Python reference byte for byte', function () {
  const v = createContext().window.HonestAngleViewer;
  const body = { tool: 'honestangle', tool_version: '2.2.0', algorithm: 'sha256-block-merkle-v2',
    image_sha256: hexs(9), width: 128, height: 128, channels: 4, block_size: 16,
    block_count: 64, merkle_root: hexs(8), leaf_digests: [hexs(1), hexs(2)],
    note: 'lab', grid_rows: 8, grid_cols: 8, leaf_digest_sha256: hexs(7),
    created_utc: '2026-01-01T00:00:00Z' };
  assert.equal(v.canonJson(body),
    '{"algorithm":"sha256-block-merkle-v2","block_count":64,"block_size":16,"channels":4,"created_utc":"2026-01-01T00:00:00Z","grid_cols":8,"grid_rows":8,"height":128,"image_sha256":"0909090909090909090909090909090909090909090909090909090909090909","leaf_digest_sha256":"0707070707070707070707070707070707070707070707070707070707070707","leaf_digests":["0101010101010101010101010101010101010101010101010101010101010101","0202020202020202020202020202020202020202020202020202020202020202"],"merkle_root":"0808080808080808080808080808080808080808080808080808080808080808","note":"lab","tool":"honestangle","tool_version":"2.2.0","width":128}');
});

test('canonical JSON refuses non-finite numbers', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.throws(function () { v.canonJson({ x: NaN }); }, /finite/);
  assert.throws(function () { v.canonJson({ x: Infinity }); }, /finite/);
});

test('canonical seals cover a key named __proto__ instead of dropping it', function () {
  const v = createContext().window.HonestAngleViewer;
  const body = JSON.parse('{"__proto__":5,"tool":"honestangle"}');
  const expected = v.sha256hex(v.canonJson(body));
  v.sealReceiptBody(body);
  assert.equal(body.receipt_sha256, expected);
  assert.equal(v.receiptIntact(body), true);
  body.__proto__ = 6;
  assert.equal(v.receiptIntact(body), false);
});

test('custody seal verification covers a key named __proto__', function () {
  const v = createContext().window.HonestAngleViewer;
  v.custodyAdd({ asset: 'x', verdict: 'VERIFIED', blocks_total: 1, blocks_changed: 0 });
  const rep = JSON.parse(v.custodyJsonText());
  Object.defineProperty(rep, '__proto__', { value: { injected: true }, enumerable: true, configurable: true, writable: true });
  const text = JSON.stringify(rep);
  assert.equal(v.custodyVerify(text).ok, false);
});

test('sealReceiptBody matches the Python seal KAT', function () {
  const v = createContext().window.HonestAngleViewer;
  const body = { tool: 'honestangle', tool_version: '2.2.0', algorithm: 'sha256-block-merkle-v2',
    image_sha256: hexs(9), width: 128, height: 128, channels: 4, block_size: 16,
    block_count: 64, merkle_root: hexs(8), leaf_digests: [hexs(1), hexs(2)],
    note: 'lab', grid_rows: 8, grid_cols: 8, leaf_digest_sha256: hexs(7),
    created_utc: '2026-01-01T00:00:00Z' };
  v.sealReceiptBody(body);
  assert.equal(body.receipt_sha256, '3491b199c90f87ee246f455eb8eda1568985ab2a21fbf1b8ed3270bd67eef53b');
});

test('receiptIntact accepts a freshly sealed lab receipt', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.receiptIntact(v.labCommit().receipt), true);
});

test('receiptIntact fails when any field is mutated', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.labCommit().receipt;
  r.note = 'changed';
  assert.equal(v.receiptIntact(r), false);
});

test('receiptIntact fails when the seal is missing', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.labCommit().receipt;
  delete r.receipt_sha256;
  assert.equal(v.receiptIntact(r), false);
});

test('validateReceiptShape accepts the lab receipt', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.validateReceiptShape(v.labCommit().receipt).length, 0);
});

test('validateReceiptShape names a missing field', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.labCommit().receipt;
  delete r.merkle_root;
  assert.ok(v.validateReceiptShape(r).join(' ').indexOf('missing field: merkle_root') >= 0);
});

test('validateReceiptShape rejects a malformed hex digest', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.labCommit().receipt;
  r.image_sha256 = 'xy';
  assert.ok(v.validateReceiptShape(r).join(' ').indexOf('image_sha256') >= 0);
});

test('validateReceiptShape rejects grid math disagreement', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.labCommit().receipt;
  r.block_count = 63;
  r.leaf_digests = r.leaf_digests.slice(0, 63);
  assert.ok(v.validateReceiptShape(r).join(' ').indexOf('grid') >= 0);
});

test('validateReceiptShape rejects a foreign tool name', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.labCommit().receipt;
  r.tool = 'other';
  assert.ok(v.validateReceiptShape(r).join(' ').indexOf('unexpected tool') >= 0);
});

test('receiptValidationErrors names an altered leaf list', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.labCommit().receipt;
  r.leaf_digests[0] = 'ab'.repeat(32);
  assert.ok(v.receiptValidationErrors(r).join(' ').indexOf('leaf_digests were altered') >= 0);
});

test('receiptValidationErrors names a canonical body mismatch', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.labCommit().receipt;
  r.created_utc = '1999-12-31T23:59:59Z';
  assert.ok(v.receiptValidationErrors(r).join(' ').indexOf('canonical body') >= 0);
});

test('receiptValidationErrors reports a missing seal', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.labCommit().receipt;
  delete r.receipt_sha256;
  assert.equal(v.receiptValidationErrors(r).join('|'), 'receipt_sha256 is missing');
});

test('labCommit builds a 64 leaf v2 receipt that stays intact', function () {
  const v = createContext().window.HonestAngleViewer;
  const c = v.labCommit();
  assert.equal(c.receipt.leaf_digests.length, 64);
  assert.equal(c.receipt.block_count, 64);
  assert.equal(c.receipt.algorithm, 'sha256-block-merkle-v2');
  assert.equal(c.receipt.grid_rows, 8);
  assert.equal(c.receipt.grid_cols, 8);
  assert.equal(v.receiptIntact(c.receipt), true);
});

test('labScene is deterministic byte for byte', function () {
  const v = createContext().window.HonestAngleViewer;
  const a = v.labScene(128, 128, 4), b = v.labScene(128, 128, 4);
  assert.equal(a.length, 128 * 128 * 4);
  assert.ok(a.every(function (x, i) { return x === b[i]; }));
});

test('labScene rasters are fully opaque', function () {
  const v = createContext().window.HonestAngleViewer;
  const px = v.labScene(32, 32, 4);
  for (let i = 3; i < px.length; i += 4) assert.equal(px[i], 255);
});

test('labEditRegion only rewrites inside its rectangle', function () {
  const v = createContext().window.HonestAngleViewer;
  const px = v.labScene(64, 64, 4);
  const ed = v.labEditRegion(px, 64, 64, 4, 10, 10, 20, 20);
  let inside = 0, outside = 0;
  for (let y = 0; y < 64; y += 1) for (let x = 0; x < 64; x += 1) {
    const i = (y * 64 + x) * 4;
    const hit = x >= 10 && x < 30 && y >= 10 && y < 30;
    if (ed[i] !== px[i] && hit) inside += 1;
    if (ed[i] !== px[i] && !hit) outside += 1;
  }
  assert.ok(inside > 0);
  assert.equal(outside, 0);
  assert.ok(px.every(function (x, i) { return x === v.labScene(64, 64, 4)[i]; }), 'input left untouched');
});

test('labDrift remaps every channel value', function () {
  const v = createContext().window.HonestAngleViewer;
  const px = v.labScene(32, 32, 4);
  const dr = v.labDrift(px, 4);
  for (let i = 0; i < px.length; i += 4) {
    assert.notEqual(dr[i], px[i]);
    assert.notEqual(dr[i + 1], px[i + 1]);
    assert.notEqual(dr[i + 2], px[i + 2]);
    assert.equal(dr[i + 3], px[i + 3]);
  }
});

test('labCrop copies the top-left window', function () {
  const v = createContext().window.HonestAngleViewer;
  const px = v.labScene(128, 128, 4);
  const cr = v.labCrop(px, 128, 128, 4, 96, 80);
  assert.equal(cr.length, 96 * 80 * 4);
  assert.equal(cr[0], px[0]);
});

test('labVerifyRaster returns VERIFIED on identical pixels', function () {
  const v = createContext().window.HonestAngleViewer;
  const c = v.labCommit();
  const res = v.labVerifyRaster(c.pixels, 128, 128, 4, c.receipt);
  assert.equal(res.verdict, 'VERIFIED');
  assert.equal(res.blocks_changed, 0);
  assert.equal(res.blocks_total, 64);
  assert.equal(res.image_sha256_now, c.receipt.image_sha256);
});

test('labVerifyRaster localizes a splice with per-tile digests', function () {
  const v = createContext().window.HonestAngleViewer;
  const c = v.labCommit();
  const px2 = v.labEditRegion(c.pixels, 128, 128, 4, 32, 32, 64, 48);
  const res = v.labVerifyRaster(px2, 128, 128, 4, c.receipt);
  assert.equal(res.verdict, 'TAMPERED');
  assert.equal(res.blocks_changed, 12);
  const b = res.blocks[20];
  assert.equal(b.matched, false);
  assert.ok(/^[0-9a-f]{64}$/.test(b.expect));
  assert.ok(/^[0-9a-f]{64}$/.test(b.actual));
  assert.notEqual(b.expect, b.actual);
  const m = res.blocks[0];
  assert.equal(m.expect, m.actual);
});

test('labVerifyRaster reports REGENERATED on a global drift', function () {
  const v = createContext().window.HonestAngleViewer;
  const c = v.labCommit();
  const res = v.labVerifyRaster(v.labDrift(c.pixels, 4), 128, 128, 4, c.receipt);
  assert.equal(res.verdict, 'REGENERATED');
  assert.equal(res.blocks_changed, 64);
});

test('labVerifyRaster reports DIMENSIONS_MISMATCH before block math', function () {
  const v = createContext().window.HonestAngleViewer;
  const c = v.labCommit();
  const res = v.labVerifyRaster(v.labCrop(c.pixels, 128, 128, 4, 96, 80), 96, 80, 4, c.receipt);
  assert.equal(res.verdict, 'DIMENSIONS_MISMATCH');
  assert.ok(res.reason.indexOf('96x80') >= 0 && res.reason.indexOf('128x128') >= 0);
});

test('labVerifyRaster refuses a malformed receipt', function () {
  const v = createContext().window.HonestAngleViewer;
  const c = v.labCommit();
  const bad = JSON.parse(JSON.stringify(c.receipt));
  delete bad.leaf_digests;
  const res = v.labVerifyRaster(c.pixels, 128, 128, 4, bad);
  assert.equal(res.verdict, 'RECEIPT_INVALID');
  assert.ok(res.reason.indexOf('malformed receipt') >= 0);
});

test('labVerifyRaster refuses a resealed forged bundle at the root', function () {
  const v = createContext().window.HonestAngleViewer;
  const c = v.labCommit();
  const forged = JSON.parse(JSON.stringify(c.receipt));
  forged.leaf_digests[3] = 'aa'.repeat(32);
  forged.leaf_digest_sha256 = v.sha256hex(forged.leaf_digests.join(''));
  v.sealReceiptBody(forged);
  assert.equal(v.receiptIntact(forged), true);
  const res = v.labVerifyRaster(c.pixels, 128, 128, 4, forged);
  assert.equal(res.verdict, 'RECEIPT_INVALID');
  assert.ok(res.reason.indexOf('Merkle root') >= 0);
});

test('labVerifyRaster refuses an unsealed receipt edit', function () {
  const v = createContext().window.HonestAngleViewer;
  const c = v.labCommit();
  const r = JSON.parse(JSON.stringify(c.receipt));
  r.created_utc = '1999-12-31T23:59:59Z';
  const res = v.labVerifyRaster(c.pixels, 128, 128, 4, r);
  assert.equal(res.verdict, 'RECEIPT_INVALID');
  assert.ok(res.reason.indexOf('self-integrity') >= 0);
});

test('runScenario authentic verifies and renders the grid', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = v.runScenario('authentic');
  assert.equal(r.verdict, 'VERIFIED');
  assert.equal(c.document.getElementById('lab-verdict').textContent, 'VERIFIED');
  assert.ok(c.document.getElementById('lab-stats').textContent.indexOf('64 / 64') >= 0);
  assert.equal(c.document.getElementById('lab-head').hidden, false);
  assert.equal(c.document.getElementById('lab-body').hidden, false);
});

test('runScenario splice shows 12 of 64 tiles changed', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = v.runScenario('splice');
  assert.equal(r.verdict, 'TAMPERED');
  assert.equal(r.blocks_changed, 12);
  assert.ok(c.document.getElementById('lab-stats').textContent.indexOf('18.75') >= 0);
  const aria = c.document.getElementById('lab-grid').getAttribute('aria-label');
  assert.ok(aria.indexOf('12 of 64') >= 0);
});

test('runScenario regrade shows a full-frame divergence', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = v.runScenario('regrade');
  assert.equal(r.verdict, 'REGENERATED');
  assert.equal(r.blocks_changed, 64);
  assert.equal(r.tamper_ratio, 1);
});

test('runScenario crop refuses before block comparison', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = v.runScenario('crop');
  assert.equal(r.verdict, 'DIMENSIONS_MISMATCH');
  assert.equal(r.localized, false);
  const aria = c.document.getElementById('lab-grid').getAttribute('aria-label');
  assert.ok(aria.indexOf('refused before block comparison') >= 0);
});

test('runScenario merkle reports a rejected forged bundle and claim', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = v.runScenario('merkle');
  assert.equal(r.verdict, 'RECEIPT_INVALID');
  assert.equal(v.state.lab.check.extra.forgedOk, false);
  const explain = c.document.getElementById('lab-explain').textContent;
  assert.ok(explain.indexOf('REJECTED') >= 0);
  assert.ok(explain.indexOf('Field report') >= 0);
});

test('runScenario receipt names the tampered metadata', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = v.runScenario('receipt');
  assert.equal(r.verdict, 'RECEIPT_INVALID');
  const explain = c.document.getElementById('lab-explain').textContent;
  assert.ok(explain.indexOf('canonical body') >= 0);
});

test('runScenario returns null for an unknown id', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.runScenario('nonsense'), null);
});

test('runScenario bookmarks itself in the URL hash', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('splice');
  assert.equal(c.window._lastHash, '#ha=splice');
});

test('runAllScenarios runs all six and logs custody', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const before = v.state.custody.length;
  const results = v.runAllScenarios();
  assert.equal(results.length, 6);
  assert.equal(results.map(function (r) { return r.verdict; }).join('|'),
    'VERIFIED|TAMPERED|REGENERATED|DIMENSIONS_MISMATCH|RECEIPT_INVALID|RECEIPT_INVALID');
  assert.equal(v.state.custody.length, before + 6);
});

test('the active scenario button is marked', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('crop');
  assert.equal(c.document.getElementById('scen-crop').classList.contains('on'), true);
  assert.equal(c.document.getElementById('scen-splice').classList.contains('on'), false);
});

test('scenario buttons run their scenario on click', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  c.document.getElementById('scen-splice').click();
  assert.equal(v.state.lab.scen.id, 'splice');
});

test('the run all button runs every scenario', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  c.document.getElementById('scen-runall').click();
  assert.equal(v.state.lab.scen.id, 'receipt');
  assert.ok(v.state.custody.length >= 6);
});

test('inspectTile returns digests, status and the audit path', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('splice');
  const d = v.inspectTile(20);
  assert.equal(d.row, 2);
  assert.equal(d.col, 4);
  assert.equal(d.matched, false);
  assert.equal(d.expectedOk, true);
  assert.equal(d.actualOk, false);
  assert.ok(d.path.length >= 5);
});

test('inspectTile on a matched tile verifies both digests', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('splice');
  const d = v.inspectTile(5);
  assert.equal(d.matched, true);
  assert.equal(d.expectedOk, true);
  assert.equal(d.actualOk, true);
});

test('inspectTile renders the inspector panel with tile facts', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('splice');
  v.inspectTile(20);
  const html = c.document.getElementById('lab-inspector').innerHTML;
  assert.ok(html.indexOf('Tile (2, 4)') >= 0);
  assert.ok(html.indexOf('CHANGED') >= 0);
  assert.ok(html.indexOf('expected leaf') >= 0);
  assert.ok(html.indexOf('presented leaf') >= 0);
  assert.ok(html.indexOf('sibling') >= 0);
  assert.equal(c.document.getElementById('lab-inspector').hidden, false);
});

test('inspectTile shows the presented leaf rejection for a changed tile', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('splice');
  v.inspectTile(20);
  const html = c.document.getElementById('lab-inspector').innerHTML;
  assert.ok(html.indexOf('presented leaf under the same path: REJECTED') >= 0);
});

test('inspectTile returns null without a localized result', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('crop');
  assert.equal(v.inspectTile(0), null);
});

test('inspectTile returns null for an out of range tile', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('splice');
  assert.equal(v.inspectTile(999), null);
});

test('a grid click maps to the right tile through canvas coordinates', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('splice');
  const grid = c.document.getElementById('lab-grid');
  grid.dispatch('click', { clientX: 4 * 16 + 8, clientY: 2 * 16 + 8 });
  assert.equal(v.state.lab.sel, 20);
});

test('grid clicks are ignored for non-localized results', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('crop');
  const grid = c.document.getElementById('lab-grid');
  grid.dispatch('click', { clientX: 10, clientY: 10 });
  assert.equal(v.state.lab.sel, null);
});

test('lab grid is keyboard operable with Enter and arrow keys', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('splice');
  const grid = c.document.getElementById('lab-grid');
  grid.dispatch('keydown', { key: 'Enter' });
  assert.equal(v.state.lab.sel, 0);
  grid.dispatch('keydown', { key: 'ArrowDown' });
  assert.equal(v.state.lab.sel, 8);
  grid.dispatch('keydown', { key: 'ArrowRight' });
  assert.equal(v.state.lab.sel, 9);
  assert.equal(c.document.getElementById('lab-inspector').hidden, false);
});

test('lab grid arrow keys are ignored for non-localized results', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('crop');
  const grid = c.document.getElementById('lab-grid');
  grid.dispatch('keydown', { key: 'Enter' });
  assert.equal(v.state.lab.sel, null);
});

test('the lab rasters are drawn to their canvases', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runScenario('splice');
  const orig = c.document.getElementById('lab-orig');
  assert.equal(orig.width, 128);
  assert.equal(orig.height, 128);
  assert.ok(orig.ctx.calls.some(function (a) { return a[0] === 'putImageData'; }));
  const chk = c.document.getElementById('lab-check');
  assert.ok(chk.ctx.calls.some(function (a) { return a[0] === 'putImageData'; }));
});

test('blockGrid covers each pixel exactly once on odd sizes', function () {
  const v = createContext().window.HonestAngleViewer;
  const grid = v.blockGrid(37, 29, 16);
  assert.equal(grid.length, 6);
  const cover = {};
  grid.forEach(function (b) {
    for (let y = b.y; y < b.y + b.h; y += 1) for (let x = b.x; x < b.x + b.w; x += 1) {
      const k = y * 37 + x;
      assert.ok(!cover[k], 'pixel covered twice');
      cover[k] = true;
    }
  });
  assert.equal(Object.keys(cover).length, 37 * 29);
});

test('blockGrid edge blocks take the partial size', function () {
  const v = createContext().window.HonestAngleViewer;
  const grid = v.blockGrid(37, 29, 16);
  const last = grid[grid.length - 1];
  assert.equal(last.w, 5);
  assert.equal(last.h, 13);
});

test('blockGrid rejects invalid dimensions and non-finite values', function () {
  const v = createContext().window.HonestAngleViewer;
  [[0, 10, 16], [10, 0, 16], [-1, 10, 16], [10, -1, 16],
   [NaN, 10, 16], [10, NaN, 16], [Infinity, 10, 16], [10, 10, 1.5]].forEach(function (args) {
    assert.throws(function () { v.blockGrid(args[0], args[1], args[2]); }, /positive integer/);
  });
});

test('imageLeaves digests every block in scan order', function () {
  const v = createContext().window.HonestAngleViewer;
  const px = v.labScene(48, 32, 4);
  const leaves = v.imageLeaves(px, 48, 32, 4, 16);
  assert.equal(leaves.length, 6);
  assert.equal(leaves[0].row, 0);
  assert.equal(leaves[2].col, 2);
  leaves.forEach(function (l) { assert.ok(/^[0-9a-f]{64}$/.test(l.digest)); });
});

test('custody entries gain a sequence number', function () {
  const v = createContext().window.HonestAngleViewer;
  const n = v.state.custody.length;
  const e = v.custodyAdd({ asset: 'x', verdict: 'VERIFIED' });
  assert.equal(e.seq, n + 1);
  assert.equal(v.state.custody[v.state.custody.length - 1].seq, e.seq);
});

test('custody table renders one row per entry', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const rows = (c.document.getElementById('custody-body').innerHTML.match(/<tr>/g) || []).length;
  assert.equal(rows, v.state.custody.length);
});

test('custody empty note hides once entries exist', function () {
  const c = createContext();
  assert.equal(c.document.getElementById('custody-empty').hidden, true);
});

test('custody summary counts flagged attack classes', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.runAllScenarios();
  const text = c.document.getElementById('custody-summary').textContent;
  assert.ok(text.indexOf('5 of 5') >= 0, text);
});

test('custodyBody carries the report schema', function () {
  const v = createContext().window.HonestAngleViewer;
  const b = v.custodyBody();
  assert.equal(b.report, 'honestangle-custody-report');
  assert.equal(b.algorithm, 'sha256-block-merkle-v2');
  assert.ok(Array.isArray(b.entries));
});

test('the sealed report carries a hex64 seal', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.ok(/^[0-9a-f]{64}$/.test(v.custodySealedReport().report_sha256));
});

test('the custody seal is deterministic for the same entries', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.custodySealedReport().report_sha256, v.custodySealedReport().report_sha256);
});

test('the custody seal changes when an entry is added', function () {
  const v = createContext().window.HonestAngleViewer;
  const a = v.custodySealedReport().report_sha256;
  v.custodyAdd({ asset: 'z', verdict: 'TAMPERED', blocks_total: 4, blocks_changed: 1, tamper_ratio: 0.25, merkle_root: '00' });
  assert.notEqual(v.custodySealedReport().report_sha256, a);
});

test('the exported report JSON replays its own seal', function () {
  const v = createContext().window.HonestAngleViewer;
  const r = v.custodyVerify(v.custodyJsonText());
  assert.equal(r.ok, true);
  assert.ok(r.entries >= 1);
});

test('custody CSV carries a header, one row per entry and stays formula-safe', function () {
  const v = createContext().window.HonestAngleViewer;
  const text = v.custodyCsvText();
  const lines = text.trim().split('\n');
  assert.equal(lines[0], 'seq,asset,scenario,verdict,blocks_total,blocks_changed,tamper_ratio,merkle_root,report_sha256');
  assert.equal(lines.length, v.state.custody.length + 1);
  lines.slice(1).forEach(function (l) {
    l.split(',').forEach(function (cell) {
      assert.ok(!/^[=+\-@]/.test(cell), 'formula char in ' + cell);
    });
  });
});

test('custody Markdown lists the seal and every entry', function () {
  const v = createContext().window.HonestAngleViewer;
  const md = v.custodyMdText();
  assert.ok(md.indexOf('Seal sha256: ' + v.custodySealedReport().report_sha256) >= 0);
  assert.ok(md.indexOf('| # | Asset |') >= 0);
  assert.ok(md.indexOf('not a CA signature') >= 0);
});

test('custody Markdown escapes pipes markup and newlines in entry text', function () {
  const v = createContext().window.HonestAngleViewer;
  v.custodyAdd({ asset: 'file', scenario: 'pipe | <tag>\nnext', verdict: 'TAMPERED',
    blocks_total: 4, blocks_changed: 1, tamper_ratio: 0.25, merkle_root: '00' });
  const md = v.custodyMdText();
  assert.ok(md.indexOf('pipe \\| &lt;tag&gt; next') >= 0, md);
  assert.ok(md.indexOf('pipe | <tag>') === -1, md);
});

test('custodyVerify accepts a genuine export', function () {
  const v = createContext().window.HonestAngleViewer;
  v.runAllScenarios();
  assert.equal(v.custodyVerify(v.custodyJsonText()).ok, true);
});

test('custodyVerify rejects a tampered verdict', function () {
  const v = createContext().window.HonestAngleViewer;
  const rep = v.custodySealedReport();
  rep.entries[0].verdict = 'REGENERATED';
  const r = v.custodyVerify(JSON.stringify(rep));
  assert.equal(r.ok, false);
  assert.ok(r.reason.indexOf('seal mismatch') >= 0);
});

test('custodyVerify rejects non-JSON input', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.custodyVerify('{not json').ok, false);
});

test('custodyVerify rejects a missing seal', function () {
  const v = createContext().window.HonestAngleViewer;
  const rep = v.custodyBody();
  const r = v.custodyVerify(JSON.stringify(rep));
  assert.equal(r.ok, false);
  assert.ok(r.reason.indexOf('report_sha256') >= 0);
});

test('custodyVerify rejects a missing entries array', function () {
  const v = createContext().window.HonestAngleViewer;
  const rep = { report_sha256: 'ab'.repeat(32) };
  const r = v.custodyVerify(JSON.stringify(rep));
  assert.equal(r.ok, false);
  assert.ok(r.reason.indexOf('entries') >= 0);
});

test('custodyVerifyUi reports when nothing was exported or pasted', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  c.document.getElementById('custody-in').value = '';
  v.state.lastReport = null;
  assert.equal(v.custodyVerifyUi(), null);
  assert.ok(c.document.getElementById('custody-out').textContent.indexOf('Nothing to verify') >= 0);
});

test('custodyVerifyUi validates a pasted report', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  c.document.getElementById('custody-in').value = v.custodyJsonText();
  const r = v.custodyVerifyUi();
  assert.equal(r.ok, true);
  assert.ok(c.document.getElementById('custody-out').innerHTML.indexOf('SEAL VALID') >= 0);
});

test('custodyVerifyUi falls back to the last export', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  v.state.lastReport = v.custodyJsonText();
  c.document.getElementById('custody-in').value = '';
  assert.equal(v.custodyVerifyUi().ok, true);
});

test('custodyTamperDemo flips an entry and shows the mismatch', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const r = v.custodyTamperDemo();
  assert.equal(r.ok, false);
  const out = c.document.getElementById('custody-out').innerHTML;
  assert.ok(out.indexOf('SEAL MISMATCH') >= 0);
  assert.ok(c.document.getElementById('custody-in').value.length > 10);
});

test('custodyExport returns the JSON text and records it', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const text = v.custodyExport('json');
  assert.equal(text, v.state.lastReport);
  assert.equal(v.custodyVerify(text).ok, true);
});

test('custodyExport csv returns CSV text', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const text = v.custodyExport('csv');
  assert.ok(text.indexOf('seq,asset') === 0);
});

test('custodyExport md returns Markdown text', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const text = v.custodyExport('md');
  assert.ok(text.indexOf('# HonestAngle verification report') === 0);
});

test('loaded proofs join the custody chain', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const n = v.state.custody.length;
  await v.loadFiles(fakePng('o.png'), fakePng('c.png'), fakeJsonFile(result(2, 2, [[0, 0]])));
  assert.equal(v.state.custody.length, n + 1);
  assert.equal(v.state.custody[v.state.custody.length - 1].asset, 'file');
});

test('the synthetic sample joins the custody chain', async function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const n = v.state.custody.length;
  v.synthetic();
  await tick();
  await tick();
  assert.equal(v.state.custody.length, n + 1);
  assert.equal(v.state.custody[v.state.custody.length - 1].asset, 'sample');
});

test('encodePreset formats the scenario hash', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.encodePreset('splice'), '#ha=splice');
});

test('decodePreset round-trips every scenario id', function () {
  const v = createContext().window.HonestAngleViewer;
  ['authentic', 'splice', 'regrade', 'crop', 'merkle', 'receipt'].forEach(function (id) {
    assert.equal(v.decodePreset(v.encodePreset(id)), id);
  });
});

test('decodePreset rejects unknown and malformed hashes', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.decodePreset('#ha=nonsense'), null);
  assert.equal(v.decodePreset('#other'), null);
  assert.equal(v.decodePreset(''), null);
  assert.equal(v.decodePreset(null), null);
});

test('the page auto-runs authentic at startup', function () {
  const v = createContext().window.HonestAngleViewer;
  assert.equal(v.state.lab.scen.id, 'authentic');
  assert.equal(v.state.lab.result.verdict, 'VERIFIED');
});

test('a #ha preset selects its scenario at startup', function () {
  const c = createContext({ hash: '#ha=regrade' });
  const v = c.window.HonestAngleViewer;
  assert.equal(v.state.lab.scen.id, 'regrade');
  assert.equal(v.state.lab.result.verdict, 'REGENERATED');
});

test('an invalid #ha preset falls back to authentic', function () {
  const c = createContext({ hash: '#ha=bogus' });
  const v = c.window.HonestAngleViewer;
  assert.equal(v.state.lab.scen.id, 'authentic');
});

test('applyPresetHash replays a set hash', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  c.window.location.hash = '#ha=crop';
  assert.equal(v.applyPresetHash(), 'crop');
  assert.equal(v.state.lab.result.verdict, 'DIMENSIONS_MISMATCH');
});

test('selfTests returns at least 24 named checks', function () {
  const v = createContext().window.HonestAngleViewer;
  const st = v.selfTests();
  assert.ok(st.length >= 24, 'only ' + st.length);
  st.forEach(function (r) { assert.ok(typeof r.name === 'string' && r.name.length > 3); });
});

test('every self-test passes', function () {
  const v = createContext().window.HonestAngleViewer;
  const fails = v.selfTests().filter(function (r) { return !r.ok; });
  assert.equal(fails.map(function (r) { return r.name + ': ' + r.detail; }).join(' | '), '');
});

test('renderSelfTests lists each check with pass marks', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const st = v.renderSelfTests();
  const html = c.document.getElementById('selftest-body').innerHTML;
  assert.equal((html.match(/li class="pass"/g) || []).length, st.length);
});

test('renderSelfTests writes the pass count summary', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  const st = v.renderSelfTests();
  assert.equal(c.document.getElementById('selftest-summary').textContent,
    st.length + ' / ' + st.length + ' passed');
});

test('the self-test button runs the suite', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  c.document.getElementById('selftest-run').click();
  assert.ok(c.document.getElementById('selftest-summary').textContent.indexOf('passed') >= 0);
});

test('self-tests cover the required proof areas', function () {
  const v = createContext().window.HonestAngleViewer;
  const names = v.selfTests().map(function (r) { return r.name; }).join(' | ');
  ['SHA-256', 'Merkle-v2', 'flip', 'phantom', 'Localized', 'Canonical', 'CSV', 'Custody', 'preset'].forEach(function (k) {
    assert.ok(names.indexOf(k) >= 0, k);
  });
});

test('markup exposes the lab, custody and self-test sections', function () {
  ['id="lab"', 'id="lab-scenarios"', 'id="scen-splice"', 'id="lab-grid"',
   'id="lab-inspector"', 'id="custody"', 'id="custody-body"', 'id="custody-in"',
   'id="custody-verify"', 'id="custody-tamper"', 'id="selftest"',
   'id="selftest-run"', 'id="selftest-body"'].forEach(function (token) {
    assert.ok(HTML.indexOf(token) >= 0, token);
  });
});

test('markup carries the workbench build marker', function () {
  assert.ok(HTML.indexOf('honestangle-workbench-3') >= 0);
});

test('lab canvases carry accessible roles and labels', function () {
  ['id="lab-orig" role="img"', 'id="lab-check" role="img"',
   'id="lab-grid" role="application" tabindex="0"'].forEach(function (token) {
    assert.ok(HTML.indexOf(token) >= 0, token);
  });
});

test('markup has a skip link targeting the main landmark', function () {
  assert.ok(HTML.indexOf('<a class="skip-link" href="#main">Skip to main content</a>') >= 0);
  assert.ok(HTML.indexOf('<main id="main" tabindex="-1">') >= 0);
});

test('scenario buttons expose pressed state to assistive technology', function () {
  const c = createContext();
  const v = c.window.HonestAngleViewer;
  assert.ok(HTML.indexOf('id="scen-splice" type="button" aria-pressed="false"') >= 0);
  v.runScenario('splice');
  assert.equal(c.document.getElementById('scen-splice').getAttribute('aria-pressed'), 'true');
  assert.equal(c.document.getElementById('scen-authentic').getAttribute('aria-pressed'), 'false');
});

test('markup is honest about the seal not being a CA signature', function () {
  assert.ok(HTML.indexOf('not a CA signature') >= 0);
  assert.ok(HTML.indexOf('unsigned') >= 0);
});

test('markup makes no external requests by construction', function () {
  assert.ok(HTML.indexOf('src="http') === -1);
  assert.ok(HTML.indexOf('href="http') === -1);
  assert.ok(HTML.indexOf('@import') === -1);
  assert.ok(HTML.indexOf('connect-src \'none\'') >= 0);
});

async function main() {
  let failed = 0;
  for (const [name, fn] of tests) {
    try {
      await fn();
      passed += 1;
    } catch (e) {
      failed += 1;
      console.error('FAIL ' + name + ': ' + (e && e.stack || e));
    }
  }
  console.log(JSON.stringify({ passed: passed, failed: failed, suite: 'honestangle-demo-dom' }));
  if (failed) process.exitCode = 1;
}

if (require.main === module) {
  main().catch(function (e) { console.error(e); process.exitCode = 1; });
}
module.exports = { createContext: createContext, result: result, blocks: blocks, testsPassed: function () { return passed; } };
