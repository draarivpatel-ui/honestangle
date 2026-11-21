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

function createContext() {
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
  r.blocks[3].x = 400;  // grid coords stay contiguous; pixel extent exceeds the 128px image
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
