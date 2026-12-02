// Headless Chromium audit of the HonestAngle workbench via raw CDP (no deps).
// Serves the repo over localhost, drives real pointer input at 1440x900 and
// 390x844, and checks: page/console errors, external requests, horizontal
// overflow, all six forgery scenarios, tile inspection, the self-test runner
// and the sealed custody export + tamper check.
// Usage: node tests/browser_audit.mjs
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir, homedir } from 'node:os';
import { join, extname, dirname, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = normalize(join(dirname(fileURLToPath(import.meta.url)), '..'));
const CANDIDATES = [
  process.env.CHROME_PATH,
  process.env.CHROME_BIN,
  join(homedir(), 'Library/Caches/ms-playwright/chromium_headless_shell-1223/chrome-headless-shell-mac-arm64/chrome-headless-shell'),
  join(homedir(), 'Library/Caches/ms-playwright/chromium-1223/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing'),
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome'
].filter(Boolean);
const CHROME = CANDIDATES.find(existsSync);
if (!CHROME) { console.error('no chromium binary found'); process.exit(2); }

const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript',
  '.json': 'application/json', '.png': 'image/png', '.css': 'text/css',
  '.md': 'text/markdown', '.mp4': 'video/mp4' };

const server = createServer((req, res) => {
  let p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (p.endsWith('/')) p += 'index.html';
  const file = normalize(join(REPO, p));
  if (!file.startsWith(REPO) || !existsSync(file)) {
    res.writeHead(404); res.end('nf'); return;
  }
  res.writeHead(200, { 'content-type': TYPES[extname(file)] || 'application/octet-stream' });
  res.end(readFileSync(file));
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const HTTP = server.address().port;

const CDP_PORT = 9000 + (process.pid % 2500);
const prof = mkdtempSync(join(tmpdir(), 'ha-audit-'));
const chrome = spawn(CHROME, [
  '--headless=new', '--mute-audio', '--disable-gpu', '--no-first-run',
  '--enable-unsafe-swiftshader', `--user-data-dir=${prof}`,
  `--remote-debugging-port=${CDP_PORT}`, '--window-size=1440,900', 'about:blank'
], { stdio: ['ignore', 'ignore', 'ignore'] });

const sleep = ms => new Promise(r => setTimeout(r, ms));
let ws, seq = 0;
const pending = new Map();
const requests = [];
const consoleErrors = [];
const pageErrors = [];

function send(method, params = {}) {
  return new Promise((resolve, reject) => {
    const mid = ++seq;
    pending.set(mid, { resolve, reject });
    ws.send(JSON.stringify({ id: mid, method, params }));
  });
}
function onEvent(msg) {
  const { method, params } = msg;
  if (method === 'Runtime.consoleAPICalled' && params.type === 'error')
    consoleErrors.push(params.args.map(a => a.value ?? a.description ?? a.type).join(' '));
  else if (method === 'Runtime.exceptionThrown')
    pageErrors.push(params.exceptionDetails.exception?.description || params.exceptionDetails.text);
  else if (method === 'Log.entryAdded' && params.entry.level === 'error')
    consoleErrors.push(`log(${params.entry.source}): ${params.entry.text}`);
  else if (method === 'Network.requestWillBeSent')
    requests.push(params.request.url);
}
async function evaluate(expr) {
  const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result?.value;
}
async function targetWs() {
  for (let i = 0; i < 80; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`)).json();
      const page = list.find(t => t.type === 'page');
      if (page) return page.webSocketDebuggerUrl;
    } catch {}
    await sleep(250);
  }
  throw new Error('devtools endpoint never came up');
}

let checks = 0;
const failures = [];
function check(name, cond, extra = '') {
  checks++;
  if (!cond) failures.push(`${name}${extra ? ' - ' + extra : ''}`);
}

async function clickSelector(sel) {
  const pt = await evaluate(`(() => {
    const el = document.querySelector(${JSON.stringify(sel)});
    if (!el) return null;
    el.scrollIntoView({ block: 'center', inline: 'center' });
    const r = el.getBoundingClientRect();
    return { x: r.left + r.width / 2, y: r.top + r.height / 2 };
  })()`);
  if (!pt) throw new Error('no element ' + sel);
  for (const type of ['mousePressed', 'mouseReleased']) {
    await send('Input.dispatchMouseEvent', { type, x: pt.x, y: pt.y, button: 'left', clickCount: 1 });
  }
  await sleep(120);
}

const SCEN = [
  ['scen-authentic', 'VERIFIED'],
  ['scen-splice', 'TAMPERED'],
  ['scen-regrade', 'REGENERATED'],
  ['scen-crop', 'DIMENSIONS_MISMATCH'],
  ['scen-merkle', 'RECEIPT_INVALID'],
  ['scen-receipt', 'RECEIPT_INVALID']
];

async function auditViewport(W, H) {
  const tag = `${W}x${H}`;
  requests.length = 0; consoleErrors.length = 0; pageErrors.length = 0;
  await send('Emulation.setDeviceMetricsOverride',
    { width: W, height: H, deviceScaleFactor: W < 500 ? 2 : 1, mobile: W < 500 });
  if (W < 500) await send('Emulation.setTouchEmulationEnabled', { enabled: true });

  const loaded = send('Page.navigate', { url: `http://127.0.0.1:${HTTP}/demo/` });
  await loaded;
  let fired = false;
  for (let i = 0; i < 100 && !fired; i++) {
    fired = await evaluate('document.readyState === "complete"').catch(() => false);
    if (!fired) await sleep(100);
  }
  check(`${tag} page loads`, fired);
  await sleep(400);

  check(`${tag} title`, (await evaluate('document.title')).includes('HonestAngle'));
  check(`${tag} build marker present`,
    (await evaluate('document.documentElement.outerHTML')).includes('honestangle-workbench-3'));
  check(`${tag} autoloads authentic scenario`,
    await evaluate('document.getElementById("lab-verdict").textContent') === 'VERIFIED');

  for (const [id, want] of SCEN) {
    await clickSelector('#' + id);
    const got = await evaluate('document.getElementById("lab-verdict").textContent');
    check(`${tag} ${id} verdict`, got === want, `got ${got}`);
    const stats = await evaluate('document.getElementById("lab-stats").textContent');
    check(`${tag} ${id} stats`, stats.trim().length > 0);
  }

  // Tile inspector: real click on the changed tile at grid row 2, col 4.
  await clickSelector('#scen-splice');
  const tilePt = await evaluate(`(() => {
    const cv = document.getElementById('lab-grid');
    cv.scrollIntoView({ block: 'center' });
    const r = cv.getBoundingClientRect();
    const bs = 16;
    return { x: r.left + (4 * bs + bs / 2) * (r.width / cv.width),
             y: r.top + (2 * bs + bs / 2) * (r.height / cv.height) };
  })()`);
  for (const type of ['mousePressed', 'mouseReleased'])
    await send('Input.dispatchMouseEvent', { type, x: tilePt.x, y: tilePt.y, button: 'left', clickCount: 1 });
  await sleep(200);
  const insp = await evaluate('document.getElementById("lab-inspector").innerHTML');
  check(`${tag} tile inspector opens`, insp.includes('Tile (2, 4)'), insp.slice(0, 80));
  check(`${tag} tile shows CHANGED`, insp.includes('CHANGED'));
  check(`${tag} tile shows inclusion path`, insp.includes('inclusion path'));

  // Self-test runner.
  await clickSelector('#selftest-run');
  await sleep(300);
  const st = await evaluate(`(() => {
    const lis = document.querySelectorAll('#selftest-body li');
    return { total: lis.length,
             passes: document.querySelectorAll('#selftest-body li.pass').length,
             summary: document.getElementById('selftest-summary').textContent };
  })()`);
  check(`${tag} self-tests all pass`, st.passes === st.total && st.total >= 24,
        `${st.passes}/${st.total}`);
  check(`${tag} self-test summary`, st.summary === `${st.total} / ${st.total} passed`);

  // Custody export -> verify seal -> tamper demo, all through the real UI.
  const report = await evaluate('window.HonestAngleViewer.custodyExport("json")');
  check(`${tag} custody export is sealed json`, typeof report === 'string' && report.includes('report_sha256'));
  await evaluate(`document.getElementById('custody-in').value = ${JSON.stringify(report)}`);
  await clickSelector('#custody-verify');
  const out = await evaluate('document.getElementById("custody-out").textContent');
  check(`${tag} custody seal verifies`, out.includes('SEAL VALID'), out.slice(0, 80));
  await clickSelector('#custody-tamper');
  const tout = await evaluate('document.getElementById("custody-out").textContent');
  check(`${tag} tamper demo caught`, tout.includes('SEAL MISMATCH'), tout.slice(0, 80));

  // Synthetic proof viewer still works end to end.
  await clickSelector('#sample');
  await sleep(1200);
  const vv = await evaluate('document.getElementById("v-verdict").textContent');
  check(`${tag} synthetic sample renders`, vv && vv !== '-', `got ${vv}`);

  // Overflow sweep.
  const m = await evaluate(`(() => {
    const de = document.documentElement;
    const wide = [];
    document.querySelectorAll('*').forEach(el => {
      const r = el.getBoundingClientRect();
      if (r.width > window.innerWidth + 1 && !['HTML','BODY'].includes(el.tagName)) {
        // Wide content inside a horizontal scroll container is intended: the
        // container clips it, so only flag elements that escape every scroller.
        let p = el.parentElement, clipped = false;
        while (p) {
          const o = getComputedStyle(p).overflowX;
          if ((o === 'auto' || o === 'scroll' || o === 'hidden') && p.scrollWidth >= p.clientWidth) { clipped = true; break; }
          p = p.parentElement;
        }
        if (!clipped)
          wide.push(el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + ' w=' + Math.round(r.width));
      }
    });
    return { innerWidth: window.innerWidth, scrollWidth: de.scrollWidth,
             bodyW: document.body.scrollWidth, wide: wide.slice(0, 10) };
  })()`);
  check(`${tag} no horizontal overflow`, m.scrollWidth <= m.innerWidth + 1,
        `scrollWidth ${m.scrollWidth} > ${m.innerWidth}`);
  check(`${tag} no oversized elements`, m.wide.length === 0, m.wide.join(', '));

  check(`${tag} zero console errors`, consoleErrors.length === 0, consoleErrors.slice(0, 3).join(' | '));
  check(`${tag} zero page errors`, pageErrors.length === 0, pageErrors.slice(0, 3).join(' | '));
  // Only real network fetches count; data:/blob:/about: never leave the page.
  const external = requests.filter(u => /^https?:/.test(u) && !u.startsWith(`http://127.0.0.1:${HTTP}/`));
  check(`${tag} zero external requests`, external.length === 0, external.slice(0, 3).join(' | '));
}

try {
  ws = new WebSocket(await targetWs());
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  ws.onmessage = e => {
    const msg = JSON.parse(e.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
    } else if (msg.method) onEvent(msg);
  };
  await send('Page.enable'); await send('Runtime.enable');
  await send('Log.enable'); await send('Network.enable');

  await auditViewport(1440, 900);
  await auditViewport(390, 844);
} finally {
  try { ws && ws.close(); } catch {}
  chrome.kill('SIGKILL');
  server.close();
  try { rmSync(prof, { recursive: true, force: true }); } catch {}
}

console.log(JSON.stringify({ checks, failures, chrome: CHROME.split('/').pop() }, null, 1));
process.exitCode = failures.length ? 1 : 0;
