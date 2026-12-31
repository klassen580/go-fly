// Browser regression tests (headless Chromium) for things a static smoke test can't reach: the app runs on a fake https origin
// (sync and FLICA only run on https) with /api mocked in memory, FLICA mocked on *.flica.net, and every other site blocked.
// Run: node tests/browser.mjs   (needs the `playwright` package + Chromium; set LEAFLET_DIR to a folder holding leaflet.js and
// leaflet.css from the leaflet@1.9.4 npm package to also check that the pages' integrity hashes match those bytes)
import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { extname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const { onRequestGet: flicaGrabFn } = await import(pathToFileURL(join(ROOT, 'functions/flica-grab.js')).href);
const GO = 'https://gofly.test';
const LEAF = process.env.LEAFLET_DIR || '';
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.webmanifest': 'application/manifest+json', '.json': 'application/json' };
const fails = [], notes = [];
const check = (ok, msg) => { if (!ok) fails.push(msg); };

const now = Math.floor(Date.now() / 1000);
const XSS = '<img src=x onerror="window.__xss=1">';
const M = (id, lat, lon, x = {}) => ({ icaoId: id, name: id, obsTime: now - 600, rawOb: `${id} 301200Z 27015KT 3/4SM OVC008 M05/M07 A2992`, temp: -5, dewp: -7, wdir: 270, wspd: 15, visib: 0.75, altim: 1013, lat, lon, clouds: [{ cover: 'OVC', base: 800 }], ...x });
const METARS = { CYYC: M('CYYC', 51.11, -114.02), CYVR: M('CYVR', 49.19, -123.18) };
const ENROUTE = [M('CY' + XSS, 50.2, -118.5)]; // a hostile station id, inside the CYYC-CYVR corridor
function aviationFixture(u) {
  const m = decodeURIComponent(decodeURIComponent(u)).match(/aviationweather\.gov\/api\/data\/(\w+)\?([^#]*)/);
  if (!m) return undefined;
  const q = new URLSearchParams(m[2]), ids = (q.get('ids') || '').split(',').filter(Boolean);
  if (m[1] === 'metar') return ids.length ? ids.map(i => METARS[i]).filter(Boolean) : q.get('bbox') ? ENROUTE : [];
  if (m[1] === 'airport') return ids.map(i => ({ icaoId: i, name: i, lat: METARS[i]?.lat, lon: METARS[i]?.lon, magdec: '14E', runways: [{ id: '17L/35R', alignment: '185' }] }));
  return [];
}

/* ---- FLICA mock: mode 'ics' answers the exporter with a calendar file; mode 'none' never does, and its pages carry a token,
   hidden form fields and a crew list (what the troubleshooting file must not contain) ---- */
const SECRET = { token: 'ABCDEF0123', hidden: 'HIDDENVALUE42', emp: '123456', last: 'DOELAND', first: 'JANETTE' };
const mmyy = (o = 0) => { const d = new Date(); d.setMonth(d.getMonth() + o, 1); return String(d.getMonth() + 1).padStart(2, '0') + String(d.getFullYear()).slice(2); };
function flica(host, path, search) {
  const mode = host.startsWith('ics') ? 'ics' : 'none';
  const page = b => ({ status: 200, contentType: 'text/html', body: `<!doctype html><html><body>${b}</body></html>` });
  if (path === '/online/mainmenu.cgi') return page(`<h1>Main menu</h1><a href="/full/scheduledetail.cgi?BlockDate=${mmyy()}&token=${SECRET.token}">Schedule ${mmyy()}</a>`);
  if (path === '/full/export_schedule.cgi') {
    const sch = new URLSearchParams(search).get('Schedule');
    if (mode === 'ics' && sch === mmyy()) {
      const d = new Date(); d.setDate(d.getDate() + 2);
      const ymd = d.toISOString().slice(0, 10).replace(/-/g, '');
      return { status: 200, contentType: 'text/calendar', body: `BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:1\r\nDTSTART:${ymd}T150000Z\r\nDTEND:${ymd}T170000Z\r\nSUMMARY:WS 777 YYC-YVR\r\nLOCATION:YYC\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n` };
    }
    return page(`<form method="post" action="export_schedule.cgi?formpost=1&token=${SECRET.token}"><input type="hidden" name="sess" value="${SECRET.hidden}"><input type="submit" value="Continue"></form>`);
  }
  if (path === '/full/scheduledetail.cgi') return page(`<pre>Crew:\nCA\n${SECRET.emp}\n${SECRET.last}, ${SECRET.first}\n</pre>`);
  return { status: 404, contentType: 'text/html', body: 'nope' };
}

/* ---- in-memory Go Fly API: per-email records, like functions/api ---- */
function makeApi() {
  const st = { who: 'a@x.test', down: false, db: {} };
  st.handle = (u, method, body) => {
    const p = u.pathname.slice(5);
    if (st.down) return [503, { error: 'down' }];
    if (p === 'me') return [200, { email: st.who, admin: false }];
    const L = st.db[st.who] = st.db[st.who] || [];
    if (p === 'sync' && method === 'GET') { const since = +u.searchParams.get('since') || 0; return [200, { now: Date.now(), records: L.filter(x => x.updated > since) }]; }
    if (p === 'sync' && method === 'POST') {
      for (const x of JSON.parse(body).records) { const i = L.findIndex(y => y.store === x.store && y.id === x.id), row = { store: x.store, id: x.id, data: x.data || null, deleted: x.deleted, updated: Date.now() }; if (i >= 0) L[i] = row; else L.push(row); }
      return [200, { ok: true }];
    }
    return [404, { error: 'Not found' }];
  };
  return st;
}

const browser = await chromium.launch();
async function world({ scheme = 'light', api = makeApi(), init, initArg } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, colorScheme: scheme, serviceWorkers: 'block', acceptDownloads: true });
  const errors = [];
  ctx.on('page', p => {
    p.on('pageerror', e => errors.push(p.url().slice(0, 40) + ' pageerror: ' + e.message));
    p.on('console', m => { if (m.type() === 'error' && !/^Failed to load resource|net::ERR_/.test(m.text())) errors.push('console.error: ' + m.text().slice(0, 200)); });
  });
  if (init) await ctx.addInitScript(init, initArg);
  await ctx.route('**/*', async route => {
    const req = route.request(), u = new URL(req.url());
    if (u.origin === GO) {
      if (u.pathname.startsWith('/api/')) { const [status, j] = api.handle(u, req.method(), req.postData()); return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(j) }); }
      if (u.pathname === '/flica-grab') {
        const r = await flicaGrabFn({ request: new Request(u.href), env: { ASSETS: { fetch: async () => new Response(await readFile(join(ROOT, 'index.html'), 'utf8')) } } });
        return route.fulfill({ status: r.status, headers: Object.fromEntries(r.headers), body: await r.text() });
      }
      const f = u.pathname === '/' ? 'index.html' : u.pathname === '/family' ? 'family.html' : u.pathname.slice(1);
      try { return route.fulfill({ status: 200, contentType: TYPES[extname(f)] || 'application/octet-stream', body: await readFile(join(ROOT, f)) }); }
      catch (e) { return route.fulfill({ status: 404, body: '' }); }
    }
    if (/\.flica\.net$/.test(u.hostname)) return route.fulfill(flica(u.hostname, u.pathname, u.search));
    if (u.origin === 'https://evil.test') return route.fulfill({ status: 200, contentType: 'text/html', body: '<!doctype html><title>evil</title>' });
    const lf = u.href.match(/^https:\/\/unpkg\.com\/leaflet@1\.9\.4\/dist\/(leaflet\.(?:js|css))$/);
    if (lf && LEAF) return route.fulfill({ status: 200, contentType: lf[1].endsWith('js') ? 'text/javascript' : 'text/css', headers: { 'Access-Control-Allow-Origin': '*' }, body: await readFile(join(LEAF, lf[1])) });
    const fx = aviationFixture(u.href);
    if (fx !== undefined) return route.fulfill({ status: 200, contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': '*' }, body: JSON.stringify(fx) });
    return route.abort('blockedbyclient');
  });
  const page = await ctx.newPage();
  return { ctx, page, api, errors };
}
const local = (page, k) => page.evaluate(k => { try { return JSON.parse(localStorage.getItem('gfw_' + k)); } catch (e) { return null; } }, k);
async function test(name, fn) {
  const before = fails.length;
  try { await fn(); } catch (e) { fails.push(`${name}: threw ${e.message.split('\n')[0]}`); }
  console.log((fails.length === before ? 'ok   ' : 'FAIL ') + name);
}

await test('route briefing escapes en-route station ids from the feed', async () => {
  const { ctx, page, errors } = await world();
  await page.goto(GO + '/'); await page.click('#topnav button[data-s="wx"]'); await page.click('#subnav button[data-t="route"]');
  await page.fill('#rtRoute', 'CYYC CYVR'); await page.click('#rtGo');
  await page.waitForFunction(() => document.querySelector('#rtSum p'), null, { timeout: 15000 });
  await page.waitForTimeout(500);
  check(!(await page.$('#rtSum img')), 'route summary: feed HTML was injected');
  check(!(await page.evaluate(() => window.__xss)), 'route summary: feed script ran');
  check((await page.locator('#rtSum').innerText()).includes('IFR at CY<img'), 'route summary: hostile station id not shown as text');
  check(!errors.length, 'route: ' + errors.join(' | '));
  await ctx.close();
});

await test('FLICA import and logbook dates sync between a pilot\'s devices (newer per month wins)', async () => {
  const api = makeApi();
  const init = ([a, b]) => { try { if (!localStorage.getItem('t-seed')) { localStorage.setItem('t-seed', '1'); localStorage.setItem('gfw_syncEmail', '"a@x.test"'); localStorage.setItem('gfw_flicaMonths', a); localStorage.setItem('gfw_flicaLogged', b); } } catch (e) {} };
  const A = await world({ api, init, initArg: [JSON.stringify({ '2026-11': { at: '2026-12-01 15:00Z', legs: 30, n: 40 } }), JSON.stringify({ '2026-11': '2026-12-01' })] });
  await A.page.goto(GO + '/'); await A.page.waitForTimeout(2500); await A.page.evaluate(() => window.GoSync.syncNow(true)); await A.page.waitForTimeout(800);
  check((api.db['a@x.test'] || []).some(r => r.store === 'flicameta'), 'phone uploaded its FLICA import dates');
  const B = await world({ api, init, initArg: [JSON.stringify({ '2026-10': { at: '2026-11-02 12:00Z', legs: 20, n: 30 }, '2026-11': { at: '2026-11-20 09:00Z', legs: 25, n: 35 } }), JSON.stringify({})] });
  await B.page.goto(GO + '/'); await B.page.waitForTimeout(2500); await B.page.evaluate(() => window.GoSync.syncNow(true)); await B.page.waitForTimeout(800);
  const fm = await local(B.page, 'flicaMonths'), fl = await local(B.page, 'flicaLogged');
  check(fm && fm['2026-11'] && fm['2026-11'].at === '2026-12-01 15:00Z', 'tablet took the phone\'s newer November import: ' + JSON.stringify(fm));
  check(fm && fm['2026-10'] && fm['2026-10'].at === '2026-11-02 12:00Z', 'tablet kept its own October import');
  check(fl && fl['2026-11'] === '2026-12-01', 'logbook-updated date reached the tablet');
  await A.page.evaluate(() => window.GoSync.syncNow(true)); await A.page.waitForTimeout(800);
  check(((await local(A.page, 'flicaMonths')) || {})['2026-10'], 'phone got the tablet\'s October import back');
  check(!A.errors.length && !B.errors.length, 'flicameta: ' + A.errors.concat(B.errors).join(' | '));
  await A.ctx.close(); await B.ctx.close();
});

await test('a second pilot on the same browser never gets the first pilot\'s data, and can clear the device', async () => {
  const api = makeApi();
  api.db['b@x.test'] = [{ store: 'log', id: 'B1', data: JSON.stringify({ id: 'B1', date: '2026-10-01', fno: 'B-ONLY', from: 'CYYC', to: 'CYEG', block: 1 }), deleted: 0, updated: 1000 }];
  const { ctx, page, errors } = await world({ api, init: () => { try { if (!localStorage.getItem('t-seed')) { localStorage.setItem('t-seed', '1'); localStorage.setItem('gfw_theme', '"night"'); localStorage.setItem('gfw_base', '"topo"'); localStorage.setItem('gfw_log', JSON.stringify([{ id: 'A1', date: '2026-11-01', fno: 'A-ONE', from: 'CYYC', to: 'CYVR', block: 1.5 }])); } } catch (e) { } } });
  const fnos = async () => ((await local(page, 'log')) || []).map(f => f.fno).sort();
  await page.goto(GO + '/'); await page.waitForFunction(() => localStorage.getItem('gfw_syncEmail'), null, { timeout: 10000 });
  check((await local(page, 'syncEmail')) === 'a@x.test', 'first sync adopts the signed-in pilot');
  check(JSON.stringify(await fnos()) === '["A-ONE"]', 'first sync after the upgrade keeps the data on the device');
  check((api.db['a@x.test'] || []).some(r => r.id === 'A1'), 'A1 synced to A');
  // A logs a flight while sync is failing, then B signs in on this browser
  api.down = true;
  await page.evaluate(() => { const L = JSON.parse(localStorage.getItem('gfw_log')); L.push({ id: 'A2', date: '2026-11-20', fno: 'A-PRIVATE', from: 'CYYC', to: 'KLAS', block: 3 }); localStorage.setItem('gfw_log', JSON.stringify(L)); });
  await page.waitForTimeout(5000);
  api.down = false; api.who = 'b@x.test';
  await page.reload(); await page.waitForSelector('#acctSwitch', { timeout: 10000 });
  await page.evaluate(() => window.GoSync.syncNow(true)); await page.waitForTimeout(800);
  check(!(api.db['b@x.test'] || []).some(r => r.id === 'A2' || r.id === 'A1'), 'B\'s account received A\'s flights');
  check((await page.locator('#acctSwitch').innerText()).includes('a@x.test'), 'prompt names the pilot whose data is here');
  const dl = page.waitForEvent('download'); await page.click('#asCopy'); const d = await dl;
  const copy = JSON.parse(await readFile(await d.path(), 'utf8'));
  check(copy.flights.some(f => f.fno === 'A-PRIVATE'), 'download keeps A\'s unsynced flight');
  await page.click('#asClear'); check(await page.$('#acctSwitch'), 'clear asks twice');
  await page.click('#asClear'); await page.waitForLoadState('load'); await page.waitForTimeout(3500);
  check(JSON.stringify(await fnos()) === '["B-ONLY"]', 'after clearing, the device holds only B\'s data: ' + JSON.stringify(await fnos()));
  check((await local(page, 'syncEmail')) === 'b@x.test', 'device now belongs to B');
  check((await local(page, 'theme')) === 'night' && (await local(page, 'base')) === 'topo', 'device settings (theme, map style) kept');
  check(!(api.db['b@x.test'] || []).some(r => r.id === 'A2' || r.id === 'A1'), 'still nothing of A\'s in B\'s account');
  check(!errors.length, 'switch: ' + errors.join(' | '));
  await ctx.close();
});

await test('FLICA data in a link is ignored; only the FLICA tab that opened Go Fly can send it', async () => {
  const { ctx, page, errors } = await world();
  const payload = { v: 1, host: 'wja.flica.net', files: [{ name: 'x.ics', b64: Buffer.from('BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20261210T150000Z\r\nDTEND:20261210T170000Z\r\nSUMMARY:WS 999 YYC-YUL\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n').toString('base64') }] };
  await page.goto(GO + '/#flicadata=j' + Buffer.from(JSON.stringify(payload)).toString('base64url')); await page.waitForTimeout(1500);
  check(!(await page.locator('text=Import from FLICA').count()), 'a #flicadata= link opened an import');
  check(/no longer reads FLICA data from a link/.test(await page.locator('#toast').innerText()), 'no notice for an old link');
  // a website that is not FLICA opens Go Fly and answers its handshake
  const evil = await ctx.newPage(); await evil.goto('https://evil.test/');
  const pop = ctx.waitForEvent('page');
  await evil.evaluate(([go, p]) => { const w = window.open(go + '/#flicarecv'); addEventListener('message', e => { if (e.data === 'gofly-ready') w.postMessage(p, '*'); }); }, [GO, payload]);
  const g = await pop; await g.waitForLoadState('load'); await g.waitForTimeout(2500);
  check(!(await g.locator('text=Import from FLICA').count()), 'a non-FLICA opener got an import in');
  check(!errors.length, 'flica link: ' + errors.join(' | '));
  await ctx.close();
});

await test('FLICA bookmark, end to end: the handshake brings the schedule in', async () => {
  const { ctx, page, errors } = await world();
  await page.goto('https://ics.flica.net/online/mainmenu.cgi');
  await page.evaluate(go => import(go + '/flica-grab#' + Date.now()), GO);
  await page.waitForSelector('#goflyBox button', { timeout: 20000 });
  const pop = ctx.waitForEvent('page'); await page.click('#goflyBox button >> text=Send to Go Fly');
  const g = await pop; await g.waitForSelector('text=Import from FLICA', { timeout: 15000 });
  check((await g.locator('#flDo').count()) === 1, 'import card has an Import button');
  check(!errors.length, 'flica e2e: ' + errors.join(' | '));
  await ctx.close();
});

await test('FLICA troubleshooting file has no tokens, hidden field values, crew names or employee numbers', async () => {
  const { ctx, page, errors } = await world();
  await page.goto('https://none.flica.net/online/mainmenu.cgi');
  await page.evaluate(go => import(go + '/flica-grab#' + Date.now()), GO);
  await page.waitForFunction(() => [...document.querySelectorAll('#goflyBox button')].some(b => /Send/.test(b.textContent)), null, { timeout: 30000 });
  const pop = ctx.waitForEvent('page'); await page.click('#goflyBox button >> text=Send to Go Fly');
  const g = await pop; await g.waitForSelector('#flSnap', { timeout: 15000 });
  const dl = g.waitForEvent('download'); await g.click('#flSnap'); const d = await dl;
  const txt = await readFile(await d.path(), 'utf8'), j = JSON.parse(txt);
  for (const [k, v] of Object.entries(SECRET)) check(!txt.includes(v), `troubleshooting file contains the ${k}`);
  check(Array.isArray(j.tried) && j.tried.length > 0 && Array.isArray(j.diag) && j.diag.length > 0, 'troubleshooting file lost its structure');
  check(/token=…/.test(txt) && /LAST, FIRST/.test(txt), 'masking markers missing (tokens / names)');
  check(/form field names and lengths/.test(await g.locator('#schView').innerText()), 'wording does not say what the file holds');
  check(!errors.length, 'flica snapshot: ' + errors.join(' | '));
  await ctx.close();
});

await test('Paste from FLICA: a box to paste into when the clipboard cannot be read; curly quotes and extra text are fine', async () => {
  const { ctx, page, errors } = await world({});
  await page.goto(GO + '/'); await page.evaluate(() => { showSection('sched'); }); await page.click('#schSeg [data-sv="sync"]'); await page.waitForTimeout(300);
  // inside the phone app, Open FLICA goes to the page (the app hands it to the phone's browser) instead of window.open
  const p2 = await ctx.newPage(); await p2.addInitScript(() => { window.__gfApp = { platform: 'ios', build: 1 }; localStorage.setItem('gfw_flicaBm', 'true'); });
  await p2.goto(GO + '/'); await p2.evaluate(() => { showSection('sched'); }); await p2.click('#schSeg [data-sv="sync"]');
  const [req] = await Promise.all([p2.waitForRequest(r => /flica\.net\/online\/mainmenu\.cgi/.test(r.url()), { timeout: 5000 }), p2.click('#flGo')]);
  check(!!req && req.frame() === p2.mainFrame(), 'in the app, Open FLICA navigates the page'); await p2.close();
  // roster and board point to the Sync tab; the FLICA card is only there
  await page.click('#schSeg [data-sv="roster"]'); check(!(await page.$('#flGo')), 'no FLICA card on the roster');
  await page.click('#rFlica'); check(!!(await page.$('#flGo')) && !!(await page.$('#schImp')), 'Schedule sync… opens the Sync tab with FLICA and file import');
  await page.click('#schSeg [data-sv="board"]'); check(!(await page.$('#flGo')) && !(await page.$('#schImp')), 'no FLICA card or import on the board');
  await page.click('#schView [data-sv2="sync"]');
  await page.click('#flPaste'); await page.waitForSelector('#flPasteBox');
  await page.fill('#flPasteTa', 'hello'); await page.click('#flPasteGo');
  check(/isn't a whole FLICA copy/.test(await page.locator('#flPasteNote').innerText()), 'junk is refused in the box');
  await page.fill('#flPasteTa', 'Here: {\u201Cv\u201D:1,\u201Chost\u201D:\u201Cwja.flica.net\u201D,\u201Cfiles\u201D:[],\u201Ctexts\u201D:[],\u201Cmonths\u201D:[],\u201Ctried\u201D:[]} thanks');
  await page.click('#flPasteGo'); await page.waitForTimeout(300);
  check(!(await page.$('#flPasteBox')) && /Nothing to import from FLICA/i.test(await page.locator('body').innerText()), 'a copy with curly quotes is read');
  await page.click('#flPaste'); await page.fill('#flPasteTa', '{"v":1,"host":"evil.example.com","files":[]}'); await page.click('#flPasteGo');
  check(await page.$('#flPasteBox') !== null, 'a copy from another host is refused');
  check(!errors.length, 'flica paste: ' + errors.join(' | '));
  await ctx.close();
});

await test('ACARS photo: OOOI times fill the matching flight, or a new one; nothing saved until Save', async () => {
  const { ctx, page, errors } = await world({ init: () => { try { if (!localStorage.getItem('t-seed')) { localStorage.setItem('t-seed', '1'); localStorage.setItem('gfw_log', JSON.stringify([{ id: 'F1', date: '2020-07-08', fno: 'DA4', from: 'LILC', to: 'LIEO', type: 'B38M', reg: 'C-GXYZ', other: 'Jane Smith', block: 2 }])); } } catch (e) { } } });
  let reply = { ok: true, fno: 'DA04', date: '08JUL20', from: 'LILC', to: 'LIEO', out: '0953', off: '1010', on: '1205', in: '1212' }, sent = null;
  await page.route('**/api/acars', r => { sent = JSON.parse(r.request().postData()); return r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(reply) }); });
  await page.goto(GO + '/'); await page.click('#topnav button[data-s="log"]'); await page.waitForTimeout(300);
  check(await page.evaluate(() => window.lgTest.acarsDate('Ø8JUL2Ø') === '2020-07-08' && window.lgTest.acarsDate('31DEC') .endsWith('-12-31')), 'ACARS dates read');
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');
  const shoot = async sel => { const [fc] = await Promise.all([page.waitForEvent('filechooser'), page.click(sel)]); await fc.setFiles({ name: 'cdu.png', mimeType: 'image/png', buffer: png }); await page.waitForTimeout(600); };
  await shoot('#lgPhotoBtn');
  check(/^data:image\/jpeg;base64,/.test(sent && sent.image), 'sends a JPEG data URL');
  const v = k => page.inputValue('#lf_' + k);
  check(/Edit flight/.test(await page.locator('#lgForm').innerText()), 'matched the flight already in the logbook');
  check(await v('out') === '0953' && await v('off') === '1010' && await v('on') === '1205' && await v('in') === '1212', 'times filled in');
  check(await v('block') === '2:19' || await v('block') === '2.3', 'block from out/in: ' + await v('block'));
  check(await v('other') === 'Jane Smith' && await v('reg') === 'C-GXYZ', 'aircraft and crew kept');
  check(JSON.parse(await page.evaluate(() => localStorage.getItem('gfw_log')))[0].out === undefined, 'nothing saved before Save');
  await page.click('#lfSave'); await page.waitForTimeout(200);
  const L = JSON.parse(await page.evaluate(() => localStorage.getItem('gfw_log')));
  check(L.length === 1 && L[0].out === '0953' && L[0].in === '1212' && Math.abs(L[0].block - 139 / 60) < .05, 'saved onto the same flight: ' + JSON.stringify(L).slice(0, 300));
  reply = { ok: true, fno: 'WS131', date: '', from: 'CYYC', to: 'CYVR', out: '0102', off: '', on: '', in: '0230' };
  await shoot('#lgPhotoBtn');
  check(/New flight/.test(await page.locator('#lgForm').innerText()) && await v('fno') === 'WS131' && await v('from') === 'CYYC' && await v('out') === '0102', 'no match: a new flight');
  await page.click('#lfCancel');
  // a scheduled leg that matches brings in who you flew with: FLICA crew (not you), your position, and briefing picks for that duty
  await page.evaluate(() => { localStorage.setItem('gfw_sched', JSON.stringify([
      { id: 's1', date: '2027-01-15', fno: 'WS199', from: 'CYEG', to: 'CYYC', dep: '1200', arr: '1300', src: 'flica', crew: ['CA Pat Jones', 'FO Me (you)'] },
      { id: 's2', date: '2027-01-15', fno: 'WS200', from: 'CYYC', to: 'CYEG', dep: '1400', arr: '1455', src: 'flica', crew: ['CA Pat Jones', 'FO Me (you)'] }]));
    localStorage.setItem('gfw_crew', JSON.stringify([{ id: 'd:2027-01-15|WS199|CYEG', kind: 'd', names: ['Sam Lee'] }])); });
  reply = { ok: true, fno: 'WSA200', date: '15JAN27', from: 'CYYC', to: 'CYEG', out: '1406', off: '1418', on: '1449', in: '1455' };
  await shoot('#lgPhotoBtn');
  check(await v('other') === 'CA Pat Jones; Sam Lee' && await v('pos') === 'FO', 'crew from the matching scheduled leg: ' + await v('other') + ' / ' + await v('pos'));
  check(/flying with CA Pat Jones; Sam Lee/.test(await page.locator('#lgForm').innerText()), 'the note says who');
  await page.click('#lfCancel');
  reply = { ok: true, fno: 'WS999', date: '15JAN27', from: 'CYVR', to: 'CYYZ', out: '2000', off: '', on: '', in: '2330' };
  await shoot('#lgPhotoBtn');
  check(await v('other') === '', 'no matching leg: crew left empty');
  await page.click('#lfCancel');
  reply = { ok: false, out: '', off: '', on: '', in: '' };
  await shoot('#lgPhotoBtn');
  check(/No OOOI times found/.test(await page.locator('#toast, .toast').first().innerText().catch(() => '')) || !(await page.isVisible('#lgForm')), 'not an OOOI page: says so');
  // inside the phone app (camera: true) the app's own camera is used, and its answer is checked
  const pa = await ctx.newPage();
  await pa.addInitScript(() => { window.__gfApp = { platform: 'android', version: '0.4.0', build: 4, camera: true };
    window.__asked = []; window.__bad = false;
    window.ReactNativeWebView = { postMessage: m => { const q = JSON.parse(m); window.__asked.push(q); setTimeout(() => window.__gfPhoto(q.id, window.__bad ? { image: 'javascript:alert(1)' } : { image: 'data:image/jpeg;base64,/9j/AAAA' }), 50); } }; });
  await pa.route('**/api/acars', r => { sent = JSON.parse(r.request().postData()); return r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, fno: 'WS9', date: '', from: 'CYYC', to: 'CYEG', out: '1200', off: '', on: '', in: '1300' }) }); });
  await pa.goto(GO + '/'); await pa.click('#topnav button[data-s="log"]'); await pa.waitForTimeout(300);
  sent = null; await pa.click('#lgPhotoBtn'); await pa.waitForTimeout(600);
  const asked = await pa.evaluate(() => window.__asked);
  check(asked.length === 1 && asked[0].t === 'photo' && asked[0].src === 'camera', 'asks the app for the camera');
  check(sent && sent.image === 'data:image/jpeg;base64,/9j/AAAA' && await pa.inputValue('#lf_out') === '1200', 'uses the app photo as is');
  await pa.click('#lfCancel'); await pa.evaluate(() => { window.__bad = true; }); sent = null;
  await pa.click('#lgPhotoBtn'); await pa.waitForTimeout(600);
  check(sent === null, 'a reply that is not a JPEG data URL is refused');
  await pa.close();
  check(!errors.length, 'acars photo: ' + errors.join(' | '));
  await ctx.close();
});

await test('logbook import: corrected files update flights instead of duplicating them', async () => {
  const { ctx, page, errors } = await world({ init: () => { try { if (!localStorage.getItem('t-seed')) { localStorage.setItem('t-seed', '1'); localStorage.setItem('gfw_aptz', JSON.stringify({ CYYC: 'America/Edmonton', CYVR: 'America/Vancouver' })); } } catch (e) { } } });
  await page.goto(GO + '/'); await page.click('#topnav button[data-s="log"]');
  const imp = async (name, csv) => {
    await page.evaluate(() => window.lgShowView('data')); await page.waitForTimeout(200);
    await page.setInputFiles('#lgFile', { name, mimeType: 'text/csv', buffer: Buffer.from(csv) });
    await page.waitForFunction(() => /new flights/.test(document.querySelector('#lgImp')?.innerText || ''), null, { timeout: 10000 });
    const t = (await page.locator('#lgImp').innerText()).replace(/\s+/g, ' ');
    if (await page.locator('#lgImpGo').count()) await page.click('#lgImpGo');
    await page.waitForTimeout(300); return t;
  };
  const flights = () => page.evaluate(() => JSON.parse(localStorage.getItem('gfw_log') || '[]'));
  const H = 'Date,From,To,Type,Registration,Total Time\n';
  const circ = '2025-06-01,CYBW,CYBW,C172,C-GABC,1.0\n2025-06-01,CYBW,CYBW,C172,C-GABC,1.0\n';
  let t = await imp('a.csv', H + circ + '2025-06-02,CYBW,CYQF,C172,C-GABC,1.5\n');
  check(/^.*?3 new flights/.test(t), 'two same-day circuits and a flight: ' + t);
  t = await imp('a.csv', H + circ + '2025-06-02,CYBW,CYQF,C172,C-GABC,1.5\n');
  check(/0 new flights · 3 duplicates skipped/.test(t), 're-import of the same file: ' + t);
  t = await imp('b.csv', H + circ + '2025-06-02,CYBW,CYRM,C172,C-GABC,1.5\n');
  check(/0 new flights/.test(t) && /1 flight you already have is different/.test(t), 'airport correction: ' + t);
  t = await imp('c.csv', H + circ + '2025-06-02,CYBW,CYRM,C172,C-GABC,1.6\n');
  check(/0 new flights/.test(t) && /block 1\.5 → 1\.6/.test(t), 'block-time correction offered as an update: ' + t);
  const f = await flights(), jun2 = f.filter(x => x.date === '2025-06-02');
  check(f.length === 3 && jun2.length === 1 && jun2[0].block === 1.6 && jun2[0].to === 'CYRM', 'logbook after corrections: ' + JSON.stringify(f.map(x => [x.date, x.to, x.block])));
  // other logbooks name the date column differently, or export a spreadsheet; say what's wrong instead of failing
  t = await imp('d.csv', 'Flight Date (UTC),Dep,Arr,Aircraft,Tail,Total Time\n2025-07-01,CYYC,CYEG,B38M,C-FAAA,0.9\n2025-07-02,CYEG,CYYC,B38M,C-FAAA,0.9\n');
  check(/2 new flights/.test(t), '"Flight Date (UTC)" works as the date: ' + t);
  const msg = async (name, buf) => { await page.evaluate(() => window.lgShowView('data')); await page.setInputFiles('#lgFile', { name, mimeType: 'text/plain', buffer: buf }); await page.waitForTimeout(400); return page.locator('#toast').innerText(); };
  await msg('log.xlsx', Buffer.from('PK\u0003\u0004xxxx')); await page.waitForTimeout(1200);
  check(/couldn.t read that spreadsheet.*CSV/i.test(await page.locator('#toast').innerText()), 'a broken .xlsx is explained');
  // portal "Excel" exports that are really a web-page table or Excel 2003 XML, saved as .xls, import directly
  const html = '<html><body><h1>Pilot hours</h1><table><tr><th>Date</th><th>Flight</th><th>Dep</th><th>Arr</th><th>Block</th></tr><tr><td>2025-08-01</td><td>WS101</td><td>CYYC</td><td>CYVR</td><td>1.5</td></tr><tr><td>2025-08-01</td><td>WS102</td><td>CYVR</td><td>CYYC</td><td>1.4</td></tr></table></body></html>';
  t = await imp('hours.xls', html); check(/2 new flights/.test(t), 'HTML-table .xls: ' + t); await page.evaluate(() => window.lgShowView('data'));
  const xml = '<?xml version="1.0"?><Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Worksheet ss:Name="Log"><Table><Row><Cell><Data ss:Type="String">Date</Data></Cell><Cell><Data ss:Type="String">From</Data></Cell><Cell><Data ss:Type="String">To</Data></Cell><Cell><Data ss:Type="String">Block Time</Data></Cell></Row><Row><Cell><Data ss:Type="String">2025-08-03</Data></Cell><Cell><Data ss:Type="String">CYYC</Data></Cell><Cell ss:Index="3"><Data ss:Type="String">CYYZ</Data></Cell><Cell><Data ss:Type="Number">4</Data></Cell></Row><Row><Cell><Data ss:Type="String">2025-08-04</Data></Cell><Cell><Data ss:Type="String">CYYZ</Data></Cell><Cell><Data ss:Type="String">CYYC</Data></Cell><Cell><Data ss:Type="Number">4.3</Data></Cell></Row></Table></Worksheet></Workbook>';
  t = await imp('log.xls', xml); check(/2 new flights/.test(t), 'Excel 2003 XML .xls: ' + t);
  // real Excel files (old binary .xls and .xlsx) go through SheetJS from /vendor
  { const X = createRequire(import.meta.url)('../vendor/xlsx.core.min.js');
    for (const [bt, ext, d] of [['biff8', 'xls', 10], ['xlsx', 'xlsx', 12]]) {
      // dates as Excel stores them: a day serial number with a date format (45901 = 2025-09-01)
      const ser = 45900 + d, dc = { t: 'n', v: ser, z: 'm/d/yy' };
      const ws = X.utils.aoa_to_sheet([['Flight Date', 'Flight No', 'From', 'To', 'Block'], [dc, 'WS201', 'CYYC', 'CYEG', '0:45'], [{ ...dc }, 'WS202', 'CYEG', 'CYYC', '0:50']]);
      const wb = X.utils.book_new(); X.utils.book_append_sheet(wb, ws, 'Log');
      const buf = Buffer.from(X.write(wb, { type: 'buffer', bookType: bt }));
      await page.evaluate(() => window.lgShowView('data')); await page.waitForTimeout(200);
      await page.setInputFiles('#lgFile', { name: 'westjet.' + ext, mimeType: 'application/vnd.ms-excel', buffer: buf });
      await page.waitForFunction(() => /new flights/.test(document.querySelector('#lgImp')?.innerText || ''), null, { timeout: 10000 }).catch(() => {});
      const tt = (await page.locator('#lgImp').innerText()).replace(/\s+/g, ' ');
      check(/2 new flights/.test(tt) && tt.includes('2025-09-' + d), 'binary ' + ext + ': ' + tt);
      if (await page.locator('#lgImpGo').count()) await page.click('#lgImpGo'); await page.waitForTimeout(300); } }
  check(/first row has: Dep, Arr, Hours/.test(await msg('e.csv', Buffer.from('Dep,Arr,Hours\nCYYC,CYEG,1.0\n'))), 'no date column: lists the columns found');
  // Flight Crew View export: the same leg with a corrected departure time
  const FH = 'DATE,DH,TAIL,FCVTAIL,EQP,FLIGHT,DEP,ARR,DEPTIME,ARRTIME,BLOCK,CREW\n';
  t = await imp('fcv.csv', FH + '2025-03-01,,CGXYZ,,B38M,WS123,YYC,YVR,0800,0830,0130,(CA SMITH JOHN 1111) (FO ROE JANE 2222)\n2025-03-02,,CGXYZ,,B38M,WS124,YVR,YYC,0900,1130,0130,(CA SMITH JOHN 1111) (FO ROE JANE 2222)\n');
  check(/2 new flights/.test(t), 'FC View first import: ' + t);
  t = await imp('fcv.csv', FH + '2025-03-01,,CGXYZ,,B38M,WS123,YYC,YVR,0815,0845,0130,(CA SMITH JOHN 1111) (FO ROE JANE 2222)\n2025-03-02,,CGXYZ,,B38M,WS124,YVR,YYC,0900,1130,0130,(CA SMITH JOHN 1111) (FO ROE JANE 2222)\n');
  check(/0 new flights/.test(t) && /1 flight you already have is different/.test(t), 'FC View corrected time offered as an update: ' + t);
  const ws = (await flights()).filter(x => x.fno === 'WS123');
  check(ws.length === 1 && ws[0].out === '1515', 'FC View leg after the update: ' + JSON.stringify(ws.map(x => x.out)));
  check(!errors.length, 'import: ' + errors.join(' | '));
  await ctx.close();
});

await test('WestJet flight history: 9 flights, 37:34 as FO, types from the equipment codes, total checked, no duplicates, undo', async () => {
  const { ctx, page, errors } = await world({});
  await page.goto(GO + '/'); await page.click('#topnav button[data-s="log"]');
  const csv = await readFile(join(ROOT, 'tests/fixtures/westjet-sample.csv'));
  const load = async (files) => { await page.evaluate(() => window.lgShowView('data')); await page.waitForTimeout(200);
    await page.setInputFiles('#lgFile', files); await page.waitForSelector('#lgWjGo', { timeout: 8000 });
    return (await page.locator('#lgImp').innerText()).replace(/\s+/g, ' '); };
  let t = await load([{ name: 'Nov26.csv', mimeType: 'text/csv', buffer: csv }]);
  check(/9 flights · 37:34 block · all as FO \(SIC\)/.test(t), 'WJ summary: ' + t.slice(0, 200));
  check(/B38M: 6 flights, 32:49/.test(t) && /B737: 3 flights, 4:45/.test(t), 'WJ types: ' + t.slice(0, 300));
  check(/matches the monthly total/.test(t), 'WJ monthly total check');
  check(!/9000[1-4]/.test(t), 'WJ preview shows no employee numbers');
  // untick one flight, import the rest
  await page.locator('[data-wji="8"]').uncheck(); await page.click('#lgWjGo'); await page.waitForTimeout(300);
  let fl = await page.evaluate(() => JSON.parse(localStorage.getItem('gfw_log') || '[]'));
  check(fl.length === 8, 'WJ imported 8 of 9: ' + fl.length);
  const f760 = fl.find(f => f.fno === 'WS760' && f.date === '2026-11-02');
  check(f760 && f760.from === 'CYYC' && f760.to === 'CYYT' && f760.type === 'B38M' && Math.round(f760.sic * 60) === 324 && !f760.pic && f760.pos === 'FO', 'WJ 760: ' + JSON.stringify(f760));
  check(f760 && f760.other === 'CA Chris Alpha' && /FIN 335/.test(f760.remarks) && /LNDG CA 1/.test(f760.remarks) && !f760.ldDay && !f760.ldNight, 'WJ 760 crew/remarks: ' + JSON.stringify(f760));
  check(!JSON.stringify(fl).match(/9000[1-4]/), 'WJ stores no employee numbers');
  // the same file again plus the same month split in two: only the unticked flight is new
  const lines = String(csv).trim().split('\n'), a = lines.slice(0, 8).join('\n'), b = [...lines.slice(0, 4), ...lines.slice(8)].join('\n');
  t = await load([{ name: 'part1.csv', mimeType: 'text/csv', buffer: Buffer.from(a) }, { name: 'part2.csv', mimeType: 'text/csv', buffer: Buffer.from(b) }]);
  check(/9 flights/.test(t) && (t.match(/already logged/g) || []).length === 8, 'WJ second import: 8 already logged: ' + t.slice(0, 400));
  check(/part2\.csv: 5 flights, 14:41 ✗ the file's monthly total is 37:34/.test(t) && /part1\.csv: 4 flights, 22:53 \(no monthly total/.test(t), 'WJ per-file totals: ' + t.slice(0, 500));
  await page.click('#lgWjGo'); await page.waitForTimeout(300);
  fl = await page.evaluate(() => JSON.parse(localStorage.getItem('gfw_log') || '[]'));
  check(fl.length === 9 && Math.round(fl.reduce((s, f) => s + (f.sic || 0), 0) * 60) === 37 * 60 + 34, 'WJ all 9, SIC 37:34: ' + fl.length);
  // undo the last import (the one flight it added)
  await page.evaluate(() => window.lgShowView('data')); await page.waitForTimeout(200);
  await page.click('#lgUndoBtn'); await page.click('#lgUndoBtn'); await page.waitForTimeout(300);
  fl = await page.evaluate(() => JSON.parse(localStorage.getItem('gfw_log') || '[]'));
  check(fl.length === 8, 'WJ undo removed the last import: ' + fl.length);
  check(!errors.length, 'WJ: ' + errors.join(' | '));
  await ctx.close();
});
await test('logbook totals: PIC since a date (line check), saved with the logbook settings', async () => {
  const fl = [
    { id: 'a1', date: '2026-10-01', fno: 'WS1', type: 'B38M', from: 'CYYC', to: 'CYVR', block: 1.5, sic: 1.5, ldDay: 1 },
    { id: 'a2', date: '2026-11-15', fno: 'WS2', type: 'B38M', from: 'CYYC', to: 'CYVR', block: 1.6, pic: 1.6, ldDay: 1 },
    { id: 'a3', date: '2026-11-16', fno: 'WS3', type: 'B737', from: 'CYVR', to: 'CYYC', block: 1.4, pic: 1.4 },
    { id: 'a4', date: '2026-12-01', fno: 'WS4', type: 'B38M', from: 'CYYC', to: 'CYEG', block: 0.8, pic: 0.8, ldNight: 1 } ];
  const { ctx, page, errors } = await world({ init: (f) => { try { if (!localStorage.getItem('t-seed2')) { localStorage.setItem('t-seed2', '1'); localStorage.setItem('gfw_log', JSON.stringify(f)); } } catch (e) {} }, initArg: fl });
  await page.goto(GO + '/'); await page.evaluate(() => window.lgShowView('totals')); await page.waitForTimeout(300);
  check(await page.locator('#lgSinceD').count() === 1, 'since: date picker shown when not set');
  await page.fill('#lgSinceD', '2026-11-15'); await page.fill('#lgSinceL', 'Line check (Captain)'); await page.click('#lgSinceSave'); await page.waitForTimeout(300);
  let t = (await page.locator('#lgView').innerText()).replace(/\s+/g, ' ');
  check(/Since Line check \(Captain\)/i.test(t) && /since line check \(captain\).*pic 3\.8 h total time 3\.8 h sectors 3 landings 2/i.test(t), 'since card: ' + t.slice(0, 300));
  check(/B38M 2\.4 2\.4 2/i.test(t) && /B737 1\.4 1\.4 0/i.test(t), 'since by type: ' + t.slice(0, 500));
  const set = await page.evaluate(() => JSON.parse(localStorage.getItem('gfw_logset') || '{}'));
  check(set.since && set.since.d === '2026-11-15' && set.since.label === 'Line check (Captain)', 'since saved in logset: ' + JSON.stringify(set));
  await page.reload(); await page.evaluate(() => window.lgShowView('totals')); await page.waitForTimeout(300);
  t = (await page.locator('#lgView').innerText()).replace(/\s+/g, ' ');
  check(/PIC 3\.8 h/.test(t), 'since survives reload');
  await page.click('#lgSinceEd'); await page.click('#lgSinceDel'); await page.waitForTimeout(200);
  check(await page.locator('#lgSinceD').count() === 1 && !(await page.evaluate(() => JSON.parse(localStorage.getItem('gfw_logset') || '{}').since)), 'since removed');
  check(!errors.length, 'since: ' + errors.join(' | '));
  await ctx.close();
});
await test('FLICA month pages: a trip that starts on the last day of the month before keeps its own dates; old shifted copies are removed', async () => {
  const L = ['January Schedule', 'Pat Tester', '(90001)',
    'C30DSA : 31DEC', 'TH', '31', '248', 'YYC-YWG', '1945', '2255', 'FR', '01', '485', 'YWG-YEG', '1310', '1430', 'FR', '01', '1088', 'YYC-LAS', '1945', '2045',
    'SA', '02', '1088', 'YYC-LAS', '1945', '2045', 'Crew:', 'CA', '90002', 'ALPHA, CHRIS', 'FO', '90001', 'TESTER, PAT',
    'C308D : 13JAN', 'WE', '13', '3000', 'YYC-PVR', '0615', '1120', 'Crew:', 'CA', '90003', 'BRAVO, JAMIE', 'FO', '90001', 'TESTER, PAT'];
  const { ctx, page, errors } = await world({});
  await page.goto(GO + '/'); await page.click('#topnav button[data-s="sched"]'); await page.waitForTimeout(300);
  const legs = await page.evaluate(t => window.flicaFromDetail(t, '0127'), L.join('\n'));
  check(legs.map(l => l.date).join(',') === '2026-12-31,2027-01-01,2027-01-01,2027-01-02,2027-01-13', 'detail dates: ' + legs.map(l => l.date).join(','));
  // the copies an older version made one month later (31 Jan, 1-2 Feb), plus a real flight on 1 Feb that must stay
  await page.evaluate(lg => {
    const sh = { '2026-12-31': '2027-01-31', '2027-01-01': '2027-02-01', '2027-01-02': '2027-02-02' };
    const ghosts = lg.filter(l => sh[l.date]).map((l, i) => ({ ...l, id: 'g' + i, src: 'flica', date: sh[l.date] }));
    const real = { id: 'r1', src: 'flica', date: '2027-02-01', from: 'CYYC', to: 'CYVR', fno: '123', dep: '0800', arr: '0900', trip: 'C400A', title: 'C400A', lt: true };
    localStorage.setItem('gfw_sched', JSON.stringify([...ghosts, real]));
    window.schReloadData();
  }, legs);
  await page.evaluate(t => window.flicaTest.receive({ v: 1, host: 'wja.flica.net', months: [{ bd: '0127', t }] }), L.join('\n'));
  await page.waitForSelector('#flDo', { timeout: 5000 }); await page.click('#flDo'); await page.waitForTimeout(400);
  const toastT = await page.locator('#toast').innerText();
  const sc = await page.evaluate(() => JSON.parse(localStorage.getItem('gfw_sched') || '[]'));
  const ds = sc.map(x => x.date).sort();
  check(!ds.includes('2027-01-31') && !ds.includes('2027-02-02') && ds.filter(d => d === '2027-02-01').length === 1 && sc.some(x => x.id === 'r1'), 'ghosts removed, real Feb flight kept: ' + ds.join(','));
  check(ds.includes('2026-12-31') && ds.includes('2027-01-13'), 'real legs imported: ' + ds.join(','));
  check(/removed 4 misplaced copies/.test(toastT), 'ghost toast: ' + toastT);
  check(!errors.length, 'month-end trip: ' + errors.join(' | '));
  await ctx.close();
});
await test('Month / Year in Review: real flights on the globe, summary of flights, airports, countries, block and NM', async () => {
  const fl = [
    { id: 'r1', date: '2026-12-03', fno: 'WS101', type: 'B38M', from: 'CYYC', to: 'CYVR', block: 1.6, out: '1500' },
    { id: 'r2', date: '2026-12-04', fno: 'WS1810', type: 'B38M', from: 'CYVR', to: 'PHNL', block: 6.4, out: '1800' },
    { id: 'r3', date: '2026-12-06', fno: 'WS1811', type: 'B38M', from: 'PHNL', to: 'CYYC', block: 6.0, out: '0900' },
    { id: 'r4', date: '2026-12-14', fno: 'WS2410', type: 'B38M', from: 'CYYC', to: 'MMUN', block: 5.1, out: '1400' },
    { id: 'r5', date: '2026-12-14', fno: 'WS2411', type: 'B38M', from: 'MMUN', to: 'CYYC', block: 5.6, out: '2100' },
    { id: 'r6', date: '2026-12-20', fno: 'XX', type: 'M20J', from: 'CYBW', to: 'CYBW', block: 1.0, out: '1700' },
    { id: 'r7', date: '2026-11-10', fno: 'WS3', type: 'B737', from: 'CYYC', to: 'KLAS', block: 2.5, out: '1600' } ];
  const { ctx, page, errors } = await world({ init: (f) => { try { if (!localStorage.getItem('t-seed3')) { localStorage.setItem('t-seed3', '1'); localStorage.setItem('gfw_log', JSON.stringify(f)); localStorage.setItem('gfw_apcity', JSON.stringify({ CYYC: 'Calgary', CYVR: 'Vancouver', PHNL: 'Honolulu', MMUN: 'Cancun', CYBW: 'Calgary/Springbank', KLAS: 'Las Vegas' })); } } catch (e) {} }, initArg: fl });
  await page.goto(GO + '/'); await page.evaluate(() => window.lgShowView('review'));
  await page.waitForSelector('#rvSum .tile', { timeout: 15000 });
  const opts = await page.locator('#rvSel option').allInnerTexts();
  check(opts.includes('2026 · Year in Review') && opts.includes('December 2026') && opts.includes('November 2026'), 'review periods: ' + opts.join('|'));
  let t = (await page.locator('#rvSum').innerText()).replace(/\s+/g, ' ');
  check(/flights 6/i.test(t) && /airports 4/i.test(t) && /countries 3/i.test(t) && /block time 25:42/i.test(t), 'month summary: ' + t);
  check(/Canada · Mexico · United States/.test(t) && /1 local flight/.test(t), 'countries + local: ' + t);
  const nm = +t.match(/nautical miles ([\d,]+)/i)[1].replace(/,/g, '');
  check(nm > 9600 && nm < 10100, 'NM great-circle: ' + nm);
  await page.waitForTimeout(1500); await page.screenshot({ path: '/tmp/rv-mid.png' });
  await page.evaluate(() => { const r = document.querySelector('#rvPos'); r.value = r.max; r.dispatchEvent(new Event('input')); });
  await page.waitForTimeout(300); await page.locator('#rvCv').screenshot({ path: '/tmp/rv-end.png' });
  // export a video at 4× (real-time recording of the canvas)
  await page.click('#rvSpeed'); await page.click('#rvSpeed');
  const dlP = page.waitForEvent('download', { timeout: 30000 }).catch(() => null);
  await page.click('#rvVid'); const dl = await dlP;
  check(dl && /^gofly-month-in-review-2026-12\.(mp4|webm)$/.test(dl.suggestedFilename()), 'video export: ' + (dl && dl.suggestedFilename()));
  if (dl) { const fp = await dl.path(); const { statSync } = await import('node:fs'); const sz = statSync(fp).size; check(sz > 20000 && sz < 3e6, 'video size ' + sz); }
  const picP = page.waitForEvent('download', { timeout: 15000 }).catch(() => null);
  await page.click('#rvPic'); const pic = await picP;
  check(pic && pic.suggestedFilename() === 'gofly-month-in-review-2026-12.jpg', 'picture: ' + (pic && pic.suggestedFilename()));
  if (pic) { const { statSync } = await import('node:fs'); const sz = statSync(await pic.path()).size; check(sz > 30000 && sz < 1.5e6, 'picture size ' + sz); }
  await page.selectOption('#rvSel', '2026'); await page.waitForTimeout(400); await page.waitForSelector('#rvSum .tile', { timeout: 15000 });
  t = (await page.locator('#rvSum').innerText()).replace(/\s+/g, ' ');
  check(/flights 7/i.test(t) && /airports 5/i.test(t) && /block time 28:12/i.test(t), 'year summary: ' + t);
  check(!errors.length, 'review: ' + errors.join(' | '));
  await ctx.close();
});
await test('fun stats never show "24 h"; the theme follows the device until picked; runway alignment is used', async () => {
  const { ctx, page, errors } = await world({ scheme: 'dark', init: () => { try { if (!localStorage.getItem('t-seed')) { localStorage.setItem('t-seed', '1'); localStorage.setItem('gfw_log', JSON.stringify([{ id: 'x1', date: '2025-01-01', from: 'CYYC', to: 'CYVR', block: 23.95 }, { id: 'x2', date: '2025-01-02', from: 'CYVR', to: 'CYYC', block: 23.95 }])); } } catch (e) { } } });
  await page.goto(GO + '/');
  check((await page.evaluate(() => document.documentElement.dataset.theme)) === 'night', 'dark device, no choice made: not night');
  check((await local(page, 'theme')) === null, 'following the device should not save a choice');
  await page.click('#themeBtn'); check((await local(page, 'theme')) === 'day', 'button choice not remembered');
  await page.reload(); check((await page.evaluate(() => document.documentElement.dataset.theme)) === 'day', 'remembered choice not used');
  await page.evaluate(() => window.lgShowView('fun')); await page.waitForTimeout(300);
  const fun = await page.locator('#lgView').innerText();
  check(!/\b24\s?h\b/.test(fun) && /2\s+days/.test(fun), 'fun stats day/hour carry: ' + fun.slice(0, 200).replace(/\s+/g, ' '));
  const ends = await page.evaluate(() => apEnds({ magdec: '14E', runways: [{ id: '16/34', alignment: '174' }, { id: '11/29', alignment: '40' }, '08/26'] }));
  check(JSON.stringify(ends.map(e => [e.name, e.hdgTrue, e.src])) === JSON.stringify([['16', 174, 'alignment'], ['34', 354, 'alignment'], ['11', 124, 'number'], ['29', 304, 'number'], ['08', 94, 'number'], ['26', 274, 'number']]), 'runway ends: ' + JSON.stringify(ends));
  check(!errors.length, 'misc: ' + errors.join(' | '));
  await ctx.close();
});

await test('duty calculator: CARs table, and the CA2 planning limits on top of it', async () => {
  const { ctx, page, errors } = await world();
  await page.goto(GO + '/'); await page.waitForTimeout(300);
  const r = await page.evaluate(() => {
    const { dutyCalc, zoned, DSET } = window.dutyTest, tz = 'America/Edmonton'; DSET.homeTz = tz; DSET.homeAp = 'CYYC';
    const mk = (rep, n, o = {}) => { const R = zoned('2026-12-10', rep, tz); let t = R + 3600e3; const L = [];
      for (let i = 0; i < n; i++) { const blk = (o.blk || 60) * 60000; L.push({ from: 'CYYC', to: i === n - 1 ? (o.to || 'CYYC') : 'CYVR', off: t, on: t + blk, pos: !!(o.dhLast && i === n - 1) }); t += blk + 50 * 60000; }
      return { key: 'x', report: R, legs: L, aug: 0, fac: '1', split: o.split ? { s: R + o.split[0] * 3600e3, e: R + o.split[1] * 3600e3 } : null, accTz: null }; };
    const run = (rules, ...a) => { DSET.rules = rules; const x = dutyCalc(mk(...a)); return { max: x.max, ext: x.ext, basis: x.basis, rest: x.restH, bad: !!x.ca2bad, lim: (x.limitEnd - mk(...a).report) / 3600e3 }; };
    const out = {};
    for (const [k, ...a] of [['d1400', '1400', 2], ['d1800', '1800', 3], ['d2330', '2330', 2], ['d0700', '0700', 4], ['e5', '1800', 5], ['m5', '0600', 5], ['six', '0900', 6],
      ['wocl', '2200', 2, { blk: 150 }], ['woclDh', '2200', 2, { blk: 150, dhLast: true }], ['away', '0700', 4, { to: 'CYVR', blk: 150 }], ['split', '0600', 2, { split: [3, 6] }], ['split5', '0600', 2, { split: [3, 9] }]])
      out[k] = { car: run('car', ...a), ca2: run('ca2', ...a) };
    DSET.rules = 'car'; return out; });
  const eq = (a, b, m) => check(a === b, `duty ${m}: got ${a}, want ${b}`);
  // CARs 700.28(4): 13:00-16:59 12.5 h, 17:00-21:59 12 h, 23:00-23:59 10 h, 07:00-12:59 13 h (1-4 flights); 5-6 flights one hour less
  eq(r.d1400.car.max, 12.5, 'CARs 14:00'); eq(r.d1800.car.max, 12, 'CARs 18:00'); eq(r.d2330.car.max, 10, 'CARs 23:30'); eq(r.d0700.car.max, 13, 'CARs 07:00'); eq(r.e5.car.max, 11, 'CARs 5 flights 18:00');
  // CA2 8-11.02 planning: 12 / 11 / 9 h; mornings unchanged
  eq(r.d1400.ca2.max, 12, 'CA2 14:00'); eq(r.d1800.ca2.max, 11, 'CA2 18:00'); eq(r.d2330.ca2.max, 9, 'CA2 23:30'); eq(r.d0700.ca2.max, 13, 'CA2 07:00');
  eq(r.d1400.ca2.basis, 'CA2 8-11.02', 'CA2 basis'); eq(r.d1400.ca2.lim, 12, 'CA2 latest on-block follows the lower limit');
  // 5 sectors: only 05:00-16:59; nothing past 5
  eq(r.e5.ca2.bad, true, 'CA2 5 sectors in the evening flagged'); eq(r.m5.ca2.bad, false, 'CA2 5 sectors in the morning allowed'); eq(r.m5.ca2.max, r.m5.car.max, 'CA2 5 sectors morning = CARs');
  eq(r.six.ca2.bad, true, 'CA2 6 sectors flagged'); eq(r.six.car.bad, false, 'CARs never flags');
  // 8-11.03: starts before the WOCL and runs past 02:30: 11 h, or 12 h when the last leg is a deadhead
  eq(r.wocl.ca2.max, 10, 'CA2 22:00 planning (10 h is below the 11 h WOCL cap)'); eq(r.woclDh.ca2.max <= 12, true, 'CA2 WOCL with deadhead');
  // 8-7.03(d): away from base, a duty over 12 h needs rest as long as the duty; CARs stays 10 h
  eq(r.away.car.rest, 10, 'CARs away rest'); eq(r.away.ca2.rest > 12, true, 'CA2 away rest matches a >12 h duty');
  // split duty: CARs credits a 3 h break; CA2 8-12 needs 5 h
  eq(r.split.car.ext > 0, true, 'CARs split credit'); eq(r.split.ca2.ext, 0, 'CA2 no credit under 5 h'); eq(r.split5.ca2.ext > 0, true, 'CA2 credit with a 6 h break');
  // the toggle on the card switches and is remembered
  await page.evaluate(() => window.openDuty()); await page.waitForTimeout(300);
  check((await page.textContent('#duRules')).includes('CARs'), 'toggle should start on CARs'); await page.click('#duRules'); await page.waitForTimeout(200);
  check((await page.textContent('#duRules')).includes('CA2'), 'toggle did not switch'); check((await local(page, 'dutyset')).rules === 'ca2', 'rules choice not saved');
  check(!errors.length, 'duty: ' + errors.join(' | '));
  await ctx.close();
});

await test('briefing helpers: forecast at ETA, NOTAM clean-up, three flight categories, fractions, spoken wording', async () => {
  const { ctx, page, errors } = await world();
  await page.goto(GO + '/'); await page.waitForTimeout(300);
  const r = await page.evaluate(() => { const t0 = 1800000000, h = 3600, { tafAt, saySpeak, sayDur } = window.briefTest;
    const taf = { validTimeFrom: t0, validTimeTo: t0 + 24 * h, fcsts: [{ timeFrom: t0, timeTo: t0 + 6 * h, wdir: 280, wspd: 10, visib: '6+', clouds: [{ cover: 'OVC', base: 1500 }] },
      { timeFrom: t0 + 2 * h, timeTo: t0 + 4 * h, fcstChange: 'TEMPO', visib: '2', wxString: '-SHRA BR', clouds: [{ cover: 'OVC', base: 800 }] },
      { timeFrom: t0 + 6 * h, timeTo: t0 + 24 * h, fcstChange: 'FM', wdir: 300, wspd: 15, visib: '6+', clouds: [{ cover: 'SCT', base: 4000 }] }] };
    const a = tafAt(taf, (t0 + 3 * h) * 1000), b = tafAt(taf, (t0 + 8 * h) * 1000), c = tafAt(taf, (t0 + 30 * h) * 1000);
    const nt = ntParse(ntText(JSON.stringify({ raw: '(C5694/26 NOTAMR C5691/26\nQ) CZVR/QMRLC/IV/NBO/A/000/999/4912N12311W005\nA) CYVR B) 2611162000 C) 2612152359 EST\nE) RWY 08L/26R CLSD.\nSECOND LINE)', english: null })));
    return { a: [a.cat, a.base.wspd, a.temp.length, a.temp[0].cat], b: [b.cat, b.base.wspd, b.temp.length], c: !!c.expired,
      nt: [nt.id, nt.loc, nt.est, nt.body, new Date(nt.from).toISOString()], plain: ntText('CYYC plain text'),
      cats: [catOf(0.125, 200), catOf(2, 5000), catOf(4, 5000), catOf(10, 2500), catOf(10, 9000), catOf(null, null)], chip: chip('LIFR'),
      vis: [0.13, 0.06, 0.38, 0.75, 1.5, 2.25, 3, '10+'].map(visFmt),
      say: saySpeak('CYVR IFR forecast around ETA: TEMPO 2 1/2 SM Light Showers Rain, Mist OVC 800.', { legs: [{ x: { from: 'CYYC', to: 'CYVR' } }], met: {}, taf: {}, nts: {}, apInfo: { CYVR: { name: 'VANCOUVER INTL' } } }), dur: [sayDur(720), sayDur(85), sayDur(60)] }; });
  const J = JSON.stringify, is = (a, b, m) => check(J(a) === J(b), `${m}: got ${J(a)}`);
  is(r.a, ['MVFR', 10, 1, 'IFR'], 'forecast at ETA inside a TEMPO'); is(r.b, ['VFR', 15, 0], 'forecast after the FM group'); is(r.c, true, 'TAF ends before ETA');
  is(r.nt, ['C5694/26', 'CYVR', true, 'RWY 08L/26R CLSD.\nSECOND LINE', '2026-11-16T20:00:00.000Z'], 'NOTAM parsed'); is(r.plain, 'CYYC plain text', 'plain NOTAM text untouched');
  is(r.cats, ['IFR', 'IFR', 'MVFR', 'MVFR', 'VFR', 'VFR'], 'three categories, no LIFR'); check(r.chip.includes('>IFR<') && !r.chip.includes('LIFR'), 'a leftover LIFR must show as IFR');
  is(r.vis, ['1/8', '1/16', '3/8', '3/4', '1 1/2', '2 1/4', '3', '10+'], 'visibility fractions');
  check(/^Vancouver is forecast IFR around your arrival, with at times 2 and a half miles in light rain showers and mist, OVC at 800 feet\.$/.test(r.say), 'spoken wording: ' + r.say);
  is(r.dur, ['12 hours', '1 hour 25 minutes', '1 hour'], 'spoken durations');
  check(!errors.length, 'helpers: ' + errors.join(' | '));
  await ctx.close();
});

await test('schedule changes, stale-sync reminder, rolling CARs limits, printable logbook, inbound aircraft', async () => {
  const day = n => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10), stale = day(-5);
  const log = [{ id: 'R1', date: day(-5), fno: 'WS101', type: 'B38M', reg: 'C-FAAA', from: 'CYYC', to: 'CYVR', block: 8, pic: 8 },
    { id: 'R2', date: day(-40), fno: 'WS102', type: 'B38M', reg: 'C-FAAB', from: 'CYVR', to: 'CYYC', block: 100, sic: 100, night: 25, other: 'Jane Smith' }];
  const sched = [{ id: 'S1', src: 'flica', date: day(1), from: 'CYYC', to: 'CYEG', dep: '1500', arr: '1700', fno: '201' }];
  const { ctx, page, errors } = await world({ init: ([l, sc, at]) => { try { if (!localStorage.getItem('t-seed')) { localStorage.setItem('t-seed', '1'); localStorage.setItem('gfw_log', JSON.stringify(l)); localStorage.setItem('gfw_sched', JSON.stringify(sc));
    localStorage.setItem('gfw_flicaMonths', JSON.stringify({ [at.slice(0, 7)]: { at: at + ' 10:00Z', legs: 1, n: 1 } })); } } catch (e) { } }, initArg: [log, sched, stale] });
  await page.goto(GO + '/'); await page.waitForTimeout(500);
  // what changed since the last import
  const d = await page.evaluate(() => window.flicaDiff(
    [{ date: '2026-12-10', fno: '131', from: 'CYYC', to: 'CYVR', dep: '0700', arr: '0800', lt: true }, { date: '2026-12-11', fno: '133', from: 'CYYC', to: 'CYEG', dep: '0900', lt: true }, { date: '2026-12-12', title: 'SOF', allDay: true }],
    [{ date: '2026-12-10', fno: 'WS131', from: 'CYYC', to: 'CYVR', dep: '0715', arr: '0815', lt: true }, { date: '2026-12-12', title: 'sof', allDay: true }, { date: '2026-12-13', fno: '140', from: 'CYYC', to: 'KLAS', dep: '1000', lt: true, dh: true }]));
  check(d.added.length === 1 && d.added[0].fno === '140', 'diff: added leg'); check(d.removed.length === 1 && d.removed[0].fno === '133', 'diff: removed leg');
  check(d.changed.length === 1 && d.changed[0].what.join() === 'times', 'diff: time change found, the same office day is not a change: ' + JSON.stringify(d.changed.map(c => c.what)));
  // stale reminder on the Schedule board and the Dashboard
  await page.evaluate(() => showSection('sched')); await page.waitForTimeout(300);
  check(/Last FLICA sync [45] days ago/.test(await page.locator('#schView').innerText()), 'stale FLICA reminder on the Board');
  await page.evaluate(() => showSection('home')); await page.waitForTimeout(500);
  check(/Last FLICA sync [45] days ago/.test(await page.locator('#dashBody').innerText()), 'stale FLICA reminder on the Dashboard');
  // rolling CARs limits: whole logbook for flight time, plus scheduled legs after the last logged day
  const R = await page.evaluate(() => window.dutyTest.rollingLimits());
  const near = (a, b) => Math.abs(a - b) < 0.01;
  check(near(R.ft[0].cur, 8) && near(R.ft[1].cur, 108) && near(R.ft[2].cur, 108), 'flight time now (28/90/365): ' + R.ft.map(x => x.cur).join(' / '));
  check(near(R.ft[0].peak, 10) && R.ft[0].peakDay > R.today && R.schFt === 1, 'peak includes the scheduled leg: ' + R.ft[0].peak);
  check(R.wk[0].max === 60 && R.wk[1].max === 192 && R.ft[0].max === 112 && R.ft[1].max === 300 && R.ft[2].max === 1000, 'CARs numbers');
  check(near(R.wk[0].peak, 3.25), 'hours of work peak = report 60 min before + 2 h + release 15 min: ' + R.wk[0].peak);
  await page.evaluate(() => { showSection('sched'); }); await page.evaluate(() => { const b = [...document.querySelectorAll('#schSeg [data-sv]')].find(x => x.dataset.sv === 'duty'); b && b.click(); }); await page.waitForTimeout(300);
  check(/Rolling limits/i.test(await page.locator('#rollCard').innerText()), 'rolling limits card in Duty time');
  // printable logbook
  const P = await page.evaluate(() => window.lgPrintHTML());
  check(P.n === 2 && P.pages === 1, 'print: 2 flights on 1 page');
  check(/Total to date/.test(P.html) && /108\.0/.test(P.html) && /FLIGHT EXPERIENCE SUMMARY/.test(P.html), 'print: totals and summary');
  check(/Jane Smith/.test(P.html) && /<td>Self<\/td>/.test(P.html), 'print: PIC / co-pilot columns');
  await page.evaluate(() => showSection('log')); await page.waitForTimeout(200);
  await page.evaluate(() => { const b = [...document.querySelectorAll('#lgSeg button')].find(x => x.dataset.v === 'data'); b && b.click(); }); await page.waitForTimeout(200);
  await page.click('#lgPrint'); await page.waitForTimeout(200);
  check((await page.locator('#lgPrintView .lgp-page').count()) === 2, 'print view shows the summary and one logbook page');
  await page.click('#lgpX'); check(!(await page.$('#lgPrintView')), 'print view closes');
  // inbound aircraft
  const I = await page.evaluate(() => { const off = Date.parse('2026-12-10T15:00:00Z'); return window.briefTest.inboundInfo({ x: { from: 'CYYC' }, off, fp: { inbound: { to: 'CYYC', from: 'CYVR', in: '2026-12-10T14:42:00Z', offActual: true } } }); });
  check(I && I.turn === 18 && I.state === 'airborne', 'inbound: 18 min turn, airborne');
  check(!(await page.evaluate(() => window.briefTest.inboundInfo({ x: { from: 'CYYC' }, off: 0, fp: { inbound: { to: 'CYEG' } } }))), 'inbound to another airport is ignored');
  // Listen names the crew (FLICA plus pilots added in the briefing) but never says a rating or note
  const said = await page.evaluate(() => { const off = Date.parse('2026-12-10T15:00:00Z');
    localStorage.setItem('gfw_crew', JSON.stringify([{ id: 'p:jones pat', kind: 'p', name: 'Pat Jones', rating: 'wiener', note: 'SECRETNOTE' }, { id: 'd:2026-12-10|WS131|CYYC', kind: 'd', names: ['Pat Jones'] }]));
    try { return window.briefTest.briefSpeech({ r: { none: true }, d: {}, met: {}, taf: {}, nts: {}, pir: {}, legs: [{ x: { date: '2026-12-10', fno: 'WS131', from: 'CYYC', to: 'CYVR', crew: ['CA Jane Smith', 'FO Me (you)'] }, off, on: off + 5400e3 }] }).join(' '); } catch (e) { return 'ERR ' + e.message; } });
  check(/flying with Jane Smith/.test(said) && /Pat Jones: you rated them wiener\. Your note: SECRETNOTE\./.test(said) && !/Me \(you\)/i.test(said), 'Listen names crew with ratings and notes: ' + said.slice(0, 300));
  const quiet = await page.evaluate(() => { localStorage.setItem('gfw_crewSayOff', 'true'); const off = Date.parse('2026-12-10T15:00:00Z');
    try { return window.briefTest.briefSpeech({ r: { none: true }, d: {}, met: {}, taf: {}, nts: {}, pir: {}, legs: [{ x: { date: '2026-12-10', fno: 'WS131', from: 'CYYC', to: 'CYVR', crew: ['CA Jane Smith'] }, off, on: off + 5400e3 }] }).join(' '); } catch (e) { return 'ERR ' + e.message; } finally { localStorage.removeItem('gfw_crewSayOff'); } });
  check(/Pat Jones/.test(quiet) && !/SECRETNOTE|wiener/i.test(quiet), 'switch off: names only: ' + quiet.slice(0, 200));
  check(!errors.length, 'gaps: ' + errors.join(' | '));
  await ctx.close();
});

await test('inside the Android app: newer APK banner, Later, app version in About; nothing in a browser', async () => {
  const { ctx, page, errors } = await world({});
  await page.route('**/app-version.json', r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ android: { build: 3, version: '0.3.0', url: 'https://expo.dev/accounts/x/projects/go-fly/builds/abc', notes: 'Phone voices.' } }) }));
  await page.goto(GO + '/'); await page.waitForTimeout(4600);
  check(!(await page.$('#appUpd')), 'no banner in a normal browser');
  const p2 = await ctx.newPage();
  await p2.addInitScript(() => { window.__gfApp = { platform: 'android', version: '0.2.0', build: 2 }; });
  await p2.route('**/app-version.json', r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ android: { build: 3, version: '0.3.0', url: 'https://expo.dev/accounts/x/projects/go-fly/builds/abc', notes: 'Phone voices.' } }) }));
  await p2.goto(GO + '/'); await p2.waitForTimeout(4600);
  check(/0\.3\.0 is ready/.test(await p2.locator('#appUpd').innerText()), 'banner offers the newer APK');
  check((await p2.getAttribute('#appUpd a', 'href')).startsWith('https://expo.dev/'), 'download link is the expo.dev build');
  await p2.click('#appUpdX'); check(!(await p2.$('#appUpd')), 'Later hides it');
  await p2.reload(); await p2.waitForTimeout(4600); check(!(await p2.$('#appUpd')), 'and it stays hidden for that build');
  await p2.evaluate(() => showSection('more')); await p2.waitForTimeout(200);
  check(/Go Fly app 0\.2\.0 \(build 2, Android\)/.test(await p2.locator('#appVerLine').innerText()), 'About shows the app version');
  const p3 = await ctx.newPage();
  await p3.addInitScript(() => { window.__gfApp = { platform: 'android', version: '0.2.0', build: 2 }; });
  await p3.route('**/app-version.json', r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ android: { build: 9, version: '9', url: 'https://evil.test/x.apk' } }) }));
  await p3.evaluate(() => localStorage.removeItem('gfw_appUpdSkip')).catch(() => {});
  await p3.goto(GO + '/'); await p3.waitForTimeout(4600);
  check(!(await p3.$('#appUpd')), 'a link that is not expo.dev is never offered');
  // the first Android build didn't inject __gfApp: its web view's user agent still gives it away
  const p4 = await ctx.newPage();
  await p4.addInitScript(() => { Object.defineProperty(navigator, 'userAgent', { get: () => 'Mozilla/5.0 (Linux; Android 15; Pixel 9 Pro; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0 Mobile Safari/537.36' }); localStorage.removeItem('gfw_appUpdSkip'); });
  await p4.route('**/app-version.json', r => r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ android: { build: 3, version: '0.3.0', url: 'https://expo.dev/accounts/x/projects/go-fly/builds/abc' } }) }));
  await p4.goto(GO + '/'); await p4.waitForTimeout(4600);
  check(/0\.3\.0 is ready/.test(await p4.locator('#appUpd').innerText().catch(() => '')), 'the first app build (no __gfApp) is offered the update too');
  check(!errors.length, 'app update: ' + errors.join(' | '));
  await ctx.close();
});

await test('airport list: logbook map and calculations find airports beyond the built-in list (Casper, Inuvik, IATA codes)', async () => {
  const { ctx, page, errors } = await world({});
  await page.goto(GO + '/'); await page.waitForTimeout(300);
  const r = await page.evaluate(async () => { const ids = ['KCPR', 'CPR', 'YZF', 'CYEV', 'JAC', 'CYYC', 'ZZZZ']; const c = await apCoords(ids); return ids.map((i, n) => [i, lgApKey(i), c[n]]); });
  const got = Object.fromEntries(r.map(([i, k, c]) => [i, [k, c]]));
  check(got.KCPR[1] && Math.abs(got.KCPR[1][0] - 42.9) < 0.1 && got.CPR[0] === 'KCPR', 'Casper by ICAO and IATA: ' + JSON.stringify(got.CPR));
  check(got.YZF[0] === 'CYZF' && got.CYEV[1] && got.JAC[0] === 'KJAC', 'Yellowknife, Inuvik, Jackson: ' + JSON.stringify([got.YZF, got.CYEV, got.JAC]));
  check(got.CYYC[1][0] === 51.13 && got.ZZZZ[1] === null, 'built-in list still wins; unknown stays unknown');
  const north = await page.evaluate(async () => { const ids = ['CJW7', 'CYSF', 'YKJ', 'CYBE', 'CZFD', 'CZWL', 'CYNL']; const c = await apCoords(ids); return ids.filter((i, n) => !c[n]); });
  check(!north.length, 'northern Saskatchewan strips (Cigar Lake, Stony Rapids, Key Lake, Uranium City…): missing ' + north.join(' '));
  check(!errors.length, 'airport list: ' + errors.join(' | '));
  await ctx.close();
});

await test('map airports: a full METAR answer is split and asked again, so no airport is dropped', async () => {
  const { ctx, page, errors } = await world({});
  await page.goto(GO + '/'); await page.waitForTimeout(300);
  const r = await page.evaluate(async () => {
    if (typeof metarBox !== 'function') return { err: 'no metarBox' };
    let calls = 0;
    // the feed stops at 400: a big box comes back full (without Casper); a small one has everything in it
    const fake = async (k, p) => { calls++; const [s, w, n, e] = p.bbox.split(',').map(Number);
      const casper = { icaoId: 'KCPR', lat: 42.9, lon: -106.46, obsTime: 2 };
      if (n - s > 4) return Array.from({ length: 400 }, (_, i) => ({ icaoId: 'X' + i, lat: s + 0.01, lon: w + 0.01, obsTime: 1 }));
      return casper.lat >= s && casper.lat < n && casper.lon >= w && casper.lon < e ? [casper] : [];
    };
    const d = await metarBox([35, -122, 50, -98], fake); return { calls, has: d.some(m => m.icaoId === 'KCPR') };
  });
  check(!r.err && r.has && r.calls > 1, 'full box split until Casper shows: ' + JSON.stringify(r));
  check(!errors.length, 'map airports: ' + errors.join(' | '));
  await ctx.close();
});

await test('bottle to throttle: duty time shows when to put down the beer, then that it is down', async () => {
  const z = ms => { const d = new Date(ms); return { date: d.toISOString().slice(0, 10), hm: d.toISOString().slice(11, 16).replace(':', '') }; };
  const dep = Date.now() + 20 * 3600e3, a = z(dep), b = z(dep + 90 * 60e3);
  const leg = { id: 'bt1', date: a.date, fno: 'WS131', from: 'CYYC', to: 'CYVR', dep: a.hm, arr: b.hm };
  const { ctx, page, errors } = await world({ init: l => { try { if (!localStorage.getItem('t-seed')) { localStorage.setItem('t-seed', '1'); localStorage.setItem('gfw_sched', JSON.stringify([l])); } } catch (e) { } }, initArg: leg });
  await page.goto(GO + '/'); await page.evaluate(() => showSection('sched')); await page.click('#schSeg [data-sv="duty"]'); await page.waitForTimeout(400);
  const txt = await page.locator('#schView').innerText();
  check(/Put down the beer at/i.test(txt) && /12 h before report/.test(txt), 'duty time: put down the beer at …: ' + (txt.match(/beer[^\n]*/i) || [''])[0]);
  check(!errors.length, 'b2t: ' + errors.join(' | '));
  await ctx.close();
});

await test('ReportLink calendar import: duties, deadheads, overnight releases, months, estimated times', async () => {
  const xls = await readFile(new URL('./fixtures/reportlink-sample.xls', import.meta.url), 'utf8');
  const { ctx, page, errors } = await world({});
  await page.goto(GO + '/'); await page.waitForTimeout(400);
  const P = await page.evaluate(t => window.rlTest.parse(t), xls);
  check(P && P.month === '2027-03' && P.base === 'YEG' && P.first === '2027-02-28' && P.last === '2027-04-03', 'month, base, first and last day: ' + JSON.stringify(P && [P.month, P.base, P.first, P.last]));
  const sum = P.duties.map(d => (d.trip || '-') + ':' + d.legs.map(l => (l.dh ? '*' : '') + l.fno + l.from + l.to).join(',') + ':' + (d.end ? 'r' + d.end.date + d.end.t : 'c' + d.co.date + d.co.t));
  check(JSON.stringify(sum) === JSON.stringify(['T1001:101YEGYYC,*202YYCYVR:r2027-03-011400', 'T1001:303YVRYEG:c2027-03-021300', 'T2002:404YEGYYZ:r2027-03-050130', 'T2002:405YYZYEG:c2027-03-061215', 'T2002:501YEGYVR:c2027-04-010900']), 'duties: ' + JSON.stringify(sum));
  const L = await page.evaluate(t => window.rlTest.legs(window.rlTest.parse(t), 'UTC'), xls);
  const f = L[0], last = L[1];
  check(f.from === 'CYEG' && f.to === 'CYYC' && f.report === '0600' && f.dep === '0700' && f.est, 'first leg leaves an hour after a 06:00 check-in (times read in UTC here): ' + JSON.stringify(f));
  check(last.dh && last.arr === '1345' && last.to === 'CYVR', 'deadhead arrives 15 min before the 14:00 release: ' + JSON.stringify(last));
  const ov = L.find(x => x.fno === '404');
  check(ov.date === '2027-03-04' && ov.dep === '2300' && ov.arr === '0115', 'overnight leg released after midnight: ' + JSON.stringify(ov));
  check(!JSON.stringify(L).match(/Hotel|Inn|555|Passport/), 'hotels, phone numbers and header details are not kept');
  await page.evaluate(t => window.rlTest.import(t), xls); await page.waitForTimeout(300);
  const items = await local(page, 'sched');
  check(items.filter(x => x.src === 'reportlink').length === 6, 'six flights saved');
  await page.evaluate(t => window.rlTest.import(t), xls); await page.waitForTimeout(300);
  check((await local(page, 'sched')).filter(x => x.src === 'reportlink').length === 6, 'importing again replaces, no duplicates');
  check(/0 changes/.test(await page.locator('#toast').innerText()), 'second import reports no changes');
  check(!errors.length, 'reportlink: ' + errors.join(' | '));
  await ctx.close();
});

await test('Update logbook from FLICA: only after a sync on or after the 1st; times update, nothing is duplicated', async () => {
  const d = new Date(), pm = new Date(Date.UTC(d.getFullYear(), d.getMonth() - 1, 1)), M = pm.toISOString().slice(0, 7), lastDay = new Date(Date.UTC(d.getFullYear(), d.getMonth(), 0)).toISOString().slice(0, 10);
  const crew = ['CA Jane Smith', 'FO Pat Pilot (you)'];   // airports use zones with no clock changes (Regina UTC-6, Phoenix UTC-7), so the result doesn't depend on the browser's time zone data
  const sched = [{ id: 'a', src: 'flica', date: M + '-20', from: 'CYYC', to: 'CYVR', dep: '0700', arr: '0745', fno: '131', lt: true, trip: 'C301', title: 'C301', crew },
    { id: 'b', src: 'flica', date: M + '-20', from: 'CYVR', to: 'CYYC', dep: '0900', arr: '1120', fno: '132', lt: true, trip: 'C301', title: 'C301', crew },
    { id: 'c', src: 'flica', date: M + '-21', from: 'CYYC', to: 'CYEG', dep: '1000', arr: '1045', fno: '3101', lt: true, dh: true, trip: 'C302', title: 'C302', crew: [] }];
  const log = [{ id: 'L1', date: M + '-20', fno: 'WS131', type: 'B38M', reg: 'C-FABC', from: 'CYYC', to: 'CYVR', out: '1400', in: '1530', block: 1.5, sic: 1.5, pos: 'FO', remarks: 'Flight Crew View' }];
  const { ctx, page, errors } = await world({ init: ([s, l, m, at]) => { try { if (!localStorage.getItem('t-seed')) { localStorage.setItem('t-seed', '1'); localStorage.setItem('gfw_sched', JSON.stringify(s)); localStorage.setItem('gfw_log', JSON.stringify(l));
    localStorage.setItem('gfw_aptz', JSON.stringify({ CYYC: 'America/Regina', CYVR: 'America/Phoenix', CYEG: 'America/Regina' })); localStorage.setItem('gfw_flicaMonths', JSON.stringify({ [m]: { at: at + ' 10:00Z', legs: 3, n: 3 } })); } } catch (e) { } }, initArg: [sched, log, M, lastDay] });
  await page.goto(GO + '/'); await page.waitForTimeout(400);
  const roster = async () => { await page.evaluate(() => showSection('sched')); await page.waitForTimeout(200);
    await page.evaluate(() => { const b = [...document.querySelectorAll('#schSeg [data-sv]')].find(x => x.dataset.sv === 'roster'); b && b.click(); }); await page.waitForTimeout(200);
    await page.click('#rPrev'); await page.waitForTimeout(200); };
  await roster();
  check(!(await page.$('#rLog')), 'Update logbook offered before a sync on/after the 1st'); check(/sync FLICA on or after/.test(await page.locator('#schView').innerText()), 'no hint to sync after the 1st');
  await page.evaluate(m => localStorage.setItem('gfw_flicaMonths', JSON.stringify({ [m]: { at: new Date().toISOString().slice(0, 10) + ' 10:00Z', legs: 3, n: 3 } })), M);
  await page.reload(); await page.waitForTimeout(400); await roster();
  check(!!(await page.$('#rLog')), 'Update logbook missing after a sync on/after the 1st');
  await page.click('#rLog'); await page.waitForSelector('#lgImpGo', { timeout: 8000 });
  const prev = (await page.locator('#lgImp').innerText()).replace(/\s+/g, ' ');
  check(/1 new flight/.test(prev) && /1 with new times/.test(prev) && /1 deadhead skipped/.test(prev), 'preview: ' + prev.slice(0, 160));
  await page.click('#lgImpGo'); await page.waitForTimeout(400);
  const L = await local(page, 'log'), a = L.find(f => f.id === 'L1'), b = L.find(f => f.id !== 'L1');
  check(L.length === 2, 'logbook should hold 2 flights, has ' + L.length);
  check(a && a.out === '1300' && a.in === '1445' && Math.abs(a.block - 1.75) < 0.01 && a.reg === 'C-FABC' && a.remarks === 'Flight Crew View' && a.fno === 'WS131', 'matched flight: FLICA times in, aircraft and remarks kept: ' + JSON.stringify(a));
  check(b && b.fno === 'WS132' && b.from === 'CYVR' && b.out === '1600' && b.in === '1720' && b.pos === 'FO' && b.sic > 1.3 && !b.pic && /Jane Smith/.test(b.other || '') && !/Pat Pilot/.test(b.other || ''), 'new flight: ' + JSON.stringify(b));
  check(!L.some(f => f.to === 'CYEG'), 'deadhead was logged');
  check(!errors.length, 'logbook from FLICA: ' + errors.join(' | '));
  await ctx.close();
});

if (LEAF) await test('Leaflet loads with its integrity hashes (index and family page)', async () => {
  const { ctx, page, errors } = await world();
  await page.goto(GO + '/'); await page.waitForTimeout(500);
  check(await page.evaluate(() => typeof L === 'object' && !!L.map), 'index: Leaflet blocked (integrity mismatch?)');
  await page.goto(GO + '/family'); await page.waitForTimeout(500);
  check(await page.evaluate(() => typeof L === 'object'), 'family: Leaflet blocked (integrity mismatch?)');
  check(!errors.length, 'leaflet: ' + errors.join(' | '));
  await ctx.close();
}); else notes.push('LEAFLET_DIR not set: integrity hashes not checked');

await browser.close();
for (const n of notes) console.log('note: ' + n);
if (fails.length) { console.error('FAIL\n' + fails.join('\n')); process.exit(1); }
console.log('PASS: browser regression tests');
