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
async function world({ scheme = 'light', api = makeApi(), init } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, colorScheme: scheme, serviceWorkers: 'block', acceptDownloads: true });
  const errors = [];
  ctx.on('page', p => {
    p.on('pageerror', e => errors.push(p.url().slice(0, 40) + ' pageerror: ' + e.message));
    p.on('console', m => { if (m.type() === 'error' && !/^Failed to load resource|net::ERR_/.test(m.text())) errors.push('console.error: ' + m.text().slice(0, 200)); });
  });
  if (init) await ctx.addInitScript(init);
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
