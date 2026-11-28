// Browser smoke test: serves the repo statically, loads index.html in headless Chromium, walks every tab,
// and fails on uncaught page errors. Run: node tests/smoke.mjs   (needs the `playwright` package + Chromium)
//
// What counts as a failure, deliberately:
//  - any `pageerror` (uncaught exception or unhandled promise rejection in the page)
//  - any console.error EXCEPT the browser's own network-failure messages ("Failed to load resource", net::ERR_*),
//    which are expected here: /api/* has no Cloudflare Access login on a static server, and every third-party
//    request (weather feeds, map tiles, fonts, Leaflet from unpkg) is blocked so the test never depends on them.
//  - a fixture METAR with HTML in its fields managing to run script (XSS canary), or the page failing to render.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json', '.json': 'application/json' };

const server = createServer(async (req, res) => {
  const p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (p.startsWith('/api/')) { res.writeHead(401, { 'Content-Type': 'application/json' }); return res.end('{"error":"Not signed in"}'); }
  const file = normalize(join(ROOT, p === '/' ? 'index.html' : p));
  if (!file.startsWith(ROOT.endsWith(sep) ? ROOT : ROOT + sep)) { res.writeHead(403); return res.end(); }
  try { const b = await readFile(file); res.writeHead(200, { 'Content-Type': TYPES[extname(file)] || 'application/octet-stream' }); res.end(b); }
  catch (e) { res.writeHead(404); res.end('not found'); }
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;

const XSS = '"><img src=x onerror="window.__xss=1">';
const now = Math.floor(Date.now() / 1000);
const METAR = [{ icaoId: 'CYYC', name: 'Calgary ' + XSS, obsTime: now - 600, metarType: 'METAR', fltCat: 'VFR' + XSS, rawOb: 'CYYC 281200Z 27015G25KT 15SM FEW040 M05/M10 A3001 ' + XSS,
  temp: -5, dewp: -10, wdir: 270, wspd: 15, wgst: 25, visib: '6+', altim: 1016.3, elev: 1084, lat: 51.11, lon: -114.02, wxString: '-SN', clouds: [{ cover: 'FEW', base: 4000 }] }];

const errors = [], ignored = [];
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  page.on('pageerror', e => errors.push('pageerror: ' + (e.stack || e.message)));
  page.on('console', m => {
    if (m.type() !== 'error') return;
    const t = m.text();
    (/^Failed to load resource|net::ERR_/.test(t) ? ignored : errors).push('console.error: ' + t);
  });
  await page.route('**/*', route => {
    const u = route.request().url();
    if (u.startsWith(base)) return route.continue();
    // NOAA METAR fixture, whichever way the app routes it (own proxy or direct); everything else third-party is blocked
    if (decodeURIComponent(u).includes('aviationweather.gov/api/data/metar'))
      return route.fulfill({ status: 200, contentType: 'application/json', headers: { 'Access-Control-Allow-Origin': '*' }, body: JSON.stringify(METAR) });
    return route.abort('blockedbyclient');
  });

  await page.goto(base + '/', { waitUntil: 'load' });
  await page.waitForTimeout(1500);
  if (!(await page.locator('#topnav button').count())) errors.push('page did not render its navigation');

  // walk every top-level section and weather sub-tab
  const sections = await page.$$eval('#topnav button[data-s]', bs => bs.map(b => b.dataset.s));
  for (const s of sections) {
    await page.click(`#topnav button[data-s="${s}"]`);
    await page.waitForTimeout(400);
    if (s === 'wx') {
      const subs = await page.$$eval('#subnav button[data-t]', bs => bs.map(b => b.dataset.t));
      for (const t of subs) { await page.click(`#subnav button[data-t="${t}"]`); await page.waitForTimeout(400); }
    }
  }
  await page.click('#gear'); await page.waitForTimeout(300);

  // station page with the hostile fixture: must render, escaped
  await page.click('#topnav button[data-s="wx"]');
  await page.click('#subnav button[data-t="wx"]');
  await page.fill('#q', 'CYYC'); await page.click('#qGo');
  await page.waitForSelector('#station h2', { timeout: 10000 });
  await page.waitForTimeout(800);
  const html = await page.$eval('#station', e => e.innerHTML);
  if (!html.includes('CYYC 281200Z')) errors.push('station page did not show the fixture METAR');
  if (await page.evaluate(() => window.__xss)) errors.push('XSS canary fired: feed data was rendered as HTML');
  if (await page.$('#station img[src="x"]')) errors.push('fixture HTML was injected into the station page');
} finally {
  await browser.close();
  server.close();
}

console.log(`ignored ${ignored.length} expected network-failure console message(s)`);
if (errors.length) { console.error('FAIL\n' + errors.join('\n')); process.exit(1); }
console.log('PASS: no page errors');
