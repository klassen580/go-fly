// Live check of the separately deployed gofly-wx Worker (it is NOT deployed by pushing).
// Calls the live Worker with a set of probe URLs and fails if what it allows or refuses differs from
// the allowlist in workers/gofly-wx.js on this commit, which means the Worker needs a manual redeploy.
// Run: node tests/worker-live.mjs   (WORKER_URL overrides the address)
import { readFileSync } from 'node:fs';

const BASE = (process.env.WORKER_URL || 'https://gofly-wx.goflywx.workers.dev').replace(/\/+$/, '');
const src = readFileSync(new URL('../workers/gofly-wx.js', import.meta.url), 'utf8');
const m = src.match(/^const ALLOW = (\/.*\/);$/m);
if (!m) { console.error('Could not find ALLOW in workers/gofly-wx.js'); process.exit(2); }
const ALLOW = eval(m[1]);

// Same normalisation as the Worker: resolve the URL as fetch() would, refuse userinfo.
const expected = u => { try { const t = new URL(u); return !(t.username || t.password) && ALLOW.test(t.href); } catch { return false; } };
const REFUSED = 'only aviation weather and traffic requests are allowed';

const PROBES = [
  'https://aviationweather.gov/api/data/metar?ids=CYYC&format=json',
  'https://plan.navcanada.ca/weather/api/alpha/?site=CYYC&alpha=metar',
  'https://api.adsb.lol/v2/point/51.1/-114.0/5',
  'https://opensky-network.org/api/states/all?lamin=50.9&lomin=-114.3&lamax=51.3&lomax=-113.8',
  'https://services.swpc.noaa.gov/products/noaa-scales.json',
  'https://services.swpc.noaa.gov/products/noaa-planetary-k-index-forecast.json',
  // must be refused
  'https://aviationweather.gov/api/data/../../robots.txt',
  'https://aviationweather.gov/api/data/%2e%2e/%2e%2e/robots.txt',
  'https://user:pw@aviationweather.gov/api/data/metar?ids=CYYC',
  'https://services.swpc.noaa.gov/products/other.json',
  'https://example.com/',
];

let bad = 0;
for (const u of PROBES) {
  const want = expected(u);
  let status = 0, body = '', headers = new Headers();
  try {
    const r = await fetch(BASE + '/?url=' + encodeURIComponent(u), { signal: AbortSignal.timeout(20000) });
    status = r.status; headers = r.headers; body = (await r.text()).slice(0, 300);
  } catch (e) { console.log(`ERROR  ${u}: ${e.message}`); bad++; continue; }
  const refused = status === 403 && body.includes(REFUSED);
  const allowed = !refused;
  let note = '';
  if (allowed && want && headers.get('x-content-type-options') !== 'nosniff') note = ' (missing nosniff header: old Worker code?)';
  const ok = allowed === want && !note;
  if (!ok) bad++;
  console.log(`${ok ? 'OK   ' : 'FAIL '} ${want ? 'allow ' : 'refuse'} ${u} -> HTTP ${status}${refused ? ' refused' : ''}${note}`);
}
if (bad) {
  console.log(`\n${bad} probe(s) don't match workers/gofly-wx.js on this commit. Redeploy the gofly-wx Worker (see CLAUDE.md).`);
  process.exit(1);
}
console.log('\nThe live Worker matches workers/gofly-wx.js.');
