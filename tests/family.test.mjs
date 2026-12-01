// Family page API: secret-key check (no Access login), and what the page is allowed to see.
// Run: node --test tests/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { onRequest } from '../functions/api/[[route]].js';
import { familyView, sha256hex } from '../functions/_family.js';
import { ensureSchema } from '../functions/_pilots.js';
import { makeD1 } from './d1.mjs';

const OWNER = 'owner@example.com';
// real SQL: the schedule is stored for OWNER; kv holds the family key the way the API writes it
async function fakeDB(sched, kv = {}) {
  const DB = makeD1(), env = { DB };
  await ensureSchema(env);
  for (const x of sched) DB.raw.prepare('INSERT INTO p_records (owner, store, id, data, deleted, updated) VALUES (?, ?, ?, ?, 0, 1)').run(OWNER, 'sched', String(x.id), JSON.stringify(x));
  if (kv.familyKeyHash) { DB.raw.prepare('INSERT INTO p_kv (owner, k, v) VALUES (?, ?, ?)').run(OWNER, 'familyKeyHash', kv.familyKeyHash); DB.raw.prepare('INSERT INTO kv (k, v) VALUES (?, ?)').run('fam:' + kv.familyKeyHash, OWNER); }
  return DB;
}
const H = 3600e3, now = Date.now();
const z = ms => { const d = new Date(ms); return [d.toISOString().slice(0, 10), String(d.getUTCHours()).padStart(2, '0') + String(d.getUTCMinutes()).padStart(2, '0')]; };
const leg = (dep, arr, from, to, fno, extra = {}) => ({ id: from + to + dep, date: z(dep)[0], dep: z(dep)[1], arr: z(arr)[1], from, to, fno, crew: [{ pos: 'CA', name: 'SECRET CAPTAIN' }], hotel: 'Secret Hotel', notes: 'secret note', ...extra });
const sched = [
  leg(now - 30 * H, now - 27 * H, 'CYYC', 'CYVR', 'WS101'),
  leg(now - 26 * H, now - 25 * H, 'CYVR', 'CYYC', 'WS102'),
  leg(now - H, now + 2 * H, 'CYYC', 'KSFO', 'WS1500'),
  leg(now + 3 * H, now + 5.5 * H, 'KSFO', 'CYYC', 'WS1501'),
  { id: 'office', date: z(now + 48 * H)[0], dep: '0800', label: 'SOF' }
];
globalThis.fetch = async u => {
  u = String(u);
  if (u.includes('/airport?')) return new Response(JSON.stringify([{ icaoId: 'CYYC', name: 'CALGARY INTL', lat: 51.13, lon: -114.01 }, { icaoId: 'KSFO', name: 'SAN FRANCISCO INTL', lat: 37.62, lon: -122.38 }, { icaoId: 'CYVR', name: 'VANCOUVER INTL', lat: 49.19, lon: -123.18 }]));
  if (u.includes('/v2/callsign/WJA1500')) return new Response(JSON.stringify({ ac: [{ flight: 'WJA1500 ', lat: 45, lon: -119, alt_baro: 37000, gs: 450, track: 200, seen_pos: 3 }] }));
  if (u.includes('/v2/callsign/')) return new Response(JSON.stringify({ ac: [] }));
  return new Response('{}', { status: 404 });
};
const KEY = 'abcdefghijklmnopqrstuvwxyz012345';
const req = async (path, headers = {}, method = 'GET') => ({ request: new Request('https://go-fly.pages.dev/api/' + path, { method, headers }), env: { OWNER_EMAIL: OWNER, DB: await fakeDB(sched, { familyKeyHash: HASH }) } });
const HASH = await sha256hex(KEY);

test('family: refuses a missing, malformed or wrong key, and the query string', async () => {
  for (const h of [{}, { 'X-Family-Key': 'short' }, { 'X-Family-Key': KEY.replace('a', 'b') }]) {
    const r = await onRequest(await req('family', h));
    assert.equal(r.status, 403);
  }
  const r = await onRequest({ request: new Request('https://go-fly.pages.dev/api/family?k=' + KEY), env: { OWNER_EMAIL: OWNER, DB: await fakeDB(sched, { familyKeyHash: HASH }) } });
  assert.equal(r.status, 403);
});
test('family: refuses when the link is turned off', async () => {
  const r = await onRequest({ request: new Request('https://go-fly.pages.dev/api/family', { headers: { 'X-Family-Key': KEY } }), env: { OWNER_EMAIL: OWNER, DB: await fakeDB(sched, {}) } });
  assert.equal(r.status, 403);
});
test('family: read-only', async () => {
  const r = await onRequest(await req('family', { 'X-Family-Key': KEY, 'Content-Type': 'application/json' }, 'POST'));
  assert.equal(r.status, 405);
});
test('family: key routes still need the owner login', async () => {
  for (const p of ['owner/family', 'owner/family/preview']) {
    const r = await onRequest(await req(p, { 'X-Family-Key': KEY }));
    assert.equal(r.status, 503); // no Access config in this test env = refused
  }
});
test('family: right key gets status, cities, times and live position only', async () => {
  const r = await onRequest(await req('family', { 'X-Family-Key': KEY }));
  assert.equal(r.status, 200);
  const txt = await r.text(), d = JSON.parse(txt);
  assert.equal(d.status.kind, 'flying');
  assert.match(d.status.text, /Calgary to San Francisco/);
  assert.equal(d.home, 'CYYC');
  assert.equal(d.live.lat, 45);
  assert.equal(d.flights.length, 4);
  assert.deepEqual(d.flights.map(f => f.state), ['done', 'done', 'air', 'next']);
  for (const bad of ['SECRET', 'Secret Hotel', 'secret note', 'WS1500', 'WJA', 'fno', 'crew', 'hotel', 'SOF'])
    assert.ok(!txt.includes(bad), 'leaked ' + bad);
});
test('family: layover and home status', async () => {
  const lay = [leg(now - 5 * H, now - 2 * H, 'CYYC', 'KSFO', 'WS1500'), leg(now + 20 * H, now + 23 * H, 'KSFO', 'CYYC', 'WS1501'), leg(now - 80 * H, now - 78 * H, 'CYYC', 'CYVR', 'WS1')];
  let d = await familyView({ OWNER_EMAIL: OWNER, DB: await fakeDB(lay) }, OWNER, now, { live: false });
  assert.equal(d.status.kind, 'layover'); assert.match(d.status.text, /San Francisco/);
  d = await familyView({ OWNER_EMAIL: OWNER, DB: await fakeDB(lay) }, OWNER, now + 30 * H, { live: false });
  assert.equal(d.status.kind, 'home'); assert.match(d.status.text, /Calgary/);
});

test('family: calendar shows working days by kind, cities and times only, never titles', async () => {
  const tz = 'America/Edmonton', base = Date.UTC(2026, 11, 10, 18); // 10 Dec 2026, 11:00 Calgary
  const at = (d, hhmm) => ({ date: d, dep: hhmm });
  const items = [
    { id: 's1', ...at('2026-12-10', '1500'), arr: '2300', title: 'SIM 737 MAX PPC JONES', kind: 'SIM' },   // UTC times: 08:00–16:00 local
    { id: 's2', date: '2026-12-11', allDay: true, title: 'OFF' },
    { id: 's3', ...at('2026-12-14', '1500'), arr: '2300', title: 'GS CLASS 4B', notes: 'room 204 secret' },
    { id: 's4', date: '2026-12-20', allDay: true, title: 'VAC' },
    { id: 's5', date: '2026-12-21', dep: '1600', arr: '2000', title: 'SOF office' },
    { id: 's6', date: '2026-12-22', allDay: true, title: 'OC2' }, { id: 's7', date: '2026-12-23', dep: '1500', arr: '2100', title: 'INGS2' },
    { id: 's8', date: '2026-12-24', allDay: true, title: 'T7C' }, { id: 's9', date: '2026-12-26', allDay: true, title: 'TRAINING DAY' }, { id: 's10', date: '2026-12-27', allDay: true, title: 'T7E' }, { id: 's11', date: '2026-12-28', allDay: true, title: 'H' }, { id: 's12', date: '2026-12-29', dep: '1500', title: 'H' }, { id: 's13', date: '2026-12-30', allDay: true, title: 'HX2' }, { id: 's14', date: '2026-12-31', allDay: true, title: 'hol' },
    leg(Date.UTC(2026, 11, 16, 15), Date.UTC(2026, 11, 16, 17), 'CYYC', 'KSFO', 'WS1500'),
    leg(Date.UTC(2026, 11, 18, 15), Date.UTC(2026, 11, 18, 18), 'KSFO', 'CYYC', 'WS1501'),
    leg(Date.UTC(2026, 10, 2, 15), Date.UTC(2026, 10, 2, 16), 'CYYC', 'CYVR', 'WS1'), leg(Date.UTC(2026, 10, 2, 18), Date.UTC(2026, 10, 2, 19), 'CYVR', 'CYYC', 'WS2'),
  ];
  const DB = await fakeDB(items); DB.raw.prepare('INSERT INTO p_kv (owner, k, v) VALUES (?, ?, ?)').run(OWNER, 'alertPrefs', JSON.stringify({ tz }));
  const d = await familyView({ OWNER_EMAIL: OWNER, DB }, OWNER, base, { live: false }), txt = JSON.stringify(d);
  assert.equal(d.cal.start, '2026-12-01'); assert.equal(d.cal.end, '2027-01-31'); assert.equal(d.cal.today, '2026-12-10');
  const k = day => (d.cal.days[day] || []).map(e => e.k).join(',');
  assert.equal(k('2026-12-10'), 'trn'); assert.equal(k('2026-12-11'), 'off'); assert.equal(k('2026-12-14'), 'trn');
  assert.equal(k('2026-12-20'), 'vac'); assert.equal(k('2026-12-21'), 'ofc'); assert.equal(k('2026-12-22'), 'ofc');
  assert.equal(k('2026-12-23'), 'ins'); assert.equal(k('2026-12-24'), 'ins'); assert.equal(k('2026-12-26'), 'trn', 'TRAINING is not ING'); assert.equal(k('2026-12-27'), 'oth');
  assert.equal(k('2026-12-16'), 'fly'); assert.equal(k('2026-12-17'), 'away'); assert.equal(k('2026-12-18'), 'fly');
  assert.match(d.cal.days['2026-12-16'][0].text, /Calgary → San Francisco/); assert.equal(d.cal.days['2026-12-16'][0].night, 'San Francisco');
  assert.equal(d.cal.days['2026-12-17'][0].text, 'Away in San Francisco');
  assert.equal(d.cal.days['2026-12-10'][0].s, Date.UTC(2026, 11, 10, 15)); assert.equal(d.cal.days['2026-12-10'][0].e, Date.UTC(2026, 11, 10, 23));
  assert.equal(d.status.kind, 'work'); assert.equal(d.status.text, 'At training');
  assert.ok(!d.cal.days['2026-11-02'], 'outside the two months');
  for (const z of ['2026-12-28', '2026-12-29', '2026-12-30', '2026-12-31']) assert.ok(!d.cal.days[z], 'H… days left blank ' + z);
  for (const bad of ['SIM', 'PPC', 'JONES', 'GS CLASS', 'room 204', 'secret', 'SOF', 'VAC', 'OC2', 'INGS', 'T7C', 'WS15', 'title', 'notes'])
    assert.ok(!txt.includes(bad), 'leaked ' + bad);
});
