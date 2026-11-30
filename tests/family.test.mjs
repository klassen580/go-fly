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
