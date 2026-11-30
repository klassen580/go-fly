// Multi-pilot isolation: an approved pilot can only ever see and change their own data.
// Real SQL (node:sqlite via tests/d1.mjs) and real Access-style RS256 tokens (local key; JWKS fetch mocked).
// Run: node --test tests/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { onRequest } from '../functions/api/[[route]].js';
import { runCheck } from '../functions/_alerts.js';
import { makeD1 } from './d1.mjs';

const TEAM = 'testteam', AUD = 'test-aud-123', ADMIN = 'owner@example.com', A = 'alice@example.com', B = 'bob@example.com';
const ISS = `https://${TEAM}.cloudflareaccess.com`;
const enc = new TextEncoder(), b64url = b => Buffer.from(b).toString('base64url');
const kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const jwk = { ...(await crypto.subtle.exportKey('jwk', kp.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
globalThis.fetch = async u => String(u) === `${ISS}/cdn-cgi/access/certs`
  ? new Response(JSON.stringify({ keys: [jwk] }), { headers: { 'Content-Type': 'application/json' } })
  : new Response('[]', { headers: { 'Content-Type': 'application/json' } });
const tok = {};
async function token(email) {
  if (tok[email]) return tok[email];
  const now = Math.floor(Date.now() / 1000), h = b64url(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' }));
  const p = b64url(JSON.stringify({ iss: ISS, aud: [AUD], email, iat: now, nbf: now - 5, exp: now + 3600 }));
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', kp.privateKey, enc.encode(`${h}.${p}`));
  return (tok[email] = `${h}.${p}.${b64url(new Uint8Array(sig))}`);
}
function world(extra = {}) {
  const env = { ACCESS_TEAM: TEAM, ACCESS_AUD: AUD, OWNER_EMAIL: 'Owner@Example.com', DB: makeD1(), ...extra };
  const call = async (who, path, { method = 'GET', body, headers = {} } = {}) => {
    const h = new Headers(headers);
    if (who) h.set('Cf-Access-Jwt-Assertion', await token(who));
    if (body !== undefined) h.set('Content-Type', 'application/json');
    const r = await onRequest({ request: new Request('https://go-fly.pages.dev/api/' + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) }), env });
    const t = await r.text(); let j = null; try { j = JSON.parse(t); } catch (e) { }
    return { status: r.status, json: j };
  };
  return { env, call, sql: (q, ...a) => env.DB.raw.prepare(q).all(...a) };
}
const approve = (w, ...emails) => Promise.all(emails.map(e => w.call(ADMIN, 'pilots', { method: 'POST', body: { add: { email: e, name: e.split('@')[0] } } })));

test('only the admin and approved pilots get in; strangers are told to ask', async () => {
  const w = world();
  assert.equal((await w.call(ADMIN, 'me')).json.admin, true);
  const s = await w.call(A, 'me');
  assert.equal(s.status, 403); assert.equal(s.json.notApproved, true);
  for (const p of ['sync', 'alerts', 'alerts/prefs', 'owner/family', 'atis/key', 'wx?url=' + encodeURIComponent('https://aviationweather.gov/api/data/metar?ids=CYYC')])
    assert.equal((await w.call(A, p)).status, 403, p);
  await approve(w, A);
  const me = await w.call(A, 'me');
  assert.equal(me.status, 200); assert.equal(me.json.admin, false); assert.equal(me.json.email, A);
});

test('only the admin can list, add or remove pilots; the admin cannot be removed', async () => {
  const w = world(); await approve(w, A);
  assert.equal((await w.call(A, 'pilots')).status, 403);
  assert.equal((await w.call(A, 'pilots', { method: 'POST', body: { add: { email: B } } })).status, 403);
  assert.equal((await w.call(B, 'me')).status, 403, 'A could not approve B');
  assert.equal((await w.call(ADMIN, 'pilots', { method: 'POST', body: { remove: ADMIN } })).status, 400);
  assert.equal((await w.call(ADMIN, 'pilots', { method: 'POST', body: { add: { email: 'not an email' } } })).status, 400);
  assert.equal((await w.call(ADMIN, 'pilots', { method: 'POST', body: { add: { email: 'OWNER@example.com' } } })).status, 400);
  const l = await w.call(ADMIN, 'pilots');
  assert.deepEqual(l.json.pilots.map(p => p.email), [A]);
});

test('sync: same record ids never collide; each pilot reads and writes only their own', async () => {
  const w = world(); await approve(w, A, B);
  await w.call(A, 'sync', { method: 'POST', body: { records: [{ store: 'log', id: 'f1', data: { who: 'A' } }, { store: 'sched', id: 's1', data: { who: 'A' } }] } });
  await w.call(B, 'sync', { method: 'POST', body: { records: [{ store: 'log', id: 'f1', data: { who: 'B' } }] } });
  await w.call(B, 'sync', { method: 'POST', body: { records: [{ store: 'sched', id: 's1', deleted: true }] } }); // B "deleting" A's id
  const ra = (await w.call(A, 'sync?since=0')).json.records, rb = (await w.call(B, 'sync?since=0')).json.records;
  assert.deepEqual(ra.map(r => [r.store, r.id, JSON.parse(r.data).who, r.deleted]).sort(), [['log', 'f1', 'A', 0], ['sched', 's1', 'A', 0]]);
  assert.deepEqual(rb.map(r => [r.store, r.id, r.deleted]).sort(), [['log', 'f1', 0], ['sched', 's1', 1]]);
  assert.ok(rb.every(r => !r.data || JSON.parse(r.data).who === 'B'));
  assert.equal((await w.call(ADMIN, 'sync?since=0')).json.records.length, 0, 'admin sees none of the pilots\' data through sync');
});

test('alerts, alert settings and ATIS keys are per pilot; the site ATIS key is the admin\'s only', async () => {
  const w = world({ ATIS_RELAY_KEY: 'site-key-abcdefghijklmnop' }); await approve(w, A, B);
  await w.call(A, 'push/test', { method: 'POST', body: {} });
  assert.equal((await w.call(A, 'alerts')).json.alerts.length, 1);
  assert.equal((await w.call(B, 'alerts')).json.alerts.length, 0);
  await w.call(A, 'alerts/prefs', { method: 'POST', body: { enabled: true, morning: '05:15', tz: 'America/Toronto', ifr: false } });
  assert.equal((await w.call(B, 'alerts/prefs')).json.morning, '06:00');
  assert.equal((await w.call(A, 'alerts/prefs')).json.morning, '05:15');
  assert.equal((await w.call(ADMIN, 'atis/key')).json.set, true);
  assert.equal((await w.call(A, 'atis/key')).json.set, false, 'pilot does not get the site key');
  assert.equal((await w.call(A, 'atis?icao=KSFO')).json.nokey, true);
  await w.call(A, 'atis/key', { method: 'POST', body: { key: 'alice-key-abcdefghijkl' } });
  assert.equal((await w.call(A, 'atis/key')).json.set, true);
  assert.equal((await w.call(B, 'atis/key')).json.set, false);
});

test('push: a pilot cannot unsubscribe another pilot\'s phone; a shared phone moves to the pilot who subscribes', async () => {
  const w = world(); await approve(w, A, B);
  const sub = { endpoint: 'https://push.example/abc', keys: {} };
  await w.call(A, 'push/subscribe', { method: 'POST', body: { sub, device: 'iPhone' } });
  await w.call(B, 'push/unsubscribe', { method: 'POST', body: { endpoint: sub.endpoint } });
  assert.deepEqual(w.sql('SELECT owner FROM p_push').map(r => r.owner), [A]);
  await w.call(B, 'push/subscribe', { method: 'POST', body: { sub, device: 'iPad' } });
  assert.deepEqual(w.sql('SELECT owner FROM p_push').map(r => r.owner), [B]);
});

test('family link shows the right pilot\'s schedule, and stops working when reset or the pilot is removed', async () => {
  const w = world(); await approve(w, A, B);
  const day = new Date(Date.now() + 864e5).toISOString().slice(0, 10);
  await w.call(A, 'sync', { method: 'POST', body: { records: [{ store: 'sched', id: 'a', data: { date: day, dep: '1500', arr: '1700', from: 'CYYC', to: 'KSFO', fno: 'WS1500' } }] } });
  await w.call(B, 'sync', { method: 'POST', body: { records: [{ store: 'sched', id: 'b', data: { date: day, dep: '1500', arr: '1600', from: 'CYEG', to: 'CYVR', fno: 'WS200' } }] } });
  const ka = (await w.call(A, 'owner/family', { method: 'POST', body: {} })).json.key;
  const kb = (await w.call(B, 'owner/family', { method: 'POST', body: {} })).json.key;
  const fam = k => w.call(null, 'family', { headers: { 'X-Family-Key': k } });
  const fa = await fam(ka), fb = await fam(kb);
  assert.equal(fa.status, 200); assert.deepEqual(fa.json.flights.map(f => f.from + f.to), ['CYYCKSFO']);
  assert.deepEqual(fb.json.flights.map(f => f.from + f.to), ['CYEGCYVR']);
  assert.equal((await w.call(A, 'owner/family/preview')).json.flights[0].to, 'KSFO');
  const ka2 = (await w.call(A, 'owner/family', { method: 'POST', body: {} })).json.key;
  assert.equal((await fam(ka)).status, 403, 'old key after reset');
  assert.equal((await fam(ka2)).status, 200);
  await w.call(ADMIN, 'pilots', { method: 'POST', body: { remove: B } });
  assert.equal((await fam(kb)).status, 403, 'removed pilot\'s family link');
  assert.equal((await w.call(B, 'me')).status, 403);
  assert.equal(w.sql("SELECT COUNT(*) n FROM p_records WHERE owner=?", B)[0].n, 1, 'remove keeps data unless purged');
  await w.call(ADMIN, 'pilots', { method: 'POST', body: { remove: B, purge: true } });
  assert.equal(w.sql("SELECT COUNT(*) n FROM p_records WHERE owner=?", B)[0].n, 0);
  assert.equal((await fam(ka2)).status, 200, 'A unaffected');
});

test('scheduled check runs for every pilot and keeps each pilot\'s alerts separate', async () => {
  const w = world(); await approve(w, A, B);
  await w.call(A, 'sync', { method: 'POST', body: { records: [{ store: 'checks', id: 'med', data: { id: 'med', name: 'Medical', expires: '2026-06-15' } }] } });
  await w.call(B, 'sync', { method: 'POST', body: { records: [{ store: 'checks', id: 'ppc', data: { id: 'ppc', name: 'PPC', expires: '2026-06-16' } }] } });
  const r = await runCheck(w.env, Date.UTC(2026, 5, 15, 18, 0));   // 12:00 in Alberta
  assert.equal(r.pilots, 3);
  const titles = who => w.sql('SELECT title FROM p_alerts WHERE owner=? ORDER BY title', who).map(x => x.title);
  assert.deepEqual(titles(A), ['Medical expires today']);
  assert.deepEqual(titles(B), ['PPC expires in 1 day']);
  assert.deepEqual(titles(ADMIN), []);
  assert.equal((await w.call(B, 'alerts')).json.alerts.length, 1);
  await runCheck(w.env, Date.UTC(2026, 5, 15, 18, 15));
  assert.deepEqual(titles(A), ['Medical expires today'], 'no repeat');
});

test('expiry alerts at 6, 3 and 1 month, once each, and off when remind is 0', async () => {
  const w = world(); await approve(w, A);
  await w.call(A, 'sync', { method: 'POST', body: { records: [
    { store: 'checks', id: 'med', data: { id: 'med', name: 'Medical', expires: '2027-06-15', remind: 180 } },
    { store: 'checks', id: 'off', data: { id: 'off', name: 'Passport', expires: '2027-06-15', remind: 0 } }] } });
  const titles = () => w.sql('SELECT title FROM p_alerts WHERE owner=? ORDER BY created', A).map(x => x.title);
  const at = (y, m, d) => runCheck(w.env, Date.UTC(y, m - 1, d, 18, 0));
  await at(2026, 12, 14); assert.deepEqual(titles(), [], 'more than 6 months out');
  await at(2026, 12, 15); await at(2026, 12, 16); assert.deepEqual(titles(), ['Medical expires in 6 months']);
  await at(2027, 2, 1); assert.equal(titles().length, 1, 'nothing between 6 and 3 months');
  await at(2027, 3, 15); assert.equal(titles().at(-1), 'Medical expires in 3 months');
  await at(2027, 5, 15); assert.equal(titles().at(-1), 'Medical expires in 1 month');
  await at(2027, 6, 9); assert.equal(titles().at(-1), 'Medical expires in 6 days');
  assert.ok(!titles().some(t => /Passport/.test(t)), 'alerts off');
});

test('crew ratings are private to the pilot who made them', async () => {
  const w = world(); await approve(w, A, B);
  await w.call(A, 'sync', { method: 'POST', body: { records: [{ store: 'crew', id: 'p:gardiner timothy', data: { id: 'p:gardiner timothy', kind: 'p', name: 'Timothy Gardiner', rating: 'wiener', note: 'A only' } }] } });
  assert.equal((await w.call(A, 'sync?since=0')).json.records.filter(r => r.store === 'crew').length, 1);
  assert.equal((await w.call(B, 'sync?since=0')).json.records.filter(r => r.store === 'crew').length, 0);
  assert.equal((await w.call(ADMIN, 'sync?since=0')).json.records.length, 0);
  const fam = (await w.call(A, 'owner/family/preview')).json;
  assert.ok(!JSON.stringify(fam).includes('wiener') && !JSON.stringify(fam).includes('A only'));
});
