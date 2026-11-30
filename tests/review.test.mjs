// Regression tests for the Nov 2026 review: family link after re-approval, push endpoint ownership, honest expiry wording.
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

test('family link: removing a pilot turns it off for good, also after they are approved again', async () => {
  const w = world(); await approve(w, A);
  const key = (await w.call(A, 'owner/family', { method: 'POST', body: {} })).json.key;
  const fam = () => w.call(null, 'family', { headers: { 'X-Family-Key': key } });
  assert.equal((await fam()).status, 200);
  await w.call(ADMIN, 'pilots', { method: 'POST', body: { remove: A } });
  await approve(w, A);
  assert.equal((await fam()).status, 403, 'old link stays dead');
  assert.equal((await w.call(A, 'owner/family')).json.on, false, 'and the pilot is told it is off');
  assert.equal(w.sql("SELECT COUNT(*) AS n FROM p_kv WHERE k='familyKeyHash'")[0].n, 0);
});

test('family link: reported off when its key no longer maps back to the pilot', async () => {
  const w = world(); await approve(w, A);
  await w.call(A, 'owner/family', { method: 'POST', body: {} });
  assert.equal((await w.call(A, 'owner/family')).json.on, true);
  w.env.DB.raw.prepare("DELETE FROM kv WHERE k LIKE 'fam:%'").run();
  assert.equal((await w.call(A, 'owner/family')).json.on, false);
});

test('push: knowing another pilot\'s endpoint is not enough to take it over; the same device still can', async () => {
  const w = world(); await approve(w, A, B);
  const sub = { endpoint: 'https://push.example/abc', keys: { p256dh: 'BPUBLICKEYAAAA', auth: 'secretauth' } };
  assert.equal((await w.call(A, 'push/subscribe', { method: 'POST', body: { sub } })).status, 200);
  const r = await w.call(B, 'push/subscribe', { method: 'POST', body: { sub: { endpoint: sub.endpoint, keys: { p256dh: 'BOTHER', auth: 'guess' } } } });
  assert.equal(r.status, 409);
  assert.deepEqual(w.sql('SELECT owner FROM p_push').map(x => x.owner), [A]);
  assert.equal((await w.call(B, 'push/subscribe', { method: 'POST', body: { sub } })).status, 200, 'same device, same keys: moves to B');
  assert.deepEqual(w.sql('SELECT owner FROM p_push').map(x => x.owner), [B]);
  assert.equal((await w.call(B, 'push/subscribe', { method: 'POST', body: { sub } })).status, 200, 're-subscribing your own device works');
});

test('expiry alerts never claim more time than is left when an item is added late', async () => {
  const cases = [['2027-06-15', '2027-04-01', 'expires in 2 months'], ['2027-06-15', '2027-05-28', 'expires in 18 days'],
    ['2027-06-15', '2027-05-01', 'expires in 45 days'], ['2027-06-15', '2027-02-10', 'expires in 4 months'], ['2027-06-15', '2027-06-10', 'expires in 5 days']];
  for (const [exp, first, want] of cases) {
    const w = world(); await approve(w, A);
    await w.call(A, 'sync', { method: 'POST', body: { records: [{ store: 'checks', id: 'c', data: { id: 'c', name: 'PPC', expires: exp, remind: 180 } }] } });
    const [y, m, d] = first.split('-').map(Number);
    await runCheck(w.env, Date.UTC(y, m - 1, d, 18, 0));
    assert.deepEqual(w.sql('SELECT title FROM p_alerts').map(x => x.title), ['PPC ' + want], first);
  }
});
