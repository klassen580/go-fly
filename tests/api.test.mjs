// Unit tests for the Pages Functions API auth: Cloudflare Access JWT check and the /api/cron key.
// No dependencies: node:test + WebCrypto. A locally generated RSA key stands in for the team's JWKS
// (global fetch is mocked). Run: node --test tests/
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { onRequest } from '../functions/api/[[route]].js';
import { makeD1 } from './d1.mjs';

const TEAM = 'testteam', AUD = 'test-aud-123', OWNER = 'owner@example.com';
const ISS = `https://${TEAM}.cloudflareaccess.com`;
const enc = new TextEncoder();
const b64url = b => Buffer.from(b).toString('base64url');

const gen = () => crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const good = await gen(), other = await gen();
const jwk = { ...(await crypto.subtle.exportKey('jwk', good.publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };

let fetchCalls = [];
globalThis.fetch = async (u) => {
  fetchCalls.push(String(u));
  if (String(u) === `${ISS}/cdn-cgi/access/certs`) return new Response(JSON.stringify({ keys: [jwk] }), { headers: { 'Content-Type': 'application/json' } });
  return new Response('{"upstream":true}', { headers: { 'Content-Type': 'text/html' } });
};
beforeEach(() => { fetchCalls = []; });

async function sign(payload, { key = good.privateKey, header = { alg: 'RS256', kid: 'k1', typ: 'JWT' } } = {}) {
  const h = b64url(JSON.stringify(header)), p = b64url(JSON.stringify(payload));
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, enc.encode(`${h}.${p}`));
  return `${h}.${p}.${b64url(new Uint8Array(sig))}`;
}
const now = () => Math.floor(Date.now() / 1000);
const claims = (o = {}) => ({ iss: ISS, aud: [AUD], email: OWNER, iat: now(), nbf: now() - 5, exp: now() + 3600, ...o });
const ENV = (o = {}) => ({ ACCESS_TEAM: TEAM, ACCESS_AUD: AUD, OWNER_EMAIL: OWNER, DB: makeD1(), ...o });

async function call(path, { token, env = ENV(), headers = {}, method = 'GET', body } = {}) {
  const h = new Headers(headers);
  if (token) h.set('Cf-Access-Jwt-Assertion', token);
  const request = new Request('https://go-fly.pages.dev/api/' + path, { method, headers: h, body });
  const r = await onRequest({ request, env });
  let j = null; const t = await r.text(); try { j = JSON.parse(t); } catch (e) { }
  return { status: r.status, json: j, headers: r.headers };
}

/* ---------- Access JWT ---------- */
test('valid owner token is accepted', async () => {
  const r = await call('me', { token: await sign(claims()) });
  assert.equal(r.status, 200);
  assert.equal(r.json.email, OWNER);
});
test('email match is case-insensitive', async () => {
  const r = await call('me', { token: await sign(claims({ email: 'Owner@Example.COM' })) });
  assert.equal(r.status, 200);
});
test('token from the CF_Authorization cookie is accepted', async () => {
  const r = await call('me', { headers: { Cookie: 'a=b; CF_Authorization=' + await sign(claims()) } });
  assert.equal(r.status, 200);
});
test('a cookie that merely ends in CF_Authorization is ignored', async () => {
  const r = await call('me', { headers: { Cookie: 'XCF_Authorization=' + await sign(claims()) } });
  assert.equal(r.status, 401);
});
test('missing config refuses everything (no key fetch)', async () => {
  const t = await sign(claims());
  for (const k of ['ACCESS_TEAM', 'ACCESS_AUD', 'OWNER_EMAIL']) {
    for (const path of ['me', 'sync', 'alerts', 'wx?url=' + encodeURIComponent('https://aviationweather.gov/api/data/metar?ids=CYYC')]) {
      const r = await call(path, { token: t, env: ENV({ [k]: '' }) });
      assert.equal(r.status, 503, `${k} missing, ${path}`);
    }
    const r2 = await call('me', { token: t, env: (({ [k]: _, ...rest }) => rest)(ENV()) });
    assert.equal(r2.status, 503, `${k} undefined`);
  }
  assert.equal(fetchCalls.length, 0);
});
test('malformed team name is refused', async () => {
  const r = await call('me', { token: await sign(claims()), env: ENV({ ACCESS_TEAM: 'evil.com/x?' }) });
  assert.equal(r.status, 503);
});
test('no token -> 401', async () => {
  assert.equal((await call('me')).status, 401);
});
test('garbage tokens -> 401, never a crash', async () => {
  for (const t of ['abc', 'a.b', 'a.b.c', '...', '!!!.@@@.###', b64url('{}') + '.' + b64url('nope') + '.xx', 'a.b.c.d']) {
    const r = await call('me', { token: t });
    assert.equal(r.status, 401, t);
  }
});
test('forged signature (other key, same kid) -> 401', async () => {
  const r = await call('me', { token: await sign(claims(), { key: other.privateKey }) });
  assert.equal(r.status, 401);
});
test('tampered payload -> 401', async () => {
  const [h, , s] = (await sign(claims({ email: 'someone@else.com' }))).split('.');
  const r = await call('me', { token: `${h}.${b64url(JSON.stringify(claims()))}.${s}` });
  assert.equal(r.status, 401);
});
test('alg none / HS256 / missing kid -> 401', async () => {
  const p = b64url(JSON.stringify(claims()));
  const none = b64url(JSON.stringify({ alg: 'none', kid: 'k1' })) + '.' + p + '.x';
  assert.equal((await call('me', { token: none })).status, 401);
  assert.equal((await call('me', { token: await sign(claims(), { header: { alg: 'HS256', kid: 'k1' } }) })).status, 401);
  assert.equal((await call('me', { token: await sign(claims(), { header: { alg: 'RS256' } }) })).status, 401);
});
test('unknown kid -> 401', async () => {
  const r = await call('me', { token: await sign(claims(), { header: { alg: 'RS256', kid: 'nope' } }) });
  assert.equal(r.status, 401);
});
test('expired, missing exp, not-yet-valid -> 401', async () => {
  assert.equal((await call('me', { token: await sign(claims({ exp: now() - 3600 })) })).status, 401);
  const noExp = claims(); delete noExp.exp;
  assert.equal((await call('me', { token: await sign(noExp) })).status, 401);
  assert.equal((await call('me', { token: await sign(claims({ exp: String(now() + 3600) })) })).status, 401);
  assert.equal((await call('me', { token: await sign(claims({ nbf: now() + 3600 })) })).status, 401);
});
test('wrong audience / issuer -> 401', async () => {
  assert.equal((await call('me', { token: await sign(claims({ aud: ['other-app'] })) })).status, 401);
  assert.equal((await call('me', { token: await sign(claims({ aud: undefined })) })).status, 401);
  assert.equal((await call('me', { token: await sign(claims({ iss: 'https://evil.cloudflareaccess.com' })) })).status, 401);
  assert.equal((await call('me', { token: await sign(claims({ iss: undefined })) })).status, 401);
});
test('valid token for another email, or no email -> 403', async () => {
  assert.equal((await call('me', { token: await sign(claims({ email: 'intruder@example.com' })) })).status, 403);
  assert.equal((await call('me', { token: await sign(claims({ email: undefined })) })).status, 403);
});
test('JWKS endpoint down -> refuses (503), does not crash', async () => {
  const real = globalThis.fetch;
  globalThis.fetch = async () => new Response('oops', { status: 500 });
  try {
    const r = await call('me', { token: await sign(claims()), env: ENV({ ACCESS_TEAM: 'otherteam' }) });
    assert.equal(r.status, 503);
  } finally { globalThis.fetch = real; }
});

/* ---------- cross-site writes ---------- */
test('POST without a JSON content type or from another origin is refused', async () => {
  const t = await sign(claims());
  const body = '{"records":[]}';
  assert.equal((await call('sync', { token: t, method: 'POST', body, headers: { 'Content-Type': 'text/plain' } })).status, 415);
  assert.equal((await call('sync', { token: t, method: 'POST', body, headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example' } })).status, 403);
});
test('same-origin JSON POST still works', async () => {
  const t = await sign(claims());
  const DB = { prepare: () => ({ bind: () => ({}) }), batch: async () => [] };
  const r = await call('sync', { token: t, env: ENV({ DB }), method: 'POST', body: '{"records":[{"store":"log","id":"f1","data":{}}]}', headers: { 'Content-Type': 'application/json', Origin: 'https://go-fly.pages.dev' } });
  assert.equal(r.status, 200);
  assert.equal(r.json.count, 1);
});

/* ---------- weather relay ---------- */
test('relay: allowlisted URL is fetched and served as inert data', async () => {
  const r = await call('wx?url=' + encodeURIComponent('https://aviationweather.gov/api/data/metar?ids=CYYC&format=json'), { token: await sign(claims()) });
  assert.equal(r.status, 200);
  assert.match(r.headers.get('Content-Security-Policy') || '', /sandbox/);
  assert.equal(r.headers.get('X-Content-Type-Options'), 'nosniff');
});
test('relay: other hosts, path traversal and userinfo are refused', async () => {
  const t = await sign(claims());
  for (const u of ['https://evil.example/', 'http://aviationweather.gov/api/data/metar', 'https://aviationweather.gov/api/data/../../x',
    'https://aviationweather.gov/api/data/%2e%2e/%2e%2e/x', 'https://aviationweather.gov.evil.example/api/data/', 'https://user:pw@aviationweather.gov/api/data/metar', 'not a url',
    'https://ll.thespacedevs.com/2.2.0/launch/previous/', 'https://ll.thespacedevs.com/2.2.0/astronaut/', 'https://ll.thespacedevs.com/2.2.0/launch/upcoming/../../x?']) {
    fetchCalls = [];
    const r = await call('wx?url=' + encodeURIComponent(u), { token: t });
    assert.equal(r.status, 403, u);
    assert.ok(!fetchCalls.some(c => !c.endsWith('/cdn-cgi/access/certs')), 'no upstream fetch for ' + u);
  }
});
test('relay requires a login', async () => {
  const r = await call('wx?url=' + encodeURIComponent('https://aviationweather.gov/api/data/metar?ids=CYYC'));
  assert.equal(r.status, 401);
});

/* ---------- /api/cron key ---------- */
const kvDB = () => makeD1();
test('cron: right key in the header runs the check, no Access needed', async () => {
  const DB = kvDB();
  const r = await call('cron', { method: 'POST', env: { CRON_KEY: 's3cret-key-value', OWNER_EMAIL: OWNER, DB }, headers: { 'X-Cron-Key': 's3cret-key-value' } });
  assert.equal(r.status, 200);
  assert.equal(r.json.pilots, 1);
  assert.ok(DB.raw.prepare("SELECT v FROM kv WHERE k='lastCron'").get());
});
test('cron: wrong, missing, near-miss or query-string key -> 403', async () => {
  const env = { CRON_KEY: 's3cret-key-value', DB: kvDB() };
  for (const headers of [{}, { 'X-Cron-Key': '' }, { 'X-Cron-Key': 'wrong' }, { 'X-Cron-Key': 's3cret-key-valuE' }, { 'X-Cron-Key': 's3cret-key-val' }]) {
    assert.equal((await call('cron', { method: 'POST', env, headers })).status, 403, JSON.stringify(headers));
  }
  assert.equal((await call('cron?key=s3cret-key-value', { method: 'POST', env })).status, 403);
  assert.equal((await call('cron?X-Cron-Key=s3cret-key-value', { method: 'POST', env })).status, 403);
});
test('cron: no CRON_KEY configured refuses everything, even an empty key', async () => {
  for (const env of [{ DB: kvDB() }, { CRON_KEY: '', DB: kvDB() }]) {
    assert.equal((await call('cron', { method: 'POST', env, headers: { 'X-Cron-Key': '' } })).status, 403);
    assert.equal((await call('cron', { method: 'POST', env, headers: { 'X-Cron-Key': 'undefined' } })).status, 403);
  }
});
test('cron: an Access login is not a substitute for the key', async () => {
  const r = await call('cron', { method: 'POST', token: await sign(claims()), env: ENV({ CRON_KEY: 'k', DB: kvDB() }) });
  assert.equal(r.status, 403);
});

/* ---------- flight route lookup ---------- */
test('route lookup: callsign only, simplified answer, needs sign-in', async () => {
  const real = globalThis.fetch; let sent = null, sent0 = null, adsbdb = '';
  globalThis.fetch = async (u, o) => {
    if (String(u) === `${ISS}/cdn-cgi/access/certs`) return real(u, o);
    if (String(u).startsWith('https://api.adsbdb.com/')) { sent0 = String(u); return new Response(adsbdb, { status: adsbdb ? 200 : 404, headers: { 'Content-Type': 'application/json' } }); }
    sent = { u: String(u), body: o && o.body ? JSON.parse(o.body) : null };
    return new Response(JSON.stringify([{ callsign: 'WJA210', airport_codes: 'CYYC-CYVR', plausible: 1,
      _airports: [{ icao: 'CYYC', iata: 'YYC', name: 'Calgary International Airport', location: 'Calgary', lat: 51 }, { icao: 'CYVR', iata: 'YVR', name: 'Vancouver International Airport', location: 'Vancouver' }] }]), { headers: { 'Content-Type': 'application/json' } });
  };
  try {
    const t = await sign(claims());
    const r = await call('route?cs=wja%20210&lat=51.1&lon=-114', { token: t });
    assert.equal(r.status, 200);
    assert.equal(sent.u, 'https://api.adsb.lol/api/0/routeset');
    assert.deepEqual(sent.body, { planes: [{ callsign: 'WJA210', lat: 51.1, lng: -114 }] });
    assert.deepEqual(r.json.airports.map(a => a.icao), ['CYYC', 'CYVR']);
    assert.equal(r.json.airports[0].city, 'Calgary');
    assert.equal(r.json.plausible, true);
    assert.equal(sent0, 'https://api.adsbdb.com/v0/callsign/WJA210', 'adsbdb asked first');
    adsbdb = JSON.stringify({ response: { flightroute: { callsign: 'WJA359', origin: { icao_code: 'CYXE', iata_code: 'YXE', municipality: 'Saskatoon', name: 'Saskatoon John G. Diefenbaker International Airport' }, destination: { icao_code: 'CYYC', iata_code: 'YYC', municipality: 'Calgary', name: 'Calgary International Airport' } } } });
    sent = null; const r2 = await call('route?cs=WJA359&lat=51.3&lon=-114', { token: t });
    assert.deepEqual(r2.json.airports.map(a => a.icao + ' ' + a.city), ['CYXE Saskatoon', 'CYYC Calgary']);
    assert.equal(r2.json.source, 'adsbdb.com'); assert.equal(sent, null, 'no second lookup');
    assert.equal((await call('route?cs=AB&lat=1&lon=1', { token: t })).status, 400);
    assert.equal((await call('route?cs=WJA210&lat=1&lon=1')).status, 401, 'not signed in');
  } finally { globalThis.fetch = real; }
});

test('relay: the SpaceX launch schedule (Launch Library 2 upcoming launches) is allowed', async () => {
  const r = await call('wx?url=' + encodeURIComponent('https://ll.thespacedevs.com/2.2.0/launch/upcoming/?lsp__name=SpaceX&limit=6&mode=detailed'), { token: await sign(claims()) });
  assert.equal(r.status, 200);
});

/* ---------- briefing voice (Workers AI text-to-speech) ---------- */
test('tts: signed-in pilots only, POST JSON, two voices, length and daily caps', async () => {
  let asked = null;
  const AI = { run: async (model, inp) => { asked = { model, inp }; return new ReadableStream({ start(c) { c.enqueue(new Uint8Array([0x49, 0x44, 0x33])); c.close(); } }); } };
  const env = ENV({ AI }), t = await sign(claims());
  const post = (body, o = {}) => call('tts', { token: t, env, method: 'POST', headers: { 'Content-Type': 'application/json', ...(o.headers || {}) }, body: JSON.stringify(body) });
  const r = await post({ text: 'Calgary,\n wind two seven zero.', voice: 'orion' });
  assert.equal(r.status, 200); assert.equal(r.headers.get('Content-Type'), 'audio/mpeg');
  assert.equal(asked.model, '@cf/deepgram/aura-2-en'); assert.deepEqual(asked.inp, { text: 'Calgary, wind two seven zero.', speaker: 'orion', encoding: 'mp3' });
  await post({ text: 'Hi', voice: 'zeus' }); assert.equal(asked.inp.speaker, 'thalia', 'unknown voice → default');
  assert.equal((await post({ text: '' })).status, 400);
  assert.equal((await post({ text: 'x'.repeat(1801) })).status, 400);
  assert.equal((await call('tts', { token: t, env })).status, 405, 'GET refused');
  assert.equal((await call('tts', { env, method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"text":"hi"}' })).status, 401, 'not signed in');
  assert.equal((await call('tts', { token: t, env, method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{"text":"hi"}' })).status, 415);
  assert.equal((await post({ text: 'hi' }, { headers: { Origin: 'https://evil.example' } })).status, 403);
  // daily cap per pilot
  let n = 0; for (let i = 0; i < 30; i++) { const x = await post({ text: 'y'.repeat(1800) }); if (x.status === 429) { n = i; break; } }
  assert.ok(n > 0 && n <= 23, 'capped at about 40,000 characters a day');
  assert.equal((await call('tts', { token: t, env: ENV(), method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"text":"hi"}' })).status, 503, 'no AI binding');
});

test('tts: a used-up Workers AI allowance says so', async () => {
  const AI = { run: async () => { throw new Error('4006: you have used up your daily free allocation of 10,000 neurons'); } };
  const r = await call('tts', { token: await sign(claims()), env: ENV({ AI }), method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text: 'hi' }) });
  assert.equal(r.status, 429); assert.match(r.json.error, /allowance is used up/);
});

/* ---------- ACARS photo (Workers AI vision) ---------- */
test('acars: pilots only, JPEG data URL, answer checked, daily cap, image not stored', async () => {
  let asked = null;
  const AI = { run: async (model, inp) => { asked = { model, inp }; return { choices: [{ message: { content: '{"ok":true,"fno":"WSA 131","date":"04DEC26","from":"cyyc","to":"CYVR","out":"14:02","off":"1415","on":"2561","in":"1538<script>"}' } }] }; } };
  const env = ENV({ AI }), t = await sign(claims());
  const img = 'data:image/jpeg;base64,' + 'A'.repeat(400);
  const post = (body, o = {}) => call('acars', { token: t, env, method: 'POST', headers: { 'Content-Type': 'application/json', ...(o.headers || {}) }, body: JSON.stringify(body) });
  const r = await post({ image: img });
  assert.equal(r.status, 200);
  assert.deepEqual(r.json, { ok: true, fno: 'WSA131', date: '04DEC26', from: 'CYYC', to: 'CYVR', out: '1402', off: '1415', on: '', in: '' }, 'bad time and junk dropped');
  assert.equal(asked.model, '@cf/google/gemma-4-26b-a4b-it'); assert.equal(asked.inp.messages[0].content[1].image_url.url, img);
  assert.equal((await post({ image: 'https://evil.example/x.jpg' })).status, 400, 'only a data URL');
  assert.equal((await post({ image: 'data:image/jpeg;base64,' + 'A'.repeat(2000001) })).status, 400, 'size cap');
  assert.equal((await call('acars', { token: t, env })).status, 405);
  assert.equal((await call('acars', { env, method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ image: img }) })).status, 401);
  assert.equal((await post({ image: img }, { headers: { Origin: 'https://evil.example' } })).status, 403);
  const rows = await env.DB.prepare("SELECT k, v FROM p_kv").all();
  assert.ok(!JSON.stringify(rows.results).includes('AAAA'), 'image never stored');
  let n = 0; for (let i = 0; i < 40; i++) { const x = await post({ image: img }); if (x.status === 429) { n = i; break; } }
  assert.ok(n > 0 && n <= 30, 'capped at 30 a day');
  const none = { run: async () => ({ response: { ok: true, out: '', off: '', on: '', in: '' } }) };
  const r2 = await call('acars', { token: await sign(claims({ email: 'other@example.com' })), env: ENV({ AI: none }), method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ image: img }) });
  assert.ok(r2.status === 200 ? r2.json.ok === false : r2.status === 403, 'no times → ok false');
});

/* ---------- filed flight plan (FlightAware AeroAPI) ---------- */
test('fplan: plan kept until departure, inbound aircraft only in the last 2 h and refreshed every 15 min, both counted', async () => {
  const real = globalThis.fetch; const urls = [];
  globalThis.fetch = async (u, o) => {
    if (String(u) === `${ISS}/cdn-cgi/access/certs`) return real(u, o);
    urls.push(String(u));
    if (/\/flights\/WJA130-1765000000-schedule-0001$/.test(String(u))) return new Response(JSON.stringify({ flights: [
      { ident: 'WJA130', ident_iata: 'WS130', origin: { code_icao: 'CYVR' }, destination: { code_icao: 'CYYC' }, status: 'En Route / Delayed', actual_off: '2026-12-10T12:10:00Z',
        estimated_on: '2026-12-10T13:35:00Z', estimated_in: '2026-12-10T13:42:00Z', scheduled_in: '2026-12-10T13:20:00Z', progress_percent: 61, arrival_delay: 1320 }] }));
    const q = new URL(String(u)), mid = (Date.parse(q.searchParams.get('start')) + Date.parse(q.searchParams.get('end'))) / 2;
    return new Response(JSON.stringify({ flights: [{ ident: 'WJA131', origin: { code_icao: 'CYYC' }, destination: { code_icao: 'CYVR' }, scheduled_out: new Date(mid).toISOString(),
      departure_delay: 900, filed_altitude: 360, route: 'YYC J500 YVR', inbound_fa_flight_id: 'WJA130-1765000000-schedule-0001' }] }));
  };
  try {
    const off = Math.ceil((Date.now() + 3600e3) / 3600e3) * 3600e3 - 60e3, DB = makeD1(), env = ENV({ DB, FLIGHTAWARE_API_KEY: 'fa-test-key' });
    const hr = new Date(off).toISOString().slice(0, 13), fpk = `fp:WS131:CYYC:${hr}`, fik = `fpi:WS131:CYYC:${hr}`;
    const ask = async o => (await call(`fplan?fno=WS131&dep=CYYC&off=${o}`, { token: await sign(claims()), env }));
    const used = async () => (await call('fa/key', { token: await sign(claims()), env })).json.used;
    const age = (k, ms) => { const row = DB.raw.prepare('SELECT v FROM p_kv WHERE owner=? AND k=?').get(OWNER, k); const j = JSON.parse(row.v); j.at -= ms; DB.raw.prepare('UPDATE p_kv SET v=? WHERE owner=? AND k=?').run(JSON.stringify(j), OWNER, k); };
    let r = await ask(off);
    assert.equal(r.status, 200); assert.equal(urls.length, 2, 'plan + inbound');
    assert.equal(r.json.depDelayMin, 15); assert.equal(r.json.inId, undefined, 'internal id not sent');
    assert.deepEqual([r.json.inbound.ident, r.json.inbound.from, r.json.inbound.progress, r.json.inbound.arrDelayMin, r.json.inbound.offActual, r.json.inbound.onActual], ['WS130', 'CYVR', 61, 22, true, false]);
    assert.equal(await used(), 2);
    urls.length = 0; r = await ask(off);
    assert.equal(urls.length, 0, 'both saved'); assert.ok(r.json.cached && r.json.inboundCached && r.json.inbound);
    age(fpk, 50 * 60e3); age(fik, 16 * 60e3); urls.length = 0; r = await ask(off);
    assert.equal(urls.length, 1, 'a 50-minute-old plan is still used; only the 16-minute-old inbound is asked again'); assert.ok(/WJA130/.test(urls[0])); assert.equal(await used(), 3);
    // a flight more than 2 h away: the plan only
    const far = off + 5 * 3600e3; urls.length = 0; r = await ask(far);
    assert.equal(urls.length, 1); assert.equal(r.json.inbound, undefined, 'no inbound lookup more than 2 h out'); assert.equal(r.json.route, 'YYC J500 YVR');
    // at the cap the inbound flight is not asked for
    const mk = 'faUse:' + new Date().toISOString().slice(0, 7);
    DB.raw.prepare('UPDATE p_kv SET v=? WHERE owner=? AND k=?').run('249', OWNER, mk);
    DB.raw.prepare('DELETE FROM p_kv WHERE owner=? AND k=?').run(OWNER, fik); urls.length = 0;
    r = await ask(off + 60e3);
    assert.equal(r.status, 200); assert.equal(urls.length, 1, 'plan (250th) asked, inbound (251st) not'); assert.equal(r.json.inbound, undefined);
  } finally { globalThis.fetch = real; }
});

test('fplan: owner only, needs the key, picks the flight from that airport, caches', async () => {
  const TD = new Date(Date.now() + 864e5).toISOString().slice(0, 10); // tomorrow, so the plan is still before departure and kept
  const real = globalThis.fetch; let calls = 0, sentUrl = '', sentKey = '';
  globalThis.fetch = async (u, o) => {
    if (String(u) === `${ISS}/cdn-cgi/access/certs`) return real(u, o);
    calls++; sentUrl = String(u); sentKey = o && o.headers && o.headers['x-apikey'];
    return new Response(JSON.stringify({ flights: [
      { ident: 'WJA131', origin: { code: 'CYVR', code_icao: 'CYVR' }, destination: { code: 'CYYC' }, scheduled_out: TD + 'T20:00:00Z', route: 'WRONG', filed_altitude: 330 },
      { ident: 'WJA131', origin: { code: 'CYYC', code_icao: 'CYYC' }, destination: { code: 'CYVR', code_icao: 'CYVR' }, scheduled_out: TD + 'T15:00:00Z', estimated_out: TD + 'T15:05:00Z',
        route: 'CALGARY4 YYC J500 PIGLU KEVLA.VAST2', filed_altitude: 360, filed_airspeed: 452, filed_ete: 4800, route_distance: 368, aircraft_type: 'B38M', registration: 'C-FNWD', status: 'Scheduled' }] }), { headers: { 'Content-Type': 'application/json' } });
  };
  try {
    const off = Date.parse(TD + 'T15:00:00Z'), DB = makeD1(), env = ENV({ DB, FLIGHTAWARE_API_KEY: 'fa-test-key', KEYS_SECRET: 'test-secret-for-key-encryption' });
    const q = `fplan?fno=WS131&dep=CYYC&off=${off}`;
    const r = await call(q, { token: await sign(claims()), env });
    assert.equal(r.status, 200);
    assert.equal(sentUrl, `https://aeroapi.flightaware.com/aeroapi/flights/WS131?ident_type=designator&max_pages=1&start=${TD}T09:00:00Z&end=${TD}T21:00:00Z`);
    assert.equal(sentKey, 'fa-test-key');
    assert.equal(r.json.route, 'CALGARY4 YYC J500 PIGLU KEVLA.VAST2'); assert.equal(r.json.altFt, 36000); assert.equal(r.json.speedKt, 452); assert.equal(r.json.eteMin, 80); assert.equal(r.json.reg, 'C-FNWD');
    const r2 = await call(q, { token: await sign(claims()), env });
    assert.equal(r2.json.cached, true); assert.equal(calls, 1, 'second ask served from cache');
    assert.equal((await call(q, { token: await sign(claims()), env: ENV({ DB }) })).status, 503, 'no key');
    // another approved pilot can't use the owner's FlightAware licence: they need their own free key
    DB.raw.prepare('INSERT INTO pilots (email, name, added) VALUES (?, ?, ?)').run('pilot2@example.com', 'P2', 1);
    const t2 = await sign(claims({ email: 'pilot2@example.com' })), J = { 'Content-Type': 'application/json' };
    assert.equal((await call(q, { token: t2, env })).status, 503, 'no key of their own');
    assert.equal((await call('fa/key', { token: t2, env })).json.set, false);
    assert.equal((await call('fa/key', { token: t2, env, method: 'POST', headers: J, body: JSON.stringify({ key: 'short' }) })).status, 400);
    assert.deepEqual((await call('fa/key', { token: t2, env, method: 'POST', headers: J, body: JSON.stringify({ key: 'Pilot2OwnFreeKey_abcdefghij' }) })).json, { set: true, site: false });
    const r3 = await call(q, { token: t2, env });
    assert.equal(r3.status, 200); assert.equal(sentKey, 'Pilot2OwnFreeKey_abcdefghij'); assert.equal(r3.json.cached, undefined, "not served from the owner's cache");
    assert.equal(calls, 2);
    assert.ok(!JSON.stringify((await call('fa/key', { token: t2, env })).json).includes('Pilot2OwnFreeKey'), 'key never sent back');
    // the key is encrypted in the database (the test env has a secret), bound to the pilot, and old plain values still work
    const rowOf = (o, k) => DB.raw.prepare('SELECT v FROM p_kv WHERE owner=? AND k=?').get(o, k)?.v;
    const stored = rowOf('pilot2@example.com', 'faKey');
    assert.match(stored, /^enc:v1:/); assert.ok(!stored.includes('Pilot2OwnFreeKey'), 'not stored in plain text');
    DB.raw.prepare('INSERT INTO p_kv (owner, k, v) VALUES (?, ?, ?)').run(OWNER, 'faKey', stored);       // copied to another pilot: unreadable
    sentKey = ''; await call(`fplan?fno=WS131&dep=CYYC&off=${off + 3600e3}`, { token: await sign(claims()), env });
    assert.equal(sentKey, 'fa-test-key', "a row copied from another pilot is ignored (falls back to the owner's site key)");
    DB.raw.prepare('DELETE FROM p_kv WHERE owner=? AND k=?').run(OWNER, 'faKey');
    DB.raw.prepare('UPDATE p_kv SET v=? WHERE owner=? AND k=?').run('LegacyPlainKey_abcdefghijkl', 'pilot2@example.com', 'faKey');   // saved before encryption
    sentKey = ''; await call(`fplan?fno=WS131&dep=CYYC&off=${off + 7200e3}`, { token: t2, env });
    assert.equal(sentKey, 'LegacyPlainKey_abcdefghijkl'); assert.match(rowOf('pilot2@example.com', 'faKey'), /^enc:v1:/, 're-saved encrypted on first use');
    // saved answers older than a day are cleared on the next lookup
    DB.raw.prepare('INSERT INTO p_kv (owner, k, v) VALUES (?, ?, ?)').run('pilot2@example.com', 'fp:OLD:CYYC:2026-01-01T00', JSON.stringify({ at: Date.now() - 2 * 864e5, v: {} }));
    await call(`fplan?fno=WS131&dep=CYYC&off=${off + 10800e3}`, { token: t2, env });
    assert.equal(rowOf('pilot2@example.com', 'fp:OLD:CYYC:2026-01-01T00'), undefined, 'old answer removed');
    assert.ok(DB.raw.prepare("SELECT COUNT(*) n FROM p_kv WHERE owner=? AND k LIKE 'fp:%'").get('pilot2@example.com').n >= 1, 'fresh answers kept');
    // monthly cap: real lookups are counted per pilot, saved answers aren't, and the cap stops the call before FlightAware is asked
    const mk = 'faUse:' + new Date().toISOString().slice(0, 7), u0 = (await call('fa/key', { token: t2, env })).json;
    assert.equal(u0.limit, 250); assert.equal(u0.used, +rowOf('pilot2@example.com', mk)); assert.ok(u0.used >= 3);
    await call(`fplan?fno=WS131&dep=CYYC&off=${off + 10800e3}`, { token: t2, env });   // saved answer
    assert.equal((await call('fa/key', { token: t2, env })).json.used, u0.used, 'a saved answer is free');
    DB.raw.prepare('UPDATE p_kv SET v=? WHERE owner=? AND k=?').run('250', 'pilot2@example.com', mk);
    DB.raw.prepare('INSERT INTO p_kv (owner, k, v) VALUES (?, ?, ?)').run('pilot2@example.com', 'faUse:2020-01', '99');
    const before = calls, capped = await call(`fplan?fno=WS999&dep=CYYC&off=${off}`, { token: t2, env });
    assert.equal(capped.status, 429); assert.equal(capped.json.limit, true); assert.equal(calls, before, 'FlightAware not asked once the cap is reached');
    assert.equal((await call(`fplan?fno=WS998&dep=CYYC&off=${off}`, { token: await sign(claims()), env })).status, 200, "another pilot's count is separate");
    assert.match(sentUrl, /max_pages=1/);
    await call('fa/key', { token: t2, env, method: 'POST', headers: J, body: JSON.stringify({ key: '' }) });
    assert.equal((await call('fa/key', { token: t2, env })).json.set, false, 'removed');
    assert.equal((await call('fplan?fno=WS131&dep=CY&off=1', { token: await sign(claims()), env })).status, 400);
    assert.equal((await call(q, { env })).status, 401);
  } finally { globalThis.fetch = real; }
});

test('_headers: a Content-Security-Policy and the basic security headers ship with the static pages', async () => {
  const { readFileSync } = await import('node:fs');
  const h = readFileSync(new URL('../_headers', import.meta.url), 'utf8');
  const csp = (h.match(/Content-Security-Policy: (.*)/) || [])[1] || '';
  for (const d of ["default-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'self'", "form-action 'self'", 'connect-src ', 'script-src ']) assert.ok(csp.includes(d), 'missing ' + d);
  assert.ok(!/script-src[^;]*(\*|https:(?!\/\/))/.test(csp), 'scripts only from named hosts');
  assert.ok(!/connect-src[^;]* https:(?!\/\/)/.test(csp) && !/connect-src[^;]* \*( |;|$)/.test(csp), 'data requests only to named hosts');
  assert.ok(!/connect-src[^;]* https:\/\/\*\.workers\.dev/.test(csp), 'proxies only on our own workers.dev subdomain');
  for (const x of ['X-Content-Type-Options: nosniff', 'X-Frame-Options: DENY', 'Referrer-Policy: no-referrer']) assert.ok(h.includes(x), 'missing ' + x);
});
