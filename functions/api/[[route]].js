// Go Fly sync + alerts API (Cloudflare Pages Functions), served at /api/*.
// Every request must carry a valid Cloudflare Access login for an approved pilot: OWNER_EMAIL (the admin) or an email
// in the pilots table. Every stored row has an owner column and every query is limited to the signed-in pilot.
// Until Access is configured (ACCESS_TEAM / ACCESS_AUD / OWNER_EMAIL set) the API refuses everything.

import { runCheck } from '../_alerts.js';
import { familyView, sha256hex, newFamilyKey } from '../_family.js';
import { ensureSchema, pilotRole, ownerEmail, EMAIL_RE, pGet, pSet, pDel, sGet, sSet, gGet, gSet, gDel } from '../_pilots.js';

const STORES = new Set(['log', 'logbf', 'logmeta', 'sched', 'prefs', 'checks', 'crew', 'flicameta']);
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });

/* ---------- Cloudflare Access JWT check ---------- */
// RS256 only, signature checked against the team's published keys, then iss, aud, exp and nbf, then the email.
// Anything malformed or missing is refused (never an exception, never a pass).
let certCache = { at: 0, keys: null, team: '' };
const b64urlToBytes = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
const b64urlJSON = s => JSON.parse(new TextDecoder().decode(b64urlToBytes(s)));
async function accessKeys(issuer, team, force) {
  const age = Date.now() - certCache.at;
  // refetch hourly, or early (at most every 5 min) when a token names a key we don't have yet (key rotation)
  if (!certCache.keys || certCache.team !== team || age > 3600e3 || (force && age > 300e3)) {
    const r = await fetch(`${issuer}/cdn-cgi/access/certs`);
    const keys = r.ok ? (await r.json()).keys : null;
    if (!Array.isArray(keys) || !keys.length) throw new Error('no signing keys');
    certCache = { at: Date.now(), keys, team };
  }
  return certCache.keys;
}
async function accessUser(request, env) {
  if (!env.ACCESS_TEAM || !env.ACCESS_AUD || !env.OWNER_EMAIL) return { error: 'Sign-in is not set up yet', status: 503 };
  if (!/^[a-z0-9-]+$/i.test(env.ACCESS_TEAM)) return { error: 'Sign-in is not set up correctly', status: 503 };
  const token = request.headers.get('Cf-Access-Jwt-Assertion') || (request.headers.get('Cookie') || '').match(/(?:^|;\s*)CF_Authorization=([^;]+)/)?.[1];
  if (!token) return { error: 'Not signed in', status: 401 };
  const bad = { error: 'Invalid login', status: 401 };
  const parts = token.split('.');
  if (parts.length !== 3 || !parts.every(Boolean)) return { error: 'Bad token', status: 401 };
  const [h, p, sig] = parts;
  let header, payload;
  try { header = b64urlJSON(h); payload = b64urlJSON(p); } catch (e) { return { error: 'Bad token', status: 401 }; }
  if (!header || header.alg !== 'RS256' || typeof header.kid !== 'string' || !payload || typeof payload !== 'object') return bad;
  const issuer = `https://${env.ACCESS_TEAM}.cloudflareaccess.com`;
  let jwk;
  try {
    jwk = (await accessKeys(issuer, env.ACCESS_TEAM, false)).find(k => k.kid === header.kid);
    if (!jwk) jwk = (await accessKeys(issuer, env.ACCESS_TEAM, true)).find(k => k.kid === header.kid);
  } catch (e) { return { error: 'Sign-in keys unavailable', status: 503 }; }
  if (!jwk || jwk.kty !== 'RSA') return { error: 'Unknown signing key', status: 401 };
  let ok = false;
  try {
    const { kty, n, e } = jwk;
    const key = await crypto.subtle.importKey('jwk', { kty, n, e }, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64urlToBytes(sig), new TextEncoder().encode(`${h}.${p}`));
  } catch (e) { ok = false; }
  if (!ok) return bad;
  const now = Date.now() / 1000, skew = 60;
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (payload.iss !== issuer || !aud.includes(env.ACCESS_AUD)) return bad;
  if (typeof payload.exp !== 'number' || payload.exp + skew < now) return bad;
  if (payload.nbf != null && (typeof payload.nbf !== 'number' || payload.nbf - skew > now)) return bad;
  const email = String(payload.email || '').toLowerCase();
  if (!email) return { error: 'Not allowed', status: 403 };
  return { email };
}

/* constant-time compare (hash both sides so length differences don't leak either) */
async function sameSecret(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const enc = new TextEncoder();
  const [x, y] = await Promise.all([crypto.subtle.digest('SHA-256', enc.encode(a)), crypto.subtle.digest('SHA-256', enc.encode(b))]);
  const u = new Uint8Array(x), v = new Uint8Array(y);
  let d = 0;
  for (let i = 0; i < u.length; i++) d |= u[i] ^ v[i];
  return d === 0;
}

/* ---------- Web Push (VAPID, no payload: the phone fetches the alert text) ---------- */
const b64url = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export async function sendPush(env, sub) {
  const url = new URL(sub.endpoint);
  const enc = o => b64url(new TextEncoder().encode(JSON.stringify(o)));
  const unsigned = `${enc({ typ: 'JWT', alg: 'ES256' })}.${enc({ aud: url.origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT || 'mailto:noreply@go-fly.pages.dev' })}`;
  const key = await crypto.subtle.importKey('jwk', JSON.parse(env.VAPID_PRIVATE_JWK), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(unsigned));
  return fetch(sub.endpoint, { method: 'POST', headers: { Authorization: `vapid t=${unsigned}.${b64url(sig)}, k=${env.VAPID_PUBLIC}`, TTL: '86400', Urgency: 'high', 'Content-Length': '0' } });
}
async function pushOwner(env, owner) {
  const { results } = await env.DB.prepare('SELECT endpoint, sub FROM p_push WHERE owner=?').bind(owner).all();
  let sent = 0;
  for (const row of results) {
    try {
      const r = await sendPush(env, JSON.parse(row.sub));
      if (r.status === 404 || r.status === 410) await env.DB.prepare('DELETE FROM p_push WHERE endpoint=? AND owner=?').bind(row.endpoint, owner).run();
      else if (r.ok) sent++;
    } catch (e) { /* keep going */ }
  }
  return sent;
}

const WX_ALLOW = /^https:\/\/(aviationweather\.gov\/api\/data\/|plan\.navcanada\.ca\/weather\/api\/|notams\.aim\.faa\.gov\/notamSearch\/search$|api\.adsb\.lol\/v2\/|opensky-network\.org\/api\/states\/all\?|services\.swpc\.noaa\.gov\/products\/(noaa-scales|noaa-planetary-k-index-forecast)\.json$|ll\.thespacedevs\.com\/2\.2\.0\/launch\/upcoming\/\?)/;
const WX_POST = /^https:\/\/notams\.aim\.faa\.gov\/notamSearch\/search$/;
/* ---------- FAA RVR table parser ---------- */
const cellTxt = h => h.replace(/<[^>]*>/g, ' ').replace(/&gt;/g, '>').replace(/&lt;/g, '<').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
export function parseRvr(html, id) {
  const rows = [...html.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/gi)].map(m => [...m[1].matchAll(/<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/gi)].map(c => cellTxt(c[1])));
  const tm = rows.find(r => r.length >= 2 && /^\d\d:\d\d:\d\dz$/i.test(r[0]));
  let time = null;
  if (tm) { const [mo, d, y] = tm[1].split('/'); time = `${y}-${mo}-${d}T${tm[0].slice(0, 8)}Z`; }
  const hi = rows.findIndex(r => r[0] === 'RWY' && r.includes('TD'));
  const hdr = hi >= 0 ? rows[hi] : [];
  const col = k => hdr.indexOf(k);
  const val = v => { if (v == null) return null; v = v.trim(); if (!v) return null;
    const m = v.match(/^([<>])?\s*(\d{3,4})\s*([+\-^v↑↓]?)$/); if (!m) return { raw: v };
    return { ft: +m[2], p: m[1] === '>' ? 'P' : m[1] === '<' ? 'M' : '', tr: m[3] === '+' || m[3] === '↑' || m[3] === '^' ? 'U' : m[3] === '-' || m[3] === '↓' || m[3] === 'v' ? 'D' : '' }; };
  const rwys = hi < 0 ? [] : rows.slice(hi + 1).filter(r => /^\d{2}[LRC]?$/.test(r[0] || '')).map(r => ({
    rwy: r[0], td: val(r[col('TD')]), mp: val(r[col('MP')]), ro: val(r[col('RO')]),
    edge: col('E') >= 0 ? r[col('E')] || null : null, cl: col('C') >= 0 ? r[col('C')] || null : null }));
  return { id, time, rwys, source: 'FAA RVR' };
}

const TTS_VOICES = ['thalia', 'orion'], TTS_MAX = 1800, TTS_DAY = 40000;
const ACARS_MODEL = '@cf/google/gemma-4-26b-a4b-it', ACARS_MAX = 2000000, ACARS_DAY = 30;
const ACARS_PROMPT = 'This is a photo of an airliner FMC/CDU ACARS page with OOOI times (Out, Off, On, In), for example "ACARS OOOI STATUS" with FLIGHT ID, ORIG/DEST (like LILC/LIEO), DATE (like 08JUL20), OUT, OFF, ON, IN, BLOCK and FLIGHT. Read only what is on the screen. The screen font writes zero as a slashed 0 (Ø): it is the digit 0, never the letter O. Times end in Z. Ignore the UTC clock (the current time), RETURN, ETA, BLOCK and FLIGHT durations: they are not OOOI times. Reply with JSON only: {"ok":true or false,"fno":"flight ID as shown, or empty","date":"date as shown, or empty","from":"origin airport code, or empty","to":"destination airport code, or empty","out":"HHMM or empty","off":"HHMM or empty","on":"HHMM or empty","in":"HHMM or empty"}. Write each time as 4 digits without a colon or Z. Leave a field empty when it is blank or dashes on the screen or you cannot read it clearly: never guess. ok is false when this is not an aircraft page with OOOI times.';
// the model's text answer (Workers AI returns OpenAI-style choices, or {response}, which may already be an object)
export function acarsText(r) {
  if (!r) return '';
  const c = r.choices && r.choices[0] && r.choices[0].message && r.choices[0].message.content;
  const v = c != null ? c : r.response != null ? r.response : r;
  return typeof v === 'string' ? v : JSON.stringify(v);
}
// keep only well-formed values: times HHMM, airports 3-4 letters, flight number letters+digits, a short date
export function acarsClean(t) {
  let o; try { const m = String(t).match(/\{[\s\S]*\}/); o = m ? JSON.parse(m[0]) : null; } catch (e) { o = null; }
  if (!o || typeof o !== 'object') return null;
  const s = v => String(v == null ? '' : v).toUpperCase().replace(/\s+/g, '');
  const tm = v => { const x = s(v).replace(/[:.H]/g, '').replace(/Z$/, '').replace(/[ØOΦ]/g, '0'); return /^([01]\d|2[0-3])[0-5]\d$/.test(x) ? x : ''; };
  const ap = v => { const x = s(v); return /^[A-Z]{3,4}$/.test(x) ? x : ''; };
  const fno = s(o.fno).replace(/Ø/g, '0').replace(/[^A-Z0-9]/g, ''); const date = s(o.date).replace(/Ø/g, '0').replace(/[^A-Z0-9/\-]/g, '');
  const r = { ok: o.ok !== false, fno: /^[A-Z0-9]{1,8}$/.test(fno) ? fno : '', date: date.length <= 12 ? date : '',
    from: ap(o.from), to: ap(o.to), out: tm(o.out), off: tm(o.off), on: tm(o.on), in: tm(o.in) };
  if (!r.out && !r.off && !r.on && !r.in) r.ok = false;
  return r;
}
/* FlightAware lookups per pilot per calendar month (UTC). One lookup is one result set (max_pages=1). 250 keeps a pilot under
   the Personal tier's free US$5 as long as a lookup costs 2 cents or less. */
const FA_MONTH_MAX = 250;
/* ---------- routes ---------- */
export async function onRequest(ctx) {
  const { request, env } = ctx;
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api\/?/, '').replace(/\/+$/, '');
  // scheduled alert check: only the gofly-alerts Worker knows CRON_KEY (this path bypasses the login page)
  if (path === 'cron') {
    // header only (never the query string, which ends up in logs); constant-time compare
    if (!(await sameSecret(request.headers.get('X-Cron-Key'), env.CRON_KEY))) return json({ error: 'Not allowed' }, 403);
    if (!env.DB) return json({ error: 'Database not connected' }, 503);
    await ensureSchema(env);
    return json(await runCheck(env));
  }
  // family page: no Access login, a secret key in the X-Family-Key header (only its hash is stored); read-only
  if (path === 'family') {
    if (request.method !== 'GET') return json({ error: 'Not allowed' }, 405);
    if (!env.DB) return json({ error: 'Not available' }, 503);
    const k = request.headers.get('X-Family-Key') || '';
    const refused = json({ error: 'This family link is not valid. Ask for a new one.' }, 403);
    if (!/^[A-Za-z0-9_-]{20,64}$/.test(k)) return refused;
    await ensureSchema(env);
    const h = await sha256hex(k), owner = await gGet(env, 'fam:' + h);
    // the pilot must still be approved and this must still be their current key
    if (!owner || !(await pilotRole(env, owner)) || !(await sameSecret(h, (await pGet(env, owner, 'familyKeyHash')) || ''))) return refused;
    try { return json(await familyView(env, owner)); } catch (e) { return json({ error: 'Schedule unavailable' }, 500); }
  }
  const who = await accessUser(request, env);
  if (who.error) return json({ error: who.error }, who.status);
  const role = await pilotRole(env, who.email);
  if (!role) return json({ error: 'Not approved yet. Ask the Go Fly admin to add ' + who.email + '.', notApproved: true, email: who.email }, 403);
  const owner = who.email, admin = role === 'admin';
  const m = request.method;
  // writes only from this app: a JSON body (cross-site forms can't send one without a CORS preflight) and no foreign Origin
  if (m !== 'GET' && m !== 'HEAD') {
    const origin = request.headers.get('Origin');
    if (origin && origin !== url.origin) return json({ error: 'Cross-site request refused' }, 403);
    if (!/^application\/json\b/i.test(request.headers.get('Content-Type') || '')) return json({ error: 'JSON body required' }, 415);
  }

  // same-origin data relay: weather, NAV CANADA, FAA NOTAMs and ADS-B (avoids browser CORS limits and public relays)
  if (path === 'wx') {
    // check the URL as fetch() will see it (resolves ../ and %2e%2e), so the allowlist can't be walked out of
    let u = url.searchParams.get('url') || '';
    try { const t = new URL(u); u = (t.username || t.password) ? '' : t.href; } catch (e) { u = ''; }
    if (!WX_ALLOW.test(u)) return json({ error: 'Source not allowed' }, 403);
    const post = url.searchParams.get('post');
    try {
      const r = post != null
        ? (WX_POST.test(u) ? await fetch(u, { method: 'POST', body: post, headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': 'GoFly/1.0 (personal flight app)' } }) : null)
        : await fetch(u, { headers: { 'User-Agent': 'GoFly/1.0 (personal flight app)', Accept: 'application/json' }, cf: { cacheTtl: /adsb|opensky/.test(u) ? 5 : /thespacedevs/.test(u) ? 1800 : 60, cacheEverything: true } });
      if (!r) return json({ error: 'POST not allowed' }, 403);
      // upstream content is relayed as data only: never rendered or run as a page on this origin
      return new Response(r.body, { status: r.status, headers: { 'Content-Type': r.headers.get('Content-Type') || 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox" } });
    } catch (e) { return json({ error: 'Upstream unreachable' }, 502); }
  }
  // live runway visual range for US airports, from the FAA RVR site (HTML table, no CORS)
  // where a flight is going: ADS-B carries only the callsign, so look the route up by callsign:
  // adsbdb.com first (a plain GET), then adsb.lol's "routeset" database.
  // GET /api/route?cs=WJA210&lat=51.1&lon=-114.0 → { cs, airports: [{icao, iata, name, city}], plausible, source }
  if (path === 'route') {
    if (m !== 'GET') return json({ error: 'Not allowed' }, 405);
    const cs = String(url.searchParams.get('cs') || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const lat = +url.searchParams.get('lat'), lon = +url.searchParams.get('lon');
    if (!/^[A-Z0-9]{3,8}$/.test(cs) || !(Math.abs(lat) <= 90) || !(Math.abs(lon) <= 180)) return json({ error: 'Bad callsign or position' }, 400);
    const UA = { Accept: 'application/json', 'User-Agent': 'GoFly/1.0 (personal flight app)' };
    const ap = a => ({ icao: String(a.icao_code || a.icao || '').slice(0, 4), iata: String(a.iata_code || a.iata || '').slice(0, 3), name: String(a.name || '').slice(0, 80), city: String(a.municipality || a.location || '').slice(0, 60) });
    const done = (airports, source, plausible = null) => new Response(JSON.stringify({ cs, airports, plausible, source }), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'private, max-age=600' } });
    try {
      const r = await fetch('https://api.adsbdb.com/v0/callsign/' + cs, { headers: UA, cf: { cacheTtl: 3600, cacheEverything: true } });
      if (r.ok) { const j = await r.json(), f = j && j.response && j.response.flightroute;
        if (f && f.origin && f.destination) return done([f.origin, ...(f.midpoint ? [f.midpoint] : []), f.destination].map(ap), 'adsbdb.com'); }
    } catch (e) { /* try the next source */ }
    try {
      const r = await fetch('https://api.adsb.lol/api/0/routeset', { method: 'POST', headers: { ...UA, 'Content-Type': 'application/json' }, body: JSON.stringify({ planes: [{ callsign: cs, lat, lng: lon }] }) });
      if (r.ok) { const j = await r.json(), x = (Array.isArray(j) ? j : []).find(z => z && String(z.callsign || '').toUpperCase() === cs);
        const list = x && Array.isArray(x._airports) && x._airports.length ? x._airports : String((x && (x.airport_codes || x._airport_codes_iata)) || '').split('-').filter(c => /^[A-Z0-9]{3,4}$/.test(c)).map(c => (c.length === 4 ? { icao: c } : { iata: c }));
        if (list.length >= 2) return done(list.slice(0, 6).map(ap), 'adsb.lol', x && x.plausible != null ? !!+x.plausible : null); }
    } catch (e) { /* nothing found */ }
    return done([], null);
  }
  if (path === 'rvr') {
    const id = (url.searchParams.get('id') || '').toUpperCase();
    if (!/^[A-Z0-9]{3}$/.test(id)) return json({ error: 'Bad airport id' }, 400);
    try {
      const r = await fetch(`https://rvr.data.faa.gov/cgi-bin/rvr-details.pl?content=table&airport=${id}`,
        { headers: { 'User-Agent': 'GoFly/1.0' }, cf: { cacheTtl: 60, cacheEverything: true } });
      if (!r.ok) return json({ error: 'FAA RVR ' + r.status }, 502);
      return json(parseRvr(await r.text(), id));
    } catch (e) { return json({ error: 'FAA RVR unreachable' }, 502); }
  }
  if (!env.DB) return json({ error: 'Database not connected' }, 503);
  await ensureSchema(env);
  if (path === 'me') return json({ email: owner, admin, push: !!env.VAPID_PUBLIC });

  // filed flight plan for the briefing: FlightAware AeroAPI (personal licence), the owner only, cached 20 min.
  // GET /api/fplan?fno=WS131&dep=CYYC&off=<ms> -> {route, altFt, speedKt, eteMin, type, reg, origin, dest, out, status, depDelayMin, inbound?}
  if (path === 'fplan') {
    if (m !== 'GET') return json({ error: 'Not allowed' }, 405);
    // each pilot's own free AeroAPI Personal key (p_kv faKey); the owner may also use the site secret
    const faKey = (await sGet(env, owner, 'faKey')) || (owner === ownerEmail(env) ? env.FLIGHTAWARE_API_KEY : '');
    if (!faKey) return json({ error: 'Add your free FlightAware key to see filed flight plans', setup: false }, 503);
    const fno = String(url.searchParams.get('fno') || '').toUpperCase().replace(/\s/g, ''), dep = String(url.searchParams.get('dep') || '').toUpperCase(), off = +url.searchParams.get('off');
    if (!/^[A-Z0-9]{2,3}\d{1,4}[A-Z]?$/.test(fno) || !/^[A-Z0-9]{4}$/.test(dep) || !(off > 1e12 && off < 4e12)) return json({ error: 'Bad flight' }, 400);
    // cached per pilot (each pilot's lookups use their own key and licence), in two parts:
    //  - the filed plan (fp:…) is kept until an hour after departure; a flight not found yet, or not filed yet, is asked again after 20 min
    //  - the aircraft's inbound flight (fpi:…) is live data: asked only in the last 2 h before departure, at most every 15 min
    const hr = new Date(off).toISOString().slice(0, 13), key = `fp:${fno}:${dep}:${hr}`, ikey = `fpi:${fno}:${dep}:${hr}`, now = Date.now();
    const iso = ms => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
    // Go Fly's own monthly cap per pilot (FlightAware has no spending limit): counted before each real lookup, in one atomic
    // statement, so even simultaneous requests can't pass it. Saved answers don't count.
    const mon = 'faUse:' + new Date().toISOString().slice(0, 7);
    const count = async () => { const c = await env.DB.prepare("INSERT INTO p_kv (owner, k, v) VALUES (?, ?, '1') ON CONFLICT(owner, k) DO UPDATE SET v = CAST(v AS INTEGER) + 1 RETURNING v").bind(owner, mon).first();
      const n = +(c && c.v); if (n === 1) { try { await env.DB.prepare("DELETE FROM p_kv WHERE owner=? AND k LIKE 'faUse:%' AND k<>?").bind(owner, mon).run(); } catch (e) { } } return n; };
    const s = (x, n) => (x == null ? null : String(x).slice(0, n));
    let v = null, planCached = false;
    try { const c = JSON.parse((await pGet(env, owner, key)) || 'null');
      if (c && c.v && (c.v.found && c.v.route ? now < off + 3600e3 : now - c.at < 20 * 60e3)) { v = c.v; planCached = true; } } catch (e) { }
    if (!v) {
      if (await count() > FA_MONTH_MAX) return json({ error: `You've used this month's ${FA_MONTH_MAX} FlightAware lookups. Go Fly stops here so your free allowance can't be passed; it starts again on the 1st.`, limit: true }, 429);
      let j;
      try {
        const r = await fetch(`https://aeroapi.flightaware.com/aeroapi/flights/${encodeURIComponent(fno)}?ident_type=designator&max_pages=1&start=${iso(off - 6 * 3600e3)}&end=${iso(off + 6 * 3600e3)}`, { headers: { 'x-apikey': faKey, Accept: 'application/json' } });
        if (r.status === 401 || r.status === 403) return json({ error: 'FlightAware refused your key. Check it in More → Filed flight plans.', badKey: true }, 502);
        if (r.status === 429) return json({ error: 'FlightAware rate limit' }, 429);
        if (!r.ok) return json({ error: 'FlightAware ' + r.status }, 502);
        j = await r.json();
      } catch (e) { return json({ error: 'FlightAware unreachable' }, 502); }
      const fl = (Array.isArray(j && j.flights) ? j.flights : []).filter(f => f && f.origin && [f.origin.code, f.origin.code_icao].includes(dep));
      const t = f => Date.parse(f.scheduled_out || f.estimated_out || f.scheduled_off || '') || 0;
      fl.sort((a, b) => Math.abs(t(a) - off) - Math.abs(t(b) - off));
      const f = fl[0];
      v = f ? { found: true, route: s(f.route, 600), altFt: f.filed_altitude != null ? +f.filed_altitude * 100 : null, speedKt: f.filed_airspeed != null ? +f.filed_airspeed : null,
        eteMin: f.filed_ete != null ? Math.round(+f.filed_ete / 60) : null, distNm: f.route_distance != null ? +f.route_distance : null, type: s(f.aircraft_type, 8), reg: s(f.registration, 10),
        origin: s(f.origin.code_icao || f.origin.code, 4), dest: s(f.destination && (f.destination.code_icao || f.destination.code), 4), out: s(f.estimated_out || f.scheduled_out, 25), status: s(f.status, 60),
        depDelayMin: f.departure_delay != null ? Math.round(+f.departure_delay / 60) : null } : { found: false };
      const inId = f && f.inbound_fa_flight_id ? String(f.inbound_fa_flight_id) : '';
      if (inId && /^[A-Za-z0-9\-_]{6,80}$/.test(inId)) v.inId = inId;
      try { await pSet(env, owner, key, JSON.stringify({ at: now, v }));
        // tidy up: this pilot's saved answers older than a day
        await env.DB.prepare("DELETE FROM p_kv WHERE owner=? AND (k LIKE 'fp:%' OR k LIKE 'fpi:%') AND CAST(json_extract(v, '$.at') AS INTEGER) < ?").bind(owner, now - 864e5).run(); } catch (e) { }
    }
    const out = { ...v }; delete out.inId; if (planCached) out.cached = true;
    // the aircraft's inbound flight (where your airplane is coming from): its own lookup, counted against the same monthly cap
    if (v.inId && now >= off - 2 * 3600e3 && now < off + 3600e3) {
      let ib = null;
      try { const c = JSON.parse((await pGet(env, owner, ikey)) || 'null'); if (c && now - c.at < 15 * 60e3) { ib = c; out.inboundCached = true; } } catch (e) { }
      if (!ib && await count() <= FA_MONTH_MAX) {
        try {
          const r2 = await fetch(`https://aeroapi.flightaware.com/aeroapi/flights/${encodeURIComponent(v.inId)}`, { headers: { 'x-apikey': faKey, Accept: 'application/json' } });
          if (r2.ok) { const g = ((await r2.json()) || {}).flights; const b = Array.isArray(g) ? g[0] : null;
            ib = { at: now, inbound: b ? { ident: s(b.ident_iata || b.ident, 10), from: s(b.origin && (b.origin.code_icao || b.origin.code), 4), to: s(b.destination && (b.destination.code_icao || b.destination.code), 4),
              status: s(b.status, 60), off: s(b.actual_off || b.estimated_off || b.scheduled_off, 25), offActual: !!b.actual_off, on: s(b.actual_on || b.estimated_on || b.scheduled_on, 25), onActual: !!b.actual_on,
              in: s(b.actual_in || b.estimated_in || b.scheduled_in, 25), inActual: !!b.actual_in, schedIn: s(b.scheduled_in, 25), progress: b.progress_percent != null ? +b.progress_percent : null,
              cancelled: !!b.cancelled, diverted: !!b.diverted, arrDelayMin: b.arrival_delay != null ? Math.round(+b.arrival_delay / 60) : null } : null };
            try { await pSet(env, owner, ikey, JSON.stringify(ib)); } catch (e) { } }
        } catch (e) { }
      }
      if (ib && ib.inbound) { out.inbound = ib.inbound; out.inboundAt = ib.at; }
    }
    return json(out);
  }
  // the pilot's own FlightAware AeroAPI key: GET → {set}, POST {key} saves (empty removes); the key is never sent back
  if (path === 'fa/key') {
    if (m === 'POST') {
      let p; try { p = await request.json(); } catch (e) { return json({ error: 'Bad request' }, 400); }
      const k = String((p && p.key) || '').trim();
      if (k && !/^[A-Za-z0-9_\-]{20,100}$/.test(k)) return json({ error: "That doesn't look like a FlightAware API key" }, 400);
      if (!k) await pDel(env, owner, 'faKey'); else await sSet(env, owner, 'faKey', k);
      return json({ set: !!k, site: owner === ownerEmail(env) && !!env.FLIGHTAWARE_API_KEY });
    }
    return json({ set: !!(await pGet(env, owner, 'faKey')), site: owner === ownerEmail(env) && !!env.FLIGHTAWARE_API_KEY, used: Math.min(FA_MONTH_MAX, +((await pGet(env, owner, 'faUse:' + new Date().toISOString().slice(0, 7))) || 0)), limit: FA_MONTH_MAX });
  }


  // ACARS photo: a picture of the FMC/CDU OOOI page → out/off/on/in times for the logbook. Workers AI (vision) reads
  // it; the image is never stored. Every value is checked here before it goes back; the pilot reviews it before saving.
  // POST /api/acars {image: 'data:image/jpeg;base64,…'} → {ok, fno, date, from, to, out, off, on, in}
  if (path === 'acars') {
    if (m !== 'POST') return json({ error: 'Not allowed' }, 405);
    if (!env.AI) return json({ error: 'Photo reading not set up' }, 503);
    let b; try { b = await request.json(); } catch (e) { return json({ error: 'Bad request' }, 400); }
    const img = String((b && b.image) || '');
    if (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(img) || img.length > ACARS_MAX) return json({ error: 'Send one JPEG photo under 1.5 MB' }, 400);
    const day = new Date().toISOString().slice(0, 10);
    let use = {}; try { use = JSON.parse((await pGet(env, owner, 'ocrUse')) || '{}') || {}; } catch (e) { use = {}; }
    const n = use.d === day ? +use.n || 0 : 0;
    if (n >= ACARS_DAY) return json({ error: 'Daily photo limit reached (' + ACARS_DAY + ')', limit: true }, 429);
    await pSet(env, owner, 'ocrUse', JSON.stringify({ d: day, n: n + 1 }));
    let out;
    try {
      const r = await env.AI.run(ACARS_MODEL, {
        messages: [{ role: 'user', content: [{ type: 'text', text: ACARS_PROMPT }, { type: 'image_url', image_url: { url: img } }] }],
        chat_template_kwargs: { enable_thinking: false }, response_format: { type: 'json_object' }, temperature: 0, max_completion_tokens: 400
      });
      out = acarsClean(acarsText(r));
    } catch (e) {
      if (/4006|daily free allocation|neurons/i.test(String(e && e.message || ''))) return json({ error: "Today's free photo-reading allowance is used up (it resets at 00:00 UTC)", limit: true }, 429);
      return json({ error: 'Could not read the photo' }, 502);
    }
    if (!out) return json({ error: 'Could not read the photo' }, 502);
    return json(out);
  }

  // briefing voice: Cloudflare Workers AI (Deepgram Aura-2) turns briefing text into speech. Two voices only.
  // POST /api/tts {text, voice: 'thalia'|'orion'} → audio/mpeg. Capped per pilot per day to keep the cost bounded.
  if (path === 'tts') {
    if (m !== 'POST') return json({ error: 'Not allowed' }, 405);
    if (!env.AI) return json({ error: 'Voice not set up' }, 503);
    let b; try { b = await request.json(); } catch (e) { return json({ error: 'Bad request' }, 400); }
    const voice = TTS_VOICES.includes(b && b.voice) ? b.voice : TTS_VOICES[0];
    const text = String((b && b.text) || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim();
    if (!text || text.length > TTS_MAX) return json({ error: 'Text must be 1 to ' + TTS_MAX + ' characters' }, 400);
    const day = new Date().toISOString().slice(0, 10);
    let use = {}; try { use = JSON.parse((await pGet(env, owner, 'ttsUse')) || '{}') || {}; } catch (e) { use = {}; }
    const n = use.d === day ? +use.n || 0 : 0;
    if (n + text.length > TTS_DAY) return json({ error: 'Daily voice limit reached', limit: true }, 429);
    await pSet(env, owner, 'ttsUse', JSON.stringify({ d: day, n: n + text.length }));
    try {
      const r = await env.AI.run('@cf/deepgram/aura-2-en', { text, speaker: voice, encoding: 'mp3' });
      let body = r;
      if (r && typeof r === 'object' && !(r instanceof ReadableStream) && !(r instanceof ArrayBuffer) && !ArrayBuffer.isView(r)) {
        const a = r.audio || (r.result && r.result.audio);
        if (typeof a !== 'string') return json({ error: 'No audio returned' }, 502);
        body = Uint8Array.from(atob(a), c => c.charCodeAt(0));
      }
      return new Response(body, { headers: { 'Content-Type': 'audio/mpeg', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' } });
    } catch (e) {
      // 4006: the account's free Workers AI allowance for the day is used up (resets 00:00 UTC)
      if (/4006|daily free allocation|neurons/i.test(String(e && e.message || ''))) return json({ error: "Today's free Go Fly voice allowance is used up (it resets at 00:00 UTC)", limit: true }, 429);
      return json({ error: 'Voice service unavailable' }, 502);
    }
  }

  // admin: approve or remove pilots (the site owner can't be removed; removing keeps data unless purge is set)
  if (path === 'pilots') {
    if (!admin) return json({ error: 'Only the Go Fly admin can manage pilots' }, 403);
    if (m === 'POST') {
      const p = await request.json();
      if (p.add) {
        const email = String(p.add.email || p.add || '').trim().toLowerCase(), name = String(p.add.name || '').trim().slice(0, 60);
        if (!EMAIL_RE.test(email) || email.length > 120) return json({ error: "That doesn't look like an email address" }, 400);
        if (email === ownerEmail(env)) return json({ error: "That's you: you're always approved" }, 400);
        await env.DB.prepare('INSERT INTO pilots (email, name, added) VALUES (?, ?, ?) ON CONFLICT(email) DO UPDATE SET name=excluded.name').bind(email, name, Date.now()).run();
      } else if (p.remove) {
        const email = String(p.remove).trim().toLowerCase();
        if (email === ownerEmail(env)) return json({ error: 'The admin cannot be removed' }, 400);
        const famH = await pGet(env, email, 'familyKeyHash');
        const st = [env.DB.prepare('DELETE FROM pilots WHERE email=?').bind(email), env.DB.prepare('DELETE FROM p_push WHERE owner=?').bind(email)];
        // the family link stops for good: its global mapping and the pilot's own record of it (a re-approved pilot starts with the link off)
        if (famH) st.push(env.DB.prepare('DELETE FROM kv WHERE k=?').bind('fam:' + famH));
        st.push(env.DB.prepare('DELETE FROM p_kv WHERE owner=? AND k=?').bind(email, 'familyKeyHash'));
        st.push(env.DB.prepare('DELETE FROM p_kv WHERE owner=? AND k=?').bind(email, 'faKey'));
        if (p.purge) for (const t of ['p_records', 'p_alerts', 'p_kv']) st.push(env.DB.prepare(`DELETE FROM ${t} WHERE owner=?`).bind(email));
        await env.DB.batch(st);
      } else return json({ error: 'Nothing to do' }, 400);
    }
    const { results } = await env.DB.prepare('SELECT p.email, p.name, p.added, (SELECT COUNT(*) FROM p_records r WHERE r.owner=p.email AND r.store=\'log\' AND r.deleted=0) AS flights, (SELECT MAX(updated) FROM p_records r WHERE r.owner=p.email) AS lastSync FROM pilots p ORDER BY p.added').all();
    return json({ admin: ownerEmail(env), pilots: results });
  }

  if (path === 'sync' && m === 'GET') {
    const since = Number(url.searchParams.get('since')) || 0;
    const { results } = await env.DB.prepare('SELECT store, id, data, deleted, updated FROM p_records WHERE owner=? AND updated > ? ORDER BY updated LIMIT 20000').bind(owner, since).all();
    return json({ now: Date.now(), records: results });
  }
  if (path === 'sync' && m === 'POST') {
    const body = await request.json();
    const recs = (Array.isArray(body && body.records) ? body.records : []).filter(r => r && STORES.has(r.store) && r.id);
    const now = Date.now();
    const stmt = env.DB.prepare(`INSERT INTO p_records (owner, store, id, data, deleted, updated) VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(owner, store, id) DO UPDATE SET data=excluded.data, deleted=excluded.deleted, updated=excluded.updated`);
    for (let i = 0; i < recs.length; i += 400)
      await env.DB.batch(recs.slice(i, i + 400).map(r => stmt.bind(owner, r.store, String(r.id), r.deleted ? null : (typeof r.data === 'string' ? r.data : JSON.stringify(r.data)), r.deleted ? 1 : 0, now)));
    return json({ ok: true, now, count: recs.length });
  }

  if (path === 'vapid') return json({ key: env.VAPID_PUBLIC || '' });
  if (path === 'push/subscribe' && m === 'POST') {
    const { sub, device } = await request.json();
    if (!sub || typeof sub.endpoint !== 'string' || !/^https:\/\//.test(sub.endpoint)) return json({ error: 'No subscription' }, 400);
    // a phone belongs to whoever subscribed it last (a shared device moves to the pilot now signed in), but only the device
    // itself can move it: it must send the same push keys (auth secret) that are stored, which knowing the endpoint URL doesn't give
    const had = await env.DB.prepare('SELECT owner, sub FROM p_push WHERE endpoint=?').bind(sub.endpoint).first();
    if (had && had.owner !== owner) {
      let old = {}; try { old = JSON.parse(had.sub) || {}; } catch (e) { old = {}; }
      const k = o => JSON.stringify([o && o.keys && o.keys.p256dh || '', o && o.keys && o.keys.auth || '']);
      if (k(old) !== k(sub)) return json({ error: 'This device is subscribed by another pilot' }, 409);
    }
    await env.DB.prepare('INSERT INTO p_push (endpoint, owner, sub, device, created) VALUES (?, ?, ?, ?, ?) ON CONFLICT(endpoint) DO UPDATE SET owner=excluded.owner, sub=excluded.sub, device=excluded.device')
      .bind(sub.endpoint, owner, JSON.stringify(sub), String(device || '').slice(0, 80), Date.now()).run();
    return json({ ok: true });
  }
  if (path === 'push/unsubscribe' && m === 'POST') {
    const { endpoint } = await request.json();
    await env.DB.prepare('DELETE FROM p_push WHERE endpoint=? AND owner=?').bind(endpoint || '', owner).run();
    return json({ ok: true });
  }
  if (path === 'push/test' && m === 'POST') {
    const id = 'test-' + Date.now();
    await env.DB.prepare('INSERT INTO p_alerts (owner, id, created, title, body, url) VALUES (?, ?, ?, ?, ?, ?)').bind(owner, id, Date.now(), 'Go Fly test', 'Notifications are working on this device.', '/').run();
    return json({ ok: true, sent: await pushOwner(env, owner) });
  }
  // US D-ATIS through ATIS Relay (free key). The key is set from the app and kept server-side; it is never sent back.
  // owner: turn the family link on (new key, shown once), reset it, or turn it off
  if (path === 'owner/family') {
    if (m === 'POST') {
      const p = await request.json();
      const old = await pGet(env, owner, 'familyKeyHash');
      if (old) await gDel(env, 'fam:' + old);
      if (p.off) { await pDel(env, owner, 'familyKeyHash'); return json({ on: false }); }
      const key = newFamilyKey(), h = await sha256hex(key);
      await pSet(env, owner, 'familyKeyHash', h);
      await gSet(env, 'fam:' + h, owner);
      return json({ on: true, key });
    }
    // on only while the key still maps back to this pilot (the family page checks the same thing)
    const h = await pGet(env, owner, 'familyKeyHash');
    return json({ on: !!h && (await gGet(env, 'fam:' + h)) === owner });
  }
  if (path === 'owner/family/preview') return json(await familyView(env, owner, Date.now(), { live: false }));
  if (path === 'atis/key') {
    if (m === 'POST') {
      const p = await request.json();
      const k = String(p.key || '').trim();
      if (k && !/^[A-Za-z0-9_\-.]{16,200}$/.test(k)) return json({ error: "That doesn't look like an API key" }, 400);
      if (!k) await pDel(env, owner, 'atisKey');
      else await sSet(env, owner, 'atisKey', k);
      return json({ set: !!k || (admin && !!env.ATIS_RELAY_KEY) });
    }
    return json({ set: !!((await pGet(env, owner, 'atisKey')) || (admin && env.ATIS_RELAY_KEY)) });
  }
  if (path === 'atis' && m === 'GET') {
    const icao = (url.searchParams.get('icao') || '').toUpperCase();
    if (!/^(K[A-Z0-9]{3}|P[A-Z]{3})$/.test(icao)) return json({ error: 'US airports only' }, 400);
    // each pilot uses their own free ATIS Relay key; the site-wide key (if set) is the admin's only
    const key = (await sGet(env, owner, 'atisKey')) || (admin ? env.ATIS_RELAY_KEY : '');
    if (!key) return json({ error: 'No ATIS Relay key', nokey: true }, 503);
    const H = { 'X-Api-Key': key, 'User-Agent': 'GoFly/1.0 (personal flight app)', Accept: 'application/json' };
    try {
      // which airports have D-ATIS: refreshed at most once a day so the free quota goes on real lookups
      let idx = null;
      const ir = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('atisIdx').first();
      if (ir) { try { const o = JSON.parse(ir.v); if (Date.now() - o.at < 864e5) idx = o.list; } catch (e) {} }
      if (!idx) {
        const r = await fetch('https://atisrelay.com/api/atis_relay_index', { headers: H });
        if (r.ok) { const j = await r.json(); idx = Array.isArray(j.datis) ? j.datis.map(String) : null;
          if (idx) await env.DB.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind('atisIdx', JSON.stringify({ at: Date.now(), list: idx })).run(); }
        else if (r.status === 401) return json({ error: 'ATIS Relay rejected the key', badkey: true }, 502);
      }
      if (idx && !idx.includes(icao)) return json({ icao, none: true });
      const r = await fetch(`https://atisrelay.com/api/atis?icao=${icao}`, { headers: H, cf: { cacheTtl: 90, cacheEverything: true } });
      if (r.status === 404) return json({ icao, none: true });
      if (r.status === 401) return json({ error: 'ATIS Relay rejected the key', badkey: true }, 502);
      if (r.status === 429) return json({ error: 'ATIS Relay limit reached; try again shortly' }, 429);
      if (!r.ok) return json({ error: 'ATIS Relay ' + r.status }, 502);
      const j = await r.json();
      const pick = a => a && typeof a === 'object' ? { letter: String(a.letter || a.atisCode || '').slice(0, 2), text: String(a.dataBody || '').slice(0, 4000) } : null;
      return json({ icao, atis: pick(j.atis), departure: pick(j.departure), arrival: pick(j.arrival), at: Date.now() });
    } catch (e) { return json({ error: 'ATIS Relay unreachable' }, 502); }
  }
  if (path === 'alerts' && m === 'GET') {
    const limit = Math.max(1, Math.min(50, Math.floor(Number(url.searchParams.get('limit'))) || 10));
    const { results } = await env.DB.prepare('SELECT id, created, title, body, url FROM p_alerts WHERE owner=? ORDER BY created DESC LIMIT ?').bind(owner, limit).all();
    return json({ alerts: results });
  }
  if (path === 'alerts/prefs') {
    if (m === 'POST') {
      const p = await request.json();
      let tz = String(p.tz || 'America/Edmonton').slice(0, 40);
      try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); } catch (e) { tz = 'America/Edmonton'; } // a bad zone would break every alert check
      const clean = { enabled: !!p.enabled, morning: /^\d{2}:\d{2}$/.test(p.morning) ? p.morning : '06:00', tz, ifr: !!p.ifr, brief: p.brief !== false, b2t: p.b2t !== false, reportMin: Math.max(0, Math.min(240, Math.round(+p.reportMin) || 60)) };
      await pSet(env, owner, 'alertPrefs', JSON.stringify(clean));
      return json(clean);
    }
    const row = await pGet(env, owner, 'alertPrefs'), last = await gGet(env, 'lastCron');
    let saved = null; try { saved = row ? JSON.parse(row) : null; } catch (e) { saved = null; }
    return json({ ...(saved || { enabled: true, morning: '06:00', tz: 'America/Edmonton', ifr: true }), lastCheck: last ? Number(last) : null });
  }
  return json({ error: 'Not found' }, 404);
}
