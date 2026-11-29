// Go Fly sync + alerts API (Cloudflare Pages Functions), served at /api/*.
// Every request must carry a valid Cloudflare Access login for OWNER_EMAIL.
// Until Access is configured (ACCESS_TEAM / ACCESS_AUD set) the API refuses everything.

import { runCheck } from '../_alerts.js';

const STORES = new Set(['log', 'logbf', 'logmeta', 'sched', 'prefs', 'checks']);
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
  if (!email || email !== String(env.OWNER_EMAIL).toLowerCase()) return { error: 'Not allowed', status: 403 };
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
async function pushAll(env) {
  const { results } = await env.DB.prepare('SELECT endpoint, sub FROM push_subs').all();
  let sent = 0;
  for (const row of results) {
    try {
      const r = await sendPush(env, JSON.parse(row.sub));
      if (r.status === 404 || r.status === 410) await env.DB.prepare('DELETE FROM push_subs WHERE endpoint=?').bind(row.endpoint).run();
      else if (r.ok) sent++;
    } catch (e) { /* keep going */ }
  }
  return sent;
}

const WX_ALLOW = /^https:\/\/(aviationweather\.gov\/api\/data\/|plan\.navcanada\.ca\/weather\/api\/|notams\.aim\.faa\.gov\/notamSearch\/search$|api\.adsb\.lol\/v2\/|opensky-network\.org\/api\/states\/all\?)/;
const WX_POST = /^https:\/\/notams\.aim\.faa\.gov\/notamSearch\/search$/;
// private calendar links (Google 'secret address in iCal format', iCloud public calendar, Outlook published calendar)
export const CAL_ALLOW = /^https:\/\/(calendar\.google\.com\/calendar\/ical\/|p\d{1,3}-caldav\.icloud\.com\/published\/|outlook\.(office365|live)\.com\/owa\/calendar\/)/;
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
    return json(await runCheck(env));
  }
  const who = await accessUser(request, env);
  if (who.error) return json({ error: who.error }, who.status);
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
        : await fetch(u, { headers: { 'User-Agent': 'GoFly/1.0 (personal flight app)', Accept: 'application/json' }, cf: { cacheTtl: /adsb|opensky/.test(u) ? 5 : 60, cacheEverything: true } });
      if (!r) return json({ error: 'POST not allowed' }, 403);
      // upstream content is relayed as data only: never rendered or run as a page on this origin
      return new Response(r.body, { status: r.status, headers: { 'Content-Type': r.headers.get('Content-Type') || 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'none'; sandbox" } });
    } catch (e) { return json({ error: 'Upstream unreachable' }, 502); }
  }
  // live runway visual range for US airports, from the FAA RVR site (HTML table, no CORS)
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
  if (path === 'me') return json({ email: who.email, push: !!env.VAPID_PUBLIC });

  if (path === 'sync' && m === 'GET') {
    const since = Number(url.searchParams.get('since')) || 0;
    const { results } = await env.DB.prepare('SELECT store, id, data, deleted, updated FROM records WHERE updated > ? ORDER BY updated LIMIT 20000').bind(since).all();
    return json({ now: Date.now(), records: results });
  }
  if (path === 'sync' && m === 'POST') {
    const body = await request.json();
    const recs = (Array.isArray(body && body.records) ? body.records : []).filter(r => r && STORES.has(r.store) && r.id);
    const now = Date.now();
    const stmt = env.DB.prepare(`INSERT INTO records (store, id, data, deleted, updated) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(store, id) DO UPDATE SET data=excluded.data, deleted=excluded.deleted, updated=excluded.updated`);
    for (let i = 0; i < recs.length; i += 400)
      await env.DB.batch(recs.slice(i, i + 400).map(r => stmt.bind(r.store, String(r.id), r.deleted ? null : (typeof r.data === 'string' ? r.data : JSON.stringify(r.data)), r.deleted ? 1 : 0, now)));
    return json({ ok: true, now, count: recs.length });
  }

  if (path === 'vapid') return json({ key: env.VAPID_PUBLIC || '' });
  if (path === 'push/subscribe' && m === 'POST') {
    const { sub, device } = await request.json();
    if (!sub || typeof sub.endpoint !== 'string' || !/^https:\/\//.test(sub.endpoint)) return json({ error: 'No subscription' }, 400);
    await env.DB.prepare('INSERT INTO push_subs (endpoint, sub, device, created) VALUES (?, ?, ?, ?) ON CONFLICT(endpoint) DO UPDATE SET sub=excluded.sub, device=excluded.device')
      .bind(sub.endpoint, JSON.stringify(sub), String(device || '').slice(0, 80), Date.now()).run();
    return json({ ok: true });
  }
  if (path === 'push/unsubscribe' && m === 'POST') {
    const { endpoint } = await request.json();
    await env.DB.prepare('DELETE FROM push_subs WHERE endpoint=?').bind(endpoint || '').run();
    return json({ ok: true });
  }
  if (path === 'push/test' && m === 'POST') {
    const id = 'test-' + Date.now();
    await env.DB.prepare('INSERT INTO alerts (id, created, title, body, url) VALUES (?, ?, ?, ?, ?)').bind(id, Date.now(), 'Go Fly test', 'Notifications are working on this device.', '/').run();
    return json({ ok: true, sent: await pushAll(env) });
  }
  // Flight Crew View (or any) calendar feed: FC View exports the schedule to a phone calendar; its private
  // iCal link is stored here and fetched on request. Only calendar hosts are allowed.
  if (path === 'calfeed') {
    const KEY = 'calFeed';
    const row = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind(KEY).first();
    const cur = row ? JSON.parse(row.v) : null;
    if (m === 'POST') {
      const p = await request.json();
      let u = String(p.url || '').trim().replace(/^webcals?:\/\//i, 'https://');
      if (!u) { await env.DB.prepare('DELETE FROM kv WHERE k=?').bind(KEY).run(); return json({ set: false }); }
      try { const t = new URL(u); u = (t.username || t.password) ? '' : t.href; } catch (e) { u = ''; }
      if (!CAL_ALLOW.test(u)) return json({ error: 'Use a Google, iCloud or Outlook calendar link' }, 400);
      await env.DB.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(KEY, JSON.stringify({ url: u, saved: Date.now() })).run();
      return json({ set: true, host: new URL(u).hostname });
    }
    if (!cur) return json({ set: false });
    if (url.searchParams.get('fetch') !== '1') return json({ set: true, host: new URL(cur.url).hostname, saved: cur.saved });
    try {
      const r = await fetch(cur.url, { headers: { 'User-Agent': 'GoFly/1.0 (personal flight app)', Accept: 'text/calendar' }, redirect: 'follow' });
      if (!CAL_ALLOW.test(r.url || cur.url)) return json({ error: 'Calendar link redirected somewhere unexpected' }, 502);
      if (!r.ok) return json({ error: 'Calendar returned ' + r.status }, 502);
      const ics = await r.text();
      if (ics.length > 3e6 || !/BEGIN:VCALENDAR/.test(ics)) return json({ error: 'That link is not a calendar feed' }, 502);
      return json({ ics, at: Date.now() });
    } catch (e) { return json({ error: 'Calendar unreachable' }, 502); }
  }
  // US D-ATIS through ATIS Relay (free key). The key is set from the app and kept server-side; it is never sent back.
  if (path === 'atis/key') {
    if (m === 'POST') {
      const p = await request.json();
      const k = String(p.key || '').trim();
      if (k && !/^[A-Za-z0-9_\-.]{16,200}$/.test(k)) return json({ error: "That doesn't look like an API key" }, 400);
      if (!k) await env.DB.prepare('DELETE FROM kv WHERE k=?').bind('atisKey').run();
      else await env.DB.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind('atisKey', k).run();
      return json({ set: !!k || !!env.ATIS_RELAY_KEY });
    }
    const row = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('atisKey').first();
    return json({ set: !!(row || env.ATIS_RELAY_KEY) });
  }
  if (path === 'atis' && m === 'GET') {
    const icao = (url.searchParams.get('icao') || '').toUpperCase();
    if (!/^(K[A-Z0-9]{3}|P[A-Z]{3})$/.test(icao)) return json({ error: 'US airports only' }, 400);
    const row = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('atisKey').first();
    const key = (row && row.v) || env.ATIS_RELAY_KEY;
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
    const { results } = await env.DB.prepare('SELECT id, created, title, body, url FROM alerts ORDER BY created DESC LIMIT ?').bind(limit).all();
    return json({ alerts: results });
  }
  if (path === 'alerts/prefs') {
    if (m === 'POST') {
      const p = await request.json();
      let tz = String(p.tz || 'America/Edmonton').slice(0, 40);
      try { new Intl.DateTimeFormat('en-US', { timeZone: tz }); } catch (e) { tz = 'America/Edmonton'; } // a bad zone would break every alert check
      const clean = { enabled: !!p.enabled, morning: /^\d{2}:\d{2}$/.test(p.morning) ? p.morning : '06:00', tz, ifr: !!p.ifr };
      await env.DB.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind('alertPrefs', JSON.stringify(clean)).run();
      return json(clean);
    }
    const row = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('alertPrefs').first();
    const last = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('lastCron').first();
    return json({ ...(row ? JSON.parse(row.v) : { enabled: true, morning: '06:00', tz: 'America/Edmonton', ifr: true }), lastCheck: last ? Number(last.v) : null });
  }
  return json({ error: 'Not found' }, 404);
}
