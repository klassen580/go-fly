// Go Fly sync + alerts API (Cloudflare Pages Functions), served at /api/*.
// Every request must carry a valid Cloudflare Access login for OWNER_EMAIL.
// Until Access is configured (ACCESS_TEAM / ACCESS_AUD set) the API refuses everything.

import { runCheck } from '../_alerts.js';

const STORES = new Set(['log', 'logbf', 'logmeta', 'sched', 'prefs', 'checks']);
const json = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });

/* ---------- Cloudflare Access JWT check ---------- */
let certCache = { at: 0, keys: null, team: '' };
const b64urlToBytes = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
async function accessUser(request, env) {
  if (!env.ACCESS_TEAM || !env.ACCESS_AUD || !env.OWNER_EMAIL) return { error: 'Sign-in is not set up yet', status: 503 };
  const token = request.headers.get('Cf-Access-Jwt-Assertion') || (request.headers.get('Cookie') || '').match(/CF_Authorization=([^;]+)/)?.[1];
  if (!token) return { error: 'Not signed in', status: 401 };
  const [h, p, sig] = token.split('.');
  if (!h || !p || !sig) return { error: 'Bad token', status: 401 };
  const header = JSON.parse(new TextDecoder().decode(b64urlToBytes(h)));
  const payload = JSON.parse(new TextDecoder().decode(b64urlToBytes(p)));
  const issuer = `https://${env.ACCESS_TEAM}.cloudflareaccess.com`;
  if (!certCache.keys || certCache.team !== env.ACCESS_TEAM || Date.now() - certCache.at > 3600e3) {
    const r = await fetch(`${issuer}/cdn-cgi/access/certs`);
    certCache = { at: Date.now(), keys: (await r.json()).keys || [], team: env.ACCESS_TEAM };
  }
  const jwk = certCache.keys.find(k => k.kid === header.kid);
  if (!jwk) return { error: 'Unknown signing key', status: 401 };
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64urlToBytes(sig), new TextEncoder().encode(`${h}.${p}`));
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!ok || payload.iss !== issuer || !aud.includes(env.ACCESS_AUD) || payload.exp * 1000 < Date.now()) return { error: 'Invalid login', status: 401 };
  const email = String(payload.email || '').toLowerCase();
  if (email !== String(env.OWNER_EMAIL).toLowerCase()) return { error: 'Not allowed', status: 403 };
  return { email };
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
    if (!env.CRON_KEY || request.headers.get('X-Cron-Key') !== env.CRON_KEY) return json({ error: 'Not allowed' }, 403);
    if (!env.DB) return json({ error: 'Database not connected' }, 503);
    return json(await runCheck(env));
  }
  const who = await accessUser(request, env);
  if (who.error) return json({ error: who.error }, who.status);
  const m = request.method;

  // same-origin data relay: weather, NAV CANADA, FAA NOTAMs and ADS-B (avoids browser CORS limits and public relays)
  if (path === 'wx') {
    const u = url.searchParams.get('url') || '';
    if (!WX_ALLOW.test(u)) return json({ error: 'Source not allowed' }, 403);
    const post = url.searchParams.get('post');
    try {
      const r = post != null
        ? (WX_POST.test(u) ? await fetch(u, { method: 'POST', body: post, headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': 'GoFly/1.0 (personal flight app)' } }) : null)
        : await fetch(u, { headers: { 'User-Agent': 'GoFly/1.0 (personal flight app)', Accept: 'application/json' }, cf: { cacheTtl: /adsb|opensky/.test(u) ? 5 : 60, cacheEverything: true } });
      if (!r) return json({ error: 'POST not allowed' }, 403);
      return new Response(r.body, { status: r.status, headers: { 'Content-Type': r.headers.get('Content-Type') || 'application/json', 'Cache-Control': 'no-store' } });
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
    const since = Number(url.searchParams.get('since') || 0);
    const { results } = await env.DB.prepare('SELECT store, id, data, deleted, updated FROM records WHERE updated > ? ORDER BY updated LIMIT 20000').bind(since).all();
    return json({ now: Date.now(), records: results });
  }
  if (path === 'sync' && m === 'POST') {
    const body = await request.json();
    const recs = (body.records || []).filter(r => STORES.has(r.store) && r.id);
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
    if (!sub || !sub.endpoint) return json({ error: 'No subscription' }, 400);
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
  if (path === 'alerts' && m === 'GET') {
    const limit = Math.min(50, Number(url.searchParams.get('limit') || 10));
    const { results } = await env.DB.prepare('SELECT id, created, title, body, url FROM alerts ORDER BY created DESC LIMIT ?').bind(limit).all();
    return json({ alerts: results });
  }
  if (path === 'alerts/prefs') {
    if (m === 'POST') {
      const p = await request.json();
      const clean = { enabled: !!p.enabled, morning: /^\d{2}:\d{2}$/.test(p.morning) ? p.morning : '06:00', tz: String(p.tz || 'America/Edmonton').slice(0, 40), ifr: !!p.ifr };
      await env.DB.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind('alertPrefs', JSON.stringify(clean)).run();
      return json(clean);
    }
    const row = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('alertPrefs').first();
    const last = await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind('lastCron').first();
    return json({ ...(row ? JSON.parse(row.v) : { enabled: true, morning: '06:00', tz: 'America/Edmonton', ifr: true }), lastCheck: last ? Number(last.v) : null });
  }
  return json({ error: 'Not found' }, 404);
}
