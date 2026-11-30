// Family page data (/api/family), reached without the Cloudflare Access login using a secret family key.
// The key is sent in the X-Family-Key header (never the URL). Only its SHA-256 hash is stored: per pilot in p_kv
// (familyKeyHash) and as kv fam:<hash> -> pilot email, so the page finds whose schedule it is.
// Returns only: cities, times, whether a leg is a deadhead, an overall status, and the live position while airborne.
// Never returns crew, hotels, flight numbers, notes, pairing details or anything from the logbook.

import { flightTimes } from './_alerts.js';
import { pGet, storeData } from './_pilots.js';

const AW = 'https://aviationweather.gov/api/data/';
const AIRLINE_ICAO = { WS: 'WJA', WR: 'WEN', AC: 'ACA', QK: 'JZA', PD: 'POE', TS: 'TSC', F8: 'FLE', WG: 'SWG' };

export async function sha256hex(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}
export function newFamilyKey() {
  const b = crypto.getRandomValues(new Uint8Array(24));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const kvGet = async (env, k) => (await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind(k).first())?.v ?? null;
const kvSet = (env, k, v) => env.DB.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k, String(v)).run();

function callsigns(fno) {
  const m = String(fno || '').toUpperCase().replace(/\s+/g, '').match(/^([A-Z]{3}|[A-Z]{2}|[A-Z]\d|\d[A-Z])?(\d{1,4})[A-Z]?$/);
  if (!m) return [];
  const pre = m[1] || 'WS', n = String(+m[2]);
  if (/^[A-Z]{3}$/.test(pre)) return [pre + n];
  const icao = AIRLINE_ICAO[pre]; if (!icao) return [];
  return pre === 'WS' && +n >= 3000 && +n < 4000 ? ['WEN' + n, 'WJA' + n] : pre === 'WS' ? ['WJA' + n, 'WEN' + n] : [icao + n];
}
const cityOf = n => {
  const s = String(n || '').replace(/\b(INTL|INTERNATIONAL|AIRPORT|ARPT|MUNI|REGL|RGNL)\b.*$/i, '').replace(/[/,].*$/, '').trim();
  return s ? s.toLowerCase().replace(/\b\w/g, c => c.toUpperCase()) : '';
};

async function airports(env, ids) {
  const out = {}, need = [];
  for (const id of ids) {
    const v = await kvGet(env, 'ap:' + id);
    if (v) { try { out[id] = JSON.parse(v); continue; } catch (e) { /* refetch */ } }
    need.push(id);
  }
  if (need.length) {
    try {
      const r = await fetch(`${AW}airport?ids=${need.join(',')}&format=json`, { headers: { 'User-Agent': 'GoFly/1.0 (personal flight app)' }, cf: { cacheTtl: 86400, cacheEverything: true } });
      const j = r.ok ? await r.json() : [];
      for (const a of Array.isArray(j) ? j : []) {
        const id = String(a.icaoId || a.id || '').toUpperCase(); if (!need.includes(id)) continue;
        const v = { city: cityOf(a.name) || id, lat: +a.lat, lon: +a.lon };
        out[id] = v; await kvSet(env, 'ap:' + id, JSON.stringify(v));
      }
    } catch (e) { /* cities fall back to codes */ }
  }
  for (const id of ids) if (!out[id]) out[id] = { city: id, lat: null, lon: null };
  return out;
}

async function livePos(fno) {
  for (const c of callsigns(fno)) {
    try {
      const r = await fetch(`https://api.adsb.lol/v2/callsign/${c}`, { headers: { 'User-Agent': 'GoFly/1.0 (personal flight app)', Accept: 'application/json' }, cf: { cacheTtl: 15, cacheEverything: true } });
      if (!r.ok) continue;
      const j = await r.json();
      const a = (Array.isArray(j.ac) ? j.ac : []).find(x => String(x.flight || '').trim().toUpperCase() === c && x.lat != null && x.lon != null);
      if (a) return { lat: +a.lat, lon: +a.lon, alt: a.alt_baro === 'ground' ? 0 : (+a.alt_baro || +a.alt_geom || null), gs: a.gs != null ? Math.round(+a.gs) : null, trk: a.track != null ? Math.round(+a.track) : null, at: Date.now() - (+a.seen_pos || +a.seen || 0) * 1000 };
    } catch (e) { /* try the next callsign */ }
  }
  return null;
}

export async function familyView(env, owner, nowMs = Date.now(), { live = true } = {}) {
  if (!owner) throw new Error('no pilot');
  let tz = 'America/Edmonton'; try { tz = JSON.parse((await pGet(env, owner, 'alertPrefs')) || '{}').tz || tz; } catch (e) { /* default */ }
  const all = (await storeData(env, owner, 'sched'))
    .filter(it => it && /^[A-Z0-9]{3,4}$/i.test(it.from || '') && /^[A-Z0-9]{3,4}$/i.test(it.to || ''))
    .map(it => ({ it, t: flightTimes(it, tz) })).filter(x => x.t).sort((a, b) => a.t.dep - b.t.dep);
  // home base: where most legs start (the schedule has no explicit base)
  const cnt = {}; for (const x of all) { const f = x.it.from.toUpperCase(); cnt[f] = (cnt[f] || 0) + 1; }
  const home = Object.entries(cnt).sort((a, b) => b[1] - a[1])[0]?.[0] || null;
  const win = all.filter(x => x.t.arr > nowMs - 36 * 3600e3 && x.t.dep < nowMs + 7 * 864e5);
  const ids = [...new Set(win.flatMap(x => [x.it.from.toUpperCase(), x.it.to.toUpperCase()]).concat(home ? [home] : []))];
  const ap = ids.length ? await airports(env, ids) : {};
  const flights = win.map(x => {
    const from = x.it.from.toUpperCase(), to = x.it.to.toUpperCase();
    const state = nowMs >= x.t.arr + 15 * 60000 ? 'done' : nowMs >= x.t.dep - 10 * 60000 ? 'air' : 'next';
    return { from, to, fromCity: ap[from]?.city || from, toCity: ap[to]?.city || to, dep: x.t.dep, arr: x.t.arr, dh: !!x.it.dh, state,
      _fno: x.it.fno, fromPos: ap[from]?.lat != null ? [ap[from].lat, ap[from].lon] : null, toPos: ap[to]?.lat != null ? [ap[to].lat, ap[to].lon] : null };
  });
  const air = flights.find(f => f.state === 'air');
  const last = [...flights].reverse().find(f => f.state === 'done');
  const next = flights.find(f => f.state === 'next');
  const city = id => ap[id]?.city || id;
  let status;
  if (air) status = { kind: 'flying', text: `${air.dh ? 'Travelling as a passenger' : 'Flying'} from ${air.fromCity} to ${air.toCity}`, until: air.arr };
  else if (last && home && last.to !== home && (!next || next.from === last.to)) status = { kind: 'layover', text: `On a layover in ${last.toCity}`, until: next ? next.dep : null };
  else if (last && !home) status = { kind: 'ground', text: `On the ground in ${last.toCity}`, until: next ? next.dep : null };
  else status = { kind: 'home', text: home ? `Home in ${city(home)}` : 'Not flying right now', until: next ? next.dep : null };
  const pos = air && live ? await livePos(air._fno) : null;
  return {
    status, home, homeCity: home ? city(home) : null, live: pos, updated: nowMs,
    flights: flights.map(({ _fno, ...f }) => f)
  };
}
