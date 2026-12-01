// Family page data (/api/family), reached without the Cloudflare Access login using a secret family key.
// The key is sent in the X-Family-Key header (never the URL). Only its SHA-256 hash is stored: per pilot in p_kv
// (familyKeyHash) and as kv fam:<hash> -> pilot email, so the page finds whose schedule it is.
// Returns only: cities, times, whether a leg is a deadhead, an overall status, the live position while airborne, and a
// two-month calendar of what kind of day each one is (flying / away / instructing / office / training / on call / day off / leave / working),
// with cities and times. Never returns crew, hotels, flight numbers, event titles, notes, pairing details or anything from the logbook.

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

/* codes starting with H aren't days worked: left blank on the family calendar (the app's Roster counts a plain "H" as off) */
export const isBlankDay = x => /^H/i.test(String(x.title || x.kind || x.label || '').trim());
/* same day kinds as the app's Roster (evKind in index.html): keep the two in step */
export function dayKind(x) {
  const t = ' ' + ((x.title || '') + ' ' + (x.kind || '') + ' ' + (x.label || '') + ' ' + (x.notes || '')).toUpperCase() + ' ';
  if (/\b(SOF|OC[123])\b/.test(t)) return 'ofc';
  if (/\b(ING[A-Z0-9]*|T7[A-D])\b/.test(t)) return 'ins';
  if (/\b(OFF|DO|RDO|GDO|XDO|ADO|DAY OFF|DAYS OFF)\b/.test(t)) return 'off';
  if (/\b(RSV|RES|RSRV|RESERVE|SBY|STBY|STANDBY|HOT|AVL|ASB|RLN|LCR|R\d)\b/.test(t)) return 'rsv';
  if (/\b(TRN|TRNG|TRAINING|SIM|GS|GRD|PPC|CBT|REC|RECURRENT|LOE|LOFT|IOE|CHK|MTG|CLASS|EP|DG|CRM)\b/.test(t)) return 'trn';
  if (/\b(VAC|VAX|LV|LOA|LEAVE|HOL|HOLIDAY|SICK|SIK|SCK|BRV|PLV|ULV|MAT|PAT)\b/.test(t)) return 'vac';
  return 'oth';
}
const ymd = (ms, tz) => new Intl.DateTimeFormat('en-CA', { year: 'numeric', month: '2-digit', day: '2-digit', timeZone: tz }).format(ms);
const addDays = (d, n) => new Date(Date.parse(d + 'T12:00:00Z') + n * 864e5).toISOString().slice(0, 10);

/* calendar for this month and next: per date, a short list of {k, text, s, e}; kinds only, never titles or flight numbers */
function calendar(items, flightsAll, ap, home, tz, nowMs) {
  const today = ymd(nowMs, tz), start = today.slice(0, 8) + '01';
  const nm = new Date(Date.UTC(+today.slice(0, 4), +today.slice(5, 7) + 1, 0)), end = nm.toISOString().slice(0, 10);
  const code = id => /^[CK][A-Z0-9]{3}$/.test(id) ? id.slice(1) : id;
  const city = id => ap[id]?.city || id, days = {}, put = (d, e) => { if (d >= start && d <= end) (days[d] = days[d] || []).push(e); };
  // flying days: the cities in order, first departure to last arrival
  const byDay = new Map();
  for (const x of flightsAll) { const d = ymd(x.t.dep, tz); if (d < addDays(start, -5) || d > end) continue; if (!byDay.has(d)) byDay.set(d, []); byDay.get(d).push(x); }
  const flyDays = [...byDay.keys()].sort();
  for (const d of flyDays) {
    const l = byDay.get(d), path = [l[0].it.from.toUpperCase()];
    for (const x of l) { const f = x.it.from.toUpperCase(), t = x.it.to.toUpperCase(); if (path[path.length - 1] !== f) path.push(f); path.push(t); }
    const last = l[l.length - 1].it.to.toUpperCase();
    put(d, { k: 'fly', text: path.slice(0, 6).map(city).join(' → '), code: code(path.length > 2 && last === home ? path[path.length - 2] : last), s: l[0].t.dep, e: l[l.length - 1].t.arr, night: home && last !== home ? city(last) : null });
    // nights away until the next flying day, if that starts where this one ended (within 5 days)
    const nx = flyDays.find(z => z > d);
    if (home && last !== home && nx && byDay.get(nx)[0].it.from.toUpperCase() === last && Date.parse(nx) - Date.parse(d) <= 5 * 864e5)
      for (let z = addDays(d, 1); z < nx; z = addDays(z, 1)) put(z, { k: 'away', text: 'Away in ' + city(last), code: code(last) });
  }
  // everything that isn't a flight: training, reserve, office, days off, leave
  for (const it of items) {
    if (it.from && it.to) continue;
    const d = String(it.date || ''); if (!/^\d{4}-\d{2}-\d{2}$/.test(d)) continue;
    if (isBlankDay(it)) continue;
    const k = dayKind(it), t = !it.allDay && it.dep ? flightTimes(it.arr ? it : { ...it, arr: null }, tz) : null;
    put(d, { k, s: t ? t.dep : null, e: t && it.arr ? t.arr : null });
  }
  for (const d of Object.keys(days)) days[d] = days[d].slice(0, 4);
  return { start, end, today, days };
}

export async function familyView(env, owner, nowMs = Date.now(), { live = true } = {}) {
  if (!owner) throw new Error('no pilot');
  let tz = 'America/Edmonton'; try { tz = JSON.parse((await pGet(env, owner, 'alertPrefs')) || '{}').tz || tz; } catch (e) { /* default */ }
  const items = (await storeData(env, owner, 'sched')).filter(it => it && typeof it === 'object');
  const all = items
    .filter(it => /^[A-Z0-9]{3,4}$/i.test(it.from || '') && /^[A-Z0-9]{3,4}$/i.test(it.to || ''))
    .map(it => ({ it, t: flightTimes(it, tz) })).filter(x => x.t).sort((a, b) => a.t.dep - b.t.dep);
  // home base: where most legs start (the schedule has no explicit base)
  const cnt = {}; for (const x of all) { const f = x.it.from.toUpperCase(); cnt[f] = (cnt[f] || 0) + 1; }
  const home = Object.entries(cnt).sort((a, b) => b[1] - a[1])[0]?.[0] || null;
  const win = all.filter(x => x.t.arr > nowMs - 36 * 3600e3 && x.t.dep < nowMs + 7 * 864e5);
  const today = ymd(nowMs, tz), calFrom = Date.parse(today.slice(0, 8) + '01T00:00:00Z') - 6 * 864e5, calTo = calFrom + 75 * 864e5;
  const calF = all.filter(x => x.t.dep >= calFrom && x.t.dep < calTo);
  const ids = [...new Set(win.concat(calF).flatMap(x => [x.it.from.toUpperCase(), x.it.to.toUpperCase()]).concat(home ? [home] : []))];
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
  const cal = calendar(items, calF, ap, home, tz, nowMs);
  // at work on the ground now (training, office, reserve with times): say so instead of "home"
  if (!air) { const w = (cal.days[cal.today] || []).find(e => e.s && e.e && e.k !== 'off' && e.k !== 'vac' && nowMs >= e.s && nowMs < e.e);
    if (w) status = { kind: 'work', text: w.k === 'trn' ? 'At training' : w.k === 'ins' ? 'Instructing' : w.k === 'ofc' ? 'At the office' : w.k === 'rsv' ? 'On call' : 'At SIM/GS', until: w.e }; }
  const pos = air && live ? await livePos(air._fno) : null;
  return {
    status, home, homeCity: home ? city(home) : null, live: pos, updated: nowMs, cal,
    flights: flights.map(({ _fno, ...f }) => f)
  };
}
