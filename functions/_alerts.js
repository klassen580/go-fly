// Alert checks, run by /api/cron (triggered every 15 minutes by the gofly-alerts Worker).
// For each approved pilot: reads their synced Schedule and checks from D1, checks NOAA TAF/METAR for upcoming flights,
// stores alerts for that pilot and wakes that pilot's devices with a Web Push (no payload; the phone fetches the text).
// Bindings: DB (D1 "gofly"), VAPID_PUBLIC, VAPID_SUBJECT, VAPID_PRIVATE_JWK (secret).

import { allPilots, pGet, pSet, gSet, storeData } from './_pilots.js';

const AW = 'https://aviationweather.gov/api/data/';
const two = n => String(n).padStart(2, '0');
const hhmmZ = ms => { const d = new Date(ms); return two(d.getUTCHours()) + two(d.getUTCMinutes()) + 'Z'; };

/* ---------- time zones ---------- */
function tzParts(ms, tz) {
  const p = Object.fromEntries(new Intl.DateTimeFormat('en-US', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).formatToParts(new Date(ms)).map(x => [x.type, x.value]));
  return { y: +p.year, mo: +p.month, d: +p.day, h: +p.hour % 24, mi: +p.minute };
}
function tzOffsetMin(ms, tz) { const p = tzParts(ms, tz); return (Date.UTC(p.y, p.mo - 1, p.d, p.h, p.mi) - Math.floor(ms / 60000) * 60000) / 60000; }
function localToUtc(date, hhmm, tz) {
  const [y, m, d] = date.split('-').map(Number), guess = Date.UTC(y, m - 1, d, +hhmm.slice(0, 2), +hhmm.slice(2));
  let t = guess - tzOffsetMin(guess, tz) * 60000; t = guess - tzOffsetMin(t, tz) * 60000; return t;
}
export function flightTimes(it, tz) {
  if (!it.date || !it.dep) return null;
  const dep = it.lt ? localToUtc(it.date, it.dep, tz) : Date.parse(it.date + 'T00:00:00Z') + (+it.dep.slice(0, 2) * 60 + +it.dep.slice(2)) * 60000;
  let arr = null;
  if (it.arr) { let mins = (+it.arr.slice(0, 2) * 60 + +it.arr.slice(2)) - (+it.dep.slice(0, 2) * 60 + +it.dep.slice(2)); if (mins < 0) mins += 1440; arr = dep + mins * 60000; }
  return { dep, arr: arr || dep + 2 * 3600e3 };
}

/* report time for a duty's first leg: its own report (HHMM, local to tz when lt, else UTC) when that is 0–4 h before
   departure, else reportMin (default 60) before departure, the same rule as the app's reportOf */
export function reportMs(it, dep, tz, reportMin) {
  const def = dep - (Number.isFinite(+reportMin) && +reportMin >= 0 && +reportMin <= 240 ? +reportMin : 60) * 60000;
  const r = String(it.report || '').replace(':', '');
  if (!/^([01]\d|2[0-3])[0-5]\d$/.test(r) || !it.date) return def;
  let ms = it.lt ? localToUtc(it.date, r, tz) : Date.parse(it.date + 'T00:00:00Z') + (+r.slice(0, 2) * 60 + +r.slice(2)) * 60000;
  if (ms > dep) ms -= 864e5;
  return dep - ms > 4 * 3600e3 || ms > dep ? def : ms;
}
/* the first leg of each duty that hasn't started: legs (deadheads too) with less than 8 h between one arrival and the next
   departure belong to one duty; only duties with a flight the pilot operates count */
export function dutyStarts(sched, tz, nowMs) {
  const L = (sched || []).filter(it => it && it.from && it.to).map(it => ({ it, t: flightTimes(it, tz) }))
    .filter(x => x.t && x.t.arr > nowMs - 36 * 3600e3 && x.t.dep < nowMs + 48 * 3600e3).sort((a, b) => a.t.dep - b.t.dep);
  const duties = []; let cur = null;
  for (const x of L) {
    if (!cur || x.t.dep - cur.end >= 8 * 3600e3) { cur = { first: x.it, t: x.t, end: x.t.arr, ops: false }; duties.push(cur); }
    cur.end = Math.max(cur.end, x.t.arr); if (!x.it.dh) cur.ops = true;
  }
  return duties.filter(d => d.ops && d.t.dep > nowMs);
}

/* ---------- flight category ---------- */
function visNum(v) { if (v == null || v === '') return null; if (typeof v === 'number') return v; let s = String(v).replace(/[P+SM]/g, '').trim(); const fr = x => { const [a, b] = x.split('/'); return +a / +b; }; if (s.includes(' ')) { const [a, b] = s.split(' '); return +a + fr(b); } if (s.includes('/')) return fr(s); const n = parseFloat(s); return isNaN(n) ? null : n; }
function ceilingOf(clouds, vv) { let c = null; for (const x of clouds || []) if (['BKN', 'OVC', 'OVX'].includes(x.cover) && x.base != null) c = c == null ? x.base : Math.min(c, x.base); if (vv != null && (c == null || vv < c)) c = vv; return c; }
export function catOf(vis, ceil) { const v = vis == null ? 99 : vis, c = ceil == null ? 99999 : ceil; if (v < 3 || c < 1000) return 'IFR'; /* Go Fly shows VFR / MVFR / IFR only (no LIFR) */ if (v <= 5 || c <= 3000) return 'MVFR'; return 'VFR'; }
const RANK = { VFR: 0, MVFR: 1, IFR: 2, LIFR: 3 };
/* worst forecast category in the TAF within ±1 h of time t (ms) */
function tafAt(taf, t) {
  if (!taf) return null; const lo = t / 1000 - 3600, hi = t / 1000 + 3600; let worst = null;
  for (const f of taf.fcsts || []) {
    const end = f.timeTo || taf.validTimeTo; if (end < lo || f.timeFrom > hi) continue;
    const v = visNum(f.visib), c = ceilingOf(f.clouds, f.vertVis); if (v == null && c == null) continue;
    const cat = catOf(v, c); if (!worst || RANK[cat] > RANK[worst.cat]) worst = { cat, vis: f.visib, ceil: c, wx: f.wxString || '', change: f.fcstChange || '', prob: f.probability || '' };
  }
  return worst;
}
const descr = w => [w.change + (w.prob ? ' PROB' + w.prob : ''), w.vis != null ? w.vis + ' SM' : '', w.ceil != null ? 'ceiling ' + w.ceil + ' ft' : '', w.wx].filter(Boolean).join(', ');

/* ---------- weather ---------- */
async function getJSON(path, params) {
  const r = await fetch(AW + path + '?' + new URLSearchParams({ ...params, format: 'json' }), { headers: { 'User-Agent': 'GoFlyWx-alerts/1.0' } });
  if (!r.ok) return []; const t = await r.text(); return t.trim() ? JSON.parse(t) : [];
}

/* ---------- push ---------- */
const b64url = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function sendPush(env, sub) {
  const url = new URL(sub.endpoint), enc = o => b64url(new TextEncoder().encode(JSON.stringify(o)));
  const unsigned = `${enc({ typ: 'JWT', alg: 'ES256' })}.${enc({ aud: url.origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT })}`;
  const key = await crypto.subtle.importKey('jwk', JSON.parse(env.VAPID_PRIVATE_JWK), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(unsigned));
  return fetch(sub.endpoint, { method: 'POST', headers: { Authorization: `vapid t=${unsigned}.${b64url(sig)}, k=${env.VAPID_PUBLIC}`, TTL: '86400', Urgency: 'high', 'Content-Length': '0' } });
}
async function pushOwner(env, owner) {
  const { results } = await env.DB.prepare('SELECT endpoint, sub FROM p_push WHERE owner=?').bind(owner).all();
  for (const row of results) {
    try { const r = await sendPush(env, JSON.parse(row.sub)); if (r.status === 404 || r.status === 410) await env.DB.prepare('DELETE FROM p_push WHERE endpoint=? AND owner=?').bind(row.endpoint, owner).run(); } catch (e) { }
  }
}

/* ---------- the check ---------- */
export async function runCheck(env, nowMs = Date.now()) {
  await gSet(env, 'lastCron', nowMs);
  const res = {};
  for (const owner of await allPilots(env)) {
    try { res[owner] = await runCheckFor(env, owner, nowMs); } catch (e) { res[owner] = { error: String(e && e.message || e).slice(0, 120) }; }
  }
  const n = Object.keys(res).length;
  return { pilots: n, alerts: Object.values(res).reduce((a, r) => a + (r.alerts || 0), 0) };
}
export async function runCheckFor(env, owner, nowMs = Date.now()) {
  const kvGet = (e, k) => pGet(e, owner, k), kvSet = (e, k, v) => pSet(e, owner, k, v);
  let saved = {}; try { saved = JSON.parse((await kvGet(env, 'alertPrefs')) || '{}'); } catch (e) { saved = {}; }
  const prefs = { enabled: true, morning: '06:00', tz: 'America/Edmonton', ifr: true, ...saved };
  if (!prefs.enabled) return { skipped: 'disabled' };
  const out = [];
  // 0) licence and check expiries: one push at 6 months, 3 months and 1 month before the expiry date (calendar months),
  //    then at 7 days, on the day, and once expired. remind 0 turns an item's alerts off.
  const monthsBefore = (exp, n) => { const [y, m, d] = exp.split('-').map(Number); const t = new Date(Date.UTC(y, m - 1 - n, d)); if (t.getUTCDate() !== d) t.setUTCDate(0); return t.getTime(); };
  {
    const lp0 = tzParts(nowMs, prefs.tz), today = Date.UTC(lp0.y, lp0.mo - 1, lp0.d);
    if (lp0.h >= 7 && lp0.h < 21) {
      for (const c of await storeData(env, owner, 'checks')) {
        if (!c || !c.expires || !/^\d{4}-\d{2}-\d{2}$/.test(c.expires) || c.remind === 0) continue;
        const days = Math.round((Date.UTC(+c.expires.slice(0, 4), +c.expires.slice(5, 7) - 1, +c.expires.slice(8, 10)) - today) / 864e5);
        const stage = days < 0 ? 'expired' : days === 0 ? 'today' : days <= 7 ? '7'
          : today >= monthsBefore(c.expires, 1) ? '1m' : today >= monthsBefore(c.expires, 3) ? '3m' : today >= monthsBefore(c.expires, 6) ? '6m' : null;
        if (!stage || days < -30) continue;
        const key = `chk:${c.id}:${c.expires}:${stage}`;
        if (await kvGet(env, key)) continue;
        // never overstate the time left: whole calendar months only when at least 2 are left (or exactly on a month mark), else days
        let mo = 0; while (mo < 12 && monthsBefore(c.expires, mo + 1) >= today) mo++;
        const exact = mo >= 1 && monthsBefore(c.expires, mo) === today;
        const when = days < 0 ? `expired ${-days} day${days < -1 ? 's' : ''} ago` : days === 0 ? 'expires today'
          : (mo >= 2 || exact) ? `expires in ${mo} month${mo > 1 ? 's' : ''}` : `expires in ${days} day${days > 1 ? 's' : ''}`;
        out.push({ id: key, title: `${c.name || 'Check'} ${when}`, body: `Expiry ${c.expires}.${c.notes ? ' ' + String(c.notes).slice(0, 120) : ''}`, url: '/' });
        await kvSet(env, key, nowMs);
      }
    }
  }
  const sched = await storeData(env, owner, 'sched');
  // 0b) "bottle to throttle": a last call 12.5 h before the next duty's report, then a push when it is 12 hours away (CARs 602.03(a): no alcohol within
  //     12 hours before acting as a crew member). Duties are legs with less than 8 h between them; the report is the first
  //     leg's own report time when the schedule has one, else reportMin (the pilot's duty setting, default 60) before it.
  if (prefs.b2t !== false) for (const d of dutyStarts(sched, prefs.tz, nowMs)) {
    const rep = reportMs(d.first, d.t.dep, prefs.tz, prefs.reportMin), stop = rep - 12 * 3600e3;
    if (nowMs < stop - 37 * 60e3 || nowMs >= stop + 3 * 3600e3 || nowMs >= rep) continue;
    const rp = tzParts(rep, prefs.tz), sp = tzParts(stop, prefs.tz), dk = `${rp.y}-${two(rp.mo)}-${two(rp.d)}:${two(rp.h)}${two(rp.mi)}`;
    const it = d.first, wd = new Date(Date.UTC(rp.y, rp.mo - 1, rp.d)).toLocaleDateString('en-CA', { weekday: 'short', timeZone: 'UTC' });
    // "last call" about 30 minutes before the 12 h mark, i.e. 12.5 h before report (the cron runs every 15 minutes, so it
    // goes out 23–37 minutes before; sent once, only while still before the mark)
    if (nowMs < stop - 10 * 60e3) {
      const soon = 'b2tlast:' + dk;
      if (!(await kvGet(env, soon)) && !(await kvGet(env, 'b2tsoon:' + dk))) {
        out.push({ id: soon, title: `🍺 Last call! Put down the beer at ${two(sp.h)}:${two(sp.mi)}`, body: `About 30 minutes to go: that's 12 hours before your ${wd} ${two(rp.h)}:${two(rp.mi)} report for ${it.fno ? it.fno + ' ' : ''}${it.from}→${it.to}.`, url: '/#duty' });
        await kvSet(env, soon, nowMs);
      }
      continue;
    }
    const key = 'b2t:' + dk;
    if (await kvGet(env, key)) continue;
    out.push({ id: key, title: '🍺 You need to put down the beer now', body: `12 hours to report: ${wd} ${two(rp.h)}:${two(rp.mi)} for ${it.fno ? it.fno + ' ' : ''}${it.from}→${it.to}. No alcohol from here on (CARs 602.03).`, url: '/#duty' });
    await kvSet(env, key, nowMs);
  }
  const legs = sched
    .filter(it => it && it.from && it.to && !it.dh)
    .map(it => ({ it, t: flightTimes(it, prefs.tz) })).filter(x => x.t && x.t.dep > nowMs - 1800e3 && x.t.dep < nowMs + 24 * 3600e3)
    .sort((a, b) => a.t.dep - b.t.dep);
  if (!legs.length) { await saveAlerts(env, owner, out, nowMs); return { legs: 0, alerts: out.length }; }
  const ids = [...new Set(legs.flatMap(x => [x.it.from, x.it.to]))].slice(0, 40).join(',');
  const [tafs, metars] = await Promise.all([getJSON('taf', { ids }), getJSON('metar', { ids, hours: 2 })]);
  const TAF = {}; for (const t of tafs) TAF[t.icaoId] = t;
  const MET = {}; for (const m of metars) if (!MET[m.icaoId] || m.obsTime > MET[m.icaoId].obsTime) MET[m.icaoId] = m;
  const metCat = m => m ? ((m.fltCat === 'LIFR' ? 'IFR' : m.fltCat) || catOf(visNum(m.visib), ceilingOf(m.clouds, m.vertVis))) : null;

  // 1) morning brief (once a day, at the chosen local time)
  const lp = tzParts(nowMs, prefs.tz), localDay = `${lp.y}-${two(lp.mo)}-${two(lp.d)}`, mins = lp.h * 60 + lp.mi, mm = +prefs.morning.slice(0, 2) * 60 + +prefs.morning.slice(3);
  if (mins >= mm && mins < mm + 30 && !(await kvGet(env, 'morning:' + localDay))) {
    const lines = legs.slice(0, 8).map(({ it, t }) => {
      const dep = (t.dep - nowMs < 3600e3 ? metCat(MET[it.from]) : tafAt(TAF[it.from], t.dep)?.cat) || metCat(MET[it.from]) || '?';
      const arr = tafAt(TAF[it.to], t.arr)?.cat || '?';
      return `${it.fno || ''} ${it.from.replace(/^C(?=Y)/, '')} ${hhmmZ(t.dep)} ${dep} → ${it.to.replace(/^C(?=Y)/, '')} ${arr}`.trim();
    });
    out.push({ id: 'morning:' + localDay, title: `Today's flights · ${legs.length} leg${legs.length > 1 ? 's' : ''}`, body: lines.join('\n'), url: '/' });
    await kvSet(env, 'morning:' + localDay, nowMs);
  }

  // 1b) briefing reminder: about 2 h before report (report taken as 60 min before the day's first departure), once per local day
  if (prefs.brief !== false && legs.length) {
    const { it, t } = legs[0], rep = t.dep - 3600e3, dp = tzParts(t.dep, prefs.tz), day = `${dp.y}-${two(dp.mo)}-${two(dp.d)}`;
    if (nowMs >= rep - 2 * 3600e3 && nowMs < rep - 1.5 * 3600e3 && !(await kvGet(env, 'brief:' + day))) {
      const rp = tzParts(rep, prefs.tz), n = legs.filter(x => x.t.dep < t.dep + 16 * 3600e3).length;
      out.push({ id: 'brief:' + day, title: `Briefing ready · ${it.fno ? it.fno + ' ' : ''}${it.from}→${it.to}`, body: `About ${two(rp.h)}:${two(rp.mi)} report, ${n} leg${n > 1 ? 's' : ''}. Tap for weather, NOTAMs and route hazards.`, url: '/#brief' });
      await kvSet(env, 'brief:' + day, nowMs);
    }
  }
  // 2) IFR/LIFR watch for the next 12 hours
  if (prefs.ifr) for (const { it, t } of legs) {
    if (t.dep > nowMs + 12 * 3600e3) continue;
    for (const [side, apt, when] of [['dep', it.from, t.dep], ['arr', it.to, t.arr]]) {
      const w = tafAt(TAF[apt], when); if (!w || RANK[w.cat] < 2) continue;
      const key = `ifr:${it.id || it.date + it.fno + it.from + it.to}:${side}:${w.cat}`;
      if (await kvGet(env, key)) continue;
      out.push({ id: key, title: `${apt} ${w.cat} at ${side === 'dep' ? 'departure' : 'arrival'} ${hhmmZ(when)}`, body: `${it.fno || 'Flight'} ${it.from} → ${it.to}. TAF: ${descr(w)}.`, url: '/' });
      await kvSet(env, key, nowMs);
    }
  }

  await saveAlerts(env, owner, out, nowMs);
  return { legs: legs.length, alerts: out.length };
}
async function saveAlerts(env, owner, out, nowMs) {
  if (!out.length) return;
  await env.DB.batch(out.map(a => env.DB.prepare('INSERT OR IGNORE INTO p_alerts (owner, id, created, title, body, url) VALUES (?, ?, ?, ?, ?, ?)').bind(owner, a.id, nowMs, a.title, a.body, a.url)));
  if (env.VAPID_PRIVATE_JWK) await pushOwner(env, owner);
}
