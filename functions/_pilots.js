// Per-pilot storage. Every table that holds a pilot's data has an `owner` column (the pilot's login email,
// lower case) and every query here filters on it. The site owner (OWNER_EMAIL) is always approved and is the
// only admin; other pilots are approved in the `pilots` table from the owner's Pilots card.
// Global, non-personal values (lastCron, cronStatus, ap:<ICAO> city cache, atisIdx, fam:<hash> -> owner) stay in `kv`.

export const SCHEMA = [
  'CREATE TABLE IF NOT EXISTS pilots (email TEXT PRIMARY KEY, name TEXT, added INTEGER NOT NULL)',
  'CREATE TABLE IF NOT EXISTS p_records (owner TEXT NOT NULL, store TEXT NOT NULL, id TEXT NOT NULL, data TEXT, deleted INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL, PRIMARY KEY (owner, store, id))',
  'CREATE INDEX IF NOT EXISTS p_records_upd ON p_records (owner, updated)',
  'CREATE TABLE IF NOT EXISTS p_push (endpoint TEXT PRIMARY KEY, owner TEXT NOT NULL, sub TEXT NOT NULL, device TEXT, created INTEGER NOT NULL)',
  'CREATE INDEX IF NOT EXISTS p_push_owner ON p_push (owner)',
  'CREATE TABLE IF NOT EXISTS p_alerts (owner TEXT NOT NULL, id TEXT NOT NULL, created INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, url TEXT, PRIMARY KEY (owner, id))',
  'CREATE INDEX IF NOT EXISTS p_alerts_created ON p_alerts (owner, created)',
  'CREATE TABLE IF NOT EXISTS p_kv (owner TEXT NOT NULL, k TEXT NOT NULL, v TEXT NOT NULL, PRIMARY KEY (owner, k))',
  'CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)'
];
const schemaReady = new WeakMap(); // per database binding, once per isolate
export function ensureSchema(env) {
  let p = schemaReady.get(env.DB);
  if (!p) { p = env.DB.batch(SCHEMA.map(s => env.DB.prepare(s))).catch(e => { schemaReady.delete(env.DB); throw e; }); schemaReady.set(env.DB, p); }
  return p;
}

export const ownerEmail = env => String(env.OWNER_EMAIL || '').trim().toLowerCase();
export const EMAIL_RE = /^[^\s@<>"',;]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/i;

/* approved pilots: the site owner plus the pilots table */
export async function pilotRole(env, email) {
  email = String(email || '').toLowerCase();
  if (!email) return null;
  if (email === ownerEmail(env)) return 'admin';
  if (!env.DB || typeof env.DB.prepare !== 'function') return null;
  try {
    await ensureSchema(env);
    const r = await env.DB.prepare('SELECT email FROM pilots WHERE email=?').bind(email).first();
    return r ? 'pilot' : null;
  } catch (e) { return null; }
}
export async function allPilots(env) {
  await ensureSchema(env);
  const { results } = await env.DB.prepare('SELECT email FROM pilots').all();
  const list = [ownerEmail(env), ...results.map(r => String(r.email).toLowerCase())].filter(Boolean);
  return [...new Set(list)];
}

/* per-pilot key/value */
export const pGet = async (env, owner, k) => (await env.DB.prepare('SELECT v FROM p_kv WHERE owner=? AND k=?').bind(owner, k).first())?.v ?? null;
export const pSet = (env, owner, k, v) => env.DB.prepare('INSERT INTO p_kv (owner, k, v) VALUES (?, ?, ?) ON CONFLICT(owner, k) DO UPDATE SET v=excluded.v').bind(owner, k, String(v)).run();
export const pDel = (env, owner, k) => env.DB.prepare('DELETE FROM p_kv WHERE owner=? AND k=?').bind(owner, k).run();
/* pilots' third-party API keys (FlightAware, ATIS relay) are encrypted in the database: AES-256-GCM, with a key derived (HKDF)
   from a Pages secret that never leaves Cloudflare, and bound to the pilot and the field so a row can't be copied to another.
   Stored as enc:v1:<iv>:<ciphertext> (base64url). A value saved before this (plain text) is still read, and re-saved encrypted.
   If the secret changes, old values can't be read: the pilot enters the key again. With no secret at all (tests) it stays plain. */
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = t => Uint8Array.from(atob(t.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const te = new TextEncoder();
async function boxKey(env) {
  const m = env.KEYS_SECRET || env.VAPID_PRIVATE_JWK || env.CRON_KEY; if (!m) return null;
  const base = await crypto.subtle.importKey('raw', te.encode(String(m)), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: te.encode('gofly-pilot-keys'), info: te.encode('v1') }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
export async function sSet(env, owner, k, v) {
  const key = await boxKey(env); if (!key) return pSet(env, owner, k, v);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(owner + '\n' + k) }, key, te.encode(String(v)));
  return pSet(env, owner, k, `enc:v1:${b64u(iv)}:${b64u(ct)}`);
}
export async function sGet(env, owner, k) {
  const raw = await pGet(env, owner, k); if (raw == null || raw === '') return null;
  const m = /^enc:v1:([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)$/.exec(raw);
  const key = await boxKey(env);
  if (!m) { if (key) { try { await sSet(env, owner, k, raw); } catch (e) { } } return raw; }
  if (!key) return null;
  try { return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(m[1]), additionalData: te.encode(owner + '\n' + k) }, key, unb64u(m[2]))); }
  catch (e) { return null; }
}
/* global key/value (nothing personal) */
export const gGet = async (env, k) => (await env.DB.prepare('SELECT v FROM kv WHERE k=?').bind(k).first())?.v ?? null;
export const gSet = (env, k, v) => env.DB.prepare('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(k, String(v)).run();
export const gDel = (env, k) => env.DB.prepare('DELETE FROM kv WHERE k=?').bind(k).run();

/* a pilot's active (not deleted) records of one store */
export async function storeData(env, owner, store) {
  const { results } = await env.DB.prepare('SELECT data FROM p_records WHERE owner=? AND store=? AND deleted=0').bind(owner, store).all();
  return results.map(r => { try { return JSON.parse(r.data); } catch (e) { return null; } }).filter(Boolean);
}
