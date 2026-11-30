// Service worker caching rules, run against sw.js itself in a sandbox with fake caches and network.
// Run: node --test tests/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const SRC = readFileSync(new URL('../sw.js', import.meta.url), 'utf8');
const LEAF = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.js';

function load(net) {
  const store = new Map(), handlers = {};
  const cache = { put: async (k, r) => { store.set(typeof k === 'string' ? k : k.url, r); }, keys: async () => [...store.keys()] };
  const self = {
    location: { origin: 'https://go-fly.pages.dev' }, clients: { claim: async () => {} }, skipWaiting: () => {}, registration: {},
    addEventListener: (t, f) => { handlers[t] = f; }
  };
  const caches = { open: async () => cache, keys: async () => ['gofly-shell-v5'], delete: async () => true, match: async k => store.get(typeof k === 'string' ? k : k.url) || store.get(new URL(k.url || k).pathname) };
  vm.runInNewContext(SRC, { self, caches, fetch: net, URL, Response, Request, Promise, console });
  const fetchEvent = async (url, mode = 'no-cors') => {
    let p = null;
    handlers.fetch({ request: { url, method: 'GET', mode }, respondWith: x => { p = x; } });
    return p ? { handled: true, res: await p.catch(e => e) } : { handled: false };
  };
  return { store, fetchEvent };
}
const resp = (status, type) => { const r = new Response(status === 204 ? null : 'x', { status }); Object.defineProperty(r, 'type', { value: type }); Object.defineProperty(r, 'redirected', { value: false }); return r; };

test('sw: Leaflet is cached only from a real 200, never an opaque or error answer', async () => {
  for (const [r, cached] of [[resp(200, 'cors'), true], [resp(200, 'opaque'), false], [resp(500, 'cors'), false], [resp(404, 'cors'), false]]) {
    const w = load(async () => r);
    const e = await w.fetchEvent(LEAF, 'cors');
    assert.equal(e.handled, true);
    assert.equal(w.store.has(LEAF), cached, `${r.status} ${r.type}`);
  }
});

test('sw: /api, /cdn-cgi and other pages are never cached or intercepted', async () => {
  const w = load(async () => resp(200, 'basic'));
  for (const u of ['https://go-fly.pages.dev/api/sync?since=0', 'https://go-fly.pages.dev/cdn-cgi/access/logout', 'https://go-fly.pages.dev/family', 'https://go-fly.pages.dev/version.json'])
    assert.equal((await w.fetchEvent(u, u.endsWith('family') ? 'navigate' : 'cors')).handled, false, u);
  assert.equal(w.store.size, 0);
});

test('sw: the app page is network-first and served from the cache only when offline', async () => {
  let online = true;
  const w = load(async () => { if (!online) throw new TypeError('offline'); return resp(200, 'basic'); });
  await w.fetchEvent('https://go-fly.pages.dev/', 'navigate');
  assert.equal(w.store.has('/'), true);
  online = false;
  const e = await w.fetchEvent('https://go-fly.pages.dev/', 'navigate');
  assert.equal(e.res.status, 200);
});
