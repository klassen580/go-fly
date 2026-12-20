// Go Fly service worker: weather alerts, plus an offline copy of the app.
// Pages are network-first (updates always load when online); the saved copy is used only when the network fails.
// API calls and live data are never cached here.
// SHELL is the cache name. Bump it when the cached file list (STATIC, LIB) or how files are cached changes; a version bump
// (tools/bump_version.py) alone doesn't need it, because pages and files are network-first and refresh themselves.
const SHELL = 'gofly-shell-v6';
const STATIC = ['/', '/index.html', '/hero.svg', '/hero-900.jpg', '/hero-1600.jpg', '/favicon.svg', '/icon-192.png', '/icon-512.png', '/apple-touch-icon.png', '/manifest.webmanifest', '/airports.json'];
const LIB = /^https:\/\/unpkg\.com\/leaflet@[\d.]+\/dist\//;
self.addEventListener('install', e => {
  e.waitUntil(caches.open(SHELL).then(c => Promise.all(STATIC.map(u => fetch(u, { credentials: 'same-origin', redirect: 'manual' })
    .then(r => { if (r.ok && r.type === 'basic') return c.put(u, r); }).catch(() => {})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => e.waitUntil((async () => {
  for (const k of await caches.keys()) if (k.startsWith('gofly-') && k !== SHELL) await caches.delete(k);
  await self.clients.claim();
})()));
self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin === self.location.origin) {
    if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/cdn-cgi/')) return;
    const isPage = req.mode === 'navigate';
    // only the app itself is the offline page; other pages (e.g. /family) are left to the network
    if (isPage ? !['/', '/index.html'].includes(url.pathname) : !STATIC.includes(url.pathname)) return;
    const key = isPage ? '/' : url.pathname;
    event.respondWith((async () => {
      try {
        const r = await fetch(req);
        // only keep real copies of our own files (not sign-in redirects or errors)
        if (r.ok && r.type === 'basic' && !r.redirected) { const c = await caches.open(SHELL); c.put(key, r.clone()); }
        return r;
      } catch (e) {
        const hit = await caches.match(key);
        if (hit) return hit;
        throw e;
      }
    })());
    return;
  }
  if (LIB.test(req.url)) {
    event.respondWith((async () => {
      const hit = await caches.match(req);
      if (hit) return hit;
      const r = await fetch(req);
      // only a real copy: Leaflet loads with crossorigin + integrity, so a good answer is a readable 200 (never an opaque or error response)
      if (r.ok && r.type !== 'opaque') { const c = await caches.open(SHELL); c.put(req, r.clone()); }
      return r;
    })());
  }
});

self.addEventListener('push', event => {
  event.waitUntil((async () => {
    let a = null;
    try {
      const r = await fetch('/api/alerts?limit=1', { credentials: 'same-origin', cache: 'no-store' });
      if (r.ok) a = ((await r.json()).alerts || [])[0] || null;
    } catch (e) { /* show a generic alert below */ }
    return self.registration.showNotification(a ? a.title : 'Go Fly', {
      body: a ? a.body : 'New weather alert. Open Go Fly for details.',
      tag: a ? a.id : 'gofly-alert',
      icon: '/icon-192.png',
      badge: '/icon-192.png',
      data: { url: (a && a.url) || '/' }
    });
  })());
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  // only ever open a page of this app, whatever the alert's url says
  let url = '/';
  try {
    const u = new URL((event.notification.data && event.notification.data.url) || '/', self.location.origin);
    if (u.origin === self.location.origin) url = u.href;
  } catch (e) { /* keep '/' */ }
  event.waitUntil((async () => {
    const wins = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const w of wins) { if ('focus' in w) { w.navigate(url).catch(() => {}); return w.focus(); } }
    return self.clients.openWindow(url);
  })());
});
