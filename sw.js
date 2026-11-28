// Go Fly service worker: shows weather alerts. No offline caching, so app updates always load fresh.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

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
