// gofly-alerts: tiny scheduled Worker (every 15 min). It only wakes the app's /api/cron,
// where the real alert logic lives (functions/_alerts.js, deployed from GitHub with the app),
// and records the result in the D1 kv table as 'cronStatus' for troubleshooting.
// Bindings: CRON_KEY (secret, same value as the Pages project's CRON_KEY), DB (D1 "gofly").
export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      let status;
      try {
        const r = await fetch('https://go-fly.pages.dev/api/cron', { method: 'POST', headers: { 'X-Cron-Key': env.CRON_KEY }, redirect: 'manual' });
        status = r.status + ' ' + (await r.text()).slice(0, 200);
      } catch (e) { status = 'error ' + String(e).slice(0, 200); }
      await env.DB.prepare("INSERT INTO kv (k, v) VALUES ('cronStatus', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(new Date().toISOString() + ' ' + status).run();
    })());
  },
  async fetch() { return new Response('gofly-alerts runs on a schedule.'); }
};
