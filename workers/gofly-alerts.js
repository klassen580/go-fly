// gofly-alerts: tiny scheduled Worker (every 15 min). It only wakes the app's /api/cron,
// where the real alert logic lives (functions/_alerts.js, deployed from GitHub with the app).
// Bindings: CRON_KEY (secret, same value as the Pages project's CRON_KEY).
export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(fetch('https://go-fly.pages.dev/api/cron', { method: 'POST', headers: { 'X-Cron-Key': env.CRON_KEY } }));
  },
  async fetch() { return new Response('gofly-alerts runs on a schedule.'); }
};
