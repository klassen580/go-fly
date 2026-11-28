# Go Fly

Aviation weather, traffic, logbook and schedule in one web app.

Live at https://go-fly.pages.dev. Cloudflare Pages deploys every push to `main`.

## What's where
- `index.html`: the whole app (single file)
- `functions/api/[[route]].js`: sync + alerts API at `/api/*` (Pages Functions, D1 database `gofly`). Refuses every request unless signed in with Cloudflare Access as the owner.
- `sw.js`, `manifest.webmanifest`, `icon-*.png`: home-screen app + notifications
- `workers/gofly-wx.js`: weather proxy Worker (deployed separately at gofly-wx.goflywx.workers.dev)
- `functions/_alerts.js`: alert checks (morning brief, IFR/LIFR watch), run by `/api/cron`
- `workers/gofly-alerts.js`: tiny 15-minute scheduled Worker that calls `/api/cron` with a secret key

Not for flight planning or navigation.
