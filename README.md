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

## Checks
Every push and pull request runs `.github/workflows/check.yml`:
- **API auth unit tests**: `node --test tests/*.test.mjs` (Node 22+, no dependencies). Covers the Cloudflare Access JWT check (forged, expired, wrong audience/issuer/email, missing config), the cross-site write guard, the weather relay allowlist and the `/api/cron` key.
- **Browser smoke test**: `node tests/smoke.mjs` serves the repo locally, opens `index.html` in headless Chromium with all third-party requests blocked, clicks through every tab and fails on JavaScript errors. Failed network requests are expected there (no sign-in, no feeds) and are ignored; everything else counts. Needs Playwright with Chromium (`npm install --prefix /tmp/pw playwright` then `NODE_PATH=/tmp/pw/node_modules node tests/smoke.mjs`, and `/tmp/pw/node_modules/.bin/playwright install chromium` once).

The weather Worker is deployed by hand, so `.github/workflows/worker-live.yml` checks it separately: on Sundays and whenever `workers/gofly-wx.js` changes on `main`, `node tests/worker-live.mjs` calls the live Worker and fails if it allows or refuses different URLs than the code on `main`. A failure means the Worker needs redeploying.

- **Browser regression tests**: `node tests/browser.mjs` (same Playwright setup) runs the app on a fake https origin with a mocked API and FLICA, and checks escaping of feed data, the shared-device account prompt, the FLICA bookmark hand-off and its troubleshooting file, logbook import corrections and a few display details. CI also fetches Leaflet from npm so the pages' integrity hashes are checked (`LEAFLET_DIR`), and `node tests/check-sri.mjs` compares them with what unpkg serves.

There is deliberately no `package.json` in the repo, so Cloudflare Pages has nothing to install or build.
