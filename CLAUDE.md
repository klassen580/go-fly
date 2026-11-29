# Go Fly: notes for Claude sessions

Personal aviation weather / traffic / logbook / schedule web app for one owner. Not for navigation.

## What deploys where
- **Cloudflare Pages** project `go-fly` (https://go-fly.pages.dev) deploys **every push to `main`** automatically, with no build command. Other branches get preview deployments. Pages serves the static files and `functions/` as Pages Functions.
  - `index.html`: the whole front end in one file (4 inline `<script>` blocks: weather/maps/traffic, logbook, schedule/duty/checks, sync). Leaflet comes from unpkg.
  - `functions/api/[[route]].js`: `/api/*` (sync, alerts, push, the `/api/wx` data relay, `/api/rvr`, `/api/cron`). D1 binding `DB` (database `gofly`).
  - `functions/_alerts.js`: alert checks called by `/api/cron`.
  - `sw.js`: service worker for push notifications only (no caching). `manifest.webmanifest`, icons.
- **Separate Workers**, deployed by hand (NOT by pushing): `workers/gofly-wx.js` (public weather proxy at gofly-wx.goflywx.workers.dev) and `workers/gofly-alerts.js` (15-minute cron that POSTs to `/api/cron`). Changing these files does nothing until someone redeploys them in Cloudflare.

## FLICA sync (Schedule tab)
- A web page can't read flica.net, so `flicaGrab()` in `index.html` is turned into a `javascript:` bookmark ("Send to Go Fly") that the owner taps on FLICA after logging in. It must stay self-contained (no outside references): it's stringified. It crawls only same-origin Schedules/Calendar links (deny-list `NO` blocks bidding, trades, requests, sign-out), collects export files (.vcs/.ics/zip/exe), and opens Go Fly with `#flicadata=` (gzip+base64url) or, for big payloads, `#flicarecv` + postMessage.
- Go Fly (`flicaInbound`/`flicaReceive`) only accepts data from `*.flica.net`, and nothing is saved until the owner taps Import. The Roster view (month calendar + trips) reads the `sched` store; no new stored fields.

## Flight Crew View
- FC View sync: the owner points FC View's calendar export at a Google/iCloud/Outlook calendar and pastes its private iCal link; `/api/calfeed` stores it in `kv` (host allowlist `CAL_ALLOW`) and returns the ICS; the Schedule replaces `src:'fcv'` items on each sync.
- FC View CSV export (`DATE,DH,TAIL,FCVTAIL,EQP,FLIGHT,DEP,ARR,DEPTIME,ARRTIME,BLOCK,CREW`): times are local per airport. `fcvParseCSV`/`fcvResolve` (script 1) convert via airport time zones (Open-Meteo `timezone=auto`, cached in `gfw_aptz`). Logbook → Import turns it into flights; Schedule → FC View card adds optional `crew` (array of "POS Name" strings, no employee numbers) and `tail` fields to matching `sched` items.

## Auth model
- Cloudflare Access protects the site; the API also verifies the Access JWT itself (`Cf-Access-Jwt-Assertion` header or `CF_Authorization` cookie): RS256 against the team JWKS, `iss`, `aud`, `exp`/`nbf`, then `email` must equal `OWNER_EMAIL`. Missing config means every request is refused (503).
- `/api/cron` is the one path without Access: it needs the `X-Cron-Key` header to match `CRON_KEY` (constant-time compare, header only).
- Non-GET API calls must send `Content-Type: application/json` and no foreign `Origin` (CSRF guard). The front end's `api()` helper does this.

## Env vars and secrets (names only, never commit values)
- Pages project: `ACCESS_TEAM`, `ACCESS_AUD`, `OWNER_EMAIL`, `CRON_KEY`, `VAPID_PUBLIC`, `VAPID_SUBJECT`, `VAPID_PRIVATE_JWK`; D1 binding `DB`.
- gofly-alerts Worker: `CRON_KEY` (same value as Pages), D1 binding `DB`.
- gofly-wx Worker: none.

## Data
- D1 tables used: `records (store, id, data, deleted, updated)`, `push_subs`, `alerts`, `kv`. Stores: `log`, `logbf`, `logmeta`, `sched`, `prefs`, `checks`. Don't change the schema or the stored JSON shapes without a migration plan; devices sync these as-is.
- The browser keeps everything in `localStorage` under `gfw_*` keys and syncs to D1.

## Rules
- Never push to `main` casually: it is production. Work on a branch; the owner merges.
- All D1 queries use bound parameters (`.bind()`); keep it that way.
- Anything from feeds (NOAA, NAV CANADA, FAA, ADS-B), files the user imports, or synced data must go through `esc()` before `innerHTML`, and through `jsq()` inside inline `onclick="..."`. Leaflet `bindTooltip`/`bindPopup` strings are HTML too.
- The relay/proxy allowlists (`WX_ALLOW` in the API, `ALLOW` in gofly-wx and its copy embedded in `index.html`) must stay host- and path-anchored and be checked on the normalised URL.
- No `package.json` at the repo root (Pages would install it). Tests live in `tests/` and run with plain Node.
- If the Pages output directory is the repo root, every committed file (README, CLAUDE.md, tests/) is served as a static file behind Access, so never commit secrets.

## Checks
- `node --test tests/*.test.mjs`: API auth unit tests (no deps).
- `node tests/smoke.mjs`: headless Chromium smoke test (needs Playwright; in CI it's installed outside the checkout). Both run in `.github/workflows/check.yml`.
