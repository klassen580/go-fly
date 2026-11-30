# Go Fly: notes for Claude sessions

Personal aviation weather / traffic / logbook / schedule web app for one owner. Not for navigation.

## What deploys where
- **Cloudflare Pages** project `go-fly` (https://go-fly.pages.dev) deploys **every push to `main`** automatically, with no build command. Other branches get preview deployments. Pages serves the static files and `functions/` as Pages Functions.
  - `index.html`: the whole front end in one file (4 inline `<script>` blocks: weather/maps/traffic, logbook, schedule/duty/checks, sync). Leaflet comes from unpkg.
  - `functions/api/[[route]].js`: `/api/*` (sync, alerts, push, the `/api/wx` data relay, `/api/rvr`, `/api/cron`). D1 binding `DB` (database `gofly`).
  - `functions/_alerts.js`: alert checks called by `/api/cron`.
  - `family.html` (served at `/family`) + `functions/_family.js`: the family page (see Auth model).
  - `sw.js`: service worker for push notifications plus an offline copy of the app shell (network-first for pages and static files, cache-first for Leaflet from unpkg; never caches `/api/` or `/cdn-cgi/`, and never caches redirected responses such as the Access login; only `/` and `/index.html` are kept as the offline page). Bump `SHELL` when the cached file list changes. `manifest.webmanifest`, icons.
- **Separate Workers**, deployed by hand (NOT by pushing): `workers/gofly-wx.js` (public weather proxy at gofly-wx.goflywx.workers.dev) and `workers/gofly-alerts.js` (15-minute cron that POSTs to `/api/cron`). Changing these files does nothing until someone redeploys them in Cloudflare.

## FLICA sync (Schedule tab)
- A web page can't read flica.net, so `flicaGrab()` in `index.html` is turned into a `javascript:` bookmark ("Send to Go Fly") that the owner taps on FLICA after logging in. It must stay self-contained (no outside references): it's stringified. It crawls only same-origin Schedules/Calendar links (deny-list `NO` blocks bidding, trades, requests, sign-out), collects export files (.vcs/.ics/zip/exe), and opens Go Fly with `#flicadata=` (gzip+base64url) or, for big payloads, `#flicarecv` + postMessage.
- Go Fly (`flicaInbound`/`flicaReceive`) only accepts data from `*.flica.net`, and nothing is saved until the owner taps Import. The Roster view (month calendar + trips) reads the `sched` store; no new stored fields.

## Flight Crew View
- FLICA is the only schedule source (FC View calendar sync was removed). FC View's CSV export (`DATE,DH,TAIL,FCVTAIL,EQP,FLIGHT,DEP,ARR,DEPTIME,ARRTIME,BLOCK,CREW`, times local per airport) is accepted only by Logbook → Import: `fcvParseCSV`/`fcvResolve` (script 1) convert to UTC via airport time zones (Open-Meteo `timezone=auto`, cached in `gfw_aptz`). Employee numbers are dropped.

## Auth model
- Cloudflare Access protects the site; the API also verifies the Access JWT itself (`Cf-Access-Jwt-Assertion` header or `CF_Authorization` cookie): RS256 against the team JWKS, `iss`, `aud`, `exp`/`nbf`, then `email` must equal `OWNER_EMAIL`. Missing config means every request is refused (503).
- Family page: `/family` and `/api/family` are bypassed in Access (Access app "Go Fly family page"). `/api/family` is GET-only and needs the `X-Family-Key` header (never a query string); only its SHA-256 is stored (kv `familyKeyHash`). It returns cities, times, deadhead flag, status and the live ADS-B position while airborne: never crew, hotels, flight numbers, notes or logbook data. The owner makes, resets or turns off the key at `/api/owner/family` (Access + JWT as usual; keep owner routes out from under `/api/family`).
- `/api/cron` is the other path without Access: it needs the `X-Cron-Key` header to match `CRON_KEY` (constant-time compare, header only).
- Non-GET API calls must send `Content-Type: application/json` and no foreign `Origin` (CSRF guard). The front end's `api()` helper does this.

## Env vars and secrets (names only, never commit values)
- Pages project: `ACCESS_TEAM`, `ACCESS_AUD`, `OWNER_EMAIL`, `CRON_KEY`, `VAPID_PUBLIC`, `VAPID_SUBJECT`, `VAPID_PRIVATE_JWK`; D1 binding `DB`.
- gofly-alerts Worker: `CRON_KEY` (same value as Pages), D1 binding `DB`.
- gofly-wx Worker: none.

## Data
- D1 tables used: `records (store, id, data, deleted, updated)`, `push_subs`, `alerts`, `kv`. Stores: `log`, `logbf`, `logmeta`, `sched`, `prefs`, `checks`. kv keys include `alertPrefs`, `atisKey`, `familyKeyHash`, `ap:<ICAO>` (city/position cache for the family page). Don't change the schema or the stored JSON shapes without a migration plan; devices sync these as-is.
- The browser keeps everything in `localStorage` under `gfw_*` keys and syncs to D1.

## Rules
- Never push to `main` casually: it is production. Work on a branch; the owner merges.
- All D1 queries use bound parameters (`.bind()`); keep it that way.
- Anything from feeds (NOAA, NAV CANADA, FAA, ADS-B), files the user imports, or synced data must go through `esc()` before `innerHTML`, and through `jsq()` inside inline `onclick="..."`. Leaflet `bindTooltip`/`bindPopup` strings are HTML too.
- The relay/proxy allowlists (`WX_ALLOW` in the API, `ALLOW` in gofly-wx and its copy embedded in `index.html`) must stay host- and path-anchored and be checked on the normalised URL.
- No `package.json` at the repo root (Pages would install it). Tests live in `tests/` and run with plain Node.
- If the Pages output directory is the repo root, every committed file (README, CLAUDE.md, tests/) is served as a static file behind Access, so never commit secrets.

## Checks
- `node --test tests/*.test.mjs`: API auth and family-page unit tests (no deps).
- `node tests/smoke.mjs`: headless Chromium smoke test (needs Playwright; in CI it's installed outside the checkout). Both run in `.github/workflows/check.yml`.
