# Go Fly: notes for Claude sessions

Personal aviation weather / traffic / logbook / schedule web app. One admin (the owner) plus pilots the admin approves; each pilot's data is private to them. Not for navigation.

## What deploys where
- **Cloudflare Pages** project `go-fly` (https://go-fly.pages.dev) deploys **every push to `main`** automatically, with no build command. Other branches get preview deployments. Pages serves the static files and `functions/` as Pages Functions.
  - `index.html`: the whole front end in one file (4 inline `<script>` blocks: weather/maps/traffic, logbook, schedule/duty/checks, sync). Leaflet comes from unpkg.
  - `functions/api/[[route]].js`: `/api/*` (sync, alerts, push, the `/api/wx` data relay, `/api/rvr`, `/api/cron`). D1 binding `DB` (database `gofly`).
  - `functions/_pilots.js`: per-pilot storage helpers, schema (`CREATE TABLE IF NOT EXISTS`), approval check.
  - `functions/_alerts.js`: alert checks called by `/api/cron`, run once per approved pilot.
  - `family.html` (served at `/family`) + `functions/_family.js`: the family page (see Auth model).
  - `sw.js`: service worker for push notifications plus an offline copy of the app shell (network-first for pages and static files, cache-first for Leaflet from unpkg; never caches `/api/` or `/cdn-cgi/`, and never caches redirected responses such as the Access login; only `/` and `/index.html` are kept as the offline page). Bump `SHELL` when the cached file list changes. `manifest.webmanifest`, icons.
  - Version tag: `APP_VER` in `index.html` (script 0) and `version.json` (`{"v":"x.y"}`, never cached by `sw.js`) must match. The app polls `/version.json` (on load, every 15 min, on return to the tab) and the top-bar tag flashes "Update ↻" when they differ; tapping it updates the service worker and reloads. Run `python3 tools/bump_version.py` (or `... 2.5` to set one) on the branch before each merge to `main`.
- **Separate Workers**, deployed by hand (NOT by pushing): `workers/gofly-wx.js` (public weather proxy at gofly-wx.goflywx.workers.dev) and `workers/gofly-alerts.js` (15-minute cron that POSTs to `/api/cron`). Changing these files does nothing until someone redeploys them in Cloudflare.

## FLICA sync (Schedule tab)
- A web page can't read flica.net, so `flicaGrab()` in `index.html` is turned into a `javascript:` bookmark ("Send to Go Fly") that the owner taps on FLICA after logging in. It must stay self-contained (no outside references): it's stringified. It crawls only same-origin Schedules/Calendar links (deny-list `NO` blocks bidding, trades, requests, sign-out), first runs `directExport` (a few requests): for last month to next+1 it GETs `/full/export_schedule.cgi?ICSFormat=T&Schedule=MMYY`, which answers with a "Select the activities" checkbox form posting to `export_schedule.cgi?formpost…`; it ticks every activity (as FLICA's Select All does) and sends only that export form, which returns the .ICS. The crawl below runs only when that finds nothing, and both stop if FLICA serves its reCAPTCHA ("I'm not a robot", `ROBOT`): never try to get past it, the pilot ticks it on FLICA. The crawl also collects export files (.vcs/.ics/zip/exe), uses the export page's "Choose Format" list (`exportForms`, picks vCalendar v2.0 .ICS, else v1.0 .VCS). On FLICA each option's value is the download URL (`/full/export_schedule.cgi?ICSFormat=T&Schedule=`), fetched with GET. FLICA exports the month last opened, so `exportAfter` asks for the .ICS again straight after each month page. The `scheduledetail.cgi?BlockDate=MMYY` link only returns a "Schedule update in progress" page whose script goes on to `scheduledetail.cgi?GO=1&token=…&BlockDate=…`; that GO=1 page (fetched by visit) is the real schedule. Its Export button opens `export_schedule.cgi?Schedule=MMYY`, so `exportAfter` opens that, then asks for the .ICS with `Schedule=MMYY` set (an empty `Schedule=` answers "No data available for this time period") (one file per month; before any month it answers "no schedule to export"); posting the form is only a fallback for option values that aren't URLs, and the action must be an export URL, and opens Go Fly with `#flicadata=` (gzip+base64url) or, for big payloads, `#flicarecv` + postMessage. The bookmark itself is short (`flicaBookmark()`: `javascript:void(import(atob(/…/.source).concat(Date.now())).catch(alert))`; the base64 is `/flica-grab#`, and the time makes a new fragment per tap because Chrome keeps an imported module for the life of the page, no quotes, commas, spaces, braces or `=`, because Android Chrome percent-encodes or cuts long bookmark URLs). It imports `/flica-grab`, a Pages Function (`functions/flica-grab.js`) that serves the code between the `/*<flicagrab>*/` markers in `index.html` as `flicaGrab(origin, APP_VER)` (the version shows in the FLICA box); `/flica-grab` is in the Access bypass app "Go Fly public files" (code only, no data). `flicaBookmarkFull()` is the old self-contained long version (computers). flicaGrab runs as a module, so it must stay strict-mode safe.
- Go Fly (`flicaInbound`/`flicaReceive`) only accepts data from `*.flica.net`, and nothing is saved until the owner taps Import. The Roster view (month calendar + trips) reads the `sched` store; no new stored fields.

## Flight Crew View
- FLICA is the only schedule source (FC View calendar sync was removed). FC View's CSV export (`DATE,DH,TAIL,FCVTAIL,EQP,FLIGHT,DEP,ARR,DEPTIME,ARRTIME,BLOCK,CREW`, times local per airport) is accepted only by Logbook → Import: `fcvParseCSV`/`fcvResolve` (script 1) convert to UTC via airport time zones (Open-Meteo `timezone=auto`, cached in `gfw_aptz`). Employee numbers are dropped.

## Auth model
- Cloudflare Access login (email one-time code) lets anyone sign in to load the app shell (code only, no data). The API verifies the Access JWT itself (`Cf-Access-Jwt-Assertion` header or `CF_Authorization` cookie): RS256 against the team JWKS, `iss`, `aud`, `exp`/`nbf`, then the `email` must be `OWNER_EMAIL` (the admin) or in the `pilots` table, else 403 `notApproved`. Missing config means every request is refused (503).
- Every per-pilot row has an `owner` column (login email, lower case) and every query filters on it. The admin is the only one who can call `/api/pilots` (list / add / remove, `purge` deletes the pilot's data). The admin's site-wide `ATIS_RELAY_KEY` is used for the admin only; other pilots set their own. `tests/pilots.test.mjs` proves isolation; extend it with any new per-pilot data.
- Family page: `/family` and `/api/family` are bypassed in Access (Access app "Go Fly family page"). `/api/family` is GET-only and needs the `X-Family-Key` header (never a query string); only its SHA-256 is stored (p_kv `familyKeyHash` per pilot, kv `fam:<hash>` -> pilot email). The key stops working when reset or when the pilot is removed. It returns cities, times, deadhead flag, status and the live ADS-B position while airborne: never crew, hotels, flight numbers, notes or logbook data. The owner makes, resets or turns off the key at `/api/owner/family` (Access + JWT as usual; keep owner routes out from under `/api/family`).
- `/api/cron` is the other path without Access: it needs the `X-Cron-Key` header to match `CRON_KEY` (constant-time compare, header only).
- Non-GET API calls must send `Content-Type: application/json` and no foreign `Origin` (CSRF guard). The front end's `api()` helper does this.

## Env vars and secrets (names only, never commit values)
- Pages project: `ACCESS_TEAM`, `ACCESS_AUD`, `OWNER_EMAIL`, `CRON_KEY`, `VAPID_PUBLIC`, `VAPID_SUBJECT`, `VAPID_PRIVATE_JWK`; D1 binding `DB`.
- gofly-alerts Worker: `CRON_KEY` (same value as Pages), D1 binding `DB`.
- gofly-wx Worker: none.

## Data
- D1 tables used: `pilots (email, name, added)`, `p_records (owner, store, id, data, deleted, updated)`, `p_push (endpoint, owner, ...)`, `p_alerts (owner, id, ...)`, `p_kv (owner, k, v)` (alertPrefs, atisKey, familyKeyHash, alert de-dupe keys), and global `kv` (lastCron, cronStatus, atisIdx, `ap:<ICAO>` city cache, `fam:<hash>`). Stores: `log`, `logbf`, `logmeta`, `sched`, `prefs`, `checks`, `crew` (crew ratings: `p:<name key>` {name, rating awesome|meh|wiener, note} and per-duty picks `d:<dutyKey>` {names}; private, never in the family page, briefing Share or Listen). The pre-multi-pilot tables `records`, `push_subs`, `alerts` are the migration backup; nothing reads them. Don't change the schema or the stored JSON shapes without a migration plan; devices sync these as-is.
- The browser keeps everything in `localStorage` under `gfw_*` keys and syncs to D1.

## Rules
- Never push to `main` casually: it is production. Work on a branch; the owner merges.
- All D1 queries use bound parameters (`.bind()`); keep it that way.
- Anything from feeds (NOAA, NAV CANADA, FAA, ADS-B), files the user imports, or synced data must go through `esc()` before `innerHTML`, and through `jsq()` inside inline `onclick="..."`. Leaflet `bindTooltip`/`bindPopup` strings are HTML too.
- The relay/proxy allowlists (`WX_ALLOW` in the API, `ALLOW` in gofly-wx and its copy embedded in `index.html`) must stay host- and path-anchored and be checked on the normalised URL.
- No `package.json` at the repo root (Pages would install it). Tests live in `tests/` and run with plain Node.
- If the Pages output directory is the repo root, every committed file (README, CLAUDE.md, tests/) is served as a static file behind Access, so never commit secrets.

## Checks
- `node --test tests/*.test.mjs`: API auth, family-page and multi-pilot isolation tests (no deps; `tests/d1.mjs` runs D1 on Node's built-in SQLite).
- `node tests/smoke.mjs`: headless Chromium smoke test (needs Playwright; in CI it's installed outside the checkout). Both run in `.github/workflows/check.yml`.
