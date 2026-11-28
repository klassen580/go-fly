# Go Fly

Aviation weather, traffic, logbook and schedule in one web app.

Live at https://go-fly.pages.dev (deployed by Cloudflare Pages on every push to `main`).

- `index.html`: the whole app (single file)
- Weather data goes through the `gofly-wx` Cloudflare Worker proxy

Not for flight planning or navigation. Logbook, schedule and settings are stored only on each device.
