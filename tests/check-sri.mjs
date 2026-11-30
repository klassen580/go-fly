// Checks the integrity="sha256-…" hashes on the Leaflet tags in index.html and family.html against the files unpkg serves
// (needs internet; runs in CI). A wrong hash would stop the maps from loading.
// Run: node tests/check-sri.mjs
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const tags = [];
for (const f of ['index.html', 'family.html']) {
  const html = readFileSync(new URL('../' + f, import.meta.url), 'utf8');
  for (const m of html.matchAll(/<(?:script|link)\b[^>]*\b(?:src|href)="(https:\/\/unpkg\.com\/[^"]+)"[^>]*>/g)) {
    const integ = (m[0].match(/\bintegrity="([^"]+)"/) || [])[1], co = /\bcrossorigin="anonymous"/.test(m[0]);
    tags.push({ f, url: m[1], integ, co });
  }
}
let bad = 0;
for (const t of tags) {
  if (!t.integ || !t.co) { console.error(`${t.f}: ${t.url} has no integrity + crossorigin`); bad++; continue; }
  const r = await fetch(t.url);
  const got = 'sha256-' + createHash('sha256').update(Buffer.from(await r.arrayBuffer())).digest('base64');
  if (!r.ok || got !== t.integ) { console.error(`${t.f}: ${t.url} served ${r.status} ${got}, page expects ${t.integ}`); bad++; }
  else console.log(`ok ${t.f} ${t.url}`);
}
if (!tags.length) { console.error('no unpkg tags found'); bad++; }
process.exit(bad ? 1 : 0);
