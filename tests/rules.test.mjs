// The app (index.html) and the server (functions/) each carry a copy of two rules: the flight category and the kind of
// schedule day. This test runs both copies on the same inputs, so a change to one that isn't made to the other fails here.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { catOf as srvCat } from '../functions/_alerts.js';
import { dayKind, isBlankDay } from '../functions/_family.js';

const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
/* pull one top-level function out of index.html by brace matching */
function grab(name) {
  const i = html.indexOf('function ' + name + '(');
  assert.ok(i >= 0, name + ' not found in index.html');
  let d = 0, j = html.indexOf('{', i);
  for (let k = j; k < html.length; k++) { if (html[k] === '{') d++; else if (html[k] === '}' && --d === 0) return new Function(html.slice(i, k + 1) + '\nreturn ' + name)(); }
  throw new Error('unbalanced ' + name);
}
const appCat = grab('catOf'), evKind = grab('evKind');

test('flight category: app and server agree (VFR / MVFR / IFR, no LIFR)', () => {
  const vis = [null, 0, 0.125, 0.5, 0.99, 1, 2.75, 3, 4, 5, 5.01, 6, 10, 99];
  const ceil = [null, 0, 100, 499, 500, 999, 1000, 1500, 2999, 3000, 3001, 5000, 25000];
  for (const v of vis) for (const c of ceil) {
    const a = appCat(v, c), s = srvCat(v, c);
    assert.equal(a, s, `vis ${v} ceil ${c}: app ${a}, server ${s}`);
    assert.ok(['VFR', 'MVFR', 'IFR'].includes(a), `vis ${v} ceil ${c}: ${a}`);
  }
});

test('schedule day kind: the Roster and the family page agree', () => {
  const titles = ['OFF', 'DO', 'RDO', 'DAY OFF', 'SOF', 'OC1', 'OC3', 'OC4', 'ING', 'INGS2', 'T7A', 'T7D', 'T7E', 'TRAINING', 'SIM', 'GS', 'PPC', 'RSV', 'R3', 'HOT',
    'SBY', 'VAC', 'LOA', 'SICK', 'HOL', 'MEETING', 'C301Y', 'XYZ', '', 'H', 'h', 'HX2', 'Sim session 737'];
  for (const t of titles) for (const extra of [{}, { kind: 'SIM' }, { notes: 'office day SOF' }, { label: 'RSV' }]) {
    const x = { title: t, ...extra };
    if (isBlankDay(x)) continue;                         // the family page leaves H… days blank (on purpose)
    if (/^H$/i.test(String(x.title || x.kind || '').trim())) continue;   // the Roster counts a plain H as a day off (on purpose)
    assert.equal(evKind(x), dayKind(x), `${JSON.stringify(x)}: Roster ${evKind(x)}, family ${dayKind(x)}`);
  }
  // and the two deliberate differences stay deliberate
  assert.equal(evKind({ title: 'H' }), 'off'); assert.equal(isBlankDay({ title: 'H' }), true); assert.equal(isBlankDay({ title: 'HOL' }), true);
});
