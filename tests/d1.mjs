// Minimal Cloudflare D1 stand-in on Node's built-in SQLite, for tests (no dependencies).
// prepare(sql).bind(...).first() / .all() / .run(), and batch([...]) in one transaction, like D1.
import { DatabaseSync } from 'node:sqlite';

export function makeD1(setupSql = []) {
  const db = new DatabaseSync(':memory:');
  for (const s of setupSql) db.exec(s);
  const norm = v => (v === undefined ? null : typeof v === 'boolean' ? (v ? 1 : 0) : v);
  const stmt = (sql, args = []) => ({
    sql, args,
    bind: (...a) => stmt(sql, a.map(norm)),
    first: async () => db.prepare(sql).get(...args) ?? null,
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    run: async () => { const r = db.prepare(sql).run(...args); return { meta: { changes: Number(r.changes) } }; },
    _exec: () => (/^\s*(select|with)\b/i.test(sql) ? { results: db.prepare(sql).all(...args) } : (db.prepare(sql).run(...args), {}))
  });
  return {
    raw: db,
    prepare: sql => stmt(sql),
    batch: async list => {
      db.exec('BEGIN');
      try { const out = list.map(s => s._exec()); db.exec('COMMIT'); return out; } catch (e) { db.exec('ROLLBACK'); throw e; }
    }
  };
}
