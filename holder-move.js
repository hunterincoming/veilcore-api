// Changing keys: a holder hands everything over to a new holder key and a new vault key.
//
// Why (Argentina red team, B1, 3 Dec 2026): a holder key is a bearer credential and a vault key
// opens every sealed row, and neither could ever be replaced. A coordinator who left an
// association kept both, in a backup file, on a recovery sheet or in a synced passkey, and could
// read or delete the association's records for good.
//
// How it works. The holder's browser makes a new holder key and a new vault key, opens every
// sealed row with the old vault key and seals it again with the new one. The new boxes are
// staged here first (PUT /api/holder/move), in as many requests as it takes, under the old key:
// nothing a holder holds changes while they are staged, so a phone that loses signal halfway
// loses nothing and sends the rest when it is back. Then one request (POST /api/holder/move),
// still under the old key, swaps in every staged box and moves every row from the old key to the
// new one, in one transaction: before it, everything is under the old key; after it, everything
// is under the new one; there is no moment in between. From then on the old key is refused
// everywhere (410, code "key-changed"), and the old vault key opens nothing this registry holds.
//
// Proof of control of the old key is the old key itself: it is the credential every other write
// takes (x-holder-key), and the registry stores only its digest (holder-key.js). The new key is
// sent once, in the body, so its digest and its party id can be made here; it must hold nothing
// yet and must never have been retired.
//
// Safe to repeat. Staging a row again replaces its staged box. Sending the move again after it
// went through (its answer lost on the way back) answers that it is done, if it names the same
// new key. A row changed after it was staged (its stored box is not the one it was staged
// against) is not swapped: the move is refused with how many rows wait, and the browser stages
// them again.
//
// What this can't undo: anything someone copied while they had the old keys (the sealed rows,
// the backup file, the record keys inside it). Old copies of the sealed rows in this registry's
// own backups stay sealed with the old vault key until those backups expire.
//
// SPDX-License-Identifier: Apache-2.0

const { storedHolderKey, HOLDER_KEY_COLUMNS } = require('./holder-key.js');
const { sealedProblem, boxOf } = require('./sealed.js');

const HEX64 = /^[0-9a-fA-F]{64}$/;
/** Rows one staging request may carry. A large set is sent in several. */
const STAGE_MAX_ROWS = 500;
/** Staged rows nobody moved are dropped after this long. */
const STAGE_TTL_MS = 7 * 86_400_000;
const KINDS = ['records', 'licenses'];

/**
 * Every column that names a holder by the stored form of their key. HOLDER_KEY_COLUMNS (the
 * columns that once held keys in plain text) and three that only ever held digests: licence
 * notices, and the per-record timestamp queue and its daily count (lineage/record-stamps.mjs).
 */
const MOVE_COLUMNS = [
  ...HOLDER_KEY_COLUMNS,
  ['license_notices', 'holder_key'],
  ['record_timestamps', 'holder'],
  ['record_timestamp_usage', 'holder'],
];

const KEY_CHANGED = {
  error: 'this key was changed: its records were handed over to a new key, and this one no longer opens anything here',
  code: 'key-changed',
};

const createHolderMove = (db) => {
  db.exec(`
    CREATE TABLE IF NOT EXISTS holder_moves (
      from_key  TEXT PRIMARY KEY,
      to_key    TEXT NOT NULL,
      moved_at  INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS holder_moves_to ON holder_moves(to_key);
    CREATE TABLE IF NOT EXISTS holder_move_rows (
      from_key   TEXT NOT NULL,
      to_key     TEXT NOT NULL,
      kind       TEXT NOT NULL,
      id         TEXT NOT NULL,
      was_iv     TEXT NOT NULL,
      sealed     TEXT NOT NULL,
      staged_at  INTEGER NOT NULL,
      PRIMARY KEY (from_key, kind, id)
    );
  `);
  const hasColumn = (t, c) => !!db.prepare(`SELECT 1 FROM pragma_table_info('${t}') WHERE name = ?`).get(c);
  /** The move columns of tables that exist now (modules made later are looked up again on a move). */
  const presentColumns = () => {
    const now = new Set(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((t) => t.name));
    return MOVE_COLUMNS.filter(([t, c]) => now.has(t) && hasColumn(t, c));
  };

  const movedTo = db.prepare('SELECT to_key FROM holder_moves WHERE from_key = ?');
  const wasRetired = (stored) => !!movedTo.get(stored);
  const holdsAnything = (stored) =>
    !!db.prepare('SELECT 1 FROM records WHERE holder_key = ? UNION ALL SELECT 1 FROM licenses WHERE holder_key = ? LIMIT 1').get(stored, stored);
  const sealedRows = (kind) =>
    db.prepare(`SELECT id, json_extract(body, '$.sealed') AS sealed FROM ${kind}
                WHERE holder_key = ? AND json_extract(body, '$.sealed') IS NOT NULL ORDER BY id`);
  const sealedOf = Object.fromEntries(KINDS.map((k) => [k, sealedRows(k)]));
  const heldRow = Object.fromEntries(KINDS.map((k) => [k, db.prepare(`SELECT json_extract(body, '$.sealed') AS sealed FROM ${k} WHERE id = ? AND holder_key = ?`)]));
  const stagedFor = db.prepare('SELECT kind, id, to_key, was_iv, sealed FROM holder_move_rows WHERE from_key = ?');
  const stage = db.prepare(`INSERT INTO holder_move_rows (from_key, to_key, kind, id, was_iv, sealed, staged_at) VALUES (?,?,?,?,?,?,?)
    ON CONFLICT(from_key, kind, id) DO UPDATE SET to_key = excluded.to_key, was_iv = excluded.was_iv, sealed = excluded.sealed, staged_at = excluded.staged_at`);
  const dropStaged = db.prepare('DELETE FROM holder_move_rows WHERE from_key = ?');
  const dropOld = db.prepare('DELETE FROM holder_move_rows WHERE staged_at < ?');
  const swapBox = Object.fromEntries(KINDS.map((k) => [k, db.prepare(`UPDATE ${k} SET body = json_set(body, '$.sealed', json(?)) WHERE id = ? AND holder_key = ?`)]));
  const retire = db.prepare('INSERT INTO holder_moves (from_key, to_key, moved_at) VALUES (?,?,?)');

  const parse = (s) => { try { return JSON.parse(s); } catch { return null; } };

  /**
   * What still waits: sealed rows of `from` with no staged box made against their current one,
   * and the kid the staged boxes are under (null before any). Staged boxes for another new key,
   * or for a row no longer held, are not counted.
   */
  const waiting = (from, to) => {
    const staged = new Map(stagedFor.all(from).filter((s) => s.to_key === to).map((s) => [`${s.kind}\0${s.id}`, s]));
    let n = 0;
    const plan = [];
    let kid = null;
    for (const kind of KINDS) {
      for (const row of sealedOf[kind].all(from)) {
        const held = parse(row.sealed);
        const s = staged.get(`${kind}\0${row.id}`);
        if (!s || !held || s.was_iv !== held.iv) { n++; continue; }
        const box = parse(s.sealed);
        if (kid === null) kid = box.kid;
        plan.push({ kind, id: row.id, box });
      }
    }
    return { waiting: n, plan, kid };
  };

  /** Why `to` can't receive a move from `from`, or null. */
  const targetProblem = (from, toRaw) => {
    if (typeof toRaw !== 'string' || !HEX64.test(toRaw.trim())) return { status: 400, error: 'to must be the new holder key: 64 hexadecimal characters' };
    const to = storedHolderKey(toRaw.trim());
    if (to === from) return { status: 400, error: 'the new key is the same as the old one' };
    if (wasRetired(to)) return { status: 409, error: 'that key was retired by an earlier change of keys and can never be used again', code: 'key-retired' };
    if (holdsAnything(to)) return { status: 409, error: 'the new key already holds records; a change of keys moves everything to a key that holds nothing', code: 'target-not-empty' };
    return null;
  };

  return {
    STAGE_MAX_ROWS,
    KEY_CHANGED,
    /** Whether this stored key was handed over (and so is refused everywhere). */
    isRetired: (stored) => !!stored && wasRetired(stored),

    /**
     * PUT /api/holder/move: stage re-sealed boxes. `from` is the stored old key. Body
     * { to, kind, rows: [{ id, sealed }] }. Answers { staged, waiting } or { status, error }.
     */
    stage(from, body) {
      const { to: toRaw, kind, rows } = body ?? {};
      const bad = targetProblem(from, toRaw);
      if (bad) return bad;
      if (!KINDS.includes(kind)) return { status: 400, error: 'kind must be "records" or "licenses"' };
      if (!Array.isArray(rows) || rows.length === 0) return { status: 400, error: 'rows must be a list of { id, sealed }' };
      if (rows.length > STAGE_MAX_ROWS) return { status: 413, error: `at most ${STAGE_MAX_ROWS} rows per request` };
      const to = storedHolderKey(toRaw.trim());
      const rejected = [];
      let staged = 0;
      db.transaction(() => {
        dropOld.run(Date.now() - STAGE_TTL_MS);
        // Staged for another new key (an earlier try that was given up): that try is over.
        const earlier = stagedFor.all(from);
        if (earlier.some((s) => s.to_key !== to)) dropStaged.run(from);
        let kid = earlier.find((s) => s.to_key === to)?.sealed;
        kid = kid ? parse(kid)?.kid ?? null : null;
        for (const item of rows) {
          const id = typeof item?.id === 'string' ? item.id.slice(0, 128) : '';
          if (!id) { rejected.push({ id, reason: 'id is required' }); continue; }
          const problem = sealedProblem(item.sealed);
          if (problem) { rejected.push({ id, reason: problem }); continue; }
          const held = heldRow[kind].get(id, from);
          const was = held ? parse(held.sealed) : null;
          if (!was) { rejected.push({ id, reason: 'no sealed row with this id is held under this key' }); continue; }
          if (item.sealed.kid === was.kid) { rejected.push({ id, reason: 'sealed with the same vault key as before: seal it with the new one' }); continue; }
          // The same contents sealed again: the same padded size, so the same ciphertext length.
          if (item.sealed.ct.length !== was.ct.length) { rejected.push({ id, reason: 'not the same size as the row it replaces: only the same contents may be sealed again' }); continue; }
          if (kid === null) kid = item.sealed.kid;
          else if (item.sealed.kid !== kid) { rejected.push({ id, reason: 'sealed with a different new vault key than the other rows of this change' }); continue; }
          stage.run(from, to, kind, id, was.iv, JSON.stringify(boxOf(item.sealed)), Date.now());
          staged++;
        }
      }).immediate();
      return { staged, rejected, waiting: waiting(from, to).waiting };
    },

    /**
     * POST /api/holder/move: swap in every staged box and move everything to the new key, in
     * one transaction, then refuse the old key. `from` is the stored old key. Answers
     * { moved: true, records, licences } (also when it was done already, with `already: true`)
     * or { status, error, code?, waiting? }.
     */
    commit(from, body) {
      const toRaw = body?.to;
      if (typeof toRaw !== 'string' || !HEX64.test(toRaw.trim())) return { status: 400, error: 'to must be the new holder key: 64 hexadecimal characters' };
      const to = storedHolderKey(toRaw.trim());
      return db.transaction(() => {
        const done = movedTo.get(from);
        if (done) {
          return done.to_key === to
            ? { moved: true, already: true }
            : { status: 409, error: 'this key was already handed over to a different key', code: 'moved-elsewhere' };
        }
        const bad = targetProblem(from, toRaw);
        if (bad) return bad;
        const w = waiting(from, to);
        if (w.waiting > 0) {
          return { status: 409, error: `${w.waiting} sealed row${w.waiting === 1 ? '' : 's'} not staged against what is held now; stage them, then move`, code: 'not-staged', waiting: w.waiting };
        }
        const counts = { records: 0, licenses: 0 };
        for (const p of w.plan) {
          swapBox[p.kind].run(JSON.stringify(boxOf(p.box)), p.id, from);
          counts[p.kind]++;
        }
        for (const [t, c] of presentColumns()) db.prepare(`UPDATE ${t} SET ${c} = ? WHERE ${c} = ?`).run(to, from);
        retire.run(from, to, Date.now());
        dropStaged.run(from);
        return {
          moved: true,
          records: db.prepare('SELECT COUNT(*) AS n FROM records WHERE holder_key = ?').get(to).n,
          licences: db.prepare('SELECT COUNT(*) AS n FROM licenses WHERE holder_key = ?').get(to).n,
          resealed: counts,
        };
      }).immediate();
    },
  };
};

module.exports = { createHolderMove, MOVE_COLUMNS, STAGE_MAX_ROWS, KEY_CHANGED };
