// Changing keys: a holder hands everything over to a new holder key and a new vault key.
//
// Why (security review, B1, 3 Dec 2026): a holder key is a bearer credential and a vault key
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
// Whoever holds the old key can change keys, including someone who should have lost access (a
// coordinator who left, holding a copy of the backup file). Three things limit the harm:
//   - staging is kept per new key: staging for one new key never touches staging for another, so
//     the leaver can't wipe a change the association has under way;
//   - a key that just received a move can't move again for MOVE_COOLDOWN_MS, so a hijacker can't
//     hop the records on before anyone notices;
//   - the operator can reverse a move (reverse, below; docs/reverse-a-key-change.md): the rows go
//     back to the old key with the boxes they had before it, the key they were moved to is
//     retired, and for a while the old key may move only to the new key the rightful holder
//     names. The boxes a move replaced are kept for this, and every move and reversal is logged.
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
/** A key that received a move may not move on for this long (a hijacker can't hop the records on). */
const MOVE_COOLDOWN_MS = 24 * 3600_000;
/** How long a reversal holds the old key to the rightful holder's new key, by default and at most. */
const HOLD_DEFAULT_HOURS = 72;
const HOLD_MAX_HOURS = 720;
const STORED = /^h1:[0-9a-f]{64}$/;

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
      from_key     TEXT PRIMARY KEY,
      to_key       TEXT NOT NULL,
      moved_at     INTEGER NOT NULL,
      by_operator  INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS holder_moves_to ON holder_moves(to_key);
    -- One staged box per old key, new key, collection and row: a change for one new key never
    -- touches a change for another.
    CREATE TABLE IF NOT EXISTS holder_move_rows (
      from_key   TEXT NOT NULL,
      to_key     TEXT NOT NULL,
      kind       TEXT NOT NULL,
      id         TEXT NOT NULL,
      was_iv     TEXT NOT NULL,
      sealed     TEXT NOT NULL,
      staged_at  INTEGER NOT NULL,
      PRIMARY KEY (from_key, to_key, kind, id)
    );
    -- The boxes a move replaced, kept so the operator can reverse it (sealed: unreadable here).
    CREATE TABLE IF NOT EXISTS holder_move_boxes (
      from_key  TEXT NOT NULL,
      kind      TEXT NOT NULL,
      id        TEXT NOT NULL,
      sealed    TEXT,
      PRIMARY KEY (from_key, kind, id)
    );
    -- After a reversal: until then, the old key may move only to allow_to.
    CREATE TABLE IF NOT EXISTS holder_move_holds (
      from_key  TEXT PRIMARY KEY,
      allow_to  TEXT NOT NULL,
      until     INTEGER NOT NULL
    );
    -- Every move and reversal: digests and times only, never a key.
    CREATE TABLE IF NOT EXISTS holder_move_log (
      seq       INTEGER PRIMARY KEY AUTOINCREMENT,
      at        INTEGER NOT NULL,
      action    TEXT NOT NULL,
      from_key  TEXT NOT NULL,
      to_key    TEXT NOT NULL,
      note      TEXT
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
  const stagedFor = db.prepare('SELECT kind, id, to_key, was_iv, sealed FROM holder_move_rows WHERE from_key = ? AND to_key = ?');
  const stage = db.prepare(`INSERT INTO holder_move_rows (from_key, to_key, kind, id, was_iv, sealed, staged_at) VALUES (?,?,?,?,?,?,?)
    ON CONFLICT(from_key, to_key, kind, id) DO UPDATE SET was_iv = excluded.was_iv, sealed = excluded.sealed, staged_at = excluded.staged_at`);
  const dropStaged = db.prepare('DELETE FROM holder_move_rows WHERE from_key = ? AND to_key = ?');
  const keepBox = db.prepare('INSERT OR REPLACE INTO holder_move_boxes (from_key, kind, id, sealed) VALUES (?,?,?,?)');
  const keptBoxes = db.prepare('SELECT kind, id, sealed FROM holder_move_boxes WHERE from_key = ?');
  const dropBoxes = db.prepare('DELETE FROM holder_move_boxes WHERE from_key = ?');
  const holdOf = db.prepare('SELECT allow_to, until FROM holder_move_holds WHERE from_key = ?');
  const setHold = db.prepare('INSERT OR REPLACE INTO holder_move_holds (from_key, allow_to, until) VALUES (?,?,?)');
  const dropHold = db.prepare('DELETE FROM holder_move_holds WHERE from_key = ?');
  const receivedAt = db.prepare('SELECT MAX(moved_at) AS at FROM holder_moves WHERE to_key = ? AND by_operator = 0');
  const log = db.prepare('INSERT INTO holder_move_log (at, action, from_key, to_key, note) VALUES (?,?,?,?,?)');
  const unretire = db.prepare('DELETE FROM holder_moves WHERE from_key = ?');
  const retireBy = db.prepare('INSERT OR REPLACE INTO holder_moves (from_key, to_key, moved_at, by_operator) VALUES (?,?,?,1)');
  const idsHeld = (kind) => db.prepare(`SELECT id FROM ${kind} WHERE holder_key = ?`);
  const idsOf = Object.fromEntries(KINDS.map((k) => [k, idsHeld(k)]));
  const dropRow = Object.fromEntries(KINDS.map((k) => [k, db.prepare(`DELETE FROM ${k} WHERE id = ? AND holder_key = ?`)]));
  const putBox = Object.fromEntries(KINDS.map((k) => [k, db.prepare(`UPDATE ${k} SET body = CASE WHEN ? IS NULL THEN json_remove(body, '$.sealed') ELSE json_set(body, '$.sealed', json(?)) END WHERE id = ? AND holder_key = ?`)]));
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
    const staged = new Map(stagedFor.all(from, to).map((s) => [`${s.kind}\0${s.id}`, s]));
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
        // Only this new key's staging: another new key's (someone else's change, or an earlier try)
        // is left as it is, and expires by itself.
        const earlier = stagedFor.all(from, to);
        let kid = earlier[0]?.sealed;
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
        const now = Date.now();
        // Held by a reversal: only the rightful holder's new key, until the hold ends.
        const hold = holdOf.get(from);
        const held = hold && hold.until > now;
        if (held && hold.allow_to !== to) {
          return { status: 423, error: 'after a reversal by the operator, this key may move only to the new key its holder named, for now', code: 'on-hold' };
        }
        // Just received a move: it can't move on yet (unless a reversal named this new key).
        const got = receivedAt.get(from)?.at;
        if (!held && got && now - got < MOVE_COOLDOWN_MS) {
          return { status: 429, error: 'this key received a change of keys less than a day ago and can\'t change again yet', code: 'move-too-soon' };
        }
        const w = waiting(from, to);
        if (w.waiting > 0) {
          return { status: 409, error: `${w.waiting} sealed row${w.waiting === 1 ? '' : 's'} not staged against what is held now; stage them, then move`, code: 'not-staged', waiting: w.waiting };
        }
        const counts = { records: 0, licenses: 0 };
        dropBoxes.run(from);
        // Every row's box as it was, for a reversal (an unsealed row: null, nothing to restore).
        for (const kind of KINDS) {
          for (const { id } of idsOf[kind].all(from)) keepBox.run(from, kind, id, heldRow[kind].get(id, from)?.sealed ?? null);
        }
        for (const p of w.plan) {
          swapBox[p.kind].run(JSON.stringify(boxOf(p.box)), p.id, from);
          counts[p.kind]++;
        }
        for (const [t, c] of presentColumns()) db.prepare(`UPDATE ${t} SET ${c} = ? WHERE ${c} = ?`).run(to, from);
        retire.run(from, to, now);
        dropStaged.run(from, to);
        dropHold.run(from);
        log.run(now, 'move', from, to, null);
        return {
          moved: true,
          records: db.prepare('SELECT COUNT(*) AS n FROM records WHERE holder_key = ?').get(to).n,
          licences: db.prepare('SELECT COUNT(*) AS n FROM licenses WHERE holder_key = ?').get(to).n,
          resealed: counts,
        };
      }).immediate();
    },

    /**
     * Operator only (POST /admin/holder/move/reverse; docs/reverse-a-key-change.md): undo the move
     * away from the old key `from` (its stored form, h1:…). The rows go back to `from` with the
     * boxes they had before the move; the key they were moved to is retired; and, with `allowTo`
     * (the stored form of the rightful holder's new key), `from` may move only there for
     * `holdHours`. Refused when the rows have moved on again (reverse that first), or when the
     * key they went to holds rows the move didn't bring, unless `dropExtra` deletes those.
     */
    reverse({ from, allowTo, holdHours, dropExtra = false, note } = {}) {
      if (typeof from !== 'string' || !STORED.test(from)) return { status: 400, error: 'from must be the old key’s stored form, h1: and 64 hex characters' };
      if (allowTo !== undefined && (typeof allowTo !== 'string' || !STORED.test(allowTo))) return { status: 400, error: 'allowTo must be a stored key, h1: and 64 hex characters' };
      const hours = holdHours === undefined ? HOLD_DEFAULT_HOURS : Number(holdHours);
      if (!Number.isFinite(hours) || hours <= 0 || hours > HOLD_MAX_HOURS) return { status: 400, error: `holdHours must be more than 0 and at most ${HOLD_MAX_HOURS}` };
      if (note !== undefined && (typeof note !== 'string' || note.length > 500)) return { status: 400, error: 'note is at most 500 characters' };
      return db.transaction(() => {
        const m = movedTo.get(from);
        if (!m) return { status: 404, error: 'no change of keys from that key', code: 'no-move' };
        const to = m.to_key;
        if (movedTo.get(to)) return { status: 409, error: 'the rows have moved on from the key they went to; reverse that change first', code: 'moved-again' };
        const kept = keptBoxes.all(from);
        const moved = new Set(kept.map((b) => `${b.kind}\0${b.id}`));
        const extra = KINDS.flatMap((kind) => idsOf[kind].all(to).map(({ id }) => ({ kind, id }))).filter((r) => !moved.has(`${r.kind}\0${r.id}`));
        if (extra.length && !dropExtra) {
          return { status: 409, error: `${extra.length} row${extra.length === 1 ? '' : 's'} under the new key weren't part of the move; send dropExtra: true to delete them`, code: 'extra-rows', extra: extra.length };
        }
        for (const r of extra) dropRow[r.kind].run(r.id, to);
        for (const b of kept) putBox[b.kind].run(b.sealed, b.sealed, b.id, to);
        for (const [t, c] of presentColumns()) db.prepare(`UPDATE ${t} SET ${c} = ? WHERE ${c} = ?`).run(from, to);
        const now = Date.now();
        unretire.run(from);
        retireBy.run(to, from, now);
        dropBoxes.run(from);
        if (allowTo) setHold.run(from, allowTo, now + hours * 3600_000);
        log.run(now, 'reverse', to, from, JSON.stringify({ ...(allowTo ? { allowTo, holdHours: hours } : {}), dropped: extra.length, ...(note ? { note } : {}) }));
        return { reversed: true, restored: kept.length, dropped: extra.length, ...(allowTo ? { holdUntil: new Date(now + hours * 3600_000).toISOString() } : {}) };
      }).immediate();
    },

    /**
     * Operator only: the changes staged from one old key, by new key (stored forms), with how many
     * rows and when the first was staged. Evidence of who began a change first.
     */
    stagedFrom(from) {
      if (typeof from !== 'string' || !STORED.test(from)) return { status: 400, error: 'from must be a stored key, h1: and 64 hex characters' };
      return {
        staged: db.prepare(`SELECT to_key AS "to", COUNT(*) AS rows, MIN(staged_at) AS first, MAX(staged_at) AS last
                            FROM holder_move_rows WHERE from_key = ? GROUP BY to_key ORDER BY first`).all(from)
          .map((r) => ({ ...r, first: new Date(r.first).toISOString(), last: new Date(r.last).toISOString() })),
        movedTo: movedTo.get(from)?.to_key ?? null,
      };
    },

    /** Operator only: the newest moves and reversals, digests and times only. */
    logEntries(limit = 200) {
      return db.prepare('SELECT seq, at, action, from_key AS "from", to_key AS "to", note FROM holder_move_log ORDER BY seq DESC LIMIT ?')
        .all(Math.min(Math.max(Number(limit) || 200, 1), 1000))
        .map((r) => ({ ...r, at: new Date(r.at).toISOString(), note: r.note ? JSON.parse(r.note) : undefined }));
    },
  };
};

module.exports = { createHolderMove, MOVE_COLUMNS, STAGE_MAX_ROWS, KEY_CHANGED, MOVE_COOLDOWN_MS };
