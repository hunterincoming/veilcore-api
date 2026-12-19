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
// sent once, in the body, so its digest can be made here; it must hold nothing yet and must never
// have been retired.
//
// Safe to repeat. Staging a row again replaces its staged box. Sending the move again after it
// went through (its answer lost on the way back) answers that it is done, if it names the same
// new key. A row changed after it was staged is not swapped: the move is refused with how many
// rows wait, and the browser stages them again.
//
// What this can't undo: anything someone copied while they had the old keys. Old copies of the
// sealed rows in this registry's own backups stay sealed with the old vault key until they expire.
//
// Whoever holds the old key can change keys, including someone who should have lost access (a
// coordinator who left, holding a copy of the backup file). What limits the harm:
//   - staging is kept per new key: staging for one new key never touches staging for another;
//   - a key that just received a move can't move on for MOVE_COOLDOWN_MS;
//   - every move keeps a snapshot of every row it moved, in every table, as it was;
//   - within REVERSAL_WINDOW_MS of a move, the operator can reverse it (docs/reverse-a-key-change.md):
//     a reversal is asked for, then confirmed no sooner than REVERSAL_DELAY_MS later (and shown on
//     /alerts meanwhile, so a leaked operator token can't do it quietly). While it waits, the key
//     that received the move can't move on. Confirming takes every row the receiving key holds into
//     quarantine (kept QUARANTINE_TTL_MS), except deliveries between that key and someone else,
//     which stay with the other party; puts the snapshot back as it was; retires the receiving key;
//     and holds the old key: while held, the old key may only read its records and licences
//     (what sealing them again needs; whoever holds the old key has the old vault key too, so
//     this shows nothing new) and stage for and move to the one new key the rightful holder
//     named. A hold has no end time (fourth review): it ends when the old key moves to that key,
//     or when the operator releases it. Before, a hold ran out after a set time and the leaver,
//     still holding the old key, could then delete everything for good. After a release, the
//     old key can't move anywhere else for MOVE_COOLDOWN_MS;
//   - a reversal keeps what someone else did since the move: a delivery the move brought that a
//     third party then took stays taken, and an obligation a record's holder accepted stays
//     accepted (fourth review: putting the snapshot back reopened a taken delivery);
//   - every move, request, reversal and hold change is in an append-only log (in every backup).
//
// How long each part is kept (the site's privacy policy says the same): staged boxes 7 days, a
// move's snapshot 14 days, or until a reversal asked for in that time is confirmed, cancelled or
// expires; quarantine 30 days after the reversal (sweep() removes them, hourly); the log for good.
//
// SPDX-License-Identifier: Apache-2.0

const { storedHolderKey, HOLDER_KEY_COLUMNS } = require('./holder-key.js');
const { sealedProblem, boxOf } = require('./sealed.js');
const { createRestore, toJson, fromJson, RESERVE_IDS_OF } = require('./holder-move-restore.js');

const HEX64 = /^[0-9a-fA-F]{64}$/;
/** Rows one staging request may carry. A large set is sent in several. */
const STAGE_MAX_ROWS = 500;
/** Staged rows nobody moved are dropped after this long. */
const STAGE_TTL_MS = 7 * 86_400_000;
const KINDS = ['records', 'licenses'];
/**
 * A key that received a move may not move on for this long (a hijacker can't hop the records on).
 * The same wait follows a hold after a reversal: the old key may move only to the rightful
 * holder's new key until it has passed, so the leaver can't take the records again the moment the
 * hold ends.
 */
const MOVE_COOLDOWN_MS = 24 * 3600_000;
/** How long after a move it can be reversed; its snapshot is kept this long. */
const REVERSAL_WINDOW_MS = 14 * 86_400_000;
/** A reversal is confirmed no sooner than this after it was asked for, and no later than REVERSAL_EXPIRY_MS. */
const REVERSAL_DELAY_MS = 3600_000;
const REVERSAL_EXPIRY_MS = 72 * 3600_000;
/** What a reversal took into quarantine is deleted this long after the reversal. */
const QUARANTINE_TTL_MS = 30 * 86_400_000;
/** A kept copy the operator closed is deleted this long after it was closed (sweep). */
const CLOSED_COPY_TTL_MS = 30 * 86_400_000;
/** A close shows on /alerts as a warning this long (not red: nothing is wrong, but look). */
const CLOSED_WARN_MS = 24 * 3600_000;
/** A kept copy's id is reserved this long while the copy is open: until it is put back or closed. */
const WHILE_OPEN = Number.MAX_SAFE_INTEGER;
/** A hold still open after this long shows on /alerts. */
const HOLD_ALERT_MS = 30 * 86_400_000;
/** A hold's `until` while it lasts: it has no end time, only a release (releaseHold) or the move. */
const HOLD_OPEN = 8.64e15;
const NO_HOURS = 'a hold no longer ends after a set time: it lasts until the old key moves to allowTo, or until you release it (POST /admin/holder/move/hold/release)';
const STORED = /^h1:[0-9a-f]{64}$/;
/** The reads a held key may still make (holdRefusal): its records and its licences. */
const READS_UNDER_HOLD = ['/api/records', '/api/licenses'];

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
  // Deleted licence ids (tombstones.js) and a lab's uploads (lineage/lab-results.mjs, the daily
  // limit per receiving key): eighth review.
  ['license_tombstones', 'holder_key'],
  ['lab_results', 'receiver'],
];
/**
 * The order a snapshot goes back in: fingerprint_holders before records, so the records trigger
 * (fingerprint-holders.js) finds each first holder already there.
 */
const RESTORE_FIRST = ['fingerprint_holders'];

const KEY_CHANGED = {
  error: 'this key was changed: its records were handed over to a new key, and this one no longer opens anything here',
  code: 'key-changed',
};

/** `deletions` (deletion-log.js, optional): every row a reversal or a put-back puts back is logged there. */
const createHolderMove = (db, { deletions } = {}) => {
  db.exec(`
    CREATE TABLE IF NOT EXISTS holder_moves (
      from_key     TEXT PRIMARY KEY,
      to_key       TEXT NOT NULL,
      moved_at     INTEGER NOT NULL,
      by_operator  INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS holder_moves_to ON holder_moves(to_key);
    -- One staged box per old key, new key, collection and row.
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
    -- Every row a move moved, in every table, as it was just before (sealed rows stay sealed).
    CREATE TABLE IF NOT EXISTS holder_move_snapshot (
      seq       INTEGER PRIMARY KEY AUTOINCREMENT,
      from_key  TEXT NOT NULL,
      tbl       TEXT NOT NULL,
      row_json  TEXT NOT NULL,
      taken_at  INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS holder_move_snapshot_from ON holder_move_snapshot(from_key);
    -- What a reversal took from the receiving key: kept, never deleted, for the operator to look at.
    CREATE TABLE IF NOT EXISTS holder_move_quarantine (
      seq          INTEGER PRIMARY KEY AUTOINCREMENT,
      reversal_id  TEXT NOT NULL,
      from_key     TEXT NOT NULL,
      tbl          TEXT NOT NULL,
      row_json     TEXT NOT NULL,
      at           INTEGER NOT NULL
    );
    -- Reversals asked for, confirmed or cancelled.
    CREATE TABLE IF NOT EXISTS holder_move_reversals (
      id            TEXT PRIMARY KEY,
      from_key      TEXT NOT NULL,
      to_key        TEXT NOT NULL,
      allow_to      TEXT NOT NULL,
      hold_hours    REAL NOT NULL,
      note          TEXT NOT NULL,
      requested_at  INTEGER NOT NULL,
      state         TEXT NOT NULL,
      done_at       INTEGER
    );
    -- After a reversal: while held (until = HOLD_OPEN), the old key may only read, and stage for
    -- and move to allow_to. Released: until is when, for the cooldown after it.
    CREATE TABLE IF NOT EXISTS holder_move_holds (
      from_key  TEXT PRIMARY KEY,
      allow_to  TEXT NOT NULL,
      until     INTEGER NOT NULL
    );
    -- What the receiving key held when it was reversed, every row as it was: what an undo puts
    -- back. Kept as long as the quarantine.
    CREATE TABLE IF NOT EXISTS holder_move_before (
      seq          INTEGER PRIMARY KEY AUTOINCREMENT,
      reversal_id  TEXT NOT NULL,
      tbl          TEXT NOT NULL,
      row_json     TEXT NOT NULL,
      at           INTEGER NOT NULL
    );
    -- Ids of rows a restore removed, kept off limits while their copy is kept: a save of one is
    -- refused, so nobody can take it before an undo puts the row back (eighth review).
    CREATE TABLE IF NOT EXISTS holder_move_reserved (
      tbl    TEXT NOT NULL,
      id     TEXT NOT NULL,
      until  INTEGER NOT NULL,
      PRIMARY KEY (tbl, id)
    );
    -- A copy that couldn't go back (its key taken by another row): kept, never swept, and shown
    -- on /alerts until the operator deals with it (holder-move-restore.js).
    CREATE TABLE IF NOT EXISTS holder_move_unrestored (
      seq        INTEGER PRIMARY KEY AUTOINCREMENT,
      action_id  TEXT NOT NULL,
      for_key    TEXT NOT NULL,
      tbl        TEXT NOT NULL,
      row_json   TEXT NOT NULL,
      reason     TEXT NOT NULL,
      at         INTEGER NOT NULL
    );
    -- Undoing a reversal made by mistake: asked for, then confirmed an hour later, like a reversal.
    CREATE TABLE IF NOT EXISTS holder_move_undos (
      id            TEXT PRIMARY KEY,
      reversal_id   TEXT NOT NULL,
      -- A newer reversal of the same old key the operator named, to show they knew of it.
      ack           TEXT,
      note          TEXT NOT NULL,
      requested_at  INTEGER NOT NULL,
      state         TEXT NOT NULL,
      done_at       INTEGER
    );
    -- Every move, reversal and hold change: stored keys and times only, never a key. Append only.
    CREATE TABLE IF NOT EXISTS holder_move_log (
      seq       INTEGER PRIMARY KEY AUTOINCREMENT,
      at        INTEGER NOT NULL,
      action    TEXT NOT NULL,
      from_key  TEXT NOT NULL,
      to_key    TEXT NOT NULL,
      note      TEXT
    );
    CREATE TRIGGER IF NOT EXISTS holder_move_log_no_update BEFORE UPDATE ON holder_move_log
      BEGIN SELECT RAISE(ABORT, 'holder_move_log is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS holder_move_log_no_delete BEFORE DELETE ON holder_move_log
      BEGIN SELECT RAISE(ABORT, 'holder_move_log is append-only'); END;
  `);
  // When each hold began, for /alerts (a hold left open for weeks needs a look). Added later.
  if (!db.prepare("SELECT 1 FROM pragma_table_info('holder_move_holds') WHERE name = 'since'").get()) {
    db.exec('ALTER TABLE holder_move_holds ADD COLUMN since INTEGER');
  }
  // The deletion log's number when each copy was taken (deletion-log.js, review round 3): a row
  // put back from the copy cancels, after a restore, only deletes and narrowings numbered after
  // it. A copy without one was taken by a build without the log: before the log existed (then 0),
  // or by an older build run again after it (a rollback). Its number is then worked out from when
  // it was taken: the highest log number written by then (deletion-log.js seqAt), never lower, so
  // it can't cancel what the holder did before it (review round 4).
  for (const t of ['holder_move_snapshot', 'holder_move_before', 'holder_move_unrestored']) {
    if (!db.prepare(`SELECT 1 FROM pragma_table_info('${t}') WHERE name = 'deletion_seq'`).get()) {
      db.exec(`ALTER TABLE ${t} ADD COLUMN deletion_seq INTEGER`);
    }
  }
  /** The deletion log's last number now: what a copy taken now is as of. */
  const deletionSeqNow = () => deletions?.currentSeq() ?? 0;
  /** A copy's number: the one kept with it, or for a copy without one, the log's number at `at`. */
  const copySeq = (kept, at) => (Number.isSafeInteger(kept) ? kept : deletions?.seqAt(at) ?? 0);
  // When the operator closed a kept copy it couldn't put back (tenth review); NULL while open.
  if (!db.prepare("SELECT 1 FROM pragma_table_info('holder_move_unrestored') WHERE name = 'closed_at'").get()) {
    db.exec('ALTER TABLE holder_move_unrestored ADD COLUMN closed_at INTEGER');
  }
  // What a restore still owes on a reserved id (its own 30 days), kept apart from an open kept
  // copy's hold on the same id, so ending the one never ends the other (9 Dec 2026).
  if (!db.prepare("SELECT 1 FROM pragma_table_info('holder_move_reserved') WHERE name = 'owed'").get()) {
    db.exec('ALTER TABLE holder_move_reserved ADD COLUMN owed INTEGER');
  }
  const tableNames = () => new Set(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((t) => t.name));
  const hasColumn = (t, c) => !!db.prepare(`SELECT 1 FROM pragma_table_info('${t}') WHERE name = ?`).get(c);
  /** The move columns of tables that exist now (modules made later are looked up again on a move). */
  const presentColumns = () => {
    const now = tableNames();
    return MOVE_COLUMNS.filter(([t, c]) => now.has(t) && hasColumn(t, c));
  };

  const movedTo = db.prepare('SELECT to_key, moved_at, by_operator FROM holder_moves WHERE from_key = ?');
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
  const dropAllStaged = db.prepare('DELETE FROM holder_move_rows WHERE from_key = ?');
  const dropOld = db.prepare('DELETE FROM holder_move_rows WHERE staged_at < ?');
  const swapBox = Object.fromEntries(KINDS.map((k) => [k, db.prepare(`UPDATE ${k} SET body = json_set(body, '$.sealed', json(?)) WHERE id = ? AND holder_key = ?`)]));
  const retire = db.prepare('INSERT INTO holder_moves (from_key, to_key, moved_at) VALUES (?,?,?)');
  const snapRow = db.prepare('INSERT INTO holder_move_snapshot (from_key, tbl, row_json, taken_at, deletion_seq) VALUES (?,?,?,?,?)');
  const snap = { run: (from, tbl, json, at) => snapRow.run(from, tbl, json, at, deletionSeqNow()) };
  const snapOf = db.prepare('SELECT tbl, row_json, deletion_seq, taken_at FROM holder_move_snapshot WHERE from_key = ? ORDER BY seq');
  const dropSnap = db.prepare('DELETE FROM holder_move_snapshot WHERE from_key = ?');
  // Not while a reversal of that move waits (fourth review: one asked for on day 14 was lost to
  // the hourly sweep before the hour's wait was over).
  const dropOldSnaps = db.prepare(`DELETE FROM holder_move_snapshot WHERE taken_at < ? AND from_key NOT IN (
    SELECT from_key FROM holder_move_reversals WHERE state = 'requested' AND requested_at > ?)`);
  const quarantine = db.prepare('INSERT INTO holder_move_quarantine (reversal_id, from_key, tbl, row_json, at) VALUES (?,?,?,?,?)');
  const holdOf = db.prepare('SELECT allow_to, until, since FROM holder_move_holds WHERE from_key = ?');
  const setHoldRow = db.prepare('INSERT OR REPLACE INTO holder_move_holds (from_key, allow_to, until, since) VALUES (?,?,?,?)');
  /** A hold set or changed; `since` stays from when it began. */
  const setHold = { run: (from, allowTo, until, since = holdOf.get(from)?.since ?? Date.now()) => setHoldRow.run(from, allowTo, until, since) };
  const oldHolds = db.prepare('SELECT COUNT(*) AS n FROM holder_move_holds WHERE until >= ? AND since IS NOT NULL AND since < ?');
  const restorer = createRestore(db, { onPutBack: (t, row, since) => deletions?.putBack(t, row, since) });
  const addUnrestored = db.prepare('INSERT INTO holder_move_unrestored (action_id, for_key, tbl, row_json, reason, at, deletion_seq) VALUES (?,?,?,?,?,?,?)');
  const unrestoredCount = db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored WHERE closed_at IS NULL');
  const openKeptFor = db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored WHERE for_key = ? AND closed_at IS NULL');
  const dropClosedCopies = db.prepare('DELETE FROM holder_move_unrestored WHERE closed_at IS NOT NULL AND closed_at < ?');
  // A reservation is only ever lengthened, never shortened (eleventh review KH11-3: a later
  // restore's 30 days replaced an open kept copy's reservation).
  // `owed` is the latest end date a restore set (never an open copy's hold, which has none).
  const reserveStmt = db.prepare(`INSERT INTO holder_move_reserved (tbl, id, until, owed) VALUES (?,?,?,?)
    ON CONFLICT(tbl, id) DO UPDATE SET until = MAX(until, excluded.until), owed = MAX(IFNULL(owed, 0), IFNULL(excluded.owed, 0))`);
  const reserveId = { run: (tbl, id, until) => reserveStmt.run(tbl, id, until, until === WHILE_OPEN ? null : until) };
  // Never while an open kept copy of that id still needs it (KH11-3: a restore that put the
  // occupier's row back dropped it, and a stranger then took the id).
  const unreserveStmt = db.prepare(`DELETE FROM holder_move_reserved WHERE tbl = ? AND id = ? AND NOT EXISTS (
    SELECT 1 FROM holder_move_unrestored u WHERE u.tbl = ? AND json_extract(u.row_json, '$.id') = ? AND u.closed_at IS NULL)`);
  const unreserveId = { run: (tbl, id) => unreserveStmt.run(tbl, id, tbl, id) };
  /**
   * An open kept copy of this id was closed or put back: its own hold ends. What a later restore
   * still owes on the same id stays, to its own end date; another open copy's hold stays too.
   * Before, the whole row went, and with it a later restore's 30 days.
   */
  const stillOwed = db.prepare(`UPDATE holder_move_reserved SET until = owed WHERE tbl = ? AND id = ? AND owed > ? AND NOT EXISTS (
    SELECT 1 FROM holder_move_unrestored u WHERE u.tbl = ? AND json_extract(u.row_json, '$.id') = ? AND u.closed_at IS NULL)`);
  const endOpenHold = (tbl, id, now) => {
    if (stillOwed.run(tbl, id, now, tbl, id).changes === 0) unreserveId.run(tbl, id);
  };
  const closedSince = db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored WHERE closed_at IS NOT NULL AND closed_at > ?');
  const reservedId = db.prepare('SELECT 1 FROM holder_move_reserved WHERE tbl = ? AND id = ? AND until > ?');
  const dropOldReserved = db.prepare('DELETE FROM holder_move_reserved WHERE until < ?');
  const reserving = (now) => ({
    reserve: (tbl, id) => reserveId.run(tbl, String(id), now + QUARANTINE_TTL_MS),
    unreserve: (tbl, id) => unreserveId.run(tbl, String(id)),
  });
  /** What couldn't go back, kept aside; answered by table. */
  const keepUnrestored = (actionId, forKey, list, now, since = 0) => {
    const byTable = {};
    for (const u of list) {
      addUnrestored.run(actionId, forKey, u.tbl, toJson(u.row), u.reason, now, since);
      // Its id is reserved from now until it is put back or closed, so nobody can take it while
      // the operator frees the place (tenth review KH10-5).
      if (RESERVE_IDS_OF.includes(u.tbl) && typeof u.row?.id === 'string') reserveId.run(u.tbl, u.row.id, WHILE_OPEN);
      byTable[u.tbl] = (byTable[u.tbl] ?? 0) + 1;
    }
    return byTable;
  };
  const addBeforeRow = db.prepare('INSERT INTO holder_move_before (reversal_id, tbl, row_json, at, deletion_seq) VALUES (?,?,?,?,?)');
  const addBefore = { run: (id, tbl, json, at) => addBeforeRow.run(id, tbl, json, at, deletionSeqNow()) };
  const beforeOf = db.prepare('SELECT tbl, row_json, deletion_seq, at FROM holder_move_before WHERE reversal_id = ? ORDER BY seq');
  const dropBefore = db.prepare('DELETE FROM holder_move_before WHERE reversal_id = ?');
  const dropOldBefore = db.prepare('DELETE FROM holder_move_before WHERE at < ?');
  const dropQuarantined = db.prepare('DELETE FROM holder_move_quarantine WHERE reversal_id = ?');
  const undoById = db.prepare('SELECT * FROM holder_move_undos WHERE id = ?');
  const undoPendingFor = db.prepare("SELECT id FROM holder_move_undos WHERE reversal_id = ? AND state = 'requested' AND requested_at > ?");
  const undoPendingAll = db.prepare("SELECT COUNT(*) AS n FROM holder_move_undos WHERE state = 'requested' AND requested_at > ?");
  /** A reversal of the same old key carried out after this one (the one in force), or undefined. */
  const newerReversal = (r) => db.prepare(`SELECT id FROM holder_move_reversals WHERE from_key = ? AND state = 'done' AND id != ?
    AND done_at >= ? ORDER BY done_at DESC LIMIT 1`).get(r.from_key, r.id, r.done_at);
  const lastReversalOf = db.prepare("SELECT to_key FROM holder_move_reversals WHERE from_key = ? AND state = 'done' ORDER BY done_at DESC LIMIT 1");
  const dropHold = db.prepare('DELETE FROM holder_move_holds WHERE from_key = ?');
  const receivedAt = db.prepare('SELECT MAX(moved_at) AS at FROM holder_moves WHERE to_key = ? AND by_operator = 0');
  const log = db.prepare('INSERT INTO holder_move_log (at, action, from_key, to_key, note) VALUES (?,?,?,?,?)');
  const unretire = db.prepare('DELETE FROM holder_moves WHERE from_key = ?');
  const retireBy = db.prepare('INSERT OR REPLACE INTO holder_moves (from_key, to_key, moved_at, by_operator) VALUES (?,?,?,1)');
  const reversalById = db.prepare('SELECT * FROM holder_move_reversals WHERE id = ?');
  const pendingFor = db.prepare("SELECT id FROM holder_move_reversals WHERE from_key = ? AND state = 'requested' AND requested_at > ?");
  /** A reversal waiting for the move INTO this key: the key is frozen until it is confirmed or dropped. */
  const pendingInto = db.prepare("SELECT id FROM holder_move_reversals WHERE to_key = ? AND state = 'requested' AND requested_at > ?");
  const dropOldQuarantine = db.prepare('DELETE FROM holder_move_quarantine WHERE at < ?');
  const pendingAll = db.prepare("SELECT COUNT(*) AS n FROM holder_move_reversals WHERE state = 'requested' AND requested_at > ?");
  const addReversal = db.prepare(`INSERT INTO holder_move_reversals (id, from_key, to_key, allow_to, hold_hours, note, requested_at, state)
    VALUES (?,?,?,?,?,?,?,'requested')`);
  const endReversal = db.prepare('UPDATE holder_move_reversals SET state = ?, done_at = ? WHERE id = ?');

  const parse = (s) => { try { return JSON.parse(s); } catch { return null; } };
  /** Why reversal `r` can't be undone now, or null. */
  const undoProblem = (r, now, acknowledge) => {
    if (!r || r.state !== 'done') return { status: 409, error: 'that reversal is not in force', code: 'no-reversal' };
    // A newer reversal of the same old key is in force: refused unless the operator names it.
    const newer = newerReversal(r);
    if (newer && acknowledge !== newer.id) {
      return { status: 409, error: 'a newer reversal of the same old key is in force; name it in acknowledge if you mean to undo this older one', code: 'newer-reversal', newer: newer.id };
    }
    // By the clock, not by the hourly sweep: the undo ends at the same instant as the ids the
    // reversal reserved (both QUARANTINE_TTL_MS after it), so nobody can take one of them in
    // between and then have the undo put it back over them (ninth review KH9-2).
    if (now - r.done_at >= QUARANTINE_TTL_MS || !db.prepare('SELECT 1 FROM holder_move_before WHERE reversal_id = ? LIMIT 1').get(r.id)) {
      return { status: 409, error: 'what that reversal took is no longer kept (30 days), so it can’t be undone', code: 'too-old' };
    }
    if (wasRetired(r.from_key) || !activeHold(r.from_key, now)) {
      return { status: 409, error: 'the old key moved on since the reversal (or its hold was released): reverse that move first, then undo this', code: 'moved-on' };
    }
    return null;
  };
  /** The hold on a key now, or null. */
  const activeHold = (from, now = Date.now()) => {
    const h = holdOf.get(from);
    return h && h.until > now ? h : null;
  };

  const waiting = (from, to) => {
    const staged = new Map(stagedFor.all(from, to).map((s) => [`${s.kind}\0${s.id}`, s]));
    let n = 0;
    const plan = [];
    for (const kind of KINDS) {
      for (const row of sealedOf[kind].all(from)) {
        const held = parse(row.sealed);
        const s = staged.get(`${kind}\0${row.id}`);
        if (!s || !held || s.was_iv !== held.iv) { n++; continue; }
        plan.push({ kind, id: row.id, box: parse(s.sealed) });
      }
    }
    return { waiting: n, plan };
  };

  /**
   * Why `to` can't receive a move from `from`, or null. A new key must hold nothing, except the
   * one the operator named for a hold (allowTo): the rightful holder's device may already have
   * saved something under it (a record made on a device that took the new backup file), and the
   * held move must still be able to finish. Record and licence ids are unique across holders, so
   * nothing collides.
   */
  const targetProblem = (from, toRaw, now = Date.now()) => {
    if (typeof toRaw !== 'string' || !HEX64.test(toRaw.trim())) return { status: 400, error: 'to must be the new holder key: 64 hexadecimal characters' };
    const to = storedHolderKey(toRaw.trim());
    if (to === from) return { status: 400, error: 'the new key is the same as the old one' };
    if (wasRetired(to)) return { status: 409, error: 'that key was retired by an earlier change of keys and can never be used again', code: 'key-retired' };
    const named = activeHold(from, now)?.allow_to === to;
    if (!named && holdsAnything(to)) return { status: 409, error: 'the new key already holds records; a change of keys moves everything to a key that holds nothing', code: 'target-not-empty' };
    return null;
  };

  const holdView = (h) => (h ? { allowTo: h.allow_to, ...(h.until < HOLD_OPEN ? { until: new Date(h.until).toISOString() } : {}) } : null);
  const untilOf = (h) => (h.until < HOLD_OPEN ? { until: new Date(h.until).toISOString() } : {});

  return {
    STAGE_MAX_ROWS,
    KEY_CHANGED,
    /** Whether this stored key was handed over (and so is refused everywhere). */
    isRetired: (stored) => !!stored && wasRetired(stored),

    /**
     * Whether a request under this stored key is refused by a hold (after a reversal): every
     * route but staging for, and moving to, the one new key the rightful holder named.
     * Returns null when allowed, or the 423 answer.
     */
    holdRefusal(stored, { method, path, body, movePath }) {
      const h = stored ? activeHold(stored) : null;
      if (!h) return null;
      // Reading its records and licences, as the site does a page at a time to seal them again
      // for allowTo (round 3 review, blocking 1: refusing reads left the rightful holder unable to
      // finish). Whoever holds the old key holds the old vault key too, and nothing can be added
      // under the old key during the hold, so this shows nobody anything they couldn't already open.
      if (method === 'GET' && READS_UNDER_HOLD.includes(path)) return null;
      const toRaw = body?.to;
      const isMove = path === movePath && (method === 'PUT' || method === 'POST');
      if (isMove && typeof toRaw === 'string' && HEX64.test(toRaw.trim()) && storedHolderKey(toRaw.trim()) === h.allow_to) return null;
      return {
        error: 'these records are held after a reversal by the operator: while held, this key may only finish the change of keys its holder asked for',
        code: 'on-hold',
        ...untilOf(h),
      };
    },

    stage(from, body) {
      const { to: toRaw, kind, rows } = body ?? {};
      const bad = targetProblem(from, toRaw, Date.now());
      if (bad) return bad;
      if (!KINDS.includes(kind)) return { status: 400, error: 'kind must be "records" or "licenses"' };
      if (!Array.isArray(rows) || rows.length === 0) return { status: 400, error: 'rows must be a list of { id, sealed }' };
      if (rows.length > STAGE_MAX_ROWS) return { status: 413, error: `at most ${STAGE_MAX_ROWS} rows per request` };
      const to = storedHolderKey(toRaw.trim());
      const rejected = [];
      let staged = 0;
      db.transaction(() => {
        dropOld.run(Date.now() - STAGE_TTL_MS);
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
          if (item.sealed.ct.length !== was.ct.length) { rejected.push({ id, reason: 'not the same size as the row it replaces: only the same contents may be sealed again' }); continue; }
          if (kid === null) kid = item.sealed.kid;
          else if (item.sealed.kid !== kid) { rejected.push({ id, reason: 'sealed with a different new vault key than the other rows of this change' }); continue; }
          stage.run(from, to, kind, id, was.iv, JSON.stringify(boxOf(item.sealed)), Date.now());
          staged++;
        }
      }).immediate();
      return { staged, rejected, waiting: waiting(from, to).waiting };
    },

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
        const now = Date.now();
        const bad = targetProblem(from, toRaw, now);
        if (bad) return bad;
        const hold = activeHold(from, now);
        if (hold && hold.allow_to !== to) {
          return { status: 423, error: 'after a reversal by the operator, this key may move only to the new key its holder named, for now', code: 'on-hold', ...untilOf(hold) };
        }
        // Copies kept for this key that the operator hasn't put back or closed yet: they can go
        // back only under this key (sealed for its vault key), so it can't move on until then.
        // Otherwise an app that had staged everything finished at once after the reversal and the
        // copy was stuck for good (tenth review KH10-2).
        const kept = openKeptFor.get(from).n;
        if (kept > 0) {
          return { status: 423, error: `VeilCore is putting ${kept} of this key’s records back first; try again later`, code: 'kept-copies', kept };
        }
        // The move into this key is waiting to be reversed: it can't move on meanwhile, or the
        // reversal would find the rows gone (round 3 review, K5).
        if (pendingInto.get(from, now - REVERSAL_EXPIRY_MS)) {
          return { status: 423, error: 'a reversal of the change of keys into this key is waiting for the operator', code: 'on-hold' };
        }
        // A hold the operator released: for a day more, the old key moves only to the key it named.
        const ended = holdOf.get(from);
        if (!hold && ended && ended.allow_to !== to && now < ended.until + MOVE_COOLDOWN_MS) {
          return { status: 429, error: 'a hold on this key was released less than a day ago; until a day has passed it can move only to the key the hold named', code: 'move-too-soon', until: new Date(ended.until + MOVE_COOLDOWN_MS).toISOString() };
        }
        const got = receivedAt.get(from)?.at;
        if (!hold && got && now - got < MOVE_COOLDOWN_MS) {
          return { status: 429, error: 'this key received a change of keys less than a day ago and can\'t change again yet', code: 'move-too-soon', until: new Date(got + MOVE_COOLDOWN_MS).toISOString() };
        }
        const w = waiting(from, to);
        if (w.waiting > 0) {
          return { status: 409, error: `${w.waiting} sealed row${w.waiting === 1 ? '' : 's'} not staged against what is held now; stage them, then move`, code: 'not-staged', waiting: w.waiting };
        }
        // Every row about to move, in every table, as it is now: what a reversal puts back.
        dropOldSnaps.run(now - REVERSAL_WINDOW_MS, now - REVERSAL_EXPIRY_MS);
        dropSnap.run(from);
        // Every row of the tables that are copied, kept-for-others ones too (holder-move-restore.js).
        for (const { tbl, row } of restorer.copyRowsOf(from)) snap.run(from, tbl, toJson(row), now);
        const counts = { records: 0, licenses: 0 };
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
     * Operator: ask for a reversal of the move away from `from` (stored form). `allowTo` (the
     * rightful holder's new key, stored form) and a `note` (who asked, how it was confirmed) are
     * required. Only within REVERSAL_WINDOW_MS of the move, while the rows haven't moved on.
     * Nothing changes until it is confirmed (confirmReversal), no sooner than REVERSAL_DELAY_MS.
     */
    requestReversal({ from, allowTo, holdHours, note } = {}, now = Date.now()) {
      if (holdHours !== undefined) return { status: 400, error: NO_HOURS };
      if (typeof from !== 'string' || !STORED.test(from)) return { status: 400, error: 'from must be the old key’s stored form, h1: and 64 hex characters' };
      if (typeof allowTo !== 'string' || !STORED.test(allowTo)) return { status: 400, error: 'allowTo is required: the rightful holder’s new key, stored form (h1: and 64 hex characters)' };
      if (typeof note !== 'string' || !note.trim() || note.length > 500) return { status: 400, error: 'note is required (who asked, how it was confirmed), at most 500 characters' };
      return db.transaction(() => {
        const m = movedTo.get(from);
        if (!m || m.by_operator) return { status: 404, error: 'no change of keys from that key', code: 'no-move' };
        if (now - m.moved_at > REVERSAL_WINDOW_MS) return { status: 409, error: 'that change of keys is too old to reverse', code: 'too-old' };
        if (movedTo.get(m.to_key)) return { status: 409, error: 'the rows have moved on from the key they went to; reverse that change first', code: 'moved-again' };
        if (allowTo === m.to_key || allowTo === from) return { status: 400, error: 'allowTo must be a new key, not one of the two in the change' };
        if (wasRetired(allowTo)) return { status: 409, error: 'that key was retired by an earlier change of keys and can never be used again', code: 'key-retired' };
        if (pendingFor.get(from, now - REVERSAL_EXPIRY_MS)) return { status: 409, error: 'a reversal of this change is already waiting', code: 'pending' };
        const id = `REV-${require('node:crypto').randomBytes(8).toString('hex').toUpperCase()}`;
        addReversal.run(id, from, m.to_key, allowTo, 0, note.trim(), now);
        log.run(now, 'reverse-requested', m.to_key, from, JSON.stringify({ id, allowTo, note: note.trim() }));
        return {
          requested: true,
          id,
          confirmAfter: new Date(now + REVERSAL_DELAY_MS).toISOString(),
          expiresAt: new Date(now + REVERSAL_EXPIRY_MS).toISOString(),
        };
      }).immediate();
    },

    /** Operator: cancel a reversal that is waiting. */
    cancelReversal(id, now = Date.now()) {
      const r = typeof id === 'string' ? reversalById.get(id) : undefined;
      if (!r || r.state !== 'requested') return { status: 404, error: 'no reversal waiting with that id' };
      endReversal.run('cancelled', now, id);
      log.run(now, 'reverse-cancelled', r.to_key, r.from_key, JSON.stringify({ id }));
      return { cancelled: true };
    },

    /**
     * Operator: carry out a reversal asked for at least REVERSAL_DELAY_MS ago. Every row the
     * receiving key holds goes into quarantine (kept, never deleted); every row of the snapshot
     * taken at the move goes back as it was, deletions and changes since undone; the receiving
     * key is retired; the old key is held for allowTo. Answers the true counts.
     */
    confirmReversal(id, now = Date.now()) {
      return db.transaction(() => {
        const r = typeof id === 'string' ? reversalById.get(id) : undefined;
        if (!r || r.state !== 'requested') return { status: 404, error: 'no reversal waiting with that id' };
        if (now - r.requested_at < REVERSAL_DELAY_MS) {
          return { status: 425, error: 'too early: a reversal is confirmed no sooner than an hour after it was asked for', code: 'too-early', confirmAfter: new Date(r.requested_at + REVERSAL_DELAY_MS).toISOString() };
        }
        if (now - r.requested_at > REVERSAL_EXPIRY_MS) {
          endReversal.run('expired', now, id);
          return { status: 410, error: 'this reversal was asked for too long ago; ask again', code: 'expired' };
        }
        const m = movedTo.get(r.from_key);
        if (!m || m.to_key !== r.to_key || m.by_operator) return { status: 409, error: 'the change of keys it names is no longer there', code: 'no-move' };
        if (movedTo.get(r.to_key)) return { status: 409, error: 'the rows have moved on from the key they went to; reverse that change first', code: 'moved-again' };
        const snapshot = snapOf.all(r.from_key);
        if (!snapshot.length) return { status: 409, error: 'no snapshot of that change is kept (too old)', code: 'too-old' };
        const before = { records: 0, licences: 0 };
        for (const s of snapshot) {
          if (s.tbl === 'records') before.records++;
          if (s.tbl === 'licenses') before.licences++;
        }
        // Back to the snapshot (holder-move-restore.js): the holder's own rows as they were at the
        // move, the holder's side of shared rows too; what anyone else wrote since stays. Every row
        // the receiving key holds now is kept in quarantine first, as it is (an undo puts it back).
        // As of when the copy was taken: a put-back cancels only what came after (deletion-log.js).
        const since = Math.min(...snapshot.map((s) => copySeq(s.deletion_seq, s.taken_at)));
        const res = restorer.restore({
          X: r.to_key,
          Y: r.from_key,
          since,
          copies: snapshot.map((s) => ({ tbl: s.tbl, row: fromJson(s.row_json) })),
          before: (tbl, row) => addBefore.run(id, tbl, toJson(row), now),
          removed: (tbl, row) => quarantine.run(id, r.to_key, tbl, toJson(row), now),
          ...reserving(now),
        });
        const restored = res.restored;
        const notRestored = keepUnrestored(id, r.from_key, res.unrestored, now, since);
        const keptForOthers = res.keptForOthers;
        const taken = { length: res.removed };
        const after = {
          records: db.prepare('SELECT COUNT(*) AS n FROM records WHERE holder_key = ?').get(r.from_key).n,
          licences: db.prepare('SELECT COUNT(*) AS n FROM licenses WHERE holder_key = ?').get(r.from_key).n,
        };
        unretire.run(r.from_key);
        retireBy.run(r.to_key, r.from_key, now);
        dropSnap.run(r.from_key);
        dropAllStaged.run(r.to_key);
        setHold.run(r.from_key, r.allow_to, HOLD_OPEN, now);
        endReversal.run('done', now, id);
        const out = {
          reversed: true,
          restoredRows: restored,
          ...(Object.keys(notRestored).length ? { notRestored } : {}),
          quarantinedRows: taken.length,
          ...(keptForOthers ? { keptForOthers } : {}),
          records: { atMove: before.records, now: after.records },
          licences: { atMove: before.licences, now: after.licences },
          hold: holdView(holdOf.get(r.from_key)),
        };
        log.run(now, 'reverse', r.to_key, r.from_key, JSON.stringify({ id, restoredRows: restored, notRestored, quarantinedRows: taken.length, keptForOthers }));
        return out;
      }).immediate();
    },

    /** Operator: point an active hold at a different new key, or change when it ends. Logged. */
    repointHold({ from, allowTo, holdHours, note } = {}, now = Date.now()) {
      if (holdHours !== undefined) return { status: 400, error: NO_HOURS };
      if (typeof from !== 'string' || !STORED.test(from)) return { status: 400, error: 'from must be a stored key, h1: and 64 hex characters' };
      if (typeof allowTo !== 'string' || !STORED.test(allowTo)) return { status: 400, error: 'allowTo must be a stored key, h1: and 64 hex characters' };
      if (typeof note !== 'string' || !note.trim() || note.length > 500) return { status: 400, error: 'note is required, at most 500 characters' };
      const h = activeHold(from, now);
      if (!h) return { status: 404, error: 'no hold on that key now' };
      // Never a key that was retired, or one of the two in the change (fifth review): the hold
      // would then let nobody finish, or let the leaver's key take the records back.
      if (wasRetired(allowTo)) return { status: 409, error: 'that key was retired by an earlier change of keys and can never be used again', code: 'key-retired' };
      if (allowTo === from || allowTo === lastReversalOf.get(from)?.to_key) return { status: 400, error: 'allowTo must be a new key, not one of the two in the change' };
      setHold.run(from, allowTo, h.until);
      log.run(now, 'hold-repointed', from, allowTo, JSON.stringify({ was: h.allow_to, note: note.trim() }));
      return { hold: holdView(holdOf.get(from)) };
    },

    /**
     * Operator: end a hold (the rightful holder gave up, or another way was agreed). Logged. For
     * MOVE_COOLDOWN_MS after, the old key can still move only to the key the hold named.
     */
    releaseHold({ from, note } = {}, now = Date.now()) {
      if (typeof from !== 'string' || !STORED.test(from)) return { status: 400, error: 'from must be a stored key, h1: and 64 hex characters' };
      if (typeof note !== 'string' || !note.trim() || note.length > 500) return { status: 400, error: 'note is required, at most 500 characters' };
      const h = activeHold(from, now);
      if (!h) return { status: 404, error: 'no hold on that key now' };
      // Not while a copy is kept for that key: once released, whoever has the old key could act
      // on it again, and the rightful holder couldn't move away (eleventh review KH11-1).
      const kept = openKeptFor.get(from).n;
      if (kept > 0) return { status: 409, error: `${kept} kept cop${kept === 1 ? 'y is' : 'ies are'} still open for that key: put them back or close them first`, code: 'kept-copies', kept };
      setHold.run(from, h.allow_to, now);
      log.run(now, 'hold-released', from, h.allow_to, JSON.stringify({ note: note.trim() }));
      return { released: true, onlyToUntil: new Date(now + MOVE_COOLDOWN_MS).toISOString() };
    },

    /**
     * Removes what is kept only for a while: staged boxes after 7 days, snapshots after 14 days
     * (no reversal is possible after that), quarantine 30 days after its reversal. The log stays.
     * Run hourly by server.js, and on every stage and move.
     */
    sweep(now = Date.now()) {
      return {
        staged: dropOld.run(now - STAGE_TTL_MS).changes,
        snapshots: dropOldSnaps.run(now - REVERSAL_WINDOW_MS, now - REVERSAL_EXPIRY_MS).changes,
        quarantine: dropOldQuarantine.run(now - QUARANTINE_TTL_MS).changes + dropOldBefore.run(now - QUARANTINE_TTL_MS).changes,
        reserved: dropOldReserved.run(now).changes,
        closedCopies: dropClosedCopies.run(now - CLOSED_COPY_TTL_MS).changes,
      };
    },

    /** Reversals, and undos of reversals, waiting for confirmation now (for /alerts). */
    pendingReversals: (now = Date.now()) => pendingAll.get(now - REVERSAL_EXPIRY_MS).n + undoPendingAll.get(now - REVERSAL_EXPIRY_MS).n,

    /** Copies that couldn't go back and are kept aside (for /alerts): the operator must look. */
    unrestored: () => unrestoredCount.get().n,

    /**
     * Copies closed in the last 24 hours (for /alerts, as a warning): a close is quiet otherwise,
     * so whoever watches sees one made with a leaked operator token (eleventh review).
     */
    recentlyClosed: (now = Date.now()) =>
      closedSince.get(now - CLOSED_WARN_MS).n,

    /** Whether a save of this id must be refused: a restore removed it and may put it back. */
    isReserved: (tbl, id, now = Date.now()) => typeof id === 'string' && !!reservedId.get(tbl, id, now),

    /** Operator: the copies kept aside, oldest first (stored keys, never keys). */
    unrestoredList() {
      return db.prepare('SELECT seq, action_id, for_key, tbl, row_json, reason, at, closed_at FROM holder_move_unrestored ORDER BY seq').all()
        .map((u) => ({
          seq: u.seq, action: u.action_id, for: u.for_key, table: u.tbl, row: fromJson(u.row_json), reason: u.reason,
          at: new Date(u.at).toISOString(), ...(u.closed_at ? { closedAt: new Date(u.closed_at).toISOString() } : {}),
        }));
    },

    /**
     * Operator: close a kept copy that can't or won't go back (deleted since, moved on, reversed
     * since, or decided otherwise), with a note; logged. It leaves /alerts, no longer holds its key
     * or its id, and is kept 30 more days (CLOSED_COPY_TTL_MS) before the sweep deletes it. Its id
     * is free again unless a later restore still has it reserved; then it is free at that
     * reservation's end date.
     */
    closeUnrestored({ seq, note } = {}, now = Date.now()) {
      if (typeof note !== 'string' || !note.trim() || note.length > 500) return { status: 400, error: 'note is required, at most 500 characters' };
      return db.transaction(() => {
        const u = db.prepare('SELECT * FROM holder_move_unrestored WHERE seq = ?').get(Number(seq));
        if (!u) return { status: 404, error: 'no copy kept aside with that number' };
        if (u.closed_at) return { closed: true, already: true, deleteAfter: new Date(u.closed_at + CLOSED_COPY_TTL_MS).toISOString() };
        db.prepare('UPDATE holder_move_unrestored SET closed_at = ? WHERE seq = ?').run(now, u.seq);
        const row = fromJson(u.row_json);
        if (RESERVE_IDS_OF.includes(u.tbl) && typeof row?.id === 'string') endOpenHold(u.tbl, row.id, now);
        log.run(now, 'unrestored-closed', u.for_key, u.for_key, JSON.stringify({ seq: u.seq, table: u.tbl, id: row?.id ?? null, note: note.trim() }));
        return { closed: true, deleteAfter: new Date(now + CLOSED_COPY_TTL_MS).toISOString() };
      }).immediate();
    },

    /**
     * Operator: put one kept copy back, once its key is free (after you moved or removed whatever
     * took it), with a note; logged. Answers 409 while the key is still taken; nothing changes.
     * On success the copy leaves the unrestored table.
     */
    putBackUnrestored({ seq, note } = {}, now = Date.now()) {
      if (typeof note !== 'string' || !note.trim() || note.length > 500) return { status: 400, error: 'note is required, at most 500 characters' };
      return db.transaction(() => {
        const u = db.prepare('SELECT * FROM holder_move_unrestored WHERE seq = ?').get(Number(seq));
        if (!u) return { status: 404, error: 'no copy kept aside with that number' };
        if (u.closed_at) return { status: 409, error: 'that copy was closed', code: 'closed' };
        // Only under the key it was kept for, and only while that key hasn't moved on. Its box is
        // sealed for that key's vault key: under a newer key it couldn't be opened, every later
        // save of the holder would be refused (one vault key per holder), and the holder couldn't
        // change keys again (ninth review). Nor after a reversal by the operator: then which side
        // it belongs to is the operator's call (KH9-6). So put kept copies back before the
        // association finishes its change of keys (docs/reverse-a-key-change.md).
        const m = movedTo.get(u.for_key);
        if (m?.by_operator) {
          return { status: 409, error: 'the key it was kept for was reversed by the operator since: decide which side it belongs to', code: 'reversed-since' };
        }
        if (m) {
          return { status: 409, error: 'the key it was kept for has changed keys since, and the copy is sealed for the old one: it can’t go back automatically', code: 'moved-on' };
        }
        const row = fromJson(u.row_json);
        // Without a kept number, its time is when it was set aside (later than its copy): the number
        // then is at least the copy's, so it cancels no more than its copy would.
        const res = restorer.putBackOne(u.tbl, row, copySeq(u.deletion_seq, u.at));
        if (!res.ok) return { status: 409, error: `it still can’t go back: ${res.reason}`, code: res.code };
        db.prepare('DELETE FROM holder_move_unrestored WHERE seq = ?').run(u.seq);
        if (RESERVE_IDS_OF.includes(u.tbl) && row?.id) endOpenHold(u.tbl, row.id, now);
        log.run(now, 'unrestored-put-back', u.for_key, u.for_key, JSON.stringify({ seq: u.seq, table: u.tbl, id: row?.id ?? null, note: note.trim() }));
        return { putBack: true, table: u.tbl };
      }).immediate();
    },

    /** Holds still open after HOLD_ALERT_MS (for /alerts): someone should finish or release them. */
    oldHolds: (now = Date.now()) => oldHolds.get(HOLD_OPEN, now - HOLD_ALERT_MS).n,

    /**
     * Operator: ask to undo a reversal made by mistake (fifth review: a wrong reversal retired the
     * rightful holder's new key for good and quarantined what they made, with no way back).
     * Only while its quarantine is kept (30 days) and the old key is still held, unmoved. If the
     * wrong party already finished their move, reverse that move first; the old key is then held
     * again. Nothing changes until confirmUndo, no sooner than an hour later; /alerts shows it.
     */
    requestUndo({ reversal, to, acknowledge, note } = {}, now = Date.now()) {
      if (typeof note !== 'string' || !note.trim() || note.length > 500) return { status: 400, error: 'note is required (who asked, how it was confirmed), at most 500 characters' };
      if (typeof to !== 'string' || !STORED.test(to)) return { status: 400, error: 'to is required: the stored key (h1:…) that gets the records back', code: 'to-required' };
      return db.transaction(() => {
        const r = typeof reversal === 'string' ? reversalById.get(reversal) : undefined;
        if (!r || r.state !== 'done') return { status: 404, error: 'no reversal carried out with that id', code: 'no-reversal' };
        // The key the records go back to, named by the operator (sixth review: an undo of the
        // wrong reversal handed them back to the leaver). It must be the one this reversal took
        // them from.
        if (to !== r.to_key) return { status: 409, error: 'undoing this reversal gives the records back to a different key than the one you named; check the reversal id', code: 'to-mismatch', givesBackTo: r.to_key };
        const bad = undoProblem(r, now, acknowledge);
        if (bad) return bad;
        if (undoPendingFor.get(r.id, now - REVERSAL_EXPIRY_MS)) return { status: 409, error: 'an undo of this reversal is already waiting', code: 'pending' };
        const id = `UNDO-${require('node:crypto').randomBytes(8).toString('hex').toUpperCase()}`;
        db.prepare("INSERT INTO holder_move_undos (id, reversal_id, ack, note, requested_at, state) VALUES (?,?,?,?,?,'requested')").run(id, r.id, acknowledge ?? null, note.trim(), now);
        log.run(now, 'unreverse-requested', r.from_key, r.to_key, JSON.stringify({ id, reversal: r.id, ...(acknowledge ? { acknowledge } : {}), note: note.trim() }));
        return { requested: true, id, confirmAfter: new Date(now + REVERSAL_DELAY_MS).toISOString(), expiresAt: new Date(now + REVERSAL_EXPIRY_MS).toISOString() };
      }).immediate();
    },

    /** Operator: drop an undo that is waiting. */
    cancelUndo(id, now = Date.now()) {
      const u = typeof id === 'string' ? undoById.get(id) : undefined;
      if (!u || u.state !== 'requested') return { status: 404, error: 'no undo waiting with that id' };
      db.prepare("UPDATE holder_move_undos SET state = 'cancelled', done_at = ? WHERE id = ?").run(now, id);
      const r = reversalById.get(u.reversal_id);
      log.run(now, 'unreverse-cancelled', r.from_key, r.to_key, JSON.stringify({ id }));
      return { cancelled: true };
    },

    /**
     * Operator: carry out an undo asked for at least REVERSAL_DELAY_MS ago. What the old key holds
     * now goes into quarantine (and into a new snapshot, so this undo can itself be reversed in
     * the usual way); what the reversal quarantined goes back, as it was; rows the reversal kept
     * for others go back under the receiving key; that key is un-retired, the old key is retired
     * to it again, and the hold ends. Answers the true counts.
     */
    confirmUndo(id, now = Date.now()) {
      return db.transaction(() => {
        const u = typeof id === 'string' ? undoById.get(id) : undefined;
        if (!u || u.state !== 'requested') return { status: 404, error: 'no undo waiting with that id' };
        if (now - u.requested_at < REVERSAL_DELAY_MS) {
          return { status: 425, error: 'too early: an undo is confirmed no sooner than an hour after it was asked for', code: 'too-early', confirmAfter: new Date(u.requested_at + REVERSAL_DELAY_MS).toISOString() };
        }
        if (now - u.requested_at > REVERSAL_EXPIRY_MS) {
          db.prepare("UPDATE holder_move_undos SET state = 'expired', done_at = ? WHERE id = ?").run(now, id);
          return { status: 410, error: 'this undo was asked for too long ago; ask again', code: 'expired' };
        }
        const r = reversalById.get(u.reversal_id);
        const bad = undoProblem(r, now, u.ack ?? undefined);
        if (bad) return bad;
        const K = r.from_key;
        const N = r.to_key;
        const backRows = beforeOf.all(r.id);
        const back = backRows.map((q) => ({ tbl: q.tbl, row: fromJson(q.row_json) }));
        const since = backRows.length ? Math.min(...backRows.map((q) => copySeq(q.deletion_seq, q.at))) : 0;
        // Back to what the receiving key held when it was reversed, by the same restore a
        // reversal uses: what anyone else did during the hold stays. What the old key holds now is
        // kept as a new snapshot (all of it, kept-for-others rows too), so this undo can itself be
        // reversed the usual way, and what is removed is kept in quarantine.
        dropSnap.run(K);
        const res = restorer.restore({
          X: K,
          Y: N,
          since,
          copies: back,
          before: (tbl, row) => snap.run(K, tbl, toJson(row), now),
          removed: (tbl, row) => quarantine.run(id, K, tbl, toJson(row), now),
          ...reserving(now),
        });
        const restored = res.restored;
        const notRestored = keepUnrestored(id, N, res.unrestored, now, since);
        const current = { length: res.removed };
        const othersKept = { size: res.keptForOthers };
        // Only once everything is back or kept aside.
        dropBefore.run(r.id);
        dropQuarantined.run(r.id);
        unretire.run(N);
        db.prepare('INSERT OR REPLACE INTO holder_moves (from_key, to_key, moved_at, by_operator) VALUES (?,?,?,0)').run(K, N, now);
        dropHold.run(K);
        dropAllStaged.run(K);
        endReversal.run('undone', now, r.id);
        db.prepare("UPDATE holder_move_undos SET state = 'done', done_at = ? WHERE id = ?").run(now, id);
        const out = {
          undone: true,
          restoredRows: restored,
          ...(Object.keys(notRestored).length ? { notRestored } : {}),
          quarantinedRows: current.length,
          ...(othersKept.size ? { keptForOthers: othersKept.size } : {}),
          records: db.prepare('SELECT COUNT(*) AS n FROM records WHERE holder_key = ?').get(N).n,
          licences: db.prepare('SELECT COUNT(*) AS n FROM licenses WHERE holder_key = ?').get(N).n,
        };
        log.run(now, 'unreverse', K, N, JSON.stringify({ id, reversal: r.id, restoredRows: restored, notRestored, quarantinedRows: current.length }));
        return out;
      }).immediate();
    },

    /** Operator: changes staged from one old key, by new key, with counts and times. */
    stagedFrom(from) {
      if (typeof from !== 'string' || !STORED.test(from)) return { status: 400, error: 'from must be a stored key, h1: and 64 hex characters' };
      return {
        staged: db.prepare(`SELECT to_key AS "to", COUNT(*) AS rows, MIN(staged_at) AS first, MAX(staged_at) AS last
                            FROM holder_move_rows WHERE from_key = ? GROUP BY to_key ORDER BY first`).all(from)
          .map((r) => ({ ...r, first: new Date(r.first).toISOString(), last: new Date(r.last).toISOString() })),
        movedTo: movedTo.get(from)?.to_key ?? null,
        hold: holdView(activeHold(from)),
      };
    },

    /** Operator: the newest log entries, stored keys and times only. */
    logEntries(limit = 200) {
      return db.prepare('SELECT seq, at, action, from_key AS "from", to_key AS "to", note FROM holder_move_log ORDER BY seq DESC LIMIT ?')
        .all(Math.min(Math.max(Number(limit) || 200, 1), 1000))
        .map((r) => ({ ...r, at: new Date(r.at).toISOString(), note: r.note ? JSON.parse(r.note) : undefined }));
    },
  };
};

module.exports = {
  createHolderMove, MOVE_COLUMNS, STAGE_MAX_ROWS, KEY_CHANGED, MOVE_COOLDOWN_MS, REVERSAL_WINDOW_MS, REVERSAL_DELAY_MS,
  STAGE_TTL_MS, QUARANTINE_TTL_MS,
};
