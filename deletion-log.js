// What people deleted, kept so a restored backup can't bring it back (18 Dec 2026).
//
// The registry is one SQLite file. A backup is a copy of that file from up to a day before
// (backup.mjs), and a restore puts such a copy back (restore.mjs). Whatever a person deleted
// after that copy was made would come back with it: a record, an agreement, a lab report, a
// way in to their account copy. Deletions are the one kind of change that must survive a
// restore, so they are logged in a form that outlives the file:
//
//   1. Every delete a person asks for writes a row here in the same transaction as the delete:
//      a random entry id, the kind of thing, the ids that name it, and when. Never anything
//      the thing held (no body, name, proof code or holder key).
//   2. The off-site backup (backup.mjs) sends new rows to the backup bucket within seconds,
//      under deletions/, sealed to the same public key as the backups and signed with a key
//      kept in this database (so in every backup, never in the bucket by itself): someone
//      with only the bucket's upload key can't slip in deletions of their own.
//   3. A restore (restore.mjs) copies into the restored file every row it lacks: from the
//      bucket, checked against that signing key, and from the file it replaces if that still
//      opens (rows the bucket hadn't received yet). They arrive marked not applied.
//   4. On start-up, before the registry answers anything, every row not applied is applied
//      (applyPending, called from server.js), then marked. A row for something already gone
//      changes nothing, so applying twice is safe.
//
// Which rows a restored file lacks is exact, not guessed from clocks: a row is written in the
// same transaction as its delete, so a backup holds the row exactly when it holds the delete.
// A delete that is not in the backup is applied again; one that is, is not, so something
// deleted and later made again (the same notice posted again, say) is left alone.
//
// What this can't cover: a delete made in the seconds before the whole volume is lost, while
// the bucket can't be reached, is in neither place. GET /admin/backup shows how many rows are
// waiting to go and since when, and /alerts says `deletions-behind` after an hour.
//
// SPDX-License-Identifier: Apache-2.0

const { createHmac, randomBytes, timingSafeEqual } = require('node:crypto');
const { join } = require('node:path');
const { rmSync } = require('node:fs');

/** Rows are kept this long, then pruned: longer than any backup is kept (181 days). */
const KEEP_MS = 400 * 86_400_000;

const HEX = (n) => new RegExp(`^[0-9a-f]{${n}}$`);
const ANY_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
const HEX64 = HEX(64);
const LAB_ID = /^[A-Za-z0-9_-]{8,64}$/;

/**
 * The holder of a tombstone made again for a row a restore didn't bring back: a stored-digest
 * form (holder-key.js `h1:`) that no key hashes to, so the key migration leaves it alone and it
 * matches nobody.
 */
const NO_HOLDER = 'h1:none';

const tableExists = (db, name) => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name);

/**
 * What each kind is named by, and how it is deleted again. Each apply deletes by id alone,
 * whoever holds it now, and does what the live delete does beside the row itself.
 */
const KINDS = {
  /** DELETE /api/records: the record, its tombstone, timestamps, grant, notices, and a correction's link back. */
  record: {
    ref: (r) => (typeof r?.id === 'string' && ANY_ID.test(r.id) ? { id: r.id } : null),
    apply(db, { id }, at) {
      const row = tableExists(db, 'records') ? db.prepare('SELECT holder_key, body FROM records WHERE id = ?').get(id) : undefined;
      let fp = null;
      if (row) {
        let corrects = null;
        try {
          const b = JSON.parse(row.body);
          fp = typeof b.recordFingerprint === 'string' ? b.recordFingerprint : null;
          corrects = typeof b.supersedes?.recordId === 'string' ? b.supersedes.recordId : null;
        } catch {
          /* a malformed body is still deleted */
        }
        db.prepare('DELETE FROM records WHERE id = ?').run(id);
        if (corrects) {
          db.prepare(
            `UPDATE records SET body = json_remove(body, '$.supersededBy'), updated_at = ?
             WHERE id = ? AND holder_key = ? AND json_extract(body, '$.supersededBy') = ?`,
          ).run(at, corrects, row.holder_key, id);
        }
      }
      if (tableExists(db, 'record_timestamps')) db.prepare('DELETE FROM record_timestamps WHERE record_id = ?').run(id);
      if (tableExists(db, 'disclosure_grants')) db.prepare('DELETE FROM disclosure_grants WHERE record_id = ?').run(id);
      if (tableExists(db, 'license_notices')) db.prepare('DELETE FROM license_notices WHERE record_id = ?').run(id);
      // The tombstone keeps the id from being saved again. One that came back with the restore
      // stays as it is; one that didn't is made again, from the row when it came back. A record
      // made and deleted after the backup has no row to take a holder or proof code from: its
      // tombstone has neither (NO_HOLDER), and still refuses the id.
      if (tableExists(db, 'record_tombstones')) {
        db.prepare(
          `INSERT INTO record_tombstones (id, holder_key, fingerprint, deleted_at) VALUES (?, ?, ?, ?)
           ON CONFLICT(id) DO NOTHING`,
        ).run(id, row?.holder_key ?? NO_HOLDER, fp, at);
      }
    },
  },
  /** DELETE /api/licenses: the licence and its tombstone. */
  license: {
    ref: (r) => (typeof r?.id === 'string' && ANY_ID.test(r.id) ? { id: r.id } : null),
    apply(db, { id }, at) {
      const row = tableExists(db, 'licenses') ? db.prepare('SELECT holder_key FROM licenses WHERE id = ?').get(id) : undefined;
      if (row) db.prepare('DELETE FROM licenses WHERE id = ?').run(id);
      // Its tombstone, as for a record: from the row when it came back, otherwise with no holder.
      if (tableExists(db, 'license_tombstones')) {
        db.prepare('INSERT INTO license_tombstones (id, holder_key, deleted_at) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING').run(id, row?.holder_key ?? NO_HOLDER, at);
      }
    },
  },
  /** DELETE /api/records/:id/license-notices/:ref. */
  'license-notice': {
    ref: (r) =>
      typeof r?.recordId === 'string' && ANY_ID.test(r.recordId) && typeof r.ref === 'string' && HEX(32).test(r.ref)
        ? { recordId: r.recordId, ref: r.ref }
        : null,
    apply(db, { recordId, ref }) {
      if (tableExists(db, 'license_notices')) db.prepare('DELETE FROM license_notices WHERE record_id = ? AND ref = ?').run(recordId, ref);
    },
  },
  /** DELETE /lineage/descent/:child: a parentage proposal withdrawn. */
  'descent-proposal': {
    ref: (r) => (typeof r?.child === 'string' && HEX64.test(r.child) ? { child: r.child } : null),
    apply(db, { child }) {
      if (tableExists(db, 'descent_proposals')) db.prepare('DELETE FROM descent_proposals WHERE child = ?').run(child);
    },
  },
  /** DELETE /lineage/obligations/:record: released by its beneficiary. */
  obligation: {
    ref: (r) =>
      [r?.record, r?.obligation, r?.beneficiaryId].every((v) => typeof v === 'string' && HEX64.test(v))
        ? { record: r.record, obligation: r.obligation, beneficiaryId: r.beneficiaryId }
        : null,
    apply(db, { record, obligation, beneficiaryId }) {
      if (tableExists(db, 'obligations_v2')) {
        db.prepare('DELETE FROM obligations_v2 WHERE record = ? AND obligation = ? AND beneficiary_id = ?').run(record, obligation, beneficiaryId);
      }
    },
  },
  /** DELETE /transfers/:id/results/:resultId: removed by the sender, or withdrawn by the lab (its line stays). */
  'lab-result': {
    ref: (r) => (typeof r?.id === 'string' && LAB_ID.test(r.id) ? { id: r.id, withdrawn: r.withdrawn === true } : null),
    apply(db, { id, withdrawn }, at, ctx) {
      if (tableExists(db, 'lab_results')) {
        if (withdrawn) db.prepare('UPDATE lab_results SET withdrawn_at = ? WHERE id = ? AND withdrawn_at IS NULL').run(at, id);
        else db.prepare('DELETE FROM lab_results WHERE id = ?').run(id);
      }
      ctx.removeLabFile?.(id);
    },
  },
  /** DELETE of the account copy: the copy and every way in. */
  'account-copy': {
    ref: (r) => (typeof r?.id === 'string' && ANY_ID.test(r.id) ? { id: r.id } : null),
    apply(db, { id }) {
      if (tableExists(db, 'account_slots')) db.prepare('DELETE FROM account_slots WHERE copy_id = ?').run(id);
      if (tableExists(db, 'account_copies')) db.prepare('DELETE FROM account_copies WHERE copy_id = ?').run(id);
    },
  },
  /** One way in to the account copy, removed. */
  'account-slot': {
    ref: (r) => (typeof r?.id === 'string' && ANY_ID.test(r.id) ? { id: r.id } : null),
    apply(db, { id }) {
      if (tableExists(db, 'account_slots')) db.prepare('DELETE FROM account_slots WHERE slot_id = ?').run(id);
    },
  },
  /** A passkey copy of a backup, deleted. */
  'passkey-vault': {
    ref: (r) => (typeof r?.id === 'string' && ANY_ID.test(r.id) ? { id: r.id } : null),
    apply(db, { id }) {
      if (tableExists(db, 'passkey_vaults')) db.prepare('DELETE FROM passkey_vaults WHERE vault_id = ?').run(id);
    },
  },
};

/** The tables. Safe to call on any registry database, including a restored one being prepared. */
const ensureDeletionLog = (db) => {
  db.exec(`
    CREATE TABLE IF NOT EXISTS deletion_log (
      entry      TEXT PRIMARY KEY,
      kind       TEXT NOT NULL,
      ref        TEXT NOT NULL,
      at         INTEGER NOT NULL,
      shipped_at INTEGER,
      applied_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS deletion_log_unshipped ON deletion_log(shipped_at) WHERE shipped_at IS NULL;
    CREATE INDEX IF NOT EXISTS deletion_log_pending ON deletion_log(applied_at) WHERE applied_at IS NULL;
    CREATE TABLE IF NOT EXISTS deletion_log_meta (
      key   TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);
};

const meta = (db, key) => db.prepare('SELECT value FROM deletion_log_meta WHERE key = ?').get(key)?.value;

/**
 * The key the bucket's copies are signed with: made once, kept in this database, so in every
 * backup and nowhere else. Undefined in a database that has none (one from before this).
 */
const signingKeyOf = (db) => {
  if (!tableExists(db, 'deletion_log_meta')) return undefined;
  const v = meta(db, 'signing_key');
  return typeof v === 'string' && HEX64.test(v) ? Buffer.from(v, 'hex') : undefined;
};

/** Rows older than this were pruned from this database (they predate anything a backup could need). */
const prunedBeforeOf = (db) => {
  if (!tableExists(db, 'deletion_log_meta')) return 0;
  const n = Number(meta(db, 'pruned_before'));
  return Number.isSafeInteger(n) ? n : 0;
};

/** One entry as it goes to the bucket: { e, k, r, at }. */
const entryOf = (row) => ({ e: row.entry, k: row.kind, r: JSON.parse(row.ref), at: row.at });

/** A batch's signature: HMAC-SHA-256 over the entries as sent. */
const signEntries = (key, entries) => createHmac('sha256', key).update(`veilcore/deletions/v1\n${JSON.stringify(entries)}`).digest('hex');

/** The text of one bucket object: the entries and their signature. */
const batchText = (key, entries) => JSON.stringify({ v: 1, entries, sig: signEntries(key, entries) });

/**
 * Read one bucket object's text: its entries if it is well formed and signed with `key`,
 * otherwise { error }. Never throws.
 */
const readBatch = (text, key) => {
  let b;
  try {
    b = JSON.parse(text);
  } catch {
    return { error: 'not JSON' };
  }
  if (!b || b.v !== 1 || !Array.isArray(b.entries) || typeof b.sig !== 'string' || !HEX64.test(b.sig)) return { error: 'not a deletions batch' };
  if (!key) return { error: 'the restored database has no signing key to check it with' };
  const want = Buffer.from(signEntries(key, b.entries), 'hex');
  if (!timingSafeEqual(want, Buffer.from(b.sig, 'hex'))) return { error: 'signature does not match' };
  return { entries: b.entries };
};

/** A well-formed entry, normalised; null otherwise. */
const cleanEntry = (x) => {
  if (!x || typeof x.e !== 'string' || !HEX(32).test(x.e) || !Number.isSafeInteger(x.at)) return null;
  const kind = KINDS[x.k];
  const ref = kind?.ref(x.r);
  return ref ? { entry: x.e, kind: x.k, ref, at: x.at } : null;
};

/**
 * Put entries into a (restored) database as not yet applied. Skips ones it has (by entry
 * id) and ones older than what it keeps (it held them once and pruned them). Returns how
 * many were added. Used by restore.mjs on the file before it goes live.
 */
const importEntries = (db, entries) => {
  ensureDeletionLog(db);
  const floor = prunedBeforeOf(db);
  const put = db.prepare(
    'INSERT INTO deletion_log (entry, kind, ref, at, shipped_at, applied_at) VALUES (?, ?, ?, ?, ?, NULL) ON CONFLICT(entry) DO NOTHING',
  );
  let added = 0;
  db.transaction(() => {
    for (const raw of entries) {
      const x = cleanEntry(raw);
      if (!x || x.at < floor) continue;
      // From the bucket it has been shipped already; from the replaced file maybe not, and the
      // next shipping run sends it (again is harmless: entries are deduplicated by id).
      added += put.run(x.entry, x.kind, JSON.stringify(x.ref), x.at, raw.shipped === true ? x.at : null).changes;
    }
  })();
  return added;
};

/** Every entry in a database file's log, for a restore to carry over from the file it replaces. */
const entriesIn = (db) =>
  tableExists(db, 'deletion_log')
    ? db.prepare('SELECT entry, kind, ref, at, shipped_at FROM deletion_log').all().map((r) => ({ ...entryOf(r), shipped: r.shipped_at !== null }))
    : [];

/**
 * The live log. `removeLabFile(id)` deletes a lab result's file (server.js knows the folder).
 * `onNote` is called after each note (backup.mjs sends soon).
 */
const setupDeletionLog = (db, { now = () => Date.now(), removeLabFile } = {}) => {
  ensureDeletionLog(db);
  if (!signingKeyOf(db)) {
    db.prepare("INSERT OR IGNORE INTO deletion_log_meta (key, value) VALUES ('signing_key', ?)").run(randomBytes(32).toString('hex'));
  }
  const insert = db.prepare('INSERT INTO deletion_log (entry, kind, ref, at, shipped_at, applied_at) VALUES (?, ?, ?, ?, NULL, ?)');
  const listeners = new Set();
  const ctx = { removeLabFile: removeLabFile ?? null };

  return {
    KINDS: Object.keys(KINDS),
    /**
     * Log one delete, already done. Call inside the delete's own transaction. Throws on an
     * unknown kind or a malformed ref: a delete that can't be logged must not happen silently.
     */
    note(kind, ref) {
      const k = KINDS[kind];
      const r = k?.ref(ref);
      if (!r) throw new Error(`deletion log: bad ${kind} entry`);
      const at = now();
      insert.run(randomBytes(16).toString('hex'), kind, JSON.stringify(r), at, at);
      for (const f of listeners) {
        try { f(); } catch { /* a listener never stops a delete */ }
      }
    },
    onNote(f) {
      listeners.add(f);
      return () => listeners.delete(f);
    },

    /**
     * Apply every row not applied yet (after a restore), oldest first, each in its own
     * transaction. Returns { applied, failed }; a row that fails stays pending and is tried at
     * the next start.
     */
    applyPending() {
      const rows = db.prepare('SELECT entry, kind, ref, at FROM deletion_log WHERE applied_at IS NULL ORDER BY at, entry').all();
      const mark = db.prepare('UPDATE deletion_log SET applied_at = ? WHERE entry = ?');
      let applied = 0;
      const failed = [];
      for (const row of rows) {
        const k = KINDS[row.kind];
        try {
          const ref = k?.ref(JSON.parse(row.ref));
          if (!ref) throw new Error('unknown kind or malformed ref');
          db.transaction(() => {
            k.apply(db, ref, row.at, ctx);
            mark.run(now(), row.entry);
          })();
          applied += 1;
        } catch (e) {
          failed.push({ entry: row.entry, kind: row.kind, error: e.message });
        }
      }
      return { applied, failed };
    },

    pendingCount: () => db.prepare('SELECT COUNT(*) AS n FROM deletion_log WHERE applied_at IS NULL').get().n,

    /** Rows not yet in the bucket, oldest first (at most `limit`). */
    unshipped(limit = 500) {
      return db.prepare('SELECT entry, kind, ref, at FROM deletion_log WHERE shipped_at IS NULL ORDER BY at, entry LIMIT ?').all(limit);
    },
    markShipped(entries, at = now()) {
      const m = db.prepare('UPDATE deletion_log SET shipped_at = ? WHERE entry = ? AND shipped_at IS NULL');
      db.transaction(() => {
        for (const e of entries) m.run(at, e);
      })();
    },
    /** The bucket object's text for these rows. */
    batchFor: (rows) => batchText(signingKeyOf(db), rows.map(entryOf)),
    /** How many rows wait to go, and since when (null when none). */
    waiting() {
      const r = db.prepare('SELECT COUNT(*) AS n, MIN(at) AS oldest FROM deletion_log WHERE shipped_at IS NULL').get();
      return { n: r.n, oldestAt: r.oldest ?? null };
    },
    /**
     * Drop applied rows older than KEEP_MS, and remember the cut: no backup is kept that long,
     * so no restore needs them, and a restore skips bucket entries older than the cut.
     */
    prune() {
      const cut = now() - KEEP_MS;
      db.transaction(() => {
        db.prepare('DELETE FROM deletion_log WHERE at < ? AND applied_at IS NOT NULL').run(cut);
        db.prepare(
          `INSERT INTO deletion_log_meta (key, value) VALUES ('pruned_before', ?)
           ON CONFLICT(key) DO UPDATE SET value = MAX(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER))`,
        ).run(String(cut));
      })();
    },
  };
};

/** A lab result file's remover for a folder (the same layout as lab-results.mjs folderFiles). */
const labFileRemover = (dir) => (dir ? (id) => LAB_ID.test(id) && rmSync(join(dir, id), { force: true }) : null);

module.exports = {
  setupDeletionLog,
  ensureDeletionLog,
  importEntries,
  entriesIn,
  readBatch,
  batchText,
  signingKeyOf,
  labFileRemover,
  KINDS,
  KEEP_MS,
};
