// What people deleted, kept so a restored backup can't bring it back (18 Dec 2026).
//
// The registry is one SQLite file. A backup is a copy of that file from up to a day before
// (backup.mjs), and a restore puts such a copy back (restore.mjs). Whatever a person deleted
// after that copy was made would come back with it: a record, an agreement, a lab report, a
// way in to their account copy, a field they stopped sharing. So those changes are logged in a
// form that outlives the file:
//
//   1. Every delete a person asks for, and every narrowing of what a record shares, writes a
//      row here in the same transaction: a random entry id, a sequence number, the kind of
//      thing, the ids that name it, and when. Never anything the thing held (no body, name,
//      proof code, shared value or holder key).
//   2. The off-site backup (backup.mjs) sends new rows to the backup bucket within seconds,
//      under deletions/, sealed to the same public key as the backups and signed with a key
//      kept in this database (so in every backup, never in the bucket by itself): someone
//      with only the bucket's upload key can't slip in deletions of their own. Each batch's
//      name says which sequence numbers it holds, so a restore can tell that none is missing.
//   3. A restore (restore.mjs) copies into the restored file every row it lacks: from the
//      bucket, checked against that signing key, and from the file it replaces if that still
//      opens (rows the bucket hadn't received yet). They arrive marked not applied.
//   4. On start-up, before the registry answers anything, every row not applied is applied
//      (applyPending, called from server.js), then marked. A row for something already gone
//      changes nothing, so applying twice is safe.
//
// Which rows a restored file lacks is exact, not guessed from clocks: a row is written in the
// same transaction as its change, so a backup holds the row exactly when it holds the change,
// and the sequence number says which rows came after the last one the backup knew was sent.
//
// Put back (review of PR #22). The operator's reversal of a change of keys, and putting back a
// kept copy, can put back a row someone deleted with a stolen key (holder-move-restore.js).
// Each such row writes a "put-back" entry for its id, with the log's number when the copy it came
// from was taken, sent like the others. A delete or narrowing numbered after that copy and before
// the put-back (what the thief did) is not applied again; one numbered before the copy (what the
// holder did) still is (review round 3). So a restore of an older backup
// does not delete the victim's record a second time.
//
// What this can't cover: a delete made in the seconds before the whole volume is lost, while
// the bucket can't be reached, is in neither place. GET /admin/backup shows how many rows are
// waiting to go and since when, and /alerts says `deletions-behind` after an hour. Nor other
// changes made after the backup (a key change, a closed prove request, a used invite link):
// those are undone by a restore, as everything else written since is.
//
// SPDX-License-Identifier: Apache-2.0

const { createHash, createHmac, randomBytes, timingSafeEqual } = require('node:crypto');
const { join } = require('node:path');
const { rmSync } = require('node:fs');

/**
 * Rows are kept this long once sent and applied, then pruned (review: 400 days was more than
 * needed). A restore never needs them: what it lacks is found by sequence number, from the
 * bucket, whose copies live as long as the backups do.
 */
const KEEP_MS = 30 * 86_400_000;
/** Pruning runs at most this often (server.js calls it on a timer). */
const PRUNE_EVERY_MS = 60 * 60_000;

const HEX = (n) => new RegExp(`^[0-9a-f]{${n}}$`);
const ANY_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
const HEX64 = HEX(64);
const LAB_ID = /^[A-Za-z0-9_-]{8,64}$/;
const TYPES = { anyId: ANY_ID, labId: LAB_ID, hex32: HEX(32), hex64: HEX64 };
/** Field types that may be logged as a hash when the id itself doesn't fit (never blocking the delete). */
const HASHABLE = new Set(['anyId', 'labId']);

/** An id that can't be logged as it is (too long, odd characters), as a one-way digest. */
const idHash = (s) => createHash('sha256').update(`veilcore:deleted-id:v1:${s}`, 'utf8').digest('hex');

/**
 * The holder of a tombstone made again for a row a restore didn't bring back: a stored-digest
 * form (holder-key.js `h1:`) that no key hashes to, so the key migration leaves it alone and it
 * matches nobody.
 */
const NO_HOLDER = 'h1:none';

const tableExists = (db, name) => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name);

/**
 * What each kind is named by (fields, each [name, type]), where a hashed id is looked up
 * (resolve: field -> [table, column]), and how it is done again. Each apply works by id alone,
 * whoever holds it now, and does what the live change does beside the row itself.
 */
const KINDS = {
  /** DELETE /api/records: the record, its tombstone, timestamps, grant, notices, and a correction's link back. */
  record: {
    fields: [['id', 'anyId']],
    resolve: { id: ['records', 'id'] },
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
    fields: [['id', 'anyId']],
    resolve: { id: ['licenses', 'id'] },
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
    fields: [['recordId', 'anyId'], ['ref', 'hex32']],
    resolve: { recordId: ['license_notices', 'record_id'] },
    apply(db, { recordId, ref }) {
      if (tableExists(db, 'license_notices')) db.prepare('DELETE FROM license_notices WHERE record_id = ? AND ref = ?').run(recordId, ref);
    },
  },
  /**
   * PUT /api/records/:id/disclosure that stops sharing something (a key taken away, or a shared
   * value changed). Done again it removes the record's grant altogether: fail closed. No values
   * are logged, so the old ones can't be put back from here; the holder's app sends its grant
   * again when it next compares (GET /api/disclosures).
   */
  disclosure: {
    fields: [['recordId', 'anyId']],
    resolve: { recordId: ['disclosure_grants', 'record_id'] },
    apply(db, { recordId }) {
      if (tableExists(db, 'disclosure_grants')) db.prepare('DELETE FROM disclosure_grants WHERE record_id = ?').run(recordId);
    },
  },
  /** DELETE /lineage/descent/:child: a parentage proposal withdrawn. */
  'descent-proposal': {
    fields: [['child', 'hex64']],
    apply(db, { child }) {
      if (tableExists(db, 'descent_proposals')) db.prepare('DELETE FROM descent_proposals WHERE child = ?').run(child);
    },
  },
  /** DELETE /lineage/obligations/:record: released by its beneficiary. */
  obligation: {
    fields: [['record', 'hex64'], ['obligation', 'hex64'], ['beneficiaryId', 'hex64']],
    apply(db, { record, obligation, beneficiaryId }) {
      if (tableExists(db, 'obligations_v2')) {
        db.prepare('DELETE FROM obligations_v2 WHERE record = ? AND obligation = ? AND beneficiary_id = ?').run(record, obligation, beneficiaryId);
      }
    },
  },
  /** DELETE /transfers/:id/results/:resultId: removed by the sender, or withdrawn by the lab (its line stays). */
  'lab-result': {
    fields: [['id', 'labId']],
    flags: ['withdrawn'],
    resolve: { id: ['lab_results', 'id'] },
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
    fields: [['id', 'anyId']],
    resolve: { id: ['account_copies', 'copy_id'] },
    apply(db, { id }) {
      if (tableExists(db, 'account_slots')) db.prepare('DELETE FROM account_slots WHERE copy_id = ?').run(id);
      if (tableExists(db, 'account_copies')) db.prepare('DELETE FROM account_copies WHERE copy_id = ?').run(id);
    },
  },
  /** One way in to the account copy, removed. */
  'account-slot': {
    fields: [['id', 'anyId']],
    resolve: { id: ['account_slots', 'slot_id'] },
    apply(db, { id }) {
      if (tableExists(db, 'account_slots')) db.prepare('DELETE FROM account_slots WHERE slot_id = ?').run(id);
    },
  },
  /** A passkey copy of a backup, deleted. */
  'passkey-vault': {
    fields: [['id', 'anyId']],
    resolve: { id: ['passkey_vaults', 'vault_id'] },
    apply(db, { id }) {
      if (tableExists(db, 'passkey_vaults')) db.prepare('DELETE FROM passkey_vaults WHERE vault_id = ?').run(id);
    },
  },
};

/**
 * A ref, checked and in a fixed shape (so two refs to the same thing are the same text). Each
 * field is the id itself, or (`<name>Hash`, 64 hex) its digest. With `hashOdd`, an id that
 * doesn't fit is logged as its digest instead of refusing (note(): a delete is never blocked).
 */
const refFor = (kind, r, { hashOdd = false } = {}) => {
  const k = KINDS[kind];
  if (!k || !r || typeof r !== 'object') return null;
  const out = {};
  for (const [name, type] of k.fields) {
    const v = r[name];
    if (typeof v === 'string' && TYPES[type].test(v)) out[name] = v;
    else if (hashOdd && HASHABLE.has(type) && typeof v === 'string' && v.length > 0) out[`${name}Hash`] = idHash(v);
    else if (HASHABLE.has(type) && typeof r[`${name}Hash`] === 'string' && HEX64.test(r[`${name}Hash`])) out[`${name}Hash`] = r[`${name}Hash`];
    else return null;
  }
  for (const f of k.flags ?? []) out[f] = r[f] === true;
  return out;
};

/** What a ref is about, as one text: put-backs and deletes of the same thing compare equal. */
const targetOf = (kind, ref) => `${kind}:${JSON.stringify(ref)}`;

/**
 * A put-back entry's ref: { k, r, since } naming the thing put back, and the log's number when
 * the copy it came from was taken. It cancels only deletes and narrowings of that thing numbered
 * after `since` and before itself: what a thief did between the copy and the put-back. What the
 * holder did before the copy was taken stays done (review round 3).
 */
const putBackRef = (r) => {
  if (!r || typeof r.k !== 'string' || r.k === 'put-back' || !KINDS[r.k]) return null;
  const inner = refFor(r.k, r.r);
  const since = r.since === undefined ? 0 : r.since;
  if (!Number.isSafeInteger(since) || since < 0) return null;
  return inner ? { k: r.k, r: inner, since } : null;
};

/** Any kind's ref, the put-back kind included. */
const anyRef = (kind, r, opts) => (kind === 'put-back' ? putBackRef(r) : refFor(kind, r, opts));
/** The target of an entry: for a put-back, the thing it put back. */
const entryTarget = (kind, ref) => (kind === 'put-back' ? targetOf(ref.k, ref.r) : targetOf(kind, ref));

/**
 * The rows a change of keys' reversal or an operator's put-back can put back, as the entry that
 * names each (holder-move-restore.js calls it). Null for a table with no matching kind.
 */
const putBackFor = (table, row) => {
  if (!row) return null;
  const m = {
    records: () => ({ k: 'record', r: { id: row.id } }),
    licenses: () => ({ k: 'license', r: { id: row.id } }),
    license_notices: () => ({ k: 'license-notice', r: { recordId: row.record_id, ref: row.ref } }),
    disclosure_grants: () => ({ k: 'disclosure', r: { recordId: row.record_id } }),
    obligations_v2: () => ({ k: 'obligation', r: { record: row.record, obligation: row.obligation, beneficiaryId: row.beneficiary_id } }),
  }[table];
  return m ? m() : null;
};

/** The tables. Safe to call on any registry database, including a restored one being prepared. */
const ensureDeletionLog = (db) => {
  db.exec(`
    CREATE TABLE IF NOT EXISTS deletion_log (
      entry      TEXT PRIMARY KEY,
      seq        INTEGER NOT NULL,
      kind       TEXT NOT NULL,
      ref        TEXT NOT NULL,
      target     TEXT NOT NULL,
      at         INTEGER NOT NULL,
      shipped_at INTEGER,
      applied_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS deletion_log_seq ON deletion_log(seq);
    CREATE INDEX IF NOT EXISTS deletion_log_target ON deletion_log(target, seq);
    CREATE INDEX IF NOT EXISTS deletion_log_unshipped ON deletion_log(shipped_at) WHERE shipped_at IS NULL;
    CREATE INDEX IF NOT EXISTS deletion_log_pending ON deletion_log(applied_at) WHERE applied_at IS NULL;
    CREATE TABLE IF NOT EXISTS deletion_log_meta (
      key   TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  `);
};

const meta = (db, key) => (tableExists(db, 'deletion_log_meta') ? db.prepare('SELECT value FROM deletion_log_meta WHERE key = ?').get(key)?.value : undefined);
const metaInt = (db, key) => {
  const n = Number(meta(db, key));
  return Number.isSafeInteger(n) ? n : 0;
};
/** Raise a counter in the meta table to at least `n` (never lowers it). */
const raiseMeta = (db, key, n) =>
  db.prepare(
    `INSERT INTO deletion_log_meta (key, value) VALUES (?, ?)
     ON CONFLICT(key) DO UPDATE SET value = MAX(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER))`,
  ).run(key, String(n));

/**
 * The key the bucket's copies are signed with: made once, kept in this database, so in every
 * backup and nowhere else. Undefined in a database that has none (one from before this).
 */
const signingKeyOf = (db) => {
  const v = meta(db, 'signing_key');
  return typeof v === 'string' && HEX64.test(v) ? Buffer.from(v, 'hex') : undefined;
};

/**
 * The highest sequence number this database knows reached the bucket: every number up to it was
 * logged before this copy was taken, so a restore needs only the batches after it. 0 if none.
 */
const lastShippedOf = (db) => metaInt(db, 'last_shipped_seq');

/** One entry as it goes to the bucket: { e, s, k, r, at }. */
const entryOf = (row) => ({ e: row.entry, s: row.seq, k: row.kind, r: JSON.parse(row.ref), at: row.at });

/** A batch's signature: HMAC-SHA-256 over its numbers and entries as sent. */
const signBatch = (key, from, to, entries) =>
  createHmac('sha256', key).update(`veilcore/deletions/v2\n${from}\n${to}\n${JSON.stringify(entries)}`).digest('hex');

/** The text of one bucket object: its range of sequence numbers, the entries and their signature. */
const batchText = (key, entries) => {
  const seqs = entries.map((e) => e.s);
  const from = Math.min(...seqs);
  const to = Math.max(...seqs);
  return JSON.stringify({ v: 2, from, to, entries, sig: signBatch(key, from, to, entries) });
};

/**
 * The head marker (review round 2): a small signed note of the highest number sent, uploaded
 * again with every send and every backup, so the newest is always recent. A restore needs it to
 * know the folder is the right one and how far the numbers must run, even for an old backup
 * whose own last batch has long expired from the bucket.
 */
const signHead = (key, head, at) => createHmac('sha256', key).update(`veilcore/deletions-head/v1\n${head}\n${at}`).digest('hex');
const markerText = (key, head, at) => JSON.stringify({ v: 1, head, at, sig: signHead(key, head, at) });
/** Read a head marker: { head, at } if signed with one of `keys`, otherwise { error }. Never throws. */
const readMarker = (text, keys) => {
  const list = (Array.isArray(keys) ? keys : [keys]).filter(Boolean);
  let m;
  try {
    m = JSON.parse(text);
  } catch {
    return { error: 'not JSON' };
  }
  if (!m || m.v !== 1 || !Number.isSafeInteger(m.head) || m.head < 0 || !Number.isSafeInteger(m.at) || typeof m.sig !== 'string' || !HEX64.test(m.sig)) {
    return { error: 'not a head marker' };
  }
  if (!list.length) return { error: 'no signing key to check it with', noKey: true };
  const ok = list.some((key) => timingSafeEqual(Buffer.from(signHead(key, m.head, m.at), 'hex'), Buffer.from(m.sig, 'hex')));
  return ok ? { head: m.head, at: m.at } : { error: 'signature does not match' };
};

/**
 * Read one bucket object's text: { entries, from, to } if it is well formed and signed with one
 * of `keys`, otherwise { error, noKey? }. Never throws.
 */
const readBatch = (text, keys) => {
  const list = (Array.isArray(keys) ? keys : [keys]).filter(Boolean);
  let b;
  try {
    b = JSON.parse(text);
  } catch {
    return { error: 'not JSON' };
  }
  if (!b || b.v !== 2 || !Array.isArray(b.entries) || !Number.isSafeInteger(b.from) || !Number.isSafeInteger(b.to) ||
    typeof b.sig !== 'string' || !HEX64.test(b.sig)) {
    return { error: 'not a deletions batch' };
  }
  if (!list.length) return { error: 'the restored database has no signing key to check it with', noKey: true };
  const ok = list.some((key) => timingSafeEqual(Buffer.from(signBatch(key, b.from, b.to, b.entries), 'hex'), Buffer.from(b.sig, 'hex')));
  if (!ok) return { error: 'signature does not match' };
  if (b.entries.some((e) => !Number.isSafeInteger(e?.s) || e.s < b.from || e.s > b.to)) return { error: 'an entry is outside the batch’s numbers' };
  return { entries: b.entries, from: b.from, to: b.to };
};

/** A well-formed entry, normalised; null otherwise. */
const cleanEntry = (x) => {
  if (!x || typeof x.e !== 'string' || !HEX(32).test(x.e) || !Number.isSafeInteger(x.at) || !Number.isSafeInteger(x.s) || x.s < 1) return null;
  if (x.k !== 'put-back' && !KINDS[x.k]) return null;
  const ref = anyRef(x.k, x.r);
  return ref ? { entry: x.e, seq: x.s, kind: x.k, ref, at: x.at } : null;
};

/**
 * Put entries into a (restored) database as not yet applied. Skips ones it has (by entry id)
 * and ones numbered at or below `floor`: by default the last number it knows was sent (logged
 * before it was copied, so already in it, or pruned from it long ago). A restore takes the floor
 * once, from the backup as restored, and passes it to every import (review round 2: an import
 * raises the database's own number, which must not move the floor for the next one). Returns how
 * many were added. Used by restore.mjs on the file before it goes live.
 */
const importEntries = (db, entries, { floor = lastShippedOf(db) } = {}) => {
  ensureDeletionLog(db);
  const put = db.prepare(
    `INSERT INTO deletion_log (entry, seq, kind, ref, target, at, shipped_at, applied_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, NULL) ON CONFLICT(entry) DO NOTHING`,
  );
  let added = 0;
  db.transaction(() => {
    let top = 0;
    let shippedTop = 0;
    for (const raw of entries) {
      const x = cleanEntry(raw);
      if (!x || x.seq <= floor) continue;
      // From the bucket it has been sent already; from the replaced file maybe not, and the next
      // sending run sends it (again is harmless: entries are deduplicated by id).
      const n = put.run(x.entry, x.seq, x.kind, JSON.stringify(x.ref), entryTarget(x.kind, x.ref), x.at, raw.shipped === true ? x.at : null).changes;
      added += n;
      top = Math.max(top, x.seq);
      if (raw.shipped === true) shippedTop = Math.max(shippedTop, x.seq);
    }
    // Numbers given out from here on come after every number seen, so none is used twice.
    if (top) raiseMeta(db, 'next_seq', top + 1);
    if (shippedTop) raiseMeta(db, 'last_shipped_seq', shippedTop);
  })();
  return added;
};

/** Every entry in a database file's log, for a restore to carry over from the file it replaces. */
const entriesIn = (db) =>
  tableExists(db, 'deletion_log')
    ? db.prepare('SELECT entry, seq, kind, ref, at, shipped_at FROM deletion_log ORDER BY seq').all().map((r) => ({ ...entryOf(r), shipped: r.shipped_at !== null }))
    : [];

/** Make the id-digest function available to SQL on this connection (for an id logged as a digest). */
const withIdHash = (db) => {
  try {
    db.function('veilcore_id_hash', { deterministic: true }, (s) => (typeof s === 'string' ? idHash(s) : null));
  } catch {
    /* already there */
  }
};

/**
 * Apply one entry. A field logged as a digest is looked up first (its table, by the digest of
 * each id there); one that matches nothing is skipped, as a delete of something already gone.
 */
const applyOne = (db, kind, ref, at, ctx) => {
  const k = KINDS[kind];
  const hashed = Object.keys(ref).filter((f) => f.endsWith('Hash'));
  if (!hashed.length) return k.apply(db, ref, at, ctx);
  withIdHash(db);
  let refs = [{ ...ref }];
  for (const hf of hashed) {
    const field = hf.slice(0, -4);
    const [table, column] = k.resolve?.[field] ?? [];
    const found = table && tableExists(db, table)
      ? db.prepare(`SELECT DISTINCT ${column} AS v FROM ${table} WHERE veilcore_id_hash(${column}) = ?`).pluck().all(ref[hf])
      : [];
    refs = refs.flatMap((r) => found.map((v) => {
      const { [hf]: _drop, ...rest } = r;
      return { ...rest, [field]: v };
    }));
  }
  for (const r of refs) k.apply(db, r, at, ctx);
};

/**
 * The live log. `removeLabFile(id)` deletes a lab result's file (server.js knows the folder).
 * `onNote` is called after each note (backup.mjs sends soon).
 */
const setupDeletionLog = (db, { now = () => Date.now(), removeLabFile } = {}) => {
  ensureDeletionLog(db);
  if (!signingKeyOf(db)) {
    db.prepare("INSERT OR IGNORE INTO deletion_log_meta (key, value) VALUES ('signing_key', ?)").run(randomBytes(32).toString('hex'));
  }
  db.prepare("INSERT OR IGNORE INTO deletion_log_meta (key, value) VALUES ('next_seq', '1')").run();
  // When this database first had the log: a copy taken before then is as of number 0 (seqAt).
  // (The real clock if `now` isn't ready yet: server.js sets this up before its own clock.)
  let startedAt;
  try { startedAt = now(); } catch { startedAt = Date.now(); }
  db.prepare("INSERT OR IGNORE INTO deletion_log_meta (key, value) VALUES ('started_at', ?)").run(String(startedAt));
  const insert = db.prepare(
    `INSERT INTO deletion_log (entry, seq, kind, ref, target, at, shipped_at, applied_at)
     VALUES (?, ?, ?, ?, ?, ?, NULL, ?)`,
  );
  const takeSeq = db.prepare(
    "UPDATE deletion_log_meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'next_seq' RETURNING CAST(value AS INTEGER) - 1 AS seq",
  );
  const listeners = new Set();
  const ctx = { removeLabFile: removeLabFile ?? null };
  const write = (kind, r) => {
    const at = now();
    db.transaction(() => {
      const { seq } = takeSeq.get();
      insert.run(randomBytes(16).toString('hex'), seq, kind, JSON.stringify(r), entryTarget(kind, r), at, at);
    })();
    for (const f of listeners) {
      try { f(); } catch { /* a listener never stops a delete */ }
    }
  };
  let lastPrune = -Infinity;

  return {
    KINDS: Object.keys(KINDS),
    /**
     * Log one change, already done. Call inside the change's own transaction. An id that doesn't
     * fit is logged as its digest, so a delete is never blocked by its id; only an unknown kind
     * (a mistake in this code) throws.
     */
    note(kind, ref) {
      if (!KINDS[kind]) throw new Error(`deletion log: unknown kind ${kind}`);
      const r = refFor(kind, ref, { hashOdd: true });
      if (!r) throw new Error(`deletion log: ${kind} entry without its ids`);
      write(kind, r);
    },
    /**
     * Log that a row was put back (a reversal of a change of keys, an operator's put-back): an
     * earlier delete of the same thing is then not applied again after a restore. A table with
     * no matching kind is ignored.
     */
    putBack(table, row, since = 0) {
      const p = putBackFor(table, row);
      const r = p && putBackRef({ k: p.k, r: refFor(p.k, p.r, { hashOdd: true }), since });
      if (r) write('put-back', r);
    },
    /** The last number given out so far (0 if none): what a copy taken now is as of. */
    currentSeq: () => Math.max(0, metaInt(db, 'next_seq') - 1),
    /**
     * The log's number at time `t` (ms), for a copy that didn't keep one: 0 before the log
     * existed; otherwise the highest number written at or before `t`, and never below the highest
     * number pruned since (rows go after 30 days; when they are gone this errs high, so a put-back
     * cancels less, never the holder's own earlier change).
     */
    seqAt(t) {
      if (!Number.isSafeInteger(t) || t < metaInt(db, 'started_at')) return 0;
      const live = db.prepare('SELECT MAX(seq) FROM deletion_log WHERE at <= ?').pluck().get(t) ?? 0;
      return Math.max(live, metaInt(db, 'pruned_seq'));
    },
    onNote(f) {
      listeners.add(f);
      return () => listeners.delete(f);
    },

    /**
     * Apply every row not applied yet (after a restore), in sequence order, each in its own
     * transaction. A delete with a later put-back of the same thing is marked done without being
     * applied; a put-back changes nothing by itself. Returns { applied, skipped, failed }; a row
     * that fails stays pending and is tried at the next start.
     */
    applyPending() {
      const rows = db.prepare('SELECT entry, seq, kind, ref, target, at FROM deletion_log WHERE applied_at IS NULL ORDER BY seq, entry').all();
      const mark = db.prepare('UPDATE deletion_log SET applied_at = ? WHERE entry = ?');
      // A later put-back of the same thing, from a copy taken before this change.
      const putBackAfter = db.prepare(
        "SELECT 1 FROM deletion_log WHERE target = ? AND kind = 'put-back' AND seq > ? AND COALESCE(json_extract(ref, '$.since'), 0) < ? LIMIT 1",
      );
      let applied = 0;
      let skipped = 0;
      const failed = [];
      for (const row of rows) {
        try {
          const ref = anyRef(row.kind, JSON.parse(row.ref));
          if (!ref) throw new Error('unknown kind or malformed ref');
          const skip = row.kind === 'put-back' || !!putBackAfter.get(row.target, row.seq, row.seq);
          db.transaction(() => {
            if (!skip) applyOne(db, row.kind, ref, row.at, ctx);
            mark.run(now(), row.entry);
          })();
          if (skip) skipped += 1;
          else applied += 1;
        } catch (e) {
          failed.push({ entry: row.entry, kind: row.kind, error: e.message });
        }
      }
      return { applied, skipped, failed };
    },

    pendingCount: () => db.prepare('SELECT COUNT(*) AS n FROM deletion_log WHERE applied_at IS NULL').get().n,

    /** Rows not yet in the bucket, in sequence order (at most `limit`). */
    unshipped(limit = 500) {
      return db.prepare('SELECT entry, seq, kind, ref, at FROM deletion_log WHERE shipped_at IS NULL ORDER BY seq, entry LIMIT ?').all(limit);
    },
    /** Mark these rows (by entry id) sent, and raise the last number known sent. */
    markShipped(entries, at = now()) {
      const m = db.prepare('UPDATE deletion_log SET shipped_at = ? WHERE entry = ? AND shipped_at IS NULL');
      const seqOf = db.prepare('SELECT seq FROM deletion_log WHERE entry = ?').pluck();
      db.transaction(() => {
        let top = 0;
        for (const e of entries) {
          m.run(at, e);
          top = Math.max(top, seqOf.get(e) ?? 0);
        }
        if (top) raiseMeta(db, 'last_shipped_seq', top);
      })();
    },
    /** The highest number known sent. */
    lastShipped: () => lastShippedOf(db),
    /** The head marker's text: the highest number known sent (or about to be, with `head`). */
    markerFor: (head = lastShippedOf(db), at = now()) => markerText(signingKeyOf(db), head, at),
    /** The bucket object for these rows: { text, from, to }. */
    batchFor(rows) {
      const entries = rows.map(entryOf);
      const text = batchText(signingKeyOf(db), entries);
      const { from, to } = JSON.parse(text);
      return { text, from, to };
    },
    /** How many rows wait to go, and since when (null when none). */
    waiting() {
      const r = db.prepare('SELECT COUNT(*) AS n, MIN(at) AS oldest FROM deletion_log WHERE shipped_at IS NULL').get();
      return { n: r.n, oldestAt: r.oldest ?? null };
    },
    /**
     * Drop rows written more than KEEP_MS ago that are both sent and applied (never one still to
     * send). At most once an hour unless `force`.
     */
    prune({ force = false } = {}) {
      const t = now();
      if (!force && t - lastPrune < PRUNE_EVERY_MS) return 0;
      lastPrune = t;
      return db.transaction(() => {
        const cond = 'at < ? AND applied_at IS NOT NULL AND shipped_at IS NOT NULL';
        const top = db.prepare(`SELECT MAX(seq) FROM deletion_log WHERE ${cond}`).pluck().get(t - KEEP_MS);
        if (top) raiseMeta(db, 'pruned_seq', top);
        return db.prepare(`DELETE FROM deletion_log WHERE ${cond}`).run(t - KEEP_MS).changes;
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
  markerText,
  readMarker,
  raiseMeta,
  signingKeyOf,
  lastShippedOf,
  labFileRemover,
  putBackFor,
  idHash,
  KINDS,
  KEEP_MS,
  PRUNE_EVERY_MS,
};
