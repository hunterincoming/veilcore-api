// Putting a holder's rows back after a change of keys (holder-move.js: a reversal, or an undo of
// one). Seventh review (4 Dec 2026): earlier rounds copied rows out and put them back by rowid,
// and guessed case by case which parts someone else had changed. SQLite reuses freed rowids, so a
// row could fail to go back and its last copy was then deleted; and every guess that was missed
// (a lab's arrival details, a royalty accepted between two reversals) was wiped.
//
// Now there is one table, OWNERSHIP, that says for every table a change of keys touches, and for
// every column in it, whose it is. Rows are matched on each table's own key (never rowid). Putting
// a holder's rows back to a copy (restore) changes only the columns that belong to the holder's
// side, and only on rows where that side is the holder's; every other column stays exactly as it
// is now, whoever wrote it. A row that can't go back is never dropped: it is kept in
// holder_move_unrestored, and /alerts says so, until the operator deals with it.
//
// Why not have rows point at a stable holder id instead of the key's digest, so a change of keys
// only changes one mapping row (the "indirection" design)? Considered, and not chosen; see
// docs/reverse-a-key-change.md "Design". In short: a reversal still has to undo what the leaver did
// to the holder's own rows (records deleted or changed), so copies and a restore are needed either
// way; and the mapping would have to be read by every one of about seventy places across six
// modules that match rows by the key's digest today, where one missed place silently shows a
// holder nothing, or keeps answering an old key. This file is the part that was wrong, made
// complete and checked by a property test (test/holder-move-property.test.mjs).
//
// SPDX-License-Identifier: Apache-2.0

/**
 * Who owns each column, for every table that names a holder.
 *   kind 'own'     the holder's own rows: put back to the copy (records, licences and the like);
 *   kind 'shared'  rows with two parties (a delivery, a royalty): only the holder's side goes back;
 *   kind 'follow'  rows that only follow whoever holds the key, written by others or by the
 *                  system (billing from the payment provider, the timestamp queue): never copied
 *                  or put back, only moved to the key in control.
 *   holderCols     each column naming a party, and which owner label that party's columns carry.
 *   columns        every other column: 'key' (part of the table's own key), a party label (that
 *                  party's), 'system' (this registry's own bookkeeping, kept as it is now), or
 *                  'paddle' (the payment provider's, kept as it is now).
 *   othersInJson   paths inside a holder's JSON column that someone else writes: kept as now.
 * holder-move-restore.test.mjs checks that every column of every such table is listed here, so
 * a column added later can't be missed.
 */
const OWNERSHIP = {
  records: {
    kind: 'own',
    key: ['id'],
    holderCols: { holder_key: 'holder' },
    columns: { id: 'key', body: 'holder', updated_at: 'holder', first_seen: 'holder', correction_conflict: 'holder' },
    // The claimant of a delivery writes its note into the sender's record (lineage/transfer.mjs).
    othersInJson: { body: ['$.attestation'] },
  },
  licenses: {
    kind: 'own',
    key: ['id'],
    holderCols: { holder_key: 'holder' },
    columns: { id: 'key', record_id: 'holder', body: 'holder', updated_at: 'holder' },
  },
  disclosure_grants: {
    kind: 'own',
    key: ['record_id'],
    holderCols: { holder_key: 'holder' },
    columns: { record_id: 'key', show: 'holder', updated_at: 'holder', grant_values: 'holder', for_fingerprint: 'holder' },
  },
  license_notices: {
    kind: 'own',
    key: ['record_id', 'ref'],
    holderCols: { holder_key: 'holder' },
    columns: {
      record_id: 'key', ref: 'key', kind: 'holder', day: 'holder', updated_at: 'holder', statement: 'holder',
      breach_at: 'holder', revoked_at: 'holder', line_sig: 'holder',
    },
  },
  // A tombstone keeps a deleted id reserved: a restore removes one only when it puts that very
  // id back in the same go (eighth review: a restore never releases what must stay reserved).
  record_tombstones: {
    kind: 'own',
    key: ['id'],
    holderCols: { holder_key: 'holder' },
    columns: { id: 'key', fingerprint: 'holder', deleted_at: 'holder' },
    reservesFor: { table: 'records', column: 'id' },
  },
  license_tombstones: {
    kind: 'own',
    key: ['id'],
    holderCols: { holder_key: 'holder' },
    columns: { id: 'key', deleted_at: 'holder' },
    reservesFor: { table: 'licenses', column: 'id' },
  },
  // The first holder of a proof code keeps it reserved for good: never removed by a restore. A
  // row a restore would otherwise remove stays, naming the retired key (eighth review KH8-1: a
  // stranger took the proof code during a hold, and the undo couldn't put the record back).
  fingerprint_holders: {
    kind: 'own',
    key: ['fingerprint'],
    holderCols: { holder_key: 'holder' },
    columns: { fingerprint: 'key', first_at: 'holder' },
    neverRemove: true,
  },
  transfers: {
    kind: 'shared',
    key: ['id'],
    holderCols: { from_holder: 'sender', claimed_by: 'recipient' },
    columns: {
      id: 'key',
      source_record: 'sender', to_handle: 'sender', claim_code: 'sender', created_at: 'sender', terms_hash: 'sender',
      quantity: 'sender', note: 'sender', source_fingerprint: 'sender', offer_sealed: 'sender',
      sample_custody: 'sender', sample_custody_sealed: 'sender',
      claimed_at: 'recipient', received_record: 'recipient', receipt_attestation_id: 'recipient',
      arrival_custody: 'recipient', arrival_custody_sealed: 'recipient',
      custody_removed: 'system',
    },
  },
  obligations_v2: {
    kind: 'shared',
    key: ['record', 'obligation', 'beneficiary_id'],
    // The record's holder accepts (status) and is not named in the row: always the other party.
    holderCols: { beneficiary_key: 'beneficiary' },
    columns: { record: 'key', obligation: 'key', beneficiary_id: 'key', created_at: 'beneficiary', status: 'record-holder' },
    // Made since the copy: someone else's too once the record's holder (not named in the row)
    // accepted it. A proposal nobody acted on is only the proposer's.
    actedOnByOthers: (row, mine, holderOfRecord) => row.status === 'open' && !!holderOfRecord(row.record) && !mine.has(holderOfRecord(row.record)),
  },
  // Paid plans follow the key, and a plan change from the payment provider during a hold
  // survives (seventh review). A plan bought by whoever held the key after the copy was taken
  // (a leaver, during the window) stays with that key, not handed to the holder (eighth
  // review): copied only to know which rows were there (onlyCopiedFollow).
  billing_ids: {
    kind: 'follow',
    onlyCopiedFollow: true,
    key: ['id_digest'],
    holderCols: { holder_key: 'holder' },
    columns: { id_digest: 'paddle', created_at: 'paddle' },
  },
  billing_plans: {
    kind: 'follow',
    onlyCopiedFollow: true,
    key: ['subscription_id'],
    holderCols: { holder_key: 'holder' },
    columns: {
      subscription_id: 'paddle', plan: 'paddle', status: 'paddle', period_end: 'paddle', past_due_since: 'paddle',
      paid_through: 'paddle', occurred_at: 'paddle', updated_at: 'paddle',
    },
  },
  billing_grandfathered: { kind: 'follow', holderCols: { holder_key: 'holder' }, columns: { cap: 'system' } },
  // What counted against a free allowance follows only as the copy had it, like plans: records
  // the key that took over counted during the window stay counted against that key, not the
  // holder's (ninth review KH9-10: a leaver used up the association's free allowance with records
  // the reversal then took away).
  billing_counted: { kind: 'follow', onlyCopiedFollow: true, key: ['id_digest'], holderCols: { holder_key: 'holder' }, columns: { id_digest: 'system', free: 'system' } },
  billing_free_corrections: { kind: 'follow', onlyCopiedFollow: true, key: ['target_digest'], holderCols: { holder_key: 'holder' }, columns: { target_digest: 'system' } },
  record_timestamps: {
    kind: 'follow',
    holderCols: { holder: 'holder' },
    columns: {
      commitment: 'system', tsa_url: 'system', record_id: 'system', state: 'system', queued_at: 'system', attempts: 'system',
      tried_at: 'system', error: 'system', token: 'system', tsa_qualified: 'system', gen_time: 'system', signer: 'system',
    },
  },
  record_timestamp_usage: { kind: 'follow', holderCols: { holder: 'holder' }, columns: { tsa_url: 'system', at: 'system' } },
  // A lab's uploads, counted per receiving key for its daily limit (lineage/lab-results.mjs):
  // they follow the lab's key, so a change of keys doesn't reset the limit (eighth review).
  lab_results: {
    kind: 'follow',
    holderCols: { receiver: 'holder' },
    columns: {
      id: 'system', transfer_id: 'system', size: 'system', sha256: 'system', attestation_id: 'system',
      created_at: 'system', replaces: 'system', withdrawn_at: 'system',
    },
  },
};
/** Own tables whose removed rows keep their id reserved while the copy is kept (holder_move_reserved). */
const RESERVE_IDS_OF = ['records', 'licenses'];
/** Put back in this order, so the records trigger finds each first holder already there. */
const INSERT_FIRST = ['fingerprint_holders'];

const toJson = (row) => JSON.stringify(row, (_k, v) => (Buffer.isBuffer(v) ? { type: 'Buffer', data: [...v] } : v));
const fromJson = (s) => {
  try {
    return JSON.parse(s, (_k, v) => (v && typeof v === 'object' && v.type === 'Buffer' && Array.isArray(v.data) ? Buffer.from(v.data) : v));
  } catch {
    return null;
  }
};

/**
 * `onPutBack(table, row, since)` is told every row put back, with the deletion log's number when
 * its copy was taken (deletion-log.js putBack): a delete or narrowing of it made after the copy
 * (with a stolen key) is then not applied again if an older backup is ever restored; one made
 * before the copy (the holder's own) still is.
 */
const createRestore = (db, { onPutBack = () => {} } = {}) => {
  const tableNames = () => new Set(db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((t) => t.name));
  const columnsOf = (t) => db.prepare(`SELECT name FROM pragma_table_info('${t}')`).all().map((c) => c.name);
  /** The tables in OWNERSHIP that exist now, with the columns they have. */
  const present = () => {
    const now = tableNames();
    return Object.entries(OWNERSHIP).filter(([t]) => now.has(t)).map(([t, o]) => ({ t, o, cols: columnsOf(t) }));
  };
  const recordHolder = db.prepare("SELECT holder_key FROM records WHERE json_extract(body, '$.recordFingerprint') = ? LIMIT 1");
  const holderOfRecord = (fingerprint) => recordHolder.get(fingerprint)?.holder_key;
  const nkOf = (o, row) => JSON.stringify(o.key.map((k) => row[k]));
  const whereKey = (o) => o.key.map((k) => `${k} IS ?`).join(' AND ');
  const keyVals = (o, row) => o.key.map((k) => row[k]);
  const rowsNaming = (t, o, who) => {
    const hc = Object.keys(o.holderCols);
    return db.prepare(`SELECT * FROM ${t} WHERE ${hc.map((c) => `${c} = ?`).join(' OR ')}`).all(...hc.map(() => who));
  };

  /** Every row naming `who`, in the tables that are copied (own, shared, and follow tables
   * whose new rows stay), as { tbl, row }. */
  const copyRowsOf = (who) => {
    const out = [];
    for (const { t, o } of present()) {
      if (o.kind === 'follow' && !o.onlyCopiedFollow) continue;
      for (const row of rowsNaming(t, o, who)) out.push({ tbl: t, row });
    }
    return out;
  };

  /**
   * Puts the rows naming `X` back to `copies` (rows as they were, naming `Y`), and moves the rest
   * of `X`'s rows to `Y`:
   *   - a row now naming X that has a copy: the columns of each side the copy gives to Y go back
   *     to the copy, and that side names Y again; every other column stays as it is now;
   *   - a row now naming X that has no copy (made since): kept as it is if it names someone else
   *     too (that party's), otherwise removed (quarantined by the caller first);
   *   - a copy with no row now: put back, unless another row has its key, in which case it is kept
   *     aside as unrestored, never dropped;
   *   - 'follow' tables: their rows simply follow, X to Y.
   * `before(tbl, row)` is told every row now naming X (as it is, before anything changes);
   * `removed(tbl, row)` every row removed. Answers the counts and the rows that couldn't go back.
   */
  const restore = ({ X, Y, copies, since = 0, before = () => {}, removed = () => {}, reserve = () => {}, unreserve = () => {} }) => {
    const byTbl = new Map();
    for (const { tbl, row } of copies) {
      if (!row || !OWNERSHIP[tbl] || (OWNERSHIP[tbl].kind === 'follow' && !OWNERSHIP[tbl].onlyCopiedFollow)) continue;
      if (!byTbl.has(tbl)) byTbl.set(tbl, new Map());
      byTbl.get(tbl).set(nkOf(OWNERSHIP[tbl], row), row);
    }
    const plan = { remove: [], update: [], insert: [] };
    let keptForOthers = 0;
    let keptReserved = 0;
    const tables = present();
    for (const { t, o, cols } of tables) {
      if (o.kind === 'follow') continue;
      const tgt = byTbl.get(t) ?? new Map();
      const seen = new Set();
      for (const now of rowsNaming(t, o, X)) {
        before(t, now);
        const nk = nkOf(o, now);
        seen.add(nk);
        const was = tgt.get(nk);
        if (!was) {
          // Never released: a reserving row stays, naming X (fingerprint_holders always; a
          // tombstone unless its id is put back below).
          if (o.neverRemove) { keptReserved++; continue; }
          if (o.reservesFor && (byTbl.get(o.reservesFor.table)?.has(JSON.stringify([now[o.key[0]]])) !== true)) { keptReserved++; continue; }
          // Made since the copy. Someone else's too: theirs, left as it is.
          const mine = new Set([X, Y]);
          const others = Object.keys(o.holderCols).some((c) => typeof now[c] === 'string' && !mine.has(now[c])) ||
            !!o.actedOnByOthers?.(now, mine, holderOfRecord);
          if (others) keptForOthers++;
          else plan.remove.push({ t, o, row: now });
          continue;
        }
        // The sides that are ours in the copy go back; the rest stays.
        const next = { ...now };
        let othersChanged = false;
        const ours = new Set(Object.entries(o.holderCols).filter(([c]) => was[c] === Y).map(([, label]) => label));
        for (const [c, label] of Object.entries(o.holderCols)) if (was[c] === Y && now[c] === X) next[c] = Y;
        for (const c of cols) {
          if (o.holderCols[c]) continue;
          const owner = o.columns[c];
          if (owner === 'key') continue;
          // Only what the copy has: a copy from an older snapshot may lack a column added since,
          // which then keeps its value now (never NULL).
          if (ours.has(owner)) { if (Object.prototype.hasOwnProperty.call(was, c)) next[c] = was[c]; }
          else if (was[c] !== undefined && !same(was[c], now[c])) othersChanged = true;
        }
        // Inside the holder's JSON, what someone else wrote stays as now.
        for (const [c, paths] of Object.entries(o.othersInJson ?? {})) {
          if (!ours.has(o.columns[c])) continue;
          next[c] = overlayJson(next[c], now[c], paths);
        }
        if (othersChanged) keptForOthers++;
        plan.update.push({ t, o, cols, row: next });
      }
      for (const [nk, was] of tgt) {
        if (seen.has(nk)) continue;
        plan.insert.push({ t, o, cols, row: was });
      }
    }
    // Removed first (a leaver's tombstone before the record it hid), then changed, then put back.
    for (const { t, o, row } of plan.remove) {
      removed(t, row);
      db.prepare(`DELETE FROM ${t} WHERE ${whereKey(o)}`).run(...keyVals(o, row));
      // Its id stays reserved while the copy is kept, so nobody else can take it meanwhile.
      if (RESERVE_IDS_OF.includes(t)) reserve(t, row.id);
    }
    for (const { t, o, cols, row } of plan.update) {
      if (RESERVE_IDS_OF.includes(t)) unreserve(t, row.id);
      const set = cols.filter((c) => !o.key.includes(c));
      db.prepare(`UPDATE ${t} SET ${set.map((c) => `${c} = ?`).join(', ')} WHERE ${whereKey(o)}`)
        .run(...set.map((c) => row[c] ?? null), ...keyVals(o, row));
      // A grant put back to what the holder shared (a leaver may have narrowed it): a put-back too,
      // so a restore doesn't remove it again for the leaver's narrowing (deletion-log.js).
      if (t === 'disclosure_grants') onPutBack(t, row, since);
    }
    plan.insert.sort((a, b) => (INSERT_FIRST.includes(b.t) ? 1 : 0) - (INSERT_FIRST.includes(a.t) ? 1 : 0));
    let restored = plan.update.length;
    const unrestored = [];
    for (const { t, o, cols, row } of plan.insert) {
      const there = db.prepare(`SELECT * FROM ${t} WHERE ${whereKey(o)}`).get(...keyVals(o, row));
      if (there) {
        // Already in place for Y (a row kept for others that names Y): nothing to do.
        const ourCols = Object.keys(o.holderCols).filter((c) => row[c] === Y);
        if (ourCols.length && ourCols.every((c) => there[c] === Y)) { restored++; continue; }
        unrestored.push({ tbl: t, row, reason: 'its key is taken by another row' });
        continue;
      }
      const use = cols.filter((c) => row[c] !== undefined);
      try {
        db.prepare(`INSERT INTO ${t} (${use.join(', ')}) VALUES (${use.map(() => '?').join(', ')})`).run(...use.map((c) => row[c]));
        onPutBack(t, row, since);
        if (RESERVE_IDS_OF.includes(t)) unreserve(t, row.id);
        restored++;
      } catch (e) {
        unrestored.push({ tbl: t, row, reason: String(e?.message ?? e).slice(0, 200) });
      }
    }
    // What only follows the key. For a table whose new rows stay (a plan bought after the copy),
    // only the rows the copy had follow.
    let keptWithKey = 0;
    for (const { t, o } of tables) {
      if (o.kind !== 'follow') continue;
      for (const c of Object.keys(o.holderCols)) {
        if (!o.onlyCopiedFollow) {
          db.prepare(`UPDATE ${t} SET ${c} = ? WHERE ${c} = ?`).run(Y, X);
          continue;
        }
        const had = byTbl.get(t) ?? new Map();
        for (const row of db.prepare(`SELECT * FROM ${t} WHERE ${c} = ?`).all(X)) {
          before(t, row);
          if (had.has(nkOf(o, row))) db.prepare(`UPDATE ${t} SET ${c} = ? WHERE ${c} = ? AND ${whereKey(o)}`).run(Y, X, ...keyVals(o, row));
          else keptWithKey++;
        }
      }
    }
    return { restored, removed: plan.remove.length, keptForOthers, keptReserved, keptWithKey, unrestored };
  };

  /** Tombstone tables by the table whose ids they keep deleted (record_tombstones for records). */
  const tombstoneOf = Object.fromEntries(Object.entries(OWNERSHIP).filter(([, o]) => o.reservesFor).map(([t, o]) => [o.reservesFor.table, t]));
  /**
   * One copy put back as it is (an operator's put-back of a kept copy): { ok }, or why not, with a
   * code: 'still-taken' (another row has its place), 'deleted' (its id was deleted for good since:
   * ninth review KH9-3, a copy put back over a tombstone was refused on the holder's next save,
   * and the site then removed it from the device), or 'failed'.
   */
  const putBackOne = (tbl, row, since = 0) => {
    const o = OWNERSHIP[tbl];
    if (!o || o.kind === 'follow' || !row) return { ok: false, code: 'failed', reason: 'not a table copies go back to' };
    if (db.prepare(`SELECT 1 FROM ${tbl} WHERE ${whereKey(o)}`).get(...keyVals(o, row))) return { ok: false, code: 'still-taken', reason: 'its key is still taken by another row' };
    const tomb = tombstoneOf[tbl];
    if (tomb && tableNames().has(tomb) && db.prepare(`SELECT 1 FROM ${tomb} WHERE id = ?`).get(row.id)) {
      return { ok: false, code: 'deleted', reason: 'its id was deleted for good since it was kept aside' };
    }
    const cols = columnsOf(tbl).filter((c) => row[c] !== undefined);
    try {
      db.prepare(`INSERT INTO ${tbl} (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`).run(...cols.map((c) => row[c]));
      onPutBack(tbl, row, since);
      return { ok: true };
    } catch (e) {
      return { ok: false, code: 'failed', reason: String(e?.message ?? e).slice(0, 200) };
    }
  };

  return { restore, copyRowsOf, present, putBackOne };
};

const same = (a, b) => {
  if (Buffer.isBuffer(a) && Buffer.isBuffer(b)) return a.equals(b);
  return a === b || (a == null && b == null);
};

/** `base` (JSON text) with the values at `paths` taken from `from` (JSON text), where `from` has them. */
const overlayJson = (base, from, paths) => {
  let b;
  let f;
  try { b = JSON.parse(base); f = JSON.parse(from); } catch { return base; }
  if (!b || !f || typeof b !== 'object' || typeof f !== 'object') return base;
  for (const p of paths) {
    const k = p.replace(/^\$\./, '');
    if (Object.prototype.hasOwnProperty.call(f, k)) b[k] = f[k];
  }
  return JSON.stringify(b);
};

module.exports = { OWNERSHIP, RESERVE_IDS_OF, createRestore, toJson, fromJson };
