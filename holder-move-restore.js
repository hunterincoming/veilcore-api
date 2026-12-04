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
  record_tombstones: {
    kind: 'own',
    key: ['id'],
    holderCols: { holder_key: 'holder' },
    columns: { id: 'key', fingerprint: 'holder', deleted_at: 'holder' },
  },
  fingerprint_holders: {
    kind: 'own',
    key: ['fingerprint'],
    holderCols: { holder_key: 'holder' },
    columns: { fingerprint: 'key', first_at: 'holder' },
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
  billing_ids: { kind: 'follow', holderCols: { holder_key: 'holder' }, columns: { id_digest: 'paddle', created_at: 'paddle' } },
  // A plan change from the payment provider during a hold must survive (seventh review).
  billing_plans: {
    kind: 'follow',
    holderCols: { holder_key: 'holder' },
    columns: {
      subscription_id: 'paddle', plan: 'paddle', status: 'paddle', period_end: 'paddle', past_due_since: 'paddle',
      paid_through: 'paddle', occurred_at: 'paddle', updated_at: 'paddle',
    },
  },
  billing_grandfathered: { kind: 'follow', holderCols: { holder_key: 'holder' }, columns: { cap: 'system' } },
  billing_counted: { kind: 'follow', holderCols: { holder_key: 'holder' }, columns: { id_digest: 'system', free: 'system' } },
  billing_free_corrections: { kind: 'follow', holderCols: { holder_key: 'holder' }, columns: { target_digest: 'system' } },
  record_timestamps: {
    kind: 'follow',
    holderCols: { holder: 'holder' },
    columns: {
      commitment: 'system', tsa_url: 'system', record_id: 'system', state: 'system', queued_at: 'system', attempts: 'system',
      tried_at: 'system', error: 'system', token: 'system', tsa_qualified: 'system', gen_time: 'system', signer: 'system',
    },
  },
  record_timestamp_usage: { kind: 'follow', holderCols: { holder: 'holder' }, columns: { tsa_url: 'system', at: 'system' } },
};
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

const createRestore = (db) => {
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

  /** Every row naming `who`, in the tables that are copied (own and shared), as { tbl, row }. */
  const copyRowsOf = (who) => {
    const out = [];
    for (const { t, o } of present()) {
      if (o.kind === 'follow') continue;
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
  const restore = ({ X, Y, copies, before = () => {}, removed = () => {} }) => {
    const byTbl = new Map();
    for (const { tbl, row } of copies) {
      if (!row || !OWNERSHIP[tbl] || OWNERSHIP[tbl].kind === 'follow') continue;
      if (!byTbl.has(tbl)) byTbl.set(tbl, new Map());
      byTbl.get(tbl).set(nkOf(OWNERSHIP[tbl], row), row);
    }
    const plan = { remove: [], update: [], insert: [] };
    let keptForOthers = 0;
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
          if (ours.has(owner)) next[c] = was[c];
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
    }
    for (const { t, o, cols, row } of plan.update) {
      const set = cols.filter((c) => !o.key.includes(c));
      db.prepare(`UPDATE ${t} SET ${set.map((c) => `${c} = ?`).join(', ')} WHERE ${whereKey(o)}`)
        .run(...set.map((c) => row[c] ?? null), ...keyVals(o, row));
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
        restored++;
      } catch (e) {
        unrestored.push({ tbl: t, row, reason: String(e?.message ?? e).slice(0, 200) });
      }
    }
    // What only follows the key.
    for (const { t, o } of tables) {
      if (o.kind !== 'follow') continue;
      for (const c of Object.keys(o.holderCols)) db.prepare(`UPDATE ${t} SET ${c} = ? WHERE ${c} = ?`).run(Y, X);
    }
    return { restored, removed: plan.remove.length, keptForOthers, unrestored };
  };

  return { restore, copyRowsOf, present };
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

module.exports = { OWNERSHIP, createRestore, toJson, fromJson };
