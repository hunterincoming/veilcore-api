// The independent review's fourth-round attack tests for PR #22, kept with what each found
// fixed: put-backs from several key changes on one record each cancel only their own window, and
// a copy with no number of its own (taken by an older build after a rollback) gets one from when
// it was taken, so it can't cancel the holder's own earlier change. No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import Database from 'better-sqlite3';

const require = createRequire(import.meta.url);
const { setupDeletionLog, entriesIn, importEntries } = require('../deletion-log.js');

const grantsDb = () => {
  const db = new Database(':memory:');
  db.exec("CREATE TABLE disclosure_grants (record_id TEXT PRIMARY KEY, holder_key TEXT, show TEXT, updated_at INTEGER, grant_values TEXT, for_fingerprint TEXT)");
  db.exec("CREATE TABLE records (id TEXT PRIMARY KEY, holder_key TEXT, body TEXT, updated_at INTEGER); CREATE TABLE record_tombstones (id TEXT PRIMARY KEY, holder_key TEXT, fingerprint TEXT, deleted_at INTEGER);");
  return db;
};
const narrow = (db, log, show) => db.transaction(() => { db.prepare('UPDATE disclosure_grants SET show = ? WHERE record_id = ?').run(show, 'R'); log.note('disclosure', { recordId: 'R' }); })();

test('ROUND4: interleaved moves and reversals on one record: each put-back cancels only its own window', () => {
  const live = grantsDb();
  const log = setupDeletionLog(live);
  live.prepare("INSERT INTO disclosure_grants VALUES ('R','k','[\"a\",\"b\",\"c\"]',0,'{}',NULL)").run();
  live.prepare("INSERT INTO records VALUES ('R','k','{}',0)").run();
  const b = new Database(live.serialize()); // backup before everything
  const c1 = log.currentSeq();              // move 1 copy
  narrow(live, log, '[]');                  // thief 1 narrows
  log.putBack('disclosure_grants', { record_id: 'R' }, c1); // reversal 1
  narrow(live, log, '["a"]');               // the holder's own narrowing
  const c2 = log.currentSeq();              // move 2 copy
  live.transaction(() => { live.prepare("DELETE FROM records WHERE id='R'").run(); log.note('record', { id: 'R' }); })(); // thief 2 deletes
  log.putBack('records', { id: 'R' }, c2);  // reversal 2 puts the record back
  log.putBack('disclosure_grants', { record_id: 'R' }, c2);
  importEntries(b, entriesIn(live).map((e) => ({ ...e, shipped: true })));
  const r = setupDeletionLog(b).applyPending();
  assert.equal(b.prepare("SELECT COUNT(*) FROM records WHERE id='R'").pluck().get(), 1, 'record stays put back');
  assert.equal(b.prepare("SELECT COUNT(*) FROM disclosure_grants WHERE record_id='R'").pluck().get(), 0, 'holder’s own narrowing done again (fail closed)');
  assert.ok(r.skipped >= 2);
});

test('fixed (round 4): a copy without its own number (older build after a rollback) is numbered from when it was taken, so the holder\'s earlier narrowing stays done', () => {
  let t = 1_900_000_000_000;
  const live = grantsDb();
  const log = setupDeletionLog(live, { now: () => t });
  live.prepare("INSERT INTO disclosure_grants VALUES ('R','k','[\"a\",\"b\"]',0,'{}',NULL)").run();
  const b = new Database(live.serialize());
  t += 1000;
  narrow(live, log, '["a"]'); // the holder narrows (logged by the new build)
  t += 1000;
  const copyTakenAt = t; // rollback: an older build takes a copy, keeping no number
  t += 1000;
  const since = log.seqAt(copyTakenAt); // what holder-move.js now works out for it
  assert.equal(since, 1);
  log.putBack('disclosure_grants', { record_id: 'R' }, since);
  importEntries(b, entriesIn(live).map((e) => ({ ...e, shipped: true })));
  setupDeletionLog(b).applyPending();
  assert.equal(b.prepare("SELECT show FROM disclosure_grants WHERE record_id='R'").pluck().get(), undefined, 'b is not re-published: the grant is off (fail closed)');
});

test('fixed (round 4): seqAt is 0 before the log existed, and never drops below what was pruned', () => {
  let t = 1_900_000_000_000;
  const db = grantsDb();
  const log = setupDeletionLog(db, { now: () => t });
  assert.equal(log.seqAt(t - 1), 0, 'a copy from before the log: 0, as before');
  t += 1000;
  log.note('license', { id: 'L1' });
  log.markShipped(log.unshipped().map((r) => r.entry));
  const at1 = t;
  t += 31 * 86_400_000;
  log.note('license', { id: 'L2' });
  assert.equal(log.prune({ force: true }), 1);
  assert.equal(log.seqAt(at1), 1, 'its row is pruned, the number is kept');
  assert.equal(log.seqAt(t), 2);
});
