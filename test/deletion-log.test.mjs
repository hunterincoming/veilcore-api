// The deletion log (deletion-log.js, 18 Dec 2026), kind by kind, with a simulated restore:
// the database is copied (the backup), things are deleted through the modules' own delete
// paths, the copy gets the log's entries the way a restore does (a signed batch, checked
// against the copy's own key), and applying them must leave the copy as the live database
// was, and change nothing that was deleted before the copy and made again. No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { randomBytes, createHash } from 'node:crypto';
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { createPasskeyVault } from '../lineage/passkey-vault.mjs';
import { createAccountCopies, tokenHash as slotTokenHash } from '../lineage/account-copy.mjs';
import { createLabResults, folderFiles } from '../lineage/lab-results.mjs';
import { createLineage } from '../lineage/routes.mjs';

const require = createRequire(import.meta.url);
const { setupDeletionLog, importEntries, entriesIn, readBatch, batchText, signingKeyOf, lastShippedOf, labFileRemover, idHash, KEEP_MS } = require('../deletion-log.js');
const { storedHolderKey } = require('../holder-key.js');

const hex = (n = 32) => randomBytes(n).toString('hex');
const b64 = (n) => randomBytes(n).toString('base64url');

/** The backup: a copy of the whole database as it is now. */
const backupOf = (db) => db.serialize();

/**
 * The restore: the copy, given what the live log holds the way restore.mjs gives it (one signed
 * batch, checked with the copy's own key), then started (applyPending). Returns the copy.
 */
const restoreWith = (copy, live, { removeLabFile } = {}) => {
  const db = new Database(copy);
  const { text } = live.batchFor(live.unshipped(10_000));
  const batch = readBatch(text, signingKeyOf(db));
  assert.ok(batch.entries, `the batch checks out: ${batch.error}`);
  importEntries(db, batch.entries.map((e) => ({ ...e, shipped: true })));
  const log = setupDeletionLog(db, { removeLabFile });
  const r = log.applyPending();
  assert.deepEqual(r.failed, []);
  assert.equal(log.pendingCount(), 0);
  return { db, applied: r.applied };
};

test('a batch is checked against the database\'s own key: changed, foreign or malformed batches are refused', () => {
  const db = new Database(':memory:');
  const log = setupDeletionLog(db);
  log.note('license', { id: 'LIC-1' });
  const { text } = log.batchFor(log.unshipped());
  const key = signingKeyOf(db);
  assert.equal(readBatch(text, key).entries.length, 1);

  const b = JSON.parse(text);
  b.entries[0].r.id = 'LIC-2';
  assert.match(readBatch(JSON.stringify(b), key).error, /signature/);
  assert.match(readBatch(batchText(randomBytes(32), JSON.parse(text).entries), key).error, /signature/, 'signed with another key');
  assert.match(readBatch('not json', key).error, /JSON/);
  assert.match(readBatch(text, undefined).error, /no signing key/);
  assert.equal(readBatch(text, undefined).noKey, true);
  // Changing the numbers it claims breaks the signature too.
  const c = JSON.parse(text);
  c.to += 5;
  assert.match(readBatch(JSON.stringify(c), key).error, /signature/);

  // The key is made once and kept: a second setup does not change it.
  setupDeletionLog(db);
  assert.ok(signingKeyOf(db).equals(key));
});

test('only known kinds with well-formed ids are imported; an odd id is logged as its digest, never blocking the delete', () => {
  const db = new Database(':memory:');
  const log = setupDeletionLog(db);
  assert.throws(() => log.note('everything', { id: 'x' }), /unknown kind/);
  // An id that doesn't fit is logged as its digest: the delete goes ahead, the id isn't written.
  for (const id of ['../../etc', 'has space', 'x'.repeat(129)]) log.note('record', { id });
  log.note('lab-result', { id: '../x' });
  const refs = db.prepare('SELECT ref FROM deletion_log ORDER BY seq').pluck().all().map((r) => JSON.parse(r));
  assert.deepEqual(refs[0], { idHash: idHash('../../etc') });
  assert.equal(JSON.stringify(refs).includes('etc'), false);
  assert.deepEqual(refs[3], { idHash: idHash('../x'), withdrawn: false });
  const other = new Database(':memory:');
  setupDeletionLog(other);
  const n = importEntries(other, [
    { e: hex(16), s: 1, k: 'lab-result', r: { id: '../../data/veilcore.db' }, at: 1 },
    { e: 'short', s: 2, k: 'license', r: { id: 'LIC-1' }, at: 1 },
    { e: hex(16), s: 3, k: 'nope', r: { id: 'LIC-1' }, at: 1 },
    { e: hex(16), s: 4, k: 'license', r: { id: 'LIC-1' }, at: 1 },
    { e: hex(16), k: 'license', r: { id: 'LIC-2' }, at: 1 },
    { e: hex(16), s: 6, k: 'license', r: { id: 'LIC-1', extra: 'kept out' }, at: 1 },
  ]);
  assert.equal(n, 2);
  assert.deepEqual(other.prepare('SELECT ref FROM deletion_log').pluck().all().map((r) => JSON.parse(r)), [{ id: 'LIC-1' }, { id: 'LIC-1' }]);
});

test('an id logged as its digest is found and deleted again by its digest', () => {
  const db = new Database(':memory:');
  db.exec('CREATE TABLE licenses (id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, record_id TEXT, body TEXT NOT NULL, updated_at INTEGER NOT NULL)');
  db.exec('CREATE TABLE license_tombstones (id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, deleted_at INTEGER NOT NULL)');
  const odd = 'licence with spaces';
  db.prepare("INSERT INTO licenses VALUES (?, 'h1:x', NULL, '{}', 0)").run(odd);
  db.prepare("INSERT INTO licenses VALUES ('LIC-KEEP', 'h1:x', NULL, '{}', 0)").run();
  const live = setupDeletionLog(db);
  const backup = backupOf(db);
  live.note('license', { id: odd });
  const { db: r } = restoreWith(backup, live);
  assert.deepEqual(r.prepare('SELECT id FROM licenses').pluck().all(), ['LIC-KEEP']);
  assert.deepEqual(r.prepare('SELECT id FROM license_tombstones').pluck().all(), [odd]);
});

test('passkey copies and the account copy: what was deleted after the backup is deleted again; what was deleted and made again before it stays', () => {
  const db = new Database(':memory:');
  const deletions = setupDeletionLog(db);
  const vaults = createPasskeyVault(db, { deletions });
  const copies = createAccountCopies(db, { deletions });
  const vault = () => ({ id: hex(16), token: b64(32), iv: b64(12), ct: b64(200) });
  const put = (v) => assert.equal(vaults.put(v.id, { token: v.token, prev: 'none', iv: v.iv, ct: v.ct }).saved, true);
  const [a, b, c] = [vault(), vault(), vault()];
  put(a);
  put(b);
  // c is deleted and made again BEFORE the backup: its delete is in the backup, so it is not done again.
  put(c);
  assert.equal(vaults.remove(c.id, c.token).deleted, true);
  put(c);

  const slot = () => {
    const token = b64(32);
    return { token, body: { slotId: hex(16), kind: 'passkey', tokenHash: slotTokenHash(token), iv: b64(12), ct: b64(48) } };
  };
  const x = { id: hex(16), token: b64(32), slot: slot() };
  const y = { id: hex(16), token: b64(32), slot: slot() };
  for (const k of [x, y]) {
    const r = copies.put(k.id, { token: k.token, prev: 'none', iv: b64(12), ct: b64(300), slot: k.slot.body });
    assert.ok(!r.error, JSON.stringify(r));
  }
  const second = slot();
  assert.equal(copies.addSlot(x.id, second.body.slotId, { token: x.token, ...second.body }).added, true);

  const backup = backupOf(db);
  assert.equal(vaults.remove(a.id, a.token).deleted, true);
  assert.equal(copies.removeSlot(x.id, second.body.slotId, x.token).removed, true);
  assert.equal(copies.remove(y.id, y.token).deleted, true);

  const { db: r, applied } = restoreWith(backup, deletions);
  assert.equal(applied, 3, 'the three deletes made after the backup, not the one before');
  const ids = (sql) => r.prepare(sql).pluck().all().sort();
  assert.deepEqual(ids('SELECT vault_id FROM passkey_vaults'), [b.id, c.id].sort());
  assert.deepEqual(ids('SELECT copy_id FROM account_copies'), [x.id]);
  assert.deepEqual(ids('SELECT slot_id FROM account_slots'), [x.slot.body.slotId]);
  // Applying again (a second start) changes nothing.
  assert.equal(setupDeletionLog(r).applyPending().applied, 0);
});

test('lab results: a removed result and a withdrawn one stay gone, files too, after the backup and its files come back', () => {
  const dir = mkdtempSync(join(tmpdir(), 'deletion-lab-'));
  try {
    const db = new Database(':memory:');
    db.exec('CREATE TABLE transfers (id TEXT PRIMARY KEY, from_holder TEXT, claimed_by TEXT, received_record TEXT)');
    const sender = hex(), lab = hex();
    const tid = 'TR-0001';
    db.prepare('INSERT INTO transfers (id, from_holder, claimed_by) VALUES (?, ?, ?)').run(tid, sender, lab);
    const deletions = setupDeletionLog(db);
    const results = createLabResults(db, { files: folderFiles(dir), deletions });
    const file = () => Buffer.concat([Buffer.from('age-encryption.org/v1\n-> X25519 abc\n'), randomBytes(300)]);
    const ids = [0, 1, 2].map(() => results.add({ transferId: tid, holder: lab, bytes: file() }).id);
    const backup = backupOf(db);
    const filesThen = Object.fromEntries(ids.map((id) => [id, results.file({ transferId: tid, resultId: id, holder: sender }).bytes]));

    assert.equal(results.remove({ transferId: tid, resultId: ids[0], holder: sender }).ok, true);
    assert.equal(results.remove({ transferId: tid, resultId: ids[1], holder: lab }).withdrawn, true);

    // The restore: the database copy, and every lab file the bucket holds put back in the folder.
    for (const [id, bytes] of Object.entries(filesThen)) writeFileSync(join(dir, id), bytes);
    const { db: r } = restoreWith(backup, deletions, { removeLabFile: labFileRemover(dir) });
    assert.equal(r.prepare('SELECT 1 FROM lab_results WHERE id = ?').get(ids[0]), undefined);
    assert.ok(r.prepare('SELECT withdrawn_at FROM lab_results WHERE id = ?').get(ids[1]).withdrawn_at, 'withdrawn again, its line kept');
    assert.equal(r.prepare('SELECT withdrawn_at FROM lab_results WHERE id = ?').get(ids[2]).withdrawn_at, null);
    assert.deepEqual(readdirSync(dir).filter((n) => !n.startsWith('.')).sort(), [ids[2]]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('lineage: a withdrawn parentage proposal and a released obligation stay gone', () => {
  const db = new Database(':memory:');
  db.exec('CREATE TABLE records (id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, body TEXT NOT NULL, updated_at INTEGER NOT NULL)');
  const deletions = setupDeletionLog(db);
  const L = createLineage(db, { deletions });
  const holder = hex();
  const child = hex(), parent = hex(), record = hex(), obligation = hex();
  db.prepare('INSERT INTO records VALUES (?, ?, ?, 0)').run('VEIL-C', storedHolderKey(holder), JSON.stringify({ recordFingerprint: child }));
  db.prepare('INSERT INTO descent_proposals (child, parent, proposed_at) VALUES (?, ?, 0)').run(child, parent);
  const beneficiaryId = hex();
  db.prepare("INSERT INTO obligations_v2 VALUES (?, ?, ?, ?, 'open', 0)").run(record, obligation, storedHolderKey(holder), beneficiaryId);
  // Another beneficiary's obligation on the same record stays.
  db.prepare("INSERT INTO obligations_v2 VALUES (?, ?, ?, ?, 'open', 0)").run(record, obligation, storedHolderKey(hex()), hex());
  const backup = backupOf(db);

  assert.equal(L.withdrawParent(child, holder).withdrawn, true);
  assert.equal(L.discharge(record, obligation, holder).released, true);
  const logged = db.prepare('SELECT kind, ref FROM deletion_log ORDER BY kind').all().map((x) => ({ kind: x.kind, ref: JSON.parse(x.ref) }));
  assert.deepEqual(logged, [
    { kind: 'descent-proposal', ref: { child } },
    { kind: 'obligation', ref: { record, obligation, beneficiaryId } },
  ]);
  assert.equal(JSON.stringify(logged).includes(storedHolderKey(holder)), false, 'never the key\'s digest');

  const { db: r } = restoreWith(backup, deletions);
  assert.equal(r.prepare('SELECT 1 FROM descent_proposals WHERE child = ?').get(child), undefined);
  assert.deepEqual(r.prepare('SELECT beneficiary_id FROM obligations_v2').pluck().all().includes(beneficiaryId), false);
  assert.equal(r.prepare('SELECT COUNT(*) FROM obligations_v2').pluck().get(), 1);
});

test('records, licences and notices by id: the row, its tombstone and what goes with it', () => {
  const db = new Database(':memory:');
  db.exec(`
    CREATE TABLE records (id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, body TEXT NOT NULL, updated_at INTEGER NOT NULL);
    CREATE TABLE licenses (id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, record_id TEXT, body TEXT NOT NULL, updated_at INTEGER NOT NULL);
    CREATE TABLE disclosure_grants (record_id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, show TEXT);
    CREATE TABLE license_notices (record_id TEXT NOT NULL, ref TEXT NOT NULL, holder_key TEXT NOT NULL, PRIMARY KEY (record_id, ref));
    CREATE TABLE record_timestamps (record_id TEXT NOT NULL, commitment TEXT NOT NULL);
    CREATE TABLE record_tombstones (id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, fingerprint TEXT, deleted_at INTEGER NOT NULL);
    CREATE TABLE license_tombstones (id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, deleted_at INTEGER NOT NULL);
  `);
  const h = 'h1:' + hex();
  const fp = hex();
  db.prepare('INSERT INTO records VALUES (?, ?, ?, 0)').run('VEIL-ORIG', h, JSON.stringify({ recordFingerprint: hex(), supersededBy: 'VEIL-FIX' }));
  db.prepare('INSERT INTO records VALUES (?, ?, ?, 0)').run('VEIL-FIX', h, JSON.stringify({ recordFingerprint: fp, supersedes: { recordId: 'VEIL-ORIG' } }));
  db.prepare('INSERT INTO disclosure_grants VALUES (?, ?, ?)').run('VEIL-FIX', h, '[]');
  db.prepare('INSERT INTO license_notices VALUES (?, ?, ?)').run('VEIL-FIX', hex(16), h);
  const keptRef = hex(16);
  db.prepare('INSERT INTO license_notices VALUES (?, ?, ?)').run('VEIL-ORIG', keptRef, h);
  const goneRef = hex(16);
  db.prepare('INSERT INTO license_notices VALUES (?, ?, ?)').run('VEIL-ORIG', goneRef, h);
  db.prepare('INSERT INTO record_timestamps VALUES (?, ?)').run('VEIL-FIX', fp);
  db.prepare('INSERT INTO licenses VALUES (?, ?, NULL, ?, 0)').run('LIC-1', h, '{}');
  const deletions = setupDeletionLog(db, { now: () => 1_000 });
  const backup = backupOf(db);
  // As the live routes do: delete, then note in the same transaction (server.js). Here only the notes matter.
  deletions.note('record', { id: 'VEIL-FIX' });
  deletions.note('license', { id: 'LIC-1' });
  deletions.note('license-notice', { recordId: 'VEIL-ORIG', ref: goneRef });
  // Made and deleted after the backup: the restore doesn't bring it, but its id is still refused.
  deletions.note('record', { id: 'VEIL-LATE' });
  deletions.note('license', { id: 'LIC-LATE' });

  const { db: r } = restoreWith(backup, deletions);
  assert.equal(r.prepare('SELECT 1 FROM records WHERE id = ?').get('VEIL-FIX'), undefined);
  assert.equal(JSON.parse(r.prepare('SELECT body FROM records WHERE id = ?').get('VEIL-ORIG').body).supersededBy, undefined, 'the corrected record\'s link goes too');
  assert.deepEqual(r.prepare('SELECT holder_key, fingerprint FROM record_tombstones WHERE id = ?').get('VEIL-FIX'), { holder_key: h, fingerprint: fp });
  assert.deepEqual(r.prepare('SELECT holder_key, fingerprint FROM record_tombstones WHERE id = ?').get('VEIL-LATE'), { holder_key: 'h1:none', fingerprint: null });
  for (const t of ['disclosure_grants', 'record_timestamps']) assert.equal(r.prepare(`SELECT COUNT(*) FROM ${t}`).pluck().get(), 0, t);
  assert.deepEqual(r.prepare('SELECT ref FROM license_notices').pluck().all(), [keptRef]);
  assert.equal(r.prepare('SELECT 1 FROM licenses WHERE id = ?').get('LIC-1'), undefined);
  assert.deepEqual(r.prepare('SELECT id, holder_key FROM license_tombstones ORDER BY id').all(), [
    { id: 'LIC-1', holder_key: h },
    { id: 'LIC-LATE', holder_key: 'h1:none' },
  ]);
});

test('an entry that can\'t be applied stays pending and is tried again; the rest are applied', () => {
  const db = new Database(':memory:');
  const log = setupDeletionLog(db);
  db.prepare('INSERT INTO deletion_log (entry, seq, kind, ref, target, at) VALUES (?, ?, ?, ?, ?, ?)').run(hex(16), 1, 'license', '{"id":"LIC-9"}', 'x', 5);
  db.prepare('INSERT INTO deletion_log (entry, seq, kind, ref, target, at) VALUES (?, ?, ?, ?, ?, ?)').run(hex(16), 2, 'license', 'not json', 'y', 6);
  const r = log.applyPending();
  assert.equal(r.applied, 1);
  assert.equal(r.failed.length, 1);
  assert.equal(log.pendingCount(), 1);
});

test('rows are pruned 30 days after they were sent and applied, never before they are sent; a restore skips what the backup knew was sent', () => {
  let t = 2_000_000_000_000;
  const db = new Database(':memory:');
  const log = setupDeletionLog(db, { now: () => t });
  log.note('license', { id: 'LIC-OLD' });
  log.note('license', { id: 'LIC-UNSENT' });
  const sentRows = log.unshipped(1);
  log.markShipped(sentRows.map((r) => r.entry));
  assert.equal(lastShippedOf(db), 1);
  t += KEEP_MS + 1;
  log.note('license', { id: 'LIC-NEW' });
  assert.equal(log.prune({ force: true }), 1);
  assert.deepEqual(entriesIn(db).map((e) => e.r.id), ['LIC-UNSENT', 'LIC-NEW'], 'an unsent row is never pruned');
  // Pruning again within the hour does nothing; numbers keep going after a prune.
  assert.equal(log.prune(), 0);
  log.note('license', { id: 'LIC-4' });
  assert.equal(entriesIn(db).at(-1).s, 4);
  // A pruned entry offered again (from the bucket): its number is at or below the last sent, so it is skipped.
  assert.equal(importEntries(db, [{ e: sentRows[0].entry, s: 1, k: 'license', r: { id: 'LIC-OLD' }, at: 1, shipped: true }]), 0);
});

test('HAZARD fixed: a record put back by the operator after a stolen-key delete is not deleted again by a restore', () => {
  const db = new Database(':memory:');
  db.exec(`CREATE TABLE records (id TEXT PRIMARY KEY, holder_key TEXT, body TEXT, updated_at INTEGER);
           CREATE TABLE record_tombstones (id TEXT PRIMARY KEY, holder_key TEXT, fingerprint TEXT, deleted_at INTEGER);`);
  const log = setupDeletionLog(db);
  db.prepare("INSERT INTO records VALUES ('R3','victim','{}',0)").run();
  db.prepare("INSERT INTO records VALUES ('R5','victim','{}',0)").run();
  const backup = backupOf(db); // before the theft
  // The leaver deletes both with a stolen key...
  for (const id of ['R3', 'R5']) {
    db.transaction(() => { db.prepare('DELETE FROM records WHERE id = ?').run(id); log.note('record', { id }); })();
  }
  // ...the reversal puts R3 back (holder-move-restore.js calls putBack for each row it inserts)...
  db.prepare("INSERT INTO records VALUES ('R3','victim','{}',0)").run();
  log.putBack('records', { id: 'R3' });
  // ...and the holder then deletes R5 for real after it was put back, which must still count.
  log.putBack('records', { id: 'R5' });
  db.transaction(() => { log.note('record', { id: 'R5' }); })();
  const { db: r } = restoreWith(backup, log);
  assert.deepEqual(r.prepare('SELECT id FROM records').pluck().all(), ['R3']);
});

test('a key change\'s reversal and an operator\'s put-back log a put-back for each row they put back', async () => {
  const { createRestore } = require('../holder-move-restore.js');
  const db = new Database(':memory:');
  db.exec(`CREATE TABLE records (id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, body TEXT NOT NULL, updated_at INTEGER NOT NULL, first_seen INTEGER);
           CREATE TABLE record_tombstones (id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, fingerprint TEXT, deleted_at INTEGER NOT NULL);`);
  const log = setupDeletionLog(db);
  const r = createRestore(db, { onPutBack: (t, row, since) => log.putBack(t, row, since) });
  // Each with the deletion log's number when its copy was taken (holder-move.js keeps it with the copy).
  assert.equal(r.putBackOne('records', { id: 'R7', holder_key: 'h1:a', body: '{}', updated_at: 0 }, 3).ok, true);
  const out = r.restore({ X: 'h1:x', Y: 'h1:y', since: 5, copies: [{ tbl: 'records', row: { id: 'R8', holder_key: 'h1:y', body: '{}', updated_at: 0 } }] });
  assert.equal(out.restored, 1);
  const pb = db.prepare("SELECT ref FROM deletion_log WHERE kind = 'put-back' ORDER BY seq").pluck().all().map((x) => JSON.parse(x));
  assert.deepEqual(pb, [{ k: 'record', r: { id: 'R7' }, since: 3 }, { k: 'record', r: { id: 'R8' }, since: 5 }]);

  // A grant a leaver narrowed, put back to what the holder shared by an UPDATE: a put-back too.
  db.exec('CREATE TABLE disclosure_grants (record_id TEXT PRIMARY KEY, holder_key TEXT NOT NULL, show TEXT, updated_at INTEGER, grant_values TEXT, for_fingerprint TEXT)');
  db.prepare("INSERT INTO disclosure_grants VALUES ('R9', 'h1:x', '[\"existence\"]', 1, NULL, NULL)").run();
  log.note('disclosure', { recordId: 'R9' });
  createRestore(db, { onPutBack: (t, row, since) => log.putBack(t, row, since) }).restore({
    X: 'h1:x', Y: 'h1:y', since: log.currentSeq() - 1,
    copies: [{ tbl: 'disclosure_grants', row: { record_id: 'R9', holder_key: 'h1:y', show: '["existence","descent-clean"]', updated_at: 0, grant_values: null, for_fingerprint: null } }],
  });
  assert.equal(db.prepare("SELECT COUNT(*) FROM deletion_log WHERE kind = 'put-back' AND target = 'disclosure:{\"recordId\":\"R9\"}'").pluck().get(), 1);
});
