// The independent review's attack tests for PR #22, kept in the suite with what each found
// fixed: a stolen link's junk answers can be cleared by the checker; a record put back after a
// stolen-key delete stays put back after a restore; an odd id no longer blocks a delete. No network.
//
// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import Database from 'better-sqlite3';
import { createProveRequests, tokenHash } from '../lineage/prove-requests.mjs';
import { commitHashOf, createLicenseInvites, inviteTokenHash } from '../lineage/license-invites.mjs';

const require = createRequire(import.meta.url);
const { setupDeletionLog, importEntries, entriesIn, readBatch, batchText, signingKeyOf, KINDS } = require('../deletion-log.js');

const hex = (n = 32) => randomBytes(n).toString('hex');
const tok = () => randomBytes(16).toString('base64url');

// ---------- prove requests ----------
test('prove: the holder link cannot close; equal tokens refused; closed answers 409; poll is closed', () => {
  const db = new Database(':memory:');
  const p = createProveRequests(db);
  const ans = tok(), close = tok();
  assert.equal(p.ask({ identity: hex(), challenge: hex(), answerTokenHash: tokenHash(ans), closeTokenHash: tokenHash(ans) }).code, 400);
  const { id } = p.ask({ identity: hex(), challenge: hex(), answerTokenHash: tokenHash(ans), closeTokenHash: tokenHash(close) });
  const good = hex();
  assert.ok(p.answer(id, good, ans).ok);
  // Holder's link token used as a close token: refused.
  assert.equal(p.close(id, { txId: good, token: ans }).code, 403);
  // Close on a tx that is not an answer: refused.
  assert.equal(p.close(id, { txId: hex(), token: close }).code, 409);
  assert.ok(p.close(id, { txId: good, token: close }).ok);
  // Stolen link after close: nothing.
  assert.equal(p.answer(id, hex(), ans).code, 409);
  assert.deepEqual(Object.keys(p.get(id)).sort(), ['closed', 'closedAt']);
  const row = db.prepare('SELECT identity, challenge, asker, answers FROM prove_requests WHERE id = ?').get(id);
  assert.deepEqual(row, { identity: '', challenge: '', asker: '', answers: '[]' });
});

test('prove: five junk answers from a stolen link fill the places, and the checker clears them for the real answer', () => {
  const db = new Database(':memory:');
  const p = createProveRequests(db);
  const ans = tok(), close = tok();
  const { id } = p.ask({ identity: hex(), challenge: hex(), answerTokenHash: tokenHash(ans), closeTokenHash: tokenHash(close) });
  const junk = Array.from({ length: 5 }, () => hex());
  for (const j of junk) assert.ok(p.answer(id, j, ans).ok);
  const real = hex();
  assert.equal(p.answer(id, real, ans).code, 409, 'full: the real answer waits');
  // Only the checker clears, and only with its close token.
  assert.equal(p.refuse(id, { txId: junk[0], token: ans }).code, 403);
  for (const j of junk) assert.ok(p.refuse(id, { txId: j, token: close }).ok);
  // A cleared answer can't be sent again; the real one now goes in and closes the request.
  assert.equal(p.answer(id, junk[0], ans).reason, 'refused');
  assert.ok(p.answer(id, real, ans).ok);
  assert.ok(p.close(id, { txId: real, token: close }).ok);
  assert.equal(p.refuse(id, { txId: real, token: close }).code, 409, 'nothing to clear once closed');
});

// ---------- invites ----------
const inviteFlow = () => {
  const db = new Database(':memory:');
  const inv = createLicenseInvites(db);
  const link = tok(), issuer = tok();
  const { id } = inv.invite({ identity: hex(), acceptTokenHash: inviteTokenHash(link), issuerTokenHash: inviteTokenHash(issuer) });
  const c = hex(), h = hex(), n = hex();
  return { db, inv, id, link, issuer, c, h, n, commitHash: commitHashOf(c, h, n) };
};

test('invite: after a step-token accept, the stolen link can’t accept again, reveal, activate or read the reveal', () => {
  const f = inviteFlow();
  const step = tok();
  assert.ok(f.inv.accept(f.id, { commitHash: f.commitHash, token: f.link, stepTokenHash: inviteTokenHash(step) }).ok);
  // Replay with link + same commitHash, no step / other step: refused.
  assert.equal(f.inv.accept(f.id, { commitHash: f.commitHash, token: f.link }).code, 409);
  assert.equal(f.inv.accept(f.id, { commitHash: f.commitHash, token: f.link, stepTokenHash: inviteTokenHash(tok()) }).code, 409);
  // Exact retry: ok, changes nothing.
  assert.ok(f.inv.accept(f.id, { commitHash: f.commitHash, token: f.link, stepTokenHash: inviteTokenHash(step) }).ok);
  assert.ok(f.inv.nonce(f.id, { issuerNonce: hex(), token: f.issuer }).ok);
  const used = f.inv.reveal(f.id, { commitment: f.c, issuerRecord: f.h, licenseeNonce: f.n, token: f.link });
  assert.equal(used.code, 409);
  assert.equal(used.reason, 'link-used', 'a word the site can translate');
  // The issuer token can't stand in for the licensee either.
  assert.equal(f.inv.reveal(f.id, { commitment: f.c, issuerRecord: f.h, licenseeNonce: f.n, token: f.issuer }).code, 403);
  assert.ok(f.inv.reveal(f.id, { commitment: f.c, issuerRecord: f.h, licenseeNonce: f.n, token: step }).ok);
  assert.equal(f.inv.revealedFor(f.id, f.link), false);
  assert.equal(JSON.stringify(f.inv.get(f.id)).includes(inviteTokenHash(step)), false, 'step hash never returned');
});

test('invite: the step hash can’t be the issuer token (issuer keeps the link token, so must not be able to pick it)', () => {
  const f = inviteFlow();
  assert.equal(f.inv.accept(f.id, { commitHash: f.commitHash, token: f.link, stepTokenHash: inviteTokenHash(f.issuer) }).code, 400);
});

// ---------- deletion log ----------
const registryDb = () => {
  const db = new Database(':memory:');
  db.exec(`CREATE TABLE records (id TEXT PRIMARY KEY, holder_key TEXT, body TEXT, updated_at INTEGER);
           CREATE TABLE record_tombstones (id TEXT PRIMARY KEY, holder_key TEXT, fingerprint TEXT, deleted_at INTEGER);
           CREATE TABLE license_notices (record_id TEXT, ref TEXT, holder_key TEXT, PRIMARY KEY (record_id, ref));`);
  return db;
};
const backupOf = (db) => new Database(db.serialize());

test('exactness: a notice deleted and posted again before the backup stays after restore, even if its batch landed after the backup', () => {
  const live = registryDb();
  const log = setupDeletionLog(live);
  live.prepare("INSERT INTO records VALUES ('R1','h','{}',0)").run();
  const ref = hex(16);
  live.prepare('INSERT INTO license_notices VALUES (?,?,?)').run('R1', ref, 'h');
  live.transaction(() => { live.prepare('DELETE FROM license_notices WHERE ref = ?').run(ref); log.note('license-notice', { recordId: 'R1', ref }); })();
  live.prepare('INSERT INTO license_notices VALUES (?,?,?)').run('R1', ref, 'h'); // posted again
  const b = backupOf(live); // backup taken; batch not shipped yet (bucket down)
  const bucket = entriesIn(live).map((e) => ({ ...e, shipped: true }));
  assert.equal(importEntries(b, bucket), 0, 'the backup holds that entry already');
  const r = setupDeletionLog(b).applyPending();
  assert.equal(r.applied, 0);
  assert.equal(b.prepare('SELECT COUNT(*) n FROM license_notices').get().n, 1);
});

test('exactness: a delete after the backup is applied again', () => {
  const live = registryDb();
  const log = setupDeletionLog(live);
  live.prepare("INSERT INTO records VALUES ('R2','h','{\"recordFingerprint\":\"ff\"}',0)").run();
  const b = backupOf(live);
  live.transaction(() => { live.prepare("DELETE FROM records WHERE id='R2'").run(); log.note('record', { id: 'R2' }); })();
  assert.equal(importEntries(b, entriesIn(live)), 1);
  assert.equal(setupDeletionLog(b).applyPending().applied, 1);
  assert.equal(b.prepare("SELECT COUNT(*) n FROM records WHERE id='R2'").get().n, 0);
  assert.equal(b.prepare("SELECT holder_key FROM record_tombstones WHERE id='R2'").get().holder_key, 'h');
});

test('HAZARD (fixed): a delete later undone (key-change reversal puts the record back) is not applied again by a restore of an older backup', () => {
  const live = registryDb();
  const log = setupDeletionLog(live);
  live.prepare("INSERT INTO records VALUES ('R3','victim','{}',0)").run();
  const b = backupOf(live); // backup before the theft
  // Leaver deletes with a stolen key...
  live.transaction(() => { live.prepare("DELETE FROM records WHERE id='R3'").run(); live.prepare("INSERT INTO record_tombstones VALUES ('R3','victim',NULL,1)").run(); log.note('record', { id: 'R3' }); })();
  // ...the operator's reversal puts it back (holder-move-restore.js removes the tombstone, re-inserts the row).
  live.prepare("DELETE FROM record_tombstones WHERE id='R3'").run();
  live.prepare("INSERT INTO records VALUES ('R3','victim','{}',0)").run();
  log.putBack('records', { id: 'R3' }); // what holder-move-restore.js now does for every row it puts back
  // Volume lost; restore b with the bucket's deletions.
  importEntries(b, entriesIn(live).map((e) => ({ ...e, shipped: true })));
  setupDeletionLog(b).applyPending();
  assert.equal(b.prepare("SELECT COUNT(*) n FROM records WHERE id='R3'").get().n, 1, 'the victim’s record, put back by the operator, stays');
});

test('signing: forged batch refused; a replayed genuine batch adds nothing; a backup without the key can’t check any batch', () => {
  const live = registryDb();
  const log = setupDeletionLog(live);
  live.prepare("INSERT INTO records VALUES ('R4','h','{}',0)").run();
  const b = backupOf(live);
  live.transaction(() => { live.prepare("DELETE FROM records WHERE id='R4'").run(); log.note('record', { id: 'R4' }); })();
  const { text } = log.batchFor(log.unshipped());
  const key = signingKeyOf(live);
  assert.ok(readBatch(text, key).entries);
  const forged = batchText(randomBytes(32), [{ e: hex(16), s: 1, k: 'record', r: { id: 'OTHER' }, at: Date.now() }]);
  assert.equal(readBatch(forged, key).error, 'signature does not match');
  // Tamper: same sig, extra entry.
  const t = JSON.parse(text); t.entries.push({ e: hex(16), s: 1, k: 'record', r: { id: 'OTHER' }, at: Date.now() });
  assert.ok(readBatch(JSON.stringify(t), key).error);
  // Replay twice: second adds nothing.
  importEntries(b, readBatch(text, key).entries);
  assert.equal(importEntries(b, readBatch(text, key).entries), 0);
  // A pre-PR backup (no key) can't check a batch by itself: restore.mjs then asks for a newer
  // backup's key (--deletions-key-from; test/restore-deletions.test.mjs), with a plain message.
  const pre = new Database(':memory:');
  assert.equal(readBatch(text, signingKeyOf(pre)).noKey, true);
  assert.ok(readBatch(text, [signingKeyOf(pre), key]).entries, 'a newer backup\'s key checks it');
});

test('note() never blocks a delete over its id: an id outside the usual form is logged as its digest', () => {
  const live = registryDb();
  const log = setupDeletionLog(live);
  live.prepare("INSERT INTO records VALUES ('has space','h','{}',0)").run();
  live.transaction(() => { live.prepare("DELETE FROM records WHERE id='has space'").run(); log.note('record', { id: 'has space' }); })();
  log.note('record', { id: 'x'.repeat(129) });
  assert.equal(live.prepare("SELECT COUNT(*) n FROM records").get().n, 0, 'the delete went through');
  assert.equal(live.prepare('SELECT COUNT(*) n FROM deletion_log').get().n, 2);
  assert.ok(KINDS.record);
});
