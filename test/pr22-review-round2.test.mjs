// The independent review's second-round attack tests for PR #22, kept with what each found
// fixed: a restore of a backup older than 30 days keeps every deletion; an object someone else
// put in the folder can't block a restore by its name; a refused answer stays refused (so the
// site refuses only on a definite failure on chain). No network beyond this machine.
//
// SPDX-License-Identifier: Apache-2.0
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Database from 'better-sqlite3';
import { generateX25519Identity, identityToRecipient, Encrypter } from 'age-encryption';
import { createProveRequests, tokenHash } from '../lineage/prove-requests.mjs';

const require = createRequire(import.meta.url);
const { setupDeletionLog, entriesIn, importEntries, putBackFor, KEEP_MS } = require('../deletion-log.js');

const hex = (n = 32) => randomBytes(n).toString('hex');
const tok = () => randomBytes(16).toString('base64url');
const DAY = 86_400_000;

let dir, bucket, identity, recipient, carryDeletions;
const objects = new Map();
before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'rv2-'));
  identity = await generateX25519Identity();
  recipient = await identityToRecipient(identity);
  bucket = createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    const key = decodeURIComponent(u.pathname.split('/').slice(2).join('/'));
    if (u.searchParams.get('list-type') === '2') {
      const prefix = u.searchParams.get('prefix') ?? '';
      const keys = [...objects.keys()].filter((k) => k.startsWith(prefix));
      return res.end(`<ListBucketResult>${keys.map((k) => `<Contents><Key>${k}</Key></Contents>`).join('')}<IsTruncated>false</IsTruncated></ListBucketResult>`);
    }
    if (objects.has(key)) return res.end(objects.get(key));
    res.statusCode = 404;
    res.end('<Error><Code>NoSuchKey</Code></Error>');
  });
  await new Promise((r) => bucket.listen(0, '127.0.0.1', r));
  ({ carryDeletions } = await import('../restore.mjs'));
});
after(() => { bucket?.close(); rmSync(dir, { recursive: true, force: true }); });

const env = () => ({
  BACKUP_S3_ENDPOINT: `http://127.0.0.1:${bucket.address().port}`,
  BACKUP_S3_BUCKET: 'b', BACKUP_S3_KEY_ID: 'k', BACKUP_S3_SECRET: 's', BACKUP_S3_REGION: 'us-west-004',
});
const FOLDER = 'veilcore-registry/mainnet';
const stamp = (t) => new Date(t).toISOString().replace(/[:.]/g, '-');
const seal = async (text) => { const e = new Encrypter(); e.addRecipient(recipient); return Buffer.from(await e.encrypt(text)); };
/** Ship what is waiting, as backup.mjs does: the batch, then the head marker, then marked sent. */
const ship = async (log, t) => {
  const rows = log.unshipped();
  if (!rows.length) return;
  const b = log.batchFor(rows);
  objects.set(`${FOLDER}/deletions/${stamp(t)}.key-abcdef012345.s${b.from}-${b.to}.${hex(6)}.age`, await seal(b.text));
  const head = Math.max(log.lastShipped(), b.to);
  objects.set(`${FOLDER}/deletions/${stamp(t)}.key-abcdef012345.head-${head}.${hex(6)}.age`, await seal(log.markerFor(head, t)));
  log.markShipped(rows.map((r) => r.entry), t);
};
const registryDb = (file) => {
  const db = new Database(file);
  db.exec(`CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, holder_key TEXT, body TEXT, updated_at INTEGER);
           CREATE TABLE IF NOT EXISTS record_tombstones (id TEXT PRIMARY KEY, holder_key TEXT, fingerprint TEXT, deleted_at INTEGER);`);
  return db;
};
const del = (db, log, id) => db.transaction(() => { db.prepare('DELETE FROM records WHERE id = ?').run(id); log.note('record', { id }); })();

test('fixed: restoring a backup older than 30 days with the old file readable keeps every deletion (one floor, from the backup)', async () => {
  objects.clear();
  let clock = Date.parse('2027-01-01T00:00:00Z');
  const liveFile = join(dir, 'live.db');
  const live = registryDb(liveFile);
  const log = setupDeletionLog(live, { now: () => clock });
  for (const id of ['X0', 'X1', 'X2']) live.prepare("INSERT INTO records VALUES (?, 'h', '{}', 0)").run(id);
  del(live, log, 'X0');
  await ship(log, clock); // so the backup knows a number was sent
  const t0 = clock;
  const backupFile = join(dir, 'backup.db');
  writeFileSync(backupFile, live.serialize()); // the backup, day 0
  clock += DAY;
  del(live, log, 'X1');
  await ship(log, clock);
  clock += 35 * DAY;
  del(live, log, 'X2');
  await ship(log, clock);
  log.prune({ force: true }); // X1's row (36 days old, sent, applied) goes; X2's stays
  assert.deepEqual(entriesIn(live).map((e) => e.r.id), ['X2']);
  live.close();

  const out = await carryDeletions({ part: backupFile, old: liveFile, folder: FOLDER, backupAt: t0, identity, env: env() });
  const b = new Database(backupFile);
  setupDeletionLog(b).applyPending();
  const left = b.prepare('SELECT id FROM records ORDER BY id').pluck().all();
  b.close();
  // X0 was deleted before the backup; X1 and X2 after it. X1's row was pruned from the live file
  // but its batch is in the bucket: it must not come back.
  assert.deepEqual(left, [], `a deletion came back (out: ${JSON.stringify(out)})`);
  assert.equal(out.fromBucket + out.fromOld, 2);
});

test('fixed: a fake object name from a write-only upload key can\'t block a restore; it is skipped only on purpose', async () => {
  objects.clear();
  let clock = Date.parse('2027-03-01T00:00:00Z');
  const liveFile = join(dir, 'live2.db');
  const live = registryDb(liveFile);
  const log = setupDeletionLog(live, { now: () => clock });
  live.prepare("INSERT INTO records VALUES ('Y1','h','{}',0)").run();
  live.prepare("INSERT INTO records VALUES ('Y2','h','{}',0)").run();
  del(live, log, 'Y1');
  await ship(log, clock);
  const backupFile = join(dir, 'backup2.db');
  writeFileSync(backupFile, live.serialize());
  clock += DAY;
  del(live, log, 'Y2');
  await ship(log, clock);
  objects.set(`${FOLDER}/deletions/${stamp(clock)}.key-abcdef012345.s999999-999999.${hex(6)}.age`, Buffer.from('junk'));
  // Unchecked objects after the backup stop the restore unless left out on purpose; either way
  // the gap check counts only checked batches, so the fake name can't fail it.
  await assert.rejects(
    carryDeletions({ part: backupFile, old: null, folder: FOLDER, backupAt: clock - DAY, identity, env: env() }),
    /did not open/,
  );
  const out = await carryDeletions({ part: backupFile, old: null, folder: FOLDER, backupAt: clock - DAY, identity, env: env(), skipUnchecked: true });
  assert.equal(out.unchecked, 1);
  assert.equal(out.fromBucket, 1);
  // A fake head marker (unsigned) is skipped too, never trusted.
  objects.set(`${FOLDER}/deletions/${stamp(clock + DAY)}.key-abcdef012345.head-999999.${hex(6)}.age`, await seal('{"v":1,"head":999999,"at":1,"sig":"' + '0'.repeat(64) + '"}'));
  const again = await carryDeletions({ part: backupFile, old: null, folder: FOLDER, backupAt: clock - DAY, identity, env: env(), skipUnchecked: true });
  assert.equal(again.fromBucket, 0, 'already in from the last run');
});

test('put-back: a later delete after a put-back is still applied (lab_results is a follow table, never put back, so needs none)', () => {
  const live = registryDb(':memory:');
  const log = setupDeletionLog(live);
  live.prepare("INSERT INTO records VALUES ('Z','h','{}',0)").run();
  const b = new Database(live.serialize());
  del(live, log, 'Z');
  live.prepare("INSERT INTO records VALUES ('Z','h','{}',0)").run();
  log.putBack('records', { id: 'Z' });
  del(live, log, 'Z'); // the real holder deletes it later
  importEntries(b, entriesIn(live).map((e) => ({ ...e, shipped: true })));
  setupDeletionLog(b).applyPending();
  assert.equal(b.prepare("SELECT COUNT(*) FROM records WHERE id='Z'").pluck().get(), 0);
  assert.equal(putBackFor('lab_results', { id: 'LR-' + hex(16).toUpperCase() }), null, 'lab_results: follow table, no put-back needed');
});

test('refuse: holder link can’t refuse; refusing the real tx blocks it for good (so the site refuses only on a definite failure on chain)', () => {
  const db = new Database(':memory:');
  const p = createProveRequests(db);
  const ans = tok(), close = tok();
  const { id } = p.ask({ identity: hex(), challenge: hex(), answerTokenHash: tokenHash(ans), closeTokenHash: tokenHash(close) });
  const real = hex();
  assert.ok(p.answer(id, real, ans).ok);
  assert.equal(p.refuse(id, { txId: real, token: ans }).code, 403);
  assert.ok(p.refuse(id, { txId: real, token: close }).ok); // e.g. a checker page that refused on "not indexed yet"
  assert.equal(p.answer(id, real, ans).reason, 'refused');
  assert.equal(p.close(id, { txId: real, token: close }).code, 409, 'can’t be closed on it either');
});

test('KEEP_MS is 30 days', () => assert.equal(KEEP_MS, 30 * DAY));
