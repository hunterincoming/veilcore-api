// The independent review's third-round attack tests for PR #22, kept with what each found
// fixed: a put-back cancels only what was done after its copy was taken (never the holder's own
// earlier narrowing or delete), and the head marker is chosen by its number, not its date.
// No network beyond this machine.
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
/** Ship what is waiting, as backup.mjs does. */
const ship = async (log, t) => {
  const rows = log.unshipped();
  if (!rows.length) return;
  const b = log.batchFor(rows);
  objects.set(`${FOLDER}/deletions/${stamp(t)}.key-abcdef012345.s${b.from}-${b.to}.${hex(6)}.age`, await seal(b.text));
  objects.set(`${FOLDER}/deletions/${stamp(t)}.key-abcdef012345.head-${b.to}.${hex(6)}.age`, await seal(log.markerFor(b.to, t)));
  log.markShipped(rows.map((r) => r.entry), t);
};
const registryDb = (file) => {
  const db = new Database(file);
  db.exec(`CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, holder_key TEXT, body TEXT, updated_at INTEGER);
           CREATE TABLE IF NOT EXISTS record_tombstones (id TEXT PRIMARY KEY, holder_key TEXT, fingerprint TEXT, deleted_at INTEGER);`);
  return db;
};
const del = (db, log, id) => db.transaction(() => { db.prepare('DELETE FROM records WHERE id = ?').run(id); log.note('record', { id }); })();

const grantsDb = () => {
  const live = new Database(':memory:');
  live.exec("CREATE TABLE disclosure_grants (record_id TEXT PRIMARY KEY, holder_key TEXT, show TEXT, updated_at INTEGER, grant_values TEXT, for_fingerprint TEXT)");
  live.prepare("INSERT INTO disclosure_grants VALUES ('R','v','[\"name\",\"bred-by\"]',0,'{}',NULL)").run();
  return live;
};
const narrow = (live, log, show) =>
  live.transaction(() => { live.prepare("UPDATE disclosure_grants SET show = ? WHERE record_id='R'").run(show); log.note('disclosure', { recordId: 'R' }); })();
const restoreOnto = (b, live) => {
  importEntries(b, entriesIn(live).map((e) => ({ ...e, shipped: true })));
  setupDeletionLog(b).applyPending();
  return b.prepare("SELECT show FROM disclosure_grants WHERE record_id='R'").get()?.show;
};

test('fixed (round 3): the holder narrows, then a thief changes keys and narrows more, the reversal puts the grant back: the holder\'s narrowing still holds after a restore', () => {
  const live = grantsDb();
  const log = setupDeletionLog(live);
  const b = new Database(live.serialize()); // backup: wide grant
  narrow(live, log, '["name"]'); // the holder's own narrowing
  const since = log.currentSeq(); // the key change: its copy (holder_move_snapshot) is taken now
  narrow(live, log, '[]'); // the thief narrows further
  live.prepare("UPDATE disclosure_grants SET show='[\"name\"]' WHERE record_id='R'").run();
  log.putBack('disclosure_grants', { record_id: 'R' }, since); // the reversal puts the copy back
  assert.equal(restoreOnto(b, live), undefined, 'the holder stopped sharing bred-by: the grant is off (fail closed), never the backup\'s wider one');
});

test('fixed (round 3): the other order: a narrowing only the thief made is cancelled by the put-back', () => {
  const live = grantsDb();
  const log = setupDeletionLog(live);
  const b = new Database(live.serialize());
  const since = log.currentSeq(); // the copy, holding the wide grant
  narrow(live, log, '["name"]'); // the thief
  live.prepare("UPDATE disclosure_grants SET show='[\"name\",\"bred-by\"]' WHERE record_id='R'").run();
  log.putBack('disclosure_grants', { record_id: 'R' }, since);
  assert.equal(restoreOnto(b, live), '["name","bred-by"]', 'what the holder shared stays shared');
});

test('fixed (round 3): records the same way: a delete before the copy stays done, one after it is cancelled', () => {
  const live = registryDb(':memory:');
  const log = setupDeletionLog(live);
  for (const id of ['MINE', 'STOLEN']) live.prepare("INSERT INTO records VALUES (?, 'h', '{}', 0)").run(id);
  const b = new Database(live.serialize());
  del(live, log, 'MINE'); // the holder deletes it
  const since = log.currentSeq(); // the copy is taken
  del(live, log, 'STOLEN'); // the thief deletes it
  // The reversal puts back STOLEN; MINE, gone before the copy, isn't in it. Even a put-back of
  // MINE from this copy (an operator's mistake) would not cancel the holder's delete.
  for (const id of ['STOLEN', 'MINE']) {
    live.prepare("INSERT INTO records VALUES (?, 'h', '{}', 0)").run(id);
    log.putBack('records', { id }, since);
  }
  importEntries(b, entriesIn(live).map((e) => ({ ...e, shipped: true })));
  setupDeletionLog(b).applyPending();
  assert.deepEqual(b.prepare('SELECT id FROM records').pluck().all(), ['STOLEN']);
});

test('fixed (round 3): an older valid marker put up again under a newer date (or a skewed clock) doesn\'t win: the highest number does', async () => {
  objects.clear();
  let clock = Date.parse('2027-05-01T00:00:00Z');
  const live = registryDb(join(dir, 'live3.db'));
  const log = setupDeletionLog(live, { now: () => clock });
  for (const id of ['A', 'B', 'C']) live.prepare("INSERT INTO records VALUES (?, 'h', '{}', 0)").run(id);
  del(live, log, 'A');
  await ship(log, clock); // marker head-1
  const oldMarkerName = [...objects.keys()].find((k) => k.includes('.head-1.'));
  clock += DAY;
  del(live, log, 'B');
  await ship(log, clock); // marker head-2
  const backupFile = join(dir, 'backup3.db');
  writeFileSync(backupFile, live.serialize()); // floor 2
  clock += DAY;
  // Replay: the marker for head 1, same bytes, under a newer name.
  objects.set(`${FOLDER}/deletions/${stamp(clock)}.key-abcdef012345.head-1.${hex(6)}.age`, objects.get(oldMarkerName));
  const out = await carryDeletions({ part: backupFile, old: null, folder: FOLDER, backupAt: clock - DAY, identity, env: env() });
  assert.equal(out.added, 0);
  // A marker whose name claims a higher number than it signs is skipped, never trusted.
  objects.set(`${FOLDER}/deletions/${stamp(clock)}.key-abcdef012345.head-9.${hex(6)}.age`, objects.get(oldMarkerName));
  const again = await carryDeletions({ part: backupFile, old: null, folder: FOLDER, backupAt: clock - DAY, identity, env: env() });
  assert.equal(again.added, 0);
});
