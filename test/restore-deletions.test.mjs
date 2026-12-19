// A restored backup does not bring back what people deleted (deletion-log.js, 18 Dec 2026),
// end to end on a stand-in bucket: the registry saves records and licences, makes a backup,
// then people delete some; the deletions reach the bucket within seconds; the backup is
// restored with restore.mjs into a new file, which holds the deleted rows again; and a
// registry started on that file deletes them again before it answers anything. A batch not
// signed with the database's key stops the restore, and a restore into service without the
// bucket's deletions is refused. No network beyond this machine.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { generateX25519Identity, identityToRecipient, Encrypter, Decrypter } from 'age-encryption';
import { untilReady, waitFor, testBody } from './helpers.mjs';

const require = createRequire(import.meta.url);
const Database = require('better-sqlite3');
const { batchText } = require('../deletion-log.js');
const SERVER = fileURLToPath(new URL('../server.js', import.meta.url));
const OPERATOR = 'restore-deletions-operator-token-0123456789abcdef';

let dir, bucket, identity, recipient, app, base, server, restore, carryDeletions;
/** Shared by the tests below, in order: the first backup, a later one, and the records. */
const run = {};
const objects = new Map();

before(async () => {
  dir = mkdtempSync(join(tmpdir(), 'restore-deletions-'));
  identity = await generateX25519Identity();
  recipient = await identityToRecipient(identity);
  bucket = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const u = new URL(req.url, 'http://x');
      const key = decodeURIComponent(u.pathname.split('/').slice(2).join('/'));
      if (req.method === 'PUT') {
        objects.set(key, Buffer.concat(chunks));
        res.end('');
      } else if (u.searchParams.get('list-type') === '2') {
        const prefix = u.searchParams.get('prefix') ?? '';
        const keys = [...objects.keys()].filter((k) => k.startsWith(prefix));
        res.end(`<ListBucketResult>${keys.map((k) => `<Contents><Key>${k}</Key></Contents>`).join('')}<IsTruncated>false</IsTruncated></ListBucketResult>`);
      } else if (objects.has(key)) res.end(objects.get(key));
      else {
        res.statusCode = 404;
        res.end('<Error><Code>NoSuchKey</Code></Error>');
      }
    });
  });
  await new Promise((r) => bucket.listen(0, '127.0.0.1', r));
  Object.assign(process.env, {
    DB_PATH: join(dir, 'live.db'),
    LAB_RESULTS_DIR: join(dir, 'lab-results'),
    VEILCORE_OTS: 'off',
    VEILCORE_OPERATOR_TOKEN: OPERATOR,
    VEILCORE_ANCHOR_NETWORK: 'mainnet',
    ...bucketEnv(),
  });
  ({ app } = require('../server.js'));
  ({ restore, carryDeletions } = await import('../restore.mjs'));
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  await untilReady(base);
});
after(() => {
  server?.close();
  bucket?.close();
  rmSync(dir, { recursive: true, force: true });
});

function bucketEnv() {
  return {
    BACKUP_AGE_RECIPIENT: recipient,
    BACKUP_S3_ENDPOINT: `http://127.0.0.1:${bucket.address().port}`,
    BACKUP_S3_BUCKET: 'veilcore-backups-test',
    BACKUP_S3_KEY_ID: '005a1b2c3d4e5f60000000042',
    BACKUP_S3_SECRET: 'K005-very-secret-application-key-value',
    BACKUP_S3_REGION: 'us-west-004',
  };
}
const restoreEnv = () => ({ ...bucketEnv(), AGE_IDENTITY: identity });
const quiet = { log: () => {} };

const call = async (method, path, holder, body, extra = {}) => {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: {
      'content-type': 'application/json',
      'x-forwarded-for': `10.${randomBytes(3).join('.')}`,
      ...(holder ? { 'x-holder-key': holder } : {}),
      ...extra,
    },
    ...(body === undefined ? {} : { body: JSON.stringify(method === 'DELETE' || path === '/api/records/dating' ? body : testBody(method, path, holder, body)) }),
  });
  return { status: res.status, json: await res.json().catch(() => ({})) };
};
const operator = { 'x-operator-token': OPERATOR };
const hex = (n = 32) => randomBytes(n).toString('hex');
const recordId = () => `VEIL-${hex(16).toUpperCase()}`;

/** A registry started on `file` (as on Railway after a restore): what it holds once started. */
const startOn = (file) => {
  const script = `
    const { db } = require(${JSON.stringify(SERVER)});
    const ids = (sql) => db.prepare(sql).pluck().all().sort();
    process.stdout.write('@@STATE@@' + JSON.stringify({
      records: ids('SELECT id FROM records'),
      licenses: ids('SELECT id FROM licenses'),
      recordTombstones: db.prepare('SELECT id, holder_key FROM record_tombstones ORDER BY id').all(),
      licenseTombstones: ids('SELECT id FROM license_tombstones'),
      grants: Object.fromEntries(db.prepare('SELECT record_id, show FROM disclosure_grants').all().map((g) => [g.record_id, JSON.parse(g.show)])),
      pending: db.prepare('SELECT COUNT(*) FROM deletion_log WHERE applied_at IS NULL').pluck().get(),
    }));
    process.exit(0);
  `;
  const env = { ...process.env, DB_PATH: file, LAB_RESULTS_DIR: join(dir, 'lab-results-restored') };
  for (const k of Object.keys(bucketEnv())) delete env[k];
  const out = spawnSync(process.execPath, ['-e', script], { env, encoding: 'utf8', timeout: 120_000 });
  assert.equal(out.status, 0, out.stderr);
  return JSON.parse(out.stdout.split('@@STATE@@').pop());
};

const DEL = 'veilcore-registry/mainnet/deletions/';
const stamp = (t) => new Date(t).toISOString().replace(/[:.]/g, '-');
const batchNames = () => [...objects.keys()].filter((k) => k.startsWith(DEL) && /\.s\d+-\d+\./.test(k));
const topNumber = () => Math.max(...batchNames().map((n) => Number(/\.s\d+-(\d+)\./.exec(n)[1])));
const sent = async () => waitFor('deletions sent', async () => (await call('GET', '/admin/backup', undefined, undefined, operator)).json.deletionsWaiting === 0);
const backupNow = async () => {
  const made = await call('POST', '/admin/backup', undefined, undefined, operator);
  assert.equal(made.status, 200, JSON.stringify(made.json));
  return made.json.object;
};
/** Something sealed to the backup key (or another), as a batch named for number n at time t. */
const plant = async (n, t, text, to = recipient) => {
  const e = new Encrypter();
  e.addRecipient(to);
  const name = `${DEL}${stamp(t)}.key-abc000000000.s${n}-${n}.${hex(6)}.age`;
  objects.set(name, Buffer.from(await e.encrypt(text)));
  return name;
};

test('deleted after the backup, deleted again after the restore: records, licences, a narrowed grant, and ids never seen by the backup', async () => {
  const holder = hex();
  const [r1, r2, r3] = [recordId(), recordId(), recordId()];
  Object.assign(run, { holder, r1, r2, r3 });
  const dated = await call('PUT', '/api/records/dating', holder, [r1, r2, r3].map((id) => ({ id, recordFingerprint: hex() })));
  assert.equal(dated.json.ok, true, JSON.stringify(dated.json));
  const { vaultKeyFor, sealForTest } = await import('./helpers.mjs');
  const lic = (id) => sealForTest({ id, recordId: r2, licensee: 'Grower G', terms: {} }, vaultKeyFor(holder), 'licenses');
  assert.equal((await call('PUT', '/api/licenses', holder, [lic('LIC-A'), lic('LIC-B')])).json.ok, true);
  const grant = async (id, show) => {
    const r = await call('PUT', `/api/records/${id}/disclosure`, holder, { show });
    assert.equal(r.status, 200, JSON.stringify(r.json));
  };
  await grant(r2, ['existence', 'descent-clean']);
  await grant(r3, ['existence']);

  // The day's backup.
  run.object = await backupNow();

  // After it: one record and one licence deleted; one record made and deleted; r2 shares less
  // (logged), r3 shares more (not logged).
  assert.deepEqual((await call('DELETE', '/api/records', holder, { ids: [r1] })).json.removed, [r1]);
  assert.deepEqual((await call('DELETE', '/api/licenses', holder, { ids: ['LIC-A'] })).json.removed, ['LIC-A']);
  const late = recordId();
  assert.equal((await call('PUT', '/api/records/dating', holder, [{ id: late, recordFingerprint: hex() }])).json.ok, true);
  assert.deepEqual((await call('DELETE', '/api/records', holder, { ids: [late] })).json.removed, [late]);
  await grant(r2, ['existence']);
  await grant(r3, ['existence', 'descent-clean']);

  // They reach the bucket by themselves, within seconds, sealed (no id readable there).
  await sent();
  assert.ok(batchNames().length >= 1);
  for (const k of batchNames()) assert.equal(objects.get(k).includes(Buffer.from(r1)), false);
  assert.equal((await call('GET', '/alerts')).json.problems.includes('deletions-behind'), false);

  // The volume is lost: the backup is put back into a new file. It holds the deleted rows again.
  const restored = join(dir, 'restored.db');
  const out = await restore({ from: { object: run.object }, to: restored, env: restoreEnv(), ...quiet });
  assert.equal(out.deletions.fromBucket, 4, 'r1, LIC-A, the late record, and r2\'s narrower grant');
  const before = new Database(restored, { readonly: true });
  assert.ok(before.prepare('SELECT 1 FROM records WHERE id = ?').get(r1), 'the backup brought the deleted record back');
  assert.ok(before.prepare('SELECT 1 FROM licenses WHERE id = ?').get('LIC-A'));
  assert.deepEqual(JSON.parse(before.prepare('SELECT show FROM disclosure_grants WHERE record_id = ?').get(r2).show), ['existence', 'descent-clean']);
  before.close();

  // Started on it, the registry deletes them again before anything else.
  const now = startOn(restored);
  assert.deepEqual(now.records, [r2, r3].sort());
  assert.deepEqual(now.licenses, ['LIC-B']);
  assert.deepEqual(now.licenseTombstones, ['LIC-A']);
  assert.equal(now.grants[r2], undefined, 'what r2 stopped sharing is not shared again: its grant is gone (fail closed)');
  assert.deepEqual(now.grants[r3], ['existence'], 'a widening after the backup is simply lost, as any change since is');
  const tomb = Object.fromEntries(now.recordTombstones.map((t) => [t.id, t.holder_key]));
  assert.match(tomb[r1], /^h1:[0-9a-f]{64}$/, 'the tombstone made again from the row that came back');
  assert.equal(tomb[late], 'h1:none', 'a record the backup never saw: its id is still refused');
  assert.equal(now.pending, 0);
  // A second start changes nothing.
  assert.deepEqual(startOn(restored), now);

  // A later backup (it knows deletions were sent), then one more delete.
  run.object2 = await backupNow();
  assert.deepEqual((await call('DELETE', '/api/records', holder, { ids: [r3] })).json.removed, [r3]);
  await sent();
});

test('none may be missing: a wrong folder, or a gap in the numbers, stops the restore', async () => {
  const file = join(dir, 'b2.age');
  writeFileSync(file, objects.get(run.object2));
  await assert.rejects(
    restore({ from: { file }, to: join(dir, 'w1.db'), deletionsFrom: 'veilcore-registry/testnet', env: restoreEnv(), ...quiet }),
    /holds no head marker signed with this database's key/,
  );
  const ok = await restore({ from: { file }, to: join(dir, 'w2.db'), deletionsFrom: 'veilcore-registry/mainnet', env: restoreEnv(), ...quiet });
  assert.equal(ok.deletions.fromBucket, 1, 'only the delete after the later backup');
  assert.deepEqual(startOn(join(dir, 'w2.db')).records, [run.r2]);

  // A batch gone from the middle: the numbers have a gap.
  const first = batchNames().find((n) => /\.s1-\d+\./.test(n));
  const bytes = objects.get(first);
  objects.delete(first);
  try {
    await assert.rejects(restore({ from: { object: run.object }, to: join(dir, 'w3.db'), env: restoreEnv(), ...quiet }), /missing deletion numbers from 1 /);
  } finally {
    objects.set(first, bytes);
  }
  // The later backup restores even once the batch holding its own last number is gone (the
  // bucket's lifecycle removes batches ~181 days after upload): the fresh marker vouches for the folder.
  const floorBatch = batchNames().find((n) => /\.s\d+-\d+\./.test(n) && !/\.s1-/.test(n) && Number(/\.s\d+-(\d+)\./.exec(n)[1]) < topNumber());
  if (floorBatch) {
    const keep = objects.get(floorBatch);
    objects.delete(floorBatch);
    try {
      const ok2 = await restore({ from: { object: run.object2 }, to: join(dir, 'w4.db'), env: restoreEnv(), ...quiet });
      assert.equal(ok2.deletions.fromBucket, 1);
    } finally {
      objects.set(floorBatch, keep);
    }
  }
});

test('a batch not signed with the database\'s key stops the restore unless it predates the backup; it can be left out only on purpose', async () => {
  const forged = batchText(randomBytes(32), [{ e: hex(16), s: topNumber() + 1, k: 'license', r: { id: 'LIC-B' }, at: Date.now() }]);
  const name = await plant(topNumber() + 1, Date.now(), forged);
  try {
    await assert.rejects(restore({ from: { object: run.object }, to: join(dir, 'r2.db'), env: restoreEnv(), ...quiet }), /not signed with this database's key.*someone other than the registry/);
    assert.equal(existsSync(join(dir, 'r2.db')), false);
    const out = await restore({ from: { object: run.object }, to: join(dir, 'r3.db'), env: restoreEnv(), skipUncheckedDeletions: true, ...quiet });
    assert.equal(out.deletions.unchecked, 1);
    assert.deepEqual(startOn(join(dir, 'r3.db')).licenses, ['LIC-B'], 'the forged deletion was not applied');
  } finally {
    objects.delete(name);
  }
  // The same forged batch dated before the backup: skipped, it can't hold anything the backup lacks.
  const old = await plant(topNumber() + 1, stampTime(run.object) - 60_000, forged);
  try {
    const out = await restore({ from: { object: run.object }, to: join(dir, 'r4.db'), env: restoreEnv(), ...quiet });
    assert.equal(out.deletions.unchecked, 0);
  } finally {
    objects.delete(old);
  }
});

function stampTime(name) {
  const m = /(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})-(\d{3})Z/.exec(name);
  return Date.parse(`${m[1]}T${m[2]}:${m[3]}:${m[4]}.${m[5]}Z`);
}

test('after the backup key changes, a batch sealed to the old key before the backup is not needed; one after it is', async () => {
  const gone = await identityToRecipient(await generateX25519Identity());
  const before = await plant(topNumber() + 1, stampTime(run.object) - 60_000, '{}', gone);
  try {
    const ok = await restore({ from: { object: run.object }, to: join(dir, 'k1.db'), env: restoreEnv(), ...quiet });
    assert.equal(ok.deletions.fromBucket, 5);
    const after = await plant(topNumber() + 1, Date.now() + 60_000, '{}', gone);
    try {
      await assert.rejects(restore({ from: { object: run.object }, to: join(dir, 'k2.db'), env: restoreEnv(), ...quiet }), /did not open \(sealed to key abc000000000/);
    } finally {
      objects.delete(after);
    }
  } finally {
    objects.delete(before);
  }
});

test('a backup from before deletions were logged: a plain message, and a newer backup\'s key checks the batches', async () => {
  // Make one: the first backup, opened, with everything about the log taken out, sealed again under an older name.
  const plain = join(dir, 'pre.db');
  const d = new Decrypter();
  d.addIdentity(identity);
  const { gunzipSync } = await import('node:zlib');
  writeFileSync(plain, gunzipSync(Buffer.from(await d.decrypt(new Uint8Array(objects.get(run.object))))));
  const p = new Database(plain);
  p.exec('DROP TABLE deletion_log; DROP TABLE deletion_log_meta;');
  p.close();
  const { sealFile } = await import('../backup.mjs');
  const sealed = await sealFile(plain, recipient, `${plain}.age`);
  const preName = `veilcore-registry/mainnet/${stamp(stampTime(run.object) - 3_600_000)}.key-abc000000000.sqlite.gz.age`;
  const { readFileSync } = await import('node:fs');
  objects.set(preName, readFileSync(sealed.path));
  try {
    await assert.rejects(
      restore({ from: { object: preName }, to: join(dir, 'p1.db'), env: restoreEnv(), ...quiet }),
      /made before deletions were logged.*--deletions-key-from/,
    );
    const ok = await restore({ from: { object: preName }, to: join(dir, 'p2.db'), deletionsKeyFrom: run.object2, env: restoreEnv(), ...quiet });
    assert.equal(ok.deletions.fromBucket, 5);
    assert.deepEqual(startOn(join(dir, 'p2.db')).records, [run.r2]);
  } finally {
    objects.delete(preName);
  }
});

test('into service, a restore must bring the deletions: from the bucket, or refused unless told to go without', async () => {
  const file = join(dir, 'downloaded.age');
  writeFileSync(file, objects.get(run.object));
  const target = join(dir, 'service.db');
  writeFileSync(target, 'a damaged database');
  await assert.rejects(
    restore({ from: { file }, to: target, replace: true, env: restoreEnv(), ...quiet }),
    /must bring back what was deleted since the backup/,
  );
  const ok = await restore({ from: { file }, to: target, replace: true, deletionsFrom: 'veilcore-registry/mainnet', env: restoreEnv(), ...quiet });
  assert.equal(ok.deletions.fromBucket, 5);
  assert.equal(ok.deletions.oldUnreadable, true, 'the damaged file it replaced is said not to open');
});

test('the file being replaced gives up the deletions the bucket never got', async () => {
  const part = join(dir, 'part.db');
  await restore({ from: { object: run.object }, to: part, env: restoreEnv(), ...quiet });
  // The live file, with one more deletion that was never sent (the bucket was down).
  const old = join(dir, 'old.db');
  await require('../server.js').db.backup(old);
  const o = new Database(old);
  o.prepare("INSERT INTO deletion_log (entry, seq, kind, ref, target, at, shipped_at, applied_at) VALUES (?, 9999, 'license', ?, ?, ?, NULL, ?)")
    .run(hex(16), '{"id":"LIC-B"}', 'license:{"id":"LIC-B"}', Date.now(), Date.now());
  o.close();
  const fresh = join(dir, 'fresh.db');
  copyFileSync(part, fresh);
  const out = await carryDeletions({ part: fresh, old, folder: null, backupAt: null, identity: [identity] });
  assert.equal(out.fromOld, 1, 'only the one the restored file lacks');
  assert.deepEqual(startOn(fresh).licenses, []);
});
