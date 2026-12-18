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
import { generateX25519Identity, identityToRecipient, Encrypter } from 'age-encryption';
import { untilReady, waitFor, testBody } from './helpers.mjs';

const require = createRequire(import.meta.url);
const Database = require('better-sqlite3');
const { batchText } = require('../deletion-log.js');
const SERVER = fileURLToPath(new URL('../server.js', import.meta.url));
const OPERATOR = 'restore-deletions-operator-token-0123456789abcdef';

let dir, bucket, identity, recipient, app, base, server, restore, carryDeletions;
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

test('deleted after the backup, deleted again after the restore: records, licences, and ids never seen by the backup', async () => {
  const holder = hex();
  const [r1, r2, r3] = [recordId(), recordId(), recordId()];
  const dated = await call('PUT', '/api/records/dating', holder, [r1, r2, r3].map((id) => ({ id, recordFingerprint: hex() })));
  assert.equal(dated.json.ok, true, JSON.stringify(dated.json));
  const { vaultKeyFor, sealForTest } = await import('./helpers.mjs');
  const lic = (id) => sealForTest({ id, recordId: r2, licensee: 'Grower G', terms: {} }, vaultKeyFor(holder), 'licenses');
  assert.equal((await call('PUT', '/api/licenses', holder, [lic('LIC-A'), lic('LIC-B')])).json.ok, true);

  // The day's backup.
  const made = await call('POST', '/admin/backup', undefined, undefined, operator);
  assert.equal(made.status, 200, JSON.stringify(made.json));
  const object = made.json.object;

  // After it: one record and one licence deleted; one record made and deleted.
  assert.deepEqual((await call('DELETE', '/api/records', holder, { ids: [r1] })).json.removed, [r1]);
  assert.deepEqual((await call('DELETE', '/api/licenses', holder, { ids: ['LIC-A'] })).json.removed, ['LIC-A']);
  const late = recordId();
  assert.equal((await call('PUT', '/api/records/dating', holder, [{ id: late, recordFingerprint: hex() }])).json.ok, true);
  assert.deepEqual((await call('DELETE', '/api/records', holder, { ids: [late] })).json.removed, [late]);

  // They reach the bucket by themselves, within seconds, sealed (no id readable there).
  await waitFor('deletions sent', async () => (await call('GET', '/admin/backup', undefined, undefined, operator)).json.deletionsWaiting === 0);
  const batches = [...objects.keys()].filter((k) => k.startsWith('veilcore-registry/mainnet/deletions/'));
  assert.ok(batches.length >= 1);
  for (const k of batches) assert.equal(objects.get(k).includes(Buffer.from(r1)), false);
  assert.equal((await call('GET', '/alerts')).json.problems.includes('deletions-behind'), false);

  // The volume is lost: the backup is put back into a new file. It holds the deleted rows again.
  const restored = join(dir, 'restored.db');
  const out = await restore({ from: { object }, to: restored, env: restoreEnv(), ...quiet });
  assert.equal(out.deletions.fromBucket, 3, 'r1, LIC-A and the late record');
  const before = new Database(restored, { readonly: true });
  assert.ok(before.prepare('SELECT 1 FROM records WHERE id = ?').get(r1), 'the backup brought the deleted record back');
  assert.ok(before.prepare('SELECT 1 FROM licenses WHERE id = ?').get('LIC-A'));
  before.close();

  // Started on it, the registry deletes them again before anything else.
  const now = startOn(restored);
  assert.deepEqual(now.records, [r2, r3].sort());
  assert.deepEqual(now.licenses, ['LIC-B']);
  assert.deepEqual(now.licenseTombstones, ['LIC-A']);
  const tomb = Object.fromEntries(now.recordTombstones.map((t) => [t.id, t.holder_key]));
  assert.match(tomb[r1], /^h1:[0-9a-f]{64}$/, 'the tombstone made again from the row that came back');
  assert.equal(tomb[late], 'h1:none', 'a record the backup never saw: its id is still refused');
  assert.equal(now.pending, 0);
  // A second start changes nothing.
  assert.deepEqual(startOn(restored), now);
});

test('a batch not signed with the database\'s key stops the restore; it can be left out only on purpose', async () => {
  const object = [...objects.keys()].find((k) => k.endsWith('.sqlite.gz.age'));
  // Anyone with the bucket's upload key and the public key could seal a batch: it is not signed with the database's key.
  const e = new Encrypter();
  e.addRecipient(recipient);
  const forged = batchText(randomBytes(32), [{ e: hex(16), k: 'license', r: { id: 'LIC-B' }, at: Date.now() }]);
  const name = `veilcore-registry/mainnet/deletions/${new Date().toISOString().replace(/[:.]/g, '-')}.key-forged000000.aaaa.age`;
  objects.set(name, Buffer.from(await e.encrypt(forged)));
  try {
    await assert.rejects(restore({ from: { object }, to: join(dir, 'r2.db'), env: restoreEnv(), ...quiet }), /not signed with this database's key/);
    assert.equal(existsSync(join(dir, 'r2.db')), false);
    const out = await restore({ from: { object }, to: join(dir, 'r3.db'), env: restoreEnv(), skipUncheckedDeletions: true, ...quiet });
    assert.equal(out.deletions.unchecked, 1);
    assert.deepEqual(startOn(join(dir, 'r3.db')).licenses, ['LIC-B'], 'the forged deletion was not applied');
  } finally {
    objects.delete(name);
  }
});

test('after the backup key changes, a batch sealed to the old key before the backup is not needed; one after it is', async () => {
  const object = [...objects.keys()].find((k) => k.endsWith('.sqlite.gz.age'));
  const backupAt = Date.parse(object.match(/(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})-(\d{3})Z/).slice(1).reduce((a, p, i) => a + (i === 0 ? p + 'T' : i < 3 ? p + ':' : i === 3 ? p + '.' : p + 'Z'), ''));
  const gone = await generateX25519Identity();
  const e = new Encrypter();
  e.addRecipient(await identityToRecipient(gone));
  const sealed = Buffer.from(await e.encrypt('{}'));
  const stamp = (t) => new Date(t).toISOString().replace(/[:.]/g, '-');
  const before = `veilcore-registry/mainnet/deletions/${stamp(backupAt - 60_000)}.key-abc000000000.bbbb.age`;
  objects.set(before, sealed);
  try {
    const ok = await restore({ from: { object }, to: join(dir, 'k1.db'), env: restoreEnv(), ...quiet });
    assert.equal(ok.deletions.fromBucket, 3);
    const after = `veilcore-registry/mainnet/deletions/${stamp(Date.now() + 60_000)}.key-abc000000000.cccc.age`;
    objects.set(after, sealed);
    try {
      await assert.rejects(restore({ from: { object }, to: join(dir, 'k2.db'), env: restoreEnv(), ...quiet }), /did not open \(sealed to key abc000000000/);
    } finally {
      objects.delete(after);
    }
  } finally {
    objects.delete(before);
  }
});

test('into service, a restore must bring the deletions: from the bucket, or refused unless told to go without', async () => {
  const object = [...objects.keys()].find((k) => k.endsWith('.sqlite.gz.age'));
  const file = join(dir, 'downloaded.age');
  writeFileSync(file, objects.get(object));
  const target = join(dir, 'service.db');
  writeFileSync(target, 'a damaged database');
  await assert.rejects(
    restore({ from: { file }, to: target, replace: true, env: restoreEnv(), ...quiet }),
    /must bring back what was deleted since the backup/,
  );
  const ok = await restore({ from: { file }, to: target, replace: true, deletionsFrom: 'veilcore-registry/mainnet', env: restoreEnv(), ...quiet });
  assert.equal(ok.deletions.fromBucket, 3);
  assert.equal(ok.deletions.oldUnreadable, true, 'the damaged file it replaced is said not to open');
});

test('the file being replaced gives up the deletions the bucket never got', async () => {
  const object = [...objects.keys()].find((k) => k.endsWith('.sqlite.gz.age'));
  const part = join(dir, 'part.db');
  await restore({ from: { object }, to: part, env: restoreEnv(), ...quiet });
  // The live file, with one more deletion that was never sent (the bucket was down).
  const old = join(dir, 'old.db');
  await require('../server.js').db.backup(old);
  const o = new Database(old);
  o.prepare('INSERT INTO deletion_log (entry, kind, ref, at, shipped_at, applied_at) VALUES (?, ?, ?, ?, NULL, ?)').run(hex(16), 'license', '{"id":"LIC-B"}', Date.now(), Date.now());
  o.close();
  const fresh = join(dir, 'fresh.db');
  copyFileSync(part, fresh);
  const out = await carryDeletions({ part: fresh, old, folder: null, backupAt: null, identity: [identity] });
  assert.equal(out.fromOld, 1, 'only the one the restored file lacks');
  assert.deepEqual(startOn(fresh).licenses, []);
});
