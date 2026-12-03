// Post-quantum backups (3 Dec 2026): BACKUP_AGE_RECIPIENT may be an age1pq1… key (X25519 +
// ML-KEM-768, age's mlkem768x25519). A backup sealed to one carries only the post-quantum
// stanza, opens with the matching AGE-SECRET-KEY-PQ-1… key through restore.mjs, and not with
// an X25519 key. Wrong values are refused at start, without repeating them. Every key here is
// made fresh by the test and thrown away; none is written to the repository. No network.
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { gunzipSync } from 'node:zlib';
import { createRequire } from 'node:module';
import { Decrypter, generateHybridIdentity, generateX25519Identity, identityToRecipient } from 'age-encryption';
import { backupConfig, startBackups, recipientId, recipientKind } from '../backup.mjs';
import { restore, identitiesFrom, identityFrom } from '../restore.mjs';

const require = createRequire(import.meta.url);
const Database = require('better-sqlite3');

let pqIdentity;
let pqRecipient;
let oldIdentity;
let oldRecipient;
let bucket; // { server, base, objects }
let dir;
before(async () => {
  pqIdentity = await generateHybridIdentity();
  pqRecipient = await identityToRecipient(pqIdentity);
  oldIdentity = await generateX25519Identity();
  oldRecipient = await identityToRecipient(oldIdentity);
  const objects = new Map();
  const box = { objects };
  box.server = createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const key = decodeURIComponent(new URL(req.url, 'http://x').pathname.split('/').slice(2).join('/'));
      if (req.method === 'PUT') objects.set(key, Buffer.concat(chunks));
      res.end(req.method === 'GET' && objects.has(key) ? objects.get(key) : '');
    });
  });
  await new Promise((r) => box.server.listen(0, '127.0.0.1', r));
  box.base = `http://127.0.0.1:${box.server.address().port}`;
  bucket = box;
  dir = mkdtempSync(join(tmpdir(), 'backup-pq-'));
});
after(() => {
  bucket.server.close();
  rmSync(dir, { recursive: true, force: true });
});

const envFor = (over = {}) => ({
  BACKUP_AGE_RECIPIENT: pqRecipient,
  BACKUP_S3_ENDPOINT: bucket.base,
  BACKUP_S3_BUCKET: 'veilcore-backups-test',
  BACKUP_S3_KEY_ID: '005a1b2c3d4e5f60000000042',
  BACKUP_S3_SECRET: 'K005-very-secret-application-key-value',
  BACKUP_S3_REGION: 'us-west-004',
  VEILCORE_ANCHOR_NETWORK: 'mainnet',
  ...over,
});

const quiet = () => {
  const lines = [];
  return { lines, log: (...a) => lines.push(a.join(' ')), error: (...a) => lines.push(a.join(' ')) };
};

const sampleDb = (n) => {
  const db = new Database(':memory:');
  db.exec('CREATE TABLE records (id TEXT PRIMARY KEY, body TEXT NOT NULL)');
  const ins = db.prepare('INSERT INTO records VALUES (?, ?)');
  for (let i = 0; i < n; i++) ins.run(`rec-${i}`, JSON.stringify({ strainName: `Line ${i}` }));
  return db;
};

test('the keys are what age 1.3 makes: AGE-SECRET-KEY-PQ-1… and a ~2,000-character age1pq1…', () => {
  assert.match(pqIdentity, /^AGE-SECRET-KEY-PQ-1[0-9A-Z]+$/);
  assert.match(pqRecipient, /^age1pq1[0-9a-z]+$/);
  assert.ok(pqRecipient.length > 1900 && pqRecipient.length < 2100, `length ${pqRecipient.length}`);
  assert.equal(recipientKind(pqRecipient), 'hybrid');
  assert.equal(recipientKind(oldRecipient), 'x25519');
});

test('settings: a post-quantum key is taken, and its kind and id are shown, never the key', () => {
  const c = backupConfig(envFor());
  assert.equal(c.on, true, c.problem);
  assert.equal(c.recipientKind, 'hybrid');
  assert.equal(c.recipientId, recipientId(pqRecipient));
  // Spaces or a line break at either end (a pasted value) are fine.
  assert.equal(backupConfig(envFor({ BACKUP_AGE_RECIPIENT: `\n ${pqRecipient} \n` })).on, true);
});

test('settings: wrong values are refused at start, and none is repeated back', () => {
  const refused = (value, why) => {
    const c = backupConfig(envFor({ BACKUP_AGE_RECIPIENT: value }));
    assert.equal(c.on, false, `accepted: ${why}`);
    assert.ok(!c.problem.includes(value.trim()), `repeated the value: ${why}`);
    return c.problem;
  };
  // The post-quantum PRIVATE key pasted where the public one goes.
  assert.match(refused(pqIdentity, 'pq private key'), /PRIVATE key/);
  // Wrapped by a text field: a line break inside.
  const mid = Math.floor(pqRecipient.length / 2);
  assert.match(refused(`${pqRecipient.slice(0, mid)}\n${pqRecipient.slice(mid)}`, 'wrapped'), /one line/);
  // Two keys (the old and the new) together: that would open with the old key alone.
  assert.match(refused(`${pqRecipient},${oldRecipient}`, 'two keys, comma'), /exactly one public key/);
  assert.match(refused(`${pqRecipient} ${oldRecipient}`, 'two keys, space'), /exactly one public key/);
  // Cut short in the copy, or one letter changed.
  assert.match(refused(pqRecipient.slice(0, 1500), 'truncated'), /not a valid age public key/);
  const typo = pqRecipient.slice(0, -1) + (pqRecipient.endsWith('q') ? 'p' : 'q');
  assert.match(refused(typo, 'typo'), /not a valid age public key/);
  // A hardware-token key restore.mjs could not use.
  assert.match(refused(`age1tagpq1${pqRecipient.slice(7)}`, 'tag key'), /hardware-token/);
});

test('a backup sealed to a post-quantum key: only the hybrid stanza, opens with its key, not with an X25519 key', async () => {
  const out = quiet();
  const b = startBackups({ db: sampleDb(7), env: envFor(), fetchImpl: fetch, firstRunMs: 3_600_000, ...out });
  let object;
  try {
    const r = await b.runNow();
    assert.equal(r.ok, true, JSON.stringify(r));
    object = r.object;
    assert.match(object, new RegExp(`\\.key-${recipientId(pqRecipient)}\\.sqlite\\.gz\\.age$`));
    const s = b.status();
    assert.equal(s.recipientKind, 'hybrid');
    const logged = out.lines.join('\n');
    assert.match(logged, new RegExp(`sealed to key ${recipientId(pqRecipient)} \\(post-quantum hybrid\\)`));
    // The log never carries key material: neither the public key nor any part of it.
    assert.ok(!logged.includes(pqRecipient.slice(7, 60)));
  } finally {
    b.stop();
  }
  const body = bucket.objects.get(object);
  // The header: one recipient stanza, mlkem768x25519; no X25519 stanza that a curve break opens.
  const header = body.subarray(0, body.indexOf('\n---')).toString('latin1');
  assert.match(header, /^age-encryption\.org\/v1\n-> mlkem768x25519 /);
  assert.equal((header.match(/^-> /gm) ?? []).length, 1);
  assert.ok(!/^-> X25519 /m.test(header));
  assert.ok(!body.includes('Line 3'));

  // Opened directly with the post-quantum key: the whole database.
  const d = new Decrypter();
  d.addIdentity(pqIdentity);
  const db = new Database(gunzipSync(await d.decrypt(new Uint8Array(body))));
  assert.equal(db.prepare('SELECT count(*) n FROM records').get().n, 7);
  db.close();

  // restore.mjs: the drill on a downloaded file, the key with a note around it.
  const file = join(dir, 'pq.sqlite.gz.age');
  writeFileSync(file, body);
  const q = { log: () => {}, error: () => {} };
  const r1 = await restore({ from: { file }, to: join(dir, 'r1.db'), env: { AGE_IDENTITY: `# backup key\n${pqIdentity}\n` }, ...q });
  assert.equal(r1.records, 7);
  // Both keys in the variable (around the change): the right one is used.
  const r2 = await restore({ from: { file }, to: join(dir, 'r2.db'), env: { AGE_IDENTITY: `${oldIdentity}\n${pqIdentity}` }, ...q });
  assert.equal(r2.records, 7);
  // The old X25519 key alone does not open it.
  await assert.rejects(
    restore({ from: { file }, to: join(dir, 'r3.db'), env: { AGE_IDENTITY: oldIdentity }, ...q }),
    /does not open that backup/,
  );
  // Another post-quantum key does not either.
  await assert.rejects(
    restore({ from: { file }, to: join(dir, 'r4.db'), env: { AGE_IDENTITY: await generateHybridIdentity() }, ...q }),
    /does not open that backup/,
  );
});

test('an old X25519 backup still restores after the change, with the old key', async () => {
  const b = startBackups({ db: sampleDb(2), env: envFor({ BACKUP_AGE_RECIPIENT: oldRecipient }), fetchImpl: fetch, firstRunMs: 3_600_000, ...quiet() });
  let object;
  try {
    object = (await b.runNow()).object;
    assert.equal(b.status().recipientKind, 'x25519');
  } finally {
    b.stop();
  }
  const file = join(dir, 'old.sqlite.gz.age');
  writeFileSync(file, bucket.objects.get(object));
  const q = { log: () => {}, error: () => {} };
  const r = await restore({ from: { file }, to: join(dir, 'old.db'), env: { AGE_IDENTITY: `${pqIdentity} ${oldIdentity}` }, ...q });
  assert.equal(r.records, 2);
  await assert.rejects(
    restore({ from: { file }, to: join(dir, 'old2.db'), env: { AGE_IDENTITY: pqIdentity }, ...q }),
    /does not open that backup/,
  );
});

test('reading keys: both kinds found, a note around them ignored, none is an error that repeats nothing', () => {
  assert.deepEqual(identitiesFrom(`old: ${oldIdentity}\nnew: ${pqIdentity}\n`), [oldIdentity, pqIdentity]);
  assert.equal(identityFrom(`  ${pqIdentity}  `), pqIdentity);
  assert.throws(() => identitiesFrom('age1pq1notaprivatekey'), /no age private key \(AGE-SECRET-KEY-PQ-1… or AGE-SECRET-KEY-1…\)/);
});
