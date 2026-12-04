// Changing keys, eighth review (4 Dec 2026): a restore never releases anything that must stay
// reserved, with what must happen written out by hand (holder-move-restore.js, holder-move.js).
//   - KH8-1: a proof code's first-holder row is never removed, so a stranger can't take it
//     during a hold; KH8-2: a deleted licence id stays deleted, so a leaver can't take it with a
//     second key;
//   - the ids of rows a restore removes stay reserved while their copy is kept;
//   - KH8-3 to KH8-7: atomic, alerts say only a code, one confirm wins, the leaver can't write
//     during the hold, an undo with a delivery claimed during the hold;
//   - the operator can put a kept-aside copy back once its key is free;
//   - a copy from an older snapshot never writes NULL over a column it lacks;
//   - a plan the leaver bought during the window stays with the leaver's key;
//   - a lab's daily upload count follows its key;
//   - every column of every table that holds a key's stored form is moved or listed, with why.
// No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { canonicalise, sha256Hex, newNonce } from 'veilcore-records';
import { untilReady, sealForTest, openForTest, vaultKeyFor, kidOf, sealedAad, sealOfferForTest, offerFromRecord, handleTagFor, sealCustodyForTest } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
process.env.VEILCORE_OPERATOR_TOKEN = 'holder-move-test-operator-token-0123456789';
const OP = 'holder-move-test-operator-token-0123456789';
const require = createRequire(import.meta.url);
const { app, db } = require('../server.js');
const { storedHolderKey } = require('../holder-key.js');
const { MOVE_COLUMNS } = require('../holder-move.js');
const { OWNERSHIP } = require('../holder-move-restore.js');
const asOperator = { 'x-operator-token': OP };
const HOUR = 3600_000;
const DAY = 86_400_000;

const key = () => randomBytes(32).toString('hex');

let base, server;
before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  await untilReady(base);
});
after(() => server.close());

/** The registry's clock moved on by `ms` for the length of `fn`. */
const realNow = Date.now;
const later = async (ms, fn) => {
  Date.now = () => realNow() + ms;
  try {
    return await fn();
  } finally {
    Date.now = realNow;
  }
};

const call = async (method, path, holder, body, extra = {}) => {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { 'content-type': 'application/json', 'x-forwarded-for': `10.${randomBytes(3).join('.')}`, ...(holder ? { 'x-holder-key': holder } : {}), ...extra },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = text; }
  return { status: res.status, json };
};

const committedOf = (r) => ({ breedingMethod: r.breedingMethod ?? '', bredBy: r.bredBy, dateCreated: r.dateCreated,
  loggedAt: r.loggedAt, nonce: r.nonce, notes: r.notes, parents: r.parents ?? [],
  photoFingerprints: r.photoFingerprints ?? [], refId: r.refId ?? '', strainName: r.strainName });
const makeRecord = async (id) => {
  const r = { id, strainName: `Name ${id}`, bredBy: 'Example Breeder', dateCreated: '2026-01-01', loggedAt: 1764000000000,
    nonce: newNonce(), notes: 'private notes', parents: [], photoFingerprints: [], breedingMethod: '', refId: '' };
  r.recordFingerprint = await sha256Hex(canonicalise(committedOf(r)));
  return r;
};

/** The same bytes, opened with one vault key and sealed with another, as the browser does. */
const reseal = (kind, id, box, fromKey, toKey) => {
  const ct = Buffer.from(box.ct, 'base64url');
  const d = createDecipheriv('aes-256-gcm', fromKey, Buffer.from(box.iv, 'base64url'));
  d.setAAD(sealedAad(kind, id, box.kid));
  d.setAuthTag(ct.subarray(ct.length - 16));
  const plaintext = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
  const kid = kidOf(toKey);
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', toKey, iv);
  c.setAAD(sealedAad(kind, id, kid));
  const out = Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
  return { v: 1, alg: 'A256GCM', kid, iv: iv.toString('base64url'), ct: out.toString('base64url') };
};

/** A holder with `n` records and one licence, sealed under their test vault key. */
const holderWith = async (n, prefix) => {
  const holder = key();
  const vault = vaultKeyFor(holder);
  const records = [];
  for (let i = 0; i < n; i++) records.push(await makeRecord(`${prefix}-${i}`));
  assert.equal((await call('PUT', '/api/records', holder, records.map((x) => sealForTest(x, vault)))).json.count, n);
  assert.equal((await call('PUT', '/api/licenses', holder, [sealForTest({ id: `${prefix}-L`, terms: 'private terms' }, vault, 'licenses')])).status, 200);
  return { holder, vault, records };
};

/** Every row of one kind, read a page at a time as the site reads it (hand-over.ts allRows). */
const pagedRows = async (kind, holder) => {
  const out = [];
  let cursor = '';
  for (;;) {
    const r = await call('GET', `/api/${kind}?limit=100${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`, holder);
    assert.equal(r.status, 200, `${kind} page under hold: ${r.status} ${JSON.stringify(r.json)}`);
    out.push(...r.json[kind]);
    if (!r.json.nextCursor) return out;
    cursor = r.json.nextCursor;
  }
};

/** Seal every row again for `to` and stage it, as the site does. Returns what still waits. */
const siteStages = async (old, oldVault, to, newVault) => {
  let waiting;
  for (const kind of ['records', 'licenses']) {
    const rows = (await pagedRows(kind, old)).filter((r) => r.sealed)
      .map((r) => ({ id: r.id, sealed: reseal(kind, r.id, r.sealed, oldVault, newVault) }));
    const s = await call('PUT', '/api/holder/move', old, { to, kind, rows });
    assert.equal(s.status, 200, JSON.stringify(s.json));
    assert.deepEqual(s.json.rejected, []);
    waiting = s.json.waiting;
  }
  return waiting;
};

const ask = (b) => call('POST', '/admin/holder/move/reverse', undefined, { note: 'test: ticket 1, confirmed by phone', ...b }, asOperator);
/** Lets the hour pass, in the table, and confirms. */
const confirm = (id) => {
  db.prepare('UPDATE holder_move_reversals SET requested_at = requested_at - ? WHERE id = ?').run(2 * HOUR, id);
  return call('POST', `/admin/holder/move/reverse/${id}/confirm`, undefined, {}, asOperator);
};
const reverse = async (b) => {
  const asked = await ask(b);
  assert.equal(asked.status, 200, JSON.stringify(asked.json));
  return confirm(asked.json.id);
};
const hex64 = () => randomBytes(32).toString('hex');
const op = (path, body) => call('POST', path, undefined, body, asOperator);
const confirmUndo = (id) => {
  db.prepare('UPDATE holder_move_undos SET requested_at = requested_at - ? WHERE id = ?').run(2 * HOUR, id);
  return op(`/admin/holder/move/undo/${id}/confirm`, {});
};
/** Asks for and confirms an undo, naming the key that gets the records back. */
const undo = async (rid, to, acknowledge) => {
  const a = await op(`/admin/holder/move/reverse/${rid}/undo`, { to: storedHolderKey(to), ...(acknowledge ? { acknowledge } : {}), note: 'ticket rv6' });
  if (a.status !== 200) return a;
  return confirmUndo(a.json.id);
};
const reversalIdOf = (from) =>
  db.prepare("SELECT id FROM holder_move_reversals WHERE from_key = ? AND state = 'done' ORDER BY done_at DESC").get(storedHolderKey(from)).id;
const move = async (from, fv, to) => {
  const nv = randomBytes(32);
  await siteStages(from, fv, to, nv);
  const m = await call('POST', '/api/holder/move', from, { to });
  assert.equal(m.status, 200, JSON.stringify(m.json));
  return nv;
};

const offer = async (K, rec, offerKey = randomBytes(32)) => {
  const o = await call('POST', '/transfers', K, { sourceRecord: rec.id, toHandle: handleTagFor(key(), 'lab@example.test'), sealedOffer: sealOfferForTest(offerFromRecord(rec, {}), offerKey, rec.id, rec.recordFingerprint) });
  assert.equal(o.status, 200, JSON.stringify(o.json));
  return { ...o.json, offerKey };
};
const S = (k) => storedHolderKey(k);
const fpHolder = (fp) => db.prepare('SELECT holder_key FROM fingerprint_holders WHERE fingerprint = ?').get(fp)?.holder_key;
const unrestoredN = () => db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored').get().n;

test('KH8-1: a stranger can’t take the first-holder slot of a record the rightful holder made after the change, during a mistaken reversal’s hold', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K8-1');
  const N = key();
  const nv = await move(K, kv, N);
  const fresh = await makeRecord('K8-1-new');
  assert.equal((await call('PUT', '/api/records', N, [sealForTest(fresh, nv)])).json.count, 1);
  assert.equal(fpHolder(fresh.recordFingerprint), S(N));
  // The operator reverses by mistake (thinks N is a leaver).
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  // During the hold, a stranger who saw the public proof code stores a record with it.
  const Z = key();
  const z = await call('PUT', '/api/records', Z, [sealForTest({ ...fresh, id: 'K8-1-z' }, vaultKeyFor(Z))]);
  const zTook = z.json?.count === 1;
  // Refused: the proof code's first holder is still N (its row stays, naming the held-back key).
  assert.equal(zTook, false, JSON.stringify(z.json));
  const before = unrestoredN();
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  assert.equal(zTook, false, `during the hold a stranger stored the rightful holder's proof code (first holder now ${fpHolder(fresh.recordFingerprint) === S(Z) ? 'the stranger' : 'N'}; unrestored +${unrestoredN() - before}; undo said ${JSON.stringify(u.json.notRestored)})`);
  assert.equal(fpHolder(fresh.recordFingerprint), S(N), 'first holder of the proof code is not the rightful holder after the undo');
});

test('KH8-2: a leaver can’t delete a licence and take its id with a second key; the reversal puts it back', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K8-2');
  const L = key();
  await move(K, kv, L);
  assert.equal((await call('DELETE', '/api/licenses', L, { ids: ['K8-2-L'] })).status, 200);
  const L2 = key();
  const t = await call('PUT', '/api/licenses', L2, [sealForTest({ id: 'K8-2-L', terms: 'leaver' }, vaultKeyFor(L2), 'licenses')]);
  // Refused: a deleted licence id stays deleted, for every key.
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM licenses WHERE id = ?').get('K8-2-L').n, 0, JSON.stringify(t.json));
  assert.equal(t.json.rejected?.[0]?.code, 'deleted', JSON.stringify(t.json));
  const rev = await reverse({ from: S(K), allowTo: S(key()) });
  assert.equal(rev.status, 200);
  const row = db.prepare('SELECT holder_key FROM licenses WHERE id = ?').get('K8-2-L');
  assert.equal(row?.holder_key, S(K), `licence not back under the rightful holder; notRestored=${JSON.stringify(rev.json.notRestored)}`);
});

test('KH8-3: a crash half way through a reversal changes nothing, and it can be confirmed after', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'K8-3');
  const L = key();
  await move(K, kv, L);
  assert.equal((await call('DELETE', '/api/records', L, { ids: [records[0].id] })).status, 200);
  const asked = await ask({ from: S(K), allowTo: S(key()) });
  assert.equal(asked.status, 200);
  const snapBefore = db.prepare('SELECT COUNT(*) AS n FROM holder_move_snapshot WHERE from_key = ?').get(S(K)).n;
  db.exec("CREATE TEMP TRIGGER kh8_crash BEFORE UPDATE ON licenses BEGIN SELECT RAISE(ABORT, 'kh8 crash'); END;");
  let c;
  try { c = await confirm(asked.json.id); } finally { db.exec('DROP TRIGGER IF EXISTS kh8_crash'); }
  assert.notEqual(c.status, 200, 'crash did not stop it');
  assert.equal(db.prepare('SELECT state FROM holder_move_reversals WHERE id = ?').get(asked.json.id).state, 'requested');
  assert.equal(db.prepare('SELECT to_key FROM holder_moves WHERE from_key = ?').get(S(K)).to_key, S(L));
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM holder_move_snapshot WHERE from_key = ?').get(S(K)).n, snapBefore);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM holder_move_quarantine WHERE reversal_id = ?').get(asked.json.id).n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM holder_move_before WHERE reversal_id = ?').get(asked.json.id).n, 0);
  assert.equal(db.prepare('SELECT holder_key FROM records WHERE id = ?').get(records[1].id).holder_key, S(L));
  const c2 = await call('POST', `/admin/holder/move/reverse/${asked.json.id}/confirm`, undefined, {}, asOperator);
  assert.equal(c2.status, 200, JSON.stringify(c2.json));
  const ids = db.prepare('SELECT id FROM records WHERE holder_key = ? ORDER BY id').all(S(K)).map((r) => r.id);
  assert.deepEqual(ids, records.map((r) => r.id).sort());
});

test('KH8-4: /alerts says only a code: no stored key, id or row', async () => {
  const before = unrestoredN();
  if (before === 0) db.prepare("INSERT INTO holder_move_unrestored (action_id, for_key, tbl, row_json, reason, at) VALUES ('REV-X', 'h1:' || hex(randomblob(32)), 'records', '{\"id\":\"secret-id\"}', 'test', 1)").run();
  const a = await call('GET', '/alerts');
  const s = JSON.stringify(a.json);
  assert.ok(s.includes('key-restore-failed'));
  assert.ok(!/h1:|secret-id|REV-|row_json/.test(s), s);
});

test('KH8-5: two confirms of one reversal at once: one goes through, nothing twice', async () => {
  const { holder: K, vault: kv } = await holderWith(2, 'K8-5');
  const L = key();
  await move(K, kv, L);
  const asked = await ask({ from: S(K), allowTo: S(key()) });
  db.prepare('UPDATE holder_move_reversals SET requested_at = requested_at - ? WHERE id = ?').run(2 * HOUR, asked.json.id);
  const u0 = unrestoredN();
  const [a, b] = await Promise.all([1, 2].map(() => call('POST', `/admin/holder/move/reverse/${asked.json.id}/confirm`, undefined, {}, asOperator)));
  assert.deepEqual([a.status, b.status].sort(), [200, 404]);
  assert.equal(unrestoredN(), u0);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM records WHERE holder_key = ?').get(S(K)).n, 2);
});

test('KH8-6: during the hold, every write under the old key is refused but the named move', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'K8-6');
  const o = await offer(K, records[0]);
  const L = key();
  await move(K, kv, L);
  const A = key();
  assert.equal((await reverse({ from: S(K), allowTo: S(A) })).status, 200);
  // The leaver still holds K.
  const tries = [
    ['PUT', '/api/records', [sealForTest(await makeRecord('K8-6-x'), kv)]],
    ['DELETE', '/api/records', { ids: [records[1].id] }],
    ['DELETE', '/api/licenses', { ids: ['K8-6-L'] }],
    ['PUT', '/api/licenses', []],
    ['PUT', '/api/holder/move', { to: key(), kind: 'records', rows: [] }],
    ['POST', '/api/holder/move', { to: key() }],
    ['POST', '/transfers', { sourceRecord: records[1].id, toHandle: 'x' }],
    ['POST', `/transfers/${o.transferId}/claim`, { claimCode: o.claimCode }],
  ];
  for (const [m, p, b] of tries) {
    const r = await call(m, p, K, b);
    assert.equal(r.status, 423, `${m} ${p} under the held key: ${r.status} ${JSON.stringify(r.json)}`);
  }
  // The rightful holder finishes to A.
  await move(K, kv, A);
  assert.equal((await call('GET', '/api/records', K)).status, 410);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM records WHERE holder_key = ?').get(S(A)).n, 2);
});

test('KH8-7: undo when the rightful holder’s delivery made after the change was claimed during the hold', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K8-7');
  const N = key();
  const nv = await move(K, kv, N);
  const fresh = await makeRecord('K8-7-new');
  assert.equal((await call('PUT', '/api/records', N, [sealForTest(fresh, nv)])).json.count, 1);
  const o = await offer(N, fresh);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  const T = key();
  const c = await call('POST', `/transfers/${o.transferId}/claim`, T, { claimCode: o.claimCode });
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  const row = db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.transferId);
  assert.ok(row, 'delivery gone');
  assert.equal(row.from_holder, S(N));
  if (c.status === 200) assert.equal(row.claimed_by, S(T));
  assert.equal(db.prepare('SELECT holder_key FROM records WHERE id = ?').get(fresh.id)?.holder_key, S(N));
});

test('the id of a record a restore removed stays reserved while its copy is kept, and is free again once it is back', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K8-R');
  const N = key();
  const nv = await move(K, kv, N);
  const fresh = await makeRecord('K8-R-new');
  assert.equal((await call('PUT', '/api/records', N, [sealForTest(fresh, nv)])).json.count, 1);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM records WHERE id = ?').get('K8-R-new').n, 0);
  // A stranger tries the same id, with new content, during the hold: refused, reserved.
  const Z = key();
  const z = await call('PUT', '/api/records', Z, [sealForTest(await makeRecord('K8-R-new'), vaultKeyFor(Z))]);
  assert.equal(z.json.rejected?.[0]?.code, 'reserved', JSON.stringify(z.json));
  // And through the dating route too.
  const dz = await call('PUT', '/api/records/dating', Z, [{ id: 'K8-R-new', recordFingerprint: hex64() }]);
  assert.equal(dz.json.rejected?.[0]?.code, 'reserved', JSON.stringify(dz.json));
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  assert.equal(u.json.notRestored, undefined);
  assert.equal(db.prepare('SELECT holder_key FROM records WHERE id = ?').get('K8-R-new').holder_key, S(N));
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM holder_move_reserved WHERE id = 'K8-R-new'").get().n, 0);
});

test('the operator can put a kept-aside copy back once its key is free; logged; the alert goes', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'K8-P');
  const L = key();
  await move(K, kv, L);
  assert.equal((await call('DELETE', '/api/records', L, { ids: [records[1].id] })).status, 200);
  // Something takes the key behind the registry's back (written straight into the table).
  db.prepare('DELETE FROM record_tombstones WHERE id = ?').run(records[1].id);
  const Z = key();
  db.prepare("INSERT INTO records (id, holder_key, body, updated_at, first_seen) VALUES (?, ?, '{}', 1, 1)").run(records[1].id, S(Z));
  const rev = await reverse({ from: S(K), allowTo: S(key()) });
  assert.deepEqual(rev.json.notRestored, { records: 1 });
  const list = (await call('GET', '/admin/holder/move/unrestored', undefined, undefined, asOperator)).json.unrestored;
  const mine = list.find((u) => u.row?.id === records[1].id);
  assert.ok(mine, JSON.stringify(list));
  assert.equal(mine.for, S(K));
  assert.equal((await call('GET', '/admin/holder/move/unrestored')).status, 401);
  // Still taken: refused, nothing changes.
  const early = await op(`/admin/holder/move/unrestored/${mine.seq}/put-back`, { note: 'ticket 11' });
  assert.equal(early.status, 409);
  assert.equal(early.json.code, 'still-taken');
  assert.equal((await op(`/admin/holder/move/unrestored/${mine.seq}/put-back`, {})).status, 400);
  // The operator moves the intruder aside; then it goes back, under the old key.
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(records[1].id, S(Z));
  const ok = await op(`/admin/holder/move/unrestored/${mine.seq}/put-back`, { note: 'ticket 11: removed the stray row' });
  assert.equal(ok.status, 200, JSON.stringify(ok.json));
  assert.equal(db.prepare('SELECT holder_key FROM records WHERE id = ?').get(records[1].id).holder_key, S(K));
  assert.equal((await call('GET', '/admin/holder/move/log', undefined, undefined, asOperator)).json.entries[0].action, 'unrestored-put-back');
  for (const u of (await call('GET', '/admin/holder/move/unrestored', undefined, undefined, asOperator)).json.unrestored) {
    db.prepare('DELETE FROM holder_move_unrestored WHERE seq = ?').run(u.seq); // others from this file
  }
  assert.ok(!(await call('GET', '/alerts')).json.problems.includes('key-restore-failed'));
});

test('a kept-aside copy put back after the holder finished its change goes under its new key', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'K8-PN');
  const L = key();
  await move(K, kv, L);
  // Its place taken behind the registry's back, so the reversal keeps the copy aside.
  const Z = key();
  db.prepare('UPDATE records SET holder_key = ? WHERE id = ?').run(S(Z), records[0].id);
  const A = key();
  const rev = await reverse({ from: S(K), allowTo: S(A) });
  assert.deepEqual(rev.json.notRestored, { records: 1 });
  const seq = db.prepare("SELECT seq FROM holder_move_unrestored WHERE json_extract(row_json, '$.id') = ?").get(records[0].id).seq;
  // The association finishes to its new key; then the operator frees the place and puts it back.
  await move(K, kv, A);
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(records[0].id, S(Z));
  const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'ticket 12' });
  assert.equal(p.status, 200, JSON.stringify(p.json));
  assert.deepEqual(p.json, { putBack: true, table: 'records', underNewerKey: true });
  assert.equal(db.prepare('SELECT holder_key FROM records WHERE id = ?').get(records[0].id).holder_key, S(A));
  // Its box is as it was: sealed for the key it was saved under (the holder's earlier backup opens it).
  const box = JSON.parse(db.prepare('SELECT body FROM records WHERE id = ?').get(records[0].id).body).sealed;
  assert.equal(openForTest({ id: records[0].id, sealed: box }, kv).strainName, records[0].strainName);
});

test('a copy from an older snapshot never writes NULL over a column it lacks', async () => {
  const { holder: K, vault: kv, records } = await holderWith(1, 'K8-O');
  const L = key();
  await move(K, kv, L);
  // An older snapshot: written before a column existed (here: without first_seen).
  const snapRow = db.prepare("SELECT seq, row_json FROM holder_move_snapshot WHERE from_key = ? AND tbl = 'records'").get(S(K));
  const older = JSON.parse(snapRow.row_json);
  delete older.first_seen;
  db.prepare('UPDATE holder_move_snapshot SET row_json = ? WHERE seq = ?').run(JSON.stringify(older), snapRow.seq);
  const was = db.prepare('SELECT first_seen FROM records WHERE id = ?').get(records[0].id).first_seen;
  assert.ok(was);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  assert.equal(db.prepare('SELECT first_seen FROM records WHERE id = ?').get(records[0].id).first_seen, was);
});

test('a plan the leaver bought during the window stays with the leaver’s key; one from before follows the holder', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K8-B');
  const plan = db.prepare(`INSERT INTO billing_plans (subscription_id, holder_key, plan, status, occurred_at, updated_at) VALUES (?, ?, ?, 'active', 1, 1)`);
  const before = `sub_${hex64().slice(0, 8)}`;
  plan.run(before, S(K), 'grower');
  const L = key();
  await move(K, kv, L);
  // The leaver buys a plan during the window, under its key.
  const bought = `sub_${hex64().slice(0, 8)}`;
  plan.run(bought, S(L), 'lab');
  const rev = await reverse({ from: S(K), allowTo: S(key()) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  const holderOf = (sub) => db.prepare('SELECT holder_key FROM billing_plans WHERE subscription_id = ?').get(sub).holder_key;
  assert.equal(holderOf(before), S(K), 'the holder’s own plan comes back');
  assert.equal(holderOf(bought), S(L), 'the leaver’s purchase is not handed to the holder');
});

test('a lab’s daily upload count follows its key', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K8-LAB');
  db.prepare(`INSERT INTO lab_results (id, transfer_id, size, sha256, created_at, receiver) VALUES (?, 'TR-x', 10, ?, ?, ?)`).run(`LR-${hex64().slice(0, 8)}`, hex64(), Date.now(), S(K));
  const N = key();
  await move(K, kv, N);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM lab_results WHERE receiver = ?').get(S(N)).n, 1);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM lab_results WHERE receiver = ?').get(S(K)).n, 0);
});

/**
 * Every column, in every table of the schema, that names a holder (by its name, or by holding a
 * key's stored form, h1:…, after the tests above), is either moved by a change of keys
 * (MOVE_COLUMNS, each with an owner in OWNERSHIP) or listed here with why it isn't. A new table
 * or column can't slip past: the test fails until it is one or the other.
 */
const NOT_MOVED = {
  'account_slots.slot_id': 'a random id of a way into a saved copy, not a holder key',
  'attestations.attester_key': 'a lab’s signing key, not a holder key; changing it is the lab’s own step',
  'attester_vetting_log.public_key': 'a lab’s signing key',
  'attesters.public_key': 'a lab’s signing key',
  'batch_timestamps.signer': 'a timestamp authority’s certificate',
  'batches.tsa_signer': 'a timestamp authority’s certificate',
  'collections.key': 'a legacy key-value store’s own key, no holder in it',
  'deals.issuer_key': 'a deal’s own key, shared by its two parties, not a holder key',
  'deals.licensee_key': 'a deal’s own key, shared by its two parties, not a holder key',
  'license_invites.label': 'what the issuer calls the other party',
  'license_invites.issuer_token_hash': 'an invite’s own token',
  'license_invites.issuer_nonce': 'an invite’s nonce',
  'license_invites.issuer_record': 'a record’s on-chain identity',
  'license_invites.licensee_nonce': 'an invite’s nonce',
  'obligations_v2.beneficiary_id': 'a per-record party id, part of the row’s key; it stays as made',
  'prove_requests.asker': 'the name an asker typed',
  'record_timestamps.signer': 'a timestamp authority’s certificate',
  'transfers.claimed_at': 'a time',
  'holder_moves.from_key': 'the change of keys’ own record',
  'holder_moves.to_key': 'the change of keys’ own record',
  'holder_move_rows.from_key': 'the change of keys’ own record',
  'holder_move_rows.to_key': 'the change of keys’ own record',
  'holder_move_snapshot.from_key': 'the change of keys’ own record',
  'holder_move_quarantine.from_key': 'the change of keys’ own record',
  'holder_move_reversals.from_key': 'the change of keys’ own record',
  'holder_move_reversals.to_key': 'the change of keys’ own record',
  'holder_move_reversals.allow_to': 'the change of keys’ own record',
  'holder_move_holds.from_key': 'the change of keys’ own record',
  'holder_move_holds.allow_to': 'the change of keys’ own record',
  'holder_move_log.from_key': 'the change of keys’ own record',
  'holder_move_log.to_key': 'the change of keys’ own record',
  'holder_move_unrestored.for_key': 'the change of keys’ own record',
};
const HOLDER_LIKE = /holder|key|claimed|receiver|beneficiar|owner|party|_by$|signer|account|slot|sender|recipient|issuer|licensee|requester|asker|allow_to/i;

test('every column that names a holder is moved by a change of keys, or listed with why not', () => {
  const moved = new Set(MOVE_COLUMNS.map(([t, c]) => `${t}.${c}`));
  for (const [t, c] of MOVE_COLUMNS) assert.ok(OWNERSHIP[t]?.holderCols?.[c], `${t}.${c} is moved but has no owner`);
  const problems = [];
  for (const { name: t } of db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all()) {
    for (const { name: c } of db.prepare(`SELECT name FROM pragma_table_info('${t}')`).all()) {
      const k = `${t}.${c}`;
      if (moved.has(k) || NOT_MOVED[k]) continue;
      if (HOLDER_LIKE.test(c)) problems.push(`${k} (by its name)`);
      else if (db.prepare(`SELECT 1 FROM ${t} WHERE typeof(${c}) = 'text' AND ${c} LIKE 'h1:%' LIMIT 1`).get()) problems.push(`${k} (holds a key’s stored form)`);
    }
  }
  assert.deepEqual(problems, [], 'move these with a change of keys (MOVE_COLUMNS and OWNERSHIP), or list them in NOT_MOVED with why');
  for (const k of Object.keys(NOT_MOVED)) {
    const [t, c] = k.split('.');
    assert.ok(db.prepare(`SELECT 1 FROM pragma_table_info('${t}') WHERE name = ?`).get(c), `${k} is listed but not in the schema`);
  }
});
