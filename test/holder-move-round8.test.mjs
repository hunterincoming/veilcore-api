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

test('a kept-aside copy goes back during the hold, and the holder then finishes with it; while one is kept, the holder can’t finish', async () => {
  const { holder: K, vault: kv, records } = await holderWith(3, 'K8-PN');
  const L = key();
  await move(K, kv, L);
  // Two places taken behind the registry's back, so the reversal keeps both copies aside.
  const Z = key();
  for (const r of records.slice(0, 2)) db.prepare('UPDATE records SET holder_key = ? WHERE id = ?').run(S(Z), r.id);
  const A = key();
  const rev = await reverse({ from: S(K), allowTo: S(A) });
  assert.deepEqual(rev.json.notRestored, { records: 2 });
  const seqOf = (id) => db.prepare("SELECT seq FROM holder_move_unrestored WHERE json_extract(row_json, '$.id') = ?").get(id).seq;
  const [first, second] = records.slice(0, 2).map((r) => seqOf(r.id));
  // During the hold: the first goes back under the old key; it leaves the list at once.
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(records[0].id, S(Z));
  const p = await op(`/admin/holder/move/unrestored/${first}/put-back`, { note: 'ticket 12' });
  assert.equal(p.status, 200, JSON.stringify(p.json));
  assert.deepEqual(p.json, { putBack: true, table: 'records' });
  assert.equal(db.prepare('SELECT holder_key FROM records WHERE id = ?').get(records[0].id).holder_key, S(K));
  const listed = (await call('GET', '/admin/holder/move/unrestored', undefined, undefined, asOperator)).json.unrestored.map((u) => u.seq);
  assert.ok(!listed.includes(first), 'a copy put back is no longer listed');
  assert.ok(listed.includes(second));
  // The second is still kept: the association can't finish yet (it would strand the copy).
  const nv = randomBytes(32);
  await siteStages(K, kv, A, nv);
  const early = await call('POST', '/api/holder/move', K, { to: A });
  assert.equal(early.status, 423, JSON.stringify(early.json));
  assert.equal(early.json.code, 'kept-copies');
  assert.equal(early.json.kept, 1);
  // The operator closes it (the record isn't coming back); then the association finishes, and the
  // first copy is sealed for its new key with the rest.
  const c = await op(`/admin/holder/move/unrestored/${second}/close`, { note: 'ticket 12: the association has it on paper' });
  assert.equal(c.status, 200, JSON.stringify(c.json));
  assert.equal((await call('POST', '/api/holder/move', K, { to: A })).status, 200);
  assert.equal(db.prepare('SELECT holder_key FROM records WHERE id = ?').get(records[0].id).holder_key, S(A));
  const box = JSON.parse(db.prepare('SELECT body FROM records WHERE id = ?').get(records[0].id).body).sealed;
  assert.equal(openForTest({ id: records[0].id, sealed: box }, nv).strainName, records[0].strainName);
  // A closed copy doesn't go back.
  const late = await op(`/admin/holder/move/unrestored/${second}/put-back`, { note: 'ticket 12' });
  assert.equal(late.status, 409, JSON.stringify(late.json));
  assert.equal(late.json.code, 'closed');
  // And the holder can still save everything it has.
  const cur = await call('GET', '/api/records', A);
  const again = await call('PUT', '/api/records', A, cur.json);
  assert.deepEqual(again.json.rejected ?? [], []);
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
 * Every table of the schema is either one a change of keys touches (OWNERSHIP, where every column
 * has an owner: holder-move-restore.test.mjs) or listed here, with why it holds no holder, and
 * with every one of its columns by name (ninth review: a new table, or a new column in a listed
 * one, fails until someone has looked at it; a column empty in this test's data can't be checked
 * by its values, so it is checked by hand here). On top of that, any column that names a holder by
 * its name, or holds a key's stored form (h1:…) or a bare 64-hex value (a key not hashed) in the
 * data the tests above leave behind, must be moved or listed with why not.
 */
const NOT_MOVED_TABLES = {
  account_copies: { why: 'a saved copy, found by a random copy id; no holder key in it', columns: ['copy_id', 'write_hash', 'iv', 'ct', 'created_at', 'updated_at'] },
  account_slots: { why: 'the ways into a saved copy, each by a random slot id', columns: ['slot_id', 'copy_id', 'kind', 'read_hash', 'iv', 'ct', 'created_at'] },
  attestations: { why: 'labs’ signed statements, by the lab’s signing key, about a proof code', columns: ['attestation_id', 'subject_commitment', 'attester_key', 'body', 'created_at', 'ceiling_private', 'ceiling_vetted'] },
  attester_vetting_log: { why: 'the operator’s checks of labs, by signing key', columns: ['id', 'public_key', 'action', 'check_json', 'reason', 'note', 'at'] },
  attesters: { why: 'registered labs, by signing key', columns: ['public_key', 'attester_id', 'display_name', 'role', 'accreditation', 'registered_at', 'vetted', 'vetted_at', 'vetted_note', 'name_check', 'name_check_expires_at', 'unvetted_at', 'unvetted_reason', 'domain_check'] },
  batch_anchor_history: { why: 'a batch’s on-chain anchors', columns: ['id', 'batch_id', 'anchor', 'replaced_at'] },
  batch_ots_answers: { why: 'Bitcoin timestamp answers for a batch', columns: ['id', 'batch_id', 'calendar', 'answer', 'received_at', 'bitcoin_height', 'bitcoin_time', 'upgraded_at'] },
  batch_proofs: { why: 'inclusion proofs, by proof code', columns: ['commitment', 'batch_id', 'proof'] },
  batch_timestamps: { why: 'timestamp authority answers for a batch', columns: ['batch_id', 'tsa_url', 'token', 'tsa_qualified', 'gen_time', 'signer', 'error', 'attempts', 'tried_at'] },
  batches: { why: 'sealed batches of proof codes', columns: ['batch_id', 'root', 'sealed_at', 'record_count', 'anchor', 'ots', 'ots_calendars', 'ots_status', 'ots_error', 'ots_bitcoin_height', 'ots_bitcoin_time', 'ots_attempts', 'ots_checked_at', 'tsa_token', 'tsa_url', 'tsa_qualified', 'tsa_gen_time', 'tsa_signer', 'tsa_error', 'tsa_attempts', 'tsa_tried_at', 'tsa_tried_url'] },
  billing_events: { why: 'the payment provider’s event ids, seen once', columns: ['event_id', 'received_at'] },
  billing_meta: { why: 'billing settings', columns: ['k', 'v'] },
  collections: { why: 'a legacy key-value store, no holder in it', columns: ['key', 'value', 'updated_at'] },
  deal_messages: { why: 'a deal’s sealed messages, by deal id', columns: ['deal_id', 'seq', 'iv', 'ct', 'fingerprint', 'received_at'] },
  deals: { why: 'a deal’s own keys, shared by its two parties, not holder keys', columns: ['deal_id', 'write_hash', 'invite_id', 'created_at', 'issuer_key', 'licensee_key'] },
  descent_edges: { why: 'parent links between proof codes', columns: ['child', 'parent', 'declared_at'] },
  descent_proposals: { why: 'proposed parent links between proof codes', columns: ['child', 'parent', 'proposed_at'] },
  holder_move_before: { why: 'the change of keys’ own bookkeeping', columns: ['seq', 'reversal_id', 'tbl', 'row_json', 'at', 'deletion_seq'] },
  holder_move_holds: { why: 'the change of keys’ own bookkeeping', columns: ['from_key', 'allow_to', 'until', 'since'] },
  holder_move_log: { why: 'the change of keys’ own bookkeeping', columns: ['seq', 'at', 'action', 'from_key', 'to_key', 'note'] },
  holder_move_quarantine: { why: 'the change of keys’ own bookkeeping', columns: ['seq', 'reversal_id', 'from_key', 'tbl', 'row_json', 'at'] },
  holder_move_reserved: { why: 'the change of keys’ own bookkeeping', columns: ['tbl', 'id', 'until', 'owed'] },
  holder_move_reversals: { why: 'the change of keys’ own bookkeeping', columns: ['id', 'from_key', 'to_key', 'allow_to', 'hold_hours', 'note', 'requested_at', 'state', 'done_at'] },
  holder_move_rows: { why: 'the change of keys’ own bookkeeping', columns: ['from_key', 'to_key', 'kind', 'id', 'was_iv', 'sealed', 'staged_at'] },
  holder_move_snapshot: { why: 'the change of keys’ own bookkeeping', columns: ['seq', 'from_key', 'tbl', 'row_json', 'taken_at', 'deletion_seq'] },
  holder_move_undos: { why: 'the change of keys’ own bookkeeping', columns: ['id', 'reversal_id', 'ack', 'note', 'requested_at', 'state', 'done_at'] },
  holder_move_unrestored: { why: 'the change of keys’ own bookkeeping', columns: ['seq', 'action_id', 'for_key', 'tbl', 'row_json', 'reason', 'at', 'closed_at', 'deletion_seq'] },
  holder_moves: { why: 'the change of keys’ own bookkeeping', columns: ['from_key', 'to_key', 'moved_at', 'by_operator'] },
  license_answers: { why: 'licensees’ signed answers, by statement', columns: ['statement', 'answer', 'reference_hash', 'signature', 'received_at', 'due_on'] },
  license_invites: { why: 'licence invites, by their own tokens and nonces', columns: ['id', 'identity', 'label', 'created_at', 'accept_token_hash', 'issuer_token_hash', 'commit_hash', 'accepted_at', 'issuer_nonce', 'nonce_at', 'commitment', 'issuer_record', 'licensee_nonce', 'revealed_at', 'issue_tx', 'issued_at', 'activate_tx', 'activated_at', 'licensee_step_hash'] },
  passkey_vaults: { why: 'a passkey’s sealed vault, by a random vault id', columns: ['vault_id', 'write_hash', 'iv', 'ct', 'created_at', 'updated_at'] },
  payment_receipts: { why: 'payment partners’ signed receipts, by statement', columns: ['statement_fingerprint', 'partner', 'reference', 'receipt', 'signature', 'received_at'] },
  prove_requests: { why: 'proof requests, by a random id', columns: ['id', 'identity', 'challenge', 'asker', 'created_at', 'answers', 'answer_token_hash', 'close_token_hash', 'closed_at', 'closed_tx', 'refused'] },
  deletion_log: { why: 'what people deleted, by the deleted thing\'s own ids, never a holder key (deletion-log.js)', columns: ['entry', 'seq', 'kind', 'ref', 'target', 'at', 'shipped_at', 'applied_at'] },
  deletion_log_meta: { why: 'the deletion log\'s signing key and prune point', columns: ['key', 'value'] },
  retractions: { why: 'labs’ retractions, by attestation id', columns: ['attestation_id', 'body', 'retracted_at'] },
  // Made only under a setting, so not in this test's schema; listed from their CREATE TABLE.
  lab_results_store: { why: 'which database a lab results folder belongs to (LAB_RESULTS_DIR)', columns: ['id'] },
  backup_lab_files: { why: 'which lab result files the backup has sent', columns: ['id', 'sent_at'] },
  restamps: { why: 'yearly re-stamps of batch roots', columns: ['restamp_id', 'root', 'made_at', 'counts', 'entries', 'ots', 'ots_status', 'ots_error', 'ots_attempts', 'bitcoin_height', 'bitcoin_time'] },
  restamp_ots_answers: { why: 'Bitcoin timestamp answers for a re-stamp', columns: ['id', 'restamp_id', 'calendar', 'answer', 'received_at', 'bitcoin_height', 'bitcoin_time'] },
};
/**
 * Columns that hold JSON naming holders by their stored form, and why that is right: the change
 * of keys' own copies, which go back through the restore (holder-move-restore.js), never read as
 * a holder's rows.
 */
const JSON_HOLDS_KEYS = {
  'holder_move_snapshot.row_json': 'a move’s copy of a row as it was',
  'holder_move_quarantine.row_json': 'a row a reversal set aside',
  'holder_move_before.row_json': 'a row as it was before a reversal',
  'holder_move_unrestored.row_json': 'a copy that couldn’t go back',
  'holder_move_log.note': 'the log’s details (the reversal’s allowTo)',
};
/** Columns whose name looks like a holder's but isn't one, with why. */
const NOT_MOVED = {
  'account_slots.slot_id': 'a random id of a way into a saved copy, not a holder key',
  'attestations.attester_key': 'a lab’s signing key, not a holder key; changing it is the lab’s own step',
  'attester_vetting_log.public_key': 'a lab’s signing key',
  'attesters.public_key': 'a lab’s signing key',
  'batch_timestamps.signer': 'a timestamp authority’s certificate',
  'batches.tsa_signer': 'a timestamp authority’s certificate',
  'collections.key': 'a legacy key-value store’s own key, no holder in it',
  'deletion_log_meta.key': 'the name of a deletion log setting, no holder in it',
  'deals.issuer_key': 'a deal’s own key, shared by its two parties, not a holder key',
  'deals.licensee_key': 'a deal’s own key, shared by its two parties, not a holder key',
  'license_invites.label': 'what the issuer calls the other party',
  'license_invites.issuer_token_hash': 'an invite’s own token',
  'license_invites.issuer_nonce': 'an invite’s nonce',
  'license_invites.issuer_record': 'a record’s on-chain identity',
  'license_invites.licensee_nonce': 'an invite’s nonce',
  'license_invites.licensee_step_hash': 'the hash of an invite’s own step token, not a holder key',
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
/** Columns that hold bare 64-hex values that aren't keys, with what they are. */
const HEX_NOT_A_KEY = {
  'fingerprint_holders.fingerprint': 'a proof code (SHA-256 of a record’s committed fields)',
  'lab_results.sha256': 'the SHA-256 of an uploaded file',
  'transfers.to_handle': 'an HMAC of the recipient’s handle, not a key',
  'transfers.source_fingerprint': 'a proof code',
  'deletion_log_meta.value': 'the deletion log’s own signing key (32 random bytes), not a holder key',
};
const HOLDER_LIKE = /holder|key|claimed|receiver|beneficiar|owner|party|_by$|signer|account|slot|sender|recipient|issuer|licensee|requester|asker|allow_to/i;

test('every table and column is moved by a change of keys or listed with why not; nothing names a holder unseen', () => {
  const moved = new Set(MOVE_COLUMNS.map(([t, c]) => `${t}.${c}`));
  for (const [t, c] of MOVE_COLUMNS) assert.ok(OWNERSHIP[t]?.holderCols?.[c], `${t}.${c} is moved but has no owner`);
  const problems = [];
  const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").all().map((r) => r.name);
  for (const t of tables) {
    const cols = db.prepare(`SELECT name FROM pragma_table_info('${t}')`).all().map((c) => c.name);
    if (OWNERSHIP[t]) {
      // Every column has an owner (checked by holder-move-restore.test.mjs too).
      for (const c of cols) if (!OWNERSHIP[t].holderCols[c] && !OWNERSHIP[t].columns[c]) problems.push(`${t}.${c} (no owner in OWNERSHIP)`);
    } else if (!NOT_MOVED_TABLES[t]) {
      problems.push(`${t} (a table nobody has listed: move it, or add it to NOT_MOVED_TABLES with why)`);
      continue;
    } else {
      const listed = new Set(NOT_MOVED_TABLES[t].columns);
      for (const c of cols) if (!listed.has(c)) problems.push(`${t}.${c} (a column nobody has listed)`);
      for (const c of listed) if (!cols.includes(c)) problems.push(`${t}.${c} (listed but not in the schema)`);
    }
    for (const c of cols) {
      const k = `${t}.${c}`;
      if (moved.has(k)) continue;
      if (HOLDER_LIKE.test(c) && !NOT_MOVED[k]) problems.push(`${k} (by its name)`);
      if (NOT_MOVED[k]) continue;
      if (db.prepare(`SELECT 1 FROM ${t} WHERE typeof(${c}) = 'text' AND ${c} LIKE 'h1:%' LIMIT 1`).get()) problems.push(`${k} (holds a key’s stored form)`);
      // A key's stored form inside a JSON (or any text) value: a holder named where no move reaches.
      if (!JSON_HOLDS_KEYS[k] && db.prepare(`SELECT 1 FROM ${t} WHERE typeof(${c}) = 'text' AND ${c} NOT LIKE 'h1:%' AND ${c} GLOB '*h1:[0-9a-f][0-9a-f][0-9a-f][0-9a-f]*' LIMIT 1`).get()) {
        problems.push(`${k} (holds a key’s stored form inside its value)`);
      }
      if (!HEX_NOT_A_KEY[k] && db.prepare(`SELECT 1 FROM ${t} WHERE typeof(${c}) = 'text' AND length(${c}) = 64 AND lower(${c}) NOT GLOB '*[^0-9a-f]*' LIMIT 1`).get()) {
        problems.push(`${k} (holds a bare 64-hex value: a key not hashed?)`);
      }
    }
  }
  // Every table the source can make, under any setting (a table made only under a setting isn't
  // in this test's schema, so it is found by its CREATE TABLE).
  const fs = require('node:fs');
  const pathMod = require('node:path');
  const root = pathMod.join(pathMod.dirname(require.resolve('../server.js')));
  const sources = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['node_modules', 'test', '.git'].includes(e.name)) continue;
      const full = pathMod.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (/\.(c?js|mjs)$/.test(e.name)) sources.push(full);
    }
  };
  walk(root);
  for (const f of sources) {
    // Only statements (a name followed by its column list), not comments that mention one.
    for (const m of fs.readFileSync(f, 'utf8').matchAll(/CREATE TABLE IF NOT EXISTS ([a-z_0-9]+)\s*\(/g)) {
      if (!OWNERSHIP[m[1]] && !NOT_MOVED_TABLES[m[1]]) problems.push(`${m[1]} (made in ${pathMod.relative(root, f)}, listed nowhere)`);
    }
  }
  assert.deepEqual(problems, [], 'move these with a change of keys (MOVE_COLUMNS and OWNERSHIP), or list them with why not');
  for (const k of [...Object.keys(NOT_MOVED), ...Object.keys(HEX_NOT_A_KEY), ...Object.keys(JSON_HOLDS_KEYS)]) {
    const [t, c] = k.split('.');
    assert.ok(db.prepare(`SELECT 1 FROM pragma_table_info('${t}') WHERE name = ?`).get(c), `${k} is listed but not in the schema`);
  }
});
