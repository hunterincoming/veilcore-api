// Changing keys, ninth review (4 Dec 2026), with what must happen written out by hand
// (holder-move.js, holder-move-restore.js, docs/reverse-a-key-change.md):
//   - KH9-1: a record the association kept only on its device, saved by the leaver during the
//     window, stays the leaver's first-held proof code: the association can't save it after
//     ("What reversing can't do");
//   - KH9-2: an undo ends by the clock at the same instant as the ids its reversal reserved;
//   - KH9-3: a copy whose id was deleted for good since is never put back over the tombstone;
//   - KH9-4, KH9-5: put-back while the place is taken; the association can't finish while a copy
//     is kept for its old key (tenth review), and a closed copy never goes back;
//   - KH9-6: put-back never follows a reversal by the operator to the other side;
//   - KH9-7: a deleted licence id stays deleted, for its own holder too;
//   - KH9-8, KH9-9: reserved licence ids, and reserved record ids through the dating route;
//   - a tombstone made under the new key stays through a mistaken reversal's hold.
// KH9-10 (billing) is in holder-move-round9-billing.test.mjs. No network.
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

const saveRec = (holder, vault, rec) => call('PUT', '/api/records', holder, [sealForTest(rec, vault)]);
const reservedRow = (tbl, id) => db.prepare('SELECT until FROM holder_move_reserved WHERE tbl = ? AND id = ?').get(tbl, id);
const holderOfRecord = (id) => db.prepare('SELECT holder_key FROM records WHERE id = ?').get(id)?.holder_key;

test('KH9-1: a device-only record the leaver saved during the window stays the leaver’s proof code; the association can’t save it, now or later', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K9-1');
  // A record the association kept on its device only (the leaver has it from the backup file).
  const D = await makeRecord('K9-1-devonly');
  const L = key();
  const lv = await move(K, kv, L);
  assert.equal((await saveRec(L, lv, D)).json.count, 1);
  assert.equal(fpHolder(D.recordFingerprint), S(L));
  const A = key();
  assert.equal((await reverse({ from: S(K), allowTo: S(A) })).status, 200);
  await move(K, kv, A);
  // The leaver's row is gone (quarantined) but its first claim on the proof code stays: a
  // restore never frees a first holder (eighth review). The operator warns the association.
  assert.equal(holderOfRecord(D.id), undefined);
  assert.equal(fpHolder(D.recordFingerprint), S(L));
  const now1 = await saveRec(A, vaultKeyFor(A), D);
  assert.equal(now1.json.count ?? 0, 0, JSON.stringify(now1.json));
  const after31 = await later(31 * DAY, () => saveRec(A, vaultKeyFor(A), D));
  assert.equal(after31.json.count ?? 0, 0, JSON.stringify(after31.json));
  assert.equal(holderOfRecord(D.id), undefined);
});

test('KH9-2: the undo ends by the clock at the same instant as the reserved ids, not at the next sweep', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K9-2');
  const N = key();
  const nv = await move(K, kv, N);
  const fresh = await makeRecord('K9-2-new');
  assert.equal((await saveRec(N, nv, fresh)).json.count, 1);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  const rid = reversalIdOf(K);
  const { until } = reservedRow('records', fresh.id);
  const done = db.prepare('SELECT done_at FROM holder_move_reversals WHERE id = ?').get(rid).done_at;
  assert.equal(until, done + 30 * DAY);
  // A minute before: still reserved, and the undo can still be asked for.
  const Z = key();
  const early = await later(30 * DAY - 60_000 - (Date.now() - done), () => saveRec(Z, vaultKeyFor(Z), { ...D0, id: fresh.id }));
  assert.equal(early.json.rejected?.[0]?.code, 'reserved', JSON.stringify(early.json));
  // 30 days and 10 minutes on, before any sweep: the id is free, and the undo is refused, so it
  // can never put a copy back over what someone saved there.
  const t = 30 * DAY + 10 * 60_000 - (Date.now() - done);
  const z = await later(t, () => saveRec(Z, vaultKeyFor(Z), { ...D0, id: fresh.id }));
  assert.equal(z.json.count, 1, JSON.stringify(z.json));
  const a = await later(t, () => op(`/admin/holder/move/reverse/${rid}/undo`, { to: S(N), note: 'kh9-2' }));
  assert.equal(a.status, 409, JSON.stringify(a.json));
  assert.equal(a.json.code, 'too-old');
  assert.equal(holderOfRecord(fresh.id), S(Z));
});
let D0;
before(async () => { D0 = await makeRecord('K9-2-other'); });

/** A record of K kept aside as unrestored: its place taken behind the registry's back by Z. */
const unrestoredFor = async (prefix) => {
  const { holder: K, vault: kv, records } = await holderWith(2, prefix);
  const L = key();
  await move(K, kv, L);
  const Z = key();
  db.prepare('UPDATE records SET holder_key = ? WHERE id = ?').run(S(Z), records[0].id);
  const A = key();
  const rev = await reverse({ from: S(K), allowTo: S(A) });
  assert.equal(rev.status, 200);
  const seq = db.prepare("SELECT seq FROM holder_move_unrestored WHERE tbl = 'records' AND json_extract(row_json, '$.id') = ?").get(records[0].id)?.seq;
  assert.ok(seq, 'no unrestored copy');
  return { K, kv, L, Z, A, rec: records[0], seq };
};

test('KH9-3: the taker deletes the record through the API; the copy is never put back over the tombstone', async () => {
  // During the hold, before the association finishes (when a put-back can otherwise go through).
  const { Z, rec, seq } = await unrestoredFor('K9-3');
  const d = await call('DELETE', '/api/records', Z, { ids: [rec.id] });
  assert.equal(d.status, 200, JSON.stringify(d.json));
  const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'taker deleted it' });
  assert.equal(p.status, 409, JSON.stringify(p.json));
  assert.equal(p.json.code, 'deleted');
  // Nothing changed: no live row, the copy still kept aside, the id still deleted for good.
  assert.equal(holderOfRecord(rec.id), undefined);
  assert.ok(db.prepare('SELECT 1 FROM holder_move_unrestored WHERE seq = ?').get(seq));
  assert.ok(db.prepare('SELECT 1 FROM record_tombstones WHERE id = ?').get(rec.id));
  assert.ok((await call('GET', '/alerts')).json.problems.includes('key-restore-failed'));
});

test('KH9-4: put-back with the place still taken: 409, nothing changes; a note and the token are required', async () => {
  const { Z, rec, seq } = await unrestoredFor('K9-4');
  const before = db.prepare('SELECT * FROM records WHERE id = ?').get(rec.id);
  const p1 = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' });
  assert.equal(p1.status, 409);
  assert.equal(p1.json.code, 'still-taken');
  assert.deepEqual(db.prepare('SELECT * FROM records WHERE id = ?').get(rec.id), before);
  assert.equal(before.holder_key, S(Z));
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/put-back`, {})).status, 400);
  assert.equal((await op('/admin/holder/move/unrestored/999999/put-back', { note: 'x' })).status, 404);
  assert.equal((await call('POST', `/admin/holder/move/unrestored/${seq}/put-back`, undefined, { note: 'x' })).status, 401);
  assert.ok(db.prepare('SELECT 1 FROM holder_move_unrestored WHERE seq = ?').get(seq));
});

test('KH9-5: while a copy is kept for the old key, the association can’t finish; once the operator closes it, it can, and the closed copy never goes back', async () => {
  const { K, kv, Z, A, rec, seq } = await unrestoredFor('K9-5');
  const av = randomBytes(32);
  await siteStages(K, kv, A, av);
  const m = await call('POST', '/api/holder/move', K, { to: A });
  assert.equal(m.status, 423, JSON.stringify(m.json));
  assert.equal(m.json.code, 'kept-copies');
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'x' })).status, 200);
  assert.equal((await call('POST', '/api/holder/move', K, { to: A })).status, 200);
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(rec.id, S(Z));
  const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' });
  assert.equal(p.status, 409, JSON.stringify(p.json));
  assert.equal(p.json.code, 'closed');
  assert.equal(holderOfRecord(rec.id), undefined);
  const s = await call('PUT', '/api/records', A, [sealForTest(await makeRecord('K9-5-after'), av)]);
  assert.equal(s.json.count, 1, JSON.stringify(s.json));
});

test('KH9-6: put-back never follows a reversal by the operator to the other side: 409, nothing changes', async () => {
  // A mistaken reversal of K->N; N's new record's place is taken by hand; the undo keeps it
  // aside for N. Then the operator reverses the undo's change (N turns out to be the leaver).
  const { holder: K, vault: kv } = await holderWith(1, 'K9-6');
  const N = key();
  const nv = await move(K, kv, N);
  const fresh = await makeRecord('K9-6-new');
  assert.equal((await saveRec(N, nv, fresh)).json.count, 1);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  const Z = key();
  db.prepare("INSERT INTO records (id, holder_key, body, updated_at, first_seen) VALUES (?, ?, '{}', 1, 1)").run(fresh.id, S(Z));
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  const kept = db.prepare("SELECT seq, for_key FROM holder_move_unrestored WHERE tbl = 'records' AND json_extract(row_json, '$.id') = ?").get(fresh.id);
  assert.equal(kept.for_key, S(N));
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(fresh.id, S(Z));
  const p = await op(`/admin/holder/move/unrestored/${kept.seq}/put-back`, { note: 'x' });
  assert.equal(p.status, 409, JSON.stringify(p.json));
  assert.equal(p.json.code, 'reversed-since');
  assert.equal(holderOfRecord(fresh.id), undefined);
  assert.ok(db.prepare('SELECT 1 FROM holder_move_unrestored WHERE seq = ?').get(kept.seq));
});

test('KH9-7: a licence its holder deleted stays deleted, for that holder too (another device still has it)', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K9-7');
  assert.equal((await call('DELETE', '/api/licenses', K, { ids: ['K9-7-L'] })).status, 200);
  const r = await call('PUT', '/api/licenses', K, [sealForTest({ id: 'K9-7-L', terms: 'private terms' }, kv, 'licenses')]);
  assert.equal(r.status, 200);
  assert.equal(r.json.rejected?.[0]?.code, 'deleted', JSON.stringify(r.json));
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM licenses WHERE id = ?').get('K9-7-L').n, 0);
});

test('KH9-8: a reserved licence id after a reversal: a stranger is refused; the rightful key after the undo is not', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K9-8');
  const N = key();
  const nv = await move(K, kv, N);
  assert.equal((await call('PUT', '/api/licenses', N, [sealForTest({ id: 'K9-8-NL', terms: 'n' }, nv, 'licenses')])).status, 200);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  assert.ok(reservedRow('licenses', 'K9-8-NL'));
  const Z = key();
  const z = await call('PUT', '/api/licenses', Z, [sealForTest({ id: 'K9-8-NL', terms: 'z' }, vaultKeyFor(Z), 'licenses')]);
  assert.equal(z.json.rejected?.[0]?.code, 'reserved', JSON.stringify(z.json));
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200);
  assert.equal(db.prepare('SELECT holder_key FROM licenses WHERE id = ?').get('K9-8-NL')?.holder_key, S(N));
  assert.equal(reservedRow('licenses', 'K9-8-NL'), undefined);
  const e = await call('PUT', '/api/licenses', N, [sealForTest({ id: 'K9-8-NL', terms: 'n2' }, nv, 'licenses')]);
  assert.equal(e.status, 200);
  assert.deepEqual(e.json.rejected ?? [], []);
});

test('KH9-9: a reserved record id is refused through the dating route too', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K9-9');
  const N = key();
  const nv = await move(K, kv, N);
  const fresh = await makeRecord('K9-9-new');
  assert.equal((await saveRec(N, nv, fresh)).json.count, 1);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  const Z = key();
  const y = await makeRecord('K9-9-y');
  const r = await call('PUT', '/api/records/dating', Z, [{ id: fresh.id, recordFingerprint: y.recordFingerprint }]);
  assert.equal(r.json.rejected?.[0]?.code, 'reserved', JSON.stringify(r.json));
  assert.equal(holderOfRecord(fresh.id), undefined);
});

test('an id the association deleted under its new key stays deleted through a mistaken reversal’s hold, record and licence', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'K9-T');
  const N = key();
  const nv = await move(K, kv, N);
  const r = await makeRecord('K9-T-new');
  assert.equal((await saveRec(N, nv, r)).json.count, 1);
  assert.equal((await call('PUT', '/api/licenses', N, [sealForTest({ id: 'K9-T-NL', terms: 'n' }, nv, 'licenses')])).status, 200);
  assert.equal((await call('DELETE', '/api/records', N, { ids: [r.id] })).status, 200);
  assert.equal((await call('DELETE', '/api/licenses', N, { ids: ['K9-T-NL'] })).status, 200);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  // The tombstones stay (naming N), so a stranger can't take either id during the hold.
  const Z = key();
  const zr = await saveRec(Z, vaultKeyFor(Z), { ...(await makeRecord('K9-T-z')), id: r.id });
  assert.equal(zr.json.rejected?.[0]?.code, 'deleted', JSON.stringify(zr.json));
  const zl = await call('PUT', '/api/licenses', Z, [sealForTest({ id: 'K9-T-NL', terms: 'z' }, vaultKeyFor(Z), 'licenses')]);
  assert.equal(zl.json.rejected?.[0]?.code, 'deleted', JSON.stringify(zl.json));
  assert.equal(holderOfRecord(r.id), undefined);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM licenses WHERE id = ?').get('K9-T-NL').n, 0);
});
