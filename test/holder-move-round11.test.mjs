// Changing keys, eleventh review (5 Dec 2026), with what must happen written out by hand
// (holder-move.js, docs/reverse-a-key-change.md):
//   - KH11-1: a hold can't be released while a copy is kept for its key;
//   - KH11-2: an undo's copy kept for a live key a thief also has: the holder waits until the
//     operator closes it, then can change keys (the doc says: close it at once on such a request);
//   - KH11-3: a later restore never drops an open kept copy's reservation, nor shortens it;
//   - KH11-4: after a close the id is free to anyone, so the association re-makes the record as a
//     new record with a new id (said in the docs and the privacy text);
//   - KH11-5: close and put-back racing, twice, logged once each, with the record id;
//   - KH11-6: /alerts red while any copy is open, a warning (not red) for a day after a close.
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

const { createHolderMove } = require('../holder-move.js');
const holderOf = (tbl, id) => db.prepare(`SELECT holder_key FROM ${tbl} WHERE id = ?`).get(id)?.holder_key;
const alerts = async () => (await call('GET', '/alerts')).json.problems ?? [];
const listed = async () => (await call('GET', '/admin/holder/move/unrestored', undefined, undefined, asOperator)).json.unrestored;
const isOpen = async (seq) => (await listed()).some((u) => u.seq === seq && !u.closedAt);
/** Only this test's copies count for the alert: earlier ones are closed first. */
const closeAll = async () => {
  for (const u of await listed()) if (!u.closedAt) assert.equal((await op(`/admin/holder/move/unrestored/${u.seq}/close`, { note: 'earlier test' })).status, 200);
};
const kidOfBox = (tbl, id) => JSON.parse(db.prepare(`SELECT body FROM ${tbl} WHERE id = ?`).get(id).body).sealed.kid;
const opensWith = (tbl, id, vault) => {
  const row = db.prepare(`SELECT body FROM ${tbl} WHERE id = ?`).get(id);
  if (!row) return 'gone';
  try { openForTest({ id, sealed: JSON.parse(row.body).sealed }, vault, tbl); return 'opens'; } catch { return 'does not open'; }
};
/** The registry's clock at exactly `t` for the length of `fn`. */
const at = async (t, fn) => {
  const real = Date.now;
  Date.now = () => t;
  try { return await fn(); } finally { Date.now = real; }
};

/** A record of K kept aside as unrestored: its place taken behind the registry's back by Z. */
const unrestoredFor = async (prefix, { stageFirst } = {}) => {
  const { holder: K, vault: kv, records } = await holderWith(2, prefix);
  const A = key();
  const av = randomBytes(32);
  // The association started its own change first (staged everything for A, not yet moved).
  if (stageFirst) assert.equal(await siteStages(K, kv, A, av), 0);
  const L = key();
  await move(K, kv, L);
  const Z = key();
  db.prepare('UPDATE records SET holder_key = ? WHERE id = ?').run(S(Z), records[0].id);
  const rev = await reverse({ from: S(K), allowTo: S(A) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  assert.deepEqual(rev.json.notRestored, { records: 1 });
  const seq = db.prepare("SELECT seq FROM holder_move_unrestored WHERE tbl = 'records' AND json_extract(row_json, '$.id') = ? AND closed_at IS NULL").get(records[0].id)?.seq;
  assert.ok(seq, 'no unrestored copy');
  return { K, kv, L, Z, A, av, rec: records[0], seq };
};

const logOf = (action) => db.prepare('SELECT COUNT(*) AS n FROM holder_move_log WHERE action = ?').get(action).n;
const alertsAll = async () => (await call('GET', '/alerts')).json;

test('KH11-1: a hold can’t be released while a copy is kept for its key; the old key stays held', async () => {
  await closeAll();
  const { K, A, seq } = await unrestoredFor('K11-1');
  const rel = await op('/admin/holder/move/hold/release', { from: S(K), note: 'association agreed another way' });
  assert.equal(rel.status, 409, JSON.stringify(rel.json));
  assert.deepEqual({ code: rel.json.code, kept: rel.json.kept }, { code: 'kept-copies', kept: 1 });
  // Still held: whoever has the old key can't delete.
  assert.equal((await call('DELETE', '/api/records', K, { ids: ['K11-1-1'] })).status, 423);
  assert.equal(holderOf('records', 'K11-1-1'), S(K));
  assert.ok(await isOpen(seq));
  // Once closed, the release goes through.
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'x' })).status, 200);
  assert.equal((await op('/admin/holder/move/hold/release', { from: S(K), note: 'x' })).status, 200);
  void A;
});

test('KH11-2: an undo’s copy for a live key a thief also has: the holder waits until the operator closes it, then changes keys', async () => {
  await closeAll();
  const { holder: K, vault: kv } = await holderWith(2, 'K11-2');
  const N = key();
  const nv = await move(K, kv, N);
  const fresh = await makeRecord('K11-2-new');
  assert.equal((await saveRec(N, nv, fresh)).json.count, 1);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  const Z = key();
  db.prepare("INSERT INTO records (id, holder_key, body, updated_at, first_seen) VALUES (?, ?, '{}', 1, 1)").run(fresh.id, S(Z));
  assert.equal((await undo(reversalIdOf(K), N)).status, 200);
  const seq = db.prepare("SELECT seq FROM holder_move_unrestored WHERE json_extract(row_json, '$.id') = ? AND closed_at IS NULL").get(fresh.id).seq;
  // N is live, so a thief with N can still act; the holder's own change of keys waits.
  const escape = await later(2 * DAY, () => call('POST', '/api/holder/move', N, { to: key() }));
  assert.equal(escape.status, 423);
  assert.equal(escape.json.code, 'kept-copies');
  // The holder tells VeilCore its key is stolen; the operator closes the copy at once.
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'holder says key stolen' })).status, 200);
  const N2 = key();
  const n2v = randomBytes(32);
  const escaped = await later(2 * DAY, async () => { await siteStages(N, nv, N2, n2v); return call('POST', '/api/holder/move', N, { to: N2 }); });
  assert.equal(escaped.status, 200, JSON.stringify(escaped.json));
});

test('KH11-3: a later restore never drops an open kept copy’s reservation; a stranger can’t take the id', async () => {
  await closeAll();
  const { Z, rec, seq } = await unrestoredFor('K11-3');
  assert.equal(reservedRow('records', rec.id).until, Number.MAX_SAFE_INTEGER);
  // Z (who has the place) changes keys, and Z's own change is reversed: that restore puts the
  // row back under Z, which used to drop the reservation.
  const zv = vaultKeyFor(Z);
  const body = JSON.parse(db.prepare('SELECT body FROM records WHERE id = ?').get(rec.id).body);
  body.sealed = sealForTest(rec, zv).sealed;
  db.prepare('UPDATE records SET body = ? WHERE id = ?').run(JSON.stringify(body), rec.id);
  const Z2 = key();
  const z2v = randomBytes(32);
  const zrows = (await pagedRows('records', Z)).filter((r) => r.sealed).map((r) => ({ id: r.id, sealed: reseal('records', r.id, r.sealed, zv, z2v) }));
  assert.equal((await call('PUT', '/api/holder/move', Z, { to: Z2, kind: 'records', rows: zrows })).status, 200);
  assert.equal((await call('POST', '/api/holder/move', Z, { to: Z2 })).status, 200);
  assert.equal((await reverse({ from: S(Z), allowTo: S(key()) })).status, 200);
  assert.equal(reservedRow('records', rec.id).until, Number.MAX_SAFE_INTEGER);
  // The operator frees the place; a stranger is refused; the copy goes back.
  db.prepare('DELETE FROM records WHERE id = ?').run(rec.id);
  const Y = key();
  const y = await saveRec(Y, vaultKeyFor(Y), { ...(await makeRecord('K11-3-y')), id: rec.id });
  assert.equal(y.json.rejected?.[0]?.code, 'reserved', JSON.stringify(y.json));
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' })).status, 200);
  assert.ok(!(await isOpen(seq)));
});

test('KH11-4: after a close the id is free to anyone, so the association re-makes the record as a new record with a new id', async () => {
  await closeAll();
  const { K, kv, Z, A, rec, seq } = await unrestoredFor('K11-4');
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(rec.id, S(Z));
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'decided with the association' })).status, 200);
  const Y = key();
  const y = await saveRec(Y, vaultKeyFor(Y), { ...(await makeRecord('K11-4-y')), id: rec.id });
  assert.equal(y.json.count, 1, JSON.stringify(y.json));
  const av = await move(K, kv, A);
  // The same id is taken now; a new record with a new id is the way (docs/reverse-a-key-change.md).
  const same = await saveRec(A, av, rec);
  assert.equal(same.json.count ?? 0, 0, JSON.stringify(same.json));
  const again = await makeRecord('K11-4-remade');
  assert.equal((await saveRec(A, av, again)).json.count, 1);
});

test('KH11-5: close and put-back racing, either way: one wins, the other is refused, each logged once with the record id', async () => {
  await closeAll();
  const n0 = logOf('unrestored-closed');
  const p0 = logOf('unrestored-put-back');
  const ends = [];
  for (const order of ['put-back first', 'close first']) {
    const u = await unrestoredFor(`K11-5${order[0]}`);
    db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(u.rec.id, S(u.Z));
    const pb = () => op(`/admin/holder/move/unrestored/${u.seq}/put-back`, { note: 'race' });
    const cl = () => op(`/admin/holder/move/unrestored/${u.seq}/close`, { note: 'race' });
    const [a, b] = order === 'put-back first' ? await Promise.all([pb(), cl()]) : await Promise.all([cl(), pb()]);
    const [p, c] = order === 'put-back first' ? [a, b] : [b, a];
    if (p.status === 200) {
      // Put back first: the copy is gone, so the close finds nothing.
      assert.equal(c.status, 404, JSON.stringify(c.json));
      assert.equal(holderOf('records', u.rec.id), S(u.K));
      ends.push('put back');
    } else {
      assert.equal(c.status, 200, JSON.stringify(c.json));
      assert.equal(p.json.code, 'closed', JSON.stringify(p.json));
      assert.equal(holderOf('records', u.rec.id), undefined);
      assert.equal((await cl()).json.already, true);
      ends.push('closed');
    }
    const entry = (await call('GET', '/admin/holder/move/log', undefined, undefined, asOperator)).json.entries
      .find((e) => e.action === (p.status === 200 ? 'unrestored-put-back' : 'unrestored-closed'));
    assert.ok(JSON.stringify(entry).includes(u.rec.id), 'the log entry names the record id');
  }
  assert.equal(logOf('unrestored-closed') - n0, ends.filter((e) => e === 'closed').length);
  assert.equal(logOf('unrestored-put-back') - p0, ends.filter((e) => e === 'put back').length);
  assert.equal((await op('/admin/holder/move/unrestored/abc/close', { note: 'x' })).status, 404);
  assert.equal((await op('/admin/holder/move/unrestored/1/close', { note: 'x'.repeat(501) })).status, 400);
});

test('KH11-6: /alerts red while any copy is open; a close is a warning, not red, for a day', async () => {
  await closeAll();
  const a = await unrestoredFor('K11-6a');
  const b = await unrestoredFor('K11-6b');
  const t0 = Date.now();
  await op(`/admin/holder/move/unrestored/${a.seq}/close`, { note: 'x' });
  assert.ok((await alerts()).includes('key-restore-failed'), 'still red: one copy is open');
  assert.equal((await call('POST', '/api/holder/move', b.K, { to: b.A })).json.code, 'kept-copies');
  assert.equal((await call('POST', '/api/holder/move', a.K, { to: a.A })).json.code, 'not-staged');
  await op(`/admin/holder/move/unrestored/${b.seq}/close`, { note: 'x' });
  const now = await alertsAll();
  assert.ok(!now.problems.includes('key-restore-failed'));
  assert.deepEqual(now.warnings, ['key-copy-closed']);
  const nextDay = await at(t0 + 25 * 3600_000, () => alertsAll());
  assert.equal(nextDay.warnings, undefined);
});

test('KH11-3: a later restore that removes the row in a kept copy’s place never shortens its reservation', async () => {
  await closeAll();
  // Z changes keys to Z2 first; then Z2 takes a place behind the registry's back.
  const { holder: Z, vault: zv } = await holderWith(1, 'K11-3s');
  const Z2 = key();
  await move(Z, zv, Z2);
  const { holder: K, vault: kv, records } = await holderWith(2, 'K11-3r');
  await move(K, kv, key());
  db.prepare('UPDATE records SET holder_key = ? WHERE id = ?').run(S(Z2), records[0].id);
  assert.deepEqual((await reverse({ from: S(K), allowTo: S(key()) })).json.notRestored, { records: 1 });
  const seq = db.prepare("SELECT seq FROM holder_move_unrestored WHERE json_extract(row_json, '$.id') = ? AND closed_at IS NULL").get(records[0].id).seq;
  assert.equal(reservedRow('records', records[0].id).until, Number.MAX_SAFE_INTEGER);
  // Z's own change is reversed: that restore removes the row Z2 put in the place (made since its
  // snapshot) and reserves its id for 30 days, which must not replace the open copy's.
  assert.equal((await reverse({ from: S(Z), allowTo: S(key()) })).status, 200);
  assert.equal(holderOf('records', records[0].id), undefined);
  assert.equal(reservedRow('records', records[0].id).until, Number.MAX_SAFE_INTEGER);
  const Y = key();
  const y = await later(31 * DAY, async () => saveRec(Y, vaultKeyFor(Y), { ...(await makeRecord('K11-3-late')), id: records[0].id }));
  assert.equal(y.json.rejected?.[0]?.code, 'reserved', JSON.stringify(y.json));
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' })).status, 200);
});

// Follow-up (9 Dec 2026): ending an open copy's hold never ends another reservation still owed on
// the same id. A later restore that removed the row in the copy's place reserved that id for 30
// days (the row's own copy is kept that long, and an undo may put it back); closing the kept copy,
// or putting it back, used to delete that reservation with the copy's own.
for (const how of ['close', 'put-back']) {
  test(`ending a kept copy’s hold (${how}) leaves a later restore’s 30-day reservation on the same id in place`, async () => {
    await closeAll();
    const { holder: Z, vault: zv } = await holderWith(1, `K13-${how}-z`);
    const Z2 = key();
    await move(Z, zv, Z2);
    const { holder: K, vault: kv, records } = await holderWith(2, `K13-${how}-k`);
    await move(K, kv, key());
    const id = records[0].id;
    db.prepare('UPDATE records SET holder_key = ? WHERE id = ?').run(S(Z2), id);
    assert.deepEqual((await reverse({ from: S(K), allowTo: S(key()) })).json.notRestored, { records: 1 });
    const seq = db.prepare("SELECT seq FROM holder_move_unrestored WHERE json_extract(row_json, '$.id') = ? AND closed_at IS NULL").get(id).seq;
    // Z's own change is reversed: the row Z2 put in the place is set aside, its id reserved 30 days.
    const t0 = Date.now();
    assert.equal((await at(t0, () => reverse({ from: S(Z), allowTo: S(key()) }))).status, 200);
    assert.equal(holderOf('records', id), undefined);
    assert.equal(reservedRow('records', id).until, Number.MAX_SAFE_INTEGER);
    assert.equal((await op(`/admin/holder/move/unrestored/${seq}/${how}`, { note: 'x' })).status, 200);
    // The copy's own hold is over; the later restore's 30 days are still owed, to the millisecond.
    assert.equal(reservedRow('records', id).until, t0 + 30 * DAY);
    if (how === 'close') {
      const Y = key();
      const save = async () => saveRec(Y, vaultKeyFor(Y), { ...(await makeRecord(`K13-${how}-y`)), id });
      assert.equal((await at(t0 + 29 * DAY, save)).json.rejected?.[0]?.code, 'reserved');
      assert.equal((await at(t0 + 30 * DAY + 1, save)).json.count, 1);
    }
  });
}

test('closing a kept copy with nothing else owed on its id frees the id at once, as before', async () => {
  await closeAll();
  const { rec, seq } = await unrestoredFor('K13-free');
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'x' })).status, 200);
  assert.equal(reservedRow('records', rec.id), undefined);
});
