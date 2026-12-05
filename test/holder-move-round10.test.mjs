// Changing keys, tenth review (4 Dec 2026), with what must happen written out by hand
// (holder-move.js, holder-move-restore.js, docs/reverse-a-key-change.md):
//   - KH10-1, KH10-2: a copy kept for the old key goes back during the hold, even when the
//     association had staged everything before the leaver struck: the move to its new key waits
//     (423 kept-copies) until every kept copy is put back or closed, then seals it with the rest;
//   - KH10-3: the operator can close a kept copy: logged, off /alerts, its id freed, deleted by
//     the sweep 30 days later;
//   - KH10-4: a copy for a key the operator reversed since: refused, then closed;
//   - KH10-5: a kept copy's id is reserved from the moment it is kept, past 30 days;
//   - KH10-6, KH10-7: everything under the new key opens with its one vault key, races included;
//   - a copy kept for a live key (an undo's) goes back without a hold;
//   - a licence copy never goes back over a deleted licence id;
//   - the undo's clock boundary, to the millisecond.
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

test('KH10-1: put back during the hold after the association staged: the move asks for staging again, then all opens with the new vault key', async () => {
  await closeAll();
  const { K, kv, Z, A, av, rec, seq } = await unrestoredFor('K10-1');
  assert.equal(await siteStages(K, kv, A, av), 0);
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(rec.id, S(Z));
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'kh10-1' })).status, 200);
  const m1 = await call('POST', '/api/holder/move', K, { to: A });
  assert.equal(m1.status, 409);
  assert.equal(m1.json.code, 'not-staged');
  assert.equal(await siteStages(K, kv, A, av), 0);
  assert.equal((await call('POST', '/api/holder/move', K, { to: A })).status, 200);
  assert.equal(opensWith('records', rec.id, av), 'opens');
  const all = await call('GET', '/api/records', A);
  assert.deepEqual((await call('PUT', '/api/records', A, all.json)).json.rejected ?? [], []);
  assert.ok(!(await alerts()).includes('key-restore-failed'));
});

test('KH10-2: staged before the leaver struck, the app’s one-request finish waits while the copy is kept; the operator puts it back, then it finishes', async () => {
  await closeAll();
  const { K, kv, Z, A, av, rec, seq } = await unrestoredFor('K10-2', { stageFirst: true });
  // finishIfMoved() on the next app open: one POST, no staging. Refused while the copy is kept.
  const m = await call('POST', '/api/holder/move', K, { to: A });
  assert.equal(m.status, 423, JSON.stringify(m.json));
  assert.deepEqual({ code: m.json.code, kept: m.json.kept }, { code: 'kept-copies', kept: 1 });
  assert.equal(holderOf('records', rec.id), S(Z));
  assert.ok(await isOpen(seq));
  // Staging is still allowed meanwhile; the hold reads still work.
  assert.equal(await siteStages(K, kv, A, av), 0);
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(rec.id, S(Z));
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'kh10-2' })).status, 200);
  // The copy is the row as it was when the association staged it, so its staged box still
  // matches (same contents, same iv): the one-request finish now goes through and seals it too.
  assert.equal((await call('POST', '/api/holder/move', K, { to: A })).status, 200);
  assert.equal(holderOf('records', rec.id), S(A));
  assert.equal(opensWith('records', rec.id, av), 'opens');
  assert.ok(!(await alerts()).includes('key-restore-failed'));
});

test('KH10-3: closing a kept copy: note and token required, logged, off /alerts, its id freed, the move allowed, deleted 30 days later', async () => {
  await closeAll();
  const { K, kv, A, rec, seq } = await unrestoredFor('K10-3');
  assert.ok((await alerts()).includes('key-restore-failed'));
  // While it is open, the association can't finish (as first written, this test had it finish).
  const early = await call('POST', '/api/holder/move', K, { to: A });
  assert.equal(early.status, 423, JSON.stringify(early.json));
  assert.equal(early.json.code, 'kept-copies');
  assert.equal(reservedRow('records', rec.id).until, Number.MAX_SAFE_INTEGER);
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/close`, {})).status, 400);
  assert.equal((await op('/admin/holder/move/unrestored/999999/close', { note: 'x' })).status, 404);
  assert.equal((await call('POST', `/admin/holder/move/unrestored/${seq}/close`, undefined, { note: 'x' })).status, 401);
  const t0 = Date.now();
  const c = await at(t0, () => op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'kh10-3: decided with the association' }));
  assert.equal(c.status, 200, JSON.stringify(c.json));
  assert.deepEqual(c.json, { closed: true, deleteAfter: new Date(t0 + 30 * DAY).toISOString() });
  assert.deepEqual((await op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'again' })).json.already, true);
  assert.ok(!(await alerts()).includes('key-restore-failed'));
  assert.equal(reservedRow('records', rec.id), undefined);
  const entry = (await call('GET', '/admin/holder/move/log', undefined, undefined, asOperator)).json.entries.find((e) => e.action === 'unrestored-closed');
  assert.ok(entry, 'logged');
  assert.ok(JSON.stringify(entry).includes(rec.id), 'the close names the record id (eleventh review)');
  assert.equal((await listed()).find((u) => u.seq === seq).closedAt, new Date(t0).toISOString());
  await move(K, kv, A);
  // Kept 30 days after closing, then the sweep deletes it.
  const hm = createHolderMove(db);
  hm.sweep(t0 + 30 * DAY - 1);
  assert.ok(db.prepare('SELECT 1 FROM holder_move_unrestored WHERE seq = ?').get(seq));
  hm.sweep(t0 + 30 * DAY + 1);
  assert.equal(db.prepare('SELECT 1 FROM holder_move_unrestored WHERE seq = ?').get(seq), undefined);
});

test('KH10-4: a copy kept for a key the operator reversed since: put-back refused, and the operator closes it', async () => {
  await closeAll();
  const { holder: K, vault: kv } = await holderWith(1, 'K10-4');
  const N = key();
  const nv = await move(K, kv, N);
  const fresh = await makeRecord('K10-4-new');
  assert.equal((await saveRec(N, nv, fresh)).json.count, 1);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  const Z = key();
  db.prepare("INSERT INTO records (id, holder_key, body, updated_at, first_seen) VALUES (?, ?, '{}', 1, 1)").run(fresh.id, S(Z));
  assert.equal((await undo(reversalIdOf(K), N)).status, 200);
  const seq = db.prepare("SELECT seq FROM holder_move_unrestored WHERE json_extract(row_json, '$.id') = ?").get(fresh.id).seq;
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(fresh.id, S(Z));
  const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' });
  assert.equal(p.status, 409);
  assert.equal(p.json.code, 'reversed-since');
  assert.equal(holderOf('records', fresh.id), undefined);
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'x' })).status, 200);
  assert.ok(!(await alerts()).includes('key-restore-failed'));
});

test('KH10-5: a kept copy’s id is reserved from the moment it is kept, past 30 days: a stranger can’t take it while the operator frees the place', async () => {
  await closeAll();
  const { Z, rec, seq } = await unrestoredFor('K10-5');
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(rec.id, S(Z));
  const Y = key();
  const y = await later(31 * DAY, async () => saveRec(Y, vaultKeyFor(Y), { ...(await makeRecord('K10-5-y')), id: rec.id }));
  assert.equal(y.json.rejected?.[0]?.code, 'reserved', JSON.stringify(y.json));
  const p = await later(31 * DAY, () => op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' }));
  assert.equal(p.status, 200, JSON.stringify(p.json));
  assert.equal(reservedRow('records', rec.id), undefined);
});

test('KH10-6: put back while allowTo already holds a record from the new device: one vault key under the new key after the move', async () => {
  await closeAll();
  const { K, kv, Z, A, av, rec, seq } = await unrestoredFor('K10-6');
  assert.equal((await saveRec(A, av, await makeRecord('K10-6-on-A'))).status, 200);
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(rec.id, S(Z));
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' })).status, 200);
  assert.equal(await siteStages(K, kv, A, av), 0);
  assert.equal((await call('POST', '/api/holder/move', K, { to: A })).status, 200);
  const kids = db.prepare("SELECT DISTINCT json_extract(body, '$.sealed.kid') AS k FROM records WHERE holder_key = ?").all(S(A)).map((r) => r.k);
  assert.deepEqual(kids, [kidOf(av)]);
  assert.equal(opensWith('records', rec.id, av), 'opens');
});

test('KH10-7: a put-back and the app’s move racing: the move never goes through first, nothing is sealed for the wrong vault key', async () => {
  await closeAll();
  const { K, kv, Z, A, av, rec, seq } = await unrestoredFor('K10-7');
  assert.equal(await siteStages(K, kv, A, av), 0);
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(rec.id, S(Z));
  const [p, m] = await Promise.all([
    op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'race' }),
    call('POST', '/api/holder/move', K, { to: A }),
  ]);
  assert.equal(p.status, 200, JSON.stringify(p.json));
  // Either order: before the put-back the copy is kept (423), after it the copy isn't staged (409).
  assert.ok([423, 409].includes(m.status), JSON.stringify(m.json));
  assert.equal(holderOf('records', rec.id), S(K));
  assert.equal(opensWith('records', rec.id, kv), 'opens');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM records WHERE holder_key = ?').get(S(A)).n, 0);
});

test('a copy kept for a live key (an undo’s) goes back without a hold, and that key can’t change keys while it is kept', async () => {
  await closeAll();
  const { holder: K, vault: kv } = await holderWith(1, 'K10-U');
  const N = key();
  const nv = await move(K, kv, N);
  const fresh = await makeRecord('K10-U-new');
  assert.equal((await saveRec(N, nv, fresh)).json.count, 1);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  const Z = key();
  db.prepare("INSERT INTO records (id, holder_key, body, updated_at, first_seen) VALUES (?, ?, '{}', 1, 1)").run(fresh.id, S(Z));
  assert.equal((await undo(reversalIdOf(K), N)).status, 200);
  const seq = db.prepare("SELECT seq FROM holder_move_unrestored WHERE json_extract(row_json, '$.id') = ?").get(fresh.id).seq;
  // N is in control and not held. Its own change of keys waits for the copy.
  const N2 = key();
  const m = await later(2 * DAY, () => call('POST', '/api/holder/move', N, { to: N2 }));
  assert.equal(m.status, 423, JSON.stringify(m.json));
  assert.equal(m.json.code, 'kept-copies');
  db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(fresh.id, S(Z));
  const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' });
  assert.equal(p.status, 200, JSON.stringify(p.json));
  assert.equal(holderOf('records', fresh.id), S(N));
  assert.equal(opensWith('records', fresh.id, nv), 'opens');
});

test('a licence copy never goes back over a deleted licence id', async () => {
  await closeAll();
  const { holder: K, vault: kv } = await holderWith(1, 'K10-LT');
  const L = key();
  await move(K, kv, L);
  // The licence's place taken behind the registry's back by Z, who then deletes it the normal way.
  const Z = key();
  db.prepare('UPDATE licenses SET holder_key = ? WHERE id = ?').run(S(Z), 'K10-LT-L');
  const rev = await reverse({ from: S(K), allowTo: S(key()) });
  assert.deepEqual(rev.json.notRestored, { licenses: 1 });
  const seq = db.prepare("SELECT seq FROM holder_move_unrestored WHERE tbl = 'licenses' AND json_extract(row_json, '$.id') = ?").get('K10-LT-L').seq;
  assert.equal((await call('DELETE', '/api/licenses', Z, { ids: ['K10-LT-L'] })).status, 200);
  const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' });
  assert.equal(p.status, 409, JSON.stringify(p.json));
  assert.equal(p.json.code, 'deleted');
  assert.equal(holderOf('licenses', 'K10-LT-L'), undefined);
  assert.ok(await isOpen(seq));
});

test('the undo ends at exactly 30 days after its reversal: a millisecond before it can be asked for, at 30 days it can’t', async () => {
  await closeAll();
  const { holder: K, vault: kv } = await holderWith(1, 'K10-C');
  const N = key();
  await move(K, kv, N);
  assert.equal((await reverse({ from: S(K), allowTo: S(key()) })).status, 200);
  const rid = reversalIdOf(K);
  const done = db.prepare('SELECT done_at FROM holder_move_reversals WHERE id = ?').get(rid).done_at;
  const ask = () => op(`/admin/holder/move/reverse/${rid}/undo`, { to: S(N), note: 'boundary' });
  const atEnd = await at(done + 30 * DAY, ask);
  assert.equal(atEnd.status, 409, JSON.stringify(atEnd.json));
  assert.equal(atEnd.json.code, 'too-old');
  const before = await at(done + 30 * DAY - 1, ask);
  assert.equal(before.status, 200, JSON.stringify(before.json));
});

test('a copy still open for a key that moved on (kept before this rule, or changed by hand): never put back under the newer key', async () => {
  await closeAll();
  const { holder: K, vault: kv, records } = await holderWith(1, 'K10-MO');
  const N = key();
  await move(K, kv, N);
  // A copy of the record under K, sealed for K's vault key, kept as if from before the rule.
  const row = { ...db.prepare('SELECT * FROM records WHERE id = ?').get(records[0].id), id: 'K10-MO-copy', holder_key: S(K) };
  const { toJson } = require('../holder-move-restore.js');
  const seq = Number(db.prepare("INSERT INTO holder_move_unrestored (action_id, for_key, tbl, row_json, reason, at) VALUES ('REV-OLD', ?, 'records', ?, 'its key is taken by another row', ?)")
    .run(S(K), toJson(row), Date.now()).lastInsertRowid);
  const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'x' });
  assert.equal(p.status, 409, JSON.stringify(p.json));
  assert.equal(p.json.code, 'moved-on');
  assert.equal(holderOf('records', 'K10-MO-copy'), undefined);
  assert.equal((await op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'x' })).status, 200);
});
