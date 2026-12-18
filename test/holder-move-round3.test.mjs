// Changing keys, third review (4 Dec 2026): the cases the reviewer's attacks broke, each with
// what must happen written out by hand (holder-move.js, docs/reverse-a-key-change.md).
//   - the leaver moves first, the operator reverses, and the association finishes the way its
//     site does it (reads a page at a time, seals again, stages, moves): start to finish;
//   - while a reversal waits, the key that received the move can't move on;
//   - the move to the key a hold names goes through even if that key already holds a record;
//   - after a hold ends, the old key moves only to the named key for a day;
//   - deliveries between the leaver's key and someone else stay with that other party;
//   - staged boxes, snapshots and quarantine go when their time is up; the log stays;
//   - a deleted record's check page gives the day it was deleted, not the minute.
// No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { canonicalise, sha256Hex, newNonce } from 'veilcore-records';
import { untilReady, sealForTest, openForTest, vaultKeyFor, kidOf, sealedAad } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
process.env.VEILCORE_OPERATOR_TOKEN = 'holder-move-test-operator-token-0123456789';
const OP = 'holder-move-test-operator-token-0123456789';
const require = createRequire(import.meta.url);
const { app, db } = require('../server.js');
const { storedHolderKey } = require('../holder-key.js');
const { createHolderMove, MOVE_COOLDOWN_MS, STAGE_TTL_MS, REVERSAL_WINDOW_MS, QUARANTINE_TTL_MS } = require('../holder-move.js');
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

test('the leaver moves first; after the reversal the association finishes the way its site does, start to finish', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'R3-A');
  // The leaver, holding a copy of the old backup, moves everything to their own key L.
  const L = key();
  const lv = randomBytes(32);
  assert.equal(await siteStages(K, kv, L, lv), 0);
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);

  // The association's site: new keys R, and its first request says the old key went elsewhere.
  // Nothing of the association's was ever staged.
  const R = key();
  const rv = randomBytes(32);
  const first = await call('POST', '/api/holder/move', K, { to: R });
  assert.equal(first.status, 409);
  assert.equal(first.json.code, 'moved-elsewhere');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM holder_move_rows WHERE to_key = ?').get(storedHolderKey(R)).n, 0);

  // The operator reverses, holding K for R.
  const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(R) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  assert.equal(rev.json.records.now, 2);
  assert.equal(rev.json.licences.now, 1);

  // "Carry on": the move first, which waits for staging (not refused as on hold)...
  const carry = await call('POST', '/api/holder/move', K, { to: R });
  assert.equal(carry.status, 409);
  assert.equal(carry.json.code, 'not-staged');
  assert.equal(carry.json.waiting, 3);
  // ...then the reads a page at a time, which the hold lets through, sealing again and staging.
  assert.equal(await siteStages(K, kv, R, rv), 0);
  // What the hold still refuses: writes, other reads, and staging for or moving to any other key.
  const del = await call('DELETE', '/api/records', K, { ids: [records[0].id] });
  assert.equal(del.status, 423);
  assert.equal(del.json.code, 'on-hold');
  assert.equal((await call('GET', `/api/records/${records[0].id}/license-notices`, K)).status, 423);
  assert.equal((await call('PUT', '/api/records', K, [])).status, 423);
  assert.equal((await call('PUT', '/api/holder/move', K, { to: key(), kind: 'records', rows: [] })).status, 423);
  assert.equal((await call('POST', '/api/holder/move', K, { to: key() })).status, 423);
  assert.equal((await call('GET', '/api/records?limit=100', L)).status, 410, 'the leaver’s own key was retired');

  // The move, and the association holds everything under R, sealed with R's vault key only.
  const done = await call('POST', '/api/holder/move', K, { to: R });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.deepEqual({ moved: done.json.moved, records: done.json.records, licences: done.json.licences }, { moved: true, records: 2, licences: 1 });
  const recs = (await call('GET', '/api/records', R)).json;
  assert.deepEqual(recs.map((r) => r.id).sort(), records.map((r) => r.id).sort());
  for (const r of recs) {
    assert.equal(openForTest(r, rv).strainName, `Name ${r.id}`);
    assert.throws(() => openForTest(r, kv));
    assert.throws(() => openForTest(r, lv));
  }
  const lic = (await call('GET', '/api/licenses', R)).json;
  assert.equal(openForTest(lic[0], rv, 'licenses').terms, 'private terms');
  // The old key and the leaver's key open nothing; the hold is gone with the old key.
  assert.equal((await call('GET', '/api/records?limit=100', K)).status, 410);
  assert.equal((await call('GET', '/api/records', L)).status, 410);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM holder_move_holds WHERE from_key = ?').get(storedHolderKey(K)).n, 0);
});

test('while a reversal waits, the key that received the move can’t move on; once it is dropped, it can', async () => {
  const { holder: K, vault: kv } = await holderWith(2, 'R3-B');
  const L = key();
  const lv = randomBytes(32);
  await siteStages(K, kv, L, lv);
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  // Two days on (past the day a received key must wait anyway), the association asks.
  await later(2 * DAY, async () => {
    const asked = await ask({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
    assert.equal(asked.status, 200, JSON.stringify(asked.json));
    // The leaver tries to move L on to L2 during the hour's wait: refused.
    const L2 = key();
    assert.equal(await siteStages(L, lv, L2, randomBytes(32)), 0);
    const hop = await call('POST', '/api/holder/move', L, { to: L2 });
    assert.equal(hop.status, 423);
    assert.equal(hop.json.code, 'on-hold');
    assert.equal((await call('GET', '/api/records', L2)).json.length, 0);
    // So the reversal goes through, with both records back under K.
    const conf = await confirm(asked.json.id);
    assert.equal(conf.status, 200, JSON.stringify(conf.json));
    assert.equal(conf.json.records.now, 2);
  });

  // A reversal asked for and then cancelled (it was a mistake): the key may move on again.
  const { holder: K2, vault: k2v } = await holderWith(1, 'R3-B2');
  const M = key();
  const mv = randomBytes(32);
  await siteStages(K2, k2v, M, mv);
  assert.equal((await call('POST', '/api/holder/move', K2, { to: M })).status, 200);
  await later(2 * DAY, async () => {
    const asked = await ask({ from: storedHolderKey(K2), allowTo: storedHolderKey(key()) });
    assert.equal((await call('POST', `/admin/holder/move/reverse/${asked.json.id}/cancel`, undefined, {}, asOperator)).status, 200);
    const M2 = key();
    await siteStages(M, mv, M2, randomBytes(32));
    assert.equal((await call('POST', '/api/holder/move', M, { to: M2 })).status, 200);
  });
});

test('the move to the key a hold names goes through even if that key already holds a record; any other key must hold nothing', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R3-C');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  // A device of the association took the new backup file and its outbox sent a record under R.
  const R = key();
  const rv = randomBytes(32);
  assert.equal((await call('PUT', '/api/records', R, [sealForTest(await makeRecord('R3-C-own'), rv)])).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(R) })).status, 200);
  assert.equal(await siteStages(K, kv, R, rv), 0);
  const fin = await call('POST', '/api/holder/move', K, { to: R });
  assert.equal(fin.status, 200, JSON.stringify(fin.json));
  assert.equal(fin.json.records, 2);
  assert.deepEqual((await call('GET', '/api/records', R)).json.map((r) => r.id).sort(), ['R3-C-0', 'R3-C-own']);

  // Without a hold naming it, a key that holds records can't receive a move.
  const { holder: K2, vault: k2v } = await holderWith(1, 'R3-C2');
  const full = key();
  assert.equal((await call('PUT', '/api/records', full, [sealForTest(await makeRecord('R3-C2-x'), vaultKeyFor(full))])).status, 200);
  const s = await call('PUT', '/api/holder/move', K2, { to: full, kind: 'records', rows: [] });
  assert.equal(s.status, 409);
  assert.equal(s.json.code, 'target-not-empty');
  await siteStages(K2, k2v, key(), randomBytes(32));
});

test('after the operator releases a hold, the old key can move only to the key it named for a day', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R3-D');
  const R = key();
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(R) })).status, 200);
  // The operator releases the hold before the association finishes (holds don't end by time).
  const rel = (await call('POST', '/admin/holder/move/hold/release', undefined, { from: storedHolderKey(K), note: 'ticket 2: the association gave up' }, asOperator));
  assert.equal(rel.status, 200, JSON.stringify(rel.json));
  const ended = Date.parse(rel.json.onlyToUntil) - MOVE_COOLDOWN_MS;
  // The leaver, straight away: refused for a day, with the time.
  const L2 = key();
  assert.equal(await siteStages(K, kv, L2, randomBytes(32)), 0);
  const grab = await call('POST', '/api/holder/move', K, { to: L2 });
  assert.equal(grab.status, 429);
  assert.equal(grab.json.code, 'move-too-soon');
  assert.equal(grab.json.until, new Date(ended + MOVE_COOLDOWN_MS).toISOString());
  // A day later the wait is over (the operator can reverse again if it was the leaver).
  await later(MOVE_COOLDOWN_MS + 60_000, async () => {
    assert.equal((await call('POST', '/api/holder/move', K, { to: L2 })).status, 200);
  });

  // The association, inside that day, still can.
  const { holder: K2, vault: k2v } = await holderWith(1, 'R3-D2');
  const R2 = key();
  const r2v = randomBytes(32);
  const L3 = key();
  await siteStages(K2, k2v, L3, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K2, { to: L3 })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(K2), allowTo: storedHolderKey(R2) })).status, 200);
  assert.equal((await call('POST', '/admin/holder/move/hold/release', undefined, { from: storedHolderKey(K2), note: 'ticket 2: the association gave up' }, asOperator)).status, 200);
  await siteStages(K2, k2v, R2, r2v);
  assert.equal((await call('POST', '/api/holder/move', K2, { to: R2 })).status, 200);
});

test('a reversal leaves deliveries between the leaver’s key and someone else with that other party', async () => {
  const { holder: K, vault: kv, records } = await holderWith(1, 'R3-E');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  const sL = storedHolderKey(L);
  const sender = storedHolderKey(key());
  const taker = storedHolderKey(key());
  const add = db.prepare(`INSERT INTO transfers (id, source_record, from_holder, to_handle, claimed_by, claimed_at, created_at)
                          VALUES (?, ?, ?, 'tag', ?, ?, ?)`);
  const t = Date.now();
  // After the move: someone sent the leaver a delivery and the leaver took it; the leaver sent
  // one that someone took; and the leaver offered one that nobody has taken.
  add.run('R3-E-IN', 'THEIRS-1', sender, sL, t, t);
  add.run('R3-E-OUT', records[0].id, sL, taker, t, t);
  add.run('R3-E-OPEN', records[0].id, sL, null, null, t);
  const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  assert.equal(rev.json.keptForOthers, 2);
  const row = (id) => db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(id);
  assert.deepEqual({ ...row('R3-E-IN') }, { from_holder: sender, claimed_by: sL });
  assert.deepEqual({ ...row('R3-E-OUT') }, { from_holder: sL, claimed_by: taker });
  assert.equal(row('R3-E-OPEN'), undefined);
  const q = (id) => db.prepare("SELECT COUNT(*) AS n FROM holder_move_quarantine WHERE tbl = 'transfers' AND json_extract(row_json, '$.id') = ?").get(id).n;
  assert.deepEqual([q('R3-E-IN'), q('R3-E-OUT'), q('R3-E-OPEN')], [0, 0, 1]);
});

test('staged boxes, snapshots and quarantine go when their time is up; the log stays', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R3-F');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  const unused = key();
  await siteStages(K, kv, unused, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  const { holder: K2, vault: k2v } = await holderWith(1, 'R3-F2');
  const L2 = key();
  await siteStages(K2, k2v, L2, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K2, { to: L2 })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(K2), allowTo: storedHolderKey(key()) })).status, 200);

  const count = (sql, ...a) => db.prepare(sql).get(...a).n;
  const staged = () => count('SELECT COUNT(*) AS n FROM holder_move_rows WHERE to_key = ?', storedHolderKey(unused));
  const snaps = () => count('SELECT COUNT(*) AS n FROM holder_move_snapshot WHERE from_key = ?', storedHolderKey(K));
  // What the reversal kept: the rows it removed (quarantine) and every row as it was before
  // (holder_move_before, what an undo puts back); both go after 30 days.
  const quar = () =>
    count('SELECT COUNT(*) AS n FROM holder_move_quarantine WHERE from_key = ?', storedHolderKey(K2)) +
    count("SELECT COUNT(*) AS n FROM holder_move_before WHERE reversal_id IN (SELECT id FROM holder_move_reversals WHERE from_key = ?)", storedHolderKey(K2));
  const logs = () => count('SELECT COUNT(*) AS n FROM holder_move_log');
  assert.ok(staged() > 0 && snaps() > 0 && quar() > 0);
  const log0 = logs();
  const hm = createHolderMove(db);
  const now = Date.now();
  // Just inside each period: kept.
  hm.sweep(now + STAGE_TTL_MS - 60_000);
  assert.ok(staged() > 0);
  // Staged boxes at 7 days.
  hm.sweep(now + STAGE_TTL_MS + 60_000);
  assert.equal(staged(), 0);
  assert.ok(snaps() > 0);
  // Snapshots at 14 days.
  hm.sweep(now + REVERSAL_WINDOW_MS + 60_000);
  assert.equal(snaps(), 0);
  assert.ok(quar() > 0);
  // Quarantine 30 days after the reversal.
  hm.sweep(now + QUARANTINE_TTL_MS + 60_000);
  assert.equal(quar(), 0);
  assert.equal(logs(), log0, 'the log is kept for good');
});

test('a deleted record’s check page gives the day it was deleted, not the minute', async () => {
  const { holder, records } = await holderWith(1, 'R3-G');
  assert.equal((await call('DELETE', '/api/records', holder, { ids: [records[0].id] })).status, 200);
  const v = await call('GET', `/verify/${records[0].id}`);
  assert.equal(v.status, 404);
  assert.equal(v.json.deleted, true);
  // The day, as deletedOn; no deletedAt at all, which an older check page would misread (fourth review).
  assert.equal(v.json.deletedOn, new Date().toISOString().slice(0, 10));
  assert.equal('deletedAt' in v.json, false);
});

test('a reversal logs each record it puts back with the deletion log\'s number at the change of keys: the holder\'s own earlier delete stays done, the leaver\'s is cancelled (PR #22, round 3)', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'R3-PB');
  const [mine, stolen] = records.map((r) => r.id);
  const lastSeq = () => db.prepare('SELECT MAX(seq) AS n FROM deletion_log').get().n ?? 0;
  // The holder deletes one record before anything happens.
  assert.equal((await call('DELETE', '/api/records', K, { ids: [mine] })).status, 200);
  const mineSeq = lastSeq();
  // The leaver moves to their own key L and deletes the other.
  const L = key();
  assert.equal(await siteStages(K, kv, L, randomBytes(32)), 0);
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  const snapSeq = db.prepare('SELECT MIN(deletion_seq) AS n FROM holder_move_snapshot WHERE from_key = ?').get(storedHolderKey(K)).n;
  assert.equal(snapSeq, mineSeq, 'the copy is as of the holder\'s delete');
  assert.equal((await call('DELETE', '/api/records', L, { ids: [stolen] })).status, 200);
  const stolenSeq = lastSeq();
  // The operator reverses: the stolen record goes back, with a put-back as of the copy.
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  const pb = db.prepare("SELECT seq, ref FROM deletion_log WHERE kind = 'put-back' AND json_extract(ref, '$.r.id') = ?").get(stolen);
  assert.ok(pb, 'a put-back for the record the reversal put back');
  const since = JSON.parse(pb.ref).since;
  assert.ok(since >= mineSeq && since < stolenSeq && stolenSeq < pb.seq, JSON.stringify({ since, mineSeq, stolenSeq, pb: pb.seq }));
});

test('a copy that kept no number (taken by an older build after a rollback) is numbered from when it was taken (PR #22, round 4)', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'R3-NULL');
  const [mine, stolen] = records.map((r) => r.id);
  assert.equal((await call('DELETE', '/api/records', K, { ids: [mine] })).status, 200);
  const mineSeq = db.prepare('SELECT MAX(seq) AS n FROM deletion_log').get().n;
  const L = key();
  assert.equal(await siteStages(K, kv, L, randomBytes(32)), 0);
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  // As an older build would have left it: no number with the copy.
  db.prepare('UPDATE holder_move_snapshot SET deletion_seq = NULL WHERE from_key = ?').run(storedHolderKey(K));
  assert.equal((await call('DELETE', '/api/records', L, { ids: [stolen] })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  const pb = db.prepare("SELECT ref FROM deletion_log WHERE kind = 'put-back' AND json_extract(ref, '$.r.id') = ?").get(stolen);
  assert.ok(JSON.parse(pb.ref).since >= mineSeq, 'never below the holder\'s own earlier delete');
});
