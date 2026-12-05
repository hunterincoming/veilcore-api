// Changing keys, fourth review (4 Dec 2026): the reviewer's attacks, each with what must happen
// written out by hand (holder-move.js, docs/reverse-a-key-change.md).
//   - a hold has no end time: a year on, the old key still can't delete; only the operator
//     releases it, with a note, logged;
//   - a reversal asked for inside 14 days still confirms after the hourly sweep;
//   - a delivery the move brought that a buyer took afterwards stays taken after a reversal, and
//     can't be taken twice; an obligation accepted afterwards stays accepted;
//   - under a hold, only the two exact read paths go through, and they show nothing new;
//   - a chain of moves is reversed from the last one back.
// No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { canonicalise, sha256Hex, newNonce } from 'veilcore-records';
import { untilReady, sealForTest, vaultKeyFor, kidOf, sealedAad, sealOfferForTest, offerFromRecord, handleTagFor } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
process.env.VEILCORE_OPERATOR_TOKEN = 'holder-move-test-operator-token-0123456789';
const OP = 'holder-move-test-operator-token-0123456789';
const require = createRequire(import.meta.url);
const { app, db } = require('../server.js');
const { storedHolderKey } = require('../holder-key.js');
const { createHolderMove, MOVE_COOLDOWN_MS, REVERSAL_WINDOW_MS } = require('../holder-move.js');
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
const release = (from, note = 'ticket 3: the association asked us to end it') =>
  call('POST', '/admin/holder/move/hold/release', undefined, { from: storedHolderKey(from), ...(note ? { note } : {}) }, asOperator);

test('a hold has no end time: a year on, the old key still can’t delete; only the operator releases it', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'R4-A');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  const R = key();
  // holdHours is refused now, with the reason.
  const timed = await ask({ from: storedHolderKey(K), allowTo: storedHolderKey(R), holdHours: 72 });
  assert.equal(timed.status, 400);
  assert.match(timed.json.error, /no longer ends after a set time/);
  const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(R) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  assert.deepEqual(rev.json.hold, { allowTo: storedHolderKey(R) });
  await later(365 * DAY, async () => {
    const del = await call('DELETE', '/api/records', K, { ids: records.map((r) => r.id) });
    assert.equal(del.status, 423);
    assert.equal(del.json.code, 'on-hold');
    assert.equal('until' in del.json, false);
    const move = await call('POST', '/api/holder/move', K, { to: key() });
    assert.equal(move.status, 423);
  });
  assert.equal((await call('GET', '/api/records', K)).json.length, 2);
  // Releasing needs the operator and a note, and is logged.
  assert.equal((await call('POST', '/admin/holder/move/hold/release', undefined, { from: storedHolderKey(K), note: 'x' })).status, 401);
  assert.equal((await release(K, '')).status, 400);
  const rel = await release(K);
  assert.equal(rel.status, 200, JSON.stringify(rel.json));
  assert.equal(rel.json.released, true);
  const log = (await call('GET', '/admin/holder/move/log', undefined, undefined, asOperator)).json.entries;
  assert.equal(log[0].action, 'hold-released');
  assert.equal(log[0].from, storedHolderKey(K));
  assert.equal((await release(K)).status, 404, 'nothing left to release');
});

test('a reversal asked for on day 14 still confirms after the hourly sweep; an expired request lets the snapshot go', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R4-B');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  const hm = createHolderMove(db);
  let id;
  await later(REVERSAL_WINDOW_MS - 30 * 60_000, async () => {
    const asked = await ask({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
    assert.equal(asked.status, 200, JSON.stringify(asked.json));
    id = asked.json.id;
  });
  await later(REVERSAL_WINDOW_MS + 45 * 60_000, async () => {
    assert.equal(hm.sweep(Date.now()).snapshots, 0, 'kept while the reversal waits');
    const conf = await call('POST', `/admin/holder/move/reverse/${id}/confirm`, undefined, {}, asOperator);
    assert.equal(conf.status, 200, JSON.stringify(conf.json));
    assert.equal(conf.json.records.now, 1);
  });

  // Asked for, never confirmed: once the request expires (72 hours), the old snapshot goes.
  const { holder: K2, vault: k2v } = await holderWith(1, 'R4-B2');
  const L2 = key();
  await siteStages(K2, k2v, L2, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K2, { to: L2 })).status, 200);
  await later(REVERSAL_WINDOW_MS - HOUR, async () => {
    assert.equal((await ask({ from: storedHolderKey(K2), allowTo: storedHolderKey(key()) })).status, 200);
  });
  const snaps = () => db.prepare('SELECT COUNT(*) AS n FROM holder_move_snapshot WHERE from_key = ?').get(storedHolderKey(K2)).n;
  hm.sweep(Date.now() + REVERSAL_WINDOW_MS + HOUR);
  assert.ok(snaps() > 0);
  hm.sweep(Date.now() + REVERSAL_WINDOW_MS + 73 * HOUR);
  assert.equal(snaps(), 0);
});

test('a delivery made before the move and taken after it stays taken through a reversal, and can’t be taken twice', async () => {
  const K = key();
  const kv = vaultKeyFor(K);
  const src = await makeRecord('R4-C-src');
  assert.equal((await call('PUT', '/api/records', K, [sealForTest(src, kv)])).json.count, 1);
  assert.equal((await call('PUT', '/api/licenses', K, [sealForTest({ id: 'R4-C-L', terms: 't' }, kv, 'licenses')])).status, 200);
  const offerKey = randomBytes(32);
  const o = await call('POST', '/transfers', K, { sourceRecord: src.id, toHandle: handleTagFor(key(), 'buyer@example.test'), sealedOffer: sealOfferForTest(offerFromRecord(src, {}), offerKey, src.id, src.recordFingerprint) });
  assert.equal(o.status, 200, JSON.stringify(o.json));
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  // The buyer takes it after the move.
  const T = key();
  const c1 = await call('POST', `/transfers/${o.json.transferId}/claim`, T, { claimCode: o.json.claimCode });
  assert.equal(c1.status, 200, JSON.stringify(c1.json));
  const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  assert.equal(rev.json.keptForOthers, 1);
  // Still taken by the buyer, and the sender is the old key again (the leaver's key opens nothing).
  const row = db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.json.transferId);
  assert.deepEqual({ ...row }, { from_holder: storedHolderKey(K), claimed_by: storedHolderKey(T) });
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM holder_move_quarantine WHERE tbl = 'transfers' AND json_extract(row_json, '$.id') = ?").get(o.json.transferId).n, 0);
  // The sender's record, put back, still says it was taken.
  const body = JSON.parse(db.prepare('SELECT body FROM records WHERE id = ?').get(src.id).body);
  assert.equal(body.attestation?.transferId, o.json.transferId);
  // The buyer keeps what they received; a second claim with the same code is refused.
  assert.equal((await call('GET', '/api/records', T)).json.length, 1);
  const c2 = await call('POST', `/transfers/${o.json.transferId}/claim`, key(), { claimCode: o.json.claimCode });
  assert.equal(c2.status, 400);
  assert.match(c2.json.error, /already been claimed/);
});

test('an obligation proposed before the move and accepted after it stays accepted through a reversal', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R4-D');
  // Someone else's record, and K proposes a royalty on it.
  const T = key();
  const theirs = await makeRecord('R4-D-theirs');
  assert.equal((await call('PUT', '/api/records', T, [sealForTest(theirs, vaultKeyFor(T))])).json.count, 1);
  const obligation = hex64();
  const p = await call('POST', '/lineage/obligations', K, { record: theirs.recordFingerprint, obligation });
  assert.equal(p.status, 200, JSON.stringify(p.json));
  assert.equal(p.json.status, 'proposed');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  // The record's holder accepts it after the move.
  const acc = await call('POST', '/lineage/obligations/accept', T, { record: theirs.recordFingerprint, obligation, beneficiary: p.json.beneficiary });
  assert.equal(acc.status, 200, JSON.stringify(acc.json));
  const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  assert.equal(rev.json.keptForOthers, 1);
  const row = db.prepare('SELECT status, beneficiary_key FROM obligations_v2 WHERE record = ? AND obligation = ?').get(theirs.recordFingerprint, obligation);
  assert.deepEqual({ ...row }, { status: 'open', beneficiary_key: storedHolderKey(K) });
});

test('under a hold, only the two exact read paths go through, and they show only what the old key held', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R4-E');
  const L = key();
  const lv = randomBytes(32);
  await siteStages(K, kv, L, lv);
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  // The leaver adds a record under L: it goes to quarantine, never into the old key's reads.
  assert.equal((await call('PUT', '/api/records', L, [...(await call('GET', '/api/records', L)).json, sealForTest(await makeRecord('R4-E-leaver'), lv)])).status, 200);
  const R = key();
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(R) })).status, 200);
  const r = await call('GET', '/api/records?limit=100', K);
  assert.equal(r.status, 200);
  assert.deepEqual(r.json.records.map((x) => x.id), ['R4-E-0']);
  assert.ok(!JSON.stringify(r.json).includes(storedHolderKey(R)));
  for (const [m, p] of [['GET', '/api/records/'], ['GET', '/API/RECORDS'], ['HEAD', '/api/records'], ['GET', '/api/collections'], ['GET', '/transfers/sent'], ['POST', '/API/HOLDER/MOVE']]) {
    const x = await call(m, p, K, m === 'POST' ? { to: R } : undefined);
    assert.equal(x.status, 423, `${m} ${p} -> ${x.status}`);
  }
  assert.equal((await call('GET', '/api/records?limit=100', undefined)).status, 401);
});

test('a chain of moves is reversed from the last one back', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R4-F');
  const L1 = key();
  const l1v = randomBytes(32);
  await siteStages(K, kv, L1, l1v);
  assert.equal((await call('POST', '/api/holder/move', K, { to: L1 })).status, 200);
  const L2 = key();
  await later(MOVE_COOLDOWN_MS + 60_000, async () => {
    await siteStages(L1, l1v, L2, randomBytes(32));
    assert.equal((await call('POST', '/api/holder/move', L1, { to: L2 })).status, 200);
    const first = await ask({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
    assert.equal(first.status, 409);
    assert.equal(first.json.code, 'moved-again');
    // The last move first, then the one before it.
    assert.equal((await reverse({ from: storedHolderKey(L1), allowTo: storedHolderKey(key()) })).status, 200);
    assert.equal((await release(L1)).status, 200);
  });
});
