// Changing keys, sixth review (4 Dec 2026): undoing a reversal, with what must happen written
// out by hand (holder-move.js, docs/reverse-a-key-change.md).
//   - what others did during the hold (a delivery taken, a royalty accepted) stays as they left
//     it through an undo, by the same rule a reversal uses; every case runs through both paths;
//   - an undo names the key that gets the records back, and a newer reversal must be named too;
//   - cycles of reverse and undo keep every record once, sealed for the rightful key;
//   - a held move beats a waiting undo; a third party's delivery to the rightful key survives;
//   - the documented recovery path (reverse the wrong move, then undo) still works.
// No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { canonicalise, sha256Hex, newNonce } from 'veilcore-records';
import { untilReady, sealForTest, openForTest, vaultKeyFor, kidOf, sealedAad, sealOfferForTest, offerFromRecord, handleTagFor } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
process.env.VEILCORE_OPERATOR_TOKEN = 'holder-move-test-operator-token-0123456789';
const OP = 'holder-move-test-operator-token-0123456789';
const require = createRequire(import.meta.url);
const { app, db } = require('../server.js');
const { storedHolderKey } = require('../holder-key.js');
const { createHolderMove } = require('../holder-move.js');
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

test('a delivery a buyer takes DURING the hold stays taken through an undo (not reopened)', async () => {
  const { holder: K, vault: kv, records } = await holderWith(1, 'RV6-1');
  const o = await call('POST', '/transfers', K, { sourceRecord: records[0].id, toHandle: handleTagFor(key(), 'buyer@example.test'), sealedOffer: sealOfferForTest(offerFromRecord(records[0], {}), randomBytes(32), records[0].id, records[0].recordFingerprint) });
  assert.equal(o.status, 200, JSON.stringify(o.json));
  const N = key();
  await move(K, kv, N);
  // Mistaken reversal, then a buyer takes the delivery while K is held.
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  const T = key();
  const c1 = await call('POST', `/transfers/${o.json.transferId}/claim`, T, { claimCode: o.json.claimCode });
  assert.equal(c1.status, 200, 'claim during hold: ' + JSON.stringify(c1.json));
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  assert.equal(u.json.keptForOthers, 1);
  // Still taken by the buyer, and the association's again.
  const row = db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.json.transferId);
  assert.deepEqual({ ...row }, { from_holder: storedHolderKey(N), claimed_by: storedHolderKey(T) });
  const body = JSON.parse(db.prepare('SELECT body FROM records WHERE id = ?').get(records[0].id).body);
  assert.equal(body.attestation?.transferId, o.json.transferId);
  const c2 = await call('POST', `/transfers/${o.json.transferId}/claim`, key(), { claimCode: o.json.claimCode });
  assert.equal(c2.status, 400);
  assert.match(c2.json.error, /already been claimed/);
});

test('an obligation accepted DURING the hold stays accepted through an undo', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'RV6-2');
  const T = key();
  const theirs = await makeRecord('RV6-2-theirs');
  assert.equal((await call('PUT', '/api/records', T, [sealForTest(theirs, vaultKeyFor(T))])).json.count, 1);
  const obligation = hex64();
  const p = await call('POST', '/lineage/obligations', K, { record: theirs.recordFingerprint, obligation });
  assert.equal(p.json.status, 'proposed');
  const N = key();
  await move(K, kv, N);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  const acc = await call('POST', '/lineage/obligations/accept', T, { record: theirs.recordFingerprint, obligation, beneficiary: p.json.beneficiary });
  assert.equal(acc.status, 200, JSON.stringify(acc.json));
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  assert.equal(u.json.keptForOthers, 1);
  const row = db.prepare('SELECT status, beneficiary_key FROM obligations_v2 WHERE record = ? AND obligation = ?').get(theirs.recordFingerprint, obligation);
  assert.deepEqual({ ...row }, { status: 'open', beneficiary_key: storedHolderKey(N) });
});

test('an undo names the key that gets the records back, and a newer reversal must be named: the wrong one is refused', async () => {
  const { holder: K, vault: kv } = await holderWith(2, 'RV6-3');
  // The leaver moves first.
  const Lk = key();
  await move(K, kv, Lk);
  // Correct reversal R_a, naming the association's new key A.
  const A = key();
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(A) })).status, 200);
  const Ra = reversalIdOf(K);
  // The association finishes to A.
  await move(K, kv, A);
  // A second reversal R_b of K->A (a mistake, or a second dispute), naming B.
  const B = key();
  const rb = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(B) });
  assert.equal(rb.status, 200, JSON.stringify(rb.json));
  const Rb = reversalIdOf(K);
  assert.notEqual(Ra, Rb);
  // The operator meant to undo R_b (give the records back to A), but types R_a's id: refused,
  // because R_a gives them back to the leaver's key.
  const none = await op(`/admin/holder/move/reverse/${Ra}/undo`, { note: 'ticket' });
  assert.equal(none.status, 400);
  assert.equal(none.json.code, 'to-required');
  const wrong = await undo(Ra, A);
  assert.equal(wrong.status, 409);
  assert.equal(wrong.json.code, 'to-mismatch');
  assert.equal(wrong.json.givesBackTo, storedHolderKey(Lk));
  // Even naming the leaver's key, a newer reversal is in force: refused unless named.
  const unnamed = await undo(Ra, Lk);
  assert.equal(unnamed.status, 409);
  assert.equal(unnamed.json.code, 'newer-reversal');
  assert.equal(unnamed.json.newer, Rb);
  assert.equal((await call('GET', '/api/records', Lk)).status, 410);
  // The one meant: undoing R_b gives the records back to A.
  const right = await undo(Rb, A);
  assert.equal(right.status, 200, JSON.stringify(right.json));
  assert.equal((await call('GET', '/api/records', A)).json.length, 2);
  assert.equal((await call('GET', '/api/records', Lk)).status, 410);
});

test('cycles: move, reverse, undo, reverse the undo, undo again stay consistent (no duplicates, counts hold)', async () => {
  const { holder: K, vault: kv } = await holderWith(3, 'RV6-4');
  const N = key();
  const nv = await move(K, kv, N);
  const count = () => db.prepare("SELECT COUNT(*) AS n FROM records WHERE id LIKE 'RV6-4-%'").get().n;
  assert.equal(count(), 3);
  for (let i = 0; i < 3; i++) {
    assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200, `reverse ${i}`);
    assert.equal(count(), 3, `after reverse ${i}`);
    assert.equal((await call('GET', '/api/records', N)).status, 410);
    const u = await undo(reversalIdOf(K), N);
    assert.equal(u.status, 200, `undo ${i}: ${JSON.stringify(u.json)}`);
    assert.equal(count(), 3, `after undo ${i}`);
    assert.equal(u.json.notRestored, undefined, `undo ${i} lost rows`);
    const got = (await call('GET', '/api/records', N)).json;
    assert.equal(got.length, 3);
    for (const r of got) assert.equal(openForTest(r, nv).strainName, `Name ${r.id}`);
    assert.equal((await call('GET', '/api/records', K)).status, 410);
  }
  // Each undo kept a quarantine copy; the log has every step.
  const actions = db.prepare("SELECT action FROM holder_move_log WHERE from_key IN (?, ?) OR to_key IN (?, ?) ORDER BY seq").all(storedHolderKey(K), storedHolderKey(N), storedHolderKey(K), storedHolderKey(N)).map((r) => r.action);
  assert.deepEqual(actions.filter((a) => a === 'reverse').length, 3);
  assert.deepEqual(actions.filter((a) => a === 'unreverse').length, 3);
});

test('a pending undo races the held move: the move wins, the undo is refused', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'RV6-5');
  const N = key();
  await move(K, kv, N);
  const X = key();
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(X) })).status, 200);
  const a = await op(`/admin/holder/move/reverse/${reversalIdOf(K)}/undo`, { to: storedHolderKey(N), note: 'ticket' });
  assert.equal(a.status, 200);
  await move(K, kv, X);
  const c = await confirmUndo(a.json.id);
  assert.equal(c.status, 409);
  assert.equal(c.json.code, 'moved-on');
  // Only X is live.
  assert.equal((await call('GET', '/api/records', N)).status, 410);
  assert.equal((await call('GET', '/api/records', K)).status, 410);
});

test('a third party’s own delivery to the rightful key (after the move) is not lost by reverse+undo', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'RV6-6');
  const N = key();
  await move(K, kv, N);
  // T sends a delivery that N takes.
  const T = key();
  const tr = await makeRecord('RV6-6-T');
  assert.equal((await call('PUT', '/api/records', T, [sealForTest(tr, vaultKeyFor(T))])).json.count, 1);
  const o = await call('POST', '/transfers', T, { sourceRecord: tr.id, toHandle: handleTagFor(key(), 'n@example.test'), sealedOffer: sealOfferForTest(offerFromRecord(tr, {}), randomBytes(32), tr.id, tr.recordFingerprint) });
  assert.equal(o.status, 200, JSON.stringify(o.json));
  assert.equal((await call('POST', `/transfers/${o.json.transferId}/claim`, N, { claimCode: o.json.claimCode })).status, 200);
  const nRecs = (await call('GET', '/api/records', N)).json.length;
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  assert.equal((await call('GET', '/api/records', N)).json.length, nRecs);
  assert.deepEqual({ ...db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.json.transferId) }, { from_holder: storedHolderKey(T), claimed_by: storedHolderKey(N) });
});

test('the documented path: wrong side finished first, reverse that, then undo the first reversal', async () => {
  const { holder: K, vault: kv } = await holderWith(2, 'RV6-7');
  const N = key();
  const nv = await move(K, kv, N);
  const L = key();
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(L) })).status, 200);
  const R1 = reversalIdOf(K);
  await move(K, kv, L); // the leaver finishes
  assert.equal((await op(`/admin/holder/move/reverse/${R1}/undo`, { to: storedHolderKey(N), note: 't' })).json.code, 'moved-on');
  const F = key();
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(F) })).status, 200);
  const R2 = reversalIdOf(K);
  // R2, the newer reversal, is named to show the operator knows of it.
  assert.equal((await undo(R1, N)).json.code, 'newer-reversal');
  const u = await undo(R1, N, R2);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  const got = (await call('GET', '/api/records', N)).json;
  assert.equal(got.length, 2);
  for (const r of got) assert.equal(openForTest(r, nv).strainName, `Name ${r.id}`);
  for (const k of [K, L]) assert.equal((await call('GET', '/api/records', k)).status, 410);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM records WHERE id LIKE 'RV6-7-%'").get().n, 2);
});

test('every third-party case runs through both paths: a reversal and an undo keep it as they left it', async () => {
  // One case: something the change brought, then someone else acts on it. `act` is run after the
  // move (for the reversal path) or during the hold (for the undo path); `check` reads it back.
  const cases = {
    delivery: async (K, records) => {
      const o = await call('POST', '/transfers', K, { sourceRecord: records[0].id, toHandle: handleTagFor(key(), 'b@example.test'), sealedOffer: sealOfferForTest(offerFromRecord(records[0], {}), randomBytes(32), records[0].id, records[0].recordFingerprint) });
      assert.equal(o.status, 200, JSON.stringify(o.json));
      const T = key();
      return {
        act: async () => assert.equal((await call('POST', `/transfers/${o.json.transferId}/claim`, T, { claimCode: o.json.claimCode })).status, 200),
        check: (owner) => assert.deepEqual({ ...db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.json.transferId) }, { from_holder: storedHolderKey(owner), claimed_by: storedHolderKey(T) }),
      };
    },
    royalty: async (K) => {
      const T = key();
      const theirs = await makeRecord(`R6-BOTH-${randomBytes(4).toString('hex')}`);
      assert.equal((await call('PUT', '/api/records', T, [sealForTest(theirs, vaultKeyFor(T))])).json.count, 1);
      const obligation = hex64();
      const p = await call('POST', '/lineage/obligations', K, { record: theirs.recordFingerprint, obligation });
      assert.equal(p.json.status, 'proposed');
      return {
        act: async () => assert.equal((await call('POST', '/lineage/obligations/accept', T, { record: theirs.recordFingerprint, obligation, beneficiary: p.json.beneficiary })).status, 200),
        check: (owner) => assert.deepEqual({ ...db.prepare('SELECT status, beneficiary_key FROM obligations_v2 WHERE record = ? AND obligation = ?').get(theirs.recordFingerprint, obligation) }, { status: 'open', beneficiary_key: storedHolderKey(owner) }),
      };
    },
  };
  for (const [name, make] of Object.entries(cases)) {
    // Reversal path: the leaver moved; the other party acts; the reversal keeps it, for K.
    {
      const { holder: K, vault: kv, records } = await holderWith(1, `R6-BR-${name}`);
      const c = await make(K, records);
      await move(K, kv, key());
      await c.act();
      const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
      assert.equal(rev.status, 200, `${name} reversal ${JSON.stringify(rev.json)}`);
      assert.equal(rev.json.keptForOthers, 1, name);
      c.check(K);
    }
    // Undo path: a rightful move, a mistaken reversal; the other party acts during the hold; the
    // undo keeps it, for N.
    {
      const { holder: K, vault: kv, records } = await holderWith(1, `R6-BU-${name}`);
      const c = await make(K, records);
      const N = key();
      await move(K, kv, N);
      assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
      await c.act();
      const u = await undo(reversalIdOf(K), N);
      assert.equal(u.status, 200, `${name} undo ${JSON.stringify(u.json)}`);
      assert.equal(u.json.keptForOthers, 1, name);
      c.check(N);
    }
  }
});
