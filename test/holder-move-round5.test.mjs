// Changing keys, fifth review (4 Dec 2026): what must happen, written out by hand
// (holder-move.js, docs/reverse-a-key-change.md).
//   - a reversal made by mistake can be undone, in two steps an hour apart, logged: what the
//     rightful holder made comes back, their key works again, and the old key goes back to them;
//   - an undo is refused once the old key moved on, or once the quarantine is gone;
//   - a hold can't be pointed at a retired key, or at one of the two keys in the change;
//   - a hold open for over 30 days shows on /alerts;
//   - what a reversal can't undo: an obligation the moved key accepted on the holder's record;
//   - under a hold, the leaver can't move or stage anywhere without the named key itself.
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
const release = (from, note = 'ticket 3: the association asked us to end it') =>
  call('POST', '/admin/holder/move/hold/release', undefined, { from: storedHolderKey(from), ...(note ? { note } : {}) }, asOperator);

const op = (path, body) => call('POST', path, undefined, body, asOperator);
/** Lets the hour pass for an undo, in the table, and confirms it. */
const confirmUndo = (id) => {
  db.prepare('UPDATE holder_move_undos SET requested_at = requested_at - ? WHERE id = ?').run(2 * HOUR, id);
  return op(`/admin/holder/move/undo/${id}/confirm`, {});
};
const reversalIdOf = (from) =>
  db.prepare("SELECT id FROM holder_move_reversals WHERE from_key = ? AND state = 'done' ORDER BY done_at DESC").get(storedHolderKey(from)).id;

test('a reversal made by mistake is undone: what the rightful holder made comes back, their key works, logged', async () => {
  const { holder: K, vault: kv, records } = await holderWith(1, 'R5-A');
  // A delivery made before the move.
  const o = await call('POST', '/transfers', K, { sourceRecord: records[0].id, toHandle: handleTagFor(key(), 'buyer@example.test'), sealedOffer: sealOfferForTest(offerFromRecord(records[0], {}), randomBytes(32), records[0].id, records[0].recordFingerprint) });
  assert.equal(o.status, 200, JSON.stringify(o.json));
  // The association's own, rightful change, and a record made under its new key.
  const N = key();
  const nv = randomBytes(32);
  await siteStages(K, kv, N, nv);
  assert.equal((await call('POST', '/api/holder/move', K, { to: N })).status, 200);
  const cur = (await call('GET', '/api/records', N)).json;
  assert.equal((await call('PUT', '/api/records', N, [...cur, sealForTest(await makeRecord('R5-A-new'), nv)])).status, 200);
  // A buyer takes the delivery after the move.
  const T = key();
  assert.equal((await call('POST', `/transfers/${o.json.transferId}/claim`, T, { claimCode: o.json.claimCode })).status, 200);
  // The leaver persuades VeilCore, wrongly, and VeilCore reverses the association's change.
  const X = key();
  const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(X) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  assert.equal((await call('GET', '/api/records', N)).status, 410);
  const rid = reversalIdOf(K);
  // Asking: operator only, a note, nothing changes, /alerts says so, not before the hour.
  assert.equal((await call('POST', `/admin/holder/move/reverse/${rid}/undo`, undefined, { note: 'x' })).status, 401);
  assert.equal((await op(`/admin/holder/move/reverse/${rid}/undo`, {})).status, 400);
  const asked = await op(`/admin/holder/move/reverse/${rid}/undo`, { to: storedHolderKey(N), note: 'ticket 5: reversed the wrong side, confirmed by phone' });
  assert.equal(asked.status, 200, JSON.stringify(asked.json));
  assert.match(asked.json.id, /^UNDO-/);
  assert.equal((await call('GET', '/api/records', N)).status, 410);
  assert.ok((await call('GET', '/alerts')).json.problems.includes('key-reversal-pending'));
  assert.equal((await op(`/admin/holder/move/undo/${asked.json.id}/confirm`, {})).status, 425);
  const done = await confirmUndo(asked.json.id);
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.equal(done.json.undone, true);
  assert.equal(done.json.records, 2);
  // The association's key works again and holds both records, sealed under its own vault key.
  const back = (await call('GET', '/api/records', N)).json;
  assert.deepEqual(back.map((r) => r.id).sort(), ['R5-A-0', 'R5-A-new']);
  for (const r of back) assert.equal(openForTest(r, nv).strainName, `Name ${r.id}`);
  // The old key is the association's change again: refused; the hold is gone; X gets nothing.
  assert.equal((await call('GET', '/api/records', K)).status, 410);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM holder_move_holds WHERE from_key = ?').get(storedHolderKey(K)).n, 0);
  assert.equal((await call('POST', '/api/holder/move', K, { to: X })).status, 409);
  // The delivery the buyer took stays taken, and is the association's again.
  assert.deepEqual({ ...db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.json.transferId) }, { from_holder: storedHolderKey(N), claimed_by: storedHolderKey(T) });
  assert.ok(!(await call('GET', '/alerts')).json.problems.includes('key-reversal-pending'));
  const actions = (await call('GET', '/admin/holder/move/log', undefined, undefined, asOperator)).json.entries.slice(0, 2).map((e) => e.action);
  assert.deepEqual(actions, ['unreverse', 'unreverse-requested']);
  // The undo can itself be reversed the usual way (it kept a snapshot).
  assert.equal((await ask({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
});

test('an undo is refused once the old key moved on, or once what the reversal took is gone', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R5-B');
  const N = key();
  await siteStages(K, kv, N, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: N })).status, 200);
  const X = key();
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(X) })).status, 200);
  const rid = reversalIdOf(K);
  // The wrong party finishes its move first.
  await siteStages(K, kv, X, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: X })).status, 200);
  const moved = await op(`/admin/holder/move/reverse/${rid}/undo`, { to: storedHolderKey(N), note: 'ticket 6' });
  assert.equal(moved.status, 409);
  assert.equal(moved.json.code, 'moved-on');

  const { holder: K2, vault: k2v } = await holderWith(1, 'R5-B2');
  const N2 = key();
  await siteStages(K2, k2v, N2, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K2, { to: N2 })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(K2), allowTo: storedHolderKey(key()) })).status, 200);
  createHolderMove(db).sweep(Date.now() + 31 * DAY);
  const old = await op(`/admin/holder/move/reverse/${reversalIdOf(K2)}/undo`, { to: storedHolderKey(N2), note: 'ticket 7' });
  assert.equal(old.status, 409);
  assert.equal(old.json.code, 'too-old');
  assert.equal((await op('/admin/holder/move/reverse/REV-NONE/undo', { to: storedHolderKey(key()), note: 'x' })).status, 404);
});

test('a hold can’t be pointed at a retired key, or at one of the two keys in the change', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R5-C');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  const point = (to) => op('/admin/holder/move/hold', { from: storedHolderKey(K), allowTo: storedHolderKey(to), note: 'ticket 8' });
  const toLeaver = await point(L);
  assert.equal(toLeaver.status, 409, 'L is retired');
  assert.equal(toLeaver.json.code, 'key-retired');
  assert.equal((await point(K)).status, 400);
  // Another retired key, from someone else's change.
  const { holder: O, vault: ov } = await holderWith(1, 'R5-C2');
  await siteStages(O, ov, key(), randomBytes(32));
  const o2 = key();
  await siteStages(O, ov, o2, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', O, { to: o2 })).status, 200);
  assert.equal((await point(O)).json.code, 'key-retired');
  // A fresh key is fine.
  assert.equal((await point(key())).status, 200);
});

test('a hold open for over 30 days shows on /alerts; releasing it clears that', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R5-D');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  assert.ok(!(await call('GET', '/alerts')).json.problems.includes('key-hold-old'));
  await later(31 * DAY, async () => {
    assert.ok((await call('GET', '/alerts')).json.problems.includes('key-hold-old'));
    // Every hold still open (this file's other tests leave some) released: the alert goes.
    const open = db.prepare('SELECT from_key FROM holder_move_holds WHERE until > ?').all(Date.now()).map((h) => h.from_key);
    assert.ok(open.includes(storedHolderKey(K)));
    for (const from of open) assert.equal((await op('/admin/holder/move/hold/release', { from, note: 'ticket 9' })).status, 200);
    assert.ok(!(await call('GET', '/alerts')).json.problems.includes('key-hold-old'));
  });
});

test('what a reversal can’t undo: an obligation the moved key accepted on the holder’s record stays', async () => {
  const { holder: K, vault: kv, records } = await holderWith(1, 'R5-E');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  // The leaver, with a second key of its own, proposes a royalty on the association's record and
  // accepts it as the moved key.
  const K3 = key();
  const obligation = hex64();
  const p = await call('POST', '/lineage/obligations', K3, { record: records[0].recordFingerprint, obligation });
  assert.equal(p.json.status, 'proposed');
  assert.equal((await call('POST', '/lineage/obligations/accept', L, { record: records[0].recordFingerprint, obligation, beneficiary: p.json.beneficiary })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  // It stays in force, in favour of the leaver's other key: only its beneficiary can release it.
  // docs/reverse-a-key-change.md "What reversing can't do" says so.
  const row = db.prepare('SELECT status, beneficiary_key FROM obligations_v2 WHERE record = ? AND obligation = ?').get(records[0].recordFingerprint, obligation);
  assert.deepEqual({ ...row }, { status: 'open', beneficiary_key: storedHolderKey(K3) });
  assert.notEqual((await call('DELETE', `/lineage/obligations/${records[0].recordFingerprint}`, K, { obligation })).status, 200);
});

test('under a hold, the leaver can’t stage or move anywhere without the named key itself', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R5-F');
  const L = key();
  await siteStages(K, kv, L, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', K, { to: L })).status, 200);
  const N = key();
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(N) })).status, 200);
  // The stored form, part of it, another key, the leaver's key: none is the named key itself.
  for (const to of [storedHolderKey(N), storedHolderKey(N).slice(3), key(), L]) {
    const s = await call('PUT', '/api/holder/move', K, { to, kind: 'records', rows: [] });
    const m = await call('POST', '/api/holder/move', K, { to });
    assert.equal(s.status, 423, `stage ${to.slice(0, 8)}`);
    assert.equal(m.status, 423, `move ${to.slice(0, 8)}`);
  }
  for (const [m, p] of [['DELETE', '/api/records'], ['PUT', '/api/records'], ['POST', '/transfers'], ['GET', '/api/records/export'], ['GET', '/api//records']]) {
    assert.equal((await call(m, p, K, m === 'GET' ? undefined : {})).status, 423, `${m} ${p}`);
  }
  assert.equal((await call('GET', '/api/licenses?x=1', K)).status, 200);
  assert.equal((await call('GET', '/api/records', L)).status, 410);
});
