// Changing keys, seventh review (4 Dec 2026): rows go back by each table's own key and by who
// owns each column (holder-move-restore.js OWNERSHIP), with what must happen written out by hand.
//   - a record survives an undo or a reversal even when its old rowid was reused meanwhile;
//   - a lab's arrival details written after the move, or during the hold, stay;
//   - reverse, undo, reverse again keeps an accepted royalty and a taken delivery right;
//   - a newer reversal between an undo's request and confirm refuses the confirm;
//   - a copy that can't go back is kept aside, never dropped, and /alerts says so;
//   - every column of every table a change of keys touches has an owner in OWNERSHIP;
//   - a payment provider's plan change during the hold survives;
//   - a leaver with a claim code can take a delivery with a second key during the hold: kept.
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

test('undo: a record the rightful holder made after the change survives a rowid reused during the hold', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R7-1');
  const N = key();
  const nv = await move(K, kv, N);
  // The rightful holder saves a new record after the change: the newest row in the table.
  const fresh = await makeRecord('R7-1-new');
  assert.equal((await call('PUT', '/api/records', N, [sealForTest(fresh, nv)])).json.count, 1);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  // During the hold, anyone else on the registry saves one record.
  const Z = key();
  assert.equal((await call('PUT', '/api/records', Z, [sealForTest(await makeRecord('R7-1-z'), vaultKeyFor(Z))])).json.count, 1);
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  assert.equal(u.json.notRestored, undefined, 'undo could not put a row back: ' + JSON.stringify(u.json));
  const ids = (await call('GET', '/api/records', N)).json.map((r) => r.id).sort();
  assert.deepEqual(ids, ['R7-1-0', 'R7-1-new']);
});

test('reversal: a record the leaver deleted comes back even if its rowid was reused', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'R7-2');
  const L = key();
  const lv = await move(K, kv, L);
  // The leaver deletes the newest record; someone else saves one.
  const d = await call('DELETE', '/api/records', L, { ids: [records[1].id] });
  assert.equal(d.status, 200, JSON.stringify(d.json));
  const Z = key();
  assert.equal((await call('PUT', '/api/records', Z, [sealForTest(await makeRecord('R7-2-z'), vaultKeyFor(Z))])).json.count, 1);
  const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  assert.equal(rev.json.notRestored, undefined, 'reversal could not put a row back: ' + JSON.stringify(rev.json));
  const ids = (await call('GET', '/api/records', K)).json.map((r) => r.id).sort();
  assert.deepEqual(ids, ['R7-2-0', 'R7-2-1']);
  void lv;
});

test('undo: a lab\'s arrival details written during the hold are kept', async () => {
  const { holder: K, vault: kv, records } = await holderWith(1, 'R7-3');
  const o = await offer(K, records[0]);
  const T = key();
  assert.equal((await call('POST', `/transfers/${o.transferId}/claim`, T, { claimCode: o.claimCode })).status, 200);
  const N = key();
  await move(K, kv, N);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  const a = await call('POST', `/transfers/${o.transferId}/custody`, T, { arrival: sealCustodyForTest({ condition: 'ok' }, o.offerKey, o.transferId, 'arrival') });
  assert.equal(a.status, 200, 'arrival during hold: ' + JSON.stringify(a.json));
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  const row = db.prepare('SELECT from_holder, arrival_custody_sealed FROM transfers WHERE id = ?').get(o.transferId);
  assert.equal(row.from_holder, storedHolderKey(N));
  assert.ok(row.arrival_custody_sealed, 'the lab\'s arrival details were wiped by the undo');
});

test('reversal: a lab\'s arrival details written after the move are kept', async () => {
  const { holder: K, vault: kv, records } = await holderWith(1, 'R7-4');
  const o = await offer(K, records[0]);
  const T = key();
  assert.equal((await call('POST', `/transfers/${o.transferId}/claim`, T, { claimCode: o.claimCode })).status, 200);
  await move(K, kv, key());
  const a = await call('POST', `/transfers/${o.transferId}/custody`, T, { arrival: sealCustodyForTest({ condition: 'ok' }, o.offerKey, o.transferId, 'arrival') });
  assert.equal(a.status, 200, JSON.stringify(a.json));
  const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  const row = db.prepare('SELECT from_holder, arrival_custody_sealed FROM transfers WHERE id = ?').get(o.transferId);
  assert.equal(row.from_holder, storedHolderKey(K));
  assert.ok(row.arrival_custody_sealed, 'the lab\'s arrival details were wiped by the reversal');
});

test('cycle: reverse, undo, reverse again keeps a royalty a third party accepted', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R7-5');
  const T = key();
  const theirs = await makeRecord('R7-5-theirs');
  assert.equal((await call('PUT', '/api/records', T, [sealForTest(theirs, vaultKeyFor(T))])).json.count, 1);
  const obligation = hex64();
  const p = await call('POST', '/lineage/obligations', K, { record: theirs.recordFingerprint, obligation });
  assert.equal(p.json.status, 'proposed');
  const N = key();
  await move(K, kv, N);
  assert.equal((await call('POST', '/lineage/obligations/accept', T, { record: theirs.recordFingerprint, obligation, beneficiary: p.json.beneficiary })).status, 200);
  const r1 = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
  assert.equal(r1.status, 200);
  assert.equal(r1.json.keptForOthers, 1);
  const u = await undo(reversalIdOf(K), N);
  assert.equal(u.status, 200, JSON.stringify(u.json));
  const r3 = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
  assert.equal(r3.status, 200, JSON.stringify(r3.json));
  const row = db.prepare('SELECT status, beneficiary_key FROM obligations_v2 WHERE record = ? AND obligation = ?').get(theirs.recordFingerprint, obligation);
  assert.deepEqual(row ? { ...row } : null, { status: 'open', beneficiary_key: storedHolderKey(K) }, 'accepted royalty lost on the second reversal');
});

test('cycle: reverse, undo, reverse again puts a delivery taken during the hold back with the sender', async () => {
  const { holder: K, vault: kv, records } = await holderWith(1, 'R7-6');
  const o = await offer(K, records[0]);
  const N = key();
  await move(K, kv, N);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  const T = key();
  assert.equal((await call('POST', `/transfers/${o.transferId}/claim`, T, { claimCode: o.claimCode })).status, 200);
  assert.equal((await undo(reversalIdOf(K), N)).status, 200);
  const r3 = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
  assert.equal(r3.status, 200, JSON.stringify(r3.json));
  const row = db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.transferId);
  assert.deepEqual({ ...row }, { from_holder: storedHolderKey(K), claimed_by: storedHolderKey(T) }, 'delivery left naming the retired key while its record is under K');
});

test('race: a newer reversal done between undo request and confirm refuses the confirm', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R7-7');
  const N = key();
  await move(K, kv, N);
  const A = key();
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(A) })).status, 200);
  const R1 = reversalIdOf(K);
  const a = await op(`/admin/holder/move/reverse/${R1}/undo`, { to: storedHolderKey(N), note: 't' });
  assert.equal(a.status, 200);
  await move(K, kv, A);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  const c = await confirmUndo(a.json.id);
  assert.equal(c.status, 409, JSON.stringify(c.json));
  assert.equal(c.json.code, 'newer-reversal');
});

test('a copy that can’t go back is kept aside, never dropped, and /alerts says so', async () => {
  const { holder: K, vault: kv, records } = await holderWith(2, 'R7-U');
  const L = key();
  await move(K, kv, L);
  assert.equal((await call('DELETE', '/api/records', L, { ids: [records[1].id] })).status, 200);
  // Something takes the deleted record's key meanwhile (written straight into the table: the
  // registry itself refuses a deleted id, so this stands for any way a key could be taken).
  db.prepare('DELETE FROM record_tombstones WHERE id = ?').run(records[1].id);
  const Z = key();
  db.prepare("INSERT INTO records (id, holder_key, body, updated_at, first_seen) VALUES (?, ?, '{}', 1, 1)").run(records[1].id, storedHolderKey(Z));
  const before = db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored').get().n;
  const rev = await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) });
  assert.equal(rev.status, 200, JSON.stringify(rev.json));
  assert.deepEqual(rev.json.notRestored, { records: 1 });
  const kept = db.prepare('SELECT tbl, row_json, reason FROM holder_move_unrestored ORDER BY seq DESC LIMIT 1').get();
  assert.equal(kept.tbl, 'records');
  assert.equal(JSON.parse(kept.row_json).id, records[1].id);
  assert.equal(JSON.parse(kept.row_json).holder_key, storedHolderKey(K));
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored').get().n, before + 1);
  assert.ok((await call('GET', '/alerts')).json.problems.includes('key-restore-failed'));
  // Never swept.
  require('../holder-move.js').createHolderMove(db).sweep(Date.now() + 400 * DAY);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored').get().n, before + 1);
});

test('every column of every table a change of keys touches has one owner in OWNERSHIP', () => {
  const tables = [...new Set(MOVE_COLUMNS.map(([t]) => t))];
  assert.deepEqual(Object.keys(OWNERSHIP).sort(), tables.sort());
  for (const t of tables) {
    const o = OWNERSHIP[t];
    // The holder columns are the ones a move rewrites.
    assert.deepEqual(Object.keys(o.holderCols).sort(), MOVE_COLUMNS.filter(([x]) => x === t).map(([, c]) => c).sort(), t);
    const cols = db.prepare(`SELECT name FROM pragma_table_info('${t}')`).all().map((c) => c.name);
    for (const c of cols) {
      const listed = (o.holderCols[c] ? 1 : 0) + (o.columns[c] ? 1 : 0);
      assert.equal(listed, 1, `${t}.${c} must have exactly one owner`);
    }
    for (const c of Object.keys(o.columns)) assert.ok(cols.includes(c), `${t}.${c} is listed but not in the table`);
    if (o.kind !== 'follow') for (const k of o.key) assert.equal(o.columns[k], 'key', `${t}.${k}`);
    // A party label used for columns is one some holder column carries (or the other party).
    const labels = new Set(Object.values(o.holderCols));
    for (const [c, owner] of Object.entries(o.columns)) {
      assert.ok(['key', 'system', 'paddle', 'record-holder'].includes(owner) || labels.has(owner), `${t}.${c}: ${owner}`);
    }
  }
});

test('a payment provider’s plan change during the hold survives the reversal and the undo', async () => {
  const { holder: K, vault: kv } = await holderWith(1, 'R7-P');
  const sub = `sub_${randomBytes(6).toString('hex')}`;
  const plan = db.prepare(`INSERT INTO billing_plans (subscription_id, holder_key, plan, status, occurred_at, updated_at)
    VALUES (?, ?, 'grower', 'active', 1, 1)`);
  plan.run(sub, storedHolderKey(K));
  const N = key();
  await move(K, kv, N);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  // The provider changes the plan during the hold (as its webhook writes it).
  db.prepare("UPDATE billing_plans SET plan = 'lab', status = 'past_due', occurred_at = 2, updated_at = 2 WHERE subscription_id = ?").run(sub);
  assert.equal((await undo(reversalIdOf(K), N)).status, 200);
  assert.deepEqual({ ...db.prepare('SELECT holder_key, plan, status FROM billing_plans WHERE subscription_id = ?').get(sub) }, { holder_key: storedHolderKey(N), plan: 'lab', status: 'past_due' });
  db.prepare("UPDATE billing_plans SET plan = 'breeder', updated_at = 3 WHERE subscription_id = ?").run(sub);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  assert.deepEqual({ ...db.prepare('SELECT holder_key, plan, status FROM billing_plans WHERE subscription_id = ?').get(sub) }, { holder_key: storedHolderKey(K), plan: 'breeder', status: 'past_due' });
});

test('a leaver with a claim code can take a delivery with a second key during the hold: it is kept, as someone else’s', async () => {
  const { holder: K, vault: kv, records } = await holderWith(1, 'R7-C');
  const o = await offer(K, records[0]);
  const L = key();
  await move(K, kv, L);
  assert.equal((await reverse({ from: storedHolderKey(K), allowTo: storedHolderKey(key()) })).status, 200);
  // The leaver kept the claim code; with a second key it takes the delivery during the hold.
  const L2 = key();
  assert.equal((await call('POST', `/transfers/${o.transferId}/claim`, L2, { claimCode: o.claimCode })).status, 200);
  assert.deepEqual({ ...db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.transferId) }, { from_holder: storedHolderKey(K), claimed_by: storedHolderKey(L2) });
  // docs/reverse-a-key-change.md says so: VeilCore can't tell that key from any buyer's.
  assert.equal((await call('POST', `/transfers/${o.transferId}/claim`, key(), { claimCode: o.claimCode })).status, 400);
});
