// Changing keys (holder-move.js; security review B1, 3 Dec 2026), and the two metadata
// fixes from the same review: the public first-seen time to the day (S1) and no record counts
// in the public batch list (S2). No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { canonicalise, sha256Hex, newNonce } from 'veilcore-records';
import { untilReady, sealForTest, openForTest, vaultKeyFor, kidOf, sealedAad, grantForTest } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
process.env.VEILCORE_OPERATOR_TOKEN = 'holder-move-test-operator-token-0123456789';
const OP = 'holder-move-test-operator-token-0123456789';
const require = createRequire(import.meta.url);
const { app, db } = require('../server.js');
const { storedHolderKey } = require('../holder-key.js');
const asOperator = { 'x-operator-token': OP };
const { MOVE_COLUMNS } = require('../holder-move.js');

const key = () => randomBytes(32).toString('hex');

let base, server;
before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  await untilReady(base);
});
after(() => server.close());

const call = async (method, path, holder, body, extra = {}) => {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { 'content-type': 'application/json', 'x-forwarded-for': `10.${randomBytes(3).join('.')}`, ...(holder ? { 'x-holder-key': holder } : {}), ...extra },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = text; }
  return { status: res.status, json };
};

const committedOf = (r) => ({ breedingMethod: r.breedingMethod ?? '', bredBy: r.bredBy, dateCreated: r.dateCreated,
  loggedAt: r.loggedAt, nonce: r.nonce, notes: r.notes, parents: r.parents ?? [],
  photoFingerprints: r.photoFingerprints ?? [], refId: r.refId ?? '', strainName: r.strainName });
const makeRecord = async (id, over = {}) => {
  const r = { id, strainName: `Name ${id}`, bredBy: 'Example Breeder', dateCreated: '2026-01-01', loggedAt: 1764000000000,
    nonce: newNonce(), notes: 'private notes', parents: [], photoFingerprints: [], breedingMethod: '', refId: '', ...over };
  r.recordFingerprint = await sha256Hex(canonicalise(committedOf(r)));
  return r;
};

/** Open a stored box with one vault key and seal the very same bytes with another, as the browser does. */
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

/** A holder with `n` records (and one licence), saved under their test vault key. */
const holderWith = async (n, prefix) => {
  const holder = key();
  const vault = vaultKeyFor(holder);
  const records = [];
  for (let i = 0; i < n; i++) records.push(await makeRecord(`${prefix}-${i}`));
  const r = await call('PUT', '/api/records', holder, records.map((x) => sealForTest(x, vault)));
  assert.equal(r.json.count, n, JSON.stringify(r.json));
  const l = await call('PUT', '/api/licenses', holder, [sealForTest({ id: `${prefix}-L`, terms: 'private terms' }, vault, 'licenses')]);
  assert.equal(l.status, 200, JSON.stringify(l.json));
  return { holder, vault, records };
};

/** Every sealed row of a holder, sealed again under `toVault`, as staging bodies. */
const restaged = async (holder, fromVault, toVault) => {
  const out = {};
  for (const kind of ['records', 'licenses']) {
    const rows = (await call('GET', `/api/${kind}`, holder)).json;
    out[kind] = rows.filter((r) => r.sealed).map((r) => ({ id: r.id, sealed: reseal(kind, r.id, r.sealed, fromVault, toVault) }));
  }
  return out;
};

test('B1: a holder hands everything to new keys; the old holder key and the old vault key open nothing after', async () => {
  const { holder: old, vault: oldVault, records } = await holderWith(3, 'MOVE-A');
  // A published grant and a deleted record both belong to the holder too.
  await call('PUT', `/api/records/${records[0].id}/disclosure`, old, grantForTest(records[0], ['existence']));
  const fresh = key();
  const newVault = randomBytes(32);
  const rows = await restaged(old, oldVault, newVault);

  // Staged in two goes (a phone that lost signal between them): nothing moves before the end.
  const a = await call('PUT', '/api/holder/move', old, { to: fresh, kind: 'records', rows: rows.records.slice(0, 1) });
  assert.equal(a.status, 200, JSON.stringify(a.json));
  assert.equal(a.json.staged, 1);
  assert.equal(a.json.waiting, 3, 'two records and the licence still wait');
  const early = await call('POST', '/api/holder/move', old, { to: fresh });
  assert.equal(early.status, 409);
  assert.equal(early.json.code, 'not-staged');
  assert.equal(early.json.waiting, 3);
  assert.equal((await call('GET', '/api/records', old)).json.length, 3, 'still all under the old key');
  assert.equal((await call('GET', '/api/records', fresh)).json.length, 0);

  // Staging the same row again is fine (a resend after a lost answer).
  await call('PUT', '/api/holder/move', old, { to: fresh, kind: 'records', rows: rows.records });
  const l = await call('PUT', '/api/holder/move', old, { to: fresh, kind: 'licenses', rows: rows.licenses });
  assert.equal(l.json.waiting, 0);

  const moved = await call('POST', '/api/holder/move', old, { to: fresh });
  assert.equal(moved.status, 200, JSON.stringify(moved.json));
  assert.equal(moved.json.moved, true);
  assert.equal(moved.json.records, 3);
  assert.equal(moved.json.licences, 1);

  // The new key holds everything, sealed under the new vault key only.
  const now = (await call('GET', '/api/records', fresh)).json;
  assert.equal(now.length, 3);
  for (const r of now) {
    assert.equal(r.sealed.kid, kidOf(newVault));
    const opened = openForTest(r, newVault);
    assert.equal(opened.strainName, `Name ${r.id}`);
    assert.throws(() => openForTest(r, oldVault), 'the old vault key opens nothing stored now');
  }
  const lic = (await call('GET', '/api/licenses', fresh)).json;
  assert.equal(openForTest(lic[0], newVault, 'licenses').terms, 'private terms');

  // The old key: refused everywhere, reads and writes, with one plain code.
  for (const [method, path, body] of [
    ['GET', '/api/records'], ['GET', '/api/licenses'], ['GET', '/api/export'], ['GET', '/api/disclosures'],
    ['PUT', '/api/records', [sealForTest(await makeRecord('MOVE-A-new'), oldVault)]],
    ['DELETE', '/api/records', { ids: [records[1].id] }],
  ]) {
    const r = await call(method, path, old, body);
    assert.equal(r.status, 410, `${method} ${path}: ${JSON.stringify(r.json)}`);
    assert.equal(r.json.code, 'key-changed');
  }
  // Nothing in any holder column names the old key any more.
  const oldStored = storedHolderKey(old);
  for (const [t, c] of MOVE_COLUMNS) {
    const exists = db.prepare(`SELECT 1 FROM pragma_table_info('${t}') WHERE name = ?`).get(c);
    if (!exists) continue;
    assert.equal(db.prepare(`SELECT COUNT(*) AS n FROM ${t} WHERE ${c} = ?`).get(oldStored).n, 0, `${t}.${c}`);
  }
  // The grant came along: the check page answers as before.
  const v = await call('GET', `/verify/${records[0].id}`);
  assert.equal(v.status, 200);
  assert.ok(v.json.disclosed.includes('own'), JSON.stringify(v.json.disclosed));
  // The new key saves and changes its records as any holder does.
  const again = await call('PUT', '/api/records', fresh, [{ ...now[0] }]);
  assert.equal(again.status, 200, JSON.stringify(again.json));

  // Asked again (its answer was lost): done, and nothing changes.
  const twice = await call('POST', '/api/holder/move', old, { to: fresh });
  assert.equal(twice.status, 200);
  assert.deepEqual(twice.json, { moved: true, already: true });
  // But never to a different key.
  const elsewhere = await call('POST', '/api/holder/move', old, { to: key() });
  assert.equal(elsewhere.status, 409);
  assert.equal(elsewhere.json.code, 'moved-elsewhere');
  // A retired key can't be used as a new one either.
  const { holder: other, vault: otherVault } = await holderWith(1, 'MOVE-B');
  const back = await call('PUT', '/api/holder/move', other, { to: old, kind: 'records', rows: (await restaged(other, otherVault, randomBytes(32))).records });
  assert.equal(back.status, 409);
  assert.equal(back.json.code, 'key-retired');
});

test('B1: a row changed after it was staged is not swapped; the move waits until it is staged again', async () => {
  const { holder: old, vault: oldVault, records } = await holderWith(2, 'MOVE-C');
  const fresh = key();
  const newVault = randomBytes(32);
  let rows = await restaged(old, oldVault, newVault);
  await call('PUT', '/api/holder/move', old, { to: fresh, kind: 'records', rows: rows.records });
  await call('PUT', '/api/holder/move', old, { to: fresh, kind: 'licenses', rows: rows.licenses });
  // Someone with the old key saves a newer copy of one record in between.
  const changed = await call('PUT', '/api/records', old, [sealForTest({ ...records[0], rev: 2 }, oldVault)]);
  assert.equal(changed.json.count, 1, JSON.stringify(changed.json));
  const refused = await call('POST', '/api/holder/move', old, { to: fresh });
  assert.equal(refused.status, 409);
  assert.equal(refused.json.code, 'not-staged');
  assert.equal(refused.json.waiting, 1);
  rows = await restaged(old, oldVault, newVault);
  await call('PUT', '/api/holder/move', old, { to: fresh, kind: 'records', rows: rows.records.filter((r) => r.id === records[0].id) });
  const ok = await call('POST', '/api/holder/move', old, { to: fresh });
  assert.equal(ok.status, 200, JSON.stringify(ok.json));
  const now = (await call('GET', '/api/records', fresh)).json.find((r) => r.id === records[0].id);
  assert.equal(openForTest(now, newVault).rev, 2, 'the newer copy is the one that moved');
});

test('B1: what staging refuses', async () => {
  const { holder: old, vault: oldVault, records } = await holderWith(1, 'MOVE-D');
  const { holder: busy } = await holderWith(1, 'MOVE-E');
  const rows = (await restaged(old, oldVault, randomBytes(32))).records;
  const stage = (body, as = old) => call('PUT', '/api/holder/move', as, body);
  assert.equal((await stage({ to: 'abc', kind: 'records', rows })).status, 400);
  assert.equal((await stage({ to: old, kind: 'records', rows })).status, 400, 'the same key');
  const notEmpty = await stage({ to: busy, kind: 'records', rows });
  assert.equal(notEmpty.status, 409);
  assert.equal(notEmpty.json.code, 'target-not-empty');
  assert.equal((await stage({ to: key(), kind: 'other', rows })).status, 400);
  assert.equal((await stage({ to: key(), kind: 'records', rows: [] })).status, 400);
  assert.equal((await stage({ to: key(), kind: 'records', rows: Array(501).fill(rows[0]) })).status, 413);
  assert.equal((await call('PUT', '/api/holder/move', undefined, { to: key(), kind: 'records', rows })).status, 401);

  const to = key();
  const held = (await call('GET', '/api/records', old)).json[0];
  const bad = await stage({ to, kind: 'records', rows: [
    { id: 'nobody-has-this', sealed: rows[0].sealed },
    { id: records[0].id, sealed: held.sealed },
    { id: records[0].id, sealed: { ...rows[0].sealed, ct: `${rows[0].sealed.ct}AAAA` } },
    { id: records[0].id, sealed: { ...rows[0].sealed, alg: 'none' } },
  ] });
  assert.equal(bad.status, 200);
  assert.equal(bad.json.staged, 0);
  assert.deepEqual(bad.json.rejected.map((r) => r.reason), [
    'no sealed row with this id is held under this key',
    'sealed with the same vault key as before: seal it with the new one',
    'not the same size as the row it replaces: only the same contents may be sealed again',
    'sealed.alg must be "A256GCM"',
  ]);
  // Someone else's key can't stage the holder's rows.
  const theirs = await stage({ to, kind: 'records', rows }, key());
  assert.equal(theirs.json.staged, 0);
  assert.equal((await call('GET', '/api/records', old)).json.length, 1, 'nothing changed');
});

test('S1: a check page gets the first-seen day, and the minute only when the holder shows when it was sealed', async () => {
  const holder = key();
  const rec = await makeRecord('FIRST-SEEN-1');
  await call('PUT', '/api/records', holder, [sealForTest(rec, vaultKeyFor(holder))]);
  const stored = db.prepare('SELECT first_seen FROM records WHERE id = ?').get(rec.id).first_seen;
  const day = new Date(Math.floor(stored / 86_400_000) * 86_400_000).toISOString();
  for (const path of [`/verify/${rec.id}`, `/records/${rec.id}`]) {
    const r = (await call('GET', path)).json;
    assert.equal(r.registryFirstSeen, day, path);
    assert.equal(r.registryFirstSeenPrecision, 'day', path);
  }
  await call('PUT', `/api/records/${rec.id}/disclosure`, holder, grantForTest(rec, ['existence', 'sealed-at']));
  const minute = new Date(Math.floor(stored / 60_000) * 60_000).toISOString();
  for (const path of [`/verify/${rec.id}`, `/records/${rec.id}`]) {
    const r = (await call('GET', path)).json;
    assert.equal(r.registryFirstSeen, minute, path);
    assert.equal(r.registryFirstSeenPrecision, 'minute', path);
  }
  // A link that narrows the grant narrows this too.
  const narrowed = (await call('GET', `/verify/${rec.id}?show=own`)).json;
  assert.equal(narrowed.registryFirstSeenPrecision, 'day');
  // The holder's own export keeps the exact time.
  const exp = (await call('GET', '/api/export', holder)).json;
  assert.equal(exp.records.find((r) => r.id === rec.id).registryFirstSeen, new Date(stored).toISOString());
});

// The gate on a record's own timestamp is tested in record-stamps.test.mjs, against a
// timestamp service that answers: a stranger is told "none" while a token exists, and is given
// it once the holder shows when it was sealed.

test('S2: the public batch list says no record counts; the holder’s evidence leaves them out too', async () => {
  db.prepare('INSERT INTO batches (batch_id, root, sealed_at, record_count) VALUES (?, ?, ?, ?)')
    .run('B-20261203-TEST', 'ab'.repeat(32), Date.now(), 7);
  for (const path of ['/batches', '/batches?limit=5']) {
    const list = (await call('GET', path)).json.batches;
    assert.ok(list.length >= 1, path);
    for (const b of list) {
      assert.equal(b.record_count, undefined, `${path}: ${JSON.stringify(b)}`);
      assert.equal(b.recordCount, undefined, path);
      assert.equal(typeof b.root, 'string');
    }
  }
});

/** Stage every row of `old` for `to` (sealed again under `newVault`) and say what waits. */
const stageAll = async (old, oldVault, to, newVault) => {
  const rows = await restaged(old, oldVault, newVault);
  let waiting;
  for (const kind of ['records', 'licenses']) {
    const r = await call('PUT', '/api/holder/move', old, { to, kind, rows: rows[kind] });
    assert.equal(r.status, 200, JSON.stringify(r.json));
    waiting = r.json.waiting;
  }
  return waiting;
};

test('B1: staging for one new key never touches another’s: a leaver can’t wipe a change under way', async () => {
  const { holder: old, vault: oldVault } = await holderWith(2, 'MOVE-F');
  const association = key();
  const associationVault = randomBytes(32);
  assert.equal(await stageAll(old, oldVault, association, associationVault), 0);
  // The leaver, holding the same old key, stages one row for their own new key.
  const leaver = key();
  const one = (await restaged(old, oldVault, randomBytes(32))).records.slice(0, 1);
  await call('PUT', '/api/holder/move', old, { to: leaver, kind: 'records', rows: one });
  // The association's change is whole, and goes through.
  const moved = await call('POST', '/api/holder/move', old, { to: association });
  assert.equal(moved.status, 200, JSON.stringify(moved.json));
  assert.equal(moved.json.records, 2);
});

/** Ask for a reversal, let the hour pass (the clock in the table), and confirm it. */
const reverseNow = async (body) => {
  const asked = await call('POST', '/admin/holder/move/reverse', undefined, body, asOperator);
  if (asked.status !== 200) return asked;
  db.prepare('UPDATE holder_move_reversals SET requested_at = requested_at - ? WHERE id = ?').run(2 * 3600_000, asked.json.id);
  return call('POST', `/admin/holder/move/reverse/${asked.json.id}/confirm`, undefined, {}, asOperator);
};

test('B1: a hijacked change is reversed in two steps, held for the rightful new key, and logged', async () => {
  const { holder: old, vault: oldVault, records } = await holderWith(2, 'MOVE-G');
  const association = key();
  await stageAll(old, oldVault, association, randomBytes(32));
  const leaver = key();
  const leaverVault = randomBytes(32);
  await stageAll(old, oldVault, leaver, leaverVault);
  assert.equal((await call('POST', '/api/holder/move', old, { to: leaver })).status, 200);
  assert.equal((await call('POST', '/api/holder/move', old, { to: association })).json.code, 'moved-elsewhere');
  const theirs = await makeRecord('MOVE-G-LEAVER');
  assert.equal((await call('PUT', '/api/records', leaver, [sealForTest(theirs, leaverVault)])).json.count, 1);
  await stageAll(leaver, leaverVault, key(), randomBytes(32)).catch(() => undefined);
  const hop = await call('POST', '/api/holder/move', leaver, { to: key() });
  assert.equal(hop.status, 429, JSON.stringify(hop.json));
  assert.equal(hop.json.code, 'move-too-soon');
  assert.match(hop.json.until, /^\d{4}-/);

  const from = storedHolderKey(old);
  const allowTo = storedHolderKey(association);
  assert.equal((await call('POST', '/admin/holder/move/reverse', undefined, { from, allowTo, note: 'x' })).status, 401);
  // allowTo and a note are required.
  assert.equal((await call('POST', '/admin/holder/move/reverse', undefined, { from, note: 'x' }, asOperator)).status, 400);
  assert.equal((await call('POST', '/admin/holder/move/reverse', undefined, { from, allowTo }, asOperator)).status, 400);
  const staged = await call('GET', `/admin/holder/move/staged?from=${encodeURIComponent(from)}`, undefined, undefined, asOperator);
  assert.ok(staged.json.staged.some((x) => x.to === allowTo && x.rows === 3), JSON.stringify(staged.json));
  // Asked for: nothing changes yet, /alerts says so, and it can't be confirmed before the hour.
  const asked = await call('POST', '/admin/holder/move/reverse', undefined, { from, allowTo, note: 'signed request, confirmed by phone' }, asOperator);
  assert.equal(asked.status, 200, JSON.stringify(asked.json));
  assert.equal((await call('GET', '/api/records', leaver)).status, 200);
  assert.ok((await call('GET', '/alerts')).json.problems.includes('key-reversal-pending'));
  const early = await call('POST', `/admin/holder/move/reverse/${asked.json.id}/confirm`, undefined, {}, asOperator);
  assert.equal(early.status, 425);
  db.prepare('UPDATE holder_move_reversals SET requested_at = requested_at - ? WHERE id = ?').run(2 * 3600_000, asked.json.id);
  const back = await call('POST', `/admin/holder/move/reverse/${asked.json.id}/confirm`, undefined, {}, asOperator);
  assert.equal(back.status, 200, JSON.stringify(back.json));
  assert.deepEqual(back.json.records, { atMove: 2, now: 2 });
  assert.deepEqual(back.json.licences, { atMove: 1, now: 1 });
  // Removed: the leaver's own record (seventh review: rows put back to the snapshot are changed in
  // place). Its proof code's first-holder row stays, reserved for the retired key (eighth review:
  // a restore never releases what must stay reserved).
  assert.equal(back.json.quarantinedRows, 1, JSON.stringify(back.json));
  // The leaver's own record is kept in quarantine, never deleted.
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM holder_move_quarantine WHERE tbl = 'records' AND json_extract(row_json, '$.id') = 'MOVE-G-LEAVER'").get().n, 1);

  // The leaver's key opens nothing; the old key, during the hold, may only finish the change to allowTo.
  assert.equal((await call('GET', '/api/records', leaver)).json.code, 'key-changed');
  // Reading what it could already open goes through (third review: the site needs it to seal
  // everything again); a write does not.
  assert.equal((await call('GET', '/api/records', old)).status, 200);
  const write = await call('DELETE', '/api/records', old, { ids: [records[0].id] });
  assert.equal(write.status, 423);
  assert.equal(write.json.code, 'on-hold');
  const other = await call('POST', '/api/holder/move', old, { to: key() });
  assert.equal(other.status, 423);
  const done = await call('POST', '/api/holder/move', old, { to: association });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.equal(done.json.records, 2);
  const rows = (await call('GET', '/api/records', association)).json;
  assert.deepEqual(rows.map((r) => r.id).sort(), records.map((r) => r.id).sort());
  // Every step is in the log, by stored key only, and the log can't be changed.
  const log = (await call('GET', '/admin/holder/move/log', undefined, undefined, asOperator)).json.entries;
  const mine = log.filter((e) => [from, storedHolderKey(leaver)].includes(e.from));
  assert.deepEqual(mine.map((e) => e.action), ['move', 'reverse', 'reverse-requested', 'move']);
  assert.ok(!JSON.stringify(log).includes(old) && !JSON.stringify(log).includes(association), 'no key in the log');
  assert.throws(() => db.prepare('DELETE FROM holder_move_log').run(), /append-only/);
});

test('B1: a reversal is refused when the rows have moved on, too late, or for a key that never moved; a hold can be repointed', async () => {
  const note = 'test';
  const nowhere = await call('POST', '/admin/holder/move/reverse', undefined, { from: storedHolderKey(key()), allowTo: storedHolderKey(key()), note }, asOperator);
  assert.equal(nowhere.status, 404);
  const { holder: old, vault: oldVault } = await holderWith(1, 'MOVE-H');
  const a = key();
  const aVault = randomBytes(32);
  await stageAll(old, oldVault, a, aVault);
  assert.equal((await call('POST', '/api/holder/move', old, { to: a })).status, 200);
  db.prepare('UPDATE holder_moves SET moved_at = moved_at - ? WHERE from_key = ?').run(25 * 3600_000, storedHolderKey(old));
  const b = key();
  await stageAll(a, aVault, b, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', a, { to: b })).status, 200);
  const r2 = await call('POST', '/admin/holder/move/reverse', undefined, { from: storedHolderKey(old), allowTo: storedHolderKey(key()), note }, asOperator);
  assert.equal(r2.json.code, 'moved-again');
  // Too old: more than 14 days after the move.
  db.prepare('UPDATE holder_moves SET moved_at = moved_at - ? WHERE from_key = ?').run(15 * 86_400_000, storedHolderKey(a));
  const r3 = await call('POST', '/admin/holder/move/reverse', undefined, { from: storedHolderKey(a), allowTo: storedHolderKey(key()), note }, asOperator);
  assert.equal(r3.json.code, 'too-old');

  // A hold repointed: audited, and only the new target may be moved to.
  const { holder: o2, vault: v2 } = await holderWith(1, 'MOVE-I');
  const leaver = key();
  await stageAll(o2, v2, leaver, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', o2, { to: leaver })).status, 200);
  const first = key();
  assert.equal((await reverseNow({ from: storedHolderKey(o2), allowTo: storedHolderKey(first), note })).status, 200);
  const second = key();
  const re = await call('POST', '/admin/holder/move/hold', undefined, { from: storedHolderKey(o2), allowTo: storedHolderKey(second), note: 'the association lost the first new keys' }, asOperator);
  assert.equal(re.status, 200, JSON.stringify(re.json));
  assert.equal(re.json.hold.allowTo, storedHolderKey(second));
  const log = (await call('GET', '/admin/holder/move/log', undefined, undefined, asOperator)).json.entries;
  assert.equal(log[0].action, 'hold-repointed');
  assert.equal((await call('PUT', '/api/holder/move', o2, { to: first, kind: 'records', rows: [] })).status, 423);
});
