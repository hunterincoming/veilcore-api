// Attacks on changing keys and on reversing a change (holder-move.js), from the second review of
// this change (4 Dec 2026). Each is the attack as the reviewer wrote it, with what must happen now.
// No network.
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

/** A reversal asked for, the hour let pass (in the table), and confirmed. */
const reverse = async (b) => {
  const asked = await call('POST', '/admin/holder/move/reverse', undefined, { note: 'test: signed request confirmed by phone', ...b }, asOperator);
  if (asked.status !== 200) return asked;
  db.prepare('UPDATE holder_move_reversals SET requested_at = requested_at - ? WHERE id = ?').run(2 * 3600_000, asked.json.id);
  return call('POST', `/admin/holder/move/reverse/${asked.json.id}/confirm`, undefined, {}, asOperator);
};
const openable = (rows, vault) => rows.filter((x) => { try { openForTest(x, vault); return true; } catch { return false; } }).length;

test('ATTACK 1: the leaver hijacks, then deletes a record and the licence; the reversal puts them back', async () => {
  const { holder: old, vault: oldVault, records } = await holderWith(3, 'ATK1');
  const assoc = key(); await stageAll(old, oldVault, assoc, randomBytes(32));
  const leaver = key(); const lv = randomBytes(32);
  await stageAll(old, oldVault, leaver, lv);
  assert.equal((await call('POST', '/api/holder/move', old, { to: leaver })).status, 200);
  assert.equal((await call('DELETE', '/api/records', leaver, { ids: [records[0].id] })).status, 200);
  assert.equal((await call('DELETE', '/api/licenses', leaver, { ids: ['ATK1-L'] })).status, 200);
  const back = await reverse({ from: storedHolderKey(old), allowTo: storedHolderKey(assoc) });
  assert.equal(back.status, 200, JSON.stringify(back.json));
  assert.deepEqual(back.json.records, { atMove: 3, now: 3 });
  assert.deepEqual(back.json.licences, { atMove: 1, now: 1 });
  assert.equal(back.json.notRestored, undefined);
  // The deleted id is no longer a tombstone, and the association's change goes through whole.
  assert.equal((await call('GET', `/verify/${records[0].id}`)).status, 200);
  const done = await call('POST', '/api/holder/move', old, { to: assoc });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.equal(done.json.records, 3);
  assert.equal(done.json.licences, 1);
});

test('ATTACK 2: the leaver changes a record and drops its grant; the reversal puts back the record as it was, date and grant included', async () => {
  const { holder: old, vault: oldVault, records } = await holderWith(2, 'ATK2');
  await call('PUT', `/api/records/${records[0].id}/disclosure`, old, grantForTest(records[0], ['existence']));
  const before = db.prepare("SELECT json_extract(body,'$.recordFingerprint') f, first_seen FROM records WHERE id=?").get(records[0].id);
  const leaver = key(); const lv = randomBytes(32);
  await stageAll(old, oldVault, leaver, lv);
  assert.equal((await call('POST', '/api/holder/move', old, { to: leaver })).status, 200);
  const changed = await makeRecord(records[0].id, { strainName: 'HIJACKED', nonce: records[0].nonce });
  assert.equal((await call('PUT', '/api/records', leaver, [sealForTest({ ...changed, rev: 5 }, lv)])).status, 200);
  await call('DELETE', `/api/records/${records[0].id}/disclosure`, leaver);
  // No reversal without the rightful holder's new key named.
  assert.equal((await call('POST', '/admin/holder/move/reverse', undefined, { from: storedHolderKey(old), note: 'x' }, asOperator)).status, 400);
  const assoc = key();
  const back = await reverse({ from: storedHolderKey(old), allowTo: storedHolderKey(assoc) });
  assert.equal(back.status, 200, JSON.stringify(back.json));
  const row = db.prepare('SELECT body, first_seen FROM records WHERE id = ?').get(records[0].id);
  const body = JSON.parse(row.body);
  assert.equal(openForTest(body, oldVault).strainName, `Name ${records[0].id}`);
  assert.equal(body.recordFingerprint, before.f);
  assert.equal(row.first_seen, before.first_seen);
  const v = await call('GET', `/verify/${records[0].id}`);
  assert.ok(v.json.disclosed.includes('own'), JSON.stringify(v.json.disclosed));
});

test('ATTACK 3: during the hold after a reversal, the old key (the leaver has it too) can read what it could already open, but not delete', async () => {
  const { holder: old, vault: oldVault, records } = await holderWith(3, 'ATK3');
  const assoc = key(); await stageAll(old, oldVault, assoc, randomBytes(32));
  const leaver = key();
  await stageAll(old, oldVault, leaver, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', old, { to: leaver })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(old), allowTo: storedHolderKey(assoc) })).status, 200);
  // Reads go through (third review): the association's site needs them to seal everything again,
  // and they show the leaver nothing new: the same rows, sealed with the vault key they have.
  const r = await call('GET', '/api/records', old);
  assert.equal(r.status, 200);
  assert.equal(r.json.length, 3);
  assert.ok(r.json.every((x) => openForTest(x, oldVault)));
  const d = await call('DELETE', '/api/records', old, { ids: records.map((x) => x.id) });
  assert.equal(d.status, 423);
  assert.equal(d.json.code, 'on-hold');
  const other = await call('PUT', '/api/holder/move', old, { to: key(), kind: 'records', rows: [] });
  assert.equal(other.status, 423);
  const done = await call('POST', '/api/holder/move', old, { to: assoc });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.equal(done.json.records, 3);
});

test('ATTACK 4: a leaked operator token against a rightful move: allowTo required, an hour’s wait shown on /alerts, nothing deleted', async () => {
  const { holder: old, vault: oldVault } = await holderWith(2, 'ATK4');
  const assoc = key(); const av = randomBytes(32);
  await stageAll(old, oldVault, assoc, av);
  assert.equal((await call('POST', '/api/holder/move', old, { to: assoc })).status, 200);
  const newRec = await makeRecord('ATK4-NEW');
  await call('PUT', '/api/records', assoc, [sealForTest(newRec, av)]);
  assert.equal((await call('POST', '/admin/holder/move/reverse', undefined, { from: storedHolderKey(old), dropExtra: true, note: 'x' }, asOperator)).status, 400);
  const attacker = key();
  const asked = await call('POST', '/admin/holder/move/reverse', undefined, { from: storedHolderKey(old), allowTo: storedHolderKey(attacker), note: 'x' }, asOperator);
  assert.equal(asked.status, 200);
  // Nothing changes for an hour, and the monitor says a reversal waits.
  assert.equal((await call('POST', `/admin/holder/move/reverse/${asked.json.id}/confirm`, undefined, {}, asOperator)).status, 425);
  assert.equal((await call('GET', '/api/records', assoc)).status, 200);
  assert.ok((await call('GET', '/alerts')).json.problems.includes('key-reversal-pending'));
  // Noticed: cancelled.
  assert.equal((await call('POST', `/admin/holder/move/reverse/${asked.json.id}/cancel`, undefined, {}, asOperator)).status, 200);
  assert.ok(!(await call('GET', '/alerts')).json.problems.includes('key-reversal-pending'));
  // Not noticed: carried out. The association's new record is quarantined, not deleted, and the
  // old key (the attacker's) can't change anything during the hold.
  const done = await reverse({ from: storedHolderKey(old), allowTo: storedHolderKey(attacker) });
  assert.equal(done.status, 200, JSON.stringify(done.json));
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM holder_move_quarantine WHERE json_extract(row_json, '$.id') = 'ATK4-NEW'").get().n, 1);
  assert.equal((await call('DELETE', '/api/records', old, { ids: ['ATK4-NEW'] })).status, 423);
  // The log has every step and can't be edited.
  const actions = db.prepare('SELECT action FROM holder_move_log WHERE from_key = ? OR to_key = ? ORDER BY seq').all(storedHolderKey(assoc), storedHolderKey(assoc)).map((r) => r.action);
  assert.deepEqual(actions, ['move', 'reverse-requested', 'reverse-cancelled', 'reverse-requested', 'reverse']);
  assert.throws(() => db.prepare('UPDATE holder_move_log SET note = NULL').run(), /append-only/);
});

test('ATTACK 5: a failed move then a retry to another new key goes through; a second move within a day is refused, with the time', async () => {
  const { holder: old, vault: oldVault } = await holderWith(1, 'ATK5');
  const a = key(); const av = randomBytes(32);
  await call('PUT', '/api/holder/move', old, { to: a, kind: 'records', rows: (await restaged(old, oldVault, av)).records });
  assert.equal((await call('POST', '/api/holder/move', old, { to: a })).json.code, 'not-staged');
  const a2 = key(); const a2v = randomBytes(32);
  await stageAll(old, oldVault, a2, a2v);
  assert.equal((await call('POST', '/api/holder/move', old, { to: a2 })).status, 200);
  const b = key(); await stageAll(a2, a2v, b, randomBytes(32));
  const again = await call('POST', '/api/holder/move', a2, { to: b });
  assert.equal(again.status, 429);
  assert.equal(again.json.code, 'move-too-soon');
  assert.ok(Date.parse(again.json.until) > Date.now());
});

test('ATTACK 6: a hold the operator releases before the association finishes: the leaver can hijack again, and that can be reversed again', async () => {
  const { holder: old, vault: oldVault } = await holderWith(1, 'ATK6');
  const assoc = key(); await stageAll(old, oldVault, assoc, randomBytes(32));
  const leaver = key(); await stageAll(old, oldVault, leaver, randomBytes(32));
  assert.equal((await call('POST', '/api/holder/move', old, { to: leaver })).status, 200);
  assert.equal((await reverse({ from: storedHolderKey(old), allowTo: storedHolderKey(assoc) })).status, 200);
  // Staging for another key during the hold: refused.
  const l2 = key();
  assert.equal((await call('PUT', '/api/holder/move', old, { to: l2, kind: 'records', rows: [] })).status, 423);
  assert.equal((await call('POST', '/admin/holder/move/hold/release', undefined, { from: storedHolderKey(old), note: 'ticket 2: the association gave up' }, asOperator)).status, 200);
  await stageAll(old, oldVault, l2, randomBytes(32));
  // Straight after the release: refused for a day (third review), so the leaver can't grab it at once.
  assert.equal((await call('POST', '/api/holder/move', old, { to: l2 })).json.code, 'move-too-soon');
  // After that day it can happen, and it can be reversed again.
  const realNow = Date.now;
  Date.now = () => realNow() + 25 * 3600_000;
  try {
    assert.equal((await call('POST', '/api/holder/move', old, { to: l2 })).status, 200);
    const second = await reverse({ from: storedHolderKey(old), allowTo: storedHolderKey(assoc) });
    assert.equal(second.status, 200, JSON.stringify(second.json));
    assert.equal((await call('POST', '/api/holder/move', old, { to: assoc })).status, 200);
  } finally {
    Date.now = realNow;
  }
});
