// Changing keys (holder-move.js; Argentina red team B1, 3 Dec 2026), and the two metadata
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
const require = createRequire(import.meta.url);
const { app, db } = require('../server.js');
const { storedHolderKey } = require('../holder-key.js');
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

const call = async (method, path, holder, body) => {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { 'content-type': 'application/json', 'x-forwarded-for': `10.${randomBytes(3).join('.')}`, ...(holder ? { 'x-holder-key': holder } : {}) },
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

test('S1: a record’s own timestamp is for its holder, or public only when the holder shows when it was sealed', async () => {
  const holder = key();
  const rec = await makeRecord('INSTANT-1');
  await call('PUT', '/api/records', holder, [sealForTest(rec, vaultKeyFor(holder))]);
  const fp = rec.recordFingerprint;
  // No TSA is set in tests, so the holder hears "none" too; what matters is that a stranger
  // is told exactly what a proof code with no timestamp is told, whatever there is.
  const stranger = await call('GET', `/proof/${fp}/instant`);
  assert.equal(stranger.status, 404);
  assert.deepEqual(stranger.json, { status: 'none' });
  assert.equal((await call('GET', `/proof/${fp}/instant`, key())).status, 404, 'another holder is a stranger');
  const tst = await call('GET', `/proof/${fp}/instant.tst`);
  assert.equal(tst.status, 404);
});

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
