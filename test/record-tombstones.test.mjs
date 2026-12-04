// A deleted record stays deleted (tombstones.js, 17 Nov 2026).
//
// Before this the registry forgot a deleted id at once, so a save already on its way, another
// tab, or a restored backup put the row back with its proof code and check link. Now:
//   - a save or dating row of a deleted id is refused per row with code "deleted", for every
//     holder;
//   - a deleted record's proof code is never batched afterwards;
//   - /verify/:id says it was deleted by its holder, and whether it was anchored before.
// No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { untilReady, sealForTest, testBody } from './helpers.mjs';

const OPERATOR = 'tombstone-operator-token-0123456789abcdef0123';
const CONTRACT = '6a'.repeat(32);
process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
process.env.VEILCORE_OPERATOR_TOKEN = OPERATOR;
process.env.VEILCORE_ANCHOR_NETWORK = 'mainnet';
process.env.VEILCORE_ANCHOR_CONTRACT = CONTRACT;
const require = createRequire(import.meta.url);
const { app, db } = require('../server.js');

const hex = (n = 32) => randomBytes(n).toString('hex');
const recordId = () => `VEIL-${hex(16).toUpperCase()}`;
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
    headers: {
      'content-type': 'application/json',
      'x-forwarded-for': `10.${randomBytes(3).join('.')}`,
      ...(holder ? { 'x-holder-key': holder } : {}),
      ...extra,
    },
    ...(body === undefined
      ? {}
      : { body: JSON.stringify(path === '/api/records/dating' || method === 'DELETE' ? body : testBody(method, path, holder, body)) }),
  });
  return { status: res.status, json: await res.json().catch(() => ({})) };
};
const operator = { 'x-operator-token': OPERATOR };
const date = (holder, rows) => call('PUT', '/api/records/dating', holder, rows);
const remove = (holder, ids) => call('DELETE', '/api/records', holder, { ids });

test('/health lists record-tombstones-v1', async () => {
  assert.ok((await call('GET', '/health')).json.features.includes('record-tombstones-v1'));
});

test('a deleted id is refused afterwards, as a save, a dating row, or from another holder', async () => {
  const holder = hex();
  const id = recordId();
  const fp = hex();
  assert.equal((await date(holder, [{ id, recordFingerprint: fp }])).json.ok, true);
  const gone = await remove(holder, [id]);
  assert.deepEqual(gone.json, { ok: true, removed: [id] });

  // The same holder's late save (another tab, a restored backup): refused by id, nothing stored.
  const box = sealForTest({ id, recordFingerprint: fp, nonce: hex(), strainName: 'Back' }, randomBytes(32));
  const save = await call('PUT', '/api/records', holder, [box]);
  assert.equal(save.json.ok, false, JSON.stringify(save.json));
  assert.equal(save.json.rejected[0].code, 'deleted');
  assert.equal(db.prepare('SELECT 1 FROM records WHERE id = ?').get(id), undefined);

  const again = await date(holder, [{ id, recordFingerprint: fp }]);
  assert.equal(again.json.rejected?.[0]?.code, 'deleted', JSON.stringify(again.json));
  const other = await date(hex(), [{ id, recordFingerprint: hex() }]);
  assert.equal(other.json.rejected?.[0]?.code, 'deleted', JSON.stringify(other.json));
  assert.equal(db.prepare('SELECT 1 FROM records WHERE id = ?').get(id), undefined);
});

test('a record deleted before its batch is never batched, and its check link says it was deleted', async () => {
  const holder = hex();
  const id = recordId();
  const fp = hex();
  await date(holder, [{ id, recordFingerprint: fp }]);
  await remove(holder, [id]);
  const pending = await call('GET', '/batches/pending', undefined, undefined, operator);
  assert.ok(!pending.json.records.includes(id));
  await call('POST', '/batches/seal', undefined, {}, operator);
  assert.equal((await call('GET', `/proof/${fp}`)).status, 404);

  const v = await call('GET', `/verify/${id}`);
  assert.equal(v.status, 404);
  assert.equal(v.json.found, false);
  assert.equal(v.json.deleted, true);
  assert.equal(v.json.deletedBy, 'record-holder');
  assert.equal(v.json.anchored, false);
  assert.match(v.json.deletedOn, /^\d{4}-\d\d-\d\d$/);
});

test('a record deleted after its batch was anchored: the check link still names the anchor', async () => {
  const holder = hex();
  const id = recordId();
  const fp = hex();
  await date(holder, [{ id, recordFingerprint: fp }]);
  const { batchId } = (await call('POST', '/batches/seal', undefined, {}, operator)).json;
  const tx = 'ab'.repeat(32);
  const anchoredAt = new Date(Date.now() - 1000).toISOString();
  const anchored = await call('POST', `/batches/${batchId}/anchor`, undefined, { network: 'mainnet', contractAddress: CONTRACT, txHash: tx, blockHeight: 7, anchoredAt }, operator);
  assert.equal(anchored.status, 200, JSON.stringify(anchored.json));
  await remove(holder, [id]);
  // Deleted well after the anchor, beyond the anchor skew and the minute rounding.
  db.prepare('UPDATE record_tombstones SET deleted_at = deleted_at + 600000 WHERE id = ?').run(id);
  const v = await call('GET', `/verify/${id}`);
  assert.equal(v.json.deleted, true);
  assert.equal(v.json.anchored, true);
  assert.equal(v.json.anchor.txHash, tx);
  assert.equal(v.json.anchorCheckedOnChain, false);
  assert.equal(v.json.anchoredRelativeToDeletion, 'before');
  // The proof code, so a check page can tie its link to this record; the day only (deletedOn).
  assert.equal(v.json.recordFingerprint, fp);
  assert.match(v.json.deletedOn, /^\d{4}-\d\d-\d\d$/);
});

test('a batch sealed before the deletion but anchored after it says so', async () => {
  const holder = hex();
  const id = recordId();
  const fp = hex();
  await date(holder, [{ id, recordFingerprint: fp }]);
  const { batchId } = (await call('POST', '/batches/seal', undefined, {}, operator)).json;
  await remove(holder, [id]);
  const anchoredAt = new Date(Date.now() + 2000).toISOString();
  const anchored = await call('POST', `/batches/${batchId}/anchor`, undefined, { network: 'mainnet', contractAddress: CONTRACT, txHash: 'cd'.repeat(32), blockHeight: 8, anchoredAt }, operator);
  assert.equal(anchored.status, 200, JSON.stringify(anchored.json));
  const v = await call('GET', `/verify/${id}`);
  assert.equal(v.json.anchored, true);
  // Two seconds apart is inside the anchor skew: the order of anchor and deletion can't be told,
  // but the batch was sealed before the deletion (both the registry's own clock).
  assert.equal(v.json.anchoredRelativeToDeletion, 'unknown');
  assert.equal(v.json.sealedRelativeToDeletion, 'before');
  // Deleted well before the anchor: after.
  db.prepare('UPDATE record_tombstones SET deleted_at = deleted_at - 600000 WHERE id = ?').run(id);
  const later = await call('GET', `/verify/${id}`);
  assert.equal(later.json.anchoredRelativeToDeletion, 'after');
  assert.equal(later.json.sealedRelativeToDeletion, 'after');
});

test('a record deleted while a batch is being built is left out of it', async () => {
  const { createBatches } = await import('../lineage/batches.mjs');
  const Database = require('better-sqlite3');
  const mem = new Database(':memory:');
  mem.exec('CREATE TABLE records (id TEXT PRIMARY KEY, holder_key TEXT, body TEXT)');
  const keep = { id: recordId(), fp: hex() };
  const drop = { id: recordId(), fp: hex() };
  for (const r of [keep, drop]) {
    mem.prepare('INSERT INTO records (id, holder_key, body) VALUES (?, ?, ?)').run(r.id, 'h', JSON.stringify({ recordFingerprint: r.fp }));
  }
  const b = createBatches(mem);
  const sealing = b.seal();
  // seal() has read the pending set and is awaiting the tree; the delete lands now.
  mem.prepare('DELETE FROM records WHERE id = ?').run(drop.id);
  const out = await sealing;
  assert.equal(out.recordCount, 1, JSON.stringify(out));
  assert.equal(out.leftOutWhileSealing, 1);
  assert.ok(b.proofFor(keep.fp));
  assert.equal(b.proofFor(drop.fp), null);
});

test('a correction link can’t name a deleted record', async () => {
  const holder = hex();
  const stranger = hex();
  const id = recordId();
  await date(holder, [{ id, recordFingerprint: hex() }]);
  await remove(holder, [id]);
  const fix = sealForTest({ id: recordId(), recordFingerprint: hex(), nonce: hex(), strainName: 'Fix', supersedes: { recordId: id, fields: ['strainName'], at: new Date().toISOString() } }, randomBytes(32));
  const r = await call('PUT', '/api/records', stranger, [fix]);
  // Its own code: the row is live, only its link is refused, so a browser keeps it.
  assert.equal(r.json.rejected?.[0]?.code, 'links-deleted', JSON.stringify(r.json));
  assert.equal(r.json.rejected?.[0]?.field, 'supersedes');
});

test('steady deletes during building never stop a seal: each round leaves the gone rows out', async () => {
  const { createBatches } = await import('../lineage/batches.mjs');
  const Database = require('better-sqlite3');
  const mem = new Database(':memory:');
  mem.exec('CREATE TABLE records (id TEXT PRIMARY KEY, holder_key TEXT, body TEXT)');
  const rows = Array.from({ length: 6 }, () => ({ id: recordId(), fp: hex() }));
  for (const r of rows) {
    mem.prepare('INSERT INTO records (id, holder_key, body) VALUES (?, ?, ?)').run(r.id, 'h', JSON.stringify({ recordFingerprint: r.fp }));
  }
  const b = createBatches(mem);
  const sealing = b.seal();
  // One delete lands during each of the first several builds.
  let n = 0;
  const timer = setInterval(() => {
    if (n < 4) mem.prepare('DELETE FROM records WHERE id = ?').run(rows[n++].id);
  }, 0);
  const out = await sealing;
  clearInterval(timer);
  assert.ok(out.recordCount >= 2 && out.recordCount <= 6, JSON.stringify(out));
  for (const r of rows) {
    const there = mem.prepare('SELECT 1 FROM records WHERE id = ?').get(r.id);
    if (!there) assert.equal(b.proofFor(r.fp), null, 'a deleted row is never dated');
  }
});

test('deleting a corrected record with a live correction is refused; deleting the correction clears the link', async () => {
  const holder = hex();
  const key = randomBytes(32);
  const orig = { id: recordId(), recordFingerprint: hex(), nonce: hex(), strainName: 'Orig' };
  const fixId = recordId();
  const fix = { id: fixId, recordFingerprint: hex(), nonce: hex(), strainName: 'Fixed', supersedes: { recordId: orig.id, fields: ['strainName'], at: new Date().toISOString() } };
  const saved = await call('PUT', '/api/records', holder, [sealForTest({ ...orig, supersededBy: fixId }, key), sealForTest(fix, key)]);
  assert.equal(saved.json.ok, true, JSON.stringify(saved.json));

  const refused = await remove(holder, [orig.id]);
  assert.equal(refused.json.ok, false);
  assert.deepEqual(refused.json.removed, []);
  assert.equal(refused.json.refused?.[0]?.code, 'linked');

  // The correction goes, and the record's link to it with it (no link to a tombstone).
  assert.deepEqual((await remove(holder, [fixId])).json.removed, [fixId]);
  assert.equal((await call('GET', `/verify/${orig.id}`)).json.supersededBy, undefined);

  // A stale tab still carrying the link: refused as links-deleted (the row is live), not deleted.
  const stale = await call('PUT', '/api/records', holder, [sealForTest({ ...orig, supersededBy: fixId }, key)]);
  assert.equal(stale.json.rejected?.[0]?.code, 'links-deleted', JSON.stringify(stale.json));
  assert.equal(stale.json.rejected?.[0]?.field, 'supersededBy');

  // Both together are fine.
  const holder2 = hex();
  const key2 = randomBytes(32);
  const o2 = { id: recordId(), recordFingerprint: hex(), nonce: hex(), strainName: 'O' };
  const f2 = { id: recordId(), recordFingerprint: hex(), nonce: hex(), strainName: 'F', supersedes: { recordId: o2.id, fields: ['strainName'], at: new Date().toISOString() } };
  await call('PUT', '/api/records', holder2, [sealForTest({ ...o2, supersededBy: f2.id }, key2), sealForTest(f2, key2)]);
  assert.deepEqual((await remove(holder2, [o2.id, f2.id])).json.removed.sort(), [o2.id, f2.id].sort());
});


test('an id never stored still answers plain not found, and deleting someone else’s record leaves no tombstone', async () => {
  const id = recordId();
  assert.deepEqual((await call('GET', `/verify/${id}`)).json, { found: false });
  const owner = hex();
  await date(owner, [{ id, recordFingerprint: hex() }]);
  const r = await remove(hex(), [id]);
  assert.deepEqual(r.json.removed, []);
  assert.equal(r.json.ok, false);
  assert.equal(db.prepare('SELECT 1 FROM record_tombstones WHERE id = ?').get(id), undefined);
  assert.equal((await date(owner, [{ id, recordFingerprint: hex() }])).json.rejected?.[0]?.code, undefined);
});
