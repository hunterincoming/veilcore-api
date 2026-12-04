// Changing keys, property test (seventh review, 4 Dec 2026): random sequences of what the holder,
// a leaver, unrelated users, buyers, labs, record holders, the payment provider and the operator
// can do, with the invariants checked after every step. Seeded and reproducible: a failure prints
// its seed and steps, and `PROPERTY_SEED=<n>` runs that one alone. Seeds that once failed are
// kept below as named tests. `PROPERTY_RUNS` sets how many seeds (default 3000).
//
// The invariants (holder-move.js, holder-move-restore.js):
//   I1 no record or licence the rightful holder saved is lost, unless the rightful holder deleted
//      it: it is live, or kept in a snapshot, a quarantine, a before-copy or the unrestored table;
//      and whenever the rightful holder is in control, every one is live under its key;
//   I2 no delivery can be claimed twice;
//   I3 no column a third party owns is ever reverted: a buyer's claim and a lab's arrival details,
//      a record holder's acceptance of a royalty, the payment provider's plan;
//   I4 every row belongs to a live key: an own row names a key that isn't retired, and a shared
//      row has at least one party whose key isn't retired;
//   I5 the snapshot and quarantine never drop a row that wasn't restored: the unrestored table
//      only grows, by exactly what each reversal or undo reports.
// No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createCipheriv, createDecipheriv, randomBytes, createHash } from 'node:crypto';
import { canonicalise, sha256Hex } from 'veilcore-records';
import { untilReady, sealForTest, vaultKeyFor, kidOf, sealedAad, sealOfferForTest, offerFromRecord, handleTagFor, sealCustodyForTest } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
process.env.VEILCORE_OPERATOR_TOKEN = 'holder-move-test-operator-token-0123456789';
const OP = 'holder-move-test-operator-token-0123456789';
const require = createRequire(import.meta.url);
const { app, db } = require('../server.js');
const { storedHolderKey } = require('../holder-key.js');
const asOperator = { 'x-operator-token': OP };
const HOUR = 3600_000;

let base, server;
before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  await untilReady(base);
});
after(() => {
  Date.now = realNow;
  server.close();
});

// The registry's clock only moves forward, a day and a bit before each change of keys, so the
// day a received key must wait never refuses a step by accident.
const realNow = Date.now;
let offset = 0;
Date.now = () => realNow() + offset;
const aDayLater = () => { offset += 25 * HOUR; };

/** A small, seeded generator (mulberry32): the same seed, the same run. */
const rng = (seed) => {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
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
const op = (path, body) => call('POST', path, undefined, body, asOperator);
const S = (k) => storedHolderKey(k);

const committedOf = (r) => ({ breedingMethod: '', bredBy: r.bredBy, dateCreated: r.dateCreated, loggedAt: r.loggedAt, nonce: r.nonce,
  notes: r.notes, parents: [], photoFingerprints: [], refId: '', strainName: r.strainName });
let serial = 0;
const makeRecord = async (prefix, rand) => {
  const id = `${prefix}-${(serial++).toString(36)}`;
  const r = { id, strainName: `Name ${id}`, bredBy: 'Example Breeder', dateCreated: '2026-01-01', loggedAt: 1764000000000,
    nonce: Math.floor(rand() * 2 ** 32).toString(16).padStart(8, '0').repeat(4), notes: 'notes' };
  r.recordFingerprint = await sha256Hex(canonicalise(committedOf(r)));
  return r;
};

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

/** A change of keys the way the site does it: read, seal again, stage, move. Status of the move. */
const changeKeys = async (from, fromVault, to, toVault) => {
  for (const kind of ['records', 'licenses']) {
    const r = await call('GET', `/api/${kind}?limit=100`, from);
    if (r.status !== 200) return r.status;
    const rows = r.json[kind].filter((x) => x.sealed).map((x) => {
      try { return { id: x.id, sealed: reseal(kind, x.id, x.sealed, fromVault, toVault) }; } catch { return null; }
    });
    if (rows.some((x) => x === null)) return 'cannot-open';
    if (rows.length) {
      const s = await call('PUT', '/api/holder/move', from, { to, kind, rows });
      if (s.status !== 200) return s.status;
    }
  }
  return (await call('POST', '/api/holder/move', from, { to })).status;
};

const reverse = async (from, allowTo) => {
  const asked = await op('/admin/holder/move/reverse', { from: S(from), allowTo: S(allowTo), note: 'property test' });
  if (asked.status !== 200) return asked;
  db.prepare('UPDATE holder_move_reversals SET requested_at = requested_at - ? WHERE id = ?').run(2 * HOUR, asked.json.id);
  return op(`/admin/holder/move/reverse/${asked.json.id}/confirm`, {});
};
const undo = async (rid, to) => {
  const asked = await op(`/admin/holder/move/reverse/${rid}/undo`, { to: S(to), note: 'property test' });
  if (asked.status !== 200) return asked;
  db.prepare('UPDATE holder_move_undos SET requested_at = requested_at - ? WHERE id = ?').run(2 * HOUR, asked.json.id);
  return op(`/admin/holder/move/undo/${asked.json.id}/confirm`, {});
};
const reversalIdOf = (from) =>
  db.prepare("SELECT id FROM holder_move_reversals WHERE from_key = ? AND state = 'done' ORDER BY done_at DESC").get(S(from))?.id;

// Keys come from the seed, salted per run so a seed run twice in one process (a named test and
// the sweep) doesn't meet its own keys again. The steps a seed takes don't depend on the salt.
let salt = 0;
const key = (rand) =>
  createHash('sha256').update(`${salt}:${Array.from({ length: 4 }, () => Math.floor(rand() * 2 ** 32)).join(':')}`).digest('hex');
const vaultOf = (rand) => Buffer.from(key(rand), 'hex');
const pick = (rand, list) => list[Math.floor(rand() * list.length)];

const isRetired = db.prepare('SELECT 1 FROM holder_moves WHERE from_key = ?');
const liveKey = (stored) => typeof stored === 'string' && !isRetired.get(stored);
const unrestoredCount = () => db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored').get().n;
const keptSomewhere = (tbl, id) =>
  ['holder_move_snapshot', 'holder_move_quarantine', 'holder_move_before', 'holder_move_unrestored'].some((t) =>
    db.prepare(`SELECT 1 FROM ${t} WHERE tbl = ? AND json_extract(row_json, '$.id') = ? LIMIT 1`).get(tbl, id));

/**
 * One run: a fresh association, a leaver who may copy its key, unrelated users, and the operator.
 * `breaks` lets the self-checks below confirm each invariant can fail.
 */
/** Self-checks only: PROPERTY_OFF=I3 (say) turns one invariant off, to show it is what catches a bug. */
const off = new Set((process.env.PROPERTY_OFF ?? '').split(',').filter(Boolean));
const run = async (seed, steps = 10, log = []) => {
  const rand = rng(seed);
  salt++;
  const tag = `P${seed}-${salt}`;
  const say = (s) => log.push(s);
  // The association (the rightful holder): its key, its vault key, and what it saved.
  const assoc = { key: key(rand), vault: null, records: new Set(), licences: new Set(), inControl: true };
  assoc.vault = vaultKeyFor(assoc.key);
  const leaver = { copy: null, copyVault: null, key: null, vault: null, movedFrom: null };
  let mistake = null; // { from, to, rid }: a reversal of the association's own change, to undo
  let ended = false; // the operator released a mistaken hold: the association's part is over
  const third = { claims: new Map(), offers: [], royalties: [], plan: null };
  let unrestoredSeen = unrestoredCount();

  const saveAs = async (holder, vault, rec) => {
    const cur = await call('GET', '/api/records', holder);
    if (cur.status !== 200 || !Array.isArray(cur.json)) return cur.status;
    return (await call('PUT', '/api/records', holder, [...cur.json, sealForTest(rec, vault)])).status;
  };

  // Start: two records and a licence.
  for (let i = 0; i < 2; i++) {
    const r = await makeRecord(tag, rand);
    assert.equal(await saveAs(assoc.key, assoc.vault, r), 200);
    assoc.records.add(r.id);
  }
  const lic = `${tag}-L0`;
  assert.equal((await call('PUT', '/api/licenses', assoc.key, [sealForTest({ id: lic, terms: 't' }, assoc.vault, 'licenses')])).status, 200);
  assoc.licences.add(lic);
  // A record holder for royalties, an unrelated user.
  const holderP = key(rand);
  const theirs = await makeRecord(`${tag}-P`, rand);
  assert.equal(await saveAs(holderP, vaultKeyFor(holderP), theirs), 200);
  const unrelated = key(rand);

  const actions = {
    assocSave: async () => {
      if (!assoc.inControl) return;
      const r = await makeRecord(tag, rand);
      if ((await saveAs(assoc.key, assoc.vault, r)) === 200) assoc.records.add(r.id);
    },
    assocDelete: async () => {
      if (!assoc.inControl || !assoc.records.size) return;
      const id = pick(rand, [...assoc.records]);
      const d = await call('DELETE', '/api/records', assoc.key, { ids: [id] });
      if (d.status === 200 && d.json.removed?.includes(id)) assoc.records.delete(id);
    },
    assocLicence: async () => {
      if (!assoc.inControl) return;
      const cur = await call('GET', '/api/licenses', assoc.key);
      if (cur.status !== 200) return;
      const id = `${tag}-L${(serial++).toString(36)}`;
      const s = await call('PUT', '/api/licenses', assoc.key, [...cur.json, sealForTest({ id, terms: 't' }, assoc.vault, 'licenses')]);
      if (s.status === 200) assoc.licences.add(id);
    },
    leaverCopies: async () => {
      if (leaver.copy || !assoc.inControl) return;
      leaver.copy = assoc.key;
      leaver.copyVault = assoc.vault;
      say(`leaver copies ${assoc.key.slice(0, 6)}`);
    },
    leaverMoves: async () => {
      if (!leaver.copy || leaver.key || mistake) return;
      aDayLater();
      const L = key(rand);
      const lv = vaultOf(rand);
      const st = await changeKeys(leaver.copy, leaver.copyVault, L, lv);
      say(`leaver moves -> ${st}`);
      if (st === 200) {
        leaver.key = L;
        leaver.vault = lv;
        leaver.movedFrom = leaver.copy;
        if (leaver.copy === assoc.key) assoc.inControl = false;
      }
    },
    leaverStagesOnly: async () => {
      // Staging without moving: nothing held may change.
      if (!leaver.copy || leaver.key) return;
      const r = await call('GET', '/api/records?limit=100', leaver.copy);
      if (r.status !== 200 || !r.json.records.length) return;
      const lv = vaultOf(rand);
      const rows = r.json.records.filter((x) => x.sealed).map((x) => {
        try { return { id: x.id, sealed: reseal('records', x.id, x.sealed, leaver.copyVault, lv) }; } catch { return null; }
      }).filter(Boolean);
      if (rows.length) await call('PUT', '/api/holder/move', leaver.copy, { to: key(rand), kind: 'records', rows });
    },
    leaverSaves: async () => {
      if (!leaver.key) return;
      await saveAs(leaver.key, leaver.vault, await makeRecord(`${tag}-X`, rand));
    },
    leaverDeletes: async () => {
      if (!leaver.key) return;
      const cur = await call('GET', '/api/records', leaver.key);
      if (cur.status !== 200 || !cur.json.length) return;
      await call('DELETE', '/api/records', leaver.key, { ids: [pick(rand, cur.json).id] });
    },
    operatorReverses: async () => {
      // The association reports it; VeilCore reverses and the association finishes to its new key.
      if (!leaver.key) return;
      aDayLater();
      const A = key(rand);
      const av = vaultOf(rand);
      const rev = await reverse(leaver.movedFrom, A);
      say(`reverse leaver -> ${rev.status}`);
      if (rev.status !== 200) return;
      checkUnrestored(rev.json);
      leaver.key = null;
      if (leaver.movedFrom !== assoc.key) { leaver.copy = null; return; }
      // Everything is back under the old key before the association finishes (I1, strong).
      allLiveUnder(assoc.key, 'after the reversal');
      const st = await changeKeys(assoc.key, assoc.vault, A, av);
      say(`association finishes -> ${st}`);
      assert.equal(st, 200, 'the association can finish after a reversal');
      assoc.key = A;
      assoc.vault = av;
      assoc.inControl = true;
      leaver.copy = null;
    },
    assocMoves: async () => {
      if (!assoc.inControl || mistake) return;
      aDayLater();
      const N = key(rand);
      const nv = vaultOf(rand);
      const from = assoc.key;
      const st = await changeKeys(from, assoc.vault, N, nv);
      say(`association moves -> ${st}`);
      if (st === 200) {
        assoc.prev = { key: from, vault: assoc.vault };
        assoc.key = N;
        assoc.vault = nv;
      }
    },
    mistakenReversal: async () => {
      if (!assoc.prev || mistake || !assoc.inControl) return;
      const X = key(rand);
      const rev = await reverse(assoc.prev.key, X);
      say(`mistaken reversal -> ${rev.status}`);
      if (rev.status !== 200) return;
      checkUnrestored(rev.json);
      mistake = { from: assoc.prev.key, to: assoc.key, rid: reversalIdOf(assoc.prev.key) };
      assoc.inControl = false;
    },
    repoint: async () => {
      if (!mistake) return;
      await op('/admin/holder/move/hold', { from: S(mistake.from), allowTo: S(key(rand)), note: 'property test' });
    },
    undoMistake: async () => {
      if (!mistake) return;
      const u = await undo(mistake.rid, mistake.to);
      say(`undo -> ${u.status} ${u.json?.code ?? ''}`);
      if (u.status !== 200) return;
      checkUnrestored(u.json);
      assoc.inControl = true;
      assoc.prev = { key: mistake.from, vault: assoc.prev.vault };
      mistake = null;
      allLiveUnder(assoc.key, 'after the undo');
    },
    releaseMistake: async () => {
      // The operator releases the hold instead of undoing: a decision that ends the dispute, and
      // the undo with it (docs/reverse-a-key-change.md). What the association made under its new
      // key stays kept aside (quarantine, 30 days), never lost while kept; the association is out
      // of this run from here.
      if (!mistake || rand() < 0.7) return;
      const r = await op('/admin/holder/move/hold/release', { from: S(mistake.from), note: 'property test' });
      if (r.status !== 200) return;
      say('release');
      ended = true;
      mistake = null;
    },
    offer: async () => {
      if (!assoc.inControl || !assoc.records.size) return;
      const cur = await call('GET', '/api/records', assoc.key);
      if (cur.status !== 200 || !cur.json.length) return;
      const src = pick(rand, cur.json);
      const offerKey = randomBytes(32);
      const o = await call('POST', '/transfers', assoc.key, { sourceRecord: src.id, toHandle: handleTagFor(key(rand), 'lab@example.test'),
        sealedOffer: sealOfferForTest(offerFromRecord(src, {}), offerKey, src.id, src.recordFingerprint) });
      if (o.status === 200) third.offers.push({ id: o.json.transferId, code: o.json.claimCode, offerKey });
    },
    claim: async () => {
      if (!third.offers.length) return;
      const o = pick(rand, third.offers);
      const T = key(rand);
      const c = await call('POST', `/transfers/${o.id}/claim`, T, { claimCode: o.code });
      if (c.status === 200) {
        // I2: never twice.
        assert.ok(!third.claims.has(o.id), `I2: delivery ${o.id} claimed twice`);
        const row = db.prepare('SELECT claimed_at FROM transfers WHERE id = ?').get(o.id);
        third.claims.set(o.id, { by: S(T), key: T, at: row.claimed_at, offerKey: o.offerKey, arrival: null });
      }
    },
    arrival: async () => {
      if (!third.claims.size) return;
      const [id, c] = pick(rand, [...third.claims]);
      const a = await call('POST', `/transfers/${id}/custody`, c.key, { arrival: sealCustodyForTest({ condition: `ok ${rand()}` }, c.offerKey, id, 'arrival') });
      if (a.status === 200) c.arrival = db.prepare('SELECT arrival_custody_sealed FROM transfers WHERE id = ?').get(id).arrival_custody_sealed;
    },
    royaltyPropose: async () => {
      if (!assoc.inControl) return;
      const obligation = key(rand);
      const p = await call('POST', '/lineage/obligations', assoc.key, { record: theirs.recordFingerprint, obligation });
      if (p.status === 200) third.royalties.push({ obligation, beneficiary: p.json.beneficiary, accepted: false });
    },
    royaltyAccept: async () => {
      const open = third.royalties.filter((r) => !r.accepted);
      if (!open.length) return;
      const r = pick(rand, open);
      const a = await call('POST', '/lineage/obligations/accept', holderP, { record: theirs.recordFingerprint, obligation: r.obligation, beneficiary: r.beneficiary });
      if (a.status === 200) r.accepted = true;
    },
    paddle: async () => {
      // The payment provider's webhook, as billing.js writes it, for whoever holds the key now.
      const now = db.prepare('SELECT holder_key FROM records WHERE id = ?').get([...assoc.records][0] ?? '')?.holder_key;
      if (!third.plan) {
        if (!now) return;
        const sub = `sub_${tag}`;
        db.prepare(`INSERT INTO billing_plans (subscription_id, holder_key, plan, status, occurred_at, updated_at) VALUES (?, ?, 'grower', 'active', 1, 1)`).run(sub, now);
        third.plan = { sub, plan: 'grower', status: 'active' };
      } else {
        third.plan.plan = pick(rand, ['grower', 'lab', 'breeder']);
        third.plan.status = pick(rand, ['active', 'past_due', 'canceled']);
        db.prepare('UPDATE billing_plans SET plan = ?, status = ? WHERE subscription_id = ?').run(third.plan.plan, third.plan.status, third.plan.sub);
      }
    },
    unrelatedSaves: async () => {
      await saveAs(unrelated, vaultKeyFor(unrelated), await makeRecord(`${tag}-U`, rand));
    },
    unrelatedDeletes: async () => {
      const cur = await call('GET', '/api/records', unrelated);
      if (cur.status === 200 && cur.json.length) await call('DELETE', '/api/records', unrelated, { ids: [pick(rand, cur.json).id] });
    },
  };
  const names = Object.keys(actions);

  const checkUnrestored = (answer) => {
    const n = Object.values(answer.notRestored ?? {}).reduce((a, b) => a + b, 0);
    const now = unrestoredCount();
    // I5: what couldn't go back is kept, by exactly the count reported.
    assert.equal(now, unrestoredSeen + n, `I5: unrestored kept ${now - unrestoredSeen}, reported ${n}`);
    unrestoredSeen = now;
  };
  const allLiveUnder = (k, when) => {
    for (const id of assoc.records) {
      const row = db.prepare('SELECT holder_key FROM records WHERE id = ?').get(id);
      assert.equal(row?.holder_key, S(k), `I1: record ${id} not live under the holder's key ${when}`);
    }
    for (const id of assoc.licences) {
      const row = db.prepare('SELECT holder_key FROM licenses WHERE id = ?').get(id);
      assert.equal(row?.holder_key, S(k), `I1: licence ${id} not live under the holder's key ${when}`);
    }
  };

  const invariants = () => {
    // I1: nothing the holder saved is lost.
    for (const [tbl, ids] of [['records', assoc.records], ['licenses', assoc.licences]]) {
      for (const id of ids) {
        const live = db.prepare(`SELECT 1 FROM ${tbl} WHERE id = ?`).get(id);
        assert.ok(live || keptSomewhere(tbl, id), `I1: ${tbl} ${id} is lost`);
      }
    }
    if (assoc.inControl && !off.has('I1')) allLiveUnder(assoc.key, 'while it is in control');
    // I3: a third party's columns as they left them.
    for (const [id, c] of off.has('I3') ? [] : third.claims) {
      const row = db.prepare('SELECT claimed_by, claimed_at, arrival_custody_sealed FROM transfers WHERE id = ?').get(id);
      assert.ok(row, `I3: delivery ${id} gone`);
      assert.equal(row.claimed_by, c.by, `I3: delivery ${id} claim reverted`);
      assert.equal(row.claimed_at, c.at, `I3: delivery ${id} claim time reverted`);
      if (c.arrival) assert.equal(row.arrival_custody_sealed, c.arrival, `I3: delivery ${id} arrival details reverted`);
    }
    for (const r of third.royalties.filter((x) => x.accepted)) {
      const row = db.prepare('SELECT status FROM obligations_v2 WHERE record = ? AND obligation = ?').get(theirs.recordFingerprint, r.obligation);
      assert.equal(row?.status, 'open', `I3: accepted royalty ${r.obligation.slice(0, 8)} reverted`);
    }
    if (third.plan) {
      const row = db.prepare('SELECT plan, status FROM billing_plans WHERE subscription_id = ?').get(third.plan.sub);
      assert.deepEqual({ ...row }, { plan: third.plan.plan, status: third.plan.status }, 'I3: the payment provider’s plan reverted');
    }
    // I4: every row of this run belongs to a live key (own) or has a live party (shared).
    for (const tbl of ['records', 'licenses', 'disclosure_grants', 'license_notices', 'record_tombstones']) {
      const idCol = tbl === 'disclosure_grants' || tbl === 'license_notices' ? 'record_id' : 'id';
      for (const row of db.prepare(`SELECT holder_key FROM ${tbl} WHERE ${idCol} LIKE ?`).all(`${tag}-%`)) {
        assert.ok(liveKey(row.holder_key), `I4: a ${tbl} row of this run names a retired key`);
      }
    }
    for (const o of third.offers) {
      const row = db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.id);
      if (row) assert.ok(liveKey(row.from_holder) || liveKey(row.claimed_by), `I4: delivery ${o.id} has no live party`);
    }
    for (const r of third.royalties) {
      const row = db.prepare('SELECT beneficiary_key FROM obligations_v2 WHERE record = ? AND obligation = ?').get(theirs.recordFingerprint, r.obligation);
      // A royalty's parties: its beneficiary, and the holder of the record it is on.
      if (row) assert.ok(liveKey(row.beneficiary_key) || liveKey(S(holderP)), `I4: royalty ${r.obligation.slice(0, 8)} has no live party`);
    }
    if (third.plan && !off.has('I4')) {
      // A row that only follows the key (the payment provider's plan) follows it to a live key.
      const row = db.prepare('SELECT holder_key FROM billing_plans WHERE subscription_id = ?').get(third.plan.sub);
      assert.ok(liveKey(row.holder_key), 'I4: the plan names a retired key');
      if (assoc.inControl) assert.equal(row.holder_key, S(assoc.key), 'I4: the plan isn’t with the key in control');
    }
    // I5: the unrestored table never shrinks.
    assert.ok(unrestoredCount() >= unrestoredSeen, 'I5: an unrestored row was dropped');
  };

  invariants();
  for (let i = 0; i < steps && !ended; i++) {
    const name = pick(rand, names);
    say(name);
    await actions[name]();
    invariants();
  }
  return log;
};

const runSeed = async (seed) => {
  const log = [];
  try {
    await run(seed, 10, log);
  } catch (e) {
    e.message = `seed ${seed} (PROPERTY_SEED=${seed}): ${e.message}\n  steps: ${log.join(' | ')}`;
    throw e;
  }
};

// Seeds that once failed while this was built, kept as named tests.
// 22: a royalty proposed after a move and accepted, then a mistaken reversal, removed it (fixed:
// actedOnByOthers in holder-move-restore.js).
const FAILED_ONCE = [22];
for (const seed of FAILED_ONCE) test(`property seed ${seed}`, () => runSeed(seed));

const only = process.env.PROPERTY_SEED;
const runs = Number(process.env.PROPERTY_RUNS ?? 3000);
test(only ? `property: seed ${only}` : `property: ${runs} seeded runs keep every invariant`, { timeout: 3_600_000 }, async () => {
  if (only) return runSeed(Number(only));
  for (let seed = 1; seed <= runs; seed++) await runSeed(seed);
});

