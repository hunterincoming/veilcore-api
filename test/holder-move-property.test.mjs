// Changing keys, property test (seventh review, made stronger in the eighth, 4 Dec 2026): random
// sequences of what the holder, a leaver, unrelated users, buyers, labs, record holders, the
// payment provider and the operator can do, with the invariants checked after every step. Seeded
// and reproducible: a failure prints its seed and steps, and `PROPERTY_SEED=<n>` runs that one
// alone. Seeds that once failed are kept below as named tests. `PROPERTY_RUNS` sets how many
// seeds (default 2000), `PROPERTY_STEPS` how many steps each (default 30).
//
// The steps are weighted toward changes of keys, reversals and undos, and the sweep counts how
// often each path is reached (a restore that keeps rows for others, keeps a reserved row, leaves
// a plan with the key that bought it, can't put a row back; an undo; a put-back; a refused id
// reuse; ...). It fails if any count falls below its minimum, so a change that stops the
// generator reaching a path can't pass quietly.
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
//      only grows, by exactly what each reversal or undo reports, and shrinks only by a put-back;
//   I6 whenever the rightful holder is in control, what it saved is as it saved it: each record
//      and licence opens with one of its vault keys to what it last saved (a leaver's edits are
//      gone), and its sharing choices, notices, deliveries offered and royalties name its key;
//   I7 what someone else wrote inside the holder's record (a claimant's note, $.attestation)
//      stays as they wrote it while the record is live;
//   I8 nothing reserved is ever taken by another key: a deleted record or licence id, the id of
//      a row a restore removed while its copy is kept, a proof code's first holder, through a save
//      or the dating route;
//   I9 everything the holder in control has live has no tombstone and can be saved again (ninth
//      review: a reservation that locked the holder out after an undo, a tombstone left on a row
//      a restore put back);
//   I10 everything under the holder's key in control is sealed for its one current vault key;
//   I11 what only follows the key (a lab's uploads, the timestamp allowance, the tombstones of
//      what the holder deleted) is under the holder's key in control.
// A kept copy goes back only under the key it was kept for, with the answer worked out from that
// key; the holder can't finish its change while one is open; the operator closes those that
// can't go back.
// No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createCipheriv, createDecipheriv, randomBytes, createHash } from 'node:crypto';
import { canonicalise, sha256Hex } from 'veilcore-records';
import { untilReady, sealForTest, openForTest, vaultKeyFor, kidOf, sealedAad, sealOfferForTest, offerFromRecord, handleTagFor, sealCustodyForTest, grantForTest } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
process.env.VEILCORE_OPERATOR_TOKEN = 'holder-move-test-operator-token-0123456789';
const OP = 'holder-move-test-operator-token-0123456789';
const require = createRequire(import.meta.url);
// Counts what each restore reaches (for the reach minimums below). Wrapped before server.js loads
// holder-move.js, which takes createRestore when it loads.
const restoreModule = require('../holder-move-restore.js');
const reach = {};
const reached = (what, n = 1) => { if (n > 0) reach[what] = (reach[what] ?? 0) + n; };
{
  const real = restoreModule.createRestore;
  restoreModule.createRestore = (db) => {
    const r = real(db);
    const restore = (args) => {
      const out = r.restore(args);
      reached('restore');
      reached('restore: kept for others', out.keptForOthers ? 1 : 0);
      reached('restore: kept a reserved row', out.keptReserved ? 1 : 0);
      reached('restore: left a plan with the key that bought it', out.keptWithKey ? 1 : 0);
      reached('restore: removed rows', out.removed ? 1 : 0);
      reached('restore: couldn’t put a row back', out.unrestored.length ? 1 : 0);
      return out;
    };
    return { ...r, restore };
  };
}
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
const makeRecord = async (prefix, rand, { id = `${prefix}-${(serial++).toString(36)}`, notes = 'notes' } = {}) => {
  const r = { id, strainName: `Name ${id}`, bredBy: 'Example Breeder', dateCreated: '2026-01-01', loggedAt: 1764000000000,
    nonce: Math.floor(rand() * 2 ** 32).toString(16).padStart(8, '0').repeat(4), notes };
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

/** Staging only, as an app that started its change before the leaver struck (no POST). */
const stageAll = async (from, fromVault, to, toVault) => {
  for (const kind of ['records', 'licenses']) {
    const r = await call('GET', `/api/${kind}?limit=100`, from);
    if (r.status !== 200) return r.status;
    const rows = r.json[kind].filter((x) => x.sealed).map((x) => ({ id: x.id, sealed: reseal(kind, x.id, x.sealed, fromVault, toVault) }));
    if (rows.length) {
      const st = await call('PUT', '/api/holder/move', from, { to, kind, rows });
      if (st.status !== 200) return st.status;
    }
  }
  return 200;
};
const movedOf = db.prepare('SELECT to_key, by_operator FROM holder_moves WHERE from_key = ?');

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
/** The open kept copy of an id (not closed): its number, or undefined. */
const unrestoredSeq = (tbl, id) =>
  db.prepare("SELECT seq FROM holder_move_unrestored WHERE tbl = ? AND json_extract(row_json, '$.id') = ? AND closed_at IS NULL ORDER BY seq").get(tbl, id)?.seq;
const closesLogged = () => db.prepare("SELECT COUNT(*) AS n FROM holder_move_log WHERE action = 'unrestored-closed'").get().n;
const reservedOf = (tbl, id) => db.prepare('SELECT until FROM holder_move_reserved WHERE tbl = ? AND id = ?').get(tbl, id)?.until;
/** Whether a copy of the id is kept aside at all, open or closed. */
const keptAside = (tbl, id) =>
  !!db.prepare("SELECT 1 FROM holder_move_unrestored WHERE tbl = ? AND json_extract(row_json, '$.id') = ?").get(tbl, id);
const attestationOf = (id) => db.prepare("SELECT json_extract(body, '$.attestation') AS a FROM records WHERE id = ?").get(id);
const holderOf = (tbl, id) => db.prepare(`SELECT holder_key FROM ${tbl} WHERE id = ?`).get(id)?.holder_key;

/** Opens a stored row's box with any of `vaults`: what is inside, or null. */
const openWithAny = (tbl, id, vaults) => {
  const row = db.prepare(`SELECT body FROM ${tbl} WHERE id = ?`).get(id);
  if (!row) return null;
  let body;
  try { body = JSON.parse(row.body); } catch { return null; }
  for (const v of vaults) {
    try { return openForTest({ id, sealed: body.sealed }, v, tbl); } catch { /* the next */ }
  }
  return null;
};

/** Self-checks only: PROPERTY_OFF=I3 (say) turns one invariant off, to show it is what catches a bug. */
const off = new Set((process.env.PROPERTY_OFF ?? '').split(',').filter(Boolean));

/**
 * How often each step is picked: the steps that lead to a restore (a change of keys, a copy taken
 * by a leaver, a reversal, an undo) more often than the rest, so most runs reach one.
 */
const WEIGHTS = {
  assocSave: 2, assocDelete: 1, assocLicence: 1, assocDeletesLicence: 1, assocGrant: 2, assocNotice: 2,
  leaverCopies: 4, leaverMoves: 4, leaverStagesOnly: 1, leaverSaves: 1, leaverDeletes: 1, leaverEdits: 2,
  leaverEditsLicence: 1, leaverDeletesLicence: 1, leaverGrant: 1, leaverDeletesNotice: 2, leaverOffer: 1, leaverClaims: 3,
  leaverRoyalty: 1, operatorReverses: 5, assocMoves: 3, mistakenReversal: 3, repoint: 1, undoMistake: 4, releaseMistake: 2,
  offer: 2, claim: 2, arrival: 1, receipt: 1, royaltyPropose: 1, royaltyAccept: 1, paddle: 1,
  unrelatedSaves: 1, unrelatedDeletes: 1, reuseId: 2, takeProofCode: 2, intruder: 4, putBack: 6, assocResaves: 2, assocFinishes: 3,
  intruderOnUndo: 6, labUpload: 1, timestampUsage: 1,
};

/** One run: a fresh association, a leaver who may copy its key, unrelated users, and the operator. */
const run = async (seed, steps, log = []) => {
  const rand = rng(seed);
  salt++;
  const tag = `P${seed}-${salt}`;
  const say = (s) => log.push(s);
  // The association (the rightful holder): its key, every vault key it has had, and what it saved.
  const assoc = {
    key: key(rand), vault: null, vaults: [], inControl: true,
    plain: new Map(), // record id -> what it saved
    licPlain: new Map(), // licence id -> terms
    grants: new Map(), // record id -> the sharing choice it saved
    notices: new Set(), // `${record id}|${ref}`
    offers: new Set(), // delivery ids it offered
  };
  assoc.vault = vaultKeyFor(assoc.key);
  assoc.vaults.push(assoc.vault);
  const leaver = { copy: null, copyVault: null, key: null, vault: null, movedFrom: null };
  let mistake = null; // { from, to, rid }: a reversal of the association's own change, to undo
  let ended = false; // the operator released a mistaken hold: the association's part is over
  let finishing = null; // { A, av }: reversed, the association yet to finish to A
  const third = { claims: new Map(), offers: [], royalties: [], plan: null, attest: new Map() };
  const deleted = { records: new Set(), licenses: new Set() }; // ids deleted for good, by anyone
  const deletedSinceMove = []; // [tbl, id] the association deleted under its current key
  const intruded = new Map(); // record id -> { raw, stored, undo? }: the key that took it behind the registry's back
  const tracked = { lab: new Set(), tsa: new Set(), tombRecords: new Set(), tombLicences: new Set() }; // follow the holder's key
  let unrestoredSeen = unrestoredCount();

  const saveAs = async (holder, vault, rec) => {
    const cur = await call('GET', '/api/records', holder);
    if (cur.status !== 200 || !Array.isArray(cur.json)) return cur.status;
    const r = await call('PUT', '/api/records', holder, [...cur.json, sealForTest(rec, vault)]);
    return r.status === 200 && !(r.json.rejected ?? []).some((x) => x.id === rec.id) ? 200 : r.status === 200 ? 'refused' : r.status;
  };
  const saveLicence = async (holder, vault, id, terms) => {
    const cur = await call('GET', '/api/licenses', holder);
    if (cur.status !== 200 || !Array.isArray(cur.json)) return cur.status;
    const r = await call('PUT', '/api/licenses', holder, [...cur.json.filter((x) => x.id !== id), sealForTest({ id, terms }, vault, 'licenses')]);
    return r.status === 200 && !(r.json.rejected ?? []).some((x) => x.id === id) ? 200 : r.status === 200 ? 'refused' : r.status;
  };
  /** The association's records now held under `stored` (a leaver's key, say). */
  const assocIdsUnder = (stored) => [...assoc.plain.keys()].filter((id) => holderOf('records', id) === stored);
  const forgetRecord = (id) => {
    assoc.plain.delete(id);
    assoc.grants.delete(id);
    for (const n of [...assoc.notices]) if (n.startsWith(`${id}|`)) assoc.notices.delete(n);
    third.attest.delete(id);
  };
  const noteAttestation = (transferId) => {
    const src = db.prepare('SELECT source_record FROM transfers WHERE id = ?').get(transferId)?.source_record;
    const a = src && attestationOf(src)?.a;
    if (a) third.attest.set(src, a);
  };

  // Start: two records and a licence.
  for (let i = 0; i < 2; i++) {
    const r = await makeRecord(tag, rand);
    assert.equal(await saveAs(assoc.key, assoc.vault, r), 200);
    assoc.plain.set(r.id, r);
  }
  const lic = `${tag}-L0`;
  assert.equal(await saveLicence(assoc.key, assoc.vault, lic, 't'), 200);
  assoc.licPlain.set(lic, 't');
  // A record holder for royalties, an unrelated user.
  const holderP = key(rand);
  const theirs = await makeRecord(`${tag}-P`, rand);
  assert.equal(await saveAs(holderP, vaultKeyFor(holderP), theirs), 200);
  const unrelated = key(rand);

  const actions = {
    assocSave: async () => {
      if (!assoc.inControl) return;
      const r = await makeRecord(tag, rand);
      if ((await saveAs(assoc.key, assoc.vault, r)) === 200) assoc.plain.set(r.id, r);
    },
    assocDelete: async () => {
      if (!assoc.inControl || !assoc.plain.size) return;
      const id = pick(rand, [...assoc.plain.keys()]);
      const d = await call('DELETE', '/api/records', assoc.key, { ids: [id] });
      if (d.status === 200 && d.json.removed?.includes(id)) { forgetRecord(id); deleted.records.add(id); deletedSinceMove.push(['records', id]); tracked.tombRecords.add(id); }
    },
    assocLicence: async () => {
      if (!assoc.inControl) return;
      const id = `${tag}-L${(serial++).toString(36)}`;
      if ((await saveLicence(assoc.key, assoc.vault, id, 't')) === 200) assoc.licPlain.set(id, 't');
    },
    assocDeletesLicence: async () => {
      if (!assoc.inControl || !assoc.licPlain.size) return;
      const id = pick(rand, [...assoc.licPlain.keys()]);
      const d = await call('DELETE', '/api/licenses', assoc.key, { ids: [id] });
      if (d.status === 200 && d.json.removed?.includes(id)) { assoc.licPlain.delete(id); deleted.licenses.add(id); deletedSinceMove.push(['licenses', id]); tracked.tombLicences.add(id); }
    },
    assocGrant: async () => {
      if (!assoc.inControl || !assoc.plain.size) return;
      const id = pick(rand, [...assoc.plain.keys()]);
      const g = await call('PUT', `/api/records/${id}/disclosure`, assoc.key, grantForTest(assoc.plain.get(id), [pick(rand, ['name', 'bred-by'])]));
      if (g.status === 200) { assoc.grants.set(id, db.prepare('SELECT show FROM disclosure_grants WHERE record_id = ?').get(id).show); reached('grant'); }
    },
    assocNotice: async () => {
      // A licence notice on one of its records, as the notice route stores it (the route itself
      // needs a signed deal; license-notices.test.mjs covers it).
      if (!assoc.inControl || !assoc.plain.size) return;
      const id = pick(rand, [...assoc.plain.keys()]);
      const ref = createHash('sha256').update(`${tag}:${rand()}`).digest('hex').slice(0, 32);
      db.prepare("INSERT INTO license_notices (record_id, ref, holder_key, kind, day, updated_at) VALUES (?, ?, ?, 'overdue', '2026-12-01', ?)")
        .run(id, ref, S(assoc.key), Date.now());
      assoc.notices.add(`${id}|${ref}`);
      reached('notice');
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
        reached('leaver moves');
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
      const id = pick(rand, cur.json).id;
      const d = await call('DELETE', '/api/records', leaver.key, { ids: [id] });
      if (d.status === 200 && d.json.removed?.includes(id)) { third.attest.delete(id); deleted.records.add(id); }
    },
    leaverEdits: async () => {
      // The same record, its contents changed inside the box (what a reversal must undo).
      if (!leaver.key) return;
      const ids = assocIdsUnder(S(leaver.key));
      if (!ids.length) return;
      const id = pick(rand, ids);
      const cur = await call('GET', '/api/records', leaver.key);
      if (cur.status !== 200) return;
      const edited = sealForTest({ ...assoc.plain.get(id), notes: `leaver ${rand()}` }, leaver.vault);
      const r = await call('PUT', '/api/records', leaver.key, cur.json.map((x) => (x.id === id ? edited : x)));
      if (r.status === 200 && !(r.json.rejected ?? []).length) reached('leaver edits a record');
    },
    leaverEditsLicence: async () => {
      if (!leaver.key) return;
      const ids = [...assoc.licPlain.keys()].filter((id) => holderOf('licenses', id) === S(leaver.key));
      if (!ids.length) return;
      if ((await saveLicence(leaver.key, leaver.vault, pick(rand, ids), 'leaver')) === 200) reached('leaver edits a licence');
    },
    leaverDeletesLicence: async () => {
      if (!leaver.key) return;
      const ids = [...assoc.licPlain.keys()].filter((id) => holderOf('licenses', id) === S(leaver.key));
      if (!ids.length) return;
      const id = pick(rand, ids);
      const d = await call('DELETE', '/api/licenses', leaver.key, { ids: [id] });
      if (d.status === 200 && d.json.removed?.includes(id)) { deleted.licenses.add(id); reached('leaver deletes a licence'); }
    },
    leaverGrant: async () => {
      if (!leaver.key) return;
      const ids = assocIdsUnder(S(leaver.key));
      if (!ids.length) return;
      const id = pick(rand, ids);
      const g = await call('PUT', `/api/records/${id}/disclosure`, leaver.key, grantForTest(assoc.plain.get(id), ['name', 'bred-by']));
      if (g.status === 200) reached('leaver changes sharing');
    },
    leaverDeletesNotice: async () => {
      if (!leaver.key) return;
      const mine = [...assoc.notices].filter((n) => db.prepare('SELECT holder_key FROM license_notices WHERE record_id = ? AND ref = ?').get(...n.split('|'))?.holder_key === S(leaver.key));
      if (!mine.length) return;
      const [id, ref] = pick(rand, mine).split('|');
      const d = await call('DELETE', `/api/records/${id}/license-notices/${ref}`, leaver.key);
      if (d.status === 200) reached('leaver deletes a notice');
    },
    leaverOffer: async () => {
      if (!leaver.key) return;
      const cur = await call('GET', '/api/records', leaver.key);
      if (cur.status !== 200 || !cur.json.length) return;
      const src = pick(rand, cur.json);
      const offerKey = randomBytes(32);
      const o = await call('POST', '/transfers', leaver.key, { sourceRecord: src.id, toHandle: handleTagFor(key(rand), 'lab@example.test'),
        sealedOffer: sealOfferForTest(offerFromRecord(src, {}), offerKey, src.id, src.recordFingerprint) });
      if (o.status === 200) { third.offers.push({ id: o.json.transferId, code: o.json.claimCode, offerKey, byAssoc: false }); reached('leaver offers a delivery'); }
    },
    leaverClaims: async () => {
      // The leaver claims a delivery the association offered, with a second key of its own (the
      // delivery is under the leaver's moved key now, and nobody claims their own): VeilCore
      // can't tell that key from a buyer's (docs/reverse-a-key-change.md).
      if (!leaver.key) return;
      const open = third.offers.filter((o) => o.byAssoc && !third.claims.has(o.id));
      if (!open.length) return;
      const o = pick(rand, open);
      const L2 = key(rand);
      const c = await call('POST', `/transfers/${o.id}/claim`, L2, { claimCode: o.code });
      if (c.status === 200) {
        assert.ok(!third.claims.has(o.id), `I2: delivery ${o.id} claimed twice`);
        const row = db.prepare('SELECT claimed_at FROM transfers WHERE id = ?').get(o.id);
        third.claims.set(o.id, { by: S(L2), key: L2, at: row.claimed_at, offerKey: o.offerKey, arrival: null, receipt: null });
        noteAttestation(o.id);
        reached('leaver claims a delivery');
      }
    },
    leaverRoyalty: async () => {
      if (!leaver.key) return;
      const obligation = key(rand);
      const p = await call('POST', '/lineage/obligations', leaver.key, { record: theirs.recordFingerprint, obligation });
      if (p.status === 200) third.royalties.push({ obligation, beneficiary: p.json.beneficiary, accepted: false, byAssoc: false });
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
      reached('reversal of a leaver');
      if (third.attest.size) reached('a claimant’s note through a restore');
      checkUnrestored(rev.json);
      leaver.key = null;
      if (leaver.movedFrom !== assoc.key) { leaver.copy = null; return; }
      // Everything is back under the old key before the association finishes (I1, strong).
      allLiveUnder(assoc.key, 'after the reversal');
      // It finishes now, or a few steps later. What couldn't go back, the operator deals with
      // first, as the procedure says (docs/reverse-a-key-change.md), most of the time.
      finishing = { A, av, staged: false };
      // Sometimes its app had staged everything for A already (it started before the leaver
      // struck), and finishes with one request (finishIfMoved).
      if (rand() < 0.4) {
        assert.equal(await stageAll(assoc.key, assoc.vault, A, av), 200);
        finishing.staged = true;
        reached('the association finishes with one request');
      }
      if (rev.json.notRestored && rand() < 0.8) for (let i = 0; i < 3; i++) await actions.putBack();
      if (rand() < 0.5) await actions.assocFinishes();
    },
    assocFinishes: async () => {
      if (!finishing) return;
      const { A, av } = finishing;
      // Not while a copy kept for its old key is open: it can go back only under that key.
      const kept = db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored WHERE for_key = ? AND closed_at IS NULL').get(S(assoc.key)).n;
      let st;
      if (finishing.staged) {
        const m = await call('POST', '/api/holder/move', assoc.key, { to: A });
        st = m.status === 409 && m.json.code === 'not-staged' ? await changeKeys(assoc.key, assoc.vault, A, av) : m.status === 423 ? m.json.code : m.status;
      } else {
        st = await changeKeys(assoc.key, assoc.vault, A, av);
        if (st === 423) st = (await call('POST', '/api/holder/move', assoc.key, { to: A })).json.code;
      }
      say(`association finishes -> ${st}`);
      if (kept) {
        assert.equal(st, 'kept-copies', 'the association can’t finish while a copy is kept for its old key');
        reached('finish waits for a kept copy');
        return;
      }
      assert.equal(st, 200, 'the association can finish after a reversal');
      finishing = null;
      assoc.key = A;
      assoc.vault = av;
      assoc.vaults.push(av);
      assoc.inControl = true;
      leaver.copy = null;
      await resaveAll('after the reversal and finishing');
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
        deletedSinceMove.length = 0;
        assoc.key = N;
        assoc.vault = nv;
        assoc.vaults.push(nv);
      }
    },
    mistakenReversal: async () => {
      if (!assoc.prev || mistake || !assoc.inControl) return;
      const X = key(rand);
      const rev = await reverse(assoc.prev.key, X);
      say(`mistaken reversal -> ${rev.status}`);
      if (rev.status !== 200) return;
      reached('mistaken reversal');
      checkUnrestored(rev.json);
      mistake = { from: assoc.prev.key, to: assoc.key, rid: reversalIdOf(assoc.prev.key) };
      assoc.inControl = false;
      // What the association deleted under its new key stays deleted during the hold, though the
      // restore takes the tombstone's key away (I8; ninth review: a restore released it).
      for (const [tbl, id] of deletedSinceMove) {
        const Z = key(rand);
        const st = tbl === 'records'
          ? await saveAs(Z, vaultKeyFor(Z), await makeRecord(tag, rand, { id }))
          : await saveLicence(Z, vaultKeyFor(Z), id, 'taken');
        if (!off.has('I8')) assert.notEqual(holderOf(tbl, id), S(Z), `I8: ${tbl} id ${id}, deleted since the change, taken during the hold (${st})`);
        reached('reuse of an id deleted since the change, during a hold, refused');
      }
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
      reached('undo');
      if (third.attest.size) reached('a claimant’s note through a restore');
      checkUnrestored(u.json);
      // While a copy is kept for the key the undo gave everything back to (live, not held), that
      // key can't change keys either.
      if (u.json.notRestored) {
        const w = await call('POST', '/api/holder/move', mistake.to, { to: key(rand) });
        assert.equal(w.json.code, 'kept-copies', `a live key with a kept copy moved on: ${JSON.stringify(w.json)}`);
        reached('a live key waits for its kept copy');
      }
      // What the undo couldn't put back, the operator deals with now, most of the time.
      if (u.json.notRestored && rand() < 0.8) for (let i = 0; i < 3; i++) await actions.putBack();
      assoc.inControl = true;
      assoc.prev = { key: mistake.from, vault: assoc.prev.vault };
      mistake = null;
      allLiveUnder(assoc.key, 'after the undo');
      await resaveAll('after the undo');
    },
    releaseMistake: async () => {
      // The operator releases the hold instead of undoing: a decision that ends the dispute, and
      // the undo with it (docs/reverse-a-key-change.md). What the association made under its new
      // key stays kept aside (quarantine, 30 days), never lost while kept; the association is out
      // of this run from here.
      if (!mistake || rand() < 0.5) return;
      const r = await op('/admin/holder/move/hold/release', { from: S(mistake.from), note: 'property test' });
      if (r.status !== 200) return;
      say('release');
      reached('release');
      ended = true;
      mistake = null;
    },
    offer: async () => {
      if (!assoc.inControl || !assoc.plain.size) return;
      const cur = await call('GET', '/api/records', assoc.key);
      if (cur.status !== 200 || !cur.json.length) return;
      const src = pick(rand, cur.json);
      const offerKey = randomBytes(32);
      const o = await call('POST', '/transfers', assoc.key, { sourceRecord: src.id, toHandle: handleTagFor(key(rand), 'lab@example.test'),
        sealedOffer: sealOfferForTest(offerFromRecord(src, {}), offerKey, src.id, src.recordFingerprint) });
      if (o.status === 200) {
        third.offers.push({ id: o.json.transferId, code: o.json.claimCode, offerKey, byAssoc: true });
        assoc.offers.add(o.json.transferId);
      }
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
        third.claims.set(o.id, { by: S(T), key: T, at: row.claimed_at, offerKey: o.offerKey, arrival: null, receipt: null });
        noteAttestation(o.id);
        reached('claim');
      }
    },
    arrival: async () => {
      if (!third.claims.size) return;
      const [id, c] = pick(rand, [...third.claims]);
      const a = await call('POST', `/transfers/${id}/custody`, c.key, { arrival: sealCustodyForTest({ condition: `ok ${rand()}` }, c.offerKey, id, 'arrival') });
      if (a.status === 200) c.arrival = db.prepare('SELECT arrival_custody_sealed FROM transfers WHERE id = ?').get(id).arrival_custody_sealed;
    },
    receipt: async () => {
      // A lab's signed receipt on a claimed delivery, as the receipt route stores it.
      if (!third.claims.size) return;
      const [id, c] = pick(rand, [...third.claims]);
      c.receipt = `att-${tag}-${(serial++).toString(36)}`;
      db.prepare('UPDATE transfers SET receipt_attestation_id = ? WHERE id = ?').run(c.receipt, id);
      reached('receipt');
    },
    royaltyPropose: async () => {
      if (!assoc.inControl) return;
      const obligation = key(rand);
      const p = await call('POST', '/lineage/obligations', assoc.key, { record: theirs.recordFingerprint, obligation });
      if (p.status === 200) third.royalties.push({ obligation, beneficiary: p.json.beneficiary, accepted: false, byAssoc: true });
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
      const now = holderOf('records', [...assoc.plain.keys()][0] ?? '');
      if (!third.plan) {
        if (!now) return;
        const sub = `sub_${tag}`;
        db.prepare(`INSERT INTO billing_plans (subscription_id, holder_key, plan, status, occurred_at, updated_at) VALUES (?, ?, 'grower', 'active', 1, 1)`).run(sub, now);
        const who = assoc.inControl && now === S(assoc.key) ? 'assoc' : leaver.key && now === S(leaver.key) ? 'leaver' : 'other';
        third.plan = { sub, plan: 'grower', status: 'active', who, buyer: now };
        if (who === 'leaver') reached('plan bought by the leaver');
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
    reuseId: async () => {
      // Someone tries an id that must stay reserved: deleted for good, or removed by a restore
      // while its copy is kept. I8: never taken.
      // What a restore set aside is found from the quarantine (kept as long as the reservation),
      // not from the reservations themselves, so a restore that forgets to reserve is caught.
      const reserved = db.prepare(`SELECT DISTINCT tbl, json_extract(row_json, '$.id') AS id FROM holder_move_quarantine
        WHERE tbl IN ('records', 'licenses') AND json_extract(row_json, '$.id') LIKE ?`).all(`${tag}-%`).map((r) => [r.tbl, r.id]);
      const pool = [...[...deleted.records].map((id) => ['records', id]), ...[...deleted.licenses].map((id) => ['licenses', id]), ...reserved];
      if (!pool.length) return;
      const [tbl, id] = pick(rand, pool);
      const actor = pick(rand, [unrelated, leaver.key, key(rand)].filter(Boolean));
      const before = holderOf(tbl, id);
      const viaDating = tbl === 'records' && rand() < 0.4;
      const st = viaDating
        ? (await call('PUT', '/api/records/dating', actor, [{ id, recordFingerprint: (await makeRecord(tag, rand)).recordFingerprint }])).status
        : tbl === 'records'
          ? await saveAs(actor, vaultKeyFor(actor), await makeRecord(tag, rand, { id }))
          : await saveLicence(actor, vaultKeyFor(actor), id, 'reused');
      if (viaDating) reached('reuse through the dating route refused');
      const after = holderOf(tbl, id);
      if (!off.has('I8')) assert.ok(after === before || after !== S(actor), `I8: ${tbl} id ${id} taken by another key (${st})`);
      reached(reserved.some(([t, i]) => t === tbl && i === id) ? 'reuse of a restore-reserved id refused' : 'reuse of a deleted id refused');
    },
    takeProofCode: async () => {
      // Someone saves the association's proof code under a new id. I8: never taken.
      if (!assoc.plain.size) return;
      const p = pick(rand, [...assoc.plain.values()]);
      const Z = key(rand);
      const copy = { ...p, id: `${tag}-Z${(serial++).toString(36)}` };
      await saveAs(Z, vaultKeyFor(Z), copy);
      if (!off.has('I8')) assert.equal(holderOf('records', copy.id), undefined, `I8: proof code of ${p.id} taken under a new id`);
      reached(mistake ? 'proof code take refused during a hold' : 'proof code take refused');
    },
    intruder: async () => {
      // A row takes one of the association's ids behind the registry's back while the leaver
      // holds it, so the reversal can't put it back: kept aside (I5), never dropped.
      if (!leaver.key || leaver.movedFrom !== assoc.key) return;
      const ids = assocIdsUnder(S(leaver.key)).filter((id) => !intruded.has(id));
      if (!ids.length) return;
      const id = pick(rand, ids);
      const raw = key(rand);
      db.prepare('UPDATE records SET holder_key = ? WHERE id = ?').run(S(raw), id);
      intruded.set(id, { raw, stored: S(raw) });
      third.attest.delete(id);
      reached('intruder');
      say(`intruder takes ${id}`);
    },
    putBack: async () => {
      // The operator puts a kept copy back: sometimes while its place is still taken (refused,
      // nothing changes), sometimes after the taker deleted it through the API (refused for good:
      // the id is deleted; the operator closes it), otherwise after moving the stray row aside by
      // hand. What it must answer is worked out from the copy's key, not taken from the answer.
      for (const [id, z] of intruded) {
        const seq = unrestoredSeq('records', id);
        if (seq === undefined || z.gone) continue;
        const forKey = db.prepare('SELECT for_key FROM holder_move_unrestored WHERE seq = ?').get(seq).for_key;
        const m = movedOf.get(forKey);
        const keyCode = m ? (m.by_operator ? 'reversed-since' : 'moved-on') : null;
        const how = rand();
        const stray = db.prepare('SELECT * FROM records WHERE id = ?').get(id);
        const closeIt = async (why) => {
          const logged = closesLogged();
          assert.equal((await call('POST', `/admin/holder/move/unrestored/${seq}/close`, undefined, { note: 'no token' })).status, 401);
          const c = await op(`/admin/holder/move/unrestored/${seq}/close`, { note: `property test: ${why}` });
          assert.equal(c.status, 200, JSON.stringify(c.json));
          assert.equal(unrestoredSeq('records', id), undefined);
          // Logged once, with the id; its id free again; a second close changes nothing.
          assert.equal(closesLogged(), logged + 1, 'a close is logged once');
          // Its own hold is over; only a later restore's dated reservation may remain on the id.
          assert.notEqual(reservedOf('records', id), Number.MAX_SAFE_INTEGER, 'a closed copy’s id is free again');
          assert.ok((reservedOf('records', id) ?? 0) <= Date.now() + 30 * 86_400_000, 'what is left reserved ends within 30 days');
          assert.equal((await op(`/admin/holder/move/unrestored/${seq}/close`, { note: 'again' })).json.already, true);
          assert.equal(closesLogged(), logged + 1, 'a second close isn’t logged again');
          // A closed copy never goes back.
          const again = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'property test' });
          assert.equal(again.json.code, 'closed', JSON.stringify(again.json));
          z.gone = true;
          reached('kept copy closed');
        };
        if (how < 0.25 && stray) {
          const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'property test' });
          assert.equal(p.status, 409, `put-back over a taken place: ${JSON.stringify(p.json)}`);
          assert.equal(p.json.code, keyCode ?? 'still-taken');
          assert.deepEqual(db.prepare('SELECT * FROM records WHERE id = ?').get(id), stray, 'put-back changed the row that has the place');
          reached(keyCode ? `put-back refused: ${keyCode}` : 'put-back refused while taken');
          if (keyCode) await closeIt(keyCode);
          return;
        }
        if (how < 0.45 && stray?.holder_key === z.stored) {
          const d = await call('DELETE', '/api/records', z.raw, { ids: [id] });
          assert.equal(d.status, 200);
          const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'property test' });
          assert.equal(p.status, 409, `put-back over a deleted id: ${JSON.stringify(p.json)}`);
          assert.equal(p.json.code, keyCode ?? 'deleted');
          assert.equal(holderOf('records', id), undefined);
          reached(`put-back refused: ${keyCode ?? 'deleted since'}`);
          await closeIt(keyCode ?? 'deleted');
          return;
        }
        db.prepare('DELETE FROM records WHERE id = ? AND holder_key = ?').run(id, z.stored);
        // The place is free now, and the copy still kept: nobody else can take its id meanwhile (I8),
        // and its reservation has no end date while it is open.
        assert.equal(reservedOf('records', id), Number.MAX_SAFE_INTEGER, 'an open copy’s id is reserved with no end date');
        if (!off.has('I8')) {
          const Y = key(rand);
          await saveAs(Y, vaultKeyFor(Y), await makeRecord(tag, rand, { id }));
          assert.notEqual(holderOf('records', id), S(Y), `I8: the id ${id} of a kept copy taken while the place was free`);
          reached('a kept copy’s id refused while its place is free');
        }
        const p = await op(`/admin/holder/move/unrestored/${seq}/put-back`, { note: 'property test' });
        if (keyCode) {
          assert.equal(p.status, 409, JSON.stringify(p.json));
          assert.equal(p.json.code, keyCode);
          assert.equal(holderOf('records', id), undefined);
          reached(`put-back refused: ${keyCode}`);
          await closeIt(keyCode);
          return;
        }
        assert.equal(p.status, 200, `the kept copy of ${id} goes back once its id is free: ${JSON.stringify(p.json)}`);
        assert.equal(holderOf('records', id), forKey, 'a kept copy goes back under the key it was kept for');
        assert.equal(unrestoredSeq('records', id), undefined, 'a copy put back is no longer kept');
        assert.notEqual(reservedOf('records', id), Number.MAX_SAFE_INTEGER, 'a copy put back no longer holds its id');
        assert.ok((reservedOf('records', id) ?? 0) <= Date.now() + 30 * 86_400_000, 'what is left reserved ends within 30 days');
        unrestoredSeen--;
        intruded.delete(id);
        reached(z.undo ? 'put-back of an undo’s copy, under a live key' : 'put-back');
        return;
      }
    },
    intruderOnUndo: async () => {
      // During a mistaken reversal's hold, a row takes the id of a record the association made
      // under its new key (the reversal set it aside), behind the registry's back: the undo
      // can't put it back, and keeps it for the new key, which is live and not held.
      if (!mistake) return;
      const ids = db.prepare("SELECT DISTINCT json_extract(row_json, '$.id') AS id FROM holder_move_before WHERE reversal_id = ? AND tbl = 'records'")
        .all(mistake.rid).map((r) => r.id).filter((id) => assoc.plain.has(id) && !holderOf('records', id) && !intruded.has(id));
      if (!ids.length) return;
      const id = pick(rand, ids);
      const raw = key(rand);
      db.prepare("INSERT INTO records (id, holder_key, body, updated_at, first_seen) VALUES (?, ?, '{}', 1, 1)").run(id, S(raw));
      intruded.set(id, { raw, stored: S(raw), undo: true });
      third.attest.delete(id);
      reached('intruder during a hold');
      say(`intruder takes ${id} during the hold`);
    },
    labUpload: async () => {
      // A lab's upload, counted against its receiving key (lineage/lab-results.mjs).
      if (!assoc.inControl) return;
      const id = `LR-${tag}-${(serial++).toString(36)}`;
      db.prepare("INSERT INTO lab_results (id, transfer_id, size, sha256, created_at, receiver) VALUES (?, 'TR-x', 1, ?, ?, ?)")
        .run(id, createHash('sha256').update(id).digest('hex'), Date.now(), S(assoc.key));
      tracked.lab.add(id);
    },
    timestampUsage: async () => {
      // A per-record timestamp counted against the key's daily allowance (lineage/record-stamps.mjs).
      if (!assoc.inControl) return;
      const url = `https://tsa.example/${tag}/${(serial++).toString(36)}`;
      db.prepare('INSERT INTO record_timestamp_usage (tsa_url, holder, at) VALUES (?, ?, ?)').run(url, S(assoc.key), Date.now());
      tracked.tsa.add(url);
    },
    assocResaves: async () => {
      if (!assoc.inControl) return;
      await resaveAll('when the holder saves again');
    },
  };
  const names = Object.keys(actions);
  for (const n of names) assert.ok(WEIGHTS[n], `no weight for ${n}`);
  const total = names.reduce((a, n) => a + WEIGHTS[n], 0);
  const pickStep = () => {
    let x = rand() * total;
    for (const n of names) if ((x -= WEIGHTS[n]) < 0) return n;
    return names[names.length - 1];
  };

  const checkUnrestored = (answer) => {
    const n = Object.values(answer.notRestored ?? {}).reduce((a, b) => a + b, 0);
    const now = unrestoredCount();
    // I5: what couldn't go back is kept, by exactly the count reported.
    if (!off.has('I5')) assert.equal(now, unrestoredSeen + n, `I5: unrestored kept ${now - unrestoredSeen}, reported ${n}`);
    unrestoredSeen = now;
  };
  /** I1, strong: everything the association saved is live under `k`, or kept aside as unrestored
   * because a row took its id behind the registry's back (the intruder step). */
  const allLiveUnder = (k, when) => {
    if (off.has('I1')) return;
    for (const id of assoc.plain.keys()) {
      if (intruded.has(id) && keptAside('records', id)) continue;
      assert.equal(holderOf('records', id), S(k), `I1: record ${id} not live under the holder's key ${when}`);
    }
    for (const id of assoc.licPlain.keys()) {
      assert.equal(holderOf('licenses', id), S(k), `I1: licence ${id} not live under the holder's key ${when}`);
    }
  };

  /** I9: everything the holder in control has live can be saved again: no tombstone, nothing refused. */
  const resaveAll = async (when) => {
    if (off.has('I9')) return;
    for (const [tbl, ids] of [['records', assoc.plain.keys()], ['licenses', assoc.licPlain.keys()]]) {
      const cur = await call('GET', `/api/${tbl}`, assoc.key);
      assert.equal(cur.status, 200, `I9: can't read ${tbl} ${when}`);
      const mine = new Set([...ids].filter((id) => holderOf(tbl, id) === S(assoc.key)));
      if (!mine.size) continue;
      const r = await call('PUT', `/api/${tbl}`, assoc.key, cur.json);
      assert.equal(r.status, 200, `I9: ${tbl} can't be saved again ${when}: ${JSON.stringify(r.json)}`);
      const refused = (r.json.rejected ?? []).filter((x) => mine.has(x.id));
      assert.deepEqual(refused, [], `I9: the holder's own ${tbl} refused ${when}: ${JSON.stringify(refused)}`);
    }
    reached('holder saves everything again');
  };

  const invariants = () => {
    // I1: nothing the holder saved is lost.
    for (const [tbl, ids] of [['records', assoc.plain.keys()], ['licenses', assoc.licPlain.keys()]]) {
      for (const id of ids) {
        const live = db.prepare(`SELECT 1 FROM ${tbl} WHERE id = ?`).get(id);
        if (!off.has('I1')) assert.ok(live || keptSomewhere(tbl, id), `I1: ${tbl} ${id} is lost`);
      }
    }
    if (assoc.inControl) allLiveUnder(assoc.key, 'while it is in control');
    // I9 (the cheap part, every step): nothing the holder in control has live is tombstoned.
    if (assoc.inControl && !off.has('I9')) {
      for (const [tbl, tomb, ids] of [['records', 'record_tombstones', assoc.plain.keys()], ['licenses', 'license_tombstones', assoc.licPlain.keys()]]) {
        for (const id of ids) {
          if (holderOf(tbl, id) !== S(assoc.key)) continue;
          assert.ok(!db.prepare(`SELECT 1 FROM ${tomb} WHERE id = ?`).get(id), `I9: the holder's live ${tbl} ${id} has a tombstone`);
        }
      }
    }
    // I10: everything under the holder's key opens with its one current vault key, and only that
    // (tenth review: a copy put back under a newer key stayed sealed for the old one).
    if (assoc.inControl && !off.has('I10')) {
      const kid = kidOf(assoc.vault);
      for (const tbl of ['records', 'licenses']) {
        for (const row of db.prepare(`SELECT id, body FROM ${tbl} WHERE holder_key = ?`).all(S(assoc.key))) {
          let box;
          try { box = JSON.parse(row.body).sealed; } catch { box = undefined; }
          assert.equal(box?.kid, kid, `I10: ${tbl} ${row.id} under the holder's key isn't sealed for its vault key`);
        }
      }
    }
    // I11: what only follows the holder's key (a lab's uploads, the timestamp allowance, the
    // tombstones of what it deleted) is under its key whenever it is in control.
    if (assoc.inControl && !off.has('I11')) {
      for (const id of tracked.lab) assert.equal(db.prepare('SELECT receiver FROM lab_results WHERE id = ?').get(id)?.receiver, S(assoc.key), `I11: lab upload ${id} isn't under the holder's key`);
      for (const u of tracked.tsa) assert.equal(db.prepare('SELECT holder FROM record_timestamp_usage WHERE tsa_url = ?').get(u)?.holder, S(assoc.key), `I11: timestamp usage ${u} isn't under the holder's key`);
      for (const id of tracked.tombRecords) {
        const row = db.prepare('SELECT holder_key FROM record_tombstones WHERE id = ?').get(id);
        if (row) assert.equal(row.holder_key, S(assoc.key), `I11: the tombstone of record ${id} isn't under the holder's key`);
      }
      for (const id of tracked.tombLicences) assert.equal(db.prepare('SELECT holder_key FROM license_tombstones WHERE id = ?').get(id)?.holder_key, S(assoc.key), `I11: the tombstone of licence ${id} isn't under the holder's key`);
    }
    // I6: as the holder saved it, while it is in control.
    if (assoc.inControl && !off.has('I6')) {
      for (const [id, p] of assoc.plain) {
        if (intruded.has(id)) continue;
        const inside = openWithAny('records', id, assoc.vaults);
        assert.ok(inside, `I6: record ${id} doesn't open with the holder's vault keys`);
        assert.equal(inside.notes, p.notes, `I6: record ${id} isn't as the holder saved it`);
      }
      for (const [id, terms] of assoc.licPlain) {
        const inside = openWithAny('licenses', id, assoc.vaults);
        assert.ok(inside, `I6: licence ${id} doesn't open with the holder's vault keys`);
        assert.equal(inside.terms, terms, `I6: licence ${id} isn't as the holder saved it`);
      }
      for (const [id, show] of assoc.grants) {
        if (intruded.has(id)) continue;
        const row = db.prepare('SELECT holder_key, show FROM disclosure_grants WHERE record_id = ?').get(id);
        assert.deepEqual({ ...row }, { holder_key: S(assoc.key), show }, `I6: sharing of ${id} isn't as the holder saved it`);
      }
      for (const n of assoc.notices) {
        const [id, ref] = n.split('|');
        if (intruded.has(id)) continue;
        const row = db.prepare('SELECT holder_key FROM license_notices WHERE record_id = ? AND ref = ?').get(id, ref);
        assert.equal(row?.holder_key, S(assoc.key), `I6: notice ${ref.slice(0, 6)} on ${id} isn't the holder's`);
      }
      for (const id of assoc.offers) {
        const row = db.prepare('SELECT from_holder FROM transfers WHERE id = ?').get(id);
        assert.equal(row?.from_holder, S(assoc.key), `I6: delivery ${id} the holder offered isn't its`);
      }
      for (const r of third.royalties.filter((x) => x.byAssoc)) {
        const row = db.prepare('SELECT beneficiary_key FROM obligations_v2 WHERE record = ? AND obligation = ?').get(theirs.recordFingerprint, r.obligation);
        if (row) assert.equal(row.beneficiary_key, S(assoc.key), `I6: royalty ${r.obligation.slice(0, 8)} the holder proposed isn't its`);
      }
    }
    // I7: a claimant's note in the holder's record, as they wrote it.
    if (!off.has('I7')) {
      for (const [id, a] of third.attest) {
        const row = attestationOf(id);
        if (row) assert.equal(row.a, a, `I7: the claimant's note in ${id} changed`);
      }
    }
    // I3: a third party's columns as they left them.
    for (const [id, c] of off.has('I3') ? [] : third.claims) {
      const row = db.prepare('SELECT claimed_by, claimed_at, arrival_custody_sealed, receipt_attestation_id FROM transfers WHERE id = ?').get(id);
      assert.ok(row, `I3: delivery ${id} gone`);
      assert.equal(row.claimed_by, c.by, `I3: delivery ${id} claim reverted`);
      assert.equal(row.claimed_at, c.at, `I3: delivery ${id} claim time reverted`);
      if (c.arrival) assert.equal(row.arrival_custody_sealed, c.arrival, `I3: delivery ${id} arrival details reverted`);
      if (c.receipt) assert.equal(row.receipt_attestation_id, c.receipt, `I3: delivery ${id} receipt reverted`);
    }
    for (const r of off.has('I3') ? [] : third.royalties.filter((x) => x.accepted)) {
      const row = db.prepare('SELECT status FROM obligations_v2 WHERE record = ? AND obligation = ?').get(theirs.recordFingerprint, r.obligation);
      assert.equal(row?.status, 'open', `I3: accepted royalty ${r.obligation.slice(0, 8)} reverted`);
    }
    if (third.plan && !off.has('I3')) {
      const row = db.prepare('SELECT plan, status FROM billing_plans WHERE subscription_id = ?').get(third.plan.sub);
      assert.deepEqual({ ...row }, { plan: third.plan.plan, status: third.plan.status }, 'I3: the payment provider’s plan reverted');
    }
    // I4: every row of this run belongs to a live key (own) or has a live party (shared).
    for (const tbl of off.has('I4') ? [] : ['records', 'licenses', 'disclosure_grants', 'license_notices', 'record_tombstones', 'license_tombstones']) {
      const idCol = tbl === 'disclosure_grants' || tbl === 'license_notices' ? 'record_id' : 'id';
      for (const row of db.prepare(`SELECT ${idCol} AS id, holder_key FROM ${tbl} WHERE ${idCol} LIKE ?`).all(`${tag}-%`)) {
        // A tombstone a restore keeps names the key that deleted it: it only reserves the id.
        if (tbl.endsWith('_tombstones')) continue;
        assert.ok(liveKey(row.holder_key), `I4: a ${tbl} row of this run (${row.id}) names a retired key`);
      }
    }
    for (const o of off.has('I4') ? [] : third.offers) {
      const row = db.prepare('SELECT from_holder, claimed_by FROM transfers WHERE id = ?').get(o.id);
      if (row) assert.ok(liveKey(row.from_holder) || liveKey(row.claimed_by), `I4: delivery ${o.id} has no live party`);
    }
    for (const r of off.has('I4') ? [] : third.royalties) {
      const row = db.prepare('SELECT beneficiary_key FROM obligations_v2 WHERE record = ? AND obligation = ?').get(theirs.recordFingerprint, r.obligation);
      // A royalty's parties: its beneficiary, and the holder of the record it is on.
      if (row) assert.ok(liveKey(row.beneficiary_key) || liveKey(S(holderP)), `I4: royalty ${r.obligation.slice(0, 8)} has no live party`);
    }
    if (third.plan && !off.has('I4')) {
      const row = db.prepare('SELECT holder_key FROM billing_plans WHERE subscription_id = ?').get(third.plan.sub);
      if (third.plan.who === 'assoc') {
        // The holder's plan is with the holder whenever it is in control. (During a mistaken
        // reversal's hold, a plan it bought after its own change stays with its new key, which
        // the undo gives back.)
        if (assoc.inControl) assert.equal(row.holder_key, S(assoc.key), 'I4: the plan isn’t with the key in control');
      }
      // A plan the leaver bought stays with the leaver's key, never handed to the holder.
      if (third.plan.who === 'leaver') assert.equal(row.holder_key, third.plan.buyer, 'I4: the leaver’s plan moved');
    }
    // I5: the unrestored table never shrinks but by a put-back.
    if (!off.has('I5')) assert.ok(unrestoredCount() >= unrestoredSeen, 'I5: an unrestored row was dropped');
  };

  invariants();
  for (let i = 0; i < steps && !ended; i++) {
    const name = pickStep();
    say(name);
    await actions[name]();
    invariants();
  }
  return log;
};

const STEPS = Number(process.env.PROPERTY_STEPS ?? 30);
const runSeed = async (seed) => {
  const log = [];
  try {
    await run(seed, STEPS, log);
  } catch (e) {
    e.message = `seed ${seed} (PROPERTY_SEED=${seed}): ${e.message}\n  steps: ${log.join(' | ')}`;
    throw e;
  }
};

// Seeds that once failed while this was built, kept as named tests (their steps are as the
// generator draws them now; what each once caught is noted).
// 22: a royalty proposed after a move and accepted, then a mistaken reversal, removed it (fixed:
// actedOnByOthers in holder-move-restore.js).
const FAILED_ONCE = [22];
for (const seed of FAILED_ONCE) test(`property seed ${seed}`, () => runSeed(seed));

/**
 * How often, at least, each path is reached per 1000 runs. Each is about a third of what the
 * generator reached on 4 Dec 2026, tenth review (the sweep prints the counts), so a change that
 * stops it reaching a path fails. A put-back refused as moved-on has no floor: an open copy now
 * stops its key moving on, so it isn't reached.
 */
const REACH_PER_1000 = {
  'a claimant’s note through a restore': 5,
  'a kept copy’s id refused while its place is free': 9,
  'a live key waits for its kept copy': 2,
  'claim': 43,
  'finish waits for a kept copy': 2,
  'grant': 196,
  'holder saves everything again': 251,
  'intruder during a hold': 5,
  'intruder': 31,
  'kept copy closed': 3,
  'leaver changes sharing': 7,
  'leaver claims a delivery': 4,
  'leaver deletes a licence': 6,
  'leaver deletes a notice': 2,
  'leaver edits a licence': 7,
  'leaver edits a record': 17,
  'leaver moves': 98,
  'leaver offers a delivery': 11,
  'mistaken reversal': 87,
  'notice': 183,
  'plan bought by the leaver': 6,
  'proof code take refused during a hold': 12,
  'proof code take refused': 211,
  'put-back of an undo’s copy, under a live key': 1,
  'put-back refused while taken': 5,
  'put-back refused: deleted since': 3,
  'put-back': 7,
  'receipt': 4,
  'release': 5,
  'restore': 169,
  'restore: couldn’t put a row back': 12,
  'restore: kept a reserved row': 16,
  'restore: kept for others': 7,
  'restore: left a plan with the key that bought it': 10,
  'restore: removed rows': 65,
  'reuse of a deleted id refused': 58,
  'reuse of a restore-reserved id refused': 3,
  'reuse of an id deleted since the change, during a hold, refused': 13,
  'reuse through the dating route refused': 10,
  'reversal of a leaver': 47,
  'the association finishes with one request': 20,
  'undo': 34,
};

const only = process.env.PROPERTY_SEED;
const runs = Number(process.env.PROPERTY_RUNS ?? 2000);
test(only ? `property: seed ${only}` : `property: ${runs} seeded runs keep every invariant`, { timeout: 3_600_000 }, async () => {
  if (only) return runSeed(Number(only));
  for (const k of Object.keys(reach)) delete reach[k];
  for (let seed = 1; seed <= runs; seed++) await runSeed(seed);
  console.log(`property reach over ${runs} runs:\n${Object.entries(reach).sort().map(([k, v]) => `  ${k}: ${v}`).join('\n')}`);
  if (runs < 500) return;
  const low = Object.entries(REACH_PER_1000).filter(([k, min]) => (reach[k] ?? 0) < (min * runs) / 1000).map(([k, min]) => `${k}: ${reach[k] ?? 0} < ${Math.ceil((min * runs) / 1000)}`);
  assert.deepEqual(low, [], 'the generator no longer reaches these paths often enough');
});
