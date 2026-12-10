// Mutants for changing keys (holder-move.js, holder-move-restore.js, server.js): each breaks one
// rule on purpose, and a test must fail. Run from the repository root:
//
//   node test/mutants/holder-move-mutants.mjs            every mutant, the property test alone
//   node test/mutants/holder-move-mutants.mjs --named    the named tests too (holder-move*.test.mjs)
//   node test/mutants/holder-move-mutants.mjs R3 B2      only these
//
// Each mutant edits the files in place and puts them back afterwards, even on Ctrl-C, so run it
// on a clean checkout. R1-R8 are the ninth review's mutants, K1-K9 the tenth's and V1-V11 the
// eleventh's (adapted where the code they changed was rewritten); B1-B23 are the builder's. A mutant whose text is no longer found is reported,
// not skipped silently.
//
// SPDX-License-Identifier: Apache-2.0

import { readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { join } from 'node:path';

const ROOT = process.cwd();
const MUTANTS = {
  R1: ['reserved record id not checked on the dating route', [
    ['server.js', "      if (holderMove.isReserved('records', item.id) && !holderOfId.get(item.id)) {", '      if (false) {']]],
  R2: ['reserved licence id not checked', [
    ['server.js', "else if (holderMove.isReserved('licenses', item.id)", "else if (false && holderMove.isReserved('licenses', item.id)"]]],
  R3: ['put-back goes ahead after the key moved on (sealed for the old key)', [
    ['holder-move.js', "        if (m) {\n          return { status: 409, error: 'the key it was kept for has changed keys since", "        if (false) {\n          return { status: 409, error: 'the key it was kept for has changed keys since"]]],
  R4: ['put-back overwrites the row that has the place', [
    ['holder-move-restore.js', "if (db.prepare(`SELECT 1 FROM ${tbl} WHERE ${whereKey(o)}`).get(...keyVals(o, row))) return { ok: false, code: 'still-taken'", "if (false) return { ok: false, code: 'still-taken'"],
    ['holder-move-restore.js', "db.prepare(`INSERT INTO ${tbl} (${cols.join(', ')})", "db.prepare(`INSERT OR REPLACE INTO ${tbl} (${cols.join(', ')})"]]],
  R5: ['reservation ends at once', [
    ['holder-move.js', 'reserveId.run(tbl, String(id), now + QUARANTINE_TTL_MS)', 'reserveId.run(tbl, String(id), now)']]],
  R6: ['deleting a licence leaves no tombstone', [
    ['server.js', '        tombstones.markLicence(id, holder, t);', '']]],
  R7: ['a reservation locks the rightful holder out after an undo', [
    ['holder-move-restore.js', '      if (RESERVE_IDS_OF.includes(t)) unreserve(t, row.id);\n      const set', '      if (RESERVE_IDS_OF.includes(t)) reserve(t, row.id);\n      const set'],
    ['server.js', "else if (holderMove.isReserved('records', item.id) && !holderOfId.get(item.id))", "else if (holderMove.isReserved('records', item.id))"]]],
  R8: ['a tombstone kept when the restore puts its id back', [
    ['holder-move-restore.js', 'if (o.reservesFor && (byTbl.get(o.reservesFor.table)?.has(JSON.stringify([now[o.key[0]]])) !== true))', 'if (o.reservesFor)']]],
  K1: ['put-back follows the chain and relabels the copy for the newest key (the round-9 rule)', [
    ['holder-move.js', "        if (m) {\n          return { status: 409, error: 'the key it was kept for has changed keys since", "        if (false) {\n          return { status: 409, error: 'the key it was kept for has changed keys since"],
    ['holder-move.js', "        const row = fromJson(u.row_json);\n        const res = restorer.putBackOne", "        const row = fromJson(u.row_json);\n        if (m) { let live = u.for_key; for (let i = 0; i < 50; i++) { const mm = movedTo.get(live); if (!mm) break; live = mm.to_key; } for (const c of ['holder_key', 'holder', 'from_holder']) if (row && row[c] === u.for_key) row[c] = live; }\n        const res = restorer.putBackOne"]]],
  K2: ['over-strict: put-back only while the key is held (refuses an undo copy under a live key)', [
    ['holder-move.js', '        if (m?.by_operator) {', '        if (m?.by_operator || !activeHold(u.for_key, now)) {']]],
  K3: ['put-back checks the record tombstones for every table (licence over a deleted licence id)', [
    ['holder-move-restore.js', '    const tomb = tombstoneOf[tbl];', "    const tomb = 'record_tombstones';"]]],
  K4: ['put-back leaves the kept copy listed (the alert never clears)', [
    ['holder-move.js', "        db.prepare('DELETE FROM holder_move_unrestored WHERE seq = ?').run(u.seq);", '        void u.seq;']]],
  K5: ['undo ends one millisecond after the reservations (>= to >)', [
    ['holder-move.js', 'if (now - r.done_at >= QUARANTINE_TTL_MS || !db.prepare', 'if (now - r.done_at > QUARANTINE_TTL_MS || !db.prepare']]],
  K6: ['a lab’s upload receiver no longer moves with the key', [
    ['holder-move.js', "  ['lab_results', 'receiver'],\n", '']]],
  K7: ['the move ignores rows with nothing staged (a copy put back after staging moves sealed for the old vault)', [
    ['holder-move.js', 'if (!s || !held || s.was_iv !== held.iv) { n++; continue; }', 'if (!s) continue; if (!held || s.was_iv !== held.iv) { n++; continue; }']]],
  K8: ['the daily timestamp count no longer moves with the key', [
    ['holder-move.js', "  ['record_timestamp_usage', 'holder'],\n", '']]],
  K9: ['deleted-licence tombstones no longer move with the key', [
    ['holder-move.js', "  ['license_tombstones', 'holder_key'],\n", '']]],
  V1: ['close leaves the id reserved for good', [
    ['holder-move.js', "        if (RESERVE_IDS_OF.includes(u.tbl) && typeof row?.id === 'string') endOpenHold(u.tbl, row.id, now);\n        log.run(now, 'unrestored-closed'", "        log.run(now, 'unrestored-closed'"]]],
  V2: ['close deletes the copy at once (no 30 days)', [
    ['holder-move.js', "db.prepare('UPDATE holder_move_unrestored SET closed_at = ? WHERE seq = ?').run(now, u.seq);", "db.prepare('DELETE FROM holder_move_unrestored WHERE seq = ? OR ? = 0').run(u.seq, now);"]]],
  V3: ['close not logged', [
    ['holder-move.js', "        log.run(now, 'unrestored-closed', u.for_key, u.for_key, JSON.stringify({ seq: u.seq, table: u.tbl, id: row?.id ?? null, note: note.trim() }));\n", '']]],
  V4: ['the wait applies only while the key is held (an undo’s copy under a live key unprotected)', [
    ['holder-move.js', '        if (kept > 0) {', '        if (kept > 0 && hold) {']]],
  V5: ['the sweep deletes closed copies at once', [
    ['holder-move.js', 'closedCopies: dropClosedCopies.run(now - CLOSED_COPY_TTL_MS).changes', 'closedCopies: dropClosedCopies.run(now + 1).changes']]],
  V6: ['the sweep also deletes open copies older than 30 days', [
    ['holder-move.js', "'DELETE FROM holder_move_unrestored WHERE closed_at IS NOT NULL AND closed_at < ?'", "'DELETE FROM holder_move_unrestored WHERE IFNULL(closed_at, at) < ?'"]]],
  V7: ['a kept copy’s id reserved for 30 days only, not while open', [
    ['holder-move.js', 'reserveId.run(u.tbl, u.row.id, WHILE_OPEN)', 'reserveId.run(u.tbl, u.row.id, now + QUARANTINE_TTL_MS)']]],
  V8: ['closing twice re-closes (restarts the 30 days, logs again)', [
    ['holder-move.js', "        if (u.closed_at) return { closed: true, already: true, deleteAfter: new Date(u.closed_at + CLOSED_COPY_TTL_MS).toISOString() };\n", '']]],
  V9: ['close needs no operator token', [
    ['server.js', "app.post('/admin/holder/move/unrestored/:seq/close', (req, res) => {\n  if (!requireOperator(req, res)) return;", "app.post('/admin/holder/move/unrestored/:seq/close', (req, res) => {"]]],
  V10: ['the wait looks at the new key, not the old one', [
    ['holder-move.js', '        const kept = openKeptFor.get(from).n;\n        if (kept > 0) {', '        const kept = openKeptFor.get(to).n;\n        if (kept > 0) {']]],
  V11: ['put-back leaves the id reserved', [
    ['holder-move.js', "        if (RESERVE_IDS_OF.includes(u.tbl) && row?.id) endOpenHold(u.tbl, row.id, now);\n        log.run(now, 'unrestored-put-back'", "        log.run(now, 'unrestored-put-back'"]]],
  B1: ['silent drop of a row that can’t go back', [
    ['holder-move-restore.js', "        unrestored.push({ tbl: t, row, reason: 'its key is taken by another row' });\n        continue;", '        continue;']]],
  B2: ['no overlay in the record JSON', [
    ['holder-move-restore.js', '          next[c] = overlayJson(next[c], now[c], paths);', '          void paths;']]],
  B3: ['kept rows left out of snapshots', [
    ['holder-move-restore.js', '      for (const row of rowsNaming(t, o, who)) out.push({ tbl: t, row });',
      "      for (const row of rowsNaming(t, o, who)) { if (Object.keys(o.holderCols).some((c) => typeof row[c] === 'string' && row[c] !== who) || o.actedOnByOthers?.(row, new Set([who]), holderOfRecord)) continue; out.push({ tbl: t, row }); }"]]],
  B4: ['every column put back, whoever owns it', [
    ['holder-move-restore.js', '          if (ours.has(owner)) {', '          if (true) {']]],
  B5: ['an accepted royalty counted as only the proposer’s', [
    ['holder-move-restore.js', '!!o.actedOnByOthers?.(now, mine, holderOfRecord)', 'false']]],
  B6: ['a proof code’s first-holder row removed (KH8-1)', [
    ['holder-move-restore.js', '          if (o.neverRemove) { keptReserved++; continue; }', '']]],
  B7: ['a tombstone released when its id isn’t put back', [
    ['holder-move-restore.js', '          if (o.reservesFor && (byTbl.get(o.reservesFor.table)?.has(JSON.stringify([now[o.key[0]]])) !== true)) { keptReserved++; continue; }', '']]],
  B8: ['ids a restore removes not reserved', [
    ['holder-move-restore.js', '      if (RESERVE_IDS_OF.includes(t)) reserve(t, row.id);', '']]],
  B9: ['what a key bought or counted after the copy handed to the holder', [
    ['holder-move-restore.js', '          if (had.has(nkOf(o, row))) db.prepare', '          if (true) db.prepare']]],
  B10: ['put-back over a tombstone (KH9-3)', [
    ['holder-move-restore.js', "    if (tomb && tableNames().has(tomb) && db.prepare(`SELECT 1 FROM ${tomb} WHERE id = ?`).get(row.id)) {", '    if (false) {']]],
  B11: ['put-back after a reversal by the operator (KH9-6)', [
    ['holder-move.js', '        if (m?.by_operator) {', '        if (false) {'],
    ['holder-move.js', "        if (m) {\n          return { status: 409, error: 'the key it was kept for has changed keys since", "        if (m && !m.by_operator) {\n          return { status: 409, error: 'the key it was kept for has changed keys since"]]],
  B12: ['an undo after 30 days, until the sweep (KH9-2)', [
    ['holder-move.js', 'if (now - r.done_at >= QUARANTINE_TTL_MS || !db.prepare', 'if (!db.prepare']]],
  B13: ['free-allowance counts follow every row (KH9-10)', [
    ['holder-move-restore.js', "  billing_counted: { kind: 'follow', onlyCopiedFollow: true,", "  billing_counted: { kind: 'follow',"],
    ['holder-move-restore.js', "  billing_free_corrections: { kind: 'follow', onlyCopiedFollow: true,", "  billing_free_corrections: { kind: 'follow',"]]],
  B14: ['the move goes ahead while a copy is kept for the key (KH10-2)', [
    ['holder-move.js', '        if (kept > 0) {', '        if (false) {']]],
  B15: ['a kept copy’s id not reserved when it is kept (KH10-5)', [
    ['holder-move.js', "      if (RESERVE_IDS_OF.includes(u.tbl) && typeof u.row?.id === 'string') reserveId.run(u.tbl, u.row.id, WHILE_OPEN);", '']]],
  B16: ['a closed copy stays on /alerts and keeps blocking the move', [
    ['holder-move.js', "  const unrestoredCount = db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored WHERE closed_at IS NULL');", "  const unrestoredCount = db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored');"],
    ['holder-move.js', "  const openKeptFor = db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored WHERE for_key = ? AND closed_at IS NULL');", "  const openKeptFor = db.prepare('SELECT COUNT(*) AS n FROM holder_move_unrestored WHERE for_key = ?');"]]],
  B17: ['a closed copy can still be put back', [
    ['holder-move.js', "        if (u.closed_at) return { status: 409, error: 'that copy was closed', code: 'closed' };", '']]],
  B18: ['a reservation can be shortened (KH11-3)', [
    ['holder-move.js', 'ON CONFLICT(tbl, id) DO UPDATE SET until = MAX(until, excluded.until)', 'ON CONFLICT(tbl, id) DO UPDATE SET until = excluded.until']]],
  B19: ['a restore drops an open kept copy’s reservation (KH11-3)', [
    ['holder-move.js', "  const unreserveId = { run: (tbl, id) => unreserveStmt.run(tbl, id, tbl, id) };", "  const unreserveId = { run: (tbl, id) => db.prepare('DELETE FROM holder_move_reserved WHERE tbl = ? AND id = ?').run(tbl, id) };"]]],
  B20: ['a hold released while a copy is kept for its key (KH11-1)', [
    ['holder-move.js', '      if (kept > 0) return { status: 409,', '      if (false) return { status: 409,']]],
  B21: ['no warning after a close', [
    ['server.js', "  if (holderMove.recentlyClosed() > 0) warnings.push('key-copy-closed');", '']]],
  B22: ['the close log lacks the record id', [
    ['holder-move.js', "JSON.stringify({ seq: u.seq, table: u.tbl, id: row?.id ?? null, note: note.trim() }));\n        return { closed: true,", "JSON.stringify({ seq: u.seq, table: u.tbl, note: note.trim() }));\n        return { closed: true,"]]],
  B23: ['closing or putting back a kept copy drops a later restore’s reservation on the same id', [
    ['holder-move.js', '    if (stillOwed.run(tbl, id, now, tbl, id).changes === 0) unreserveId.run(tbl, id);', '    unreserveId.run(tbl, id); void stillOwed; void now;']]],
};

const args = process.argv.slice(2);
const named = args.includes('--named');
const only = args.filter((a) => !a.startsWith('--'));
const files = ['server.js', 'holder-move.js', 'holder-move-restore.js'];
const originals = Object.fromEntries(files.map((f) => [f, readFileSync(join(ROOT, f), 'utf8')]));
const restore = () => { for (const f of files) writeFileSync(join(ROOT, f), originals[f]); };
process.on('SIGINT', () => { restore(); process.exit(130); });

const run = (testFiles) => {
  const r = spawnSync('node', ['--test', '--test-timeout=1800000', ...testFiles], {
    cwd: ROOT, encoding: 'utf8', env: { ...process.env, VEILCORE_OTS: 'off' }, maxBuffer: 256 * 1024 * 1024,
  });
  const out = `${r.stdout}${r.stderr}`;
  const why = /seed \d+ \(PROPERTY_SEED=\d+\): ([^\n]*)/.exec(out)?.[0] ?? /the generator no longer reaches[^\n]*/.exec(out)?.[0]
    ?? /^not ok \d+ - ([^\n]*)/m.exec(out)?.[1] ?? '';
  return { killed: r.status !== 0, why: why.slice(0, 160) };
};

const namedFiles = ['test/holder-move.test.mjs', 'test/holder-move-round3.test.mjs', 'test/holder-move-round4.test.mjs',
  'test/holder-move-round5.test.mjs', 'test/holder-move-round6.test.mjs', 'test/holder-move-round7.test.mjs',
  'test/holder-move-round8.test.mjs', 'test/holder-move-round9.test.mjs', 'test/holder-move-round9-billing.test.mjs',
  'test/holder-move-round10.test.mjs', 'test/holder-move-round11.test.mjs',
  'test/attack-holder-move.test.mjs', 'test/record-tombstones.test.mjs'];
let survived = 0;
try {
  for (const [id, [name, edits]] of Object.entries(MUTANTS)) {
    if (only.length && !only.includes(id)) continue;
    restore();
    let missing = '';
    for (const [f, a, b] of edits) {
      const s = readFileSync(join(ROOT, f), 'utf8');
      if (s.split(a).length !== 2) { missing = `text not found once in ${f}`; break; }
      writeFileSync(join(ROOT, f), s.replace(a, () => b));
    }
    if (missing) { console.log(`${id} ${name}: NOT APPLIED (${missing})`); survived++; continue; }
    const p = run(['test/holder-move-property.test.mjs']);
    const n = named ? run(namedFiles) : null;
    if (!p.killed && !(n?.killed)) survived++;
    console.log(`${id} ${name}: property ${p.killed ? `KILLED (${p.why})` : 'survived'}${n ? `; named ${n.killed ? `KILLED (${n.why})` : 'survived'}` : ''}`);
  }
} finally {
  restore();
}
process.exitCode = survived ? 1 : 0;
