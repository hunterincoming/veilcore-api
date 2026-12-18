// A prove request closes once the checker's own check passes (lineage/prove-requests.mjs,
// 18 Dec 2026). The registry can't tell a good answer from a bad one, so the checker's page,
// which reads the chain, closes it with a close token only that page holds. Until then wrong
// answers are still taken within the usual limits, so one can't lock out the right one; after,
// the holder's link answers nothing but a retry of the answer it closed on. No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import Database from 'better-sqlite3';
import { createProveRequests, PROVE_LIMITS, tokenHash } from '../lineage/prove-requests.mjs';
import { untilReady } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
const require = createRequire(import.meta.url);
const { app } = require('../server.js');
const hex = () => randomBytes(32).toString('hex');
const newToken = () => {
  const token = randomBytes(16).toString('base64url');
  return { token, hash: tokenHash(token) };
};

let base, server;
before(async () => {
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  await untilReady(base);
});
after(() => server.close());

const call = async (method, path, body) => {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { 'content-type': 'application/json', 'x-forwarded-for': `10.${randomBytes(3).join('.')}` },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return { status: res.status, json: await res.json() };
};

/** What the checker's browser does: a request with an answer token (for the link) and a close token (kept). */
const ask = async () => {
  const answer = newToken();
  const close = newToken();
  const r = await call('POST', '/prove-requests', { identity: hex(), challenge: hex(), answerTokenHash: answer.hash, closeTokenHash: close.hash });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  return { id: r.json.id, answer: answer.token, close: close.token };
};

test('/health lists prove-close-v1', async () => {
  assert.ok((await call('GET', '/health')).json.features.includes('prove-close-v1'));
});

test('wrong answers are still taken until the right one is checked; then the request closes and the link answers nothing new', async () => {
  const { id, answer, close } = await ask();
  // Someone with the link posts junk first: it is taken, and does not lock out the real answer.
  for (let i = 0; i < PROVE_LIMITS.maxAnswers - 1; i++) {
    assert.equal((await call('POST', `/prove-requests/${id}/answers`, { txId: hex(), token: answer })).status, 200);
  }
  const real = hex();
  assert.equal((await call('POST', `/prove-requests/${id}/answers`, { txId: real, token: answer })).status, 200);
  assert.equal((await call('GET', `/prove-requests/${id}`)).json.answers.length, PROVE_LIMITS.maxAnswers);

  // Only the checker's close token closes it, and only on one of its answers.
  assert.equal((await call('POST', `/prove-requests/${id}/close`, { txId: real, token: answer })).status, 403, 'the holder\'s link token can\'t close');
  assert.equal((await call('POST', `/prove-requests/${id}/close`, { txId: real })).status, 403);
  assert.equal((await call('POST', `/prove-requests/${id}/close`, { txId: hex(), token: close })).status, 409, 'not one of its answers');
  const closed = await call('POST', `/prove-requests/${id}/close`, { txId: real, token: close });
  assert.equal(closed.status, 200, JSON.stringify(closed.json));
  assert.equal(closed.json.closed, true);
  // Closing again is fine.
  assert.equal((await call('POST', `/prove-requests/${id}/close`, { txId: real, token: close })).status, 200);

  // Reading it: a 404, as an ended request is to a site that doesn't know about closing, with closed: true.
  const read = await call('GET', `/prove-requests/${id}`);
  assert.equal(read.status, 404);
  assert.equal(read.json.closed, true);
  assert.equal('identity' in read.json || 'answers' in read.json || 'challenge' in read.json, false);

  // The link: a new answer is refused in plain words; the same answer again (a retry) is fine;
  // a wrong token is still a wrong token.
  const late = await call('POST', `/prove-requests/${id}/answers`, { txId: hex(), token: answer });
  assert.equal(late.status, 409);
  assert.match(late.json.error, /already answered/);
  assert.equal(late.json.closed, true);
  const retry = await call('POST', `/prove-requests/${id}/answers`, { txId: real, token: answer });
  assert.equal(retry.status, 200);
  assert.equal(retry.json.closed, true);
  assert.equal((await call('POST', `/prove-requests/${id}/answers`, { txId: real, token: newToken().token })).status, 403);
});

test('the checker clears an answer its check refused: the place is free again, and that answer can\'t come back', async () => {
  const { id, answer, close } = await ask();
  const junk = hex();
  assert.equal((await call('POST', `/prove-requests/${id}/answers`, { txId: junk, token: answer })).status, 200);
  assert.equal((await call('POST', `/prove-requests/${id}/refuse`, { txId: junk, token: answer })).status, 403, 'not with the link\'s token');
  const cleared = await call('POST', `/prove-requests/${id}/refuse`, { txId: junk, token: close });
  assert.equal(cleared.status, 200, JSON.stringify(cleared.json));
  assert.deepEqual((await call('GET', `/prove-requests/${id}`)).json.answers, []);
  const again = await call('POST', `/prove-requests/${id}/answers`, { txId: junk, token: answer });
  assert.equal(again.status, 409);
  assert.equal(again.json.reason, 'refused');
});

test('a request made without a close token (an older site) is never closed, and works as before', async () => {
  const answer = newToken();
  const r = await call('POST', '/prove-requests', { identity: hex(), challenge: hex(), answerTokenHash: answer.hash });
  assert.equal(r.status, 200);
  const tx = hex();
  assert.equal((await call('POST', `/prove-requests/${r.json.id}/answers`, { txId: tx, token: answer.token })).status, 200);
  const c = await call('POST', `/prove-requests/${r.json.id}/close`, { txId: tx, token: answer.token });
  assert.equal(c.status, 409);
  assert.match(c.json.error, /ends by itself after 7 days/);
  assert.equal((await call('POST', `/prove-requests/${r.json.id}/answers`, { txId: hex(), token: answer.token })).status, 200);
});

test('a close token must be 64 hex and differ from the answer token', async () => {
  const answer = newToken();
  const base = { identity: hex(), challenge: hex(), answerTokenHash: answer.hash };
  assert.equal((await call('POST', '/prove-requests', { ...base, closeTokenHash: 'nope' })).status, 400);
  assert.equal((await call('POST', '/prove-requests', { ...base, closeTokenHash: answer.hash })).status, 400);
  assert.equal((await call('POST', '/prove-requests', { ...base, closeTokenHash: answer.hash.toUpperCase() })).status, 400);
});

test('a closed request keeps only its id and the answer it closed on, and is deleted a day later', () => {
  let t = 1_800_000_000_000;
  const db = new Database(':memory:');
  const p = createProveRequests(db, { now: () => t });
  const answer = newToken();
  const close = newToken();
  const { id } = p.ask({ identity: hex(), challenge: hex(), asker: 'Example', answerTokenHash: answer.hash, closeTokenHash: close.hash });
  const tx = hex();
  assert.equal(p.answer(id, hex(), answer.token).ok, true);
  assert.equal(p.answer(id, tx, answer.token).ok, true);
  assert.equal(p.close(id, { txId: tx, token: close.token }).ok, true);
  const row = db.prepare('SELECT identity, challenge, asker, answers, closed_tx FROM prove_requests WHERE id = ?').get(id);
  assert.deepEqual(row, { identity: '', challenge: '', asker: '', answers: '[]', closed_tx: tx });
  assert.deepEqual(p.get(id), { closed: true, closedAt: t });

  t += PROVE_LIMITS.closedKeepMs + 1;
  assert.equal(p.get(id), null, 'gone for good after a day');
  // The next ask sweeps it out of the table.
  t += PROVE_LIMITS.sweepEveryMs;
  p.ask({ identity: hex(), challenge: hex(), answerTokenHash: newToken().hash });
  assert.equal(db.prepare('SELECT 1 FROM prove_requests WHERE id = ?').get(id), undefined);
});

test('an older table gains the closing columns, and its rows still read and answer', () => {
  const db = new Database(':memory:');
  db.exec(`CREATE TABLE prove_requests (id TEXT PRIMARY KEY, identity TEXT NOT NULL, challenge TEXT NOT NULL,
    asker TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, answers TEXT NOT NULL DEFAULT '[]', answer_token_hash TEXT)`);
  const answer = newToken();
  const id = `PR-${randomBytes(16).toString('hex').toUpperCase()}`;
  db.prepare('INSERT INTO prove_requests (id, identity, challenge, created_at, answer_token_hash) VALUES (?, ?, ?, ?, ?)').run(id, hex(), hex(), Date.now(), answer.hash);
  const p = createProveRequests(db);
  assert.equal(p.get(id).id, id);
  assert.equal(p.answer(id, hex(), answer.token).ok, true);
  assert.equal(p.close(id, { txId: hex(), token: answer.token }).code, 409);
});
