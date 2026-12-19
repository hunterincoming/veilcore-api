// The licensee's link works once (lineage/license-invites.mjs, 18 Dec 2026). The accept
// carries the hash of a step token the licensee's browser keeps; from then on the reveal and
// the activation take only that token, and the link's token (in browser history, in the
// message it came in) opens nothing more. An invite accepted without one (an older site)
// keeps the old rule. No network.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import Database from 'better-sqlite3';
import { commitHashOf, createLicenseInvites, inviteTokenHash } from '../lineage/license-invites.mjs';
import { untilReady } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
const require = createRequire(import.meta.url);
const { app } = require('../server.js');
const hex = () => randomBytes(32).toString('hex');
const newToken = () => {
  const token = randomBytes(16).toString('base64url');
  return { token, hash: inviteTokenHash(token) };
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

/** An invite, and what the licensee will commit to. */
const invite = async () => {
  const accept = newToken();
  const issuer = newToken();
  const r = await call('POST', '/license-invites', { identity: hex(), acceptTokenHash: accept.hash, issuerTokenHash: issuer.hash });
  assert.equal(r.status, 200, JSON.stringify(r.json));
  const commitment = hex(), issuerRecord = hex(), licenseeNonce = hex();
  return { id: r.json.id, link: accept.token, issuer: issuer.token, commitment, issuerRecord, licenseeNonce, commitHash: commitHashOf(commitment, issuerRecord, licenseeNonce) };
};

test('/health lists invite-step-token-v1', async () => {
  assert.ok((await call('GET', '/health')).json.features.includes('invite-step-token-v1'));
});

test('after an accept with a step token, the link opens nothing: the later steps take the step token', async () => {
  const i = await invite();
  const step = newToken();
  const p = (s) => `/license-invites/${i.id}/${s}`;
  assert.equal((await call('POST', p('accept'), { commitHash: i.commitHash, token: i.link, stepTokenHash: step.hash })).status, 200);
  assert.equal((await call('POST', p('nonce'), { issuerNonce: hex(), token: i.issuer })).status, 200);

  // Someone with the link from the licensee's history: refused at every licensee step, in plain words.
  const reveal = { commitment: i.commitment, issuerRecord: i.issuerRecord, licenseeNonce: i.licenseeNonce };
  const fromHistory = await call('POST', p('reveal'), { ...reveal, token: i.link });
  assert.equal(fromHistory.status, 409);
  assert.match(fromHistory.json.error, /already accepted; its link can’t be used again/);
  assert.equal(fromHistory.json.reason, 'link-used', 'a word the site can translate');
  const reAccept = await call('POST', p('accept'), { commitHash: hex(), token: i.link, stepTokenHash: newToken().hash });
  assert.equal(reAccept.status, 409);
  // Even the same commitment again, without the step token: the link alone does nothing.
  assert.equal((await call('POST', p('accept'), { commitHash: i.commitHash, token: i.link })).status, 409);
  assert.equal((await call('POST', p('accept'), { commitHash: i.commitHash, token: i.link, stepTokenHash: newToken().hash })).status, 409);
  // The licensee's own retry of the same accept is answered.
  assert.equal((await call('POST', p('accept'), { commitHash: i.commitHash, token: i.link, stepTokenHash: step.hash })).status, 200);

  assert.equal((await call('POST', p('reveal'), { ...reveal, token: step.token })).status, 200);
  const issueTx = hex();
  assert.equal((await call('POST', p('issued'), { txId: issueTx, token: i.issuer })).status, 200);

  // The attack this closes: a junk activation from the link, posted before the real one.
  const junk = await call('POST', p('activated'), { txId: hex(), token: i.link });
  assert.equal(junk.status, 409);
  const realTx = hex();
  assert.equal((await call('POST', p('activated'), { txId: realTx, token: step.token })).status, 200);
  const seen = (await call('GET', `/license-invites/${i.id}`)).json;
  assert.equal(seen.activateTx, realTx);
  assert.equal(seen.issueTx, issueTx);
  assert.equal(JSON.stringify(seen).includes(step.hash), false, 'the step token\'s hash is never handed back');
  // A wrong token is still just a wrong link.
  assert.equal((await call('POST', p('activated'), { txId: realTx, token: newToken().token })).status, 403);
});

test('an accept without a step token (an older site) keeps the old rule', async () => {
  const i = await invite();
  const p = (s) => `/license-invites/${i.id}/${s}`;
  assert.equal((await call('POST', p('accept'), { commitHash: i.commitHash, token: i.link })).status, 200);
  assert.equal((await call('POST', p('accept'), { commitHash: i.commitHash, token: i.link })).status, 200, 'a retry');
  assert.equal((await call('POST', p('nonce'), { issuerNonce: hex(), token: i.issuer })).status, 200);
  const reveal = { commitment: i.commitment, issuerRecord: i.issuerRecord, licenseeNonce: i.licenseeNonce };
  assert.equal((await call('POST', p('reveal'), { ...reveal, token: i.link })).status, 200);
  assert.equal((await call('POST', p('issued'), { txId: hex(), token: i.issuer })).status, 200);
  assert.equal((await call('POST', p('activated'), { txId: hex(), token: i.link })).status, 200);
});

test('a step token hash must be 64 hex and not one of the invite\'s own tokens', async () => {
  const i = await invite();
  const p = `/license-invites/${i.id}/accept`;
  assert.equal((await call('POST', p, { commitHash: i.commitHash, token: i.link, stepTokenHash: 'xyz' })).status, 400);
  assert.equal((await call('POST', p, { commitHash: i.commitHash, token: i.link, stepTokenHash: inviteTokenHash(i.link) })).status, 400);
  assert.equal((await call('POST', p, { commitHash: i.commitHash, token: i.link, stepTokenHash: inviteTokenHash(i.issuer) })).status, 400);
  // Nothing was taken: a proper accept still goes through.
  assert.equal((await call('POST', p, { commitHash: i.commitHash, token: i.link, stepTokenHash: newToken().hash })).status, 200);
});

test('revealedFor: the licensee is known by its step token once it has one; the issuer as before', () => {
  const db = new Database(':memory:');
  const inv = createLicenseInvites(db);
  const accept = newToken(), issuer = newToken(), step = newToken();
  const { id } = inv.invite({ identity: hex(), acceptTokenHash: accept.hash, issuerTokenHash: issuer.hash });
  const c = hex(), h = hex(), n = hex();
  assert.equal(inv.accept(id, { commitHash: commitHashOf(c, h, n), token: accept.token, stepTokenHash: step.hash }).ok, true);
  assert.equal(inv.nonce(id, { issuerNonce: hex(), token: issuer.token }).ok, true);
  assert.equal(inv.reveal(id, { commitment: c, issuerRecord: h, licenseeNonce: n, token: step.token }).ok, true);
  assert.equal(inv.revealedFor(id, issuer.token, { issuerOnly: true }), true);
  assert.equal(inv.revealedFor(id, step.token), true);
  assert.equal(inv.revealedFor(id, accept.token), false, 'the used link no longer counts');
  assert.equal(inv.revealedFor(id, step.token, { issuerOnly: true }), false);
});

test('an older table gains the step column; its accepted invites go on with the link', () => {
  const db = new Database(':memory:');
  db.exec(`CREATE TABLE license_invites (id TEXT PRIMARY KEY, identity TEXT NOT NULL, label TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL, accept_token_hash TEXT NOT NULL, issuer_token_hash TEXT NOT NULL, commit_hash TEXT,
    accepted_at INTEGER, issuer_nonce TEXT, nonce_at INTEGER, commitment TEXT, issuer_record TEXT, licensee_nonce TEXT,
    revealed_at INTEGER, issue_tx TEXT, issued_at INTEGER, activate_tx TEXT, activated_at INTEGER)`);
  const accept = newToken(), issuer = newToken();
  const c = hex(), h = hex(), n = hex();
  const id = `LI-${randomBytes(16).toString('hex').toUpperCase()}`;
  db.prepare(`INSERT INTO license_invites (id, identity, created_at, accept_token_hash, issuer_token_hash, commit_hash, accepted_at, issuer_nonce)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(id, hex(), Date.now(), accept.hash, issuer.hash, commitHashOf(c, h, n), Date.now(), hex());
  const inv = createLicenseInvites(db);
  assert.equal(inv.reveal(id, { commitment: c, issuerRecord: h, licenseeNonce: n, token: accept.token }).ok, true);
});
