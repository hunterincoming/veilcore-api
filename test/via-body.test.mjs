// POST /call (via-body.js): the same routes with the identifier in the body, so the host's
// request log (Railway keeps every path with the client's IP for 90 days) shows only "/call".
// The old addresses keep working. No network beyond this process.
//
// SPDX-License-Identifier: Apache-2.0

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { tokenHash } from '../lineage/prove-requests.mjs';
import { inOneMinute, untilReady } from './helpers.mjs';

process.env.DB_PATH = ':memory:';
process.env.VEILCORE_OTS = 'off';
const require = createRequire(import.meta.url);
const { app } = require('../server.js');
const { viaBodyTarget, VIA_BODY_ROUTES } = require('../via-body.js');
const hex = () => randomBytes(32).toString('hex');

let base, server;
// Every path the server saw, as a host's request log would record it.
const seenPaths = [];
before(async () => {
  const http = await import('node:http');
  server = http.createServer((req, res) => {
    seenPaths.push(req.url);
    app(req, res);
  });
  server.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  await untilReady(base);
});
after(() => server.close());

const direct = async (method, path, { body, headers = {} } = {}) => {
  const res = await fetch(`${base}${path}`, {
    method,
    headers: { ...(body === undefined ? {} : { 'content-type': 'application/json' }), ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return { status: res.status, json: await res.json().catch(() => null), headers: res.headers };
};
const via = async (method, path, { body, headers = {}, type = 'application/json' } = {}) => {
  const res = await fetch(`${base}/call`, {
    method: 'POST',
    headers: { 'content-type': type, ...headers },
    body: JSON.stringify({ method, path, ...(body === undefined ? {} : { body }) }),
  });
  return { status: res.status, json: await res.json().catch(() => null), headers: res.headers };
};

test('a lookup through /call answers exactly as the old address does, and the old address still works', async () => {
  const code = hex();
  const holder = hex();
  for (const [method, path, headers] of [
    ['GET', `/proof/${code}`, {}],
    ['GET', `/proof/${code}/instant`, {}],
    ['GET', '/verify/VEIL-NO-SUCH', {}],
    ['GET', '/verify/VEIL-NO-SUCH?show=existence', {}],
    ['GET', '/records/VEIL-NO-SUCH', {}],
    ['GET', `/attestations/subject/${code}`, {}],
    ['GET', `/lineage/ancestors/${code}`, {}],
    ['GET', `/license-answers/${code}`, {}],
    ['GET', '/api/records/VEIL-NO-SUCH/disclosure', {}],
    ['GET', '/api/records/VEIL-NO-SUCH/disclosure', { 'x-holder-key': holder }],
    ['GET', '/records/VEIL-NO-SUCH/evidence', { 'x-holder-key': holder }],
  ]) {
    const a = await direct(method, path, { headers });
    const b = await via(method, path, { headers });
    assert.equal(b.status, a.status, `${method} ${path}`);
    // `now` is the server's clock at the moment it answered.
    const still = (j) => (j && typeof j === 'object' ? { ...j, now: undefined } : j);
    assert.deepEqual(still(b.json), still(a.json), `${method} ${path}`);
    assert.equal(b.headers.get('x-veilcore-via-body'), '1', path);
    assert.equal(b.headers.get('cache-control'), 'no-store', path);
    assert.equal(a.headers.get('x-veilcore-via-body'), null, 'the old address is unchanged');
  }
});

test('the host sees only /call: the identifier is in the body', async () => {
  const code = hex();
  seenPaths.length = 0;
  await via('GET', `/proof/${code}`);
  await via('GET', '/verify/VEIL-SECRET-ID');
  assert.deepEqual(seenPaths, ['/call', '/call']);
  assert.ok(!seenPaths.join(' ').includes(code));
});

test('a write through /call: create, read and answer a prove request', async () => {
  const token = randomBytes(16).toString('base64url');
  const asked = await direct('POST', '/prove-requests', {
    body: { identity: hex(), challenge: hex(), answerTokenHash: tokenHash(token), asker: 'Example' },
  });
  assert.equal(asked.status, 200);
  const id = asked.json.id;
  const read = await via('GET', `/prove-requests/${id}`);
  assert.equal(read.status, 200);
  assert.deepEqual(read.json, (await direct('GET', `/prove-requests/${id}`)).json);
  const txId = hex();
  const answered = await via('POST', `/prove-requests/${id}/answers`, { body: { txId, token } });
  assert.equal(answered.status, 200);
  assert.deepEqual((await via('GET', `/prove-requests/${id}`)).json.answers.map((a) => a.txId), [txId]);
  // The route's own checks still apply: the wrong token is refused as at the old address.
  const wrong = { txId: hex(), token: randomBytes(16).toString('base64url') };
  const a = await direct('POST', `/prove-requests/${id}/answers`, { body: wrong });
  const b = await via('POST', `/prove-requests/${id}/answers`, { body: wrong });
  assert.equal(b.status, a.status);
  assert.deepEqual(b.json, a.json);
});

test('text/plain works too, so a public lookup needs no CORS pre-flight', async () => {
  const code = hex();
  const b = await via('GET', `/proof/${code}`, { type: 'text/plain' });
  const a = await direct('GET', `/proof/${code}`);
  assert.equal(b.status, a.status);
  assert.deepEqual(b.json, a.json);
});

test('the holder-key check runs on forwarded requests', async () => {
  const b = await via('GET', '/api/records/VEIL-X/disclosure', { headers: { 'x-holder-key': 'short' } });
  assert.equal(b.status, 400);
  assert.match(b.json.error, /x-holder-key must be 64 hexadecimal characters/);
});

test('only the listed routes, by method, can be reached: nothing else, no tricks in the path', async () => {
  for (const [method, path] of [
    ['GET', '/health'],
    ['GET', '/admin/backup'],
    ['POST', '/admin/backup'],
    ['GET', '/api/records'],
    ['PUT', '/api/records'],
    ['PUT', '/vault/abc'],
    ['GET', '/embed/VEIL-X'],
    ['POST', '/call'],
    ['POST', '/__test/clock'],
    ['POST', '/api/billing/paddle'],
    ['GET', '/proof/../admin/backup'],
    ['GET', '/proof/%2e%2e/admin'],
    ['GET', '/proof/a%2Fb'],
    ['GET', '//evil.example/proof/x'],
    ['GET', 'proof/x'],
    ['GET', '/proof/x#frag'],
    ['GET', '/proof/x/y'],
    ['HEAD', '/proof/x'],
    ['PATCH', '/proof/x'],
    ['DELETE', '/proof/x'],
  ]) {
    const b = await via(method, path);
    assert.equal(b.status, 400, `${method} ${path}`);
  }
  assert.equal((await via('GET', `/proof/${hex()}`, { body: { a: 1 } })).status, 400, 'no body on a read');
  for (const bad of [null, [], 'x', { path: 7 }, { method: 'GET' }]) {
    const res = await fetch(`${base}/call`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(bad) });
    assert.equal(res.status, 400, JSON.stringify(bad));
  }
});

test('viaBodyTarget: what it lets through', () => {
  assert.deepEqual(viaBodyTarget({ method: 'get', path: '/verify/VEIL-1?show=existence' }), {
    method: 'GET',
    path: '/verify/VEIL-1?show=existence',
    body: undefined,
  });
  assert.equal(viaBodyTarget({ path: `/proof/${'a'.repeat(64)}` }).method, 'GET', 'GET when not named');
  assert.ok(viaBodyTarget({ method: 'GET', path: `/x${'a'.repeat(3000)}` }).error);
  // Every listed route is anchored at both ends.
  for (const list of Object.values(VIA_BODY_ROUTES))
    for (const re of list) assert.ok(re.source.startsWith('^') && re.source.endsWith('$'), re.source);
});

test('a forwarded write counts as a write: the write limit stops it', async () => {
  await inOneMinute(async () => {
    let refused = 0;
    for (let i = 0; i < 125; i++) {
      const b = await via('POST', `/deals/D-${i}/read`, { body: {} });
      if (b.status === 429) refused++;
    }
    assert.ok(refused >= 5, `expected the write limit (120 a minute) to refuse some; refused ${refused}`);
  });
});

// Review, 5 Dec 2026: every answer to /call is marked, its refusals too. The site re-sends a
// request by address only when /call answers unmarked (an older registry's plain 404), so an
// unmarked refusal would have put the identifier back in the logged address.
test("/call's own refusals are marked: a body it can't read, a charset it won't take, too large", async () => {
  const send = (raw, type = 'application/json') =>
    fetch(`${base}/call`, { method: 'POST', headers: { 'content-type': type }, body: raw });
  const cases = [
    ['bad JSON', await send('{"method":"GET","path":"/proof/SECRET"')],
    ['charset=utf-16', await send(JSON.stringify({ method: 'GET', path: '/proof/x' }), 'application/json; charset=utf-16')],
    ['600 KB', await send(JSON.stringify({ method: 'GET', path: '/proof/SECRETBIG', pad: 'x'.repeat(600 * 1024) }))],
    ['not a listed route', await send(JSON.stringify({ method: 'GET', path: '/admin/backup' }))],
  ];
  const statuses = {};
  for (const [name, res] of cases) {
    statuses[name] = res.status;
    assert.ok(res.status >= 400, name);
    assert.equal(res.headers.get('x-veilcore-via-body'), '1', name);
    assert.match(res.headers.get('access-control-expose-headers') ?? '', /X-VeilCore-Via-Body/, name);
    assert.equal(res.headers.get('cache-control'), 'no-store', name);
  }
  assert.equal(statuses['600 KB'], 413);
  assert.equal(statuses['bad JSON'], 400);
});

test('a 429 from the rate limit, which runs before /call reads its body, is marked too', async () => {
  await inOneMinute(async () => {
    let last;
    for (let i = 0; i < 620; i++) {
      last = await fetch(`${base}/call`, {
        method: 'POST',
        headers: { 'content-type': 'text/plain' },
        body: JSON.stringify({ method: 'GET', path: `/proof/${hex()}` }),
      });
      if (last.status === 429) break;
      await last.arrayBuffer();
    }
    assert.equal(last.status, 429);
    assert.equal(last.headers.get('x-veilcore-via-body'), '1');
    assert.match(last.headers.get('access-control-expose-headers') ?? '', /X-VeilCore-Via-Body/);
  });
});
