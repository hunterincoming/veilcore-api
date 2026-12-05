// POST /call: the same routes, with the proof code, record ID or other identifier in the body
// instead of the address.
//
// Railway, which hosts this registry, logs every request's path with the client's IP address
// and user agent, keeps it 90 days, and can't turn it off or delete it. A path like
// /proof/<proof code> or /api/records/<record id>/disclosure therefore sat next to the IP of
// whoever asked, for 90 days, outside anything this server controls. Through /call the
// logged path is only "/call"; what is asked for travels in the JSON body, which Railway
// does not log.
//
// /call takes { method, path, body? } and hands the request on to the route that `path`
// names, as if it had come in at that address: the same handler, holder-key header,
// rate limit, size limits and answer. Only the routes in VIA_BODY_ROUTES can be reached this
// way. The old addresses keep working (README, "Identifiers out of addresses").
//
// Every answer through /call carries X-VeilCore-Via-Body: 1, so a client can tell an old
// registry (no /call, a plain 404) from a route's own 404, and fall back to the old address.
// SPDX-License-Identifier: Apache-2.0
'use strict';

const SEG = '[^/?#]+';
const r = (s) => new RegExp(`^${s.replaceAll(':x', SEG)}$`);

/**
 * The routes /call reaches, by method: every one that names a proof code, record ID, record
 * fingerprint or other per-record or per-holder identifier in its address and takes a body
 * of at most 512 KB. Left out on purpose:
 *   - PUT /vault/:id and PUT /account-copy/:id: bodies up to 3 MB, with their own size limit.
 *   - GET /embed/:id: other sites' pages load it in a frame, by address.
 *   - GET /attesters/:publicKey: a lab's public key, published to be looked up.
 *   - Operator-only routes (the anchor, the vetting, the maintenance): not called by browsers.
 */
const VIA_BODY_ROUTES = {
  GET: [
    r('/proof/:x'),
    r('/proof/:x/instant'),
    r('/proof/:x/instant\\.tst'),
    r('/verify/:x'),
    r('/records/:x'),
    r('/records/:x/evidence'),
    r('/api/records/:x/disclosure'),
    r('/api/records/:x/license-notices'),
    r('/attestations/subject/:x'),
    r('/lineage/ancestors/:x'),
    r('/license-answers/:x'),
    r('/payment-receipts/:x'),
    r('/batches/:x/root\\.bin'),
    r('/batches/:x/root\\.bin\\.ots'),
    r('/batches/:x/root\\.tst'),
    r('/restamps/:x/proof/:x'),
    r('/transfers/:x/custody'),
    r('/transfers/:x/offer'),
    r('/transfers/:x/results'),
    r('/transfers/:x/results/:x'),
    r('/prove-requests/:x'),
    r('/license-invites/:x'),
  ],
  PUT: [r('/api/records/:x/disclosure'), r('/api/records/:x/license-notices/:x'), r('/account-copy/:x/slots/:x')],
  DELETE: [
    r('/api/records/:x/license-notices/:x'),
    r('/lineage/obligations/:x'),
    r('/lineage/descent/:x'),
    r('/transfers/:x/results/:x'),
  ],
  POST: [
    // Not POST /transfers/:id/results (a lab's report upload): its body can be larger than /call takes.
    r('/transfers/:x/(claim|receipt|custody)'),
    r('/prove-requests/:x/answers'),
    r('/license-invites/:x/(accept|nonce|reveal|issued|activated)'),
    r('/deals/:x/(messages|read)'),
    r('/vault/:x/(read|delete)'),
    r('/account-copy/:x/(read|head|delete)'),
    r('/account-copy/:x/slots/:x/delete'),
    r('/account-slot/:x/read'),
    r('/attestations/:x/retract'),
  ],
};

const PATH_MAX = 2048;

/**
 * What /call may forward, or why not. `path` is the route's address, with an optional query
 * string; it must start with one "/", name no other host, and have no "..", "//", "\" or "#".
 */
const viaBodyTarget = (input) => {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { error: 'expected { method, path, body? }' };
  const method = typeof input.method === 'string' ? input.method.toUpperCase() : 'GET';
  const path = input.path;
  if (!Object.hasOwn(VIA_BODY_ROUTES, method)) return { error: 'method not allowed here' };
  if (typeof path !== 'string' || path.length === 0 || path.length > PATH_MAX) return { error: 'expected a path' };
  if (!path.startsWith('/') || path.startsWith('//') || /[\\#\s]|\/\/|(^|\/)\.\.?(\/|$|\?)|%2f|%5c|%2e/i.test(path.split('?')[0]))
    return { error: 'path not allowed here' };
  const pathname = path.split('?')[0];
  if (!VIA_BODY_ROUTES[method].some((re) => re.test(pathname))) return { error: 'path not allowed here' };
  if (input.body !== undefined && (method === 'GET' || input.body === null || typeof input.body !== 'object'))
    return { error: 'body not allowed here' };
  return { method, path, body: input.body };
};

/**
 * The middleware. `parse` is the JSON parser for /call's own body (it also accepts text/plain,
 * so a public lookup needs no CORS pre-flight); `onForward(req, bytes, method)` lets the server
 * count the request as the read or write it is. Must run before the rate limit, the body
 * parsers and the routes, so they all see the forwarded request.
 */
/**
 * Mark an answer as /call's own, whatever it is: the route's, or /call's refusal (a body it
 * can't read, too large, or over the rate limit). A client sends an identifier in an address
 * only when /call is missing (an older registry's plain 404, with no mark); every answer
 * /call gives carries the mark, so a refusal is never read as "not there".
 */
const markViaBody = (res) => {
  res.set('X-VeilCore-Via-Body', '1');
  res.set('Access-Control-Expose-Headers', 'X-VeilCore-Via-Body, X-VeilCore-Truncated, X-OpenTimestamps-Status');
  // A forwarded answer is for this caller only: no cache keeps it.
  res.set('Cache-Control', 'no-store');
};

const viaBody = ({ parse, onForward }) => (req, res, next) => {
  if (req.method !== 'POST' || req.path !== '/call') return next();
  // Before the body is read: a body that can't be read, or is too large, is answered marked too.
  markViaBody(res);
  parse(req, res, (err) => {
    if (err) return next(err);
    const t = viaBodyTarget(req.body);
    if (t.error) return res.status(400).json({ error: t.error });
    const refused = onForward(req, res, t.method);
    if (refused) return;
    req.method = t.method;
    req.url = t.path;
    req.body = t.body ?? {};
    // Already read: the body parsers below see a finished stream and leave req.body alone.
    req._body = true;
    req.viaBody = true;
    next();
  });
};

module.exports = { viaBody, viaBodyTarget, markViaBody, VIA_BODY_ROUTES };
