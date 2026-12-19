// "Prove you hold it" without copying codes back and forth.
//
// Before: the checker made a challenge on the record's page, copied it to the holder, the
// holder answered on chain and copied a transaction id back, and the checker pasted it.
// Now the registry carries both messages: the checker posts the challenge, the holder opens
// a link, taps once, and the answer's transaction id comes back to the checker's page.
//
// The registry is a mailbox and is never believed:
//   - the challenge is made in the checker's browser and kept there; the checker's page
//     only accepts an answer to a challenge it made itself (ownership-check.ts);
//   - the answer is a transaction id, and the checker's page reads the transaction from the
//     network: it must be a proveOwnership call, answer that challenge, from that identity.
// A registry that dropped, swapped or invented messages could only make a check fail, never
// pass. So nothing here needs a holder key, and the app sends none: a holder key would let
// the registry join a holder to their on-chain identity, which record-keys.ts keeps apart.
//
// Who may answer (round 2). Knowing the request id used to be enough to answer, so anyone
// who saw an id could fill its answer slots with junk and the real answer was turned away.
// Now the checker's browser makes a random answer token, sends the registry only its
// SHA-256, and puts the token itself in the link's fragment (/prove/PR-…#t=…), which
// browsers never send to a server. An answer is taken only with the token. The id alone
// still reads the request: the holder's page needs that, and it says nothing secret.
//
// Ids and tokens are 128 random bits. Requests expire after 7 days. Each answer keeps the
// time it came in (answeredAt): the checker's page gives a transaction the network doesn't
// know yet 15 minutes to appear, then refuses it.
//
// Closed once answered (18 Dec 2026). The registry can't tell a good answer from a bad one:
// it never reads the chain, and nothing here is believed. The checker's page does, so the
// checker closes the request once an answer passes its own check. Its browser makes a second
// random token, the CLOSE token, keeps it, and sends the registry only its SHA-256 with the
// request (closeTokenHash). The holder's link never carries it, so whoever finds that link
// later (in a browser's history, a forwarded message) can't close a request before the real
// answer comes, and can't answer one that is closed. Until it is closed, answers that fail the
// checker's check still come in within the usual limits (5 at a time), and the checker's page
// clears each one its check refused (refuse, with the close token); a cleared answer can't be
// sent again. Someone holding the link can still fill the free places with new junk faster than
// the checker's page clears them, and the real answer then waits for a free place: the link stays
// a secret to keep. A closed request keeps its id, its two token hashes, when it was made and
// closed, and the answer it closed on, so the holder's own retry of that same answer is still
// taken; the identity, challenge, asker and other answers are cleared at once, and the row is
// deleted a day later.
// Reading a closed request answers 404 with `closed: true`: a site that doesn't know about
// closing shows its "this request has ended" page, which is what the holder should see.
// A request made without closeTokenHash (a site from before this) can't be closed and simply
// expires after 7 days, as before.
//
// SPDX-License-Identifier: Apache-2.0

import { cleanText } from './clean-text.mjs';
import { createHash, timingSafeEqual } from 'node:crypto';

export const PROVE_LIMITS = {
  ttlMs: 7 * 86_400_000,
  maxAnswers: 5,
  askerMax: 80,
  /** Requests alive at once. Past this, asking is refused until old ones expire. */
  maxLive: 50_000,
  /**
   * Requests one client address (server.js's bucket: IPv4 address, IPv6 /64) may make in a
   * UTC day. Without it one address filled all 50,000 in about seven minutes at the write
   * rate limit, and nobody could ask for a week. Counted in memory only: the registry does
   * not store addresses.
   */
  perClientDaily: 100,
  /** Expired requests are deleted at most this often. */
  sweepEveryMs: 60_000,
  /** A closed request (its id and the answer it closed on) is kept this long, for a retried send. */
  closedKeepMs: 86_400_000,
  /** Answers the checker refused, remembered per request so they can't be sent again. */
  maxRefused: 100,
};

const HEX64 = /^[0-9a-f]{64}$/;
const ID = /^PR-[0-9A-F]{32}$/;
/** 16 bytes as base64url, no padding. */
const TOKEN = /^[A-Za-z0-9_-]{22}$/;

const randomHex = (bytes) =>
  [...crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');

/** What the link's token is checked against: SHA-256 of the token's text, as hex. */
export const tokenHash = (token) => createHash('sha256').update(String(token), 'utf8').digest('hex');

/** The asker's name, cleaned to plain text (clean-text.mjs): at most PROVE_LIMITS.askerMax characters. */
export const cleanAsker = (v) => cleanText(v, PROVE_LIMITS.askerMax);

const sameHash = (a, b) => {
  const x = Buffer.from(String(a), 'hex');
  const y = Buffer.from(String(b), 'hex');
  return x.length === 32 && y.length === 32 && timingSafeEqual(x, y);
};

export const createProveRequests = (db, { now = () => Date.now(), limits = {} } = {}) => {
  const L = { ...PROVE_LIMITS, ...limits };
  db.exec(`
    CREATE TABLE IF NOT EXISTS prove_requests (
      id         TEXT PRIMARY KEY,
      identity   TEXT NOT NULL,
      challenge  TEXT NOT NULL,
      asker      TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      answers    TEXT NOT NULL DEFAULT '[]'
    )
  `);
  // A table made before answer tokens: the column is added, and its rows (which have no
  // token) can be read but never answered. None exist outside development.
  if (!db.prepare("SELECT 1 FROM pragma_table_info('prove_requests') WHERE name = 'answer_token_hash'").get()) {
    db.exec('ALTER TABLE prove_requests ADD COLUMN answer_token_hash TEXT');
  }
  // Closing (18 Dec 2026): the checker's close token (its SHA-256), and when and on which answer.
  for (const [col, type] of [['close_token_hash', 'TEXT'], ['closed_at', 'INTEGER'], ['closed_tx', 'TEXT'], ['refused', "TEXT NOT NULL DEFAULT '[]'"]]) {
    if (!db.prepare("SELECT 1 FROM pragma_table_info('prove_requests') WHERE name = ?").get(col)) {
      db.exec(`ALTER TABLE prove_requests ADD COLUMN ${col} ${type}`);
    }
  }
  db.exec('CREATE INDEX IF NOT EXISTS prove_requests_created ON prove_requests(created_at)');

  /** client -> { day, n }. Bounded: past maxTrackedClients, other days' entries go, then the oldest. */
  const asks = new Map();
  const maxTrackedClients = 50_000;
  const countAsk = (client) => {
    const day = Math.floor(now() / 86_400_000);
    const prev = asks.get(client);
    const n = (prev && prev.day === day ? prev.n : 0) + 1;
    asks.delete(client);
    asks.set(client, { day, n });
    if (asks.size > maxTrackedClients) {
      for (const [k, v] of asks) if (v.day !== day) asks.delete(k);
      for (const k of asks.keys()) {
        if (asks.size <= maxTrackedClients) break;
        asks.delete(k);
      }
    }
    return n;
  };

  let lastSweep = -Infinity;
  const sweep = () => {
    const t = now();
    if (t - lastSweep < L.sweepEveryMs) return;
    lastSweep = t;
    db.prepare('DELETE FROM prove_requests WHERE created_at < ? OR closed_at < ?').run(t - L.ttlMs, t - L.closedKeepMs);
  };
  const liveCount = () =>
    db.prepare('SELECT COUNT(*) AS n FROM prove_requests WHERE created_at >= ?').get(now() - L.ttlMs).n;
  const row = (id) =>
    ID.test(String(id)) ? db.prepare('SELECT * FROM prove_requests WHERE id = ?').get(String(id)) : undefined;
  const live = (r) => r && now() - r.created_at <= L.ttlMs && !(r.closed_at && now() - r.closed_at > L.closedKeepMs);
  const CLOSED_ANSWER = {
    error: 'this request was already answered, and the person who asked has checked the answer; nothing more is needed',
    code: 409,
    closed: true,
  };
  /** Answers as stored: { txId, answeredAt }. Rows from before answeredAt held bare ids. */
  const answersOf = (r) =>
    JSON.parse(r.answers).map((a) => (typeof a === 'string' ? { txId: a, answeredAt: r.created_at } : a));
  const view = (r) => ({
    id: r.id,
    identity: r.identity,
    challenge: r.challenge,
    asker: r.asker,
    createdAt: r.created_at,
    expiresAt: r.created_at + L.ttlMs,
    answers: answersOf(r),
  });

  return {
    /**
     * The checker asks. `answerTokenHash` is the SHA-256 (hex) of the token in the link's
     * fragment; `closeTokenHash` (optional) the SHA-256 of the token the checker's page keeps
     * to close the request once an answer checks out. `client` is the asking address's rate-limit bucket (server.js); omitted, no
     * per-address count is kept. Returns the request's id, which goes in the holder's link.
     */
    ask({ identity, challenge, asker, answerTokenHash, closeTokenHash } = {}, client) {
      const i = String(identity ?? '').toLowerCase();
      const c = String(challenge ?? '').toLowerCase();
      const h = String(answerTokenHash ?? '').toLowerCase();
      const k = closeTokenHash === undefined || closeTokenHash === null ? null : String(closeTokenHash).toLowerCase();
      if (!HEX64.test(i)) return { error: 'identity must be 64 hex characters', code: 400 };
      if (!HEX64.test(c)) return { error: 'challenge must be 64 hex characters', code: 400 };
      if (!HEX64.test(h)) return { error: 'answerTokenHash must be 64 hex characters', code: 400 };
      if (k !== null && !HEX64.test(k)) return { error: 'closeTokenHash must be 64 hex characters', code: 400 };
      // The same token for both would let whoever holds the holder's link close the request.
      if (k !== null && k === h) return { error: 'the answer and close tokens must differ', code: 400 };
      const a = cleanAsker(asker);
      if (a === null) return { error: `asker must be text of at most ${L.askerMax} characters`, code: 400 };
      sweep();
      if (client !== undefined && countAsk(String(client)) > L.perClientDaily) {
        return { error: 'too many requests from this address today; try again tomorrow', code: 429 };
      }
      if (liveCount() >= L.maxLive) return { error: 'busy, try later', code: 503 };
      const id = `PR-${randomHex(16).toUpperCase()}`;
      const t = now();
      db.prepare(
        'INSERT INTO prove_requests (id, identity, challenge, asker, created_at, answer_token_hash, close_token_hash) VALUES (?, ?, ?, ?, ?, ?, ?)',
      ).run(id, i, c, a, t, h, k);
      return { id, expiresAt: t + L.ttlMs };
    },

    /**
     * Read a request: the holder's page shows it, the checker's page polls it for answers.
     * Null when unknown or expired; `{ closed: true, closedAt }` once the checker closed it.
     */
    get(id) {
      const r = row(id);
      if (!live(r)) return null;
      return r.closed_at ? { closed: true, closedAt: r.closed_at } : view(r);
    },

    /**
     * The holder's answer: the id of the proveOwnership transaction, with the token from
     * the link. The transaction is checked by the checker, not here.
     */
    answer(id, txId, token) {
      const r = row(id);
      if (!live(r)) return { error: 'no such request, or it has expired', code: 404 };
      if (
        typeof token !== 'string' ||
        !TOKEN.test(token) ||
        !r.answer_token_hash ||
        !sameHash(tokenHash(token), r.answer_token_hash)
      ) {
        return { error: 'this answer needs the whole link it was sent with; open the link again exactly as you got it', code: 403 };
      }
      const t = String(txId ?? '').toLowerCase().replace(/^0x/, '');
      if (!HEX64.test(t)) return { error: 'txId must be 64 hex characters', code: 400 };
      // Closed: the answer it closed on, sent again (a retry after a lost reply), is fine.
      if (r.closed_at) return t === r.closed_tx ? { ok: true, answers: 1, closed: true } : CLOSED_ANSWER;
      const answers = answersOf(r);
      if (answers.some((a) => a.txId === t)) return { ok: true, answers: answers.length };
      if (JSON.parse(r.refused ?? '[]').includes(t)) {
        return { error: 'that answer was checked and refused by the person who asked; send the right one', code: 409, reason: 'refused' };
      }
      if (answers.length >= L.maxAnswers) return { error: 'this request has all the answers it can take', code: 409 };
      answers.push({ txId: t, answeredAt: now() });
      db.prepare('UPDATE prove_requests SET answers = ? WHERE id = ?').run(JSON.stringify(answers), r.id);
      return { ok: true, answers: answers.length };
    },

    /**
     * The checker closes the request: one of its answers passed the checker's own check on
     * chain. Needs the close token (only its hash was given with the request) and the answer it
     * closes on, which must be one the request holds. Closing again is fine. Clears everything
     * but the id and that answer; from then on no answer is taken but that one again.
     */
    close(id, { txId, token } = {}) {
      const r = row(id);
      if (!live(r)) return { error: 'no such request, or it has expired', code: 404 };
      if (!r.close_token_hash) {
        return { error: 'this request was made without a close token; it ends by itself after 7 days', code: 409 };
      }
      if (typeof token !== 'string' || !TOKEN.test(token) || !sameHash(tokenHash(token), r.close_token_hash)) {
        return { error: 'only the page that asked can close this request', code: 403 };
      }
      const t = String(txId ?? '').toLowerCase().replace(/^0x/, '');
      if (!HEX64.test(t)) return { error: 'txId must be 64 hex characters', code: 400 };
      if (r.closed_at) return { ok: true, closed: true, closedAt: r.closed_at };
      if (!answersOf(r).some((a) => a.txId === t)) return { error: 'that is not one of this request\'s answers', code: 409 };
      const at = now();
      db.prepare(
        "UPDATE prove_requests SET closed_at = ?, closed_tx = ?, answers = '[]', identity = '', challenge = '', asker = '', refused = '[]' WHERE id = ?",
      ).run(at, t, r.id);
      return { ok: true, closed: true, closedAt: at };
    },

    /**
     * Only for a definite failure on chain: the transaction exists and is not this proof (wrong
     * call, challenge or identity). Never for "not found yet", "indexer unreachable" or any check
     * that may pass later: a refused answer can't be sent again, so the real one would be locked
     * out for good (review round 2).
     *
     * The checker clears an answer that failed its own check on chain, with the close token: its
     * place is free again for the real answer, and the same answer can't be sent again (the last
     * 100 are remembered). Refusing one already gone is fine.
     */
    refuse(id, { txId, token } = {}) {
      const r = row(id);
      if (!live(r)) return { error: 'no such request, or it has expired', code: 404 };
      if (!r.close_token_hash) return { error: 'this request was made without a close token; its answers can\'t be cleared', code: 409 };
      if (typeof token !== 'string' || !TOKEN.test(token) || !sameHash(tokenHash(token), r.close_token_hash)) {
        return { error: 'only the page that asked can clear an answer', code: 403 };
      }
      const t = String(txId ?? '').toLowerCase().replace(/^0x/, '');
      if (!HEX64.test(t)) return { error: 'txId must be 64 hex characters', code: 400 };
      if (r.closed_at) return { error: 'this request is closed', code: 409, closed: true };
      const answers = answersOf(r).filter((a) => a.txId !== t);
      const refused = [...JSON.parse(r.refused ?? '[]').filter((x) => x !== t), t].slice(-L.maxRefused);
      db.prepare('UPDATE prove_requests SET answers = ?, refused = ? WHERE id = ?').run(JSON.stringify(answers), JSON.stringify(refused), r.id);
      return { ok: true, answers: answers.length };
    },
  };
};
