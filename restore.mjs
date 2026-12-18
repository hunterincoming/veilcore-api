// Put a backup back (backup.mjs). Two jobs, one tool:
//
//   CHECK a backup opens (the drill; on the operator's own computer, touches nothing live):
//     read -s AGE_IDENTITY; export AGE_IDENTITY
//     node restore.mjs --file 2026-11-05T....sqlite.gz.age --to restored.db
//     unset AGE_IDENTITY; rm restored.db
//
//   RESTORE into service (only after a real loss; inside the container, with the registry
//   stopped as the README says): the same, with --from-bucket <object name> instead of
//   --file so nothing has to be copied in by hand, --to /data/veilcore.db --replace, and
//   --lab-results /data/lab-results to bring the lab files back too. Reading the bucket
//   needs a READ key (the service's own key can only write): make one in Backblaze for the
//   restore, give it as BACKUP_S3_KEY_ID / BACKUP_S3_SECRET in the session, delete it after.
//
// The private key is read from AGE_IDENTITY (never an argument: arguments show up in the
// process list and shell history). A post-quantum key (AGE-SECRET-KEY-PQ-1…, for backups
// sealed to an age1pq1… key) and an X25519 key (AGE-SECRET-KEY-1…) both work, and the
// variable may hold more than one: each is tried. What is written is checked before it is used: it must
// open, pass SQLite's integrity check and hold a records table. With --replace, the file
// it replaces is kept beside it as <name>.before-restore-<time>, and a leftover journal or
// WAL is moved aside too, so SQLite can't replay it into the restored file.
//
// Deletions (deletion-log.js). A backup is up to a day old; whatever people deleted after it
// was taken must not come back with it. So, before the restored file is put in place, this
// copies into it every deletion it doesn't hold: from the bucket's deletions/ folder next to
// the backup (each batch opened with AGE_IDENTITY and checked against the signing key kept in
// the database), and from the file being replaced, when that still opens (deletions the bucket
// hadn't received yet). The registry applies them when it starts, before it answers anything.
// With --replace this is required: --from-bucket does it from the backup's own folder, and with
// --file, --deletions-from <folder> names it (e.g. veilcore-registry/mainnet). Only if the
// bucket is truly gone, --without-deletions restores without them, and says so.
//
// None may be missing: each batch's name says which sequence numbers it holds, and the restored
// file knows the last number it saw sent. The folder must hold a batch with that number and
// every number after it, without a gap, or the restore stops (a wrong or empty folder can't pass
// as "nothing to bring back"). A batch after the backup that doesn't open, or isn't signed with
// the database's key, stops it too, unless --skip-unchecked-deletions is given (it then says how
// many were left out); one from before the backup is skipped, as everything in it is in the
// backup already. A backup made before deletions were logged holds no signing key: name a newer
// backup with --deletions-key-from <file or bucket object> to check the batches with its key.
// SPDX-License-Identifier: Apache-2.0

import { createReadStream, createWriteStream, existsSync, mkdirSync, renameSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { Decrypter } from 'age-encryption';
import { AwsClient } from 'aws4fetch';

const require = createRequire(import.meta.url);
const Database = require('better-sqlite3');
const { ensureDeletionLog, entriesIn, importEntries, readBatch, signingKeyOf, lastShippedOf } = require('./deletion-log.js');

/** The sequence numbers in a deletions batch's name (…s12-40.…): { from, to }, or null. */
export const rangeOf = (name) => {
  const m = /\.s(\d+)-(\d+)\.[0-9a-f]+\.age$/.exec(String(name));
  return m ? { from: Number(m[1]), to: Number(m[2]) } : null;
};

/** The time in a backup's or a deletions batch's name (2026-10-10T11-40-00-000Z…), in ms; null if none. */
export const stampOf = (name) => {
  const m = /(\d{4}-\d{2}-\d{2})T(\d{2})-(\d{2})-(\d{2})-(\d{3})Z/.exec(String(name).split('/').pop() ?? '');
  return m ? Date.parse(`${m[1]}T${m[2]}:${m[3]}:${m[4]}.${m[5]}Z`) : null;
};

const LAB_ID = /^[A-Za-z0-9_-]{8,64}$/;

// A post-quantum key (`age-keygen -pq`) is AGE-SECRET-KEY-PQ-1…; an X25519 key AGE-SECRET-KEY-1….
const IDENTITY_RE = /AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]+/g;

/**
 * Every private key in text that may carry a note around it (or a whole key file, or two
 * keys, e.g. the old and the new one around a key change). Throws if there is none.
 */
export const identitiesFrom = (text) => {
  const found = [...new Set(String(text ?? '').match(IDENTITY_RE) ?? [])];
  if (!found.length) throw new Error('AGE_IDENTITY holds no age private key (AGE-SECRET-KEY-PQ-1… or AGE-SECRET-KEY-1…)');
  return found;
};

/** The first private key in the text (kept for callers that take one). */
export const identityFrom = (text) => identitiesFrom(text)[0];

/** Decrypt and gunzip a backup stream into a file. `identity` is one key or a list. */
export const openBackup = async (source, identity, to) => {
  const d = new Decrypter();
  for (const one of Array.isArray(identity) ? identity : [identity]) {
    try { d.addIdentity(one); } catch {
      // Never echo the key: say which kind failed to read.
      throw new Error(`AGE_IDENTITY holds a private key that does not read as one (${one.startsWith('AGE-SECRET-KEY-PQ-') ? 'post-quantum' : 'X25519'}; check it was copied whole)`);
    }
  }
  let plain;
  try {
    plain = await d.decrypt(source);
  } catch {
    throw new Error('this key does not open that backup (wrong key, or not a backup sealed to it)');
  }
  await pipeline(Readable.fromWeb(plain.pipeThrough(new DecompressionStream('gzip'))), createWriteStream(to, { mode: 0o600 }));
};

/** Is this file a sound registry database? Returns its record count, or throws why not. */
export const checkDatabase = (path) => {
  const db = new Database(path, { readonly: true, fileMustExist: true });
  try {
    const check = db.pragma('integrity_check', { simple: true });
    if (check !== 'ok') throw new Error(`the restored file failed SQLite's integrity check: ${check}`);
    return db.prepare('SELECT count(*) AS n FROM records').get().n;
  } finally {
    db.close();
  }
};

const s3 = (env) => {
  const need = ['BACKUP_S3_ENDPOINT', 'BACKUP_S3_BUCKET', 'BACKUP_S3_KEY_ID', 'BACKUP_S3_SECRET'];
  const missing = need.filter((k) => !(env[k] ?? '').trim());
  if (missing.length) throw new Error(`reading the bucket needs ${missing.join(', ')}`);
  const endpoint = env.BACKUP_S3_ENDPOINT.trim().replace(/\/+$/, '');
  const region =
    (env.BACKUP_S3_REGION ?? '').trim() || (/^https?:\/\/s3\.([a-z0-9-]+)\.backblazeb2\.com$/.exec(endpoint)?.[1] ?? '');
  if (!region) throw new Error('set BACKUP_S3_REGION');
  const client = new AwsClient({
    accessKeyId: env.BACKUP_S3_KEY_ID.trim(),
    secretAccessKey: env.BACKUP_S3_SECRET.trim(),
    service: 's3',
    region,
  });
  const base = `${endpoint}/${encodeURIComponent(env.BACKUP_S3_BUCKET.trim())}`;
  const get = async (url, fetchImpl) => {
    const res = await fetchImpl(await client.sign(url, { method: 'GET' }));
    if (!res.ok) {
      const code = /<Code>([A-Za-z]{1,64})<\/Code>/.exec(await res.text().catch(() => ''))?.[1];
      throw new Error(`storage answered ${res.status}${code ? ` ${code}` : ''}`);
    }
    return res;
  };
  return {
    object: async (key, fetchImpl) =>
      (await get(`${base}/${key.split('/').map(encodeURIComponent).join('/')}`, fetchImpl)).body,
    /** Every object name under a prefix (ListObjectsV2, following continuation). */
    list: async (prefix, fetchImpl) => {
      const names = [];
      let token;
      do {
        const q = new URLSearchParams({ 'list-type': '2', prefix, ...(token ? { 'continuation-token': token } : {}) });
        const xml = await (await get(`${base}?${q}`, fetchImpl)).text();
        for (const m of xml.matchAll(/<Key>([^<]+)<\/Key>/g)) names.push(m[1]);
        token = /<IsTruncated>true<\/IsTruncated>/.test(xml)
          ? /<NextContinuationToken>([^<]+)<\/NextContinuationToken>/.exec(xml)?.[1]
          : undefined;
      } while (token);
      return names;
    },
  };
};

/**
 * Restore. `from` is { file } or { object } (a bucket object name). Writes `to` (refusing an
 * existing file unless `replace`), checks it, and with `labDir` brings the lab files back
 * from `<prefix>/<network>/lab-results/` next to the object. Returns what it did.
 */
export const restore = async ({
  from,
  to,
  replace = false,
  labDir,
  deletionsFrom,
  withoutDeletions = false,
  skipUncheckedDeletions = false,
  deletionsKeyFrom,
  env = process.env,
  fetchImpl = fetch,
  log = console.log,
}) => {
  const identity = identitiesFrom(env.AGE_IDENTITY);
  if (existsSync(to) && !replace) throw new Error(`${to} exists: add --replace to put the backup in its place`);
  // Where the deletions batches are: beside the backup, or where --deletions-from says.
  const folder = from.object ? from.object.split('/').slice(0, -1).join('/') : deletionsFrom ? String(deletionsFrom).replace(/\/+$/, '') : null;
  if (replace && !folder && !withoutDeletions) {
    throw new Error(
      'a restore into service must bring back what was deleted since the backup: use --from-bucket, or --deletions-from <bucket folder> (e.g. veilcore-registry/mainnet); --without-deletions only if the bucket is gone',
    );
  }
  const part = `${to}.restoring-${Date.now()}`;
  try {
    const source = from.file
      ? Readable.toWeb(createReadStream(from.file))
      : await s3(env).object(from.object, fetchImpl);
    await openBackup(source, identity, part);
    const records = checkDatabase(part);
    // A newer backup's signing key, for a backup from before deletions were logged.
    const keysFrom = [];
    if (deletionsKeyFrom) {
      const tmp = `${part}.key-source`;
      try {
        const src = existsSync(deletionsKeyFrom)
          ? Readable.toWeb(createReadStream(deletionsKeyFrom))
          : await s3(env).object(deletionsKeyFrom, fetchImpl);
        await openBackup(src, identity, tmp);
        const kdb = new Database(tmp, { readonly: true, fileMustExist: true });
        try {
          const k = signingKeyOf(kdb);
          if (!k) throw new Error(`${deletionsKeyFrom} holds no signing key either: name a backup made after deletions were logged`);
          keysFrom.push(k);
        } finally {
          kdb.close();
        }
      } finally {
        rmSync(tmp, { force: true });
      }
    }
    const dels = await carryDeletions({
      keysFrom,
      part,
      old: replace && existsSync(to) ? to : null,
      folder,
      backupAt: stampOf(from.object ?? from.file),
      identity,
      skipUnchecked: skipUncheckedDeletions,
      env,
      fetchImpl,
    });
    if (withoutDeletions && !folder) log('WITHOUT DELETIONS FROM THE BUCKET: anything deleted after this backup was taken, and not in the file it replaces, comes back');
    log(
      `deletions to apply again at start-up: ${dels.added} (${dels.fromBucket} from ${dels.batches} bucket batches, ${dels.fromOld} from the file it replaces)` +
        (dels.unchecked ? `; ${dels.unchecked} batches LEFT OUT (did not open or not signed with this database's key)` : '') +
        (dels.oldUnreadable ? '; the file it replaces did not open, so deletions it had not sent are not carried over' : '') +
        (dels.nothingToCheck ? '; NOTE: this backup knows of no deletion sent before it and the folder holds none, so there was nothing to check the folder against' : ''),
    );
    let keptAs;
    if (existsSync(to)) {
      keptAs = `${to}.before-restore-${new Date().toISOString().replace(/[:.]/g, '-')}`;
      renameSync(to, keptAs);
    }
    // A journal or WAL left by the file it replaces would be replayed into this one.
    for (const side of ['-journal', '-wal', '-shm']) if (existsSync(to + side)) renameSync(to + side, `${keptAs ?? to}${side}.old`);
    renameSync(part, to);
    log(`restored ${to}: ${records} records, integrity ok${keptAs ? `; the file it replaced is kept as ${keptAs}` : ''}`);
    let labFiles = 0;
    if (labDir) {
      if (!from.object) throw new Error('lab files come from the bucket: use --from-bucket');
      const prefix = `${from.object.split('/').slice(0, -1).join('/')}/lab-results/`;
      const bucket = s3(env);
      mkdirSync(labDir, { recursive: true, mode: 0o700 });
      for (const key of await bucket.list(prefix, fetchImpl)) {
        const id = key.slice(prefix.length);
        if (!LAB_ID.test(id)) continue;
        const dest = join(labDir, id);
        if (existsSync(dest)) continue;
        const tmp = `${dest}.tmp-restore`;
        await pipeline(Readable.fromWeb(await bucket.object(key, fetchImpl)), createWriteStream(tmp, { mode: 0o600 }));
        renameSync(tmp, dest);
        labFiles += 1;
      }
      log(`lab files: ${labFiles} brought back into ${labDir}`);
    }
    return { records, keptAs, labFiles, deletions: dels };
  } finally {
    rmSync(part, { force: true });
  }
};

/**
 * Copy into the restored file (`part`) the deletions it lacks: from the file it replaces
 * (`old`, when it opens) and from the bucket `folder`'s deletions/ batches numbered after the
 * last one the restored file knew was sent. The batches must cover those numbers without a gap.
 * Each one needed must open with `identity` and be signed with the signing key of the restored
 * file, of the file it replaces, or one of `keysFrom`; otherwise this throws, unless
 * `skipUnchecked`. A batch dated before the backup (`backupAt`) that fails either way is skipped.
 * They go in marked not applied: the registry applies them when it starts.
 */
export const carryDeletions = async ({ part, old, folder, backupAt, identity, keysFrom = [], skipUnchecked = false, env, fetchImpl = fetch }) => {
  const out = { added: 0, fromOld: 0, fromBucket: 0, batches: 0, unchecked: 0, oldUnreadable: false, nothingToCheck: false };
  const db = new Database(part);
  try {
    ensureDeletionLog(db);
    const own = signingKeyOf(db);
    const keys = [own, ...keysFrom].filter(Boolean);
    // The last number this backup knew was sent: every number up to it is in it already.
    const sent = lastShippedOf(db);
    out.lastSent = sent;
    if (old) {
      try {
        const o = new Database(old, { readonly: true, fileMustExist: true });
        try {
          const k = signingKeyOf(o);
          if (k && !keys.some((x) => x.equals(k))) keys.push(k);
          out.fromOld = importEntries(db, entriesIn(o));
        } finally {
          o.close();
        }
      } catch {
        out.oldUnreadable = true;
      }
    }
    if (folder) {
      const bucket = s3(env);
      const prefix = `${folder}/deletions/`;
      const all = (await bucket.list(prefix, fetchImpl)).map((name) => ({ name, at: stampOf(name), range: rangeOf(name) })).filter((b) => b.range);
      // None missing: a batch holding the last number sent, and every number after it.
      if (sent > 0 && !all.some((b) => b.range.from <= sent && sent <= b.range.to)) {
        throw new Error(
          `${prefix} holds no batch with deletion number ${sent}, which this backup says was sent: is it the right folder (--deletions-from)? If it is, batches are missing`,
        );
      }
      const after = all.filter((b) => b.range.to > sent).sort((a, b) => a.range.from - b.range.from || a.range.to - b.range.to);
      let next = sent + 1;
      for (const b of after) {
        if (b.range.from > next) throw new Error(`${prefix} is missing deletion numbers ${next} to ${b.range.from - 1}: batches are missing, so a restore now could bring back what they deleted`);
        next = Math.max(next, b.range.to + 1);
      }
      if (sent === 0 && !all.length) out.nothingToCheck = true;
      for (const b of after) {
        const beforeBackup = backupAt !== null && b.at !== null && b.at < backupAt;
        out.batches += 1;
        let text;
        try {
          const d = new Decrypter();
          for (const one of Array.isArray(identity) ? identity : [identity]) d.addIdentity(one);
          text = await d.decrypt(new Uint8Array(await new Response(await bucket.object(b.name, fetchImpl)).arrayBuffer()), 'text');
        } catch {
          // Sent before the backup was taken: everything in it is in the backup already, so a
          // batch sealed to a key since destroyed (docs/rotate-backup-key.md) is not needed.
          if (beforeBackup) { out.batches -= 1; continue; }
          if (skipUnchecked) { out.unchecked += 1; continue; }
          const kid = /\.key-([0-9a-f]{12})\./.exec(b.name)?.[1];
          throw new Error(`the deletions batch ${b.name} did not open${kid ? ` (sealed to key ${kid}: put that private key in AGE_IDENTITY too)` : ''}`);
        }
        let batch = readBatch(text, keys);
        if (batch.entries && (batch.from !== b.range.from || batch.to !== b.range.to)) batch = { error: 'its name does not match the numbers it holds' };
        if (!batch.entries) {
          if (beforeBackup) { out.batches -= 1; continue; }
          if (skipUnchecked) { out.unchecked += 1; continue; }
          if (!own && !keysFrom.length) {
            throw new Error(
              'this backup was made before deletions were logged (it holds no signing key), so the deletion batches sent since can\'t be checked against it. ' +
                'Add --deletions-key-from <a newer backup: a downloaded file, or its name in the bucket> to check them with that backup\'s key',
            );
          }
          throw new Error(`the deletions batch ${b.name} is not signed with this database's key (${batch.error}); someone other than the registry may have written it. Stop and look; --skip-unchecked-deletions restores without it`);
        }
        out.fromBucket += importEntries(db, batch.entries.map((e) => ({ ...e, shipped: true })));
      }
    }
    out.added = out.fromOld + out.fromBucket;
    return out;
  } finally {
    db.close();
  }
};

const main = async () => {
  const args = process.argv.slice(2);
  const val = (name) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const file = val('--file');
  const object = val('--from-bucket');
  const to = val('--to');
  if ((!file && !object) || (file && object) || !to) {
    console.error(
      'usage: node restore.mjs (--file <backup.sqlite.gz.age> | --from-bucket <object name>) --to <db file> [--replace] [--lab-results <folder>]\n' +
        '       [--deletions-from <bucket folder>] [--deletions-key-from <newer backup>] [--without-deletions] [--skip-unchecked-deletions]\n' +
        'The private key (AGE-SECRET-KEY-PQ-1… or AGE-SECRET-KEY-1…) is read from AGE_IDENTITY: read -s AGE_IDENTITY; export AGE_IDENTITY',
    );
    process.exit(2);
  }
  try {
    await restore({
      from: file ? { file } : { object },
      to,
      replace: args.includes('--replace'),
      labDir: val('--lab-results'),
      deletionsFrom: val('--deletions-from'),
      withoutDeletions: args.includes('--without-deletions'),
      skipUncheckedDeletions: args.includes('--skip-unchecked-deletions'),
      deletionsKeyFrom: val('--deletions-key-from'),
    });
  } catch (e) {
    console.error(`NOT RESTORED: ${e.message}`);
    process.exit(1);
  }
};

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) await main();
