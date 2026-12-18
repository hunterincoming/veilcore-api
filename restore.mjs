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
// None may be missing. The folder holds, beside the batches, a signed head marker naming the
// highest number sent, uploaded again with every send and every backup, so the newest is always
// recent whatever the bucket's lifecycle has removed. The restore needs a marker signed with the
// database's key (a wrong or empty folder has none) at or past the last number the backup knew
// was sent, and batches that pass the signature check covering every number from there up to
// the marker, without a gap. Only checked batches count towards that: an object someone else
// put in the folder can't fake one, nor block the restore by its name alone. A batch after the
// backup that doesn't open, or isn't signed with the database's key, stops the restore unless
// --skip-unchecked-deletions is given (it then says how many were left out); one from before the
// backup is skipped, as everything in it is in the backup already. A backup made before deletions were logged holds no signing key: name a newer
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
const { ensureDeletionLog, entriesIn, importEntries, readBatch, readMarker, raiseMeta, signingKeyOf, lastShippedOf } = require('./deletion-log.js');

/** The number in a head marker's name (…head-40.…), or null. */
export const headOf = (name) => {
  const m = /\.head-(\d+)\.[0-9a-f]+\.age$/.exec(String(name));
  return m ? Number(m[1]) : null;
};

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
  // --without-deletions leaves the bucket's deletions out even beside a bucket backup (a bucket
  // whose deletions/ folder is gone, or a registry from before the log): said loudly below.
  const folder = withoutDeletions ? null : from.object ? from.object.split('/').slice(0, -1).join('/') : deletionsFrom ? String(deletionsFrom).replace(/\/+$/, '') : null;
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
    if (withoutDeletions) log('WITHOUT DELETIONS FROM THE BUCKET: anything deleted after this backup was taken, and not in the file it replaces, comes back');
    log(
      `deletions to apply again at start-up: ${dels.added} (${dels.fromBucket} from ${dels.batches} bucket batches, ${dels.fromOld} from the file it replaces)` +
        (dels.unchecked ? `; ${dels.unchecked} batches LEFT OUT (did not open or not signed with this database's key)` : '') +
        (dels.oldUnreadable ? '; the file it replaces did not open, so deletions it had not sent are not carried over' : ''),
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

/** Open one bucket object with `identity`, as text; null if it doesn't open. */
const openText = async (bucket, name, identity, fetchImpl) => {
  try {
    const d = new Decrypter();
    for (const one of Array.isArray(identity) ? identity : [identity]) d.addIdentity(one);
    return await d.decrypt(new Uint8Array(await new Response(await bucket.object(name, fetchImpl)).arrayBuffer()), 'text');
  } catch {
    return null;
  }
};

/**
 * Copy into the restored file (`part`) the deletions it lacks: from the file it replaces
 * (`old`, when it opens) and from the bucket `folder`'s deletions/ batches numbered after the
 * last one the restored backup knew was sent (the floor, taken once, before either import).
 * The newest head marker signed with a known key says how far the numbers must run; checked
 * batches must cover them without a gap. Keys: the restored file's, the replaced file's, and
 * `keysFrom`. A batch after the backup (`backupAt`) that doesn't open or isn't signed throws,
 * unless `skipUnchecked`; one before it is skipped. They go in marked not applied: the registry
 * applies them when it starts.
 */
export const carryDeletions = async ({ part, old, folder, backupAt, identity, keysFrom = [], skipUnchecked = false, env, fetchImpl = fetch }) => {
  const out = { added: 0, fromOld: 0, fromBucket: 0, batches: 0, unchecked: 0, oldUnreadable: false };
  const db = new Database(part);
  try {
    ensureDeletionLog(db);
    const own = signingKeyOf(db);
    const keys = [own, ...keysFrom].filter(Boolean);
    // The floor, once, from the backup as restored: every number up to it is in it already. Both
    // imports use it; an import raises the file's own number, which must not move the floor.
    const floor = lastShippedOf(db);
    out.lastSent = floor;
    let oldEntries = [];
    if (old) {
      try {
        const o = new Database(old, { readonly: true, fileMustExist: true });
        try {
          const k = signingKeyOf(o);
          if (k && !keys.some((x) => x.equals(k))) keys.push(k);
          oldEntries = entriesIn(o);
        } finally {
          o.close();
        }
      } catch {
        out.oldUnreadable = true;
      }
    }
    let toImport = [];
    let head = 0;
    if (folder) {
      const bucket = s3(env);
      const prefix = `${folder}/deletions/`;
      const listed = (await bucket.list(prefix, fetchImpl)).map((name) => ({ name, at: stampOf(name), range: rangeOf(name), head: headOf(name) }));
      const noKeyMessage =
        'this backup was made before deletions were logged (it holds no signing key), so the deletion batches sent since can\'t be checked against it. ' +
        'Add --deletions-key-from <a newer backup: a downloaded file, or its name in the bucket> to check them with that backup\'s key';
      // The highest head marker that checks out, by the number in its name, never its date (a
      // genuine older marker put up again under a newer date, or a clock that was off, must not
      // win: review round 3). It counts only if the number it signs is the one its name says.
      // One that doesn't check out is skipped: it can't block.
      const markers = listed.filter((b) => b.head !== null).sort((a, b) => b.head - a.head || (b.at ?? 0) - (a.at ?? 0));
      let marker = null;
      for (const m of markers) {
        const text = await openText(bucket, m.name, identity, fetchImpl);
        if (text === null) continue;
        const r = readMarker(text, keys);
        if (r.noKey) throw new Error(noKeyMessage);
        if (r.head !== undefined && r.head === m.head) { marker = r; break; }
      }
      if (!marker) {
        throw new Error(
          `${prefix} holds no head marker signed with this database's key: is it the right folder (--deletions-from)? ` +
            'The registry puts one there with every send and every backup; without it nothing can be checked (--without-deletions only if the bucket is gone)',
        );
      }
      head = marker.head;
      if (head < floor) {
        throw new Error(`${prefix} says deletions were sent up to number ${head}, but this backup knew of ${floor}: it is not this registry's folder, or its newest markers are missing`);
      }
      // Open every batch that may hold a number past the floor; only the checked ones count.
      const covered = [];
      for (const b of listed.filter((x) => x.range && x.range.to > floor).sort((x, y) => x.range.from - y.range.from)) {
        const beforeBackup = backupAt !== null && b.at !== null && b.at < backupAt;
        const text = await openText(bucket, b.name, identity, fetchImpl);
        let batch = text === null ? { error: 'did not open' } : readBatch(text, keys);
        if (batch.entries && (batch.from !== b.range.from || batch.to !== b.range.to)) batch = { error: 'its name does not match the numbers it holds' };
        if (!batch.entries) {
          // Sent before the backup was taken: everything in it is in the backup already (a batch
          // sealed to a key since destroyed, docs/rotate-backup-key.md, is not needed).
          if (beforeBackup) continue;
          if (skipUnchecked) { out.unchecked += 1; continue; }
          if (batch.noKey) throw new Error(noKeyMessage);
          if (text === null) {
            const kid = /\.key-([0-9a-f]{12})\./.exec(b.name)?.[1];
            throw new Error(`the deletions batch ${b.name} did not open${kid ? ` (sealed to key ${kid}: put that private key in AGE_IDENTITY too)` : ''}`);
          }
          throw new Error(`the deletions batch ${b.name} is not signed with this database's key (${batch.error}); someone other than the registry may have written it. Stop and look; --skip-unchecked-deletions restores without it`);
        }
        out.batches += 1;
        covered.push(batch);
        toImport.push(...batch.entries.map((e) => ({ ...e, shipped: true })));
      }
      // Every number from the floor to the marker, in checked batches, without a gap.
      let next = floor + 1;
      for (const b of covered.sort((x, y) => x.from - y.from)) {
        if (b.from > next && next <= head) break;
        next = Math.max(next, b.to + 1);
      }
      if (next <= head) {
        throw new Error(`${prefix} is missing deletion numbers from ${next} (up to ${head}): batches are missing or didn't check out, so a restore now could bring back what they deleted`);
      }
    }
    // The file it replaces first, then the bucket: both with the same floor.
    db.transaction(() => {
      out.fromOld = importEntries(db, oldEntries, { floor });
      out.fromBucket = importEntries(db, toImport, { floor });
      // Numbers given out from now on come after every number the folder has seen, so none is
      // used again (a batch left out, or entries not brought back, keep theirs).
      if (head) {
        raiseMeta(db, 'next_seq', head + 1);
        raiseMeta(db, 'last_shipped_seq', head);
      }
    })();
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
