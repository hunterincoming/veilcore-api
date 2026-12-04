// Records a holder deleted (DELETE /api/records).
//
// Without this the registry forgot a deleted id at once: a save already on its way, another tab
// or device, or a restored backup put the row straight back, proof code and check link included.
// An id stays deleted for every holder, so it can't be reused for something else either. The
// proof code is kept so a check link can still say whether it was dated before the deletion.
//
// SPDX-License-Identifier: Apache-2.0

const DELETED_CODE = 'deleted';
/** A save whose correction link names a deleted id: the row itself is live, only its link is refused. */
const LINKS_DELETED_CODE = 'links-deleted';
const DELETED_REASON = 'this record was deleted by its holder; it can’t be saved again';
const LICENCE_DELETED_REASON = 'this license was deleted by its holder; it can’t be saved again';
/** A save of an id a change-of-keys restore removed and may put back (holder-move.js). */
const RESERVED_CODE = 'reserved';
const RESERVED_REASON = 'this id is held back while VeilCore settles a change of keys; it can’t be saved now';

const setupTombstones = (db) => {
  db.exec(`
    CREATE TABLE IF NOT EXISTS record_tombstones (
      id          TEXT PRIMARY KEY,
      holder_key  TEXT NOT NULL,
      fingerprint TEXT,
      deleted_at  INTEGER NOT NULL
    );
    -- Licence ids a holder deleted, the same way (eighth review: a leaver deleted a licence and
    -- saved its id again under a second key, so a reversal couldn't put it back).
    CREATE TABLE IF NOT EXISTS license_tombstones (
      id          TEXT PRIMARY KEY,
      holder_key  TEXT NOT NULL,
      deleted_at  INTEGER NOT NULL
    );
  `);
  const licenceGone = db.prepare('SELECT 1 FROM license_tombstones WHERE id = ?');
  const putLicence = db.prepare('INSERT INTO license_tombstones (id, holder_key, deleted_at) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING');
  const getOne = db.prepare('SELECT id, holder_key, fingerprint, deleted_at FROM record_tombstones WHERE id = ?');
  const put = db.prepare(
    `INSERT INTO record_tombstones (id, holder_key, fingerprint, deleted_at) VALUES (?, ?, ?, ?)
     ON CONFLICT(id) DO NOTHING`,
  );
  return {
    /** The tombstone for this id, or undefined. */
    of: (id) => (typeof id === 'string' ? getOne.get(id) : undefined),
    isDeleted: (id) => typeof id === 'string' && !!getOne.get(id),
    mark: (id, holder, fingerprint, at) => put.run(id, holder, typeof fingerprint === 'string' ? fingerprint : null, at),
    licenceDeleted: (id) => typeof id === 'string' && !!licenceGone.get(id),
    markLicence: (id, holder, at) => putLicence.run(id, holder, at),
    licenceRefusal: (id) => ({ id: String(id).slice(0, 128), reason: LICENCE_DELETED_REASON, code: DELETED_CODE }),
    reservedRefusal: (id) => ({ id: String(id).slice(0, 128), reason: RESERVED_REASON, code: RESERVED_CODE }),
    /** The per-row refusal for a save of a deleted id. */
    refusal: (id) => ({ id: String(id).slice(0, 128), reason: DELETED_REASON, code: DELETED_CODE }),
    /** The per-row refusal for a save whose correction link names a deleted id. */
    linkRefusal: (id, field) => ({
      id: String(id).slice(0, 128),
      reason: `${field} names a record that was deleted by its holder; nothing was changed`,
      code: LINKS_DELETED_CODE,
      field,
    }),
  };
};

module.exports = { setupTombstones, DELETED_CODE, LINKS_DELETED_CODE, DELETED_REASON, RESERVED_CODE };
