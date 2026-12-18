# Rotating the backup key (post-quantum from 3 Dec 2026)

**New keys are post-quantum (3 Dec 2026).** Every new backup key is made with
`age-keygen -pq`: its public key starts `age1pq1…` (about 2,000 characters) and its private key
`AGE-SECRET-KEY-PQ-1…`. A backup sealed to it is locked with X25519 and ML-KEM-768 together
(age's `mlkem768x25519`), so a copy someone takes today stays shut unless both are broken
("harvest now, decrypt later"; the app repo's `docs/design/hybrid-encryption.md`). It needs
`age` 1.3.0 or later on the Mac. `BACKUP_AGE_RECIPIENT` takes exactly one key: never the old
and the new together, because a file sealed to both opens with the old X25519 key alone. The
registry refuses two keys, a key with a line break in it, a key cut short, and a private key.

The steps below are the same whether this is the first post-quantum key or a later change.
Section 8 is how to go back, and section 9 removes the old backups.

**Why.** Every off-site backup is encrypted to the operator's backup key (README, "Off-site
backups"). Backups taken before records were sealed, and before the purge
(`scripts/purge-plaintext.mjs`), hold every record in plain text. They are object-locked, so
nobody can delete them early, and whoever has the private key can open them. Until that key
is gone, "VeilCore can't read your records" is not true of those backups.

The fix: make a new key, send new backups to it, check one, then destroy the old private
key. The old backups stay in the bucket until the lifecycle rule removes them, about
181 days after upload, but nobody can open them.

**Rules while doing this.**

- Never paste a private key (`AGE-SECRET-KEY-...`) into Railway, a chat, an email, a
  ticket or a terminal command line. Only the public key (`age1...`) goes into Railway.
- The steps below never print a private key or the operator token on screen.
- Do it in one sitting if you can. It takes about 30 minutes.

**What you need:** your computer with `age` 1.3.0 or later (`brew install age`, or
`brew upgrade age` if it is already there; `age --version` must print 1.3.0 or higher), the
password manager (Apple Passwords),
the Railway dashboard, the Backblaze bucket page, and the operator token (in the password
manager).

## 1. Before you start

1. The purge has been run with `--apply --vacuum` on the live database, in a maintenance
   window (README, "The purge": the rebuild locks the whole file, and the server's requests
   fail while it runs), and the app still shows people their records.
2. Destroying the old key (step 6) also destroys your way back to before the purge: the
   only copies from before it are the backups the old key opens. Only go on once you are
   sure the purge went right.

## 2. Make the new key

In Terminal on your own computer (not on Railway):

```
mkdir -m 700 ~/veilcore-key-tmp
umask 077
age-keygen -pq -o ~/veilcore-key-tmp/new-backup-key.txt
chmod 600 ~/veilcore-key-tmp/new-backup-key.txt
```

It prints `Public key: age1pq1...`, a very long line. That is the **public** key; it is safe
to copy, but don't copy it from the screen (it is easy to miss a piece). The private key is
only in the file. Now:

1. Make a **new** Apple Passwords item, named e.g. "VeilCore backup key PQ" with today's
   date. Keep the old item for now. Fill it from the file without opening it in an editor:

   ```
   grep -oE 'AGE-SECRET-KEY-(PQ-)?1[0-9A-Z]+' ~/veilcore-key-tmp/new-backup-key.txt | tr -d '\n' | pbcopy
   ```

   Paste into the item's **Password** field (the private key line only). Then

   ```
   pbcopy < ~/veilcore-key-tmp/new-backup-key.txt
   ```

   and paste into the item's **Notes** (the whole file, with its date and public key). Save,
   then `pbcopy < /dev/null`. The private key line is short (`AGE-SECRET-KEY-PQ-1…`, 77
   characters): also write it on paper, check it letter by letter, and keep the sheet with
   the maintenance key's paper copy. Lose every copy and no one can open the new backups.
2. Copy the public key to the clipboard straight from the file, for step 3:

   ```
   age-keygen -y ~/veilcore-key-tmp/new-backup-key.txt | tr -d '\n' | pbcopy
   ```

3. Only after the password manager item is saved (open it and check the Password field
   starts `AGE-SECRET-KEY-PQ-1`): delete the file and the folder:

   ```
   rm -r ~/veilcore-key-tmp
   ```

Lose the new private key and the new backups can't be opened by anyone, so check the
password manager item saved before you delete the file.

## 3. Point the registry at the new key

The registry code that takes a post-quantum key must be deployed **before** the variable is
changed (an older build reads `age1pq1…` but its restore tool can't take the new private
key). Check the deploy that has it is live first.

1. Work out the new key's short id while the public key is still on the clipboard:

   ```
   pbpaste | tr -d '[:space:]' | shasum -a 256 | cut -c1-12
   ```

   Write the 12 characters down (they are not secret).
2. Railway, service `veilcore-api`, Variables: edit `BACKUP_AGE_RECIPIENT`, select all of the
   old value, paste (the whole `age1pq1…` line, one line, nothing added). Save, then Deploy.
   Then clear the clipboard: `pbcopy < /dev/null`.
3. In the deploy log, the line `backup: on, to ..., sealed to key <id> (post-quantum hybrid), ...`
   must show that id. If it shows `BACKUP: ...` with a reason instead (not a valid age public
   key, must be exactly one public key on one line), the key was copied wrongly. Copy the new
   item's Password field from Apple Passwords, then make the public key again from it, with no
   file:

   ```
   pbpaste | grep -oE 'AGE-SECRET-KEY-(PQ-)?1[0-9A-Z]+' | age-keygen -y | tr -d '\n' | pbcopy
   ```

   Paste that into the variable, deploy again, then `pbcopy < /dev/null`. No backups are made
   while it says that.

## 4. Take a fresh backup now

The operator token is read without showing it, and passed to `curl` on its standard input
so it is not on the command line:

```
read -rs VEILCORE_OPERATOR_TOKEN     # paste the token, press Enter (nothing shows)
printf 'x-operator-token: %s\n' "$VEILCORE_OPERATOR_TOKEN" \
  | curl -sS -X POST -H @- https://veilcore-api-production.up.railway.app/admin/backup
```

The answer is `{"ok":true,"object":"veilcore-registry/mainnet/2026-….key-….sqlite.gz.age","records":…}`.
The 12 characters after `key-` must be the new id from step 3. (For the test registry, use its address instead.)

Check the status says the same:

```
printf 'x-operator-token: %s\n' "$VEILCORE_OPERATOR_TOKEN" \
  | curl -sS -H @- https://veilcore-api-production.up.railway.app/admin/backup
unset VEILCORE_OPERATOR_TOKEN
pbcopy < /dev/null      # clear the clipboard: the token was on it
```

`recipientId` is the new id, `recipientKind` is `hybrid`, `lastError` is `null`.

## 5. Check the new backup opens with the new key, and not with the old one

1. Make an empty folder, `mkdir -m 700 ~/veilcore-check`, and download that one backup file
   from the Backblaze bucket page into it (only that file). Then point `F` at it, so no file
   name has to be typed:

   ```
   F=$(ls ~/veilcore-check/*.sqlite.gz.age)
   echo "$F"
   ```

   It must print one path. (Run the commands below in the same Terminal window, so `F` is
   still set.)
2. Copy the **new** private key from Apple Passwords (the item's Password field), then:

   ```
   cd ~/veilcore-check
   age -d -i <(pbpaste | grep -oE 'AGE-SECRET-KEY-(PQ-)?1[0-9A-Z]+') "$F" | gunzip > restored.db
   pbcopy < /dev/null      # clear the clipboard
   sqlite3 restored.db "PRAGMA integrity_check; SELECT count(*) FROM records;"
   ```

   The key goes from the clipboard straight to `age` through a pipe: it is never written to
   a file or shown. `ok` and the record count mean the backup is good. (The pattern takes both
   kinds of key. The one this page used before, `'AGE-SECRET-KEY-[0-9A-Z]*'`, stops at the
   `-PQ-` and gives `age` half a key.) `age-inspect "$F"` should say the file uses
   post-quantum encryption.

   Then the same with the registry's own tool, which is what a real restore uses. Copy the
   new key again (Password field), and from the registry folder (`npm ci` once):

   ```
   export AGE_IDENTITY="$(pbpaste)"
   pbcopy < /dev/null
   node restore.mjs --file "$F" --to ~/veilcore-check/restored2.db
   unset AGE_IDENTITY
   ```

   The key goes from the clipboard into the variable without being typed or shown, and never
   into the shell history. (Don't paste a key at a `read` prompt: if more than one line is
   pasted, `read` takes the first and the shell runs the rest as commands, which puts the key
   in `~/.zsh_history`.) It must print the same record count and `integrity ok`.
3. Check it is the purged database: from the registry folder,

   ```
   node scripts/purge-plaintext.mjs --db ~/veilcore-check/restored.db
   ```

   prints a dry run (it changes nothing). Its counts should match what the purge left on the
   live database: 0 sealed records whose clear fields are to be cut, 0 transfers to empty,
   0 handles to replace. Rows it still lists as "reported" or "skipped" are the holders the
   purge deliberately left alone; they are in the live database too.
4. Copy the **old** private key and try it on the same file:

   ```
   age -d -i <(pbpaste | grep -oE 'AGE-SECRET-KEY-(PQ-)?1[0-9A-Z]+') "$F" > /dev/null
   pbcopy < /dev/null
   ```

   It must fail with `no identity matched any of the recipients`. If it opens, the
   registry is still using the old key: go back to step 3.
5. Delete the check folder: `rm -r ~/veilcore-check`.

## 6. Destroy the old private key

Only after step 5 passed.

The deletions the registry sends to the bucket (`deletions/`, README "Deletions and backups")
are sealed to the key of their day too. A restore needs only those sent after the backup it
restores, so once a backup sealed to the new key exists, the old key isn't needed for them: a
batch sent before that backup that no longer opens is skipped, not an error.

**Moving from an X25519 key to a post-quantum one:** the old key is then the only way into the
last 30 days of restore points. Keep it until those old backups are deleted (section 9,
step 4, 30 days on), then do this section. The exception: if the old key is the one from
before the purge and pre-purge backups are still in the bucket, delete those files first
(section 9, steps 2 and 3); deleting them, not the key, is what protects them.

1. In Apple Passwords, delete the **old** "VeilCore backup key" item. Then open
   **Recently Deleted** in Apple Passwords and delete it there too, so it is gone for good.
2. Look for copies on this computer and delete them:

   ```
   find ~ -name 'veilcore-backup-key*' -o -name 'restored.db' 2>/dev/null
   ```

   Delete each file it lists (drag it to the Bin in Finder), and empty the Bin.
3. Any other copy (printed, on a USB stick, in another password manager, sent to someone):
   destroy it. Ask anyone who was given it to delete theirs.
4. Railway: if the service's volume has Railway backups (service, Volume, Backups), delete
   the ones taken before the purge. They are full copies of the database, not encrypted to
   our key.

From now on, only backups whose name says `key-<new id>` can be opened. Older ones (named
`key-<old id>`, or with no `key-` part at all) stay in the bucket until their 30-day lock
and the lifecycle rule remove them, but nobody can read them.

## 7. Afterwards

1. Write down the date and the new key id where the team keeps operational notes.
2. Only now may the site or anything else say that VeilCore can't read backups made before
   sealing.
3. Run the restore check (README, "Restoring, or checking a backup can be restored") with
   the new key now and then, as before.

## 8. Going back (if a step above fails)

Until step 6, nothing is lost: the old private key still opens every older backup, and the
new key every newer one.

- **The new key's backups don't open** (step 5 fails): set `BACKUP_AGE_RECIPIENT` back to the
  old public key. Copy the old item's key from Apple Passwords, then, with no file:

  ```
  pbpaste | grep -oE 'AGE-SECRET-KEY-(PQ-)?1[0-9A-Z]+' | age-keygen -y | tr -d '\n' | pbcopy
  ```

  Paste that into the variable, `pbcopy < /dev/null`, deploy, take a backup (step 4) and check it opens
  with the old key. Then start again from section 2 with a fresh key; delete the failed new
  key's item.
- **The new code misbehaves**: redeploy the previous registry deployment in Railway. Older
  code reads an `age1pq1…` key too (it only checks the `age1` start and the checksum), so
  backups go on; but put the old public key back as well, because an older `restore.mjs`
  can't take the new private key.
- **Never** put the old and the new key in the variable together, as a halfway house. A file
  sealed to both opens with the old key alone, so it is not post-quantum at all; the registry
  refuses it.

## 9. Removing old backups (housekeeping)

Destroying a key stops someone who steals the key. It does nothing against someone who
already copied a backup file and waits for X25519 to be broken. What helps is that the old
files no longer exist. Nothing in the registry deletes backups: its bucket key can only write.
Old files go only by the bucket's lifecycle rule or by hand.

1. **The lifecycle rule.** Backblaze, Buckets, the registry bucket, Lifecycle Settings. As set
   on the live bucket (checked 9 Dec 2026): hide after 180 days, delete 1 day after hiding, so
   each backup and each lab file's copy goes about 181 days after upload (README, "Off-site
   backups"). If it ever says "Keep all versions of the file", there is no rule: set that one
   again.
2. **Find what is old.** In the bucket's file browser, open `veilcore-registry/mainnet/`.
   Backups from before 16 Oct 2026 have no `key-` part in their name. Backups from before the
   purge (README, "The purge") hold every record in plain text. List them, by name and date.
3. **Delete them.** Each is past its 30-day Object Lock by now if it is from before 3 Nov
   2026. Turn on "Show all versions", select those files, Delete. Deleting in the browser only
   hides a file when versions are kept: check, with all versions shown, that no version of
   them is left (delete each version if one is). A file still under lock refuses; wait until
   its date and do it then.
4. **Once post-quantum backups have run for 30 days** and one has passed section 5: delete the
   X25519 backups too (named `key-<old id>`). They hold no records in plain text, but they do
   hold the registry's metadata (who delivered to whom, when) under the old lock. Keep the
   newest 30 days of post-quantum backups as the restore points.
5. **Other copies.** Railway, `veilcore-api`, Volume, Backups: delete any taken before the
   purge (they are plain database copies). On the Mac, look for leftovers from restore checks:

   ```
   find ~ \( -name 'restored*.db' -o -name '*.sqlite.gz.age' -o -name 'veilcore-backup-key*' \) 2>/dev/null
   ```

   and delete what it lists. On the volume, `veilcore.db.before-restore-*` files from a past
   restore are full copies too.
6. Write down the date, and which files were deleted (names only), with the operational notes.

