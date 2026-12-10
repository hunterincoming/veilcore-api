# Reversing a change of keys (operator procedure)

**When.** Someone changed a holder's keys who shouldn't have. Typically a coordinator left an
association with a copy of its backup file, and used it to "change the locks" before the
association did. The records then sit under the leaver's new key, sealed with the leaver's new
vault key, and the association's own keys get `410 key-changed`. The site tells the association
to contact VeilCore, and shows two reference codes: the stored form (`h1:…`) of its old key and of
the new key it was changing to. Neither code is a key, and neither can be used as one.

**What the registry keeps for this** (`holder-move.js`):
- a snapshot of every row each move moved, in every table that names a holder (records with their
  dates and fingerprints, licences, grants, notices, deliveries, deleted-record markers, the
  first holder of each proof code), kept 14 days. Sealed rows stay sealed. A record deleted after
  the move stays in the snapshot until the 14 days end, so a reversal can bring it back;
- staging per new key: staging for one new key never touches another's. If the association had
  staged its change before the leaver moved, those staged rows are kept 7 days. Often it hadn't
  (the leaver moved first), and its site stages everything again after the reversal;
- an append-only log of every move, reversal request, reversal and hold change, with the
  operator's notes. It is part of the database, so it is in every backup, and it is kept for
  good.

## 1. Establish who the rightful holder is

The registry can't tell: both sides held the same key. This is a decision about people, made
on evidence, and written down.

1. Ask the association for a written request signed by its legal representative, or by whoever
   its statutes say acts for it. It should name the person who left and the date they left, and
   include the two reference codes from the app.
2. Check that the request is genuine **outside the request itself**. Call the association's
   phone number from its public registration, not a number given in the request, and confirm
   with someone other than the person who left.
3. Look at the registry's evidence (operator token in `x-operator-token`, read it with
   `read -s TOKEN`, never on the command line):
   - `GET /admin/holder/move/log` shows the move away from the old key: when, and to which
     stored key.
   - `GET /admin/holder/move/staged?from=<old h1:…>` shows the changes staged from the old key,
     by new key. A change staged to the association's new key, **begun before** the move that
     went through, strongly supports the association's account.
4. If the other side contests it, don't reverse. Tell both sides that VeilCore can't decide
   between them, and keep the request and the evidence.

## 2. Reverse (two steps, at least an hour apart)

Possible only within **14 days** of the move.

```
POST /admin/holder/move/reverse
{ "from": "<old key, h1:…>", "allowTo": "<association's new key, h1:…>",
  "note": "<who asked, how it was confirmed, ticket reference>" }
```

`allowTo` and `note` are required. The note is kept for good in the log: write who asked by role,
how it was confirmed and a ticket reference, not phone numbers or other personal details. This
only **asks**: nothing changes, and `/alerts` shows `key-reversal-pending` until it is confirmed
or cancelled, so a reversal can't be done quietly with a leaked operator token. The answer gives
an `id` and the earliest time to confirm. Meanwhile the leaver's key can't move the records on
(`423 on-hold`), and the move's snapshot is kept even if the 14 days run out while you wait.

`allowTo` is the second code the association's app shows (its new key). The app shows it even
when the leaver moved first and the association had never started: opening Change the locks
then still makes the new key and saves its backup file, and shows both codes.

At least an hour later (and within 72 hours), after checking once more:

```
POST /admin/holder/move/reverse/<id>/confirm
```

Or drop it with `POST /admin/holder/move/reverse/<id>/cancel`.

What confirming does:
- Every row the leaver's key holds, in every table, goes into quarantine
  (`holder_move_quarantine`). That includes records they changed or made after the move, and
  the markers of records they deleted. Nothing is deleted outright; the quarantine is deleted 30
  days after the reversal.
- Except what someone else did since the move. A delivery the association made before the move
  that a buyer took afterwards stays taken, and an obligation a record's holder accepted
  afterwards stays accepted: these rows are kept as the other party left them, back under the old
  key, instead of being put back as they were (which would let a delivery be taken twice).
  Deliveries between the leaver's key and someone else, made after the move, also stay where
  they are, for the other party: a delivery someone sent that the leaver took stays taken
  (the material went to them, and the sender's record says so; reopening it would let it be
  taken twice), and one the leaver sent that someone took stays theirs. Counted as
  `keptForOthers`. A delivery the leaver offered that nobody took goes into quarantine, so it
  can't be taken any more.
- The snapshot goes back as it was at the move: the same records, sealed with the old vault key,
  with their original fingerprints and first-seen dates, licences, grants and notices. Records
  the leaver deleted come back.
- The answer gives the true counts: `restoredRows`; `notRestored` by table, for a row whose
  place someone else has taken since; `quarantinedRows`; and records and licences at the move
  and now. Check them. If `notRestored` isn't empty, deal with each copy (see "When a row can't
  go back"): the association can't finish its change of keys until every copy kept for its old
  key is put back or closed.
- The leaver's key is retired.
- The old key is then **held**, with no end time: it is refused everywhere (`423 on-hold`)
  except to read its records and licences, and to stage for and move to `allowTo`. The hold ends
  when the association's move to `allowTo` goes through, or when you release it. It used to end
  after a set time, and the leaver, who still has the old key, could then delete everything for
  good. The association's site needs the reads to seal everything again for its new key.
  They show the leaver nothing new: the leaver has the old vault key, and nothing can be added
  under the old key during the hold. The move to `allowTo` goes through even if `allowTo` already
  holds records (a device that took the new backup may have saved some). It waits, though, while
  a copy kept for the old key is still open (`423 kept-copies`, with how many): a copy can go
  back only under the key it was kept for, so the move waits until you put it back or close it.
  The association's app says so in plain words and tries again later. Before this rule, an app
  that had staged everything before the leaver struck finished with one request the moment the
  reversal went through, and the copy was stuck for good (tenth review).
- For a day after you release a hold, the old key can still move only to `allowTo` (`429
  move-too-soon`).
- `409 moved-again`: the rows moved on from the leaver's key. Reverse that later move first. A
  key can't move on within 24 hours of receiving a move.

To point a hold at a different new key (the association lost the first one):
`POST /admin/holder/move/hold { from, allowTo, note }`. To end a hold (the association gave up, or
another way was agreed): `POST /admin/holder/move/hold/release { from, note }`. Both are logged.
`holdHours` is refused now: holds have no end time. A hold can't be pointed at a retired key, or
at either key of the change it reversed. `/alerts` shows `key-hold-old` for a hold still open
after 30 days: call the association, help it finish, or release the hold.

## 3. Undoing a reversal made by mistake

If you reversed the wrong side (the leaver convinced you, and the association's change was the
rightful one), undo it. Same two steps, an hour apart, and logged:

```
POST /admin/holder/move/reverse/<reversal id>/undo   { "to": "<the key that gets the records back, h1:…>",
                                                       "acknowledge": "<newer reversal id, only if there is one>",
                                                       "note": "<who asked, how it was confirmed>" }
POST /admin/holder/move/undo/<undo id>/confirm        (or .../cancel)
```

`to` is required: the association's new key (stored form), the one the reversal took the
records from. If it isn't the key this reversal would give them back to, the request is refused
(`409 to-mismatch`, with `givesBackTo`): check the reversal id, so you never hand the records to
the leaver by picking the wrong reversal. If a newer reversal of the same old key is in force, the
request is refused (`409 newer-reversal`, with `newer`) unless you name that reversal in
`acknowledge`, to show you know of it.

`/alerts` shows `key-reversal-pending` in between. Confirming:
- takes what the old key holds now into quarantine, and keeps it as a snapshot, so the undo can
  itself be reversed the usual way;
- puts back everything the reversal took from the association's new key, as it was, including
  records it made after its change;
- moves rows the reversal kept for other people back under that key;
- **keeps what other people did during the hold as they left it.** A delivery someone took and a
  royalty someone accepted while the records were held stay taken and accepted, moved under the
  association's key, the same rule a reversal follows. So an undo doesn't bring back the
  records exactly as they were before the reversal: check `keptForOthers` in the answer, and
  tell the association about those;
- un-retires that key and retires the old key to it again, and ends the hold.

It's possible only for 30 days after the reversal, by the clock, and while the old key is still
held. The ids the reversal set aside stay reserved for exactly those 30 days, so the undo and the
reservation end at the same instant: nobody can take one of those ids and then have the undo put
a copy back over it (ninth review). If the wrong side already finished its move (`409 moved-on`), first reverse that move: ask
the association for a fresh code to name as `allowTo`. That puts the old key under a hold again,
and then you can undo the first reversal.

## When a row can't go back

A reversal or an undo puts rows back by each table's own key (a record's id, a delivery's id).
Through the registry's own routes that place stays free:
- a deleted record or licence id stays deleted for good;
- the id of a row a restore set aside is reserved for 30 days, while its copy is kept (a save of
  it is refused with `code: "reserved"`);
- a proof code's first holder stays recorded, so nobody else can save that proof code meanwhile.

So a place is taken only by a row changed outside those routes (by hand in the database, or by
loading a backup), or after a reservation ran out. If it happens, the copy is not dropped. It is
kept in `holder_move_unrestored`, the answer counts it under `notRestored`, and `/alerts` says
`key-restore-failed` until you put it back or close it. While it is open:
- its id is reserved, with no end date, so nobody can take the place while you free it;
- the key it was kept for can't change keys (`423 kept-copies`), so it can always go back.

1. List them: `GET /admin/holder/move/unrestored`. Each has a number (`seq`), the table, the copy,
   the key it was for (`for`), why it couldn't go back, and `closedAt` once closed.
2. Find what holds the place now, and talk to the association. If the row there shouldn't be
   there, move it aside yourself (keep a copy).
3. Put the copy back: `POST /admin/holder/move/unrestored/:seq/put-back { note }`. It goes back
   only under the key it was kept for. The association's app then seals it for its new key with
   the rest when it finishes. It is logged, and the alert clears once no copy is open.
   Refusals change nothing:
   - `409 still-taken`: another row still has its place.
   - `409 deleted`: its id was deleted for good since (by whoever had the place). A copy put back
     over that would be refused on the holder's next save, and its app would remove it.
   - `409 reversed-since`: you reversed that key's change since, so which side the copy belongs
     to is your call.
   - `409 moved-on`: the key changed keys since. An open copy stops that now; it can only happen
     for a copy kept before this rule, or one changed by hand.
   - `409 closed`: the copy was closed.
4. Or close it: `POST /admin/holder/move/unrestored/:seq/close { note }`, when it can't or
   shouldn't go back. It is logged with the record's id (so is a put-back); it leaves `/alerts`,
   which lists `key-copy-closed` under `warnings` for 24 hours. That answer is still 200, so a
   monitor that alarms only on the status won't show it: it is seen only by someone who reads
   `/alerts`, or by a keyword monitor on its body for `key-copy-closed` (README, "Off-site
   backups", the monitor paragraph). Set that monitor up, so a close made with a leaked token is
   noticed. Its id is free again, to anyone, unless a later restore still has it reserved; then it is free at that reservation's end date. The key it was kept for can
   change keys again; and the copy is kept 30 more days, then the hourly sweep deletes it.

**If a holder tells you its key is stolen while a copy is kept for that key, close the copy at
once.** While it is open, that key can't change keys, and a copy kept for a live key (an undo's)
leaves whoever stole the key able to act until the holder moves away. A hold can't be released
while a copy is kept for its key either (`409 kept-copies`): put it back or close it first.

What the association can do with a closed copy: VeilCore can't open it (it is sealed for the old
vault key, which VeilCore never has). The association may still have the record on a device that
had it, or in a backup file made before the change (a backup file holds the records as well as
the keys). From there it can make the record again, **as a new record with a new id**: once the
copy is closed its old id is free (unless a later restore still has it reserved; then it is free at that reservation's end date), and anyone may already have
taken it. Tell it which record it
was (the id) before you close the copy. While a copy is open, its id stays reserved for it.

## What reversing can't do

- **A record the association kept on its device only can be claimed by the leaver.** The
  leaver's copy of the backup file holds the association's device-only records too. If the
  leaver saves one to VeilCore during the window, its proof code is first held by the leaver's
  key, and a restore never frees a first holder (otherwise a stranger could take it). After the
  reversal the record is gone from VeilCore, and the association can't save that record here
  afterwards. Tell the association, so it can keep it on its device or make a new record with a
  new proof code. (`test/holder-move-round9.test.mjs` KH9-1.)

- **A leaver who kept a delivery's claim code can take the delivery with a second key**, during the
  hold or any time before the buyer does. VeilCore can't tell that key from any buyer's, so it is
  kept like anyone else's claim ("for others"). Tell the association to cancel open deliveries
  and give the lab a new code when someone leaves.
- **What follows the key, not the holder's data,** is never put back: a paid plan's state from the
  payment provider, a lab's upload count, and the timestamp queue. A plan change the provider
  makes during the hold stays.
- **A plan bought during the window by the key that took over** stays with that key (now
  retired). It isn't handed to the association: the association didn't choose it, and the money
  isn't theirs. Cancel or refund it at the payment provider. A plan from before the change goes
  back to the association with its records. The same for what counts against a free allowance:
  records the key that took over saved stay counted against that key, so they don't use up the
  association's free records.

- It can't take back what the leaver read or copied while they had access.
- What the leaver did that isn't held under a key is not undone. That covers messages sent on
  deal channels, signatures made with a lab key, and things done on chain. Deliveries with other
  people stay with them (above).
- A row whose place was taken outside the registry's routes is not put back until you free the
  place; the association's change of keys waits until you put it back or close it (see "When a
  row can't go back").
- **Anyone holding the old key can make the association's devices drop an agreement**, before the
  change: deleting it leaves a tombstone, and a device that later saves that agreement is refused
  ("deleted") and removes its own copy, as for records. This is the same trade-off as for records
  (a deleted id must stay deleted, or a second key could take it). A reversal puts the agreement
  back from the snapshot, and the devices load it again.
- On-chain record secrets aren't touched by any of this.
- **Royalties and parentage the moved key accepted** stay. Say the leaver, as the moved key,
  accepted an obligation on one of the association's records: a royalty that its own second key
  proposed. The row names that second key as beneficiary, not the moved key, so it isn't moved
  back, and only the beneficiary can release it. Parent links the moved key confirmed also stay.
  Look for them in the log's time window, and tell the association. Removing one needs the other
  party, or a decision made outside VeilCore. (`test/holder-move-round5.test.mjs` shows the
  royalty case.)

## Design: why rows are copied and put back, with an owner for every column

Seventh review, 4 Dec 2026. Earlier rounds kept finding the same kind of bug: copy rows out, put
them back, and guess case by case which parts someone else had changed. The fix was to stop
guessing.

**The design kept: copies, put back by each table's own key, with one ownership table.**
`holder-move-restore.js` has `OWNERSHIP`. For every table a change of keys touches, it lists
every column and whose it is: the holder's, the other party's (a buyer, a lab, the record's
holder), the payment provider's, or the registry's own. Putting rows back changes only the
holder's own columns, and only on rows where that side is the holder's. Every other column stays
exactly as it is now. Rows are matched on the table's own key, never on SQLite's rowid. A test
fails if a column is added to one of those tables without an owner. Another test lists every
other table, with why it holds no holder and each of its columns by name, so a new table or column
fails until someone has looked at it; tables made only under a setting are found by their
`CREATE TABLE` in the source. A column that names a holder, by its name or by holding a key's
stored form (alone or inside a JSON value) or a bare 64-hex value, must either be moved by a change
of keys or be listed in that test with the reason it isn't. A
property test runs 2,000 random sequences of 30 steps. After every step it checks that nothing
the holder saved is lost or left as the leaver changed it, that nothing a third party did is
reverted, that no delivery is taken twice, and that nothing reserved is taken by another key. It
counts how often each path is reached and fails if one is reached too rarely.

**What stays reserved (eighth review).** A restore never frees something another key could then
take. These are the "first claim" columns, and how each is kept:
- *A proof code's first holder* (`fingerprint_holders`): never removed by a restore.
- *A deleted record or licence id* (`record_tombstones`, `license_tombstones`): removed by a
  restore only when the same restore puts that id back.
- *The id of a record or licence a restore set aside*: reserved for 30 days
  (`holder_move_reserved`), while its copy is kept.
- *A delivery's id and claim code*: made by the registry, never chosen by a holder, and kept with
  the delivery row.
- *A receipt's id*: lives in the attestations table, which a change of keys doesn't touch.
- *Sharing choices and licence notices*: keyed by the record's id, so the record's reservation
  covers them.
- *A royalty*: keyed by a party id derived from the proposer, which another key can't produce.

**The design considered and not chosen: indirection.** In that design, rows would name a stable
holder id instead of the key's digest. A change of keys would only change which key maps to that
id, and would never touch data rows. It is cleaner for rows shared with other people, but:
- A reversal still has to undo what the leaver did to the holder's own records, licences and
  sharing choices: records deleted, changed or added. That needs copies and a restore either way,
  which is the part that was wrong.
- Every place that finds rows by the key's digest would have to go through the mapping instead.
  That is about seventy places across six modules: records, licences, deliveries, lab results,
  royalties, billing and timestamps. One missed place quietly shows a holder nothing, or keeps
  answering a retired key, and nothing would flag it.
- Deliveries and royalties also derive party ids from the key itself, so those would need
  re-deriving too.
- Doing that migration on the live registry, on top of this change, carries more risk than
  making the copy-and-restore complete and checking it with the property test.

If more tables come to be shared with other people later, indirection is worth revisiting as
its own change.

