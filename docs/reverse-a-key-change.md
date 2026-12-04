# Reversing a change of keys (operator procedure)

**When.** Someone changed a holder's keys who shouldn't have. Typically a coordinator left an
association with a copy of its backup file, and used it to "change the locks" before the
association did. The records then sit under the leaver's new key, sealed with the leaver's new
vault key, and the association's own keys get `410 key-changed`. The site tells the association
to contact VeilCore, and shows two reference codes: the stored form (`h1:…`) of its old key and of
the new key it was changing to. Neither code is a key, and neither can be used as one.

**What the registry keeps for this** (`holder-move.js`): the boxes every move replaced
(`holder_move_boxes`), every move and reversal with stored keys and times (`holder_move_log`), and
staging kept per new key, so the association's own staged change is still there after the
leaver's move.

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

## 2. Reverse

```
POST /admin/holder/move/reverse
{ "from": "<old key, h1:…>", "allowTo": "<association's new key, h1:…>", "holdHours": 72,
  "note": "<who asked, how it was confirmed, ticket reference>" }
```

- The rows go back to the old key with the boxes they had before the move, so the association's
  devices open them again with the old keys they still have.
- The key the rows were moved to is retired, so the leaver's new key opens nothing.
- For `holdHours` (72 by default, 720 at most), the old key can move **only** to `allowTo`. The
  leaver also still holds the old key, so this is what stops them changing the locks again
  first.
- `409 extra-rows`: the leaver's key holds records the move didn't bring (made after the move).
  Send `"dropExtra": true` to delete them. They are sealed with the leaver's vault key, and the
  association could never open them.
- `409 moved-again`: the rows moved on from the leaver's key. Reverse that later move first; the
  log shows it. A key can't move on within 24 hours of receiving a move.

## 3. Tell the association

Tell them to open **Settings → Change the locks** on the device that began the change, and press
**Carry on** within the hold. Their staged change for `allowTo` is still at the registry, so it
usually goes through at once. Then check the log: a `move` from the old key to `allowTo`.

## What reversing can't do

- It can't take back what the leaver read or copied while they had access.
- Records the leaver changed after the move come back as they were before it. Changes the
  leaver made to grants or notices under their key move back with everything else.
- On-chain record secrets aren't touched by any of this.
