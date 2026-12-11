# Orina backup-restore test procedure

Having a backup and being able to restore from it are different
things. This procedure restores into an isolated location --
without overwriting real data -- and checks that the result is
readable and how long it takes. The target classifications and
cadence follow the recovery section of `docs/security-plan.md`
(3-2-1, a restore test every quarter, and the last successful
backup within 24 hours). This is the English version of
`docs/orina-backup-restore-test.md`; if the two disagree, the
Japanese original governs.

## Ground rules

- Orina inventories targets, records, and proposes -- nothing
  more. Overwriting with a restore, deleting backups, and
  changing encryption keys or credentials are executed by the
  owner, after the owner's approval. Even in a test, nothing is
  written back to the production location.
- The restore target is an empty, isolated location that shares
  nothing with production. A place that already holds files, a
  sync folder, or the backup store itself (writable with everyday
  credentials) is not a restore target.
- Records hold only classifications, the age of the generation,
  counts, duration, pass/fail, and hashes. Secret values, raw
  IP addresses, user names, log text, and file contents are kept
  in neither the ledger nor any document. A decryption key's
  value is never opened; only whether it is usable is checked.
- Restoring one target proves nothing about other targets or
  other generations. Record each target separately.

## Target classifications

Inventory classifications only; never write real locations or
values.

| Classification | Examples | What to check |
| --- | --- | --- |
| Owner account and contact routes | Recovery contacts, backup MFA means | Identity can be confirmed by another route |
| Work data | Documents, code, memory | Generation, last success, readability |
| Ledger and configuration | The Orina ledger, known-source registrations | Chain verification, count match |
| Key/token revocation targets | The classifications in `orina revocation-template` | Revocation steps are current (no values held) |

## Procedure

Every quarter, pick one or more classifications and follow this
order. Restoring from a generation that predates suspected
contamination during an incident follows the same order up to
the isolated check; only the overwrite decision goes to the
owner for approval.

1. Pick a generation. If more than 24 hours have passed since
   the last successful backup, record that fact as a finding
   before testing. Normally pick the latest generation; during
   an incident, pick one from before the suspected contamination
   period. Identify the generation by date and classification.
2. Check before restoring. Confirm read access to the store,
   whether the decryption means is usable (if encrypted), and
   whether the expected count and size fit the isolated target.
   Anything that cannot be confirmed here is recorded as
   unverified, never as a success.
3. Restore into the isolated target. Record the start time
   first, and write nothing to the production location, sync
   destinations, or the backup store. If the restore stops
   partway, the partial result does not count as success;
   record the classification of the stage where it stopped.
4. Check the contents. Confirm the count and size match
   expectations, that representative files open (their contents
   are not recorded), that the ledger chain verifies with
   `orina verify`, and that hashes match the record. Record only
   the count of anything that does not open or match.
5. Record the duration. Measure from restore start to the end of
   checking, and keep it together with the age of the generation
   (how far back the restored state is). If the time could not
   be measured, write "not measured" -- do not fill it with an
   estimate.
6. Propose cleanup. The restored copy in the isolated target may
   contain secrets, so do not leave it sitting there. Deletion
   happens after the owner's approval; until then, do not widen
   the isolated target's permissions. If it is deleted, record
   only the date.

## Pass criteria

- Pass: only when the restore into the isolated target
  succeeded, the count, representative-file, and ledger checks
  passed, and both the duration and the generation's age were
  recorded.
- Fail: the restore is impossible, the decryption means is
  unusable, counts do not match, or ledger verification is
  broken. Record the reason classification and propose a fix
  without waiting for the next quarter.
- Unverified: access or decryption means could not be confirmed
  and the procedure could not be completed. It counts as
  neither a pass nor a fail; record what could not be confirmed.

## Record template

Keep only these fields per test. The machine-readable template
and validation are `orina restore-record-template` /
`restore-record-check` (`rusuban/orina_restore_record.py`): they
hold only classification, pass/fail, duration, and counts, and
reject values, paths, and contents as unknown keys or
value-like strings. A pass requires a checked count, zero
mismatches, and recorded duration and generation age; unverified
and not-yet-run template rows never count as passes.

| Field | How to write it |
| --- | --- |
| Date | The day the test ran |
| Target classification | One of the classifications above |
| Generation | Date, and time since the last successful backup |
| Result | Pass / fail / unverified |
| Duration | Measured value; "not measured" if it could not be |
| Checked count | Count checked, and count that did not match |
| Next step | Proposed fix; execution after the owner's approval |

## Not yet done, and limits

- This document is a procedure; no restore test has been run
  yet. Until a record of target, generation, and duration
  exists, do not claim "we can recover".
- A test is valid only for the chosen generation and isolated
  target conditions. If the store itself can be deleted with
  everyday credentials, a successful restore is still not
  enough preparation against ransomware or accidental deletion;
  separating write access proceeds separately, with the owner's
  approval.
- Even if a restore succeeds, do not activate old keys or tokens
  contained in the restored state. During an incident, follow
  `docs/orina-incident-playbook-en.md` and activate only new
  keys and tokens.
