# Orina incident playbook

What to do when you see signs of a leaked key or a compromised
account, when the owner is unreachable, when restoring from a
backup, or when a revocation procedure is unknown.
Stop the damage from spreading before looking for the
cause. This is the English version of
`docs/orina-incident-playbook.md`; if the two disagree, the
Japanese original governs.

## Ground rules

- Orina detects, records, and proposes -- nothing more. Blocking,
  revoking and replacing keys, changing account settings, and
  notifying anyone outside are executed by the owner, after the
  owner's approval. There is no automatic blocking: a false
  positive must not cut off the owner's own access.
- What to do when the owner is unreachable and damage is
  spreading is decided with the owner in advance. The options
  and the items to fill in before deciding are in
  `docs/orina-unreachable-owner-en.md`, but the decision is not
  made yet. Until it is decided, Orina only records and
  proposes; it does not act.
- Records hold only classifications, counts, times, and hashes.
  Secret values, raw IP addresses, user names, and log text are
  kept in neither the ledger nor any document. A key fingerprint
  may be recorded only as far as matching known keys requires.
- Every proposed response cites the ledger observation and rule
  ID behind it. No response is proposed on a guess alone.
- The notification draft (`orina notify-draft`) points unreacted
  findings that look like incident signs to the matching scene
  below. That pointer is a confirmation order, not a diagnosis:
  matching a scene does not confirm an incident. Maintenance
  findings such as pending updates get no scene. The one
  exception is a maintenance item whose revocation procedure is
  unknown, which points to Scene 5; that does not confirm an
  incident either, and revocation and sending wait for approval.

## Common first steps

Whatever the sign, start in this order.

1. Record. Note the time noticed, the classification of the sign,
   and the classifications of the devices and accounts involved
   in the ledger. Check with `orina verify` that the ledger
   chain is intact.
2. Stop the spread. Propose revoking the key, token, or session
   involved and isolating the device involved. Execution waits
   for the owner's approval.
3. Protect the owner's account. Propose resetting the password
   and MFA, and reviewing connected apps and sessions.
4. Determine the scope. From the ledger and authentication-log
   aggregates, find when unknown-source successes, off-hours
   successes, and failure bursts began. Show counts and hour
   bands, never raw values.
5. Recover. Restore from an uncontaminated backup and enable
   only new keys and tokens. Never bring the old ones back.
6. Review. Record whether it was detected or a false alarm as a
   reaction (`orina react`), and propose threshold and
   known-source changes. Rules are never loosened automatically.

## Scene 1: leaked key

Example signs: a private-key file with loose permissions, a file
containing a key sent to a shared location, a success from an
unknown source with a known key fingerprint, a key-like string
mixed into a repository or document.

Order of checks and response:

1. Identify which key. Record only its fingerprint and purpose
   classification; do not open the key value. Record the sharing
   scope (who could see it, since when) as classifications.
2. Revoke first. Treat a leaked key as leaked until there is
   proof it did not leak. Do not create a new key and then delete
   the old one; disable the old key first, then replace it. Say
   in advance that access will be unavailable during the swap.
3. Find everywhere the same key is reused. Split revocation and
   reissue by purpose: SSH, signing, API tokens, backup
   encryption, and so on.
4. Look for signs of use. Search the ledger for unknown-source
   and off-hours successes from the earliest possible leak time.
   State plainly that no sign of use is not proof of safety.
5. Propose prevention: regular permission checks (the secret-file
   check in `orina patrol`), separating keys by purpose, and a
   check before sharing.

## Scene 2: compromised account

Example signs: a successful login you do not recognize, a
password or MFA change notice, a connected app, token, or
forwarding rule you do not recognize, a message you did not send.

Order of checks and response:

1. Secure a path back into the owner's account. Verify identity
   through a different route than the compromised account (a
   different device or contact method), then reset the password
   and MFA.
2. Cut every session and connection. Propose revoking all
   sessions, inventorying and revoking connected apps and API
   tokens, and checking mail forwarding, filters, and recovery
   contacts for tampering. Leaving one behind leaves a way back
   in.
3. Find where the same password is reused. Priority order: mail
   (the entry point for other resets), finance, code hosting,
   cloud.
4. Determine the impact. Inventory what was sent, changed, or
   shared during the compromise as classifications and counts;
   anything affecting third parties is communicated at the
   owner's decision. A draft can be written, but sending waits
   for approval.
5. Watch more closely after recovery. Register only the new
   known sources and key fingerprints in the baseline; do not
   carry the old baseline over.

## Scene 3: owner unreachable

There are signs of an incident, but the owner cannot be reached.
How to handle this is not yet decided
(`docs/orina-unreachable-owner-en.md`). Until it is decided, only
recording and proposing count as correct: blocking, revocation,
settings changes, and notifying anyone outside are not executed.
Reversible containment and a second approver are not used either
until they are decided.

Order of checks and proposals:

1. Record the contact attempts. Keep only the classifications of
   method, count, and time; never contact values or message text.
2. Determine the scope. Show only classifications, counts, and
   hour bands; do not widen the scope on a guess.
3. Write a notification draft. Send nothing outside; leave it in
   a form the owner can check as-is on returning.
4. Propose responses. Execution steps such as isolating a device
   or revoking a key stay proposals, written together with how to
   undo them and what they cost if it was a false alarm.
5. Wait for the owner's decision. Elapsed waiting time never
   escalates to a response automatically. While signs continue,
   keep adding records and proposals.
6. Present it to the returning owner. Show first what happened,
   what was not executed, and the list of proposals; releasing,
   executing, and reviewing are the owner's decision.

## Scene 4: backup restore

The production state was lost in an incident, or is contaminated,
and must be brought back from a backup. The detailed order is the
same as `docs/orina-backup-restore-test-en.md`: up to checking in
an isolated location it matches the restore test, and only the
decision to overwrite goes to the owner for approval.

Order of checks and response:

1. Determine the scope. Show the period suspected of
   contamination as classifications and hour bands, so a
   generation from before that period can be chosen.
2. Choose a generation. Record the time since the last success
   and the age of the generation; never choose a generation from
   inside the contaminated period.
3. Check before restoring. Look at read permission for the
   storage location, whether the decryption means is usable (do
   not open the value), and whether the expected count and size
   fit the isolated location. Record anything unknown as
   unconfirmed.
4. Restore into the isolated location. Write to neither the
   production location, a sync destination, nor the backup
   storage. Execution waits for the owner's approval.
5. Check the contents. Verify counts, representative files, and
   the ledger chain; record mismatches as counts only, and
   record the elapsed time. If it cannot be measured, write
   not measured rather than filling in an estimate.
6. Never re-enable restored old keys. Even if the restored state
   contains old keys or tokens, do not enable the old keys;
   enable only new keys and tokens. A restore must not bring a
   revoked key back to life.
7. Propose overwriting production. Show the generation's age,
   the check results, what the overwrite would lose, and how to
   undo it. Overwriting production waits for the owner's
   approval; never overwrite without approval.
8. Propose cleanup. The restored copy in the isolated location
   may contain secret information, so do not leave it in place;
   deletion waits for the owner's approval.

## Scene 5: revocation procedure unknown

The revocation procedure for a leaked key or token is marked
unknown in the revocation inventory, or the key is not in the
inventory at all. Do not start revoking while the procedure is
unknown. Guessing at the operation causes its own incidents:
deleting a different key or connection, or believing a key is
revoked when the revocation never took effect. Even with
approval, do not start revoking before the procedure is checked.

Order of checks and response:

1. Identify which key. Record only its fingerprint and purpose
   classification, and confirm that the revocation procedure is
   unknown. Only the procedure classification is unknown; do not
   open the key value.
2. Find everywhere the same key is reused. Record separately the
   places that need revocation, and among them where the
   procedure is known and where it is unknown.
3. Look up the revocation procedure. Check the official guidance
   and the revocation inventory, keeping only the classification
   of the source. Confirm that the procedure found applies to
   this key or token, and confirm its target and impact:
   connections that revocation would stop, how to undo it, and
   how to check that it took effect.
4. Propose the revocation. Show the procedure, target, impact,
   and how long access will be unavailable. Revoking first and
   replacing after waits for the owner's approval; never revoke
   without approval.
5. Check that the revocation took effect. Confirm by
   classification and count that the old key no longer works; if
   that cannot be confirmed, do not write revoked -- record it
   as unconfirmed. Look for signs of use.
6. Replace it with a new key. Execution waits for the owner's
   approval. Record the confirmed revocation procedure in the
   revocation inventory as a procedure classification only;
   never write values or contact details.
7. Propose prevention. Propose finding places still left with an
   unknown revocation procedure, and updating review dates.

## When it was a false alarm

- Once it is known to be a false alarm, record the reaction as
  `ok` with a reason classification. Threshold and known-source
  changes stay proposals; nothing is loosened automatically.
- Never skip steps because of false alarms. The recording and
  scope check in the first steps run in the same order even for
  a false alarm. A habit of skipping is what fails in a real
  incident.

## Not yet done, and limits

- This playbook is a paper procedure; no live exercise has been
  run. Handling when the owner is unreachable goes as far as the
  decision material (`docs/orina-unreachable-owner-en.md`) and
  remains an item to decide and fill in with the owner. A backup
  restore test procedure exists
  (`docs/orina-backup-restore-test-en.md`, restoring into an
  isolated location and recording, with overwriting after
  approval), but it has not been run live. A
  revocation-inventory template and validator exist
  (`orina revocation-template` / `revocation-check`, holding
  only purpose, scope, and revocation-step classifications,
  never values), but the real inventory is not yet filled in.
- Orina's detection is limited to authentication logs and patrol
  scope. A compromise through a path that leaves no log cannot
  be detected, and not detecting something is not proof that it
  was safe.
