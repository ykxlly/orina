# Orina: deciding what to do when the owner is unreachable

Material for the owner to decide how much Orina may do when
there are signs of an incident but the owner is unreachable.
This document does not decide. Until it is decided, the current
rule stands: Orina detects, records, and proposes only, and
does not execute blocking, revocation, settings changes, or
external notifications (`docs/orina-incident-playbook-en.md`).
This document itself is not pre-approval. It is the English
version of `docs/orina-unreachable-owner.md`; if the two
disagree, the Japanese original governs.

## What the problem is

The answer changes with which risk weighs more: damage
spreading while waiting for approval, or a false alarm cutting
off the owner's own access or keys. Unless "unreachable" and
"damage is spreading" are reduced to forms a machine can
judge, pre-approval becomes broad, standing approval.

## Options

### Option A: record and propose only (current)

Execute no response until contact is made. Accumulate
notification drafts and ledger records, and start from the
playbook's first steps when the owner returns.

- Advantage: a false alarm never locks the owner out. The
  approval line stays simple.
- Drawback: a compromise that advances during a long absence
  cannot be stopped.
- Fits when: absences are short, the revocation inventory is
  unfinished, or the false-alarm rate is unmeasured.

### Option B: pre-approve reversible containment only

Only when every condition holds, allow responses that can be
undone: for example temporarily isolating the device involved
or temporarily suspending the session involved, things the
owner can restore on return. Key revocation, deletion,
password changes, and notifying outsiders are not included
(they cannot be undone, or they affect third parties).

- Advantage: stops damage from spreading while still allowing
  recovery from a false alarm.
- Drawback: containment itself stops the owner's legitimate
  use. The way back, and a path for the owner to return during
  containment, must be prepared in advance.
- Prerequisites: a rehearsed way back, an automatic expiry for
  containment, and ledger records of execution.

### Option C: name a second approver

Choose one person other than the owner who is entrusted only
with approving responses. That person never receives secret
values, and only approves or rejects based on classifications,
counts, and rule IDs.

- Advantage: first steps can proceed during an absence while
  keeping a human judgment in the loop.
- Drawback: the burden on that person, and the contact method
  and identity check, must be decided. Unless the scope of
  approval is stated to that person too, judgments will drift.
- Prerequisites: that person's consent, a list of responses
  they may approve, and what happens on rejection or no reply.

### Option D: escalate with time

Only after contact has been attempted for a set time and
strong signs continue, move to Option B's reversible
containment. Weak signs or a short absence stay at Option A.

- Advantage: does not overreact to short absences or weak
  signs.
- Drawback: damage can advance during the waiting time. Both
  the time and the threshold must be decided, and verification
  grows.
- Prerequisites: Option B's prerequisites, plus records of
  contact attempts and a trustworthy clock.

## Items to fill in before deciding

Under any option, execution cannot start while these are
blank.

1. Definition of unreachable: which contact methods are tried
   how many times, and after how many hours without a reply is
   the owner unreachable? How are sleep, travel, and classes
   treated?
2. Strength of signs: which combination of rule IDs triggers
   it? A single weak finding (maintenance findings such as
   pending updates) must not trigger it.
3. List of allowed responses: for each response, is it
   reversible, what is the way back, and does it affect third
   parties? A response not on this list is not executed.
4. Expiry: the validity period of the pre-approval itself and
   the automatic expiry of containment. On expiry, fall back
   to Option A.
5. Records: keep the material behind the trigger judgment,
   the response executed, and the time it was undone in the
   ledger. Secret values, raw IP addresses, user names, and
   log text are not kept; only classifications, counts, times,
   and hashes.
6. When the owner returns: present what happened first, and
   release containment and review (`orina react`) at the
   owner's judgment.
7. When it was a false alarm: record the reaction, and keep
   threshold changes as proposals; nothing is loosened
   automatically. Revising the trigger conditions is the
   owner's decision.

## Material to gather first

- A measured false-alarm rate (under the current yardstick, no
  rate is shown with fewer than 10 reactions). While the
  false-alarm rate is high, the lockout cost of Options B and
  D is large.
- The real revocation inventory, filled in. Without knowing
  what to stop to stop the damage, the containment target
  cannot be chosen.
- A live backup restore test. While the recovery path after
  containment is unverified, the aftermath of stopping cannot
  be read.
- A live incident exercise. Passing the synthetic-trace
  exercise is not passing a live one.

## A proposed order of deciding

Deciding first whether to explicitly keep Option A, or
whether a second approver under Option C can be named, and
considering Options B and D only after the material above is
gathered, is the safer order. This is a proposal; the decision
is the owner's. Once decided, record the decision and its date
in this document and update the playbook's assumptions. Until
it is decided, Orina stays at recording and proposing.
