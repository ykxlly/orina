# Orina quick start

Orina watches SSH authentication logs. It only records: it does not
block connections, change settings, or send anything externally.
Raw IP addresses, usernames, and log lines are not stored in the
ledger; only hashes and counts are recorded.

## Install

Python 3.10 or later is required. There are no dependencies.
Orina is not published on PyPI; install from a local wheel or source.
Installing into the system Python stops with an
externally-managed error on recent Debian / Ubuntu, so the
default route is a dedicated venv:

    python3 -m venv ~/.orina-venv
    ~/.orina-venv/bin/pip install orina-0.1.0-py3-none-any.whl

Below, `orina` means `~/.orina-venv/bin/orina`. If you get
`orina: command not found`, use that full path or add
`~/.orina-venv/bin` to your shell PATH. If venv creation
fails, install python3-venv first.

## Use

The shortest path is just four commands (verified end to end
with a synthetic log; no hand-written JSON):

    orina init
    orina check
    orina notify-check
    orina schedule-draft

With a log file, add the same `--log <auth log>` to `init`,
`check`, and `schedule-draft`. There is exactly one sticking
point: while no destination is set, `notify-check` exits with
code 1 and lists what is missing. That is not a failure —
setting a destination and the first send wait for the owner's
approval, and configuring either one channel (Discord or
LINE) resolves it. Regular runs are installed by you from
the `schedule-draft` output; the default is the systemd user
timer, and cron is only for environments without systemd.
The `init` success message prints the remaining three
commands, so from there you just run what it shows.

Initialize first. This generates the configuration and the
baseline (known sources and key fingerprints) from successful
logins in the last 7 days and the public keys in
`~/.ssh/authorized_keys`. No hand-written JSON is needed.
Sources with invalid-user attempts or a burst of failures are
not trusted even if they succeeded, existing files are never
overwritten, and nothing is written when no material is found:

    orina init

Use `orina init --log /var/log/auth.log` to build it from a log
file instead. When no material is found it writes nothing and
shows how many authentication events it scanned plus a rerun
form with `--log` / `--authorized-keys` placeholders. If the
only successes come from excluded sources, it does not trust
them and asks for another successful login or a public key. Past successful logins become known, so do not
use a period that may contain a login you do not recognize.
The success message shows the exact next commands to run:
`check` → `notify-draft`, plus one `notify-check` command
carrying over any explicit locations (`--config` etc.), so
missing destination settings are visible even when nothing is
set yet (setting them and the first send wait for the owner's
approval; nothing is sent), one `schedule-draft` command
carrying over the source (`--log` / `--journal`) and locations
— a draft for regular
runs that you install yourself; nothing is installed yet —
and one `doctor` command to confirm the setup. The
`init --since` lookback is not carried into the schedule;
`schedule-draft` uses its own interval-based period.

Then judge and record the authentication log and look at the draft
of unreacted notices. With no source specified it reads journald,
so these two commands are normally all you need:

    orina check
    orina notify-draft

To read from a log file instead (also when journald is unavailable),
use `orina check --log /var/log/auth.log`. The draft is not sent.
Even when the ledger named in the config file is the broken one
and the default ledger is intact, `check` does not append
observations to the default ledger or advance its state; it shows
`orina verify` (carrying the config) first. `patrol` behaves the
same way: it does not append findings to the default ledger or
advance the patrol record, and shows `orina verify` (carrying the
config) first. `init` behaves the same way: it does not re-register
known sources on the strength of the intact default ledger, and
shows `orina verify` (carrying the config) first. `notify-draft`
behaves the same way: it does not build a draft or a first-send
approval presentation from the intact default ledger, and shows
`orina verify` (carrying the config) first. `notify-send` behaves
the same way: it does not send, or show a send approval, from the
intact default ledger, and shows `orina verify` (carrying the
config) first. This holds for every subcommand: when the ledger
named in the config file is broken, `verify` itself reports the
mismatch, `doctor` / `notify-check` report pending as unknown
and not ready with `verify` as the next step, and every other
subcommand stops with exit code 1, no stdout, and `verify`
shown first.
When `check` finds a boundary, it adds one ready-to-run
`notify-draft` command carrying over any explicit locations
(`--config` etc., quoted when they contain spaces), so you do not
look at a different ledger and conclude there is nothing pending.
With no boundary, a ready notification channel, and no unreacted
findings, there is no draft to send, so `check` states that no
synthetic or test message is sent and the first send waits until
a real boundary / deny / unknown is recorded, while `check` keeps running
regularly (with `check` / `notify-draft` commands carrying over
any explicit locations, as in `notify-check` / `doctor` /
`notify-draft`; when one appears, review it with `notify-draft`
and send only after the owner's approval). The waiting form is
not shown when earlier unreacted findings or a maintenance draft
remain, when no channel is ready, or when observation was
incomplete.

Read a Windows machine's OpenSSH event log over SSH:

    orina check --windows-ssh user@100.x.x.x

On a standalone Windows machine, read the local
`OpenSSH/Operational` event log directly (read-only; same
flag on `init`):

    orina init --windows-event-log
    orina check --windows-event-log
    orina schedule-draft --windows-event-log

Run the read-only patrol (listening ports, SSH configuration, pending
updates, secret-file permissions, ledger integrity). Add `--tailnet`
to also watch for tailnet membership changes. When
`tailscale status --json` is unavailable, Orina falls back to the
plain `tailscale status` display and watches membership only;
exposure (sharing, exit nodes, subnet routes) is unobserved in
that format, never reported as zero. A baseline recorded in the
other format is not compared as a membership change; it stays an
unknown finding until accepted with `--accept-tailnet-changes`:

    orina patrol

Show the aggregate counts and the false-positive rate. The
observation breakdown is allow / boundary / deny / unknown
(unreadable verdict), and the parts sum to the observation count.
Even if the ledger named in the config file is broken while the
default ledger is intact, the intact default is not used to show a
confirmed false-positive rate; the `orina verify` command carrying
the config is shown first instead:

    orina report

React to a `boundary` finding. Even if the ledger named in the
config file is broken while the default ledger is intact, the
reaction is not recorded into the default ledger; the
`orina verify` command carrying the config is shown first
instead. Each notification line carries
a ready-to-run react command with an 8-character code; run it as-is
(the full task_id also works; ambiguous or unknown codes record
nothing). If you installed with explicit places (`--config` etc.),
`notify-draft` also prints react commands carrying those places;
run those instead (the draft body keeps the bare form for sending). `ok` means no problem, `fix` means something needs
correcting, and `stop` means it is genuinely serious. With `fix`
you can add the breakdown: `--fix-kind judgment` when the judgment
itself is wrong, `--fix-kind wording` when the judgment is right
but the notice is hard to understand. A `fix` without it counts as
unspecified; the weekly summary and `orina report` show the
judgment / wording / unspecified counts beside the false-positive
rate:

    orina react <task_id> ok
    orina react <task_id> fix --fix-kind judgment

On success it shows the unreacted count before and after
(e.g. 2 → 1); a correction that changes nothing says the
count is unchanged instead of claiming a drop. It also prints
one ready-to-run `notify-draft` command carrying over any
explicit `--config` / `--ledger`, so you can confirm the drop
and what remains (draft only; nothing is sent).

The same unreacted set is re-notified at most 3 times, 24 hours
apart; after that it stops until the set changes
(`--force-renotify` overrides only the interval).

Verify the ledger hash chain:

    orina verify

`schedule-draft` prints a draft for running check regularly
(systemd user timer, cron, macOS launchd, and the Windows Task
Scheduler), carrying over the source (`--log` / `--journal` /
`--since`) and the locations (`--config` etc. and `ORINA_HOME`),
with numbered install steps. It installs nothing; you install
one of the four yourself. macOS and Windows have no journald, so
for launchd re-run with `--log` pointing at the SSH auth log,
and for the Task Scheduler re-run with `--windows-event-log`
(the local OpenSSH/Operational log) or `--log` (a
journal-sourced draft says so and names both options).
The Windows draft is Task Scheduler XML: save it as UTF-16 and
install it with `schtasks /Create /XML` (it runs only while you
are logged on, and a missed run starts once when the machine is
next available; `ORINA_HOME`, when set, is passed through
PowerShell). At the top, one
command (`before_install_check_command` in JSON) runs the same `check` by
hand once before installing, with the same source and locations; it records
to the ledger/state like a normal check but sends no notification and
installs nothing. At the end,
one `doctor` command (`after_install_doctor_command` in JSON) confirms
the setup after installing, carrying over the executable, locations,
and `ORINA_HOME`. `doctor` does not verify the timer itself; use the
`list-timers` / `crontab -l` / `launchctl print` /
`schtasks /Query` step for that:

On an install where the ledger chain is broken (`orina verify`
fails), `schedule-draft` shows no install draft: it stops with
exit code 1 and shows only the one `verify` command to run first,
because an installed timer would stop before recording on every
`check` / `patrol` run. When the ledger named by `ledger` in the
config file is the broken one, a healthy default ledger does not
let it proceed to the install draft either.

    orina schedule-draft --lang en
    orina schedule-draft --log /var/log/auth.log --interval daily --lang en

With `--patrol`, the draft also covers the read-only patrol (listening
ports, updates, secret-file permissions, etc.) on the same interval,
offset from check so they do not record at the same time.
`--patrol-tailnet` includes first-run baseline acceptance, so add it
explicitly only after confirming there is no unknown device:

    orina schedule-draft --patrol --lang en

See the whole setup on one screen. The baseline, ledger chain,
notification settings, and unreacted findings are summarized
read-only, with exactly one next action and one command you can
run as-is (`next_command` in JSON). Even when several things are
missing at once, only the next command is shown as the shortest
path (JSON: `shortest_path`, `only_next_command: true`); rerun
`doctor` after it to see the next step. In English, notification
commands carry `--lang en`. For notifications that command only
checks the draft (`orina notify-draft`); no send command is shown.
Only when the baseline contents must be fixed by hand does the
shortest path say there is no command to run. When everything is
in place, no shortest path is shown. Instead, if regular runs are
not installed yet, the only next command is `schedule-draft`
(JSON: `schedule_next_step`, `installed: "unknown"`,
`only_if_not_installed: true`). `doctor` does not verify the
timer / cron itself, so it never claims they are missing; it
carries over explicit places and the display language, and notes
to add the `--log` etc. used for `init` / `check` if the source
is not the journal. It only prints a draft; installing waits for
the owner's approval and nothing is sent. Nothing is written or
sent, and no raw IPs, key fingerprints, or destination values are
shown — counts and classifications only. The unreacted
breakdown is deny / boundary / unknown (unreadable decision)
and sums to the unreacted count (`pending.unknown` in JSON).
Exit code 0 means
everything is in place, 1 means something is missing. Even when
the `ledger` target named in the config file is the broken one, a
healthy default ledger does not let it proceed to a reaction or
remediation approval prompt: the unreacted count is unknown and
the only next step is one `verify` command. When
everything is in place and there are no unreacted findings, there
is no draft to send, so `doctor` states that no synthetic or test
message is sent and the first send waits until a real boundary /
deny is recorded, while `check` keeps running regularly (JSON:
`waiting_for_boundary`, `synthetic_test_send: false`; when one
appears, review it with `notify-draft` and send only after the
owner's approval). When the first observation is still missing
(`run_check`), it states that if the source is not the journal,
the `--log` etc. used for `init` must be added to `check`
(JSON: `next_command_note`; as-is if `windows_hosts` is
configured, and explicit places are carried into the command).
When no destination is set (`setup_notify`), it lists the
required input fields by kind (JSON: `setup_notify_guide`).
One channel is enough: Discord needs the single
`discord_webhook_url` field (secret destination URL), LINE
needs `line_channel_access_token` (secret token) and
`line_to` (recipient identifier). Each field shows only its
config key, environment variable name, current status, and
source — never the value. Put values in the config file
(permissions 0600) or the environment (environment takes
precedence); entering values and the first send wait for the
owner's approval. After setting, confirm with one
`notify-check` command (`confirm_command`) carrying over the
explicit places; confirming sends nothing.
When in doubt, run this first:

    orina doctor --lang en
    orina doctor

Measure the detection rate and false-positive rate on synthetic
attack scenarios. This touches no real logs and only verifies the
ledger without rewriting it, and shows the misses, the false
alarms, and the trade-off when the failure-burst threshold
changes. These are synthetic numbers, not a real-world detection
rate. Even when the default ledger is intact, if the `ledger`
target in the config file is broken, no drill result is shown and
the config-carrying `orina verify` comes first (exit code 1, no
stdout):

    orina drill

Measure incident-playbook coverage, step order, and unapproved
execution on synthetic response traces, with violation kinds also
aggregated by scene (classifications and counts only). This touches no real
logs, only verifies the ledger without rewriting it, and executes no response
action. Even when the default ledger is intact, if the `ledger` target in the
config file is broken, no drill result is shown and the config-carrying
`orina verify` comes first (exit code 1, no stdout):

    orina incident-drill --lang en
    orina incident-drill --json

`--json` prints only the per-scene totals, whose per-scene violations
sum to the overall violations. It includes no scenario names or
individual traces and states `synthetic: true` and `executed: false`
(a synthetic pass is not a pass in a live exercise).

Create a revocation-inventory template and validate a filled copy.
It holds only classifications of each key/token's purpose, scope,
and revocation step — never secret values, raw IPs, or user names.
Validation prints a priority-ordered revocation checklist and
shows only the next one entry to review, chosen in due-date order
from entries whose next review date (last review + 90 days) is
near — unrecorded or future review date, overdue, due today, or
due within 7 days; the rest are a count only and a far-off entry
is never presented as next. When no entry is near, it shows only
the nearest next review date and the days remaining, without the
classification (and no date when no entry has a next review date;
JSON: `next_review_nearest_when_none`). JSON: `next_review` /
`next_review_queue_count`). It also prints one verify-after-recording
line: after you review that entry today and record today in
`last_reviewed`, rerunning should show it leaving the near queue,
the near count dropping by one, and the next entry advancing to the
head of the rest (or "none" when none remain). If the same entry is
still next, the recording was not reflected or the recorded date is
in the future or 83 or more days old (JSON:
`next_review_verify_after_recording`). When the next entry is
unverifiable (review date unrecorded or in the future), it also
shows the `last_reviewed` field to record in and how to fix it:
record only a date you actually reviewed, leave `null` while
unreviewed, correct a future date only to a known actual past
review date, and otherwise set it back to `null` instead of
guessing a date. Replace it with today only if you reviewed it
today (JSON: `next_review_record_guide`). When the next entry is
overdue, due today, or due within 7 days, it likewise shows the
`last_reviewed` field to record in for that one entry, with the
current date and next review date: record only a date you actually
reviewed, and leave the current date as is instead of entering
today unreviewed. Recording a review date is neither a revocation
nor a renewal, and even after reviewing, revoking or renewing
needs a separate approval from this recording (JSON: the same
`next_review_record_guide`). Right after writing the
template with `--out`, the only next step shown is the one validation
command to run after filling in the classifications, carrying the
written path over (write no values; validation executes no
revocation; with `--out --json`, JSON: `next_step`). Rewriting the
file and any revocation are yours to do after approval; it executes
no revocation. Even when the default ledger is intact, if the `ledger`
target in the config file is broken, no template is created, no
revocation checklist is shown as settled, and the config-carrying
`orina verify` comes first (exit code 1, no stdout):

    orina revocation-template --out revocation.json
    orina revocation-check --file revocation.json

Create a backup-restore test record template and validate a filled
copy. It holds only the target classification, pass/fail/unverified,
duration, and counts — never secret values, paths, or file contents.
Unverified and not-yet-run rows never count as passes, and
categories with no pass in the last quarter are listed in
deadline order (never-passed first, then oldest due date =
last pass + 92 days), with only the next category shown on one screen with
its approval text, plan command, and a pre-run check
(generation, isolated target, expected count, and decryption
means, with abort conditions). Mark `precheck` as `confirmed`
on the not-yet-run row only for items the owner actually
checked, and leave unchecked or unknown items `unconfirmed`
(a pass with any item still unconfirmed is rejected, and a
past run's confirmations never carry over). Only when all
four items are confirmed is the next category shown as a
single approval presentation (JSON:
`next_test.approval_presentation`); while any item is
unconfirmed no presentation is made. Deferring the presentation
adds blank deferral record fields for that one category only
(`deferred_on`, a `reason_class` classification, and the
`re_present_on` date, with no free text; JSON:
`approval_presentation.deferral_record`). Deferring is neither
approval nor execution, and the presentation is made again only
when the `re_present_on` date is reached (with no date, never
automatically), the same category is still next, and all four
items stay confirmed. The rest are not part of that approval,
approval is asked afresh, the pre-deferral presentation is
never reused, and the actual restore or any deletion waits
for approval. Even when the default ledger is intact, if the
`ledger` target in the config file is broken, no restore-record
template is created, no summary is shown as settled, and no
restore-test approval is shown; the config-carrying
`orina verify` comes first (exit code 1, no stdout). This
executes no restore; the quarterly restore-test procedure itself
(isolated target only, overwriting production and deleting
backups only after the owner's approval, not yet run) is
`docs/orina-backup-restore-test-en.md`:

    orina restore-record-template --out restore-record.json
    orina restore-record-check --file restore-record.json

Print a one-category recovery test in runnable form (isolated
target conditions, owner decisions, timing start and stop,
pass/fail criteria, approval text). Plan only: no restore is
executed, the actual restore is done by the owner after approval,
and overwriting production or deleting anything is not part of
that approval:

    orina restore-test-plan --category ledger_config --lang en

Create a design-partner onboarding record template and validate a
filled copy. It holds only an anonymous slot (such as p1), the
onboarding checklist steps and their status, stuck-point
classifications and minutes lost, ok / fix / stop counts with
the fix breakdown (judgment / wording / unspecified), and
continuation classifications — never names, contact details, raw
IPs, or free text. Setup counts as complete only when the required
steps (install / init / first_check) are done, and a blocked step
requires a stuck record. The check reports the pass gates (setup
within 30 minutes, 30 reactions in total, 3 of 5 partners still
continuing at two weeks) as unmeasured until the denominator is
complete. It also splits each unmet gate into denominator-short
(not yet measurable) and performance-short (already short within
what is measured; `gate_details` in JSON), with how much more to
collect (setup completions, reactions, day-14 reached and
continuing). A setup already over 30 minutes is reported as
performance-short even before the denominator completes, since
that cohort can no longer pass. Falling short of 30 reactions is
denominator-short (sample size), not a quality shortfall. Each
amount to collect also names who to collect it from
(`collect_from` in JSON): setup from the partners who have not
finished it (with blocked steps and unresolved stuck records),
reactions in priority order — setup-complete partners with zero
reactions longest first, then fewest reactions, then
setup-incomplete — which is not a per-person quota and never
points at stopped partners, and continuation from day-14
undecided partners, then overdue day-14 records, then partners
not yet due. Any gap the candidates cannot fill is shown as
not-started placeholders first and then as new partners needed.
Only when every gate is met does the check state that and give
the next steps — stop outreach to new partners and move to
price validation with the existing partners, without stopping
support or continuation checks for them (`gates_all_met` /
`gates_next_steps` in JSON). If any gate is unmet or
unmeasured, neither step is shown. Sending any price question
waits for the owner's approval; the display itself sends
nothing. The `price_band` answer distribution (answered
count, per-band counts, not-yet-answered count, and how many
chose a paying band; `price_validation` in JSON) is shown as
price validation regardless of the gates; with no answers it
is shown as unmeasured, with no distribution or share. The
not-yet-answered count includes partners not asked yet, so it
is never called the number asked. Not-started placeholders
are not counted; answers from stopped partners are. When
every gate is met, it also drafts a price-
validation message for each existing partner who has not
been asked yet (excluding stopped partners and those already
asked; `price_validation_outreach` in JSON), keyed by slot
with no slot or start date in the body. It asks for a monthly
band (would not pay / under 500 yen / 500-1,000 / 1,000-3,000
/ over 3,000 / not sure yet) and states that declining does
not stop continuation check-ins and replying starts no charge
or contract. When there are answers but none chose a paying band, it instead drafts a stuck-points and value follow-up for existing partners who answered would-not-pay or not-sure-yet (excluding stopped partners; `price_followup_outreach` in JSON), keyed by slot with no slot or start date in the body. It is not a price negotiation: it asks which category falls short (setup, notifications, judgments, or the reason to keep using it) and what one improvement would matter, and states that not answering does not stop continuation check-ins and replying starts no charge or contract. With no answers, or any paying answer, no such draft is made; if every answerer has stopped, it says none. The follow-up draft also carries a one-line check for after recording (`price_followup_verify_after_recording` in JSON): recording only the stuck-points/value category does not change the price-validation distribution and the draft remaining is normal, not a recording miss; the distribution moves only when `price_band` itself is rewritten, and even then the answered count stays the same while the old band drops by one and the new band rises by one, and moving to a paying band makes the follow-up draft disappear:

    orina partner-kit-template --out partner-kit.json
    orina partner-kit-check --file partner-kit.json

Right after writing the template, stdout shows the order to
fill it in (slot and `started_on`, then the Day 0 required
steps, stuck records and `setup_minutes`, then the Day 7 / 14
transcription and continuation) and the single
`partner-kit-check` command pointing at the generated file.
The generated file stays a plain template; the guidance is
stdout only, and `--json` stdout stays pure JSON. On an install
where the ledger chain is broken, `partner-kit-template` makes
no template: it stops with exit code 1 and shows only the one
`verify` command to run first.

On an install where the ledger chain is broken (`orina verify`
fails), `partner-kit-check` does not present the transcribed
reaction summary (false-positive rate, gates) as settled: it
stops with exit code 1 and shows only the one `verify` command
to run first. When the ledger named by `ledger` in the config
file is the broken one, a healthy default ledger does not let it
proceed to the summary either.

`partner-kit-check` also lists, per partner, how many days have
passed since the start date with zero reactions on record
(longest first), beside whether setup is complete and the
day7 / day14 continuation state, so you can decide who to nudge
and who to stop chasing. Counts lag reality until transcription
is done. The reference date can be set with `--as-of YYYY-MM-DD`;
in JSON this is `zero_reaction`, `zero_reaction_longest_days`,
and `as_of`. For partners with zero reactions for 7 days or
more (excluding those already stopped), it also drafts a
check-in message from the slot and the day count. When stuck
records exist, the draft also carries only the top category
from the setup-fix priority order as one point to check first
(no second category, counts, partner numbers, or minutes lost;
skip it if it does not apply; JSON: `setup_fix_top` per draft
and `zero_reaction_outreach_setup_fix_top` overall). The
combined outreach draft carries the same top category only
for zero-reaction partners with no unresolved stuck record of
their own. With no stuck records, no such hint is added. The
body carries no start date,
setup state, or contact details, and notes the possible
transcription lag and that raw logs and IPs must not be sent.
The draft language is `--lang ja|en` (default ja); in JSON
this is `zero_reaction_outreach`. Drafts only — sending waits
for the owner's approval.

For partners with unresolved stuck records, it also shows the
next step for each stuck category, with the slot (JSON:
`unresolved_stuck_actions`). Repeats for the same partner, step,
and category are merged into one item, help-needed and
most-minutes-lost first. `permission` and `docs_unclear` differ
by step, so they are split by step (install permission points
to the venv route, log permission to a readable `--log` file,
and so on). The draft body carries no slot, start date, or
values, and never instructs changing permissions or sending a
real notification. Nothing is drafted for partners who already
stopped, and "none" is shown when there is no target. Language
is `--lang ja|en`. Drafts only — sending waits for the owner's
approval.

It also shows the order in which to fix the setup procedure
(JSON: `setup_fix_priority`). Stuck records from all partners
(resolved and already-stopped included, as material for
improving the procedure) are grouped by step and category and
ranked by total minutes lost, then count, then partners, with
the unresolved breakdown, help-needed count, and the next step
for each category. This is the order for fixing the procedure
and guidance, not an outreach order, and "none" is shown when
there are no stuck records. The top three categories are also
turned into a draft pre-setup checklist message for the next
partner (JSON: `next_partner_checklist_draft`, with the counts
and minutes behind it in `next_partner_checklist_items`). The
message is ordered by setup step, not by priority, carries no
counts, minutes, or slots, and says to skip anything that does
not apply. Draft only; sending needs the owner's approval.

For partners who have fix reactions but whose breakdown
(judgment / wording) is entirely unspecified, it also drafts a
classification request with the slot (JSON:
`fix_kind_outreach`), most fixes first. Nothing is drafted for
partners with even one classified fix, or for those who already
stopped. The body is built from the fix count alone and asks
for a counts-only reply (e.g. "judgment 2, wording 1"), shows
how to add `--fix-kind` next time, says not to guess if they do
not remember, and that raw logs, IPs, and setting values must
not be sent. The slot and start date stay out of the body, and
"none" is shown when there is no target. Language is
`--lang ja|en`. Drafts only — sending waits for the owner's
approval.

Only the head of that list is also shown first as today's
single action (JSON: `today_first_outreach`). It does not
create a new draft; it points at the first entry's existing
draft (`outreach_queue[0].draft`) and states how many
partners remain outside today's action. With no target it
shows none. Sending waits for the owner's approval. It also
shows what to record after the outreach (JSON:
`record_after_outreach`): when a reply arrives, record one
reactions entry (ok / fix / stop) on that slot's row in the
same record file, plus fix_kinds (judgment / wording /
unspecified) for a fix; for a stuck reason also stuck
resolved / help_needed and the checklist status, and for a
Day 7/14 reason the day7 / day14 continuation (continuing /
stopped / undecided). Categories only, no free text; no
reply records nothing and is not counted as a reaction.
After recording, re-check with one `partner-kit-check`
command carrying the record path, `--as-of`, and language.
The check itself is one line (JSON: `verify_after_recording`):
the reaction total and that slot's count each rise by one,
and each reason shows when it clears (zero reactions clear
when a reaction is recorded, a Day 7/14 deadline clears when
continuing or undecided is recorded and stopped removes the slot from
the list entirely, unresolved stuck clears only when recorded
resolved and staying as help_needed is normal). All reasons
gone means the partner is off the outreach list; a total that
did not rise means the recording is missing. When today's
single action has an unresolved-stuck reason, one line also
states the condition attached to the draft (JSON:
`draft_stuck_note`): recording all unresolved entries as
resolved clears this stuck reason (other reasons may keep
the slot on the list), recording only some as resolved or
as help_needed keeps it on, and no reply keeps it on. The
draft itself also says this stuck check will not be repeated
if all of it is resolved, and only what remains will keep
being checked if only part is resolved or help is still
needed. When today's
single action has a Day 7/14 deadline reason, one line also
states the condition attached to the draft (JSON:
`draft_milestone_note`): recording continuing or undecided
clears this deadline reason (other reasons may keep the slot
on the list), recording stopped removes the slot from the
list regardless of other reasons, and no reply keeps it on.
The draft itself also says this deadline check will not be
repeated if continuing or undecided, and there will be no
further check-ins if stopping. When today's single action
has a zero-reaction reason, one line also states the
condition attached to the draft (JSON:
`draft_zero_reaction_note`): recording a reply as one
reaction clears this zero-reaction reason (other reasons
may keep the slot on the list), and no reply keeps it on,
with the outreach itself not counted as a reaction. The
draft itself (merged and zero-reaction-only alike) also
says a reply will be recorded as a reaction and this
no-reaction check will not be repeated. When today's single
action has multiple reasons, one line states the single order
the draft touches them in — unresolved stuck, then the
Day 7/14 deadline, then zero reactions (JSON:
`draft_reason_order`) — and the draft body follows that same
order; no other order is used, and nothing is shown when
there is only one reason. One line also verifies recording
after sending in that order (JSON:
`draft_reason_order.verify_after_recording`): for each
reason, the reasons remaining after recording it away are
listed with their original positions, without renumbering.
Recording stopped removes the slot regardless of the
remaining positions, and removing every reason takes it
off the outreach list. With no target
for today's action, one line states when the next outreach
candidate appears (JSON: `next_outreach_condition`): the
earliest date from seven days of zero reactions or the
Day 7/14 deadline window (two days before the deadline),
with reasons and partner counts, while an unresolved stuck
entry makes a candidate as soon as it is recorded. If no
dated candidate remains it says so, and if only stopped or
not-yet-started partners remain it says a new partner start
is needed.

Who to contact is also shown as one merged list at the top of
the text output (JSON: `outreach_queue`): unresolved stuck
records, Day 7/14 milestones (overdue, due today, or within
2 days), and zero reactions for 7+ days are merged into one
entry per slot, in priority order — help-needed stuck, then
overdue milestones, then due-today milestones or stuck, then
zero reactions, then upcoming milestones; ties break by more
reasons, more minutes lost, older deadline, and longer zero
reactions. All reasons for one partner sit on one line, and
each entry carries a single outreach draft (JSON: `draft` on
each entry) that combines the reasons — the stuck next step,
the milestone deadline, and zero reactions — so one message
covers everything. The slot and start date stay out of the
body (the due date and days since start are included).
Nothing is listed for partners who already stopped, and
"none" is shown when there is no target. Sending waits for
the owner's approval.

Transcribe a partner's `weekly-summary --json` aggregate
(classifications, counts, and dates only) instead of recounting
by hand. The fix breakdown (judgment / wording / unspecified)
is stored with it, and `partner-kit-check` shows the breakdown
summed across partners beside the false-positive rate. An older
aggregate without the breakdown is stored with every fix as
unspecified, and is refused over a record that already has
classified fixes. Transcription replaces the counts with the period
aggregate rather than adding, so applying the same aggregate
twice does not inflate the total, and an ok-to-stop correction
still goes through. An aggregate whose total shrinks, whose
period does not cover the partner's start date, or whose
breakdown disagrees with itself is refused. The original record
is left unchanged and the result is written to a new file with
mode 0600:

    orina partner-kit-transcribe --file partner-kit.json --slot p1 --weekly weekly.json --out partner-kit2.json

The success message adds the single `partner-kit-check` command
pointing at the transcription output (the `--out` file, not the
original record), so run it as shown to check the updated
aggregate. It only verifies; nothing is sent. On an install
where the ledger chain is broken, `partner-kit-transcribe`
creates no transcription file: it stops with exit code 1 and
shows only the one `verify` command to run first.

Day 7 / 14 check-in reminders are drafted from the record's
start date (due start + 7 days / + 14 days). Only the anonymous
slot and the deadline are shown, only the earliest unrecorded
milestone per partner, and only when it is overdue, due today,
or due within two days (adjustable). A partner who stopped at
Day 7 gets no Day 14 draft. `partner-kit-check` also shows, in
its text and JSON (`milestone_due`), how many unrecorded
milestones are overdue, due today, or due within two days by
the same rule (split by day7 / day14, with slot and deadline),
plus the single `partner-kit-reminders` command pointing at
the record file when any are due, or "none" when none are.
These are drafts only; nothing is sent, and sending waits for
the owner's approval:

    orina partner-kit-reminders --file partner-kit.json --lang en

Where the ledger chain is broken, `partner-kit-reminders`
makes no reminder draft: it stops with exit code 1 and shows
only the one `verify` command to run first.

Passing the record to the patrol adds a finding when the latest
record per category proves, on the record, that the last
successful backup is more than 24 hours old, and when a
quarterly restore-test deadline (last pass + 92 days) arrives
within 7 days, has passed, or was never met. This is read-only;
an unreadable record or a missing age is reported as unknown
(the unknown for an unreadable record is not doubled between
freshness and deadline), and no finding is not proof that the
backup is currently within 24 hours. Running a backup or a
restore waits for the owner's approval:

    orina patrol --restore-record restore-record.json

Passing the revocation inventory to the patrol adds a finding
when a non-revoked entry was last reviewed more than 90 days
ago, was never reviewed, or the inventory cannot be read.
This is read-only; no finding is not proof that the inventory
is complete. Revoking or rotating anything waits for the
owner's approval:

    orina patrol --revocation-inventory revocation.json

Draft a Discord notification from unreacted `boundary` / `deny` /
`unknown` (unreadable decision) findings. An observation whose
decision cannot be read stays unreacted as `unknown` and can be
cleared by reacting (the false-positive denominator stays
`boundary` only). This only writes a draft; it does not send
anything.
With nothing unreacted, no draft is produced. Passing a
restore-test record and a revocation inventory also notes
maintenance that needs attention, such as a restore-test due
date or a stale revocation review, and that alone can produce
a draft (read-only; restore, revocation, and sending wait for
approval). Findings that look
like incident signs also point to the matching scene in the
incident playbook (`docs/orina-incident-playbook-en.md`);
that pointer is a confirmation order, not a diagnosis, and
maintenance findings such as pending updates get no scene.
Guided scene titles match real headings in each playbook, and
maintenance findings are not mapped to incident scenes except
unknown revocation steps, which point to Scene 5 without
confirming an incident. Findings alone never point to Scene 3
(owner unreachable), Scene 4 (backup restore), or the false-alarm
section. The guidance is a single line after the findings list and
the maintenance lines, immediately before the approval footer.
What Orina may do when the owner is unreachable is not decided
yet; the options and the items to fill in before deciding are
in `docs/orina-unreachable-owner-en.md`, and until then Orina
only records and proposes. When a draft exists, it also notes
incident-response drill results and violations by scene (synthetic
traces) as classifications and counts only; a synthetic pass is not a pass
in a live exercise, and the drill alone does not produce a draft:

    orina notify-draft --lang en
    orina notify-draft --restore-record restore.json --revocation-inventory revocation.json

The `notify-draft` display also shows, per channel, whether
Discord and LINE are ready to send (JSON: `delivery`). What is
missing is shown as field names and states only (not set, wrong
shape, and so on); values and the config path are never shown.
Even when both are ready, one send goes to the single named
channel only, and when neither is ready it points to
`notify-check`. This is not part of the draft text or
`draft_sha256`, and the display itself sends nothing.
When a draft exists and a channel is ready, it also
shows the `notify-send` form to use after approval, per ready
channel with the `draft_sha256` attached (JSON:
`delivery.approved_send_commands`). The same applies to a
maintenance-only draft, stating that it carries no reaction
code (no `react` needed) and no reminder is scheduled (JSON:
`delivery.approved_send_maintenance_only` is true and
`approved_send_reaction_code` /
`approved_send_renotify_scheduled` are false). Explicit `--config` /
`--ledger` locations and the options that shape the draft
(`--limit`, maintenance records, language; quoted when they
contain spaces) are carried over, so it can be run as shown —
but only after approving that exact draft; without review and
approval nothing may be sent. When two channels are ready, it
also states that the first send chooses only one of them
(JSON: `delivery.approved_send_first_send_selection`).
Sending to both at once is not part of the first send, and
the other channel is not included in the first approval.
Confirm delivery on the chosen channel first; only then, if
still needed, approve the other channel afresh. When only
one channel is ready, it states that the other channel is
not included in the first send or the first approval and is
approved afresh after it is set up (JSON:
`delivery.approved_send_single_ready_channel`). When an
approved-send command is shown, it also adds a delivery
confirmation to fill in after sending (sent channel, whether
it arrived, and when that was checked; JSON:
`delivery.approved_send_delivery_confirmation`). If you
record that it arrived, only that channel counts as
first-send complete; the other channel is neither
first-send complete nor included in the first approval, so
approve it afresh before sending there if still needed
(JSON: `arrival_outcome`). That fresh-approval presentation
covers only the other channel and does not include the
channel that arrived (if the other channel is not set up
yet, it is presented for that one channel only after setup;
JSON: `arrival_outcome.when_arrived.
other_channel_reapproval_presentation.by_arrived_channel`).
Recording that it did not arrive completes no channel and
presents no fresh approval for the other channel. If it did
not arrive, do not resend; go back to checking the setup with
the `notify-check` command carrying any explicit locations,
and a resend after fixing the setup is not part of the first
approval and needs fresh approval. No command
is shown for a
channel that is not ready or when there is no draft, and
when reminders for the set have reached the limit only the
reason is shown, since running it could not send, and
`approved_send_renotify_scheduled` is false (an unknown-only
unreacted set gets the approved-send command and reminder
schedule as the same set as boundary). Inside the
reminder interval the next eligible time is shown and
`--force-renotify` is not included.
Conversely, when a draft exists but no ready
channel, it shows one `notify-check` command carrying any
explicit locations (`--config` / `--ledger` / `--state` /
`--baseline`, quoted when they contain spaces) and the display
language (JSON: `delivery.notify_check_command`). The check is
read-only, shows no values or destinations, and setting a
destination and the first send wait for the owner's approval.
It is not shown when there is no draft or a channel is ready.
Conversely, when a channel is ready but nothing is unreacted
and there is no draft, there is nothing to send, so it states
that no synthetic or test message is sent, the first send
waits until a real boundary / deny / unknown is recorded, and scheduled
`check` runs should continue, with one `check` command
carrying any explicit locations (JSON:
`waiting_for_boundary`, `synthetic_test_send: false`; the
same form as `notify-check` / `doctor`). It is not shown when
a maintenance-only draft exists, something is unreacted, or
no channel is ready, and the first send still waits for the
owner's approval; the display itself sends nothing.

To actually deliver the draft, for Discord put the destination
webhook URL in the `discord_webhook_url` config key or the
`ORINA_DISCORD_WEBHOOK_URL` environment variable; for LINE put
the channel access token and destination ID (userId / groupId /
roomId) in the `line_channel_access_token` / `line_to` config
keys or the `ORINA_LINE_CHANNEL_ACCESS_TOKEN` / `ORINA_LINE_TO`
environment variables and pass `--channel line` (the config file
is 0600; treat the URL, token, and destination ID as secrets and
never print them). `notify-send` only reports the pending count unless
`--confirm-send` is given. To send, review the text with
`notify-draft` and pass the shown `draft_sha256` via
`--draft-sha256`; if the draft changed after review, the stale
approval does not send. Sends are recorded in the ledger as
intent / done (body as hash, destination as fingerprint only),
and nothing is sent if the ledger cannot be written. Mentions
are disabled and delivery confirmation is awaited. LINE delivery
uses the fixed Messaging API push endpoint and reuses the same
retry key across retries to avoid duplicate delivery. A failed
send reports its category (auth, unknown destination, rate
limited, server error, network, configuration, invalid draft,
and so on), whether retrying later as-is is safe, and the next
step. Auth and unknown-destination failures are not retried until
fixed; only rate-limited, server, and network failures may be
retried later (after a network failure, confirm at the
destination first, since it may already have arrived). A
retryable failure also shows the procedure and a copyable
command to resend once to the same channel with the same
`draft-sha256` (with the wait hint for rate limits); if the
draft has changed and the digest no longer matches, nothing is
sent and the new draft must be reviewed with `notify-draft`
and approved afresh. Non-retryable categories get no resend
command. The category, retryability, and attempt count are
also recorded on the ledger's failed row. Setting the
destination and the first send wait for the owner's approval.
After setting a destination, self-check it with `notify-check`
before sending. It sends nothing and reports only each field's
shape and what is missing, its source (environment variables take
precedence over the config file), and the config file permissions;
values, lengths, and fingerprints are never shown. When the
permissions are too open, it also shows a copyable
`chmod 600 <config path>`, as `doctor` does (JSON:
`chmod_command`; you run it yourself — `notify-check` changes
nothing). A malformed
environment value shadowing a valid config value, or an unloadable
config file, is reported as not ready. Exit code 0 means a selected
channel is ready, 1 means something is missing. Even when both
Discord and LINE are ready, one `notify-send` sends only to the
single channel named by `--channel` (default discord); the other
channel receives nothing. To reach both, approve and send
separately per channel. `notify-check` and `doctor` state this
explicitly (in JSON: `both_channels_ready` / `send_scope` /
`default_send_channel`). When both channels are set up there is
nothing missing (JSON `blockers` is empty); when only one is
missing, the missing fields are still distinguishable in
`blockers` and the per-channel display, but setting up the
other channel is not presented as a next action (`set_or_fix:`
in `next_actions`), since the one ready channel can send. While
ledger chain verification fails, even a complete setup is not
shown as sendable (exit code 1; only per-channel setup completeness
is shown), no first-send procedure is presented, and the only next
action is `orina verify`. The same applies when the ledger named
by `ledger` in the config file is broken, even if the default
ledger is intact: it is not shown as sendable.
When a channel is ready and unreacted
boundary / deny / unknown findings exist, it shows their count and one
`notify-draft` command carrying any explicit locations
(`--config` / `--ledger` / `--state` / `--baseline`, quoted when
they contain spaces) and the display language (JSON:
`pending_review`). This is review only — no values or
destinations are shown, and the real send waits for the owner's
approval. It is not shown with zero or unknown pending counts,
or when nothing is ready. When no channel is ready, it
presents only the one channel to set up first (the explicitly
selected channel, otherwise the default discord) with that
channel's missing fields (JSON:
`first_channel_setup_presentation`). The other channel is not
included in the setup approval, only the owner enters the
values, and they are not shown. Approving setup is not
approving the first send: after setup, confirm readiness with
`notify-check` for that one channel, then review the draft and
approve the first send afresh. It is not shown when a channel
is ready or the config file is unloadable.
Passing `--restore-record` /
`--revocation-inventory` to `notify-check` reads the
maintenance records read-only: when a channel is ready, nothing
is unreacted, but a maintenance-only draft exists, it does not
say there is no draft; instead it states the draft is not
included in the first send automatically and separates the
owner's choice — include it (review with the `notify-draft`
command carrying the same records, then after approval send to
only one channel; no reaction code, so no `react`, and no
reminder is scheduled) or exclude it and wait for a real
boundary / deny / unknown (no synthetic or test send; keep `check`
running) (JSON: `maintenance` and `maintenance_only_review`,
with `included_in_first_send_by_default: false`). Maintenance
categories not passed stay unmeasured, never "no attention
needed". The same record options are carried into the draft
review and first-send procedure commands when items are
unreacted. `notify-send` itself also names the
single channel it would send to (with a `--channel`-qualified
send hint) when run without confirmation, and its result
names only the channel sent to (or attempted, on failure)
and states the other channel received nothing. A successful
send also shows an arrival check on the channel sent to and
how to react to each line with the 8-character code in the
notification (`react <8-character-code> ok|fix|stop`,
carrying any explicit `--config` / `--ledger`; add
`--fix-kind judgment|wording` only for `fix`, not for
`ok` / `stop`). Items not included in the notification have
no code in its text and cannot be reacted to from it; after
reacting to the shown lines, check the rest with
`notify-draft`. A maintenance-only send with no unreacted
items has no reaction code and needs no `react`. It also
shows, if there is no reaction, when the next
reminder can be sent (24 hours after this send) and the sent
count including this send with how many remain (the next
send still needs approval; nothing is sent automatically).
On reaching the maximum of 3 it shows no next time and
states no further notification will arrive until the
unreacted set changes. A maintenance-only send with no
unreacted set states no reminder is scheduled, and older
sends without a fingerprint are noted as possibly making
the remaining count lower. With no draft it states nothing
was sent to either. When a channel is ready, it also shows
the first-send procedure in order (JSON:
`first_send_procedure`): 1) review the draft text and its
`draft_sha256` with `notify-draft` (with no draft there is
nothing to send; if you change `--limit` etc., use the same
options when sending) 2) the owner approves that exact
reviewed text (if the draft changes, review and approve it
afresh) 3) send to only one ready channel with `--channel`
and the reviewed `draft_sha256` (no send command is shown
for a channel that is not ready) 4) confirm it arrived at
the destination, `react` with the 8-character code in the
notification, and re-run `notify-draft` to confirm the
unreacted count dropped. When config permissions are too
open, `chmod 600` comes first. An explicit `--config` /
`--ledger` and the display language carry into the
procedure commands. When nothing is ready no procedure is
shown (JSON: `null`). Even when ready, with no unreacted
`boundary` / `deny` there is no draft to send, so it shows
the wait-for-a-real-finding form instead of a synthetic or
test send, with one `check` command carrying any explicit
locations (`--config` / `--ledger` / `--state` /
`--baseline`) (JSON: `pending` and `waiting_for_boundary`,
with `synthetic_test_send` `false`; if the source is not the
journal, add the `--log` etc. used for `init` / `check`).
When the ledger cannot be checked and the unreacted count is
unknown, it does not claim zero or show the waiting form.
The check itself sends nothing; the first send waits for
approval:

    orina notify-check
    orina notify-check --channel line --json
    orina notify-send
    orina notify-send --confirm-send --draft-sha256 <draft_sha256>
    orina notify-send --channel line --confirm-send --draft-sha256 <draft_sha256>

Build a weekly summary comparing the last 7 days with the previous
period. A quiet week with no `boundary` / `deny`, reactions, new
rules, or unreacted findings produces no summary. This only
generates text; it does not send anything. Passing a restore-test
record also reports backup freshness (categories confirmed over
24 hours old on record, and categories that cannot be confirmed)
and the quarterly restore-test deadline (overdue or never-passed
categories and the next due date); stale freshness, unconfirmable
records, and overdue deadlines count as a change even in a quiet
week. The record is read-only, and an unreadable record is reported
as unconfirmable rather than healthy. Passing a revocation inventory
also reports revocation-review staleness (over 90 days, unreviewed,
or a future date) and unknown revocation steps, as classifications
and counts only; staleness, unreviewed entries, unknown steps, and
unreadable inventories count as a change even in a quiet week
(read-only; no entry IDs, paths, or values are shown, not measured
when not passed, and no revocation or replacement is executed).
It also reports incident-response drill results and violations by
scene (synthetic traces) as classifications and counts only; an
older total without violations by scene is shown as not measured
rather than zero, a synthetic pass is not a pass in a live
exercise, and the drill alone does not wake a quiet week. It also shows the
ok / fix / stop breakdown of reactions to boundary findings
(SSH sources and patrol findings alike) and the period
false-positive rate, counting only the latest reaction per
finding; at 10 or fewer reactions the rate is hidden and the number still
needed is shown. Unreacted findings also show the age in days of
the oldest `boundary` and `deny` finding, as material for deciding
whether to remind again or stop; findings with an unreadable or
future record time are counted as unknown time rather than given
a settled age. It also shows, next to that age, the notification
state for the current unreacted set (not sent yet, waiting for the
interval, ready to remind again, or exhausted); once reminders are
exhausted it says plainly that no further notification will arrive
until the unreacted set changes (JSON: `pending_renotify`, with no
fingerprint). It also shows the effectiveness change from the
previous period (JSON: `effectiveness_delta`): unaddressed findings
now versus at the start of the period (reconstructed from rows with
readable timestamps only) and reactions in this period versus the
previous one; while unreadable or future `boundary` / `deny` or
reaction rows exist, the previous-period-end unaddressed count is
not measured and no change is shown. The detection drill is labeled
synthetic and shows only its current detection and false-alarm
rates; with no previous-period drill record, the drill change is
not measured. Partner transcription checks only the shape and
arithmetic and stops on an inconsistent total. If ledger
verification fails, no false-positive rate is shown as settled;
`orina verify` (carrying the config) is shown first. The same
applies when the ledger named in the config file is broken, even
if the default ledger is intact:

    orina weekly-summary
    orina weekly-summary --lang en
    orina weekly-summary --restore-record restore-record.json
    orina weekly-summary --revocation-inventory revocation.json

With `--lang en` the same totals are shown in English, as
classifications and counts only; sending is only after approval.

Export aggregate features and reaction labels as CSV (for measuring
on real data in Colab). It contains only the source hash, aggregate
counts, hour band, verdict, and reaction — no raw IPs, user names,
or log text. Reaction `ok` is label 0, `fix` / `stop` is label 1,
and unreacted or `allow` rows stay unlabeled (blank). If `deny`
or unknown-verdict observations are mixed in, the whole export
stops with only the classification and counts; no partial CSV
is made. If ledger verification fails, the whole export also
stops instead of emitting only the observations before the
broken row, and shows `orina verify` (carrying the config)
first. The same applies when the ledger named in the config
file is broken, even if the default ledger is intact: its
observations are not emitted as a normal aggregate. This only writes the file; placing it on Drive or
sending it is not done:

    orina export-csv --out aggregates.csv

Build a local dashboard as a single static HTML file with
observations, `allow` / `boundary` / `deny` / `unknown`,
unreacted findings, and the
false-positive rate. No server is started, no external resources
are loaded, and nothing is published or sent. It shows only
classifications, counts, and task IDs, and hides the
false-positive rate at 10 or fewer reactions, and shows the ok / fix /
stop breakdown for both the period and all time. Unreacted findings
also show the oldest age in days by `boundary` / `deny` /
`unknown` and the age
of each finding; unreadable or future record times are shown as
unknown. The notification state for the current unreacted set is
shown next to that age, and exhausted reminders are stated plainly
as no further notification arriving until the set changes (older
totals without it are shown as not measured). The file is written
with mode 0600 and never overwritten. Passing a restore-test
record and a revocation inventory also shows backup freshness,
the restore-test deadline, and revocation-review staleness and
unknown revocation steps, as classifications and counts only
(read-only; not measured when not passed, unknown when unreadable;
no restore or revocation is executed). `--lang en` renders the
same totals in English, still classifications and counts only,
keeping not measured distinct from unknown. It also shows the
incident-response drill results and violations by scene (synthetic
traces, classifications and counts only; older totals without
per-scene violations are shown as not measured, not as zero);
a synthetic pass is not written
as a pass in a live exercise, and no response action is executed.
The same applies when the ledger named in the config file is
broken, even if the default ledger is intact: no HTML carrying
the false-positive rate is made from the default ledger's
soundness, `orina verify` (carrying the config) is shown first,
and `--out` is not created:

    orina dashboard --lang en --out dashboard.html
    orina dashboard --restore-record restore.json --revocation-inventory revocation.json --out dashboard.html

Show an effectiveness-metrics snapshot on one screen. Unaddressed
findings and their age, plus real reactions and the real
false-positive rate (hidden at 10 or fewer reactions), come from reading
the ledger only. The unaddressed count is reconciled against the
patrol findings by rule; when non-patrol (SSH source) findings,
an unknown rule, or grouped repeats make it differ from the
classification total or the recorded repeats, the reason is given
in one line (`pending_reconciliation`; any response action needs
the owner's approval). Unaddressed findings are also split by
classification into remediation ready, waiting for owner decision,
and acceptance candidate (not yet accepted) (`pending_triage`); only
the first remediation-ready classification is the next single approval
to present, with the rest left out of that approval. When it is
fresh enough to present, an approval text covering only that one
classification is shown, without the remaining classifications
(`next_approval.approval_draft`; the text alone sends and executes
nothing), together with the time until which it is usable (patrol
time plus 2 hours, `presentable_until` and the remaining seconds);
after that time, do not use that text, re-read with a patrol and
present it again. When it is stale no approval text is shown. It may be
presented only when the latest patrol (the patrol time in
`patrol-last.json`) is within 2 hours; a patrol time up to the
clock-skew tolerance (300 seconds) in the future counts as a patrol
recorded while the clock was ahead, and its deadline is now plus
2 hours, not extended to patrol time plus 2 hours
(`freshness.within_clock_skew`). If it is over 2 hours old,
not measured, or further in the future than the tolerance, do not
present it yet; the only
next step shown is the one patrol command that re-reads it, carrying
the locations you named (`next_approval.reread_next_step`;
presentation and remediation are not included, and the decision is
made again only after the re-read is fresh; add the same source
options you normally pass to `patrol`, if any.
`next_approval.freshness`; unknown rules and
non-patrol findings wait for an owner decision). Even when no
remediation approval is presentable, unreacted findings still get
the one `notify-draft` command (carrying the locations you named)
for checking the reaction codes and how to run `react`
(carrying the same locations; the bare form reads the
default ledger, so do not use the bare form with explicit locations)
(`pending_triage.reaction_next_step`; draft only, nothing is sent).
The synthetic drill's detection and false-alarm
rates are shown in a separate, clearly synthetic section
(`--no-drill` leaves that section not measured too). No patrol is run; instead the record of the
most recent patrol that `orina patrol` leaves next to the ledger
(`patrol-last.json`, step names, acquisition-failure counts and
exception type names only) is read, and patrol coverage is shown
as measured, with the patrol time. Steps with acquisition
failures or errors count as degraded, and with no record the
coverage stays not measured. Lynis and Atomic Red Team are shown
as not measured. A missing ledger is not created, and a broken
chain stops the command instead of printing numbers. The same
applies when the ledger named in the config file is broken, even
if the default ledger is intact: no false-positive rate is shown
as settled, and `orina verify` (carrying the config) is shown
first. Nothing is sent and no response action is taken:

    orina metrics --lang en
    orina metrics --no-drill

These `orina` subcommands, and only these, accept `--json`:

    orina schedule-draft --json
    orina doctor --json
    orina drill --json
    orina incident-drill --json
    orina revocation-template --json
    orina revocation-check --file revocation.json --json
    orina restore-record-template --json
    orina restore-record-check --file restore-record.json --json
    orina restore-test-plan --json
    orina partner-kit-template --json
    orina partner-kit-check --file partner-kit.json --json
    orina partner-kit-reminders --file partner-kit.json --json
    orina notify-draft --json
    orina notify-check --json
    orina weekly-summary --json
    orina dashboard --json
    orina metrics --json

Every other `orina` subcommand has no `--json` form. Adding
`--json` only changes how the result is printed; it does not
send, publish, restore, or revoke anything. This list is
separate from the `rusuban` report and benchmark JSON above.

## Configuration

Configuration is a single JSON file (`~/.orina/config.json`).
Create a template:

    orina init-config

On an install where the ledger chain is broken (`orina verify`
fails), `init-config` does not recreate the configuration
template: it stops with exit code 1 and shows only the one
`verify` command to run first. The same applies when an existing
configuration's `ledger` target is broken, even if the default
ledger is healthy: the configuration is not overwritten.

Registering your own devices makes routine logins `allow`, so findings
are limited to anomalies:

    {
      "ledger": "ledger.jsonl",
      "state": "guardian-state.json",
      "baseline": "guardian-baseline.json",
      "known_sources": ["100.64.0.10"],
      "known_fingerprints": ["SHA256:..."],
      "off_hours": [],
      "windows_hosts": [
        {"label": "lenovo", "ssh": "user@100.x.x.x"},
        {"label": "fmv", "ssh": "user@100.x.x.x",
         "expected_offline": true}
      ]
    }

Relative paths resolve against the configuration file's directory.
The home directory can be changed with the `ORINA_HOME` environment
variable and the configuration file with `--config`. A configuration
with unknown keys, wrong types, or duplicate keys stops the program
instead of being silently ignored.

`windows_hosts` registers several named Windows machines; both
`orina check` (auth-log ingestion) and `orina patrol` cover all of
them, and only the `label` reaches the ledger or reports. A machine
that is expected to be powered off can set `expected_offline: true`
so unreachability is skipped quietly; any other unreachable machine
is `boundary`, and one machine being down does not stop the others.

## Judgments

- A known source or a known key fingerprint is `allow`.
- A success from an unknown source, a first-seen source, a burst of
  failures, or a success during off-hours is `boundary`.
- `boundary` means a record and a proposal. Orina does not block
  anything; any response requires the operator's approval.

The false-positive rate is not shown until more than 10 reactions have
been recorded.
