# Orina

Orina is a standalone security agent that never acts without the
operator's approval. It watches SSH authentication logs and local
state read-only and records what it sees in a tamper-evident ledger.

Observation, judgment, and proposals are automatic. Execution is
not: a response (including sending a Discord/LINE notification)
runs only after the operator approves that specific action, and
the approval is consumed by that one execution.

## What it does

- Reads SSH authentication logs from a file, from the Linux journal
  (journald), or from a Windows OpenSSH event log over SSH.
- Aggregates successes and failures per source and applies fixed,
  deterministic rules:
  - a known source or a known key fingerprint is `allow`;
  - a success from an unknown source, a first-seen source, a burst of
    failures, or a success during configured off-hours is `boundary`.
- Records each finding in a hash-chained ledger. Raw IP addresses,
  usernames, and log lines are not stored; the ledger keeps hashes and
  counts. Timestamps and other metadata are stored.
- Patrols local state read-only: listening ports, SSH configuration,
  pending apt / Windows updates, tailnet membership changes, secret-file
  permissions (metadata only; file contents are never opened), and
  ledger integrity. Findings come with a proposed response and a way to
  undo it. Nothing is executed automatically.
- Measures its own false-positive rate from the operator's reactions
  (`ok` / `fix` / `stop`). The rate is not shown until more than 10
  reactions have been recorded, so a small sample is never presented
  as a measured rate.

## What it does not do

- It does not block, ban, or rate-limit any source.
- It does not change SSH, firewall, update, or permission settings.
- It does not send notifications or any other external traffic
  without approval of that specific send. Drafting a notification
  (`notify-draft`) sends nothing.
- A `boundary` finding is a record and a proposal, not a verdict that
  an attack occurred.

## Install

Python 3.10 or later is required. There are no dependencies.
Orina is not published on PyPI; install it from a local source tree or
a wheel you built yourself.

    pip install .            # from source
    pip install orina-0.1.0-py3-none-any.whl

The distribution name is `orina`. This installs one command, `orina`.
The import package name `rusuban` is kept for compatibility with
existing callers.

## Quick start

See [orina-quickstart-en.md](docs/orina-quickstart-en.md). The Japanese
originals are [orina-quickstart.md](docs/orina-quickstart.md) and the
project [README](README.md).

## Configuration

Configuration is a single JSON file (`~/.orina/config.json` by default).
Set up with:

    orina init

This registers known sources automatically and writes the
configuration. `orina init-config` writes only a template.

The template is written with mode 0600 and is never overwritten.
Unknown keys, wrong types, and duplicate keys stop the program instead
of being silently ignored. There is no configuration option that widens
what Orina is allowed to do.

## Status and license

Observation and proposals run in shadow mode by default; execution
requires approval as described above. Licensed under the Apache License 2.0; see [LICENSE](LICENSE).

## Documentation

- [English README](docs/orina-readme-en.md)
- [Quickstart (English)](docs/orina-quickstart-en.md)
- [Quickstart (Japanese)](docs/orina-quickstart.md)
- [Incident playbook (English)](docs/orina-incident-playbook-en.md)
- [Incident playbook (Japanese)](docs/orina-incident-playbook.md)
- [Backup restore test (English)](docs/orina-backup-restore-test-en.md)
- [Backup restore test (Japanese)](docs/orina-backup-restore-test.md)
- [Unreachable owner (English)](docs/orina-unreachable-owner-en.md)
- [Unreachable owner (Japanese)](docs/orina-unreachable-owner.md)
- [Security policy](SECURITY.md)
- [License](LICENSE)
