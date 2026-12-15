# Orina

Orina watches SSH authentication logs and records what it sees in a
tamper-evident ledger. It is the standalone security agent of the Orin
project; Orinell is the name for its detection-and-reporting role.

Orina only observes and records. It does not block connections, change
system settings, or send anything externally. Any response beyond a
record and a proposal requires the operator's approval.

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
- It does not send notifications or any other external traffic.
- A `boundary` finding is a record and a proposal, not a verdict that
  an attack occurred.

## Install

Python 3.10 or later is required. There are no dependencies.
Orina is not published on PyPI; install it from a local source tree or
a wheel you built yourself.

    pip install .            # from source
    pip install orina-0.1.0-py3-none-any.whl

The distribution name is `orina`. This installs two commands:
`orina` (the standalone SSH-log watcher described here) and `rusuban`
(the Orin core CLI). The import package name `rusuban` is kept for
compatibility with existing callers.

## Quick start

See [orina-quickstart-en.md](orina-quickstart-en.md). The Japanese
originals are [orina-quickstart.md](orina-quickstart.md) and the
project [README](../README.md).

## Configuration

Configuration is a single JSON file (`~/.orina/config.json` by default).
Generate it together with the baseline (known sources and key
fingerprints from recent successful logins and `authorized_keys`)
with:

    orina init

Files are written with mode 0600 and are never overwritten.
`orina init-config` writes only the configuration template.
Unknown keys, wrong types, and duplicate keys stop the program instead
of being silently ignored. There is no configuration option that widens
what Orina is allowed to do.

## Status and license

Orina runs in shadow mode: observation, ledger records, and proposals
only. It is proprietary software; no public distribution has been made.
