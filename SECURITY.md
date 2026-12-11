# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

Orina is pre-1.0. Only the latest release receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for security problems.

Use GitHub's private vulnerability reporting for this repository
(Security tab → Report a vulnerability). If that is unavailable,
contact the maintainer through the address listed on the
repository profile.

Include:

- What you found and where (file, command, version)
- Steps to reproduce, with synthetic data only
- What an attacker could do with it

Please do not include real IP addresses, usernames, log lines,
keys, or tokens in your report. Hashes and counts are enough.

## What to expect

- Acknowledgement within 7 days
- A fix or a documented decision before any public disclosure
- Credit in the release notes, unless you prefer otherwise

## Scope notes

Orina is record-only by design: it does not block traffic,
change configuration, or send data externally. Reports about
bypassing the approval boundary, tampering with the ledger
without detection, or leaking raw identifiers into records
are treated as high severity.
