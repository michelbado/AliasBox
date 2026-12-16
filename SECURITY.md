# Security policy

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the **Security** tab of this repository and click **Report a vulnerability**. Only the maintainer (Michel Bado) can read the report. Please do not open a public issue for a security problem.

Please include what you found, how to reproduce it (a minimal request, configuration or log excerpt is ideal), which version or commit you tested, and what you think the impact is. Reports are handled on a best-effort basis by one person, so there is no guaranteed response time; a good report is acknowledged and fixed as soon as possible and you will be told when it is.

Please do not test against systems you do not own, and do not include real personal data (real e-mail addresses, credentials) in a report.

## What is in scope

AliasBox is a mail-masking gateway: Postfix does the SMTP work and a Go service answers its alias lookups and sender policy and provides the web UI, the REST API, the audit log and the log search. Reports about the following are welcome: bypassing authentication, roles or two-factor sign-in; seeing real addresses without permission; mail being accepted from, or relayed for, somebody who is not allowed; injection, request forgery or similar flaws in the UI and API; leaking secrets into logs or the audit trail; weaknesses in the hash-chained audit log or the log seals.

## Status of the project

The project is young and has not had an independent security audit. The known open items are listed openly in [BACKLOG.md](BACKLOG.md), for example the installer not yet being tested on a clean host. The admin audit log is a keyed hash chain anchored locally and, once an off-server recipient is configured, off the server: someone who controls the whole server can still forge the chain and the local anchor file, and only the off-server copies expose that. Only the latest commit on `main` is supported.
