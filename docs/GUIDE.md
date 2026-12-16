# AliasBox guide

What the application is, what runs where, which ports it uses, what it logs and for how long. For installing see
[README.md](../README.md); for working on the code see [CLAUDE.md](../CLAUDE.md); open work is in [BACKLOG.md](../BACKLOG.md),
finished work and its regression tests in [COMPLETED.md](../COMPLETED.md).

## 1. What it is

A **mail masking gateway** for any system that sends mail to its customers and must not store their real e-mail addresses (a web shop, a booking system, a CRM, a script). That sending system stores and uses
`123@clients.example.com`; AliasBox receives that mail and forwards it to the client's real address(es) through an upstream
SMTP relay of your choice (SMTP2GO, Brevo, Amazon SES, Mailgun, your own smarthost, ...). Replies are not handled: the sending system sets a `Reply-To` that points elsewhere.

* One client can have many masked addresses; one masked address can fan out to many real addresses (Gmail + Hotmail, ...).
* A client can be disabled: mail is accepted (the sender sees success), **not delivered**, and the event is logged.
* Everything is audited: which IP sent what, to which mask, where it was relayed, what was ignored, who changed what.
* Built for 300,000 mails/hour with a queue that absorbs bursts, and for more than 1,000,000 clients and destinations.

## 2. Architecture

```
 sender   --SMTP :25--> [ Postfix ] --SMTP :587/:2525 STARTTLS or :465 TLS--> your relay --> real inboxes
                          |    ^
        socketmap :9001   |    |   policy :9002          (loopback only)
   "where does alias go?" v    | "may this IP send? is the recipient known?"
                       [ AliasBox (Go) ] ---- web UI + REST API :8080
                          |      |  
                  SQLite (clients, aliases,   log files (activity, access) + Postfix mail.log
                  users, sources, audit)       searched with ripgrep
```

| Component | What it does | Runs as |
|---|---|---|
| **Postfix** | SMTP server for the sending systems, the mail queue, retries, TLS and delivery to the relay. Mature, battle-tested part. | `postfix.service` |
| **AliasBox service** (one static Go binary, no CGO, no Docker) | Answers Postfix's two questions (alias lookup, sender policy), serves the REST API and the web UI, owns users/roles/audit/log search. | `aliasbox.service`, user `aliasbox` |
| **SQLite** (embedded, WAL mode) | Clients, masked addresses, encrypted destinations, users, sessions, API keys, allowed sources, admin audit chain. | inside AliasBox |
| **ripgrep** (`rg`) | Fast log search over 60+ days; a built-in Go scanner is the fallback. | spawned by AliasBox |
| **SMTP relay** (SMTP2GO, Brevo, Amazon SES, Mailgun, ...) | Delivers to the real inboxes. Any provider that accepts authenticated SMTP submission works. | external |
| **systemd timer** `aliasbox-logs.timer` | Runs `postfix logrotate` daily at 00:00:05. | systemd |
| **sudo rule** `/etc/sudoers.d/aliasbox` + helper `/usr/local/sbin/aliasbox-queue` | The service user may run only that root-owned helper through sudo. The helper accepts exactly six forms (`list`, `retry <id>`, `delete <id>`, `delete-stdin`, `recipients <id>`, `reload-postfix`), validates every argument and then runs `postqueue -j`, `postqueue -i <id>`, `postsuper -d <id>`, `postsuper -d -` or `postfix reload` (used after a certificate is replaced from the UI). No other option (for example `-c`) can reach Postfix's root-run tools. | sudo |

AliasBox is **not** an open relay: only configured source IPs may send, only to configured masking domains.

## 3. Ports

| Port | Default bind | Protocol | Used by | Exposure |
|---|---|---|---|---|
| **25** | all interfaces (`ALIASBOX_SMTP_INTERFACES`) | SMTP; STARTTLS when `ALIASBOX_SMTP_TLS_CERT`/`_KEY` are set | your sending systems | Must be reachable by the sending systems; the sender policy refuses every IP not listed under *Sources* with `550` at connect. Firewall it to the sending system IPs as well. Plain SMTP unless a certificate is configured. |
| **465** (optional, `ALIASBOX_SMTPS_PORT=465`) | all interfaces (`ALIASBOX_SMTP_INTERFACES`) | SMTP with implicit TLS (TLS from the first byte, "SSL on connect") | sending systems that can only do SSL on connect, or when you want no clear-text SMTP at all | Needs the certificate. Always strict: there is no clear-text phase. Firewall it to the sending system IPs like port 25. |
| **8080** | `0.0.0.0` (`ALIASBOX_HTTP_ADDR`; `127.0.0.1` in the env example) | HTTPS if `HTTP_CERT`/`HTTP_KEY` are set (TLS 1.3, or 1.2 with `HTTP_TLS_MIN=1.2`); otherwise plain HTTP behind a declared proxy or on loopback | admins (UI), sending systems and scripts (API), Prometheus (`/metrics`) | A listener reachable from the network must be HTTPS, behind a proxy declared with `BEHIND_PROXY`, or explicitly allowed as plain (`ALLOW_PLAIN_HTTP`); otherwise AliasBox refuses to start. See *Web UI and API over HTTPS*. Firewall it. |
| **9001** | `127.0.0.1` | Postfix socketmap | Postfix only | **Never expose**: no authentication. |
| **9002** | `127.0.0.1` | Postfix policy | Postfix only | **Never expose**: no authentication. |
| **587** or **2525** or **465** (outbound) | n/a | SMTP + STARTTLS (587, 2525) or implicit TLS (465), SASL login | Postfix to the relay | Outbound only. The port is whatever your relay offers (`ALIASBOX_RELAY_HOST`). |

## 4. Features

**Masking and routing**: many masks per client, many real addresses per mask, a second masking domain, per-mask and per-client disable
(accepted and dropped silently, logged), unknown alias refused, destinations on our own domains refused (mail loops).
Only the envelope sender is rewritten (to `ALIASBOX_ENVELOPE_FROM`); headers are untouched. Postfix's own senders (the null sender of bounce notifications, `MAILER-DAEMON`, `double-bounce`) (at this host's exact name) are deliberately **not** rewritten, and SMTP clients cannot use the last two as their sender (refused with 5.7.1): if they were, a notification the relay refuses would create a new notification, and a relay that refuses everything (exhausted quota, suspended account) would turn each mail into an endless chain of bounces.

**Administration**: web UI and REST API for clients, masked addresses, destinations, users, allowed sender IPs (*Sources*), API keys.
Search plus paging instead of listing (1M+ rows stay at 1-100 ms); bulk import of up to 5,000 clients per call.
Disabling or deleting a client also deletes queued mail addressed only to them. Disabling or deleting **one masked address** deletes the queued messages that came in only through it (Postfix remembers the original address in the queue file; the helper verb `recipients <id>` reads just those envelope lines, never the message). Messages that also carry another alias or client stay.

**Tamper evidence for the mail logs**: once an hour (first run two minutes after start) AliasBox writes a *seal* for every log file into the hash-chained admin audit log: the SHA-256 of the file's first N bytes, N being its length at that moment. That covers the activity and access logs (today's file too, so at most an hour is unsealed) and the Postfix mail log (the live file and the rotated ones). Editing a byte, removing lines or deleting a file later makes it no longer match its seal, and the seal itself cannot be changed without breaking the audit chain (*Verify integrity*). Files are recognised by the hash of their first 256 bytes, not by name, so Postfix rotation and gzip compression do not matter. Use **Verify mail logs** on the Audit log page (permission `audit:verify`: superadmin, auditor), `GET /api/v1/logs/verify?days=N`, or on the host `aliasbox verify-logs [days]` (no time limit, exit code 1 on a mismatch). A check that runs out of time is reported as not clean (the command exits 2; 1 means a mismatch). A sealed file that is cut down, emptied, deleted, or whose first lines are edited is also flagged by the hourly sealing itself, once a day per file in the audit log. Results: *modified*, *truncated*, *missing*, plus *removed by retention* (normal) and *closed files not sealed yet*. A daily self-check re-verifies the last `ALIASBOX_LOG_VERIFY_DAYS` days (default 2, 0 = off); a mismatch, a file found shorter than its seal, or sealing stopping for 3 hours turns the **Log tamper evidence** health component critical/warning and raises the alert *Mail log integrity problem*. Limits, stated plainly: lines *added* by someone who can write the files are only caught at the next hourly seal; someone who controls the whole server can forge the seals together with the audit chain (the chain is keyed and anchored, see *Keyed audit chain and anchors*; only the copies of the anchor that left the server survive that); verifying 90 days of logs at full volume reads hundreds of GB (use the command line for that).

**SMTP login for sending systems without a fixed address (optional, off by default)**: set `ALIASBOX_SMTP_AUTH=true` and a source can log in with a user name and password instead of (or as well as) being recognised by its IP address, so a sending system whose address changes keeps working. On the **Sources** page press *Create login*: AliasBox generates a user name and a 32-character random password (about 185 bits), shows them **once**, and stores only a salted hash (Dovecot's `{SSHA256}`; random machine passwords make a fast hash safe, so a login costs microseconds, not the tens of milliseconds of a slow hash). *New password* replaces it with a new user name **and** password (the old login stops at once on every Dovecot version, because the policy no longer knows the old user name), *Remove* deletes it. The login only identifies the source: limits, *never limited* mode, disabling and logging work exactly as for IP-based sources, and the activity log names the source. Mail is still accepted only for our masking domains; **a login never allows relaying** to other domains. A user name that is not (or no longer) an enabled source is refused at once (`550 5.7.1 Login not authorized`). Without a login, an address that is in no source is refused at the first recipient (before, at connect).

How it works and what it costs: Postfix asks a small **authentication-only Dovecot of our own** (`deploy/dovecot-auth.sh` writes its configuration, `deploy/aliasbox-auth.service` runs it; no IMAP/POP, no mailboxes, not the system `dovecot` service). AliasBox writes the list of logins to a file (`ALIASBOX_SMTP_AUTH_FILE`, default `/var/lib/aliasbox-auth/smtp-users`, mode 640, group `dovecot`); Dovecot reads it and remembers correct logins for `ALIASBOX_SMTP_AUTH_CACHE_TTL` seconds (default 60); Dovecot 2.4 also flushes that memory whenever the list changes. A rotated, removed or disabled login stops working immediately on every version, because the policy service refuses any login name that is not an enabled source (a new password also means a new user name, so Dovecot 2.3's cache cannot keep the old one alive). **With the feature off nothing runs**: no Dovecot, no file, no socket probe, no extra Postfix setting (install.sh stops the service if it exists). Measured on this 4-core test machine with a real Dovecot and Postfix (`tools/pftest/auth.py`, 400 mails, 8 parallel senders, a new connection per mail): about 340 mails/s with IP only and no TLS, about 240 with STARTTLS, about 230 with STARTTLS and login: the login adds about **0.25 ms of Dovecot CPU per mail** and is lost in the TLS handshake; with a reused connection (login once) about 410 mails/s. AUTH is offered only after STARTTLS (or on the SSL port); the feature refuses to start without inbound TLS unless `ALIASBOX_SMTP_AUTH_ALLOW_PLAIN=true` (labs). Repeated failed logins from one address are slowed by Dovecot itself (growing delays): measured, a correct login right after 120 failures from the same address took about 4 seconds, and when the delays grow beyond Postfix's patience (about 10 s) a further failed attempt is answered `454`. Only addresses that fail repeatedly are affected, so this matters only for a sending system behind an address shared with someone who keeps trying wrong passwords. `ALIASBOX_SMTP_AUTH_RATE` adds an optional Postfix limit of login attempts per minute and address (default 0 = none, because a sending system that logs in on every connection at high volume needs thousands per minute; Postfix never applies it to loopback). The Health page shows *smtp_auth* while the feature is on (critical when Dovecot does not answer: sending systems that log in are refused and their mail is deferred). Supported Dovecot versions: **2.4 (Debian 13) and 2.3 (Debian 12, Ubuntu)**, both tested for real with the same checks (`tools/pftest/auth.py`; 2.3 inside a Debian 12 root built by `tools/pftest/mkdovecotroot.sh`): the login costs about 0.2 to 0.3 ms of Dovecot CPU per mail on either. What is still untested is the installer step and the systemd unit (B-020).

**Abuse limits per source**: each sending system (*Sources* page) has an optional limit on recipients per minute and per hour, counted in the sender policy. **Every source starts with mode `none` = never limited and never even counted**, and the code skips such a source before touching any counter, so a trusted sending system can be left out completely. `alert` counts and raises the alert *A sending system exceeds its limit* but never holds mail back; `enforce` answers the over-limit recipient `450 4.7.1` (temporary: the sending system keeps the mail and retries, nothing is lost or bounced; deferred recipients are not counted, so the rate recovers by itself) and the alert is then critical. Limits are live at once (no restart), kept in memory, and every change is audited. A second alert, *Many mail attempts from unauthorized addresses*, fires when connections from addresses that are not allowed senders exceed a limit in 10 minutes (default 200, set on the Alerts page).

**Two-factor sign-in (TOTP)**: people signing in to the web interface can protect their account with a 6-digit code from an authenticator app (Google/Microsoft Authenticator, Aegis, 1Password, …). It is **mandatory for superadmin and admin** by default (`ALIASBOX_2FA_REQUIRED_ROLES`, default `superadmin,admin`; add `auditor`, or `none` to make it optional for everyone): a user of such a role who has not set it up can sign in with the password but may only open the setup screen, so on the first login after an upgrade every admin enrols. Set up on the **Account** page: type the shown key into the app (or open the `otpauth` link on the phone), enter the current code, and keep the 10 **recovery codes** (shown once, each works once). After the password, the sign-in asks for the code; a code works once (no replay), one step of clock drift is accepted, five wrong codes end that sign-in and further failures block the user for 15 minutes (attempts are counted before a code is checked, so parallel guesses cannot beat the limit), turning two-factor on or replacing the recovery codes signs the user out of all other sessions (trusted login addresses do not exempt the code step). The secret is stored encrypted; nothing secret reaches logs or the audit trail. **API keys are not affected** (they authenticate with the bearer token only and never use the sign-in). A role that must use it cannot turn it off. **Lost phone**: use a recovery code, ask a superadmin to press *Reset* on the Users page (ends the user's sessions), or on the host run `aliasbox reset-2fa <user>` (audited). There is no QR code (the interface serves no images); the setup key works in every app.

**API key limits**: a leaked `integration` key could redirect any client's mail, so every key has (1) an **allowed-from list** of IPs/CIDRs (empty = any address, the old behaviour; a key used from elsewhere is answered 401 like a wrong key and the attempt is audited; `/0` ranges are refused), (2) a **changes-per-hour limit** (default 10,000, 0 = no limit; every create/update/delete counts one, a bulk call counts one per client; over the limit the answer is `429` with `Retry-After`, nothing is changed, and the refusal is audited; reading is never limited; people signed in to the UI are not affected; counters are in memory and restart empty), and (3) the alert **An API key changed many destinations** (more than 50 destination changes, client deletions, masked-address deletions or renames by one key in 10 minutes, settable on the Alerts page). Set them when creating a key or on the **API keys** page.

**Queue**: view, retry and cancel messages in the Postfix queue from the UI/API.

**Log search**: type an address, IP, sender or queue id and a date range (60 days is fine); AliasBox greps the Postfix log and its own
activity log with ripgrep, follows each message by queue id and shows the whole story (time, client IP, original sender, mask -> real
address, relay answer).

**Log search index**: so that a search over 60 days stays fast at full volume (about 6 GB of logs per day), AliasBox keeps a small *index* for every **closed** log file (an older activity day, a rotated Postfix log): a Bloom filter of the e-mail addresses, IPv4 addresses and queue-id-like words in it. A search for a whole address, IPv4 or queue id first asks the index and **skips every file where the term definitely does not occur** (the result page says how many files were skipped); "maybe" means the file is scanned as before. Partial terms (`gmail.com`, `joh`), IPv6 and anything else are always scanned, and **today's activity log and the live Postfix log are never indexed, always scanned**. The index is only a shortcut and never changes a log file: delete it, damage it, or let a file change after it was indexed and searches simply scan again with the same result (each part is checksummed and the file's length is checked); `aliasbox reindex [force]` rebuilds it, and AliasBox also builds missing indexes by itself in the background, newest files first (first run 90 s after start, then every 15 minutes), reading each file twice (a first pass counts the different tokens to size the filter, a second fills it), at most `ALIASBOX_LOG_INDEX_MBPS` MB/s (default 30) so it never competes with mail. Only the exact-term semantics differ from a plain scan: text that contains the term *inside a longer token* (`xjohn@gmail.com` for `john@gmail.com`) is not a hit when the index skips the file. A file in which a non-ASCII character sits inside an address-like text, or inside a run with at least 7 ASCII letters/digits that could be part of a queue-id-like word (a Unicode look-alike such as the Kelvin sign U+212A or the long s U+017F, which a plain case-insensitive scan treats as `k` and `s`), is flagged when indexed and is **never skipped**, so look-alike spellings cannot hide a match from the index; ordinary non-ASCII words (`München`) do not flag a file. **Privacy:** the index stores keyed hashes (SipHash-2-4 with a key derived from the master key), never the addresses, and a guessed address cannot be tested against it without the key. Measured (`ALIASBOX_SCALE_IDX=300 go test -run TestIndexScaleBenchmark -v .`: 8 files of 300 MB of Postfix-style logs, this 4-core machine): building takes about 38 MB/s of log (one core, two passes: 2.4 GB in about 65 s), the index is about **1.2% of the log size**, and a search over those 2.4 GB drops from about 1 s to a fraction of a second (7 or 8 of 8 files skipped; a Bloom filter has about 1% false "maybe"). At 6 GB per day that is about 160 s of one core per closed day and 75 MB of index. Switch it off with `ALIASBOX_LOG_INDEX=false`. The Health page shows *Log search index*.

**Alerts**: the **Alerts** page (and `/api/v1/alerts/*`) tells people when something goes wrong, without anyone watching the dashboard. An admin chooses which alert kinds are on (core service down, mail not draining, queue too large, relay failing, disk low, certificate expiring, logs cannot be written, many failed logins, an API key changing many destinations, a sending system over its limit, a flood of unauthorized attempts, any other warning) and **who receives which kind**: each recipient (a user of the interface with an address on the Users page, a free e-mail address, or a webhook URL) has its own list of kinds, so on-call gets disk and queue alerts while someone else gets only relay alerts. An alert fires after a problem has lasted two checks in a row (30 s apart), is repeated as a reminder every N hours (default 6, 0 = never) and a recovery is announced once. Alerts that fire together go out as one message per recipient. State survives a restart (no storm after a reboot); a failed delivery is retried for an hour; every attempt is kept 30 days in the *Recent alerts* list. Nothing is sent until a recipient is added. **E-mail alerts leave through this server's own Postfix and its relay**: if Postfix or the relay is what is broken, an e-mail alert may not arrive (it waits in the queue and goes out when mail flows again), so add at least one **webhook** recipient (Slack, Teams, Mattermost and similar incoming webhooks read the `text` field; the JSON also carries `events`) for the kinds you cannot afford to miss. Webhooks must be `https://`, may not point at private or local addresses (checked at connect time) and are not redirected; the URL is stored encrypted and shown only masked. The text of an alert holds component names, levels and counts, never client addresses or message content.

**Observability**: dashboard counters, Health page, public `/healthz`, authenticated Prometheus `/metrics`, HTTP access log (section 8).

**Security**: STARTTLS on the sender-facing SMTP port (optional or required) and an optional implicit-TLS port (465), post-quantum key exchange, roles, bcrypt passwords with forced change, login throttling (in 15-minute windows: 8 failures for one user name **from one address** block that user name from that address only, so nobody can lock a user out for everybody else by failing logins for the name; 20 failures from one address, whatever the names, block that address (an IPv6 address counts as its /64, so rotating addresses inside one subscriber's range does not help); a user name that is guessed from many addresses is **never locked**, its sign-in attempts just wait longer and longer, from 0.5 s up to 3 s (at most 256 attempts wait at once, 16 per name, 2 per address: past the first two caps an attempt goes on without the delay, whoever it is from, and only an address that has 2 delayed attempts in flight AND at least 3 failures in the window, a flood and not an office behind one address, is refused with 429). The delay is a speed bump, not the brute-force defence: that is the cost of every password check, 12-character minimum passwords and mandatory two-factor for admins, which is why a full delay table lets attempts through instead of refusing people, and from 50 failures in 15 minutes the *Many failed logins* alert names that user (the guess rate is limited by the password hashing itself, passwords need 12+ characters and admins need two-factor); keys of clients that went quiet are forgotten; addresses on the **trusted login list**, managed by a superadmin, are never blocked, never delayed and never cause a block, but still need the right username and password; the two-factor code keeps its own per-user limit), `HttpOnly` + `SameSite=Strict` session cookies (12 h), CSRF
header, strict CSP, API keys stored hashed and shown once, real addresses encrypted at rest, hash-chained admin audit.

## 5. Roles and permissions

| Permission | superadmin | admin | auditor | integration (key) | monitor (key) |
|---|:-:|:-:|:-:|:-:|:-:|
| clients: read | x | x | x (masked) | x (masked) | |
| clients: write | x | x | | x | |
| clients: reveal real addresses (audited) | x | x | | | |
| queue: read / retry+cancel | x / x | x / x | x / | | |
| activity feed, log search | x | x | x (masked, exact terms only) | | |
| audit log, verify chain | x | | x | | |
| legal hold on the audit log, send the anchor copy now | x | | | | |
| users, sources, API keys, trusted login addresses, certificates | x | | | | |
| own two-factor sign-in (set up, recovery codes) | x (required) | x (required) | x (optional) | not applicable | not applicable |
| alerts: read / change settings and recipients | x / x | x / x | x (addresses masked) / | | |
| set a user's alert e-mail address | x | | | | |
| stats (dashboard) | x | x | x | x | |
| health detail | x | x | x | | x |
| `/metrics` | x | | | | x |

`integration` and `monitor` exist only as API-key roles. Roles without *reveal* see real addresses masked (`r***@email.local`)
everywhere, including log search and the queue view, and can search logs only by a complete address, an IP or a queue id.

## 6. Where things live

| What | Where | Notes |
|---|---|---|
| Configuration | `/etc/aliasbox/aliasbox.env` (0640 root:aliasbox) | Read by the service and by `deploy/postfix-config.sh`. |
| Database | `DATA/aliasbox.db` (+ `-wal`, `-shm`), default `/var/lib/aliasbox` | |
| Master key | `DATA/master.key` (0600) or `ALIASBOX_MASTER_KEY` | Encrypts the real addresses. **Without it the destinations are unrecoverable; back it up separately from the database.** |
| Activity log | `LOG_DIR/activity-YYYY-MM-DD.jsonl[.gz]`, default `/var/log/aliasbox` | |
| Access log | `LOG_DIR/access-YYYY-MM-DD.jsonl[.gz]` | |
| Log search index | `LOG_DIR/index/*.bix` | Derived data, safe to delete (see Log search in section 4); about 1% of the log size. |
| Postfix mail log | `/var/log/postfix/mail.log` (+ rotated `mail.log-YYYYMMDD-HHMMSS[.gz]`) | |
| Postfix queue | `/var/spool/postfix` | Unencrypted by Postfix: use full-disk encryption. |
| Postfix settings | `/etc/postfix/main.cf`, `master.cf`, relay password in `/etc/postfix/sasl_passwd(.db)` | Only the settings AliasBox needs are managed by `postfix-config.sh`. |
| Binary and units | `/usr/local/bin/aliasbox`, `/etc/systemd/system/aliasbox*.service|timer` | |
| Upgrade snapshot | `DATA/pre-upgrade-<date>.db` | Made by `install.sh` if `sqlite3` is installed. |

## 7. Logs, rotation and retention

| Log | Content | Rotation | Compressed | Deleted |
|---|---|---|---|---|
| **Postfix mail log** | Every SMTP transaction, queue id, `to=<real>`, `orig_to=<mask>`, relay answer | Daily by `postfix logrotate` (systemd timer) | After `COMPRESS_AFTER_DAYS` by AliasBox | After `RETAIN_DAYS` |
| **Activity log** | Every policy decision: IP, source, sender, mask, client ref, queue id, size, reason (`mail.received`, `mail.rejected_*`, `mail.ignored_*`) | New file per UTC day | same | same |
| **Access log** | Every HTTP request: time, IP, user/key, method, path, status, ms, bytes. Never query strings, headers, cookies or bodies. | New file per UTC day | same | same |
| **Service log** | Errors, 5xx lines, start/stop | journald | journald | journald settings |
| **Admin audit** | Logins and failures, every change, denied requests, log searches, reveals. SHA-256 hash chain, tamper check in the UI. Failed/blocked logins are rate-limited in the audit (5 rows per address per 10 min, 100 per minute overall; the rest is counted and summarised in one `auth.failures_suppressed` row) so unauthenticated callers cannot grow it | **none** (SQLite) | no | **never** (archive policy is B-006) |
| Database | | none | no | never |

**Keyed audit chain and anchors (B-040).** A plain hash chain proves nothing in the middle was changed, but not that the *end* is still where it was, and anyone who can write the database can recompute SHA-256. So: (1) from the first entry of a new database, or from the entry after the upgrade of an existing one (the upgrade is itself an audit entry, `audit.chain_keyed`), every hash is an **HMAC-SHA256 with a key derived from the master key**: someone who only has the database, or a copy of it, can no longer produce a chain that verifies (older entries keep their plain hash, nothing is rewritten; the master key must therefore be backed up, as it already has to be). (2) The newest entry number and hash are **anchored** where the database cannot reach: **locally** in an append-only file (`ALIASBOX_AUDIT_ANCHOR_FILE`, default `DATA/audit-anchors.jsonl`; put it on another disk if you can), one line per hour in which something was logged, each line carrying the hash of the line before it; and **off the server**, once a day (`ALIASBOX_AUDIT_ANCHOR_SEND_HOURS`, default 24, 0 = never) as a message to the alert recipients that chose the kind **Daily audit-log anchor** (an e-mail address or webhook: add one on the Alerts page; the Audit page warns while nobody has). *Verify integrity* then also compares every local anchor with the database and finds entries changed or removed after they were anchored (also a chain recomputed *with* the key) and a log that was cut off at the end; a daily self-check does the same, turns the health component *audit_anchor* critical and raises the alert *Audit log integrity problem* on a mismatch. A copy you kept from a message can be checked on the Audit page (**Check an anchor copy**), with `GET /audit/anchor-check?id=&hash=`, or on the server with `aliasbox verify-audit-anchor <entry number> <hash>`; a superadmin can test the channel with **Send anchor copy now** (`POST /audit/anchor/send`); `aliasbox anchor-audit` writes an anchor and prints the entry number and hash. Entry numbers only ever grow, also after archiving. Hardening of the pieces themselves: the **boundary** where the keyed part begins is stored with its own HMAC (a boundary that was moved, or deleted while keyed entries exist, is detected at start-up and again by every verification, recovered from the chain itself and reported, and the anchors also record it, so a full downgrade to plain hashes shows as a changed boundary); every anchor line carries a **sequence number**, and the database holds an HMAC-protected record of how many anchors were written and the hash of the newest one (initialised at the first start, with a marker saying it exists, and also remembered by the running process), so a **deleted, emptied, cut or replaced anchor file is a failure**, not "no anchors yet", and so is a record that was removed or rolled back; every anchor written is also an **entry of the keyed chain** (`audit.anchor`, carrying its number and line hash; an entry that is only an anchor does not cause another anchor), so a record or file that is reset, rolled back or replayed, also across a restart, is contradicted by the chain, which nobody without the key can rewrite; a boundary left by an earlier version without its tag is **never adopted automatically**: it is flagged until the operator runs `aliasbox adopt-audit-boundary`, which adopts it only when the chain proves it (the entry at the boundary keyed, the one before it plain, not beyond the last entry) and never once the anchor record or its marker exists; archived entries take their number from the file name and a strict +1 sequence (never from the row itself, since the number decides whether a row must carry a keyed or a plain hash) and archiving stops at a gap. What this does and does not give: someone with only the database cannot forge the chain; someone with full control of the server (database, master key, anchor file) can forge both the chain and the local file, and only the off-server copies expose that, so keep them. An off-server copy is only as good as the person keeping it: nothing here checks that the message arrived.

**Audit log retention (B-006).** By default the admin audit log is kept forever (`ALIASBOX_AUDIT_RETAIN_DAYS=0`). Set it to a number of days and entries older than that are **archived**, once a day (first run 5 minutes after start; `aliasbox archive-audit` runs it now): written in order, with their hashes, to compressed files `audit-<first id>-<last id>.jsonl.gz` in `ALIASBOX_AUDIT_ARCHIVE_DIR` (default `DATA/audit-archive`, put it on another disk or back it up), read back and checked, and only then deleted from the database. The chain stays verifiable: the hash of the last archived row is kept as the *anchor* in the database, the remaining rows must continue from it, and the archive files must lead from the very first row to exactly that anchor, so **Verify integrity** checks both parts ("N rows in the database, M archived rows verified"). Archiving refuses to touch a chain that does not verify, never deletes without a verified archive file, and survives being interrupted. The value must be at least `ALIASBOX_RETAIN_DAYS` + 7 (the hourly seals of the mail logs live in the audit log and must outlive the logs). **Legal hold**: while it is on, nothing is archived or deleted. A superadmin sets and lifts it on the Audit page (a reason is required and kept in the audit log), or the server environment sets `ALIASBOX_AUDIT_LEGAL_HOLD=true` (which the page cannot lift). Honest limit: the archive anchor sits in the same database as the chain, but the chain is keyed and the newest hash is anchored outside the database (next paragraph), so a forged anchor is exposed by those copies. Mail logs are not affected: they follow `ALIASBOX_RETAIN_DAYS`.

`ALIASBOX_RETAIN_DAYS` (default **90**) is also the furthest back a search may go. `ALIASBOX_COMPRESS_AFTER_DAYS` (default **3**):
recent days stay plain text because ripgrep reads plain files about 10x faster than gzip. There is no size-based limit: at the full
300,000 mails/hour the mail log is about 6 GB per day.


### What happens when something crashes (tested)

`tools/pftest/crash.py` runs mail at 100/s while AliasBox is stopped and started every few seconds (also with `kill -9`), every Postfix process is killed with `-9`, the relay is killed, all three are killed at once, and the log files stop being writable. Every mail is accounted for by Message-ID. Results: **nothing a sending system got a "250 accepted" for was lost** in any scenario (at most one duplicate after a Postfix kill); while AliasBox is down Postfix tells the sender "try again later" (451), never "unknown address"; a dead relay only delays mail (queue emptied by itself 86 s after the relay came back); the admin audit chain and the data were intact every time. If the **log disk is full or read-only**, mail keeps flowing, but activity events are lost: Health shows *logs* as critical (`aliasbox_log_write_errors_total` in `/metrics`, a line in AliasBox's own log at most every 30 s) and the log reopens by itself when writing works again. Alert on that metric and on disk space.


## 8. Monitoring

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /healthz` | none | `{"ok":true}` (200) or `{"ok":false}` (503); database, socketmap and policy must work. Nothing else is revealed. |
| `GET /api/v1/health` | `health:read` | Every component with ok/warn/crit: API, database, socketmap (a real lookup), policy, Postfix SMTP port, Postfix queue (oldest message age), relay failure rate, disk free (data, log), logs, process. Shown in the UI **Health** page. |
| `GET /metrics` | `metrics:read` (API key role `monitor`) | Prometheus text: mail events, lookup/policy latency histograms, errors, queue depth and age, relay failure ratio, DB size, disk free, goroutines, memory, open files, HTTP status classes, dropped log lines. No addresses, refs or paths. |

Thresholds: queue oldest message warn 30 min / crit 4 h; relay failures warn 10% / crit 50% (last hour); disk free warn < 15% or 5 GB /
crit < 5% or 1 GB. Host CPU, memory, network and disk IOPS are not collected: run node_exporter or similar. Alert delivery (e-mail and webhook) is described under **Alerts** in section 4; Prometheus alert rules on `/metrics` keep working in parallel.

## 9. Configuration (`ALIASBOX_*`)

| Variable | Default | Meaning |
|---|---|---|
| `DOMAINS` | required | Masking domain(s), comma separated. Their MX must point at this host. |
| `HOSTNAME` | `aliasbox.local` | Public host name (Postfix `myhostname`, banner). |
| `DATA` | `/var/lib/aliasbox` | Database and master key. |
| `HTTP_ADDR` | `0.0.0.0:8080` | UI and API listener. |
| `HTTP_CERT`, `HTTP_KEY` | empty | Serve HTTPS from AliasBox itself. |
| `HTTP_TLS_MIN` | `1.3` | Oldest TLS version of the built-in HTTPS (`1.2` for old API clients; 1.0 and 1.1 are never accepted). |
| `HTTP_TLS_PQ` | `prefer` | Post-quantum key exchange of the built-in HTTPS: `prefer` (ML-KEM hybrid first, classical as fallback), `off`, or `require` (hybrid only, TLS 1.3 only: clients without ML-KEM cannot connect). See *Post-quantum key exchange*. |
| `BEHIND_PROXY` | `false` | Declares that a web proxy in front terminates HTTPS and talks plain HTTP to AliasBox (enables HSTS, keeps cookies `Secure`). |
| `ALLOW_PLAIN_HTTP` | `false` | Labs only: allow plain HTTP on a non-loopback address. Cookies are then not `Secure` (a browser would reject them over HTTP) and the Health page warns. |
| `COOKIE_SECURE` | `true` (`false` with `ALLOW_PLAIN_HTTP`) | `Secure` flag on the session cookie; an explicit value always wins. |
| `TRUST_PROXY` | `false` | Read the client address from `X-Forwarded-For` (the last entry) — only on connections that come from `TRUSTED_PROXIES`, and only with `BEHIND_PROXY=true`; otherwise AliasBox refuses to start. A caller who reaches port 8080 directly cannot forge an address (login throttle, trusted-login exemption, audit IPs). |
| `TRUSTED_PROXIES` | `127.0.0.1,::1` | IPs or CIDR ranges of your reverse proxy. `0.0.0.0/0` and `::/0` are refused. |
| `SMTP_AUTH` | `false` | `true` lets sources log in over SMTP (see section 4); needs inbound TLS and the auth-only Dovecot. Off: nothing extra runs. |
| `SMTP_AUTH_FILE` | `/var/lib/aliasbox-auth/smtp-users` | Password list AliasBox writes for Dovecot (hashes only). |
| `SMTP_AUTH_GROUP` | `dovecot` | Group given to that file so the Dovecot auth process can read it (best effort; AliasBox's user must be a member). |
| `SMTP_AUTH_SOCKET` | `private/aliasbox-auth` | Dovecot's auth socket as Postfix sees it (relative to the Postfix queue directory); the health check probes it (`POSTFIX_QUEUE_DIR`, default `/var/spool/postfix`). |
| `SMTP_AUTH_CACHE_TTL` | `60` | Seconds Dovecot remembers a correct login (the memory is flushed when the list changes). |
| `SMTP_AUTH_RATE` | `0` | Optional Postfix limit of login attempts per minute and client address (0 = none). |
| `SMTP_AUTH_ALLOW_PLAIN` | `false` | Labs only: offer AUTH without TLS. |
| `LOG_INDEX` | `true` | Keep the token index of closed log files that lets searches skip files (see Log search index in section 4). |
| `LOG_INDEX_MBPS` | `30` | Read speed limit while building the index (MB/s, 0 = none). |
| `AUDIT_RETAIN_DAYS` | `0` | Archive admin-audit entries older than this many days (0 = keep forever; otherwise at least `RETAIN_DAYS` + 7). |
| `AUDIT_ARCHIVE_DIR` | `DATA/audit-archive` | Where the audit archives go. |
| `AUDIT_ANCHOR_FILE` | `DATA/audit-anchors.jsonl` | Append-only file of audit anchors (entry number + hash), one line per hour with new entries. |
| `AUDIT_ANCHOR_SEND_HOURS` | `24` | Send the newest anchor off the server to the alert recipients that chose "Daily audit-log anchor" every N hours (0 = never). |
| `AUDIT_LEGAL_HOLD` | `false` | `true`: nothing is archived or deleted (the Audit page can set a hold too). |
| `LOG_VERIFY_DAYS` | `2` | The daily self-check re-verifies log seals made in the last N days (0 = off). |
| `2FA_REQUIRED_ROLES` | `superadmin,admin` | Roles that must use two-factor sign-in (comma separated: `superadmin`, `admin`, `auditor`) or `none`. Others may still enable it themselves. |
| `ALERT_ALLOW_PRIVATE_WEBHOOKS` | `false` | Alert webhooks must be `https://` and point at public addresses. Set this to allow plain `http://` and private/local addresses (a lab, an internal chat server). |
| `ALLOW_REMOTE_HOOKS` | `false` | `MAP_ADDR` and `POLICY_ADDR` (Postfix's alias lookup and sender policy) have no authentication and the lookup returns real destination addresses, so they must be on loopback. Set this only if Postfix runs on another host and the path is firewalled. |
| `MAP_ADDR`, `POLICY_ADDR` | `127.0.0.1:9001`, `127.0.0.1:9002` | Postfix hook listeners. |
| `SMTP_CHECK` | `127.0.0.1:25` | Where the health check probes Postfix. |
| `SMTP_INTERFACES` | `all` | Postfix `inet_interfaces` for port 25. |
| `SMTPS_PORT` | empty (off) | Extra listener with implicit TLS: `465` or `host:port`. Needs `SMTP_TLS_CERT`/`_KEY`, is independent of `SMTP_TLS` (which controls port 25 only), always strict, and follows `SMTP_TLS_PQ`. Health shows it as *Postfix SMTP port (SSL on connect)*. |
| `SMTP_TLS_CERT`, `SMTP_TLS_KEY` (AliasBox also reads them to show the expiry and to replace them from the Certificates page), `SMTP_TLS`, `SMTP_TLS_MIN` | none, `may` once a certificate is set, `TLSv1.2` | TLS for mail coming **in** from sending systems. `may` = STARTTLS offered, clear text still accepted; `encrypt` = a client that does not use STARTTLS is refused with 530; `none` = off. `SMTP_TLS_MIN` is the oldest protocol accepted (lower it only for old sending systems). `SMTP_TLS_PQ` (`auto` by default, `off`, `prefer`, `require`) is the post-quantum policy, see *Post-quantum key exchange*. For TLS from the first byte use `SMTPS_PORT`. `deploy/make-selfsigned-cert.sh <host>` makes a lab certificate. |
| `RELAY_HOST`, `RELAY_USER`, `RELAY_PASS`, `RELAY_TLS`, `RELAY_TLS_WRAPPER`, `RELAY_CA_FILE` | `RELAY_TLS=verify` | Upstream relay as `host:port` (see *Relay compatibility* below). `RELAY_USER`/`RELAY_PASS` may be empty for a relay that allow-lists by IP. `verify` = encrypted and the relay certificate is checked against `RELAY_CA_FILE` (default: the system CA bundle); `encrypt` = encrypted but not verified; `none` = lab only. `RELAY_TLS_WRAPPER` = `yes` for implicit TLS (automatic on port 465), `no` for STARTTLS. |
| `ENVELOPE_FROM` | | Envelope sender towards the relay (its domain must be verified there); failure notices are addressed to it (see `BOUNCE_DELIVERY`). |
| `BOUNCE_DELIVERY` | `discard` | Where Postfix's failure notices for permanently refused recipients go: `discard` = dropped locally (no relay traffic, no loop risk, nothing stored; the failure stays visible on the **Bounces** page, in log search and in the dashboard counters), `mailbox` = delivered through the relay to `ENVELOPE_FROM`, which must then be a mailbox you read. |
| `RELAY_CONCURRENCY`, `RELAY_RATE_DELAY`, `QUEUE_LIFETIME`, `MAX_MSG_BYTES` | 20, none, `1d`, 25 MB | Throughput and queue limits (Postfix). All relay connections are opened at once, so a burst drains at full speed. |
| `RETRY_MIN`, `RETRY_MAX` | `60s`, `600s` | Retry timing after a temporary relay refusal (4xx: renewing quota, rate limit). Postfix's own defaults are 300 s and 4000 s. Measured with the simulated relay: the queue emptied by itself 70 s after the quota renewed (with the defaults it had not after 420 s). |
| `QUEUE_MINFREE` | max(512 MB, 4 × message size) | Free disk below which Postfix stops accepting mail with a temporary error, so sending systems retry later and the disk never fills up. |
| `SMTP_CLIENT_CONNS`, `SMTP_PROCESS_LIMIT` | 50, 200 | Inbound connections per sending system address and in total, sized for bursts (events, news). AliasBox is not in the delivery path: if it is slow or down, Postfix defers mail and sending systems retry. |
| `LOG_DIR`, `MAIL_LOG` | `/var/log/aliasbox`, `/var/log/postfix/mail.log` | Log locations. |
| `RETAIN_DAYS`, `COMPRESS_AFTER_DAYS`, `SEARCH_TIMEOUT`, `SEARCH_BIN` | 90, 3, 45 s, `rg` | Retention, compression, search limits. |
| `POSTFIX_SUDO`, `POSTFIX_CONFIG_DIR` | `false`, empty | Run Postfix tools through `sudo -n` and the helper (true in production); `-c` is for private test instances and is never sent through sudo. |
| `MASTER_KEY` | `DATA/master.key` | Base64 of 32 bytes. |

Annotated example: `deploy/aliasbox.env.example`.

## 10. API in one table

All under `/api/v1`, `Authorization: Bearer abk_...` or the UI session cookie (state-changing requests with a cookie need header `X-AliasBox: 1`).

| Area | Endpoints |
|---|---|
| Session | `POST /auth/login` (answers `mfa_required` + `mfa_token` when the user has two-factor), `POST /auth/login/2fa`, `GET /me/2fa`, `POST /me/2fa/setup|enable|disable|recovery-codes`, `POST /users/{id}/2fa/reset` (superadmin), `POST /auth/logout`, `GET /session`, `GET /me`, `POST /me/password` |
| Clients | `GET/POST /clients`, `POST /clients/bulk`, `GET/PATCH/DELETE /clients/{id}`, `GET/POST /clients/{id}/aliases`, `PATCH/DELETE /aliases/{id}` |
| Logs | `GET /logs/verify?days=N` (seal check, `audit:verify`), `GET /logs/search`, `GET /activity`, `GET /audit`, `GET /audit/verify`, `GET /audit/status`, `GET /audit/anchor-check`, `PUT /audit/hold` and `POST /audit/anchor/send` (superadmin) |
| Queue | `GET /queue`, `POST /queue/{id}/retry`, `POST /queue/{id}/cancel` |
| Admin | `/users`, `/sources` (also `POST/DELETE /sources/{id}/login`: create or replace / remove a source's SMTP login), `/apikeys`, `/trusted-logins`, `/certificates` (superadmin) |
| Alerts | `GET/PUT /alerts/settings`, `GET/POST /alerts/recipients`, `PATCH/DELETE /alerts/recipients/{id}`, `POST /alerts/recipients/{id}/test`, `GET /alerts/history` (admin; auditor read-only) |
| Status | `GET /stats`, `GET /health`; outside `/api/v1`: `GET /healthz`, `GET /metrics` |

### Web UI and API over HTTPS

The UI and API carry passwords, API keys and session cookies, so AliasBox refuses to listen on a network address as plain HTTP unless you say how it is protected. Three ways:

1. **A web proxy in front (common).** nginx, Caddy, Traefik or a cloud load balancer terminates HTTPS and talks plain HTTP to AliasBox on the same machine or a private network. Set `ALIASBOX_BEHIND_PROXY=true` and bind `ALIASBOX_HTTP_ADDR` to `127.0.0.1:8080` (or a private address that only the proxy can reach). Plain HTTP between proxy and AliasBox is fine on one machine or a private network. Example nginx server block:

```
server {
    listen 443 ssl;
    server_name aliasbox.example.com;
    ssl_certificate     /etc/letsencrypt/live/aliasbox.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/aliasbox.example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, never append: AliasBox trusts the last entry (only with ALIASBOX_TRUST_PROXY=true)
        client_max_body_size 2m;
    }
}
```
   Caddy: `aliasbox.example.com { reverse_proxy 127.0.0.1:8080 }`. If you want AliasBox to see real client addresses (login throttle, audit), also set `ALIASBOX_TRUST_PROXY=true`, and make sure nothing but the proxy can reach port 8080.
2. **HTTPS from AliasBox itself.** Set `ALIASBOX_HTTP_CERT` and `ALIASBOX_HTTP_KEY` (PEM files; `deploy/make-selfsigned-cert.sh` makes a lab certificate). TLS 1.3 only unless `ALIASBOX_HTTP_TLS_MIN=1.2`. Restart AliasBox after the certificate is renewed.
3. **This machine only.** `ALIASBOX_HTTP_ADDR=127.0.0.1:8080` and reach it through an SSH tunnel.

For labs there is an explicit opt-out, `ALIASBOX_ALLOW_PLAIN_HTTP=true`; the Health page then shows a warning (component *Web UI / API encryption*).

### Replacing certificates

| Certificate | How | Interruption |
|---|---|---|
| **Web UI / API served by AliasBox** (`ALIASBOX_HTTP_CERT` / `_KEY`) | Replace the two files in place. The next connections get the new certificate within about 5 seconds, or immediately after `systemctl reload aliasbox` (SIGHUP). **No restart.** A replacement that cannot be loaded (half-written renewal, key that does not match, garbage) never replaces the working certificate: the old one keeps being served and Health shows a warning. | None. |
| **Inbound SMTP, ports 25 and 465** (`ALIASBOX_SMTP_TLS_CERT` / `_KEY`) | Replace the files, then `systemctl reload postfix` (graceful: sessions in progress finish, the queue is untouched). | None. |
| **Behind a web proxy** | Renew on the proxy (for example certbot and `nginx -s reload`). | None for AliasBox. |

With Let's Encrypt, a certbot deploy hook that runs `systemctl reload aliasbox postfix` covers both. **Expiry**: Health shows the web and the inbound SMTP certificate (warning 21 days before, critical 7 days before or after expiry), and `/metrics` has `aliasbox_certificate_expiry_seconds{cert="web"|"smtp"}` for alerting. The AliasBox service user needs read access to the SMTP certificate file (the public part) for that check; the private key can stay readable by root only.

### Certificates page (replace a certificate from the UI)

*Certificates* (superadmin only, audited) replaces the web UI/API certificate and the inbound SMTP certificate (ports 25 and 465) without touching the server:

1. **Upload**: the certificate (PEM, or a DER `.cer`/`.crt`), optionally the chain/intermediates, and the private key (PEM, plain or encrypted with a passphrase); or a **PKCS#12** bundle (`.pfx`/`.p12`) with its password; or paste the PEM. Unordered chains are fixed, the root is dropped, the leaf is found by its key.
2. **Check**: AliasBox refuses a key that does not match, an expired or not-yet-valid certificate, RSA below 2048 bits, SHA-1/MD5 signatures and certificates not meant for TLS servers. It warns (and asks you to acknowledge) about a chain that is not publicly trusted, names that do not cover your mail host or the host you are browsing, self-signed certificates and certificates that expire within 7 days. It shows subject, names, issuer, validity, key, fingerprint and chain.
3. **Choose where**: web, inbound SMTP or both. For each, the page says exactly what will happen: **web** = hot reload, no restart, no downtime; **SMTP** = Postfix graceful reload (sessions in progress finish, the queue is untouched; the page shows how many messages are queued).
4. **Install**: the current certificate is backed up first (the 5 latest are kept, newest first), the new files are written atomically (key mode 0600), the service is reloaded and AliasBox verifies what is served (for SMTP it checks the SSL-on-connect port when `ALIASBOX_SMTPS_PORT` is set). If the reload fails the previous certificate is restored automatically. **Roll back** to any kept certificate from the list; the replaced one becomes a backup itself.

Alternatively create a **signing request (CSR)** on the page: the private key is generated and stays on the server (`DATA/certs/pending`, mode 0600, forgotten after 30 days), you send the request to your CA, then install the signed certificate with the option *Signed certificate for a pending request*; no key is ever uploaded.

Requirements and safeguards:
* A target appears as manageable only when its files are configured (`ALIASBOX_HTTP_CERT`/`_KEY`, `ALIASBOX_SMTP_TLS_CERT`/`_KEY`) and the AliasBox service user can write their directories. `deploy/install.sh` creates `/etc/aliasbox/tls` for that (owned by `aliasbox`, and listed in the unit's `ReadWritePaths`); certificates kept elsewhere (for example under `/etc/letsencrypt`) are renewed by their own tooling and are shown as not writable. The page cannot switch TLS on for the first time: that is a one-time setting in the environment file.
* **Private keys are accepted only over HTTPS**, behind a declared TLS proxy (`ALIASBOX_BEHIND_PROXY`) or on a loopback-only listener (for example through an SSH tunnel; if you put a proxy in front of a loopback listener, that proxy must itself speak HTTPS to browsers). They are held in memory for at most 10 minutes between *Check* and *Install*, never logged, audited or returned. The audit log records who installed what (subject, issuer, validity, fingerprint, backup id), never any key or passphrase.
* The stored key is unencrypted, because Postfix and the web listener must start without a passphrase. Backups (`DATA/certs/backups`, mode 0600) hold the old keys until they are pushed out by newer ones: delete them from disk if a key was compromised.
* Encrypted private keys and PKCS#12 files are opened with the `openssl` command on the server (passphrase passed on stdin, never on the command line); without it only unencrypted PEM keys work.
* Reloading Postfix as the unprivileged service uses the `reload-postfix` verb of the sudo helper.

### Inbound mail: flexible or strict TLS

STARTTLS (port 25) and "SSL on connect" (port 465) are two ways of starting the same TLS (same versions, ciphers and post-quantum policy). STARTTLS starts in clear text and upgrades; implicit TLS is encrypted from the first byte. Choose per deployment:

| Goal | Settings |
|---|---|
| **Flexible**: TLS when the sending system supports it, clear text otherwise | certificate set, `ALIASBOX_SMTP_TLS=may` (the default once a certificate is set) |
| **Strict STARTTLS**: nothing is accepted in clear text on port 25 | `ALIASBOX_SMTP_TLS=encrypt` (a client that does not use STARTTLS gets `530` before it can send anything; a path attacker cannot downgrade it) |
| **SSL on connect** for sending systems that offer only that | add `ALIASBOX_SMTPS_PORT=465` (open port 465 in the firewall) |
| **TLS only, nothing in clear text at all** | `ALIASBOX_SMTP_TLS=encrypt` and `ALIASBOX_SMTPS_PORT=465`; close port 25 in the firewall if no sending system uses STARTTLS |
| **Post-quantum** on both ports | `ALIASBOX_SMTP_TLS_PQ` (see below); `require` also needs `ALIASBOX_SMTP_TLS=encrypt` |

AliasBox does not switch port 25 off itself: use `encrypt`, or close it at the firewall.

### Post-quantum key exchange (ML-KEM)

A hybrid key exchange (X25519 + ML-KEM-768, TLS group `X25519MLKEM768`) protects recorded traffic against being decrypted later by a quantum computer. It covers the **key exchange only**: server certificates stay RSA/ECDSA, and it is used only when the other side supports it too.

| Interface | Setting | Default | What it does |
|---|---|---|---|
| Web UI and API (built-in HTTPS) | `ALIASBOX_HTTP_TLS_PQ` | `prefer` | `prefer`: hybrid first, classical key exchange for clients without it. `off`: classical only. `require`: hybrid only (TLS 1.3 only); browsers and tools without ML-KEM are refused. Behind a proxy the proxy decides (nginx needs OpenSSL 3.5 and an `ssl_ecdh_curve` that includes `X25519MLKEM768`; Caddy supports it by default). |
| Inbound SMTP (STARTTLS on port 25 and the optional implicit-TLS port 465) | `ALIASBOX_SMTP_TLS_PQ` | `auto` | `auto`: `prefer` when inbound TLS is on and the host's OpenSSL is 3.5 or newer, otherwise off. `prefer`: hybrid first, classical for clients without it. `require`: hybrid only, TLS 1.3 only, and only together with `ALIASBOX_SMTP_TLS=encrypt` (with `may`, a client whose handshake fails could simply continue in clear text). `prefer` and `require` are refused on a host whose OpenSSL does not support ML-KEM. |

The SMTP policy is applied only to the inbound listeners (per-service override in `master.cf`), so the connection to your relay keeps working with relays that do not support ML-KEM. **`require` refuses most senders today**: SMTP clients with OpenSSL older than 3.5, Java, .NET/Windows and most mail libraries do not offer the hybrid. Use `prefer` unless you control every sender. Check what was negotiated: Postfix logs `key-exchange X25519MLKEM768` for inbound TLS sessions, and `openssl s_client -starttls smtp -connect host:25 -groups X25519MLKEM768:X25519` (OpenSSL 3.5+) shows `Negotiated TLS1.3 group`.

### Relay compatibility

AliasBox talks to any provider that accepts authenticated SMTP submission; nothing in it is specific to one. What every relay has to offer, and where providers differ:

| Topic | What to do |
|---|---|
| Connection | `ALIASBOX_RELAY_HOST=host:port`. STARTTLS on 587 or 2525 works out of the box; port 465 (implicit TLS) is detected automatically, or set `ALIASBOX_RELAY_TLS_WRAPPER=yes`. Check your provider's documentation for the host and port. |
| Login | SMTP AUTH PLAIN or LOGIN (`ALIASBOX_RELAY_USER` / `ALIASBOX_RELAY_PASS`); leave both empty for a relay that allow-lists by IP. Some providers use an API key or "SMTP key" as the password and the account name or a fixed word as the user name. |
| Certificate | Verified by default against the system CA bundle. Use `encrypt` only if a provider's certificate cannot be verified. |
| Verified senders | Most providers refuse unverified senders. Which address they check differs: the **From header** (then every From address your sending systems use must be verified), the **envelope sender** (`ALIASBOX_ENVELOPE_FROM`), or both. Verify the whole domain where the provider allows it, so a new sending system sender address needs no extra step. |
| Limits | Message size (AliasBox allows 25 MB by default, `ALIASBOX_MAX_MSG_BYTES`), sending rate and daily quotas differ per provider. Tune `ALIASBOX_RELAY_CONCURRENCY` and `ALIASBOX_RELAY_RATE_DELAY`; temporary refusals (4xx) are retried by Postfix, permanent ones (5xx) bounce to `ALIASBOX_ENVELOPE_FROM`. |
| Bounces | A permanent refusal by the relay is shown on the **Bounces** page per client (permission `logs:search`, real addresses masked without `clients:reveal`) and counted as *failed* on the dashboard; the failure notice itself is dropped locally by default (`ALIASBOX_BOUNCE_DELIVERY`). The sending system never receives a notice. Provider webhooks (delivered/opened/spam status) are not used. |
| Try it | Put the credentials in `secrets/relay.env` (gitignored; keys `RELAY_HOST`, `RELAY_PORT`, `RELAY_USER`, `RELAY_PASS`) and run `sudo python3 tools/pftest/relay.py` to send one message through your provider and see its answer. Use a sandbox or test account if your provider has one. |

### Capacity (measured, and how to tune)

`tools/pftest/load.py` drives the real stack (Postfix, AliasBox, a local relay sink) with `tools/loadgen`. Measured on a **4-core, 3.8 GB VM where the load generator, Postfix, AliasBox and the sink all share the host** (so a dedicated server does better), 1,000 clients, 1.5 KB mails, instant relay, no TLS:

| Test | Result |
|---|---|
| Target: 300,000/hour = 84 mails/s | clean: p50 7 ms, p99 15 ms, 32% CPU of the host |
| Highest clean fixed rate | about 500 mails/s (1.8 million/hour): p99 77 ms, nothing failed, lost or deferred |
| 5-minute soak at 450 mails/s | 135,001 mails: 0 failed, 0 lost, 0 deferred, p99 62 ms, p99.9 85 ms, one 1 s outlier; AliasBox memory 37 to 46 MB, no dropped log lines, queue peak 323, drained in under a second |
| One new connection for every mail (40 senders, flat out) | about 550 mails/s, 0 failures |
| Flat out (closed loop, 20 to 40 senders) | 510 to 560 mails/s; beyond about 500/s Postfix pushes back (its `in_flow_delay` makes senders wait about a second), so latency steps to about 1 s, but nothing fails or is lost |

AliasBox itself is not the bottleneck: it uses about 14% of the host (about half a core) at 450 mails/s, an alias lookup takes about 0.3 ms and a policy decision about 0.3 ms; the rest is Postfix and the host.

**The relay is usually the limit.** Postfix delivers to the relay over at most `ALIASBOX_RELAY_CONCURRENCY` connections (default 20). Mails per second = connections / seconds the relay takes per mail. With a relay that needs 0.4 s per mail, 20 connections give at most 50 mails/s (180,000/hour), below the 300,000/hour target: the queue grows during a burst (in the test, 1,000 queued after 10 s at 150 mails/s, and 22 s to drain). With 60 connections the same burst drained in 2 s. Rule of thumb: `connections >= target mails per second x relay seconds per mail`, and check what your relay allows (`ALIASBOX_RELAY_RATE_DELAY` limits the rate if it throttles you). The queue absorbs bursts: nothing is lost while it drains.

**One outgoing IP and the port limit.** A TCP connection is identified by source IP, source port, destination IP and destination port, so with a single outgoing IP the limit is about 28,000 usable source ports (`net.ipv4.ip_local_port_range`, default 32768–60999) *per relay address and port*, not 65,000 in total, and a closed connection holds its port for 60 s (TIME_WAIT). Postfix keeps relay connections open and reuses them (`smtp_connection_cache_on_demand`): measured at 450 mails/s there were 3–10 sockets in TIME_WAIT towards the relay and at most 40 connections open. Even if every mail used a new connection, 84 mails/s would hold about 5,000 ports. Inbound connections from sending systems are counted per sending system address and are not affected. If a relay ever closes after every mail, widen the range (`sysctl net.ipv4.ip_local_port_range="1024 65000"`) or use a second outgoing IP.

**Simulated relay** (`load.py sim`, latency calibrated to the real measurement; cannot reveal provider-side limits): relay rate ≈ connections ÷ 0.28 s, so 20 connections give 72 mails/s and 40 give 145/s. At the 300,000 mails/hour target (84/s) 20 connections fall behind (queue grows to about 1,500, drains right after, nothing lost) and **40 hold it** with the host at 38% CPU. Set `ALIASBOX_RELAY_CONCURRENCY` accordingly if your provider allows that many connections. A temporary refusal (4xx, e.g. a renewing quota) is not retried for about 5 minutes (B-045).

**Measured against a real relay** (an SMTP2GO sandbox account over verified TLS, cross-checked against the provider's own activity export): 200 mails at 5 per second were all accepted (the export shows exactly 200 over 40 s), each taking about 310 ms (p50) and 420 ms (p95) from Postfix opening the connection to the relay's answer. A burst of about 1,500 queued mails with Postfix's default **20 relay connections** was accepted by the relay at **65 to 85 mails/s, steady about 72/s (about 260,000 per hour)**, after a ramp of about 4 seconds (1, 27, 57, 65, 71 mails in the first five seconds, because Postfix starts with 5 connections to a destination and grows towards the limit). That is close to, but just under, the 300,000/hour (84 mails/s) target: more relay connections (30 to 40) would reach it if the provider allows them. The free plan's allowance then ran out about 20 seconds into the burst (the provider accepted 1,651 mails in total that day) and the rate collapsed, which ended the test; free relay plans have a small monthly quota, so `load.py real [mails]` sends at most the number you give it.

Not covered by these numbers: a sustained run through a real relay, TLS on inbound or to the relay (costs CPU), large attachments, many recipients per mail, millions of clients (1 million was measured separately for lookups: 0.25 ms), and runs of many hours.

## 11. Operations

**Build requirements**: Go 1.26 is the minimum (the dependency versions in use require it; see the comment in `go.mod`). A Go 1.21 or newer fetches that toolchain automatically (internet access on the first build); on a host without internet or without Go, build the binary elsewhere (`CGO_ENABLED=0 go build -trimpath -o aliasbox .`, a static file), put it next to `deploy/install.sh` and run `ALIASBOX_PREBUILT=1 ./deploy/install.sh`.

* **Install / upgrade**: `sudo ./deploy/install.sh` (re-running it is the upgrade; migrations run at start; snapshot if `sqlite3` exists).
* **First login**: user `admin`, one-time password printed once (`journalctl -u aliasbox | grep -A3 "FIRST RUN"`), change forced.
* **Lost admin password**: `aliasbox reset-password <user>` on the host (audited).
* **Lost authenticator and recovery codes**: `aliasbox reset-2fa <user>` on the host (audited), or *Reset* on the Users page by a superadmin.
* **Backup**: `DATA/aliasbox.db` (use `sqlite3 ... ".backup"`), **`master.key` separately**, `/etc/aliasbox/aliasbox.env`, and the log directories if you need history.
* **Restart behaviour**: while AliasBox is down Postfix answers `451` and keeps mail queued; nothing is lost or wrongly rejected.
* **Add a sending system**: add its IP/CIDR under *Sources*, then create clients (UI, API or bulk import).

## 12. Honest status

Built and tested (Go tests, a real-Postfix end-to-end run with a fake relay including 3,000 messages at about 1.8 M/hour, and a browser run of the UI).
**Not yet done**: delivery to real inboxes with a production relay account (B-043; the relay itself was tested with a sandbox account), run the install script / systemd units / sudo rule on a clean host (B-020),
hour-long throughput test (B-005), crash/restart tests (B-004). Known limits: sender authentication is by IP only, no 2FA, no provider-webhook
processing, a 60-day search at sustained full volume takes minutes without a token index (B-018), log files are not tamper-evident (B-023).
