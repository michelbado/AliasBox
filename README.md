# AliasBox

Mail masking gateway. **Full description (components, ports, features, roles, logs and retention, configuration): [docs/GUIDE.md](docs/GUIDE.md).** Your sending systems keep `123@clients.example.com`; AliasBox makes sure the mail reaches the client's real address(es) through an upstream SMTP relay of your choice (SMTP2GO, Brevo, Amazon SES, Mailgun, your own smarthost, ...).

```
sender   --SMTP--> [ Postfix ] --SMTP--> your relay --> real inboxes
                     |   ^  
   socketmap: alias -> destinations      policy: who may send, log decisions
                     v   |
                 [ AliasBox: Go service ]  --  REST API + web UI, users/roles, hash-chained admin audit,
                                                alias database (SQLite), log search (ripgrep)
```

**Postfix** does what it is good at: SMTP, queue, retries, TLS, delivery. **AliasBox** is a small local service Postfix asks two questions
(1. "where does this alias go?"  2. "may this IP send, and is this recipient known?") plus everything you operate it with.

## Behaviour

| Situation | What the sender sees | Where it is recorded |
|---|---|---|
| Sender IP not in any *source* | `550` at connect | AliasBox activity log `mail.rejected_unauthorized` + Postfix log |
| Recipient not on our domains | `554/550` (never an open relay) | Postfix log, activity log |
| Unknown alias | `550 5.1.1` | Postfix log, activity log `mail.rejected_unknown_alias` |
| Alias or client **disabled** | `250` (indistinguishable from success) | activity log `mail.ignored_disabled`; Postfix log `status=sent (discard.aliasbox.invalid)` with `orig_to=<alias>` |
| Client has no destination yet | `250`, dropped | `mail.ignored_no_target` |
| Active alias | `250` | `mail.received` (client IP, original sender, queue id), Postfix `to=<real>, orig_to=<alias>, status=sent (relay answer)` |

* One alias → many real destinations; Postfix delivers each separately (retries independently, one SMTP transaction to the relay).
* Only the **envelope** sender is rewritten (to `ALIASBOX_ENVELOPE_FROM`); headers (From/To/Reply-To) are untouched, so replies go wherever the sending system's Reply-To points. The real address exists only in the envelope.
* Disabling a client also deletes queued messages addressed *only* to them (`postsuper -d`); a message that is also addressed to other clients is left alone and counted (`left_shared`). Disabling or deleting a single alias also deletes queued messages that came in *only* through that masked address (the queue file remembers which address the sending system wrote); a message that also carries the client's other aliases or another client stays and is counted (`left_shared`), as does one whose queue file cannot be read (`left_unknown`).
* Destinations on our own masking domains are refused (mail loops).
* Sender authentication is by **source IP/CIDR** (UI: Sources). SMTP AUTH for senders is not supported (backlog).
* **TLS from the sending systems**: set `ALIASBOX_SMTP_TLS_CERT` and `ALIASBOX_SMTP_TLS_KEY` and port 25 offers STARTTLS (TLS 1.2+); `ALIASBOX_SMTP_TLS=encrypt` makes it mandatory (a client that does not use TLS gets `530`). Post-quantum key exchange (ML-KEM hybrid) is preferred automatically where OpenSSL 3.5+ allows it, for inbound SMTP and for the built-in HTTPS; `ALIASBOX_SMTP_TLS_PQ` / `ALIASBOX_HTTP_TLS_PQ` can switch it off or require it (see `docs/GUIDE.md`). Without a certificate port 25 is plain SMTP. `ALIASBOX_SMTPS_PORT=465` adds a second listener with TLS from the first byte ("SSL on connect") for sending systems that offer only that. `deploy/make-selfsigned-cert.sh` creates a lab certificate; a renewed web certificate is picked up without a restart, and Health warns before certificates expire. The *Certificates* page (superadmin) replaces the web or inbound SMTP certificate from an upload (certificate + key, PKCS#12, or a signed request), shows what will be reloaded, keeps backups and can roll back. See `docs/GUIDE.md` "Inbound mail: flexible or strict TLS".

## Built for millions of clients

* Lists are never enumerated: **search + keyset paging** (`after_id`), no OFFSET, no per-request COUNT. Search by masked address (exact or prefix), ref (prefix), name (prefix), or a **full real e-mail** (blind index; real addresses are encrypted so there is no substring search by design).
* Measured with **1,000,000 clients / 1,000,000 masked addresses / 1,000,000 destinations** (`TestSearchStaysFastWithMillionsOfRows`, ALIASBOX_SCALE=1000000): every list/search call 1–100 ms; a Postfix alias lookup ≈ 0.25 ms.
* `POST /clients/bulk` imports up to 5000 clients per call in one transaction (atomic, one audit entry).

## Log search (`Log search` page / `GET /api/v1/logs/search?q=&from=&to=`)

Type an address, IP, sender or queue id and a date range (default 7 days, up to `ALIASBOX_RETAIN_DAYS`, 60 is fine). AliasBox greps the Postfix log and its own activity log with **ripgrep** (fixed-string, case-insensitive, parallel, reads `.gz`), collects the queue ids of the hits and fetches the complete history of each message (also from neighbouring days, because a message can span midnight). Result per message: time, queue id, client IP, original sender, masked address → real address, status and the relay's answer, plus the raw lines. Searching is audited. Roles without address-reveal see real addresses masked in results and may only search for a complete address, an IP or a queue id (matched as whole tokens), so they cannot probe real addresses with partial text; the same applies to the queue filter.

Speed (4 cores, synthetic Postfix log of ~1 GB/day ≈ 1.3 M mails/day ≈ 54 k mails/hour; time to scan 8 days): **plain text 2.2 s, gzip 14 s**. gzip decompression is the bottleneck, so the newest `ALIASBOX_COMPRESS_AFTER_DAYS` (default 3) days stay plain. Rough planning for a 60-day search: `days × GB/day ÷ ~3 GB/s` plain, `÷ ~0.6 GB/s` gzip. At the full 300 k mails/hour sustained (~6 GB/day) a 60-day search of *everything* takes minutes; a result that hits the time limit says how far back it got (`searched_back_to`). A per-day token index that skips days an address never appeared in is on the backlog.

## Alerts

The **Alerts** page (admin; auditor read-only) switches alert kinds on or off and decides **who receives which kind**: users with an address, free e-mail addresses or webhook URLs, each with their own list of kinds. Alerts fire after two bad checks in a row (30 s apart), repeat as reminders (default 6 h) and announce recovery; state survives restarts; failed deliveries are retried for an hour; history is kept 30 days. E-mail goes out through this server's Postfix and relay, so it may not arrive when those are what is broken: add a webhook recipient for what you cannot miss. Webhooks need https and a public address (`ALIASBOX_ALERT_ALLOW_PRIVATE_WEBHOOKS=true` for labs). API: `/api/v1/alerts/*`.

## Keyed audit chain and anchors

Admin audit entries are chained with an HMAC (key derived from the master key), and the newest entry number and hash are anchored in an append-only local file every hour and sent off the server once a day to the alert recipients that chose "Daily audit-log anchor". Verify integrity finds entries that were changed or removed after being anchored and a log that was cut off; `aliasbox verify-audit-anchor <id> <hash>` checks a copy you kept. See the guide.

## Audit log retention and legal hold

The admin audit log is kept forever by default. `ALIASBOX_AUDIT_RETAIN_DAYS=N` archives older entries to compressed files (read back and checked before anything is deleted) while the hash chain stays verifiable through an anchor; a **legal hold** (superadmin, Audit page, or `ALIASBOX_AUDIT_LEGAL_HOLD=true`) stops all archiving and deleting. `aliasbox archive-audit` runs it now. See the guide.

## Log search index

For every closed log file AliasBox keeps a small Bloom-filter index (keyed hashes, about 1.2% of the log size, safe to delete) of the addresses, IPv4s and queue ids in it, so a search for a whole address/IP/queue id skips the files that cannot contain it; today's files are always scanned and a missing or damaged index only means a slower search with the same result. `ALIASBOX_LOG_INDEX=false` switches it off, `aliasbox reindex [force]` rebuilds it. Measured on 2.4 GB of logs: about 1 s down to a fraction of a second.

## Tamper evidence for the mail logs

Hourly seals (SHA-256 of each log file's content so far) are written into the hash-chained audit log for the activity, access and Postfix mail logs; **Verify mail logs** (Audit log page, `GET /api/v1/logs/verify`, `aliasbox verify-logs [days]`) reports files that were modified, truncated or deleted since. Seals follow the content, not the name, so rotation and compression are fine. A daily self-check feeds the health page and an alert. See the guide for the limits.

## SMTP login (optional)

`ALIASBOX_SMTP_AUTH=true`: a source can log in with a generated user name and password (Sources page, shown once, stored as a salted hash) instead of relying on its IP address, for sending systems whose address changes. A small auth-only Dovecot of our own checks the passwords for Postfix (cached; about 0.25 ms of CPU per mail measured; Dovecot 2.3 and 2.4 both tested); AUTH is offered only after STARTTLS; a login never allows relaying; limits, *never limited* and logging work as for IP sources; a removed, rotated or disabled login stops at once (a rotation also changes the user name). **Off by default, and then nothing extra runs.** See the guide for setup, cost and limits.

## Abuse limits per source

Optional per *Source*: recipients per minute / per hour. Default and recommended for trusted sending systems: mode **none** = never counted, never limited. `alert` only alerts; `enforce` answers over-limit recipients with a temporary `450` (nothing lost, the sender retries). Plus an alert for floods of connections from unauthorized addresses. Settings: Sources page or `limit_mode` / `limit_per_minute` / `limit_per_hour` on `POST/PATCH /sources`.

## Two-factor sign-in

TOTP codes (authenticator app) plus 10 single-use recovery codes for the web UI. **Mandatory for superadmin and admin** by default (`ALIASBOX_2FA_REQUIRED_ROLES`, `none` to switch the requirement off): until it is set up, such a user can only reach the setup screen. Codes work once, five wrong codes end the sign-in, failures block the user for 15 minutes, secrets are encrypted. API keys are unaffected. Lost device: recovery code, *Reset* by a superadmin on the Users page, or `aliasbox reset-2fa <user>` on the host.

## API key limits

Each API key has an optional **allowed-from list** (IPs/CIDRs; other addresses get 401 and an audit row), a **changes-per-hour limit** (default 10,000, 0 = none; bulk calls count one per client; over the limit: `429` with `Retry-After`, nothing changes) and an alert when one key changes destinations or deletes/renames clients and masked addresses in bulk (default more than 50 in 10 minutes). Managed on the API keys page or with `allowed_ips` / `write_per_hour` on `POST/PATCH /apikeys`. A leaked key used from another network is useless, and one used from your own network is slowed and reported.

## Observability

- **Access log**: every HTTP request → `LOG_DIR/access-YYYY-MM-DD.jsonl` (time, client IP, signed-in user or API key, method, path, status, duration, bytes). It never contains query strings, headers, cookies or bodies (search terms and addresses travel there). Responses with status 5xx are also written to the service log (journald). Retention and compression follow `ALIASBOX_RETAIN_DAYS` / `ALIASBOX_COMPRESS_AFTER_DAYS`, like the activity logs.

- **`GET /metrics`** (Prometheus text format) is **not public**: it needs an API key or session with permission `metrics:read`. Create an API key with role **`monitor`** (key-only role: it can read `/metrics` and the health check and nothing else, no client data) and give it to Prometheus as a bearer token (`authorization: { credentials: abk_… }`). It exposes counts, latencies and sizes only; never addresses, client refs or paths. Metrics: mail events by action, socketmap and policy latency histograms and error counts, queue depth by queue and age of the oldest message, relay failure ratio (last hour), DB size, disk free/total for the data and log directories, goroutines, memory, open file descriptors, HTTP responses by status class, dropped log lines, audit write failures, failed logins.
- **Health**: `GET /healthz` is public and answers only `{"ok":true}` (200) or `{"ok":false}` (503): the database, the socketmap and the policy listener must work, because without them Postfix cannot accept mail. It reveals nothing else, so it is safe for load balancers and uptime monitors. `GET /api/v1/health` (roles superadmin, admin, auditor and `monitor`) returns every component with `ok`/`warn`/`crit`: API, database (read and write), socketmap (a real lookup), policy, Postfix SMTP port (`ALIASBOX_SMTP_CHECK`, default `127.0.0.1:25`), Postfix queue (warn after 30 min, crit after 4 h for the oldest message), relay failure rate (warn 10%, crit 50% of last hour), disk free for data and log (warn below 15% / 5 GB, crit below 5% / 1 GB), logs (dropped lines, mail log present) and the process. Results are cached for 5 s. The probe of the SMTP port is a bare TCP connect from loopback; it is refused by the sender policy like any non-allowed client and is not written to the activity log.
  The queue figures come from `postqueue -j`, cached for 20 s, so scraping more often does not walk the queue more often.

## Security / privacy

* Real destination addresses are AES-256-GCM encrypted in the database (key derived from `DATA/master.key` or `ALIASBOX_MASTER_KEY` — **back it up separately**). Postfix itself necessarily logs and queues real addresses in clear text; protect the disks (full-disk encryption) and the log directory (mode 0640/2770, group `aliasbox`).
* Auditors (and API keys with role `integration`) see masked addresses everywhere, including log search. Every reveal of a client's real addresses by an admin is audited.
* **Administrative audit log** (SQLite, append-only hash chain; failed/blocked logins are capped per address and overall, with one summary row for what was suppressed, so an attacker cannot grow it; `GET /api/v1/audit/verify` pinpoints tampering): logins, failed logins, every change, denied requests, searches, reveals. Mail traffic is *not* in SQLite — it is in the searchable log files.
* Not an open relay: only configured source IPs, only for configured domains; nothing else is relayed.
* UI/API: bcrypt passwords, forced change at first login, login throttling (a user name is blocked only for the address that failed, an address that tries many names is blocked, and a name guessed from many addresses is only slowed, never locked, so nobody can lock a user out by failing logins; a superadmin-managed list of trusted addresses is never throttled), sessions in `HttpOnly; SameSite=Strict` cookies (the web UI/API must be HTTPS, behind a declared TLS proxy, or loopback-only: see `docs/GUIDE.md` "Web UI and API over HTTPS"), CSRF header, strict CSP, last-superadmin protection, API keys stored hashed and shown once.
* Roles: `superadmin` (everything) · `admin` (clients, queue, activity, log search, reveal) · `auditor` (read-only, masked, audit log) · `integration` (API-key role: manage clients, no reveal) · `monitor` (API-key role: `/metrics` and health only).

## Install / upgrade (Debian/Ubuntu)

Building needs **Go 1.26** (the minimum, because the dependencies require it): a Go 1.21 or newer on the host downloads that toolchain by itself (internet access needed once), or build the binary on another machine (`CGO_ENABLED=0 go build -trimpath -o aliasbox .`), copy it next to `deploy/install.sh` and run the script with `ALIASBOX_PREBUILT=1` (no Go needed on the server).

```
sudo ./deploy/install.sh               # first run creates /etc/aliasbox/aliasbox.env and stops
sudoedit /etc/aliasbox/aliasbox.env    # domain(s), host name, relay credentials
sudo ./deploy/install.sh               # builds, installs Postfix + ripgrep, configures Postfix, starts everything
journalctl -u aliasbox | grep -A3 "FIRST RUN"      # one-time admin password
```
Re-running the script is the upgrade (database migrations are automatic; a snapshot is taken if `sqlite3` is installed). Lost admin password: `sudo -u aliasbox env $(xargs < /etc/aliasbox/aliasbox.env) aliasbox reset-password admin`.

DNS: MX of each masking domain → this host, port 25 reachable by your sending systems. At the relay: verify the sender domain(s) the way your provider requires. Most providers accept mail only from senders they have verified, and they differ in what they check: some the **From header** (AliasBox leaves headers untouched, so every From address your sending systems use must be verified), some the **envelope sender** (`ALIASBOX_ENVELOPE_FROM`), some both. Unverified senders are refused (for example `550 From header sender domain not verified`), which bounces the mail. See "Relay compatibility" in `docs/GUIDE.md`. The link to the relay is encrypted and the relay certificate is verified by default (`ALIASBOX_RELAY_TLS=verify`). Add each sending system's IP under Sources.

## API (JSON, `/api/v1`, `Authorization: Bearer abk_…` or UI session cookie)

```
POST   /clients            {"ref":"123","name":"..","emails":["a@gmail.com","b@hotmail.com"],"aliases":["123"]}   aliases default to ref
POST   /clients/bulk       {"items":[{...},{...}],"skip_existing":true}                 ≤ 5000 per call, atomic
GET    /clients?q=&status=active|disabled&limit=&after_id=      search + keyset paging (has_more, next_after_id)
GET    /clients/{id}       PATCH {"emails":[..],"name":"..","disabled":true}     DELETE (erases real addresses)
GET    /clients/{id}/aliases?after_id=      POST /clients/{id}/aliases {"address":"alt"}
PATCH  /aliases/{id} {"address":"..","disabled":true}      DELETE /aliases/{id}
GET    /logs/search?q=&from=YYYY-MM-DD&to=YYYY-MM-DD      GET /activity?ip=&alias=&action=&q=      GET /stats
GET    /queue?queue=&q=&limit=      POST /queue/{id}/retry|cancel          (Postfix queue)
GET    /audit?...          GET /audit/verify
users, sources (allowed sender IPs), apikeys: GET/POST/PATCH/DELETE (superadmin; PATCH /users/{id} also takes "email" for alert mail)
POST /auth/login -> {mfa_required,mfa_token} when two-factor is on; POST /auth/login/2fa {mfa_token,code}
GET /me/2fa      POST /me/2fa/setup|enable|disable|recovery-codes      POST /users/{id}/2fa/reset (superadmin)
GET/PUT /alerts/settings      GET/POST /alerts/recipients {"type":"email|webhook|user","label":..,"target":..,"kinds":[..]}
PATCH/DELETE /alerts/recipients/{id}      POST /alerts/recipients/{id}/test      GET /alerts/history
```

## Tests

```
go test ./...                     # unit + API + log search + 200k-row scale test (ALIASBOX_SCALE=1000000 for the full size)
sudo python3 tools/pftest/e2e.py  # real Postfix (private instance) + AliasBox + fake relay: fan-out, rejects, disabled, log search, queue cancel, 3000-message load
sudo python3 tools/pftest/ui.py   # Chromium (Playwright) walks the admin UI, checks masking, CSP and console errors
sudo python3 tools/pftest/load.py # throughput on this host: how many mails/s run with no failed, lost, deferred or hiccuping mail (see docs/GUIDE.md "Capacity")
```
The harness runs a private Postfix instance under `/var/tmp` on non-standard ports; it does not touch `/etc/postfix` or port 25.

## Honest limits

* Tested against one provider's sandbox account (accepts, never delivers); not yet tested delivering to real inboxes with a production account, nor with other providers, nor the install script / systemd unit / sudo rule on a clean host.
* Log search over 60 days at the full 300 k/hour has only been estimated, not measured at that volume: closed log files have a search index (measured on 2.4 GB of logs), the live files are always scanned.
* Senders are recognised by IP address, or by an optional SMTP login (needs a small auth-only Dovecot; Dovecot 2.3 and 2.4 tested, the installer part not yet). No TLS client certificates yet, no provider webhook processing (delivered/opened/spam status), no outbound DKIM (the relay signs).
* The admin audit chain is keyed (HMAC) and anchored, so a copy of the database cannot be turned into a valid forged log, but someone with full control of the server can forge the chain and the local anchor file: only the daily off-server copy of the anchor (e-mail or webhook, you must add a recipient) exposes that.
* When the relay refuses a recipient for good (no such mailbox, blocked, quota, unverified sender) Postfix creates a failure notice for the *envelope* sender, never for the sending system. By default (`ALIASBOX_BOUNCE_DELIVERY=discard`) that notice is dropped locally: nothing is sent through the relay, nothing can loop, and the notice (which quotes the real address) is stored nowhere. The failure stays visible: Postfix log, dashboard counters, log search and the **Bounces** page (per client, newest first, with the relay's answer; `GET /api/v1/bounces`). Set `ALIASBOX_BOUNCE_DELIVERY=mailbox` to have the notices delivered to `ALIASBOX_ENVELOPE_FROM` instead (that must then be a mailbox somebody reads).

## Responsibility of whoever runs it

AliasBox is a tool; whoever runs it is responsible for following the privacy, anti-spam and communications-record rules that apply to them. That includes how long logs are kept (`ALIASBOX_RETAIN_DAYS`, `ALIASBOX_AUDIT_RETAIN_DAYS`), telling the people whose addresses are masked how their data is handled, and whether mail to a disabled client or address may be dropped silently (it is, by design, and logged) in your situation. The software is provided "as is", without warranty, under the MIT license. To report a security problem privately, see [SECURITY.md](SECURITY.md).

## License

MIT, see `LICENSE`.
