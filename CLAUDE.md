# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

AliasBox is a mail-masking gateway: platforms send to `alias@<masking domain>` and the mail reaches the client's real address(es) through an upstream SMTP relay (any provider: SMTP2GO, Brevo, Amazon SES, Mailgun, ...). **Postfix** does SMTP, queue, retries and relay; the Go service in this repo (package `main`, flat layout, SQLite, embedded web UI) is what Postfix asks for alias lookups and sender policy, plus the API/UI/audit/log search. `README.md` has behaviour tables, API list, install steps and measured numbers.

## Work tracking

`BACKLOG.md` lists all open items; `COMPLETED.md` lists finished items with date and regression test name. Keep both current: add new work to the backlog when discovered; when an item is finished, move it to `COMPLETED.md` (date, the name of the automated test that covers it, or an explicit "none") and remove it from the backlog. Do not invent test names. **Commit to git (locally, no push) as each item is finished**, in the same commit as its BACKLOG/COMPLETED update, with the item id in the message; check the staged file list for secrets or binaries first.

## Commands

```
go build -o aliasbox .                       # pure Go, no CGO
go vet ./... && gofmt -l .                   # gofmt -l must print nothing
go test ./...                                # unit + API + log-search + 200k-row scale test (~20 s)
go test -run TestSearchStaysFast -v .        # with ALIASBOX_SCALE=1000000 for the 1M-row run (~80 s)
go test -run TestSocketmapReplies .          # run a single test
sudo python3 tools/pftest/e2e.py             # real Postfix + AliasBox + fake relay, ~35 checks incl. 3000-message load
sudo python3 tools/pftest/ui.py [shotdir]    # Chromium/Playwright walk through the UI (needs playwright + chromium)
sudo ./deploy/install.sh                     # install/upgrade on a host (not yet exercised, see BACKLOG B-020)
./aliasbox reset-password <user>             # local admin recovery (also: serve, version)
```

The e2e/ui scripts start a **private Postfix instance** (`tools/pftest/instance.sh`, config from `deploy/postfix-config.sh`) under `/var/tmp` (it must be traversable by the `postfix` user, so not `/tmp/claude-*`) on ports 2525/2527; they never touch `/etc/postfix` or port 25. Postfix and ripgrep are installed system-wide (Debian packages); no Postfix service is enabled on this dev machine.

Config is entirely `ALIASBOX_*` env vars (`config.go`, annotated example in `deploy/aliasbox.env.example`); the same variables drive `deploy/postfix-config.sh`. The first start prints a one-time `admin` password to stdout (forced change at first login). Mutating API requests with a session cookie must send header `X-AliasBox: 1`.

## Architecture

Mail path (spans Postfix config, `mapd.go`, `policyd.go`, `lookup.go`, `activitylog.go`):

1. `deploy/postfix-config.sh` is the source of truth for the Postfix side: `virtual_alias_maps = socketmap:inet:…:alias` (→ `mapd.go`), `check_policy_service` in client/recipient/end-of-data restrictions (→ `policyd.go`), `transport_maps` routing `discard.aliasbox.invalid` to the `discard` agent, `sender_canonical_classes = envelope_sender` (rewrites only the envelope sender to the bounce address), relayhost with SASL, `maillog_file`. Changing mail behaviour usually means changing this script *and* the Go side together.
2. `lookup.go:lookupAlias` is the single decision function (active / disabled alias / disabled client / no destination / not found). `mapd.go` turns it into socketmap replies: active → `OK dest1,dest2`; **disabled or no destination → `OK dropped@discard.aliasbox.invalid`** (accepted with 250 and discarded by Postfix, so the sender cannot tell); unknown → `NOTFOUND`; DB error → `TEMP` (Postfix defers). Never return a catch-all.
3. `policyd.go` answers Postfix policy requests: unauthorized source IP (`sources.go`, in-memory CIDR list) → 550 at connect; at RCPT: foreign domain / unknown alias → 550, otherwise DUNNO; at END-OF-MESSAGE logs `mail.received` (the only point where queue id, client IP, original sender and size are all known — RCPT-stage events have **no queue id**). Every decision goes to `activitylog.go`.
4. Mail traffic is logged to files, not SQLite: Postfix's `mail.log` and AliasBox's `LOG_DIR/activity-YYYY-MM-DD.jsonl` (UTC days). `maillog.go` tails mail.log only to feed in-memory hourly counters for the dashboard. `activitylog.go` also gzips/expires old files; recent days stay plain on purpose (ripgrep is ~10× faster on plain text).
5. `logsearch.go`: two-pass search (pass 1: ripgrep `-F -i` for the term per file, collect Postfix queue ids; pass 2: all lines of those ids from the hit files + neighbouring files) with a built-in Go fallback when `rg` is missing. The term is always passed via `-e` (never as an option). Real addresses are masked for roles without `clients:reveal` (`maskLine` keeps our domains and `from=<…>` readable) — mask *every* field that can carry a recipient, including relay response text.
6. `postqueue.go` wraps `postqueue -j` / `postsuper -d` (optionally via `sudo -n` and ONLY through the root-owned helper `deploy/aliasbox-queue`, `ALIASBOX_POSTFIX_SUDO`; `pfCmd` maps the four allowed operations onto the helper's verbs and refuses anything else; never add direct sudo rules with wildcards for postqueue/postsuper; `ALIASBOX_POSTFIX_CONFIG_DIR` adds `-c` for private instances). `cancelQueuedFor` deletes only messages whose recipients are *all* the disabled client's addresses.

Data/security model:
- `db.go`: two `sql.DB` handles on one SQLite file — `w` (MaxOpenConns=1, all writes) and `r` (pooled reads). Schema changes = append to `migrations` (never edit existing ones); they apply at startup, which is the upgrade path.
- `crypto.go`: per-purpose subkeys from the master key; real destinations live only as AES-GCM blobs plus an HMAC blind index (`client_emails.email_idx`) for exact lookup — hence no substring search of real addresses by design.
- Model: `clients` (platform `ref`) → many `aliases` (masked addresses) and many `client_emails` (destinations). Aliases and destinations must never be on our own domains (loop check in `parseEmails`).
- `audit.go`: hash-chained **administrative** audit in SQLite, written by one goroutine; admin handlers call `App.adm` (synchronous), reads of real addresses and log searches are logged too. Do not edit/delete rows. Never put full real addresses or message content in audit detail (`maskEmail`).

HTTP (`api.go`, `handlers_*.go`, `clients_search.go`, `web/`):
- Endpoints are registered in `registerRoutes` (`handlers_auth.go`) via `App.route(perm, handler)` (auth, forced-password-change gate, permission check, JSON). Permissions are strings mapped from roles in `rolePerms` (`api.go`) — add an explicit permission for every new endpoint.
- `clients_search.go` is built for millions of rows: no enumeration, keyset paging (`after_id`), index-only search plans, batched row loading, cached totals. Do not add OFFSET paging, per-request COUNT(*) or per-row queries to list paths; `TestSearchStaysFastWithMillionsOfRows` guards this.
- The UI is vanilla JS (`web/app.js`) embedded with `//go:embed web`; CSP is `default-src 'self'` — no inline scripts/styles or `innerHTML`; build DOM with `h()`. `Element.replaceChildren` is patched to drop `false`/`null` (otherwise `cond && el` renders the text "false").
- TLS: `Config.httpExposure` (config.go) is the startup guard: HTTPS (own cert, TLS 1.3 by default), a declared TLS proxy (`ALIASBOX_BEHIND_PROXY`), or loopback; a network-reachable plain-HTTP listener refuses to start unless `ALIASBOX_ALLOW_PLAIN_HTTP=true`. Postfix side (inbound STARTTLS from platforms, relay TLS `verify`/`encrypt`/`none`, implicit TLS on 465) is set by `deploy/postfix-config.sh`.

Privacy note for tests and fixtures: use only generic sample data (`real1@email.local`, `real2@email.local` as destinations, `mask1@notify.maskdomain.local` as the masked address, `jane.doe@…` in the UI test). Never put the account owner's real addresses in the repository; a privacy hook in this environment blocks commands that touch files containing them.
