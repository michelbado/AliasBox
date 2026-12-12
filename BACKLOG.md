# AliasBox backlog

Open work only. When an item is finished, move it to `COMPLETED.md` (date + regression test) and delete it here.
Priority: P1 = before production use, P2 = soon after, P3 = nice to have.

| ID | Pri | Item | Notes |
|----|-----|------|-------|
| B-002 | P1 | Test against the real SMTP2GO account | STARTTLS on 587/2525, SASL login (`sasl_passwd`), verified sender domain for `ALIASBOX_ENVELOPE_FROM`, real delivery to Gmail/Hotmail, what the relay answers in `status=sent (...)`. |
| B-020 | P1 | Run `deploy/install.sh` on a clean Debian host | Never executed: systemd unit hardening (sudo inside the sandbox: `ReadWritePaths`, no `NoNewPrivileges`), sudoers rule + `/usr/local/sbin/aliasbox-queue` helper as user `aliasbox` (list, retry, delete, delete-stdin really work through sudo), Postfix `chroot=y` defaults with socketmap/policy over loopback and DNS, `/var/log/postfix` permissions (2770 root:aliasbox) so AliasBox can read/compress/expire, `postfix logrotate` timer, upgrade path. |
| B-005 | P1 | Sustained throughput test with the real relay | E2E shows ~2 M/hour with a fast local relay. Measure 84 msg/s (300 k/h) for an hour against SMTP2GO; tune `ALIASBOX_RELAY_CONCURRENCY` / rate delay; watch socketmap latency and queue depth. |
| B-004 | P1 | Crash and restart tests | Restart AliasBox while mail is flowing (Postfix must defer with 451/TEMP, nothing lost, nothing rejected as unknown); `kill -9` Postfix; disk-full behaviour of the activity log. |
| B-018 | P2 | Per-day token index for log search | Bloom filter / hash set of addresses, aliases, IPs per day (built by the tailer, `reindex` command for history, days without a complete index are scanned) so a search skips days where the term never appeared. Needed for 60-day searches at sustained 300 k/h (~6 GB/day); today ≈ minutes. |
| B-023 | P2 | Tamper evidence for mail logs | Daily SHA-256 of each closed Postfix/activity log file recorded in the hash-chained audit log; `verify` re-hashes files. (Admin audit is chained; mail logs are plain files.) |
| B-024 | P2 | Bounce/DSN handling | Postfix sends bounce notices to `ALIASBOX_ENVELOPE_FROM`; decide where they go (mailbox, relay webhook, parse and show per client). Include SMTP2GO webhooks for final delivered/bounced/spam status. |
| B-019 | P2 | Sender authentication beyond IP | SMTP AUTH for platforms with changing IPs (Dovecot SASL or Postfix cyrus), or TLS client certificates. Currently IP/CIDR allowlist only. |
| B-027 | P2 | Abuse limits per source | Postfix anvil limits (`smtpd_client_message_rate_limit`, connection limits) driven from Sources; alerting on spikes and on rejected/unauthorized floods. |
| B-008 | P2 | 2FA (TOTP) for UI users | Mandatory for superadmin/admin. |
| B-010 | P2 | Alerting on health/metrics thresholds | `/metrics` exists (C-048); add notification (e-mail/webhook) when disk is low, the queue ages, relay failures climb or a component is down. Until then use Prometheus alert rules on `/metrics`. |
| B-025 | P2 | Disabling a single alias does not cancel queued mail | Client disable/delete cancels queued mail; for one alias among several the queue no longer knows which alias a recipient came from. Documented behaviour; fix would need `orig_to` from the queue file. |
| B-006 | P3 | Retention for the admin audit log | Admin audit stays in SQLite (small). Define archive/legal-hold policy; chain must survive archiving (anchor hash). Mail logs: `ALIASBOX_RETAIN_DAYS`. |
| B-011 | P3 | Optional direct delivery with DKIM/SPF/DMARC | Per-domain DKIM keys, only if sending without the relay. |
| B-015 | P3 | Pin Go version in `go.mod` | go.mod says `go 1.26.0` because the toolchain was auto-downloaded; decide the minimum supported version. |
| B-016 | P3 | UI polish | CSV export of search results, alias paging inside the client dialog, bulk import page, queue filters by client. |
| B-017 | P3 | Optional message subject / hash in the logs | Currently never logged (Postfix does not log subjects either); maybe a configurable salted hash for correlation. |
| B-032 | P2 | Admin lockout by anyone (login throttle) | Security review: the throttle counts failures per username across all IPs, so 8 bad logins for `admin` every 15 min block the real admin. Key the lockout on username+IP, add a growing delay, and prune the in-memory map (stale keys are never removed). |
| B-033 | P3 | Bind destination ciphertext to its row | `crypto.go` uses the constant context `"email"`; someone with database write access can copy one client's encrypted destinations onto another. Use the client id (and position) as AEAD associated data, with a migration that re-seals. |
| B-034 | P3 | Read deadlines and line caps on the Postfix hook listeners | Socketmap/policy connections have no deadline and the policy reads unbounded lines; only local processes can reach them, so low risk. |
