# AliasBox completed work

Newest first. Date = when it was finished and verified. "Regression test" = what to run to prove it still works.
Go tests: `go test ./...` (named below). `E2E` = `sudo python3 tools/pftest/e2e.py` (real Postfix + AliasBox + fake relay).
`UI` = `sudo python3 tools/pftest/ui.py` (Chromium via Playwright).

## Postfix migration (2026-12-12)

| Date | ID | Item | Regression test |
|------|----|------|-----------------|
| 2026-12-12 | C-030 | Postfix as the mail engine (SMTP, queue, retries, relay to SMTP2GO); AliasBox answers its alias lookups (socketmap) and sender policy; `deploy/postfix-config.sh` applies all settings idempotently | E2E: "mail reaches BOTH real addresses via relay, envelope rewritten to bounce address"; Go: `TestSocketmapReplies`, `TestNetstringRoundTrip` |
| 2026-12-12 | C-031 | Sender policy: allowed source IPs only, unknown alias 550, foreign domain refused, every decision logged | Go: `TestPolicyDecisions`; E2E: "sender IP not in any source is refused", "unknown alias -> 550", "foreign domain is refused" |
| 2026-12-12 | C-032 | Disabled alias/client: sender sees 250, mail routed to Postfix `discard`, drop logged, re-enable works | Go: `TestSocketmapReplies`, `TestDisablingClientRoutesToDiscardImmediately`; E2E: "disabled client: …" (4 checks), "re-enabled client receives again" |
| 2026-12-12 | C-033 | Disabling/deleting a client deletes its queued mail via `postsuper -d` (mail shared with other clients is left alone) | E2E: "disabling a client cancels queued mail addressed ONLY to them", "mail shared with another client is left alone" |
| 2026-12-12 | C-034 | Mail activity moved out of SQLite into daily JSONL files + Postfix log (fixes audit growth for mail traffic); original sender, client IP and queue id joined at end-of-message | Go: `TestActivityLogWritesSearchableJSONL`; E2E: "search result joins queue id, client IP, original sender, relay answer" |
| 2026-12-12 | C-035 | Log search with ripgrep over a date range: two-pass (hits → queue ids → whole story), parallel, plain + gzip, rotation-aware, built-in fallback, partial-result reporting, audited, masked for roles without reveal | Go: `TestLogSearchFindsWholeStoryAcrossRotationAndGzip`, `TestLogSearchByIPAliasAndRange`, `TestLogSearchMasksRealAddressesForRolesWithoutReveal`, `TestLogSearchTermIsNeverAnOption`, `TestMaskLine`; E2E: "log search by REAL address…", "search by alias/sender/client IP", "search finds rejected attempts"; manual benchmark `TestLogSearchBenchmark` (ALIASBOX_BENCH_DIR) |
| 2026-12-12 | C-036 | Log housekeeping: rotated Postfix logs stay plain for N days (fast search), then gzip, then expire; activity logs likewise | Go: `TestMaintainMailLogsCompressesOldAndExpiresOlder` |
| 2026-12-12 | C-037 | Client admin for millions of rows: indexed search (masked address exact/prefix, ref/name prefix, full real e-mail via blind index), keyset paging, batched row loading, cached totals, alias paging, atomic bulk import | Go: `TestClientSearchModesAndKeysetPaging`, `TestBulkImportIsAtomicAndValidated`, `TestSearchStaysFastWithMillionsOfRows` (200k default; `ALIASBOX_SCALE=1000000`: all calls 1–100 ms, lookup 0.25 ms) |
| 2026-12-12 | C-038 | Destinations on our own masking domains refused (mail loop) | Go: `TestBulkImportIsAtomicAndValidated` ("mail loop" case) |
| 2026-12-12 | C-039 | Postfix queue view/retry/cancel in API + UI; dashboard counters from the Postfix log | E2E: "relay down: mail waits in the Postfix queue", "queue view lists…", "dashboard counters come from the Postfix log"; Go: `TestClassifyMailLine`, `TestParseLogTimestamps` |
| 2026-12-12 | C-040 | Throughput through real Postfix: 3000 messages, ~2 M/hour intake and end-to-end with a fast fake relay (target 300 k/hour). Real relay not yet measured (see B-005) | E2E: "load: end-to-end rate above the 300,000/hour target" |
| 2026-12-12 | C-041 | Web UI updated: paged client search, log search page, recent activity, Postfix queue, sources by IP. Browser run found and fixed 3 bugs: login re-render loop, stray "false" text in dialogs/dashboard, console 401 noise | UI: all checks (incl. "no stray 'false' text…", "no CSP violations", "no JavaScript errors or console errors") |
| 2026-12-12 | C-042 | Production deployment files: systemd unit, narrow sudoers rule, log-rotation timer, env example, install/upgrade script | none yet (syntax-checked only; see B-020) |
| 2026-12-12 | C-043 | Browser-level RBAC check: auditor sees masked data and no Users/Sources; forced password change for new users | UI: "auditor sees read-only sections…", "auditor sees only masked destinations", "auditor's log search masks the real address everywhere", "forced password change screen" |
| 2026-12-12 | C-046 | Automated security review findings fixed: roles without clients:reveal can no longer probe real addresses. Queue view: delay reasons masked and filter limited to queue id / sender / masked text. Log search: only a complete address, an IP or a queue id; matches must be whole tokens; masking covers the full RFC 5322 local-part character set | Go: `TestQueueViewHidesRealAddressesFromRolesWithoutReveal`, `TestLogSearchRolesWithoutRevealNeedExactTerms`, `TestLogSearchWithoutRevealIgnoresLongerAddressesContainingTheTerm`, `TestTokenContainsMatchesWholeTokensOnly`, `TestMaskLineCoversTheWholeLocalPartCharacterSet`; UI: auditor log-search checks |
| 2026-12-12 | C-045 | Test fixtures use only generic sample data (real1@email.local, real2@email.local, mask1@notify.maskdomain.local); no personal address remains in the repository | Go: `go test ./...` (masking tests now expect `r***@email.local`); E2E: all checks incl. fan-out to real1/real2 via mask1; repo-wide case-insensitive search for the owner's name finds nothing |
| 2026-12-12 | C-044 | Fixed: log search leaked the real address in the relay response text for roles without reveal (found by `TestLogSearchMasksRealAddressesForRolesWithoutReveal` after fixing the test itself) | same test |

## v0.1.0 foundation (2026-12-12), still in force

| Date | ID | Item | Regression test |
|------|----|------|-----------------|
| 2026-12-12 | C-010 | Hash-chained administrative audit log with `GET /audit/verify` | Go: `TestAuditChainDetectsTamper` (modified and deleted rows located/detected) |
| 2026-12-12 | C-011 | REST API for clients, aliases, users, sources, API keys; session + Bearer auth; CSRF header; login throttling | Go: `TestAPIRolesAndMasking`, `TestLoginThrottleAndCSRFHeader` |
| 2026-12-12 | C-012 | RBAC: superadmin / admin / auditor / integration; masked addresses for roles without reveal | Go: `TestAPIRolesAndMasking`; UI: auditor checks |
| 2026-12-12 | C-013 | Forced password change for new/reset users; weak passwords refused | Go: `TestForcedPasswordChangeBlocksEverythingElse`; UI |
| 2026-12-12 | C-005 | Real destination addresses encrypted at rest (AES-GCM, blind index) | Go: `TestClientSearchModesAndKeysetPaging` (exact lookup works, substring does not) |
| 2026-12-12 | C-004 | Schema migrations at startup (upgrade path); v2 drops the old queue table and adds search indexes | exercised by every Go test and E2E (fresh DB each run); upgrade from a v1 database not separately tested |
| 2026-12-12 | C-003 | Dev tools: `tools/fakerelay` (SMTP sink), `tools/pftest/instance.sh` (private Postfix) | used by E2E / UI |

## Observability (2026-12-12)

| Date | ID | Item | Regression test |
|------|----|------|-----------------|
| 2026-12-12 | C-047 | HTTP access log: `LOG_DIR/access-YYYY-MM-DD.jsonl` (ip, actor, method, path, status, ms, bytes; never the query string, headers or bodies); 5xx also go to the service log; compressed/expired like the activity logs | Go: `TestAccessLogRecordsStatusActorAndNeverTheQuery`, `TestAccessLogFilesAreCompressedAndExpiredLikeActivityLogs` |
| 2026-12-12 | C-048 | `GET /metrics` (Prometheus text): mail events, socketmap and policy latency histograms, error counts, queue depth and oldest-message age, relay failure ratio, DB size, disk free for data/log, goroutines, memory, open fds, HTTP status classes. **Authenticated**: needs permission `metrics:read` (superadmin, or a new key-only `monitor` role that sees nothing else); no addresses, refs or paths in the output | Go: `TestMetricsRequireAuthAndExposeNoClientData`, `TestHistogramBucketsAreCumulative` |
| 2026-12-12 | C-049 | Component health: public `GET /healthz` is only `{"ok":true}` / 503 (database, socketmap, policy); `GET /api/v1/health` (permission `health:read`) reports api, database (read+write), socketmap (a real lookup), policy, Postfix SMTP port, Postfix queue (oldest-message age), relay failure rate, disk free (data, log), logs (dropped lines, audit retries, mail log present) and process, with ok/warn/crit and no addresses or paths. Our own port-25 probe is not logged as an attack | Go: `TestHealthzIsMinimalAndTracksTheMailPathComponents`, `TestHealthDetailReportsEveryComponentAndIsAuthenticated`, `TestHealthQueueUnreadableIsCriticalAndFreshQueueIsOK`, `TestOwnHealthProbeOfPort25IsNotLoggedAsAnAttack`; E2E: "public /healthz says only ok:true", "health detail: Postfix SMTP port, socketmap and policy are up", "monitor API key reads /metrics with queue depth from real Postfix", "access log recorded the API calls with status codes" |
| 2026-12-12 | C-050 | UI Health page (roles with `health:read`): overall status, every component with OK/WARNING/CRITICAL and its detail (disk free for data and log directories, queue age, relay failure rate, Postfix SMTP port, lookup and policy), auto-refresh every 15 s; `monitor` offered as API-key role. Also fixed a race in the UI test (waited for old page inputs after sign-out) | UI: "health page lists every component with a status", "health page: Postfix SMTP, lookup and policy are OK", "health page shows disk free and queue age text", "no stray 'false' text on the health page" |

## Superseded by the Postfix migration

The v0.1.0 in-process SMTP server, SQLite delivery queue/workers, spool encryption, SMTP AUTH for senders, and SQLite mail audit rows (items C-006, C-007, C-008, C-009 of the first version) were removed; their behaviour is now provided by Postfix and covered by C-030 to C-034.
