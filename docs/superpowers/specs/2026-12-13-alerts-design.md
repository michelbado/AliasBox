# Alerts (B-010): design

## Intent
Operators should hear about trouble without watching the dashboard: a disk filling up, a queue that stops draining, relay failures, a component down. An admin decides in the UI which alert kinds are on and who receives which kind (different people get different kinds).

## Goals
- Watch the existing Health components (`health.go`, ok/warn/crit) and a few metrics; alert when a state changes, and again when it recovers.
- Admin UI page "Alerts": per alert kind an on/off switch and a list of recipients; recipient list management; "send test" per recipient.
- Two delivery channels: email and webhook. A notice on the page says that email alerts may not arrive if Postfix or the relay is broken, and that a webhook is the safer channel for those cases.
- Never flood: one alert per state change, repeat reminders only on a configurable interval while still bad, grouping of alerts that fire together.
- Full audit of every settings change; alert history visible in the UI.

## Non-goals
- No paging/escalation schedules, no on-call rotations, no SMS.
- No provider-specific webhook formats beyond generic JSON (Slack/Teams accept it through their incoming-webhook "text" field, see below).
- Not a replacement for Prometheus rules on `/metrics`; those keep working.

## Anti-goals
- An alert must never contain real client addresses, message content or secrets. Text is built from component names and counts only.
- A broken alert channel must never slow or break mail handling.

## Approaches considered
1. **Email through local Postfix plus webhooks (chosen by the owner).** Works out of the box; webhooks cover the case where the relay is down.
2. Webhooks only: simplest, works when the relay is down, but everyone needs a chat tool.
3. Email only: simplest for people, but a relay failure is announced late or never.

## Design
**Alert kinds** (each can be on/off; each has its own recipients):
`component_down` (any Health component crit), `component_warn` (warn), `queue_age` (oldest queued mail older than N minutes), `queue_size` (more than N queued), `relay_failures` (share of deferred/bounced deliveries in the last 10 minutes above N %), `disk_low` (covered by the disk components), `certificate_expiry`, `log_write_errors`, `login_failures_spike`. Defaults: all on except `component_warn`; no recipients, so nothing is sent until an admin adds some.

**Evaluator:** one goroutine every 30 s runs the existing checks, compares with the last state per alert key, and emits `firing` / `resolved` events. A key must stay bad for 2 consecutive evaluations before firing (no flapping); reminders every N hours (default 6) while firing. State is kept in SQLite (survives restarts, so a restart does not re-fire everything).

**Recipients:** a recipient is either a UI user (uses the user's new optional `email` field) or a free entry (email address or webhook URL, with a label). Each recipient has a set of alert kinds. Webhook URLs are secrets: stored encrypted like destinations, never shown again in full (masked), https required unless the host is loopback/private and an explicit setting allows it.

**Email delivery:** through the local `sendmail` command (pickup service), so it does not pass the sender policy and is queued by Postfix like any other mail; the private test instances use `-C <config dir>`. The sender is the envelope address already configured. Subject and body contain only component names, states and counts. If Postfix is down the submission fails: this is recorded in the alert history as `email failed` and retried on the next evaluation.

**Webhook delivery:** HTTPS POST with a JSON body `{"text": "...", "kind": "...", "state": "firing|resolved", "component": "...", "time": "..."}` (the `text` field is what Slack/Teams/Mattermost incoming webhooks read), 5 s timeout, 3 tries, no redirects followed, response body ignored. SSRF guard: refuse loopback/link-local/metadata addresses unless explicitly allowed with `ALIASBOX_ALERT_ALLOW_PRIVATE_WEBHOOKS=true`.

**Permissions:** new `alerts:manage` (superadmin and admin), `alerts:read` (auditor may see settings and history, not webhook URLs). Endpoints: `GET/PUT /api/v1/alerts/settings`, `GET/POST/PUT/DELETE /api/v1/alerts/recipients`, `POST /api/v1/alerts/recipients/{id}/test`, `GET /api/v1/alerts/history`. Every change goes through `App.adm`.

**Notice in the UI (and docs):** "Email alerts are sent through this server's Postfix and its relay. If Postfix or the relay is the thing that is broken, an email alert may not arrive (it is queued and sent when mail flows again). Add at least one webhook recipient for the alert kinds you cannot afford to miss."

**Testing:** unit tests for the state machine (debounce, recovery, reminder, restart persistence), recipient routing by kind, webhook SSRF guard and retry, masking, permissions; e2e against the private Postfix (an alert email reaches the fake relay) and a local webhook sink; UI test for the page.

## Left to the builder / my calls (change any of them)
- Thresholds and defaults above (2 evaluations, 30 s interval, 6 h reminder) are my proposals.
- Alert history kept 30 days in SQLite.
- Email field on users is optional and visible to admins only.
