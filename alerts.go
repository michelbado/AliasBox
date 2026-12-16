package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Alerts (B-010): a watcher evaluates the Health components and a few counters every 30 s and tells people when
// something changes (firing / resolved / reminder). What is on, and who receives which kind, is set in the UI.
//
// Delivery is e-mail (through the local Postfix `sendmail`, so it queues like any mail and goes out through the relay)
// or a webhook (HTTPS POST of JSON). E-mail cannot announce that Postfix or the relay itself is broken: the UI and the
// docs say so and recommend a webhook recipient for the kinds that matter most.
//
// Alert text is built from component names, levels and counts only: never client addresses, message content or secrets.

type alertKind struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Desc      string `json:"description"`
	DefaultOn bool   `json:"default_on"`
}

var alertKinds = []alertKind{
	{"service_down", "A core service is down", "Database, alias lookup, sender policy, Postfix SMTP port, the web interface or the AliasBox process itself is not working.", true},
	{"queue", "Mail is not draining", "The oldest queued mail is getting old (the relay is refusing or unreachable).", true},
	{"queue_size", "Mail queue is very large", "More messages are queued than the limit set below.", true},
	{"relay", "The relay is failing", "A large share of recent deliveries to the relay were deferred or failed.", true},
	{"disk", "Disk space is low", "The data disk or the log disk is running out of space.", true},
	{"certificate", "A certificate is about to expire", "The web or the inbound SMTP certificate expires soon.", true},
	{"logs", "Mail logs cannot be written", "Activity or access log files cannot be written (full disk, permissions).", true},
	{"log_integrity", "Mail log integrity problem", "A mail log file no longer matches its hourly seal (changed, shortened or deleted), or sealing has stopped.", true},
	{"audit_integrity", "Audit log integrity problem", "The admin audit log no longer matches its hash chain or its anchors (entries changed, removed or cut off), or the anchors cannot be written.", true},
	{"audit_anchor", "Daily audit-log anchor (a copy kept off the server)", "Not a problem: once a day the newest audit entry number and hash are sent here, so that somebody outside this server keeps a copy that proves later whether the audit log was rewritten or shortened. Choose it for at least one recipient.", true},
	{"login_spike", "Many failed logins", "More failed logins in 10 minutes than the limit set below (someone is guessing passwords).", true},
	{"source_rate", "A sending system exceeds its limit", "A source with abuse limits switched on sent more recipients per minute or per hour than allowed (alert-only sources are never held back; enforcing ones are deferred).", true},
	{"unauthorized_flood", "Many mail attempts from unauthorized addresses", "More connection attempts from addresses that are not allowed senders than the limit set below.", true},
	{"key_changes", "An API key changed many destinations", "One API key changed destinations, deleted or renamed masked addresses or clients more often in 10 minutes than the limit set below (a leaked key redirecting mail looks like this).", true},
	{"other_warning", "Any other warning", "Any health component not covered above turns to a warning.", false},
}

func alertKindOK(id string) bool {
	for _, k := range alertKinds {
		if k.ID == id {
			return true
		}
	}
	return false
}

func alertTitle(id string) string {
	for _, k := range alertKinds {
		if k.ID == id {
			return k.Title
		}
	}
	return id
}

// component name (from health.go) -> alert kind
func alertKindOf(component string) string {
	switch component {
	case "api", "database", "socketmap", "policy", "postfix_smtp", "postfix_smtps", "smtp_auth", "process":
		return "service_down"
	case "postfix_queue":
		return "queue"
	case "relay":
		return "relay"
	case "disk_data", "disk_log":
		return "disk"
	case "web_cert", "smtp_cert":
		return "certificate"
	case "logs":
		return "logs"
	case "log_seal":
		return "log_integrity"
	case "audit_anchor":
		return "audit_integrity"
	}
	return "other_warning"
}

type alertObs struct {
	kind, component, level, detail string
}

type alertEvent struct {
	Key       string `json:"key"`
	Kind      string `json:"kind"`
	Component string `json:"component"`
	State     string `json:"state"` // firing | resolved | reminder
	Level     string `json:"level"` // warn | crit (for resolved: the level it had)
	Detail    string `json:"detail"`
	At        int64  `json:"at"`
}

type alertState struct {
	reported string // ok | warn | crit: what people were told (or what is current when the kind was off)
	pending  string
	pendingN int
	since    int64
	lastSent int64 // 0 = nobody has been told about the current state
	level    string
	kind     string
	comp     string
	detail   string
}

type alertRetry struct {
	rcpt   alertRecipient
	events []alertEvent
	since  time.Time
}

type alertEngine struct {
	mu        sync.Mutex
	states    map[string]*alertState
	loaded    bool
	logSamp   []logSample
	retry     []alertRetry
	debounce  int
	sendMail  func(to, subject, body string) error // replaceable in tests
	webClient *http.Client
	lastPurge time.Time
}

type logSample struct {
	at time.Time
	n  int64
}

func (a *App) alerts() *alertEngine {
	a.alertOnce.Do(func() {
		a.alertEng = &alertEngine{states: map[string]*alertState{}, debounce: 2}
		a.alertEng.sendMail = a.sendmailExec
		a.alertEng.webClient = a.newWebhookClient()
	})
	return a.alertEng
}

// ---------- settings ----------

func (a *App) alertSetting(k, def string) string {
	var v string
	if err := a.db.r.QueryRow(`SELECT v FROM alert_settings WHERE k=?`, k).Scan(&v); err != nil {
		return def
	}
	return v
}

func (a *App) alertSettingInt(k string, def int) int {
	n, err := strconv.Atoi(a.alertSetting(k, ""))
	if err != nil || n < 0 {
		return def
	}
	return n
}

func (a *App) setAlertSetting(k, v string) error {
	_, err := a.db.w.Exec(`INSERT INTO alert_settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

func (a *App) alertKindEnabled(id string) bool {
	def := "0"
	for _, k := range alertKinds {
		if k.ID == id && k.DefaultOn {
			def = "1"
		}
	}
	return a.alertSetting("kind."+id, def) == "1"
}

// ---------- recipients ----------

type alertRecipient struct {
	ID       int64
	Label    string
	Type     string // user | email | webhook
	UserID   int64
	Target   string // e-mail address or webhook URL (opened); empty for a user without an address
	Kinds    []string
	Disabled bool
}

func (r alertRecipient) wants(kind string) bool {
	for _, k := range r.Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

func splitKinds(s string) []string {
	var out []string
	for _, k := range strings.Split(s, ",") {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, k)
		}
	}
	return out
}

// loadRecipients reads every recipient with its destination opened (user recipients use the user's current address).
func (a *App) loadRecipients() []alertRecipient {
	rows, err := a.db.r.Query(`SELECT r.id,r.label,r.type,COALESCE(r.user_id,0),r.target_enc,r.kinds,r.disabled,u.email_enc,COALESCE(u.disabled,0)
		FROM alert_recipients r LEFT JOIN users u ON u.id=r.user_id ORDER BY r.id`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []alertRecipient
	for rows.Next() {
		var r alertRecipient
		var tenc, uenc []byte
		var dis, udis int
		var kinds string
		if rows.Scan(&r.ID, &r.Label, &r.Type, &r.UserID, &tenc, &kinds, &dis, &uenc, &udis) != nil {
			continue
		}
		r.Kinds = splitKinds(kinds)
		r.Disabled = dis == 1 || (r.Type == "user" && udis == 1)
		if r.Type == "user" {
			if len(uenc) > 0 {
				r.Target = a.keys.openEmail(uenc)
			}
		} else if len(tenc) > 0 {
			if p, err := open(a.keys.fields, tenc, []byte("alert-target")); err == nil {
				r.Target = string(p)
			}
		}
		out = append(out, r)
	}
	return out
}

func (a *App) sealTarget(t string) []byte {
	return seal(a.keys.fields, []byte(t), []byte("alert-target"))
}

// maskWebhook keeps the host and hides the path and query, where the secret token of a webhook lives.
func maskWebhook(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "***"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

func (a *App) validateWebhook(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" || len(raw) > 2048 || strings.ContainsAny(raw, " \r\n\t") {
		return "", bad("webhook: give a full URL such as https://hooks.example.com/…")
	}
	if u.User != nil {
		return "", bad("webhook: the URL must not contain a user name or password")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && a.cfg.AlertAllowPrivate) {
		return "", bad("webhook: the URL must start with https://")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && !a.cfg.AlertAllowPrivate && blockedWebhookIP(ip) {
		return "", bad("webhook: that address is private or local (set ALIASBOX_ALERT_ALLOW_PRIVATE_WEBHOOKS=true to allow it)")
	}
	return raw, nil
}

// ---------- webhook delivery ----------

func blockedWebhookIP(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1]&0xC0 == 64 { // 100.64.0.0/10 carrier-grade NAT
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// newWebhookClient refuses private/local destinations at connect time (so a DNS answer cannot point it inwards),
// follows no redirects and gives up after 5 seconds.
func (a *App) newWebhookClient() *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, Control: func(network, address string, c syscall.RawConn) error {
		if a.cfg.AlertAllowPrivate {
			return nil
		}
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if ip := net.ParseIP(host); ip == nil || blockedWebhookIP(ip) {
			return errors.New("refused: destination is a private or local address")
		}
		return nil
	}}
	tr := &http.Transport{DialContext: d.DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, DisableKeepAlives: true}
	return &http.Client{Transport: tr, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (a *App) sendWebhook(target string, events []alertEvent, test bool) error {
	text := alertText(a.cfg.Hostname, events, test)
	body, _ := json.Marshal(map[string]any{"text": text, "host": a.cfg.Hostname, "test": test, "events": events, "time": time.Now().UTC().Format(time.RFC3339)})
	var last error
	for try := 0; try < 3; try++ {
		if try > 0 {
			time.Sleep(time.Duration(try) * 500 * time.Millisecond)
		}
		req, err := http.NewRequest("POST", target, bytes.NewReader(body))
		if err != nil {
			return errors.New("invalid webhook URL")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "AliasBox/"+version)
		resp, err := a.alerts().webClient.Do(req)
		if err != nil {
			last = errors.New("webhook not reachable: " + shortErr(err))
			continue
		}
		resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			return nil
		}
		last = fmt.Errorf("webhook answered HTTP %d", resp.StatusCode)
		if resp.StatusCode/100 == 4 && resp.StatusCode != 429 {
			return last // a client error will not get better by retrying
		}
	}
	return last
}

// shortErr keeps error text free of the URL (which can carry a secret token).
func shortErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := err.Error()
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// ---------- e-mail delivery ----------

func cleanHeader(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return ' '
		}
		return r
	}, s)
}

func (a *App) alertFrom() string {
	if a.cfg.EnvelopeFrom != "" {
		return a.cfg.EnvelopeFrom
	}
	return "aliasbox-alerts@" + a.cfg.Hostname
}

// sendmailExec hands one message to the local Postfix (pickup/maildrop): it does not pass the SMTP sender policy
// and is queued like any other mail. It fails when Postfix is not installed or its maildrop cannot be written.
func (a *App) sendmailExec(to, subject, body string) error {
	prog, err := exec.LookPath("sendmail")
	if err != nil {
		prog = "/usr/sbin/sendmail"
	}
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: AliasBox <%s>\r\nTo: <%s>\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n%s\r\n",
		cleanHeader(a.alertFrom()), cleanHeader(to), cleanHeader(subject), time.Now().Format(time.RFC1123Z), randHex(12), cleanHeader(a.cfg.Hostname), strings.ReplaceAll(body, "\n", "\r\n"))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, "-i", "-f", a.alertFrom(), "--", to)
	cmd.Env = os.Environ()
	if a.cfg.PostfixConfigDir != "" {
		cmd.Env = append(cmd.Env, "MAIL_CONFIG="+a.cfg.PostfixConfigDir)
	}
	cmd.Stdin = &msg
	var out bytes.Buffer
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		t := strings.TrimSpace(out.String())
		if len(t) > 120 {
			t = t[:120]
		}
		return errors.New("Postfix did not accept the alert mail: " + t + " (" + err.Error() + ")")
	}
	return nil
}

// ---------- message text ----------

func alertText(host string, ev []alertEvent, test bool) string {
	var b strings.Builder
	if test {
		fmt.Fprintf(&b, "This is a test alert from AliasBox on %s. If you can read this, this recipient works.\n", host)
		return b.String()
	}
	fmt.Fprintf(&b, "AliasBox on %s\n", host)
	for _, e := range ev {
		switch e.State {
		case "info":
			fmt.Fprintf(&b, "\nAUDIT ANCHOR: %s\nKeep this message. Later it proves whether the audit log was rewritten or shortened: Audit page, or on the server  aliasbox verify-audit-anchor <entry number> <hash>.\n", e.Detail)
		case "resolved":
			fmt.Fprintf(&b, "\nRESOLVED  %s (%s): %s\n", alertTitle(e.Kind), e.Component, e.Detail)
		case "reminder":
			fmt.Fprintf(&b, "\nSTILL %s  %s (%s): %s\n", strings.ToUpper(e.Level), alertTitle(e.Kind), e.Component, e.Detail)
		default:
			fmt.Fprintf(&b, "\n%s  %s (%s): %s\n", strings.ToUpper(e.Level), alertTitle(e.Kind), e.Component, e.Detail)
		}
	}
	return b.String()
}

func alertSubject(host string, ev []alertEvent, test bool) string {
	if test {
		return "[AliasBox] test alert"
	}
	if len(ev) == 1 && ev[0].State == "info" {
		return fmt.Sprintf("[AliasBox] audit anchor (%s)", host)
	}
	if len(ev) == 1 {
		e := ev[0]
		st := strings.ToUpper(e.Level)
		if e.State == "resolved" {
			st = "RESOLVED"
		}
		return fmt.Sprintf("[AliasBox] %s: %s (%s)", st, alertTitle(e.Kind), host)
	}
	return fmt.Sprintf("[AliasBox] %d alerts (%s)", len(ev), host)
}

// ---------- observation ----------

func (a *App) alertObservations(now time.Time) []alertObs {
	var out []alertObs
	for _, c := range a.healthDetail().Components {
		k := alertKindOf(c.Name)
		out = append(out, alertObs{k, c.Name, c.Status, c.Detail})
	}
	// queue size
	if q, err := a.queueSnapshot(); err == nil {
		total := 0
		for _, n := range q.Counts {
			total += n
		}
		max := a.alertSettingInt("queue_size_max", 50000)
		lvl := "ok"
		if max > 0 {
			switch {
			case total > 3*max:
				lvl = "crit"
			case total > max:
				lvl = "warn"
			}
		}
		out = append(out, alertObs{"queue_size", "postfix_queue_size", lvl, fmt.Sprintf("%d messages queued (limit %d)", total, max)})
	}
	// failed logins in the last 10 minutes
	e := a.alerts()
	cur := metrics.loginFailed.Load()
	e.mu.Lock()
	e.logSamp = append(e.logSamp, logSample{now, cur})
	for len(e.logSamp) > 1 && now.Sub(e.logSamp[1].at) >= 10*time.Minute {
		e.logSamp = e.logSamp[1:]
	}
	base := e.logSamp[0].n
	e.mu.Unlock()
	delta := cur - base
	max := int64(a.alertSettingInt("login_fail_max", 50))
	lvl := "ok"
	if max > 0 {
		switch {
		case delta > 5*max:
			lvl = "crit"
		case delta > max:
			lvl = "warn"
		}
	}
	out = append(out, a.keyChangeObs(now)...)
	out = append(out, a.abuseObs(now)...)
	for name, n := range a.lg.hotUsers(50) { // one user name guessed from many addresses: never locked, but somebody should look
		l := "warn"
		if n >= 250 {
			l = "crit"
		}
		out = append(out, alertObs{"login_spike", "login_target:" + name, l, fmt.Sprintf("user name %q had %d failed sign-ins in 15 minutes from all addresses together", name, n)})
	}
	out = append(out, alertObs{"login_spike", "failed_logins", lvl, fmt.Sprintf("%d failed logins in the last 10 minutes (limit %d)", delta, max)})
	return out
}

// ---------- state machine ----------

func (a *App) alertLoadStates() {
	e := a.alerts()
	if e.loaded {
		return
	}
	e.loaded = true
	rows, err := a.db.r.Query(`SELECT key,kind,component,level,since,last_sent,detail FROM alert_state`)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		s := &alertState{}
		if rows.Scan(&key, &s.kind, &s.comp, &s.reported, &s.since, &s.lastSent, &s.detail) == nil {
			s.level = s.reported
			e.states[key] = s
		}
	}
}

func (a *App) alertSaveState(key string, s *alertState) {
	if s.reported == "ok" && s.lastSent == 0 {
		a.db.w.Exec(`DELETE FROM alert_state WHERE key=?`, key)
		return
	}
	a.db.w.Exec(`INSERT INTO alert_state(key,kind,component,level,since,last_sent,detail) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(key) DO UPDATE SET level=excluded.level,since=excluded.since,last_sent=excluded.last_sent,detail=excluded.detail`,
		key, s.kind, s.comp, s.reported, s.since, s.lastSent, s.detail)
}

// alertStep applies one set of observations and returns the events to announce.
func (a *App) alertStep(obs []alertObs, now time.Time) []alertEvent {
	e := a.alerts()
	e.mu.Lock()
	defer e.mu.Unlock()
	a.alertLoadStates()
	remind := int64(a.alertSettingInt("reminder_hours", 6)) * 3600
	var evs []alertEvent
	seen := map[string]bool{}
	for _, o := range obs {
		key := o.kind + "|" + o.component
		seen[key] = true
		s := e.states[key]
		if s == nil {
			s = &alertState{reported: "ok", kind: o.kind, comp: o.component}
			e.states[key] = s
		}
		s.detail = o.detail
		on := a.alertKindEnabled(o.kind)
		if o.level == s.reported {
			s.pending, s.pendingN = "", 0
		} else {
			if o.level == s.pending {
				s.pendingN++
			} else {
				s.pending, s.pendingN = o.level, 1
			}
			if s.pendingN >= e.debounce {
				prev := s.reported
				s.reported, s.pending, s.pendingN, s.since = o.level, "", 0, now.Unix()
				switch {
				case o.level == "ok":
					if on && s.lastSent > 0 {
						evs = append(evs, alertEvent{key, o.kind, o.component, "resolved", prev, o.detail, now.Unix()})
					}
					s.lastSent = 0
				default:
					s.lastSent = 0 // a new level starts a new announcement
				}
				a.alertSaveState(key, s)
			}
		}
		if s.reported != "ok" && on {
			state := ""
			switch {
			case s.lastSent == 0:
				state = "firing"
			case remind > 0 && now.Unix()-s.lastSent >= remind:
				state = "reminder"
			}
			if state != "" {
				s.lastSent = now.Unix()
				evs = append(evs, alertEvent{key, o.kind, o.component, state, s.reported, o.detail, now.Unix()})
				a.alertSaveState(key, s)
			}
		}
	}
	// a component that is no longer reported (for example the optional TLS port was switched off) counts as recovered
	for key, s := range e.states {
		if !seen[key] && s.reported != "ok" {
			s.reported, s.lastSent = "ok", 0
			a.alertSaveState(key, s)
			delete(e.states, key)
		}
	}
	return evs
}

// ---------- delivery to recipients ----------

func (a *App) alertHistory(ev []alertEvent, r alertRecipient, channel, result string) {
	now := time.Now().Unix()
	for _, e := range ev {
		a.db.w.Exec(`INSERT INTO alert_history(ts,kind,component,state,level,detail,recipient,channel,result) VALUES(?,?,?,?,?,?,?,?,?)`,
			now, e.Kind, e.Component, e.State, e.Level, e.Detail, r.Label, channel, result)
	}
}

func (a *App) deliverTo(r alertRecipient, ev []alertEvent, test bool) error {
	if r.Target == "" {
		return errors.New("no address on file for this recipient")
	}
	switch r.Type {
	case "webhook":
		return a.sendWebhook(r.Target, ev, test)
	default:
		return a.alerts().sendMail(r.Target, alertSubject(a.cfg.Hostname, ev, test), alertText(a.cfg.Hostname, ev, test))
	}
}

func recipientChannel(r alertRecipient) string {
	if r.Type == "webhook" {
		return "webhook"
	}
	return "email"
}

// alertDispatch sends the events to every recipient that wants them (one message per recipient), and retries
// what failed earlier for up to one hour. Returns the number of failed deliveries.
func (a *App) alertDispatch(evs []alertEvent) int {
	e := a.alerts()
	rcpts := a.loadRecipients()
	e.mu.Lock()
	retry := e.retry
	e.retry = nil
	e.mu.Unlock()

	type job struct {
		r  alertRecipient
		ev []alertEvent
	}
	byID := map[int64]*job{}
	var order []int64
	add := func(r alertRecipient, ev []alertEvent) {
		if r.Disabled || len(ev) == 0 {
			return
		}
		j := byID[r.ID]
		if j == nil {
			j = &job{r: r}
			byID[r.ID] = j
			order = append(order, r.ID)
		}
		j.ev = append(j.ev, ev...)
	}
	for _, r := range rcpts {
		var mine []alertEvent
		for _, ev := range evs {
			if r.wants(ev.Kind) {
				mine = append(mine, ev)
			}
		}
		add(r, mine)
	}
	cur := map[int64]alertRecipient{}
	for _, r := range rcpts {
		cur[r.ID] = r
	}
	for _, rt := range retry {
		if r, ok := cur[rt.rcpt.ID]; ok && time.Since(rt.since) < time.Hour {
			add(r, rt.events)
		}
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	var failed int
	var fmu sync.Mutex
	for _, id := range order {
		j := byID[id]
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			err := a.deliverTo(j.r, j.ev, false)
			ch := recipientChannel(j.r)
			if err != nil {
				metrics.alertsFailed.Add(1)
				a.alertHistory(j.ev, j.r, ch, "failed: "+err.Error())
				fmu.Lock()
				failed++
				fmu.Unlock()
				e.mu.Lock()
				e.retry = append(e.retry, alertRetry{j.r, j.ev, time.Now()})
				e.mu.Unlock()
				log.Printf("alerts: delivery to %q failed: %v", j.r.Label, err)
				return
			}
			metrics.alertsSent.Add(1)
			a.alertHistory(j.ev, j.r, ch, "sent")
		}()
	}
	wg.Wait()
	return failed
}

// alertTick runs one evaluation (the loop calls it every 30 s; tests call it directly).
func (a *App) alertTick(now time.Time) []alertEvent {
	evs := a.alertStep(a.alertObservations(now), now)
	a.alertDispatch(evs)
	if time.Since(a.alerts().lastPurge) > 6*time.Hour {
		a.alerts().lastPurge = time.Now()
		a.db.w.Exec(`DELETE FROM alert_history WHERE ts<?`, now.Add(-30*24*time.Hour).Unix())
	}
	return evs
}

func (a *App) alertLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("alerts: evaluation crashed (continuing): %v", r)
				}
			}()
			a.alertTick(time.Now())
		}()
	}
}
