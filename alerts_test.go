package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type mailBox struct {
	mu   sync.Mutex
	sent []string // "to|subject|body"
	fail bool
}

func (m *mailBox) send(to, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("postfix is down")
	}
	m.sent = append(m.sent, to+"|"+subject+"|"+body)
	return nil
}

func (m *mailBox) count() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.sent) }

func alertApp(t *testing.T) (*App, *mailBox) {
	t.Helper()
	a := newTestApp(t)
	a.cfg.Hostname = "box.example.test"
	mb := &mailBox{}
	a.alerts().sendMail = mb.send
	return a, mb
}

func (a *App) addRecipient(t *testing.T, label, typ, target string, kinds ...string) int64 {
	t.Helper()
	res, err := a.db.w.Exec(`INSERT INTO alert_recipients(label,type,target_enc,kinds,created_at) VALUES(?,?,?,?,?)`,
		label, typ, a.sealTarget(target), strings.Join(kinds, ","), time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func obsOf(kind, comp, level string) []alertObs {
	return []alertObs{{kind, comp, level, comp + " is " + level}}
}

// An alert fires once after it stays bad for two evaluations, is not repeated, and a recovery is announced once.
func TestAlertFiresOnceAndResolves(t *testing.T) {
	a, _ := alertApp(t)
	now := time.Now()
	step := func(level string, mins int) []alertEvent {
		return a.alertStep(obsOf("disk", "disk_data", level), now.Add(time.Duration(mins)*time.Minute))
	}
	if ev := step("crit", 0); len(ev) != 0 {
		t.Fatalf("one bad reading must not alert (flapping): %v", ev)
	}
	ev := step("crit", 1)
	if len(ev) != 1 || ev[0].State != "firing" || ev[0].Level != "crit" {
		t.Fatalf("want one firing event, got %v", ev)
	}
	if ev := step("crit", 2); len(ev) != 0 {
		t.Fatalf("a still-bad state must not repeat before the reminder: %v", ev)
	}
	if ev := step("ok", 3); len(ev) != 0 {
		t.Fatalf("one good reading is not a recovery yet: %v", ev)
	}
	if ev := step("crit", 4); len(ev) != 0 {
		t.Fatalf("a blip back to bad must not re-alert: %v", ev)
	}
	step("ok", 5)
	ev = step("ok", 6)
	if len(ev) != 1 || ev[0].State != "resolved" {
		t.Fatalf("want one resolved event, got %v", ev)
	}
	if ev := step("ok", 7); len(ev) != 0 {
		t.Fatalf("nothing more to say: %v", ev)
	}
}

func TestAlertReminderAndEscalation(t *testing.T) {
	a, _ := alertApp(t)
	a.setAlertSetting("reminder_hours", "2")
	now := time.Now()
	obs := obsOf("relay", "relay", "warn")
	a.alertStep(obs, now)
	if ev := a.alertStep(obs, now.Add(time.Minute)); len(ev) != 1 || ev[0].State != "firing" {
		t.Fatalf("want firing, got %v", ev)
	}
	if ev := a.alertStep(obs, now.Add(90*time.Minute)); len(ev) != 0 {
		t.Fatalf("too early for a reminder: %v", ev)
	}
	if ev := a.alertStep(obs, now.Add(3*time.Hour)); len(ev) != 1 || ev[0].State != "reminder" {
		t.Fatalf("want a reminder after 2 h, got %v", ev)
	}
	// warn -> crit is a new announcement
	crit := obsOf("relay", "relay", "crit")
	a.alertStep(crit, now.Add(181*time.Minute))
	if ev := a.alertStep(crit, now.Add(182*time.Minute)); len(ev) != 1 || ev[0].State != "firing" || ev[0].Level != "crit" {
		t.Fatalf("escalation must be announced: %v", ev)
	}
	// reminders off
	a.setAlertSetting("reminder_hours", "0")
	if ev := a.alertStep(crit, now.Add(30*time.Hour)); len(ev) != 0 {
		t.Fatalf("reminders are off: %v", ev)
	}
}

func TestAlertDisabledKindStaysSilentAndSpeaksWhenEnabled(t *testing.T) {
	a, _ := alertApp(t) // other_warning is off by default
	now := time.Now()
	obs := obsOf("other_warning", "web_tls", "warn")
	a.alertStep(obs, now)
	if ev := a.alertStep(obs, now.Add(time.Minute)); len(ev) != 0 {
		t.Fatalf("a kind that is off must not alert: %v", ev)
	}
	a.setAlertSetting("kind.other_warning", "1")
	if ev := a.alertStep(obs, now.Add(2*time.Minute)); len(ev) != 1 || ev[0].State != "firing" {
		t.Fatalf("switching the kind on while it is bad must announce it: %v", ev)
	}
	a.setAlertSetting("kind.service_down", "0")
	down := obsOf("service_down", "policy", "crit")
	a.alertStep(down, now)
	if ev := a.alertStep(down, now.Add(time.Minute)); len(ev) != 0 {
		t.Fatalf("service_down is off: %v", ev)
	}
}

// A restart must not announce everything again, and a recovery after a restart is still announced.
func TestAlertStateSurvivesRestart(t *testing.T) {
	a, _ := alertApp(t)
	now := time.Now()
	bad := obsOf("disk", "disk_log", "warn")
	a.alertStep(bad, now)
	if ev := a.alertStep(bad, now.Add(time.Minute)); len(ev) != 1 {
		t.Fatalf("setup: %v", ev)
	}
	a.alertEng = &alertEngine{states: map[string]*alertState{}, debounce: 2} // what a new process starts with
	a.alertEng.sendMail = func(string, string, string) error { return nil }
	if ev := a.alertStep(bad, now.Add(2*time.Minute)); len(ev) != 0 {
		t.Fatalf("a restart must not re-announce a known problem: %v", ev)
	}
	ok := obsOf("disk", "disk_log", "ok")
	a.alertStep(ok, now.Add(3*time.Minute))
	if ev := a.alertStep(ok, now.Add(4*time.Minute)); len(ev) != 1 || ev[0].State != "resolved" {
		t.Fatalf("recovery after a restart must be announced: %v", ev)
	}
}

// Different people receive different kinds; one message per recipient; the text carries no addresses.
func TestAlertRoutingByKind(t *testing.T) {
	a, mb := alertApp(t)
	var mu sync.Mutex
	var hooks []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		hooks = append(hooks, string(b))
		mu.Unlock()
	}))
	defer srv.Close()
	a.cfg.AlertAllowPrivate = true
	a.addRecipient(t, "ops", "email", "ops1@email.local", "disk", "queue")
	a.addRecipient(t, "relay-person", "email", "relay1@email.local", "relay")
	a.addRecipient(t, "chat", "webhook", srv.URL+"/hook/SECRETTOKEN", "disk", "relay")
	a.db.w.Exec(`INSERT INTO alert_recipients(label,type,target_enc,kinds,disabled,created_at) VALUES('off','email',?,'disk',1,0)`, a.sealTarget("off1@email.local"))

	evs := []alertEvent{
		{Key: "disk|disk_data", Kind: "disk", Component: "disk_data", State: "firing", Level: "crit", Detail: "1 GB free of 100 GB (1%)"},
		{Key: "relay|relay", Kind: "relay", Component: "relay", State: "firing", Level: "warn", Detail: "20% of 300 relay outcomes failed"},
	}
	if failed := a.alertDispatch(evs); failed != 0 {
		t.Fatalf("failed deliveries: %d", failed)
	}
	got := map[string]string{}
	for _, m := range mb.sent {
		p := strings.SplitN(m, "|", 3)
		got[p[0]] = m
	}
	if len(got) != 2 {
		t.Fatalf("two mail recipients expected (the disabled one gets nothing): %v", mb.sent)
	}
	if m := got["ops1@email.local"]; !strings.Contains(m, "Disk space is low") || strings.Contains(m, "relay failing") || strings.Contains(m, "The relay is failing") {
		t.Fatalf("ops must get only disk: %s", m)
	}
	if m := got["relay1@email.local"]; !strings.Contains(m, "The relay is failing") || strings.Contains(m, "Disk space") {
		t.Fatalf("relay person must get only relay: %s", m)
	}
	if len(hooks) != 1 || !strings.Contains(hooks[0], "Disk space is low") || !strings.Contains(hooks[0], "The relay is failing") {
		t.Fatalf("the webhook wants both kinds in one message: %v", hooks)
	}
	var body map[string]any
	if json.Unmarshal([]byte(hooks[0]), &body) != nil || body["text"] == nil || body["host"] != "box.example.test" {
		t.Fatalf("webhook JSON: %s", hooks[0])
	}
	for _, m := range mb.sent {
		if strings.Contains(m, "SECRETTOKEN") || strings.Contains(strings.SplitN(m, "|", 3)[2], "@email.local") {
			t.Fatalf("alert text must not contain addresses or secrets: %s", m)
		}
	}
	var n int
	a.db.r.QueryRow(`SELECT COUNT(*) FROM alert_history WHERE result='sent'`).Scan(&n)
	if n != 4 { // ops 1 event, relay-person 1, chat 2
		t.Fatalf("history rows sent: %d", n)
	}
}

// A failed delivery is recorded, retried on the next evaluation and then delivered once.
func TestAlertFailedDeliveryIsRetried(t *testing.T) {
	a, mb := alertApp(t)
	a.addRecipient(t, "ops", "email", "ops1@email.local", "disk")
	mb.fail = true
	ev := []alertEvent{{Key: "disk|disk_data", Kind: "disk", Component: "disk_data", State: "firing", Level: "crit", Detail: "low"}}
	if failed := a.alertDispatch(ev); failed != 1 {
		t.Fatalf("want 1 failure, got %d", failed)
	}
	var res string
	a.db.r.QueryRow(`SELECT result FROM alert_history ORDER BY id DESC LIMIT 1`).Scan(&res)
	if !strings.HasPrefix(res, "failed: ") || !strings.Contains(res, "postfix is down") {
		t.Fatalf("history: %q", res)
	}
	mb.mu.Lock()
	mb.fail = false
	mb.mu.Unlock()
	a.alertDispatch(nil)
	if mb.count() != 1 {
		t.Fatalf("the failed alert must be delivered on the next evaluation, sent=%d", mb.count())
	}
	a.alertDispatch(nil)
	if mb.count() != 1 {
		t.Fatalf("and only once, sent=%d", mb.count())
	}
}

func TestAlertWebhookRefusesPrivateAddressesByDefault(t *testing.T) {
	a, _ := alertApp(t)
	hit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer srv.Close()
	err := a.sendWebhook(srv.URL, nil, true)
	if err == nil || hit {
		t.Fatalf("a loopback webhook must be refused (err=%v hit=%v)", err, hit)
	}
	if strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("errors must not echo the URL: %v", err)
	}
	// a redirect is not followed
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, 302) }))
	defer redir.Close()
	a.cfg.AlertAllowPrivate = true
	if err := a.sendWebhook(redir.URL, nil, true); err == nil || hit {
		t.Fatalf("redirects must not be followed (err=%v hit=%v)", err, hit)
	}
}

func TestAlertHTTPAPI(t *testing.T) {
	a, mb := alertApp(t)
	a.addUser(t, "boss", "superadmin", "Passw0rd-long-enough")
	a.addUser(t, "adm", "admin", "Passw0rd-long-enough")
	a.addUser(t, "aud", "auditor", "Passw0rd-long-enough")
	su, ad, au := a.newHTTP(t), a.newHTTP(t), a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	ad.login("adm", "Passw0rd-long-enough")
	au.login("aud", "Passw0rd-long-enough")

	// settings
	code, out := au.do("GET", "/api/v1/alerts/settings", nil)
	if code != 200 || !strings.Contains(out["notice"].(string), "Postfix or the relay") {
		t.Fatalf("auditor reads settings with the notice: %d %v", code, out)
	}
	if code, _ := au.do("PUT", "/api/v1/alerts/settings", map[string]any{"kinds": map[string]bool{"disk": false}}); code != 403 {
		t.Fatalf("auditor must not change settings: %d", code)
	}
	if code, _ := ad.do("PUT", "/api/v1/alerts/settings", map[string]any{"kinds": map[string]bool{"nonsense": true}}); code != 400 {
		t.Fatalf("unknown kind: %d", code)
	}
	if code, _ := ad.do("PUT", "/api/v1/alerts/settings", map[string]any{"reminder_hours": 9999}); code != 400 {
		t.Fatalf("reminder range: %d", code)
	}
	if code, _ := ad.do("PUT", "/api/v1/alerts/settings", map[string]any{"kinds": map[string]bool{"disk": false, "other_warning": true}, "queue_size_max": 10}); code != 200 {
		t.Fatalf("admin changes settings: %d", code)
	}
	if a.alertKindEnabled("disk") || !a.alertKindEnabled("other_warning") || a.alertSettingInt("queue_size_max", 0) != 10 {
		t.Fatal("settings not stored")
	}

	// recipients: validation
	for _, bad := range []map[string]any{
		{"label": "x", "type": "webhook", "target": "http://hooks.example.com/x"},      // not https
		{"label": "x", "type": "webhook", "target": "https://127.0.0.1/x"},             // private
		{"label": "x", "type": "webhook", "target": "https://u:p@hooks.example.com/x"}, // credentials in the URL
		{"label": "x", "type": "email", "target": "someone@clients.example.test"},         // our own domain
		{"label": "x", "type": "email", "target": "not an address"},
		{"label": "x", "type": "email", "target": "a@email.local", "kinds": []string{"zzz"}},
		{"label": "x", "type": "user", "user_id": 1}, // the user has no address yet
		{"label": "x", "type": "fax", "target": "1"},
	} {
		if code, out := ad.do("POST", "/api/v1/alerts/recipients", bad); code != 400 {
			t.Fatalf("%v must be refused, got %d %v", bad, code, out)
		}
	}
	if code, _ := au.do("POST", "/api/v1/alerts/recipients", map[string]any{"label": "x", "type": "email", "target": "a1@email.local"}); code != 403 {
		t.Fatalf("auditor must not add recipients: %d", code)
	}
	code, out = ad.do("POST", "/api/v1/alerts/recipients", map[string]any{"label": "Ops", "type": "email", "target": "ops1@email.local", "kinds": []string{"disk", "queue"}})
	if code != 200 {
		t.Fatalf("create email recipient: %d %v", code, out)
	}
	emailID := int64(out["id"].(float64))
	code, out = ad.do("POST", "/api/v1/alerts/recipients", map[string]any{"label": "Chat", "type": "webhook", "target": "https://hooks.example.com/services/SECRETTOKEN", "kinds": []string{"relay"}})
	if code != 200 {
		t.Fatalf("create webhook: %d %v", code, out)
	}
	hookID := int64(out["id"].(float64))

	// a user recipient needs the user's address (set by a superadmin)
	var uid int64
	a.db.r.QueryRow(`SELECT id FROM users WHERE username='adm'`).Scan(&uid)
	if code, _ := ad.do("PATCH", "/api/v1/users/"+itoa64(uid), map[string]any{"email": "adm1@email.local"}); code != 403 {
		t.Fatalf("only a superadmin edits users: %d", code)
	}
	if code, _ := su.do("PATCH", "/api/v1/users/"+itoa64(uid), map[string]any{"email": "adm1@email.local"}); code != 200 {
		t.Fatalf("superadmin sets the user's address: %d", code)
	}
	if code, out := ad.do("POST", "/api/v1/alerts/recipients", map[string]any{"user_id": uid, "type": "user", "kinds": []string{"relay"}}); code != 200 {
		t.Fatalf("user recipient: %d %v", code, out)
	}

	// listing: the webhook URL is never returned in full, auditors see masked addresses
	_, out = ad.do("GET", "/api/v1/alerts/recipients", nil)
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "SECRETTOKEN") || !strings.Contains(string(b), "ops1@email.local") {
		t.Fatalf("admin listing: %s", b)
	}
	_, out = au.do("GET", "/api/v1/alerts/recipients", nil)
	b, _ = json.Marshal(out)
	if strings.Contains(string(b), "SECRETTOKEN") || strings.Contains(string(b), "ops1@email.local") || strings.Contains(string(b), "adm1@email.local") {
		t.Fatalf("auditor listing leaks: %s", b)
	}
	_, out = su.do("GET", "/api/v1/users", nil)
	b, _ = json.Marshal(out)
	if !strings.Contains(string(b), "adm1@email.local") {
		t.Fatalf("superadmin sees the user's address: %s", b)
	}

	// edit, test, delete
	if code, _ := ad.do("PATCH", "/api/v1/alerts/recipients/"+itoa64(emailID), map[string]any{"kinds": []string{"disk"}, "disabled": true}); code != 200 {
		t.Fatalf("patch: %d", code)
	}
	code, out = ad.do("POST", "/api/v1/alerts/recipients/"+itoa64(emailID)+"/test", nil)
	if code != 200 || out["ok"] != true || mb.count() != 1 || !strings.Contains(mb.sent[0], "test alert") {
		t.Fatalf("test mail: %d %v %v", code, out, mb.sent)
	}
	mb.fail = true
	code, out = ad.do("POST", "/api/v1/alerts/recipients/"+itoa64(emailID)+"/test", nil)
	if code != 200 || out["ok"] != false || out["error"] == nil {
		t.Fatalf("a failed test is an answer: %d %v", code, out)
	}
	if code, _ := ad.do("DELETE", "/api/v1/alerts/recipients/"+itoa64(hookID), nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := ad.do("DELETE", "/api/v1/alerts/recipients/"+itoa64(hookID), nil); code != 404 {
		t.Fatalf("delete twice: %d", code)
	}

	// the audit log records changes without full addresses or URLs
	var n int
	a.db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE action LIKE 'alerts.%'`).Scan(&n)
	if n < 6 {
		t.Fatalf("audit rows for alerts: %d", n)
	}
	a.db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE detail LIKE '%SECRETTOKEN%' OR detail LIKE '%ops1@email.local%' OR detail LIKE '%adm1@email.local%'`).Scan(&n)
	if n != 0 {
		t.Fatalf("audit detail leaks %d full addresses/URLs", n)
	}
}

func itoa64(n int64) string { return strconv.FormatInt(n, 10) }

// History is readable and keeps only what happened.
func TestAlertHistoryEndpoint(t *testing.T) {
	a, _ := alertApp(t)
	a.addUser(t, "aud", "auditor", "Passw0rd-long-enough")
	a.alertHistory([]alertEvent{{Kind: "disk", Component: "disk_data", State: "firing", Level: "crit", Detail: "low"}}, alertRecipient{Label: "ops"}, "email", "sent")
	c := a.newHTTP(t)
	c.login("aud", "Passw0rd-long-enough")
	code, out := c.do("GET", "/api/v1/alerts/history", nil)
	items, _ := out["items"].([]any)
	if code != 200 || len(items) != 1 {
		t.Fatalf("history: %d %v", code, out)
	}
}
