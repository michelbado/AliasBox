package main

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func (a *App) setLimits(t *testing.T, name, mode string, perMin, perHour int) {
	t.Helper()
	if _, err := a.db.w.Exec(`UPDATE sources SET limit_mode=?, limit_per_minute=?, limit_per_hour=? WHERE name=?`, mode, perMin, perHour, name); err != nil {
		t.Fatal(err)
	}
	a.src.Reload()
}

func rcpt(a *App, ip string) string {
	return a.policyDecide(map[string]string{"client_address": ip, "protocol_state": "RCPT", "sender": "x@trading.example", "recipient": "123@clients.example.test"})
}

func abuseApp(t *testing.T) *App {
	t.Helper()
	a := newTestApp(t)
	a.addSource(t, "trading-platform", "198.51.100.0/24")
	a.addSource(t, "other-platform", "203.0.113.0/24")
	a.addClient(t, "123", []string{"real1@email.local"}, "123@clients.example.test")
	return a
}

// The default of every source: no limits, and nothing is even counted.
func TestAbuseSourceWithoutLimitsIsNeverTouched(t *testing.T) {
	a := abuseApp(t)
	for i := 0; i < 3000; i++ {
		if got := rcpt(a, "198.51.100.7"); got != "DUNNO" {
			t.Fatalf("recipient %d: %q", i, got)
		}
	}
	if m, h := a.abuseCounts(a.src.ByIP(net_ip("198.51.100.7")).ID, time.Now()); m != 0 || h != 0 {
		t.Fatalf("an exempt source must not even be counted: %d %d", m, h)
	}
	if len(a.abuseObs(time.Now())) != 1 { // only the unauthorized-flood observation
		t.Fatalf("exempt sources must not appear in alert observations: %v", a.abuseObs(time.Now()))
	}
	// mode none with numbers left over from earlier is still exempt
	a.setLimits(t, "trading-platform", "none", 1, 1)
	for i := 0; i < 50; i++ {
		if rcpt(a, "198.51.100.7") != "DUNNO" {
			t.Fatal("mode none must ignore stored numbers")
		}
	}
}

func TestAbuseEnforceDefersTemporarilyAndRecovers(t *testing.T) {
	a := abuseApp(t)
	a.setLimits(t, "trading-platform", "enforce", 5, 0)
	for i := 0; i < 5; i++ {
		if got := rcpt(a, "198.51.100.7"); got != "DUNNO" {
			t.Fatalf("within the limit: %q", got)
		}
	}
	got := rcpt(a, "198.51.100.7")
	if !strings.HasPrefix(got, "DEFER_IF_PERMIT 4.7.1") {
		t.Fatalf("over the limit must be a TEMPORARY refusal (450), got %q", got)
	}
	if strings.HasPrefix(got, "5") || strings.Contains(got, "550") {
		t.Fatal("never a permanent refusal")
	}
	// another source is unaffected
	if got := rcpt(a, "203.0.113.9"); got != "DUNNO" {
		t.Fatalf("other source: %q", got)
	}
	// deferred attempts are not counted, so the rate recovers once the minute is over
	src := a.src.ByIP(net_ip("198.51.100.7"))
	if a.abuseCheck(src, time.Now().Add(2*time.Minute)) {
		t.Fatal("the limit must recover after the window")
	}
}

func TestAbuseHourlyLimitAndAlertOnlyMode(t *testing.T) {
	a := abuseApp(t)
	a.setLimits(t, "trading-platform", "alert", 0, 3)
	for i := 0; i < 10; i++ {
		if got := rcpt(a, "198.51.100.7"); got != "DUNNO" {
			t.Fatalf("alert-only mode must never hold mail back: %q", got)
		}
	}
	var lvl, det string
	for _, o := range a.abuseObs(time.Now()) {
		if o.component == "source:trading-platform" {
			lvl, det = o.level, o.detail
		}
	}
	if lvl != "warn" || !strings.Contains(det, "not held back") {
		t.Fatalf("alert observation: %q %q", lvl, det)
	}
	a.setLimits(t, "trading-platform", "enforce", 0, 3)
	for _, o := range a.abuseObs(time.Now()) {
		if o.component == "source:trading-platform" && o.level != "crit" {
			t.Fatalf("an enforcing source that is deferring mail must be critical: %v", o)
		}
	}
	if got := rcpt(a, "198.51.100.7"); !strings.HasPrefix(got, "DEFER_IF_PERMIT") {
		t.Fatalf("hourly limit in enforce mode: %q", got)
	}
}

func TestAbuseUnauthorizedFlood(t *testing.T) {
	a := newTestApp(t)
	a.setAlertSetting("unauth_max", "5")
	level := func() string {
		for _, o := range a.abuseObs(time.Now()) {
			if o.kind == "unauthorized_flood" {
				return o.level
			}
		}
		return "missing"
	}
	for i := 0; i < 5; i++ {
		a.policyDecide(map[string]string{"client_address": fmt.Sprintf("192.0.2.%d", i), "protocol_state": "CONNECT"})
	}
	if level() != "ok" {
		t.Fatalf("at the limit: %s", level())
	}
	a.policyDecide(map[string]string{"client_address": "192.0.2.99", "protocol_state": "CONNECT"})
	if level() != "warn" {
		t.Fatalf("over the limit: %s", level())
	}
	// our own health probe is not counted
	b := newTestApp(t)
	for i := 0; i < 50; i++ {
		b.policyDecide(map[string]string{"client_address": "127.0.0.1", "protocol_state": "CONNECT"})
	}
	if n := b.abuse.unauth.sum(time.Now(), 10); n != 0 {
		t.Fatalf("health probes counted: %d", n)
	}
}

func TestAbuseLimitsManagedThroughAPI(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "boss", "superadmin", "Passw0rd-long-enough")
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	for _, bad := range []map[string]any{
		{"name": "plat1", "cidrs": "198.51.100.0/24", "limit_mode": "enforce"},                       // a mode needs a number
		{"name": "plat1", "cidrs": "198.51.100.0/24", "limit_mode": "alert", "limit_per_minute": -4}, // negative
		{"name": "plat1", "cidrs": "198.51.100.0/24", "limit_mode": "block", "limit_per_minute": 4},  // unknown mode
	} {
		if code, out := su.do("POST", "/api/v1/sources", bad); code != 400 {
			t.Fatalf("%v must be refused: %d %v", bad, code, out)
		}
	}
	code, out := su.do("POST", "/api/v1/sources", map[string]any{"name": "plat1", "cidrs": "198.51.100.0/24"})
	if code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	_, list := su.do("GET", "/api/v1/sources", nil)
	it := list["items"].([]any)[0].(map[string]any)
	if it["limit_mode"] != "none" {
		t.Fatalf("a new source must default to no limits: %v", it)
	}
	id := fmt.Sprint(int64(out["id"].(float64)))
	if code, _ := su.do("PATCH", "/api/v1/sources/"+id, map[string]any{"limit_mode": "enforce"}); code != 400 {
		t.Fatalf("enforce without a number: %d", code)
	}
	if code, o := su.do("PATCH", "/api/v1/sources/"+id, map[string]any{"limit_mode": "enforce", "limit_per_minute": 100, "limit_per_hour": 2000}); code != 200 {
		t.Fatalf("patch: %d %v", code, o)
	}
	if s := a.src.ByIP(net_ip("198.51.100.1")); s == nil || s.Mode != "enforce" || s.PerMin != 100 || s.PerHour != 2000 {
		t.Fatalf("limits must be live at once: %+v", s)
	}
	if code, _ := su.do("PATCH", "/api/v1/sources/"+id, map[string]any{"limit_mode": "none"}); code != 200 {
		t.Fatalf("switch back to none: %d", code)
	}
	if s := a.src.ByIP(net_ip("198.51.100.1")); s.Mode != "none" {
		t.Fatalf("exempt again: %+v", s)
	}
	var n int
	for i := 0; i < 50 && n < 3; i++ {
		a.db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE action LIKE 'source.%'`).Scan(&n)
		time.Sleep(40 * time.Millisecond)
	}
	if n < 3 {
		t.Fatalf("source changes must be audited: %d", n)
	}
}

func net_ip(s string) net.IP { return net.ParseIP(s) }
