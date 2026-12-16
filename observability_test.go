package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func readAccessLog(t *testing.T, a *App) string {
	t.Helper()
	time.Sleep(700 * time.Millisecond) // writer flushes every 500 ms
	b, _ := os.ReadFile(filepath.Join(a.cfg.LogDir, "access-"+time.Now().UTC().Format("2006-01-02")+".jsonl"))
	return string(b)
}

func TestAccessLogRecordsStatusActorAndNeverTheQuery(t *testing.T) {
	a := newTestApp(t)
	a.acc = newAccessLog(a.cfg.LogDir)
	t.Cleanup(a.acc.Close)
	a.addUser(t, "root", "superadmin", pw1)
	c := a.newHTTP(t)

	c.do("GET", "/api/v1/clients", nil) // 401, nobody logged in
	c.login("root", pw1)
	c.do("GET", "/api/v1/clients?q=real1@email.local", nil) // 200, the query holds an address
	c.do("GET", "/api/v1/nothing-here", nil)                // 404 (static file handler)
	// a handler that fails: must be logged with its status
	boom := a.withAccessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/boom?token=secret", nil)
	req.RemoteAddr = "198.51.100.7:1234"
	boom.ServeHTTP(rec, req)

	got := readAccessLog(t, a)
	for _, want := range []string{
		`"method":"GET","path":"/api/v1/clients","status":401`,
		`"actor":"root","method":"GET","path":"/api/v1/clients","status":200`,
		`"actor":"root","method":"POST","path":"/api/v1/auth/login"`,
		`"status":404`,
		`"ip":"198.51.100.7"`, `"path":"/api/v1/boom","status":503`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("access log is missing %s\n%s", want, got)
		}
	}
	for _, bad := range []string{"real1@email.local", "token=secret", "secret", pw1} {
		if strings.Contains(got, bad) {
			t.Errorf("access log must never contain %q:\n%s", bad, got)
		}
	}
	if metrics.http[5].Load() == 0 || metrics.http[4].Load() == 0 {
		t.Errorf("status classes were not counted: 4xx=%d 5xx=%d", metrics.http[4].Load(), metrics.http[5].Load())
	}
}

func TestAccessLogFilesAreCompressedAndExpiredLikeActivityLogs(t *testing.T) {
	dir := t.TempDir()
	day := func(back int) string { return time.Now().UTC().AddDate(0, 0, -back).Format("2006-01-02") }
	for _, d := range []int{0, 5, 100} {
		os.WriteFile(filepath.Join(dir, "access-"+day(d)+".jsonl"), []byte(`{"x":1}`+"\n"), 0o640)
	}
	maintainActLogs(dir, 90, 3)
	exists := func(n string) bool { _, err := os.Stat(filepath.Join(dir, n)); return err == nil }
	if !exists("access-"+day(0)+".jsonl") || exists("access-"+day(0)+".jsonl.gz") {
		t.Error("today's access log must stay plain")
	}
	if !exists("access-"+day(5)+".jsonl.gz") || exists("access-"+day(5)+".jsonl") {
		t.Error("an old access log must be gzipped")
	}
	if exists("access-"+day(100)+".jsonl") || exists("access-"+day(100)+".jsonl.gz") {
		t.Error("an access log past retention must be deleted")
	}
}

func TestMetricsRequireAuthAndExposeNoClientData(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	a.addUser(t, "boss", "admin", pw1)
	a.addUser(t, "aud", "auditor", pw1)
	a.addClient(t, "ref-9912", []string{"real1@email.local", "real2@email.local"}, "mask1@clients.example.test")
	totalsCache.Store(nil) // the totals cache is process-wide; other tests may have filled it
	a.cnt.Add("mail.relayed")
	metrics.mapLat.Observe(2 * time.Millisecond)

	anon := a.newHTTP(t)
	if code, _ := anon.do("GET", "/metrics", nil); code != 401 {
		t.Fatalf("anonymous /metrics must be refused, got %d", code)
	}
	root := a.newHTTP(t)
	root.login("root", pw1)
	_, k := root.do("POST", "/api/v1/apikeys", map[string]string{"name": "prom", "role": "monitor"})
	monKey, _ := k["key"].(string)
	_, k = root.do("POST", "/api/v1/apikeys", map[string]string{"name": "sender", "role": "integration"})
	intKey, _ := k["key"].(string)
	if monKey == "" || intKey == "" {
		t.Fatalf("keys not created: %v", k)
	}
	if code, _ := root.do("POST", "/api/v1/users", map[string]string{"username": "mon-user", "role": "monitor", "password": "another-long-password-1"}); code != 400 {
		t.Errorf("monitor is a key-only role, creating a UI user with it must fail, got %d", code)
	}

	for _, who := range []string{"boss", "aud"} {
		c := a.newHTTP(t)
		c.login(who, pw1)
		if code, _ := c.do("GET", "/metrics", nil); code != 403 {
			t.Errorf("%s must not read /metrics, got %d", who, code)
		}
	}
	ik := a.newHTTP(t)
	ik.bearer = intKey
	if code, _ := ik.do("GET", "/metrics", nil); code != 403 {
		t.Errorf("a sending system integration key must not read /metrics, got %d", code)
	}

	// the monitoring key reads /metrics and nothing else
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.RemoteAddr = "203.0.113.9:1"
	req.Header.Set("Authorization", "Bearer "+monKey)
	rec := httptest.NewRecorder()
	a.newHTTPServer().Handler.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("monitor key: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	for _, want := range []string{"aliasbox_build_info", `aliasbox_mail_events_total{action="mail.relayed"} 1`, "aliasbox_socketmap_lookup_seconds_bucket", "aliasbox_policy_decision_seconds_count",
		`aliasbox_disk_free_bytes{dir="data"}`, `aliasbox_disk_free_bytes{dir="log"}`, "aliasbox_db_size_bytes", "aliasbox_goroutines", "aliasbox_queue_up", "aliasbox_clients 1", "aliasbox_http_requests_total", "aliasbox_audit_events_suppressed_total"} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics is missing %q", want)
		}
	}
	for _, leak := range []string{"real1@email.local", "ref-9912", "mask1", a.cfg.DataDir, a.cfg.LogDir, "example.test"} {
		if strings.Contains(body, leak) {
			t.Errorf("/metrics must not contain %q", leak)
		}
	}
	mk := a.newHTTP(t)
	mk.bearer = monKey
	for _, path := range []string{"/api/v1/clients", "/api/v1/queue", "/api/v1/logs/search?q=x", "/api/v1/audit", "/api/v1/stats"} {
		if code, _ := mk.do("GET", path, nil); code != 403 {
			t.Errorf("monitor key must not read %s, got %d", path, code)
		}
	}
}

func TestHistogramBucketsAreCumulative(t *testing.T) {
	var h Hist
	for _, d := range []time.Duration{100 * time.Microsecond, 2 * time.Millisecond, 2 * time.Millisecond, 40 * time.Millisecond, 3 * time.Second} {
		h.Observe(d)
	}
	var p prom
	p.hist("x", "help", &h)
	out := p.b.String()
	for _, want := range []string{`x_bucket{le="0.0005"} 1`, `x_bucket{le="0.0025"} 3`, `x_bucket{le="0.05"} 4`, `x_bucket{le="1"} 4`, `x_bucket{le="+Inf"} 5`, "x_count 5"} {
		if !strings.Contains(out, want) {
			t.Errorf("histogram output is missing %q:\n%s", want, out)
		}
	}
}
