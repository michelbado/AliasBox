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
