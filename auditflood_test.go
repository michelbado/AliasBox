package main

import (
	"bytes"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Security review #3 (C-054): every failed or blocked login wrote a permanent audit row, so an unauthenticated
// caller could grow the audit table (and the hash chain that may never be pruned) without limit, and a 1 MB
// "username" went into the row twice.

func auditCount(t *testing.T, a *App, where string, args ...any) int {
	t.Helper()
	a.audit.LogSync(Event{Kind: "admin", Actor: "test", IP: "-", Action: "test.barrier"}) // the writer is FIFO: everything before it is stored
	var n int
	if err := a.db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE `+where, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestFailedLoginsFromOneIPCannotFloodTheAuditTable(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	c := a.newHTTP(t)
	for i := 0; i < 400; i++ { // blocked after 8 failures, then 392 blocked attempts
		c.do("POST", "/api/v1/auth/login", map[string]string{"username": fmt.Sprintf("guess%d", i%7), "password": "wrong-password-1"})
	}
	rows := auditCount(t, a, `action IN ('auth.login_failed','auth.login_blocked')`)
	if rows > 5 {
		t.Errorf("400 attempts from one IP stored %d audit rows; the limit is 5 per IP and window", rows)
	}
	if rows < 3 {
		t.Errorf("the first failures of an IP must still be audited, got %d rows", rows)
	}
	if n := metrics.auditSuppressed.Load(); n < 300 {
		t.Errorf("suppressed attempts must be counted for /metrics, got %d", n)
	}
	// a genuine user can still sign in later from another address and that IS audited
	req := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader([]byte(`{"username":"root","password":"`+pw1+`"}`)))
	req.RemoteAddr = "198.51.100.77:4000"
	rec := httptest.NewRecorder()
	a.newHTTPServer().Handler.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("login of the real user: %d %s", rec.Code, rec.Body.String())
	}
	if auditCount(t, a, `action='auth.login' AND actor='root'`) != 1 {
		t.Error("successful logins must always be audited")
	}
}

func TestLoginInputCannotBloatTheAuditTableOrTheThrottleMemory(t *testing.T) {
	a := newTestApp(t)
	c := a.newHTTP(t)
	huge := strings.Repeat("A", 900_000)
	if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"username": huge, "password": "x"}); code != 400 && code != 401 {
		t.Errorf("an oversized login body must be refused, got %d", code)
	}
	if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"username": strings.Repeat("B", 5000), "password": "x"}); code != 401 {
		t.Errorf("a long username is just a failed login, got %d", code)
	}
	var maxLen int
	a.audit.LogSync(Event{Kind: "admin", Actor: "test", IP: "-", Action: "test.barrier"})
	a.db.r.QueryRow(`SELECT COALESCE(MAX(LENGTH(actor)+LENGTH(object)),0) FROM audit WHERE action LIKE 'auth.login%'`).Scan(&maxLen)
	if maxLen > 200 {
		t.Errorf("audit rows must store a bounded username, got %d bytes of actor+object", maxLen)
	}
	a.lg.mu.Lock()
	defer a.lg.mu.Unlock()
	for k := range a.lg.m {
		if len(k) > 200 {
			t.Errorf("throttle key of %d bytes kept in memory", len(k))
		}
	}
}

func TestAuditLimiterCapsPerIPAndGloballyAndReportsWhatItSuppressed(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	l := &auditLimiter{now: func() time.Time { return now }}
	count := func(ip string, n int) (allowed int, sums []auditSummary) {
		for i := 0; i < n; i++ {
			ok, s := l.allow(ip)
			if ok {
				allowed++
			}
			sums = append(sums, s...)
		}
		return
	}
	if got, _ := count("203.0.113.1", 50); got != 5 {
		t.Errorf("per IP: want 5 rows per window, got %d", got)
	}
	if got, _ := count("203.0.113.2", 3); got != 3 {
		t.Errorf("another IP has its own budget, got %d", got)
	}
	// a botnet: 1000 different addresses, one failure each, within the same minute
	total := 0
	for i := 0; i < 1000; i++ {
		if ok, _ := l.allow(fmt.Sprintf("10.1.%d.%d", i/250, i%250)); ok {
			total++
		}
	}
	if total > 100 {
		t.Errorf("global cap is 100 rows per minute, got %d more", total)
	}
	// when the window ends the suppressed attempts are reported in ONE summary row per IP / for the global cap
	now = now.Add(11 * time.Minute)
	_, sums := count("203.0.113.1", 1)
	var ipSum, globalSum int
	for _, s := range sums {
		switch {
		case s.IP == "203.0.113.1" && s.Count == 45:
			ipSum++
		case s.IP == "-" && s.Count > 800:
			globalSum++
		}
	}
	if ipSum != 1 || globalSum != 1 {
		t.Errorf("want one per-IP summary (45 suppressed) and one global summary, got %+v", sums)
	}
	// memory stays bounded: a million distinct IPs leave a bounded map
	for i := 0; i < 200_000; i++ {
		now = now.Add(time.Millisecond)
		l.allow(fmt.Sprintf("2001:db8::%x", i))
	}
	if len(l.per) > 60_000 {
		t.Errorf("limiter map grew to %d entries", len(l.per))
	}
}
