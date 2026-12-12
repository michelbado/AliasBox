package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// healthApp = a test app whose socketmap/policy listeners and "SMTP port" really exist on loopback.
func healthApp(t *testing.T) (a *App, mapLn, polLn, smtpLn net.Listener) {
	t.Helper()
	a = newTestApp(t)
	listen := func() net.Listener {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	mapLn, polLn, smtpLn = listen(), listen(), listen()
	go a.serveMap(mapLn)
	go a.servePolicy(polLn)
	go func() { // a stand-in for Postfix port 25: accept and hang up
		for {
			c, err := smtpLn.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	a.cfg.MapAddr, a.cfg.PolicyAddr, a.cfg.SMTPCheck = mapLn.Addr().String(), polLn.Addr().String(), smtpLn.Addr().String()
	a.cfg.Domains = []string{"clients.example.test"}
	return
}

// fakePostqueue puts a "postqueue" first on PATH that prints one deferred message that arrived ageSecs ago.
func fakePostqueue(t *testing.T, ageSecs int64) {
	t.Helper()
	dir := t.TempDir()
	line := fmt.Sprintf(`{"queue_name":"deferred","queue_id":"ABC123DEF0","arrival_time":%d,"message_size":100,"sender":"real1@email.local","recipients":[{"address":"real2@email.local","delay_reason":"connect to relay refused"}]}`, time.Now().Unix()-ageSecs)
	os.WriteFile(filepath.Join(dir, "postqueue"), []byte("#!/bin/sh\necho '"+line+"'\n"), 0o755)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	qcMu.Lock()
	qcCache = nil
	qcMu.Unlock()
}

func comp(rep map[string]any, name string) (status, detail string) {
	for _, c := range rep["components"].([]any) {
		m := c.(map[string]any)
		if m["name"] == name {
			return m["status"].(string), m["detail"].(string)
		}
	}
	return "missing", ""
}

func TestHealthzIsMinimalAndTracksTheMailPathComponents(t *testing.T) {
	a, _, polLn, _ := healthApp(t)
	c := a.newHTTP(t)
	code, out := c.do("GET", "/healthz", nil)
	if code != 200 || out["ok"] != true || len(out) != 1 {
		t.Fatalf("healthy: want exactly {ok:true}, got %d %v", code, out)
	}
	polLn.Close() // Postfix could no longer check senders
	code, out = c.do("GET", "/healthz", nil)
	if code != 503 || out["ok"] != false || len(out) != 1 {
		t.Fatalf("policy listener down: want 503 {ok:false}, got %d %v", code, out)
	}
}

func TestHealthDetailReportsEveryComponentAndIsAuthenticated(t *testing.T) {
	a, mapLn, _, smtpLn := healthApp(t)
	fakePostqueue(t, 5*3600) // a message stuck for 5 hours
	a.addUser(t, "aud", "auditor", pw1)
	a.addUser(t, "root", "superadmin", pw1)
	for i := 0; i < 30; i++ { // 70% of the last hour's relay outcomes are failures
		a.cnt.Add("mail.deferred")
	}
	for i := 0; i < 10; i++ {
		a.cnt.Add("mail.relayed")
	}
	totalsCache.Store(nil)

	if code, _ := a.newHTTP(t).do("GET", "/api/v1/health", nil); code != 401 {
		t.Fatalf("anonymous health detail must be refused, got %d", code)
	}
	root := a.newHTTP(t)
	root.login("root", pw1)
	_, k := root.do("POST", "/api/v1/apikeys", map[string]string{"name": "plat", "role": "integration"})
	ik := a.newHTTP(t)
	ik.bearer = k["key"].(string)
	if code, _ := ik.do("GET", "/api/v1/health", nil); code != 403 {
		t.Errorf("an integration key must not read health detail, got %d", code)
	}

	aud := a.newHTTP(t)
	aud.login("aud", pw1)
	code, rep := aud.do("GET", "/api/v1/health", nil)
	if code != 200 {
		t.Fatalf("auditor health: %d %v", code, rep)
	}
	for _, name := range []string{"api", "database", "socketmap", "policy", "postfix_smtp", "postfix_queue", "relay", "disk_data", "disk_log", "logs", "process"} {
		if s, _ := comp(rep, name); s == "missing" {
			t.Errorf("component %q is not reported", name)
		}
	}
	for _, name := range []string{"database", "socketmap", "policy", "postfix_smtp"} {
		if s, d := comp(rep, name); s != "ok" {
			t.Errorf("%s should be ok, got %s: %s", name, s, d)
		}
	}
	if s, d := comp(rep, "postfix_queue"); s != "crit" || !strings.Contains(d, "oldest 5.0 h") {
		t.Errorf("a 5 hour old queue must be critical: %s %q", s, d)
	}
	if s, d := comp(rep, "relay"); s != "crit" || !strings.Contains(d, "75%") {
		t.Errorf("75%% relay failures must be critical: %s %q", s, d)
	}
	if rep["status"] != "crit" {
		t.Errorf("overall status must be the worst component, got %v", rep["status"])
	}
	// nothing sensitive in the report
	all := fmt.Sprint(rep)
	for _, leak := range []string{"real1@email.local", "real2@email.local", a.cfg.DataDir, a.cfg.LogDir, "connect to relay refused"} {
		if strings.Contains(all, leak) {
			t.Errorf("health detail must not contain %q: %s", leak, all)
		}
	}

	// components going down are detected
	mapLn.Close()
	smtpLn.Close()
	_, rep = aud.do("GET", "/api/v1/health", nil)
	if s, _ := comp(rep, "socketmap"); s != "crit" {
		t.Errorf("socketmap down must be critical, got %s", s)
	}
	if s, _ := comp(rep, "postfix_smtp"); s != "crit" {
		t.Errorf("Postfix SMTP down must be critical, got %s", s)
	}
}

func TestHealthQueueUnreadableIsCriticalAndFreshQueueIsOK(t *testing.T) {
	a, _, _, _ := healthApp(t)
	fakePostqueue(t, 60)
	if s, d := a.checkQueue().Status, a.checkQueue().Detail; s != "ok" || !strings.Contains(d, "1 queued") {
		t.Errorf("fresh queue: %s %q", s, d)
	}
	a.cfg.PostfixConfigDir = "/nonexistent-postfix-config"
	t.Setenv("PATH", t.TempDir()) // no fake postqueue on PATH: the real /usr/sbin/postqueue is run with the missing config dir and fails
	qcMu.Lock()
	qcCache = nil
	qcMu.Unlock()
	if s := a.checkQueue().Status; s != "crit" {
		t.Errorf("unreadable queue must be critical, got %s", s)
	}
}

func TestOwnHealthProbeOfPort25IsNotLoggedAsAnAttack(t *testing.T) {
	a := newTestApp(t)
	// Postfix reports our own TCP connect to port 25 as a CONNECT from loopback that is no allowed source
	if got := a.policyDecide(map[string]string{"client_address": "127.0.0.1", "protocol_state": "CONNECT"}); !strings.HasPrefix(got, "550") {
		t.Fatalf("loopback that is not an allowed source is still refused, got %q", got)
	}
	if n := a.cnt.Since(time.Hour)["mail.rejected_unauthorized"]; n != 0 {
		t.Errorf("our own probe must not count as an unauthorized sender (%d)", n)
	}
	// a real outside client is still logged
	a.policyDecide(map[string]string{"client_address": "203.0.113.50", "protocol_state": "CONNECT"})
	if n := a.cnt.Since(time.Hour)["mail.rejected_unauthorized"]; n != 1 {
		t.Errorf("an unauthorized outside client must be logged, got %d", n)
	}
}
