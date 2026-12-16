package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func newTestApp(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	cfg := &Config{DataDir: dir, LogDir: dir + "/log", MailLog: dir + "/mail.log", Domains: []string{"clients.example.test"},
		RetainDays: 90, SearchSecs: 20, SearchBin: "rg", CookieSecure: false, MasterKey: bytes.Repeat([]byte{7}, 32), HTTPAddr: "127.0.0.1:0"}
	mustMkdir(t, cfg.LogDir)
	db, err := openDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	au, _ := newAuditor(db, newKeys(cfg.MasterKey).audit)
	a := &App{cfg: cfg, db: db, keys: newKeys(cfg.MasterKey), audit: au, lg: newLoginLimiter(), cnt: newCounters()}
	a.src = &Sources{db: db}
	a.act = newActLog(cfg.LogDir, a.cnt)
	t.Cleanup(func() { a.act.Close(); au.Close(); db.Close() })
	return a
}

func (a *App) addSource(t *testing.T, name, cidrs string) {
	t.Helper()
	if _, err := a.db.w.Exec(`INSERT INTO sources(name,cidrs,created_at) VALUES(?,?,?)`, name, cidrs, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	a.src.Reload()
}

func (a *App) addUser(t *testing.T, name, role, pw string) {
	t.Helper()
	h, _ := bcrypt.GenerateFromPassword([]byte(pw), 4)
	if _, err := a.db.w.Exec(`INSERT INTO users(username,pass_hash,role,must_change,created_at) VALUES(?,?,?,0,?)`, name, string(h), role, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
}

// addClient inserts a client straight into the DB (bypassing the API) with the given destinations and aliases.
func (a *App) addClient(t *testing.T, ref string, emails []string, aliases ...string) int64 {
	t.Helper()
	now := time.Now().Unix()
	tx, _ := a.db.w.Begin()
	res, err := tx.Exec(`INSERT INTO clients(ref,name,created_at,updated_at) VALUES(?,?,?,?)`, ref, "Name "+ref, now, now)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	if err := setEmails(tx, a.keys, id, emails); err != nil {
		t.Fatal(err)
	}
	for _, al := range aliases {
		if _, err := tx.Exec(`INSERT INTO aliases(address,client_id,created_at,updated_at) VALUES(?,?,?,?)`, al, id, now, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

// httpClient drives the real handler stack with a cookie jar-like helper.
type httpClient struct {
	t      *testing.T
	h      http.Handler
	cookie *http.Cookie
	bearer string
}

func (a *App) newHTTP(t *testing.T) *httpClient {
	return &httpClient{t: t, h: a.newHTTPServer().Handler}
}

func (c *httpClient) do(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AliasBox", "1")
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, req)
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == sessionCookie && ck.Value != "" {
			c.cookie = ck
		}
	}
	var out map[string]any
	json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (c *httpClient) login(user, pw string) {
	c.t.Helper()
	if code, out := c.do("POST", "/api/v1/auth/login", map[string]string{"username": user, "password": pw}); code != 200 {
		c.t.Fatalf("login %s: %d %v", user, code, out)
	}
}

func mustMkdir(t *testing.T, d string) {
	t.Helper()
	if err := osMkdirAll(d); err != nil {
		t.Fatal(err)
	}
}

func contains(s string, subs ...string) bool {
	for _, x := range subs {
		if !strings.Contains(s, x) {
			return false
		}
	}
	return true
}
