package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const pw1 = "correct-horse-battery-1"

func TestAPIRolesAndMasking(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	a.addUser(t, "boss", "admin", pw1)
	a.addUser(t, "aud", "auditor", pw1)
	sa := a.newHTTP(t)
	sa.login("root", pw1)

	code, out := sa.do("POST", "/api/v1/clients", map[string]any{"ref": "123", "name": "N", "emails": []string{"real1@email.local", "real2@email.local"}})
	if code != 200 || out["emails_full"] != true {
		t.Fatalf("create: %d %v", code, out)
	}
	id := int(out["id"].(float64))

	adm := a.newHTTP(t)
	adm.login("boss", pw1)
	if _, o := adm.do("GET", fmt.Sprintf("/api/v1/clients/%d", id), nil); o["emails_full"] != true || o["emails"].([]any)[0] != "real1@email.local" {
		t.Errorf("admin must see real addresses: %v", o)
	}
	aud := a.newHTTP(t)
	aud.login("aud", pw1)
	if _, o := aud.do("GET", fmt.Sprintf("/api/v1/clients/%d", id), nil); o["emails_full"] != false || o["emails"].([]any)[0] != "r***@email.local" {
		t.Errorf("auditor must only see masked addresses: %v", o)
	}
	if _, o := aud.do("GET", "/api/v1/clients?q=123", nil); strings.Contains(fmt.Sprint(o), "real1") {
		t.Errorf("list leaked real address to auditor: %v", o)
	}
	if code, _ := aud.do("PATCH", fmt.Sprintf("/api/v1/clients/%d", id), map[string]any{"disabled": true}); code != 403 {
		t.Errorf("auditor write must be 403, got %d", code)
	}
	if code, _ := aud.do("GET", "/api/v1/users", nil); code != 403 {
		t.Errorf("auditor users must be 403, got %d", code)
	}
	if code, _ := aud.do("GET", "/api/v1/audit", nil); code != 200 {
		t.Errorf("auditor reads audit: %d", code)
	}
	if code, _ := adm.do("GET", "/api/v1/audit", nil); code != 403 {
		t.Errorf("admin must not read admin audit log, got %d", code)
	}
	if code, _ := adm.do("GET", "/api/v1/logs/search?q=real1", nil); code != 200 {
		t.Errorf("admin log search: %d", code)
	}

	// integration API key: may manage clients, cannot reveal addresses or touch users
	_, k := sa.do("POST", "/api/v1/apikeys", map[string]any{"name": "platform-key"})
	key := a.newHTTP(t)
	key.bearer = k["key"].(string)
	code, o := key.do("POST", "/api/v1/clients", map[string]any{"ref": "456", "emails": []string{"x.y@example.com"}})
	if code != 200 || o["emails_full"] != false {
		t.Errorf("integration create: %d %v", code, o)
	}
	if code, _ := key.do("GET", "/api/v1/users", nil); code != 403 {
		t.Errorf("integration users must be 403, got %d", code)
	}
	if code, _ := (&httpClient{t: t, h: key.h}).do("GET", "/api/v1/clients", nil); code != 401 {
		t.Errorf("anonymous must be 401, got %d", code)
	}
	// every denial and every change is in the audit trail
	if r, _ := a.audit.Verify(); !r.OK || r.Rows < 5 {
		t.Errorf("audit: %+v", r)
	}
}

func TestForcedPasswordChangeBlocksEverythingElse(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	sa := a.newHTTP(t)
	sa.login("root", pw1)
	if code, _ := sa.do("POST", "/api/v1/users", map[string]any{"username": "newbie", "role": "admin", "password": "temporary-pass-123"}); code != 200 {
		t.Fatal("create user")
	}
	nb := a.newHTTP(t)
	nb.login("newbie", "temporary-pass-123")
	if code, _ := nb.do("GET", "/api/v1/clients", nil); code != 403 {
		t.Errorf("must be blocked until password changed, got %d", code)
	}
	if code, _ := nb.do("POST", "/api/v1/me/password", map[string]any{"current": "temporary-pass-123", "new": "short"}); code != 400 {
		t.Errorf("weak password accepted: %d", code)
	}
	if code, _ := nb.do("POST", "/api/v1/me/password", map[string]any{"current": "temporary-pass-123", "new": "a-brand-new-passphrase"}); code != 200 {
		t.Fatal("change password")
	}
	if code, _ := nb.do("GET", "/api/v1/clients", nil); code != 200 {
		t.Errorf("after change: %d", code)
	}
}

func TestLoginThrottleAndCSRFHeader(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	c := a.newHTTP(t)
	for i := 0; i < 8; i++ {
		c.do("POST", "/api/v1/auth/login", map[string]string{"username": "root", "password": "wrong-wrong-wrong"})
	}
	if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "root", "password": pw1}); code != 429 {
		t.Errorf("brute force not throttled: %d", code)
	}
	b := a.newHTTP(t)
	a.lg = newLoginLimiter()
	b.login("root", pw1)
	// cookie auth without the custom header must fail for state changes (CSRF)
	req := b
	req.h = a.newHTTPServer().Handler
	rec := newReq(b, "PATCH", "/api/v1/clients/1", false)
	if rec != 401 {
		t.Errorf("state change without X-AliasBox header must be rejected, got %d", rec)
	}
}

func TestClientSearchModesAndKeysetPaging(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	for i := 1; i <= 300; i++ {
		a.addClient(t, fmt.Sprintf("ref%03d", i), []string{fmt.Sprintf("user%03d@gmail.com", i)}, fmt.Sprintf("a%03d@clients.example.test", i), fmt.Sprintf("b%03d@clients.example.test", i))
	}
	a.db.w.Exec(`UPDATE clients SET disabled=1 WHERE id%10=0`)
	c := a.newHTTP(t)
	c.login("root", pw1)

	ids := func(o map[string]any) []int {
		var r []int
		for _, it := range o["items"].([]any) {
			r = append(r, int(it.(map[string]any)["id"].(float64)))
		}
		return r
	}
	// keyset paging: no gaps, no duplicates, strictly descending
	seen := map[int]bool{}
	after, pages, last := 0, 0, 1<<30
	for {
		path := "/api/v1/clients?limit=50"
		if after > 0 {
			path += "&after_id=" + strconv.Itoa(after)
		}
		_, o := c.do("GET", path, nil)
		for _, id := range ids(o) {
			if seen[id] || id >= last {
				t.Fatalf("duplicate/unordered id %d", id)
			}
			seen[id], last = true, id
		}
		pages++
		if o["has_more"] != true {
			break
		}
		after = int(o["next_after_id"].(float64))
	}
	if len(seen) != 300 || pages != 6 {
		t.Errorf("paging: %d rows in %d pages", len(seen), pages)
	}
	search := func(q string) []int {
		_, o := c.do("GET", "/api/v1/clients?limit=200&q="+q, nil)
		return ids(o)
	}
	cases := map[string]int{
		"a007@clients.example.test": 1,  // exact masked address
		"a01":                       10, // alias prefix (a010..a019)
		"b2@":                       0,  // trailing @ = alias prefix "b2@" matches nothing
		"ref15":                     10, // ref prefix
		"name%20ref299":             1,  // name prefix
		"user042@gmail.com":         1,  // exact real address (blind index)
		"USER042@GMAIL.COM":         1,  // case-insensitive
		"user04":                    0,  // real addresses are encrypted: no substring search
		"zzz":                       0,
	}
	for q, want := range cases {
		if got := len(search(q)); got != want {
			t.Errorf("search %q: %d results, want %d", q, got, want)
		}
	}
	if code, _ := c.do("GET", "/api/v1/clients?q=a", nil); code != 400 {
		t.Errorf("1-char search must be refused, got %d", code)
	}
	if _, o := c.do("GET", "/api/v1/clients?status=disabled&limit=200", nil); len(ids(o)) != 30 {
		t.Errorf("status filter: %d", len(ids(o)))
	}
	if _, o := c.do("GET", "/api/v1/clients?limit=5", nil); len(o["items"].([]any)[0].(map[string]any)["aliases"].([]any)) != 2 {
		t.Error("list rows must carry their aliases")
	}
}

func TestBulkImportIsAtomicAndValidated(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	c := a.newHTTP(t)
	c.login("root", pw1)
	items := []map[string]any{
		{"ref": "b1", "emails": []string{"b1@gmail.com"}},
		{"ref": "b2", "emails": []string{"b2@gmail.com", "b2@hotmail.com"}, "aliases": []string{"b2a", "b2b"}},
	}
	if code, o := c.do("POST", "/api/v1/clients/bulk", map[string]any{"items": items}); code != 200 || o["created"] != float64(2) {
		t.Fatalf("bulk: %d %v", code, o)
	}
	dup := []map[string]any{{"ref": "b3", "emails": []string{"b3@gmail.com"}}, {"ref": "b1", "emails": []string{"x@gmail.com"}}}
	if code, _ := c.do("POST", "/api/v1/clients/bulk", map[string]any{"items": dup}); code != 409 {
		t.Errorf("duplicate ref must fail with 409, got %d", code)
	}
	if code, o := c.do("GET", "/api/v1/clients?q=b3", nil); code != 200 || len(o["items"].([]any)) != 0 {
		t.Errorf("failed batch must not be partially applied: %v", o)
	}
	if code, o := c.do("POST", "/api/v1/clients/bulk", map[string]any{"items": dup, "skip_existing": true}); code != 200 || o["created"] != float64(1) || o["skipped"] != float64(1) {
		t.Errorf("skip_existing: %d %v", code, o)
	}
	loop := []map[string]any{{"ref": "loop", "emails": []string{"x@clients.example.test"}}}
	if code, _ := c.do("POST", "/api/v1/clients/bulk", map[string]any{"items": loop}); code != 400 {
		t.Errorf("destination on our own masking domain (mail loop) must be refused, got %d", code)
	}
	var many []map[string]any
	for i := 0; i < 5001; i++ {
		many = append(many, map[string]any{"ref": "r" + strconv.Itoa(i)})
	}
	if code, _ := c.do("POST", "/api/v1/clients/bulk", map[string]any{"items": many}); code != 400 {
		t.Errorf("oversized batch must be refused, got %d", code)
	}
}

func TestDisablingClientRoutesToDiscardImmediately(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	c := a.newHTTP(t)
	c.login("root", pw1)
	_, o := c.do("POST", "/api/v1/clients", map[string]any{"ref": "9", "emails": []string{"nine@gmail.com"}})
	id := int(o["id"].(float64))
	if got := a.mapReply("alias 9@clients.example.test"); got != "OK nine@gmail.com" {
		t.Fatalf("active: %s", got)
	}
	a.cfg.PostfixConfigDir = "/nonexistent" // queue tools unavailable: disabling must still succeed
	if code, _ := c.do("PATCH", "/api/v1/clients/"+strconv.Itoa(id), map[string]any{"disabled": true}); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	if got := a.mapReply("alias 9@clients.example.test"); got != "OK "+discardAddr {
		t.Errorf("disabled: %s", got)
	}
	c.do("PATCH", "/api/v1/clients/"+strconv.Itoa(id), map[string]any{"disabled": false})
	if got := a.mapReply("alias 9@clients.example.test"); got != "OK nine@gmail.com" {
		t.Errorf("re-enabled: %s", got)
	}
}

// Set ALIASBOX_SCALE=1000000 to run the full-size check (about a minute); the default keeps CI quick.
func TestSearchStaysFastWithMillionsOfRows(t *testing.T) {
	n := 200000
	if v, err := strconv.Atoi(os.Getenv("ALIASBOX_SCALE")); err == nil {
		n = v
	}
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	tx, _ := a.db.w.Begin()
	now := time.Now().Unix()
	cs, _ := tx.Prepare(`INSERT INTO clients(ref,name,created_at,updated_at) VALUES(?,?,?,?)`)
	as, _ := tx.Prepare(`INSERT INTO aliases(address,client_id,created_at,updated_at) VALUES(?,?,?,?)`)
	es, _ := tx.Prepare(`INSERT INTO client_emails(client_id,email_enc,email_idx,position) VALUES(?,?,?,0)`)
	for i := 1; i <= n; i++ {
		res, _ := cs.Exec("c"+strconv.Itoa(i), "Client Number "+strconv.Itoa(i), now, now)
		id, _ := res.LastInsertId()
		as.Exec(fmt.Sprintf("%d@clients.example.test", i), id, now, now)
		em := fmt.Sprintf("real%d@gmail.com", i)
		es.Exec(id, a.keys.sealEmail(em), a.keys.blindIndex(em))
	}
	tx.Commit()
	a.db.w.Exec(`ANALYZE`)
	c := a.newHTTP(t)
	c.login("root", pw1)
	mid := n / 2
	timed := map[string]string{
		"first page":       "/api/v1/clients?limit=50",
		"deep keyset page": "/api/v1/clients?limit=50&after_id=" + strconv.Itoa(mid),
		"exact alias":      fmt.Sprintf("/api/v1/clients?q=%d@clients.example.test", mid),
		"alias prefix":     fmt.Sprintf("/api/v1/clients?q=%d", mid/10),
		"exact real email": fmt.Sprintf("/api/v1/clients?q=real%d@gmail.com", mid),
		"ref prefix":       fmt.Sprintf("/api/v1/clients?q=c%d", mid/100),
		"name prefix":      "/api/v1/clients?q=client%20number%201234",
		"disabled filter":  "/api/v1/clients?status=disabled",
		"stats":            "/api/v1/stats",
	}
	for name, path := range timed {
		st := time.Now()
		code, o := c.do("GET", path, nil)
		d := time.Since(st)
		t.Logf("%-18s %6.1f ms  (%d rows in db)", name, float64(d.Microseconds())/1000, n)
		if code != 200 {
			t.Errorf("%s: %d %v", name, code, o)
		}
		if d > 750*time.Millisecond {
			t.Errorf("%s took %v (>750ms): not index-backed?", name, d)
		}
	}
	if t0 := time.Now(); true {
		for i := 0; i < 2000; i++ { // what Postfix does per recipient
			if a.mapReply(fmt.Sprintf("alias %d@clients.example.test", 1+(i*97)%n)) == "NOTFOUND " {
				t.Fatal("lookup missed")
			}
		}
		t.Logf("socketmap lookup: %.3f ms each", float64(time.Since(t0).Microseconds())/2000/1000)
	}
}
