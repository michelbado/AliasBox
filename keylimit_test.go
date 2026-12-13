package main

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// newKey creates a key through the API as a superadmin and returns a client that uses it.
func (a *App) newKeyClient(t *testing.T, body map[string]any) (*httpClient, int64) {
	t.Helper()
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	code, out := su.do("POST", "/api/v1/apikeys", body)
	if code != 200 {
		t.Fatalf("create key: %d %v", code, out)
	}
	k := a.newHTTP(t)
	k.bearer = out["key"].(string)
	return k, int64(out["id"].(float64))
}

func keyApp(t *testing.T) *App {
	t.Helper()
	a := newTestApp(t)
	a.addUser(t, "boss", "superadmin", "Passw0rd-long-enough")
	return a
}

func TestAPIKeyIPAllowList(t *testing.T) {
	a := keyApp(t)
	// the test client connects from 203.0.113.9
	open, _ := a.newKeyClient(t, map[string]any{"name": "open-key", "role": "integration"})
	ok, _ := a.newKeyClient(t, map[string]any{"name": "ok-key", "role": "integration", "allowed_ips": "198.51.100.0/24, 203.0.113.0/24"})
	no, _ := a.newKeyClient(t, map[string]any{"name": "no-key", "role": "integration", "allowed_ips": "198.51.100.0/24"})
	for name, c := range map[string]*httpClient{"no restriction": open, "inside the list": ok} {
		if code, _ := c.do("GET", "/api/v1/clients", nil); code != 200 {
			t.Fatalf("%s must work: %d", name, code)
		}
	}
	code, out := no.do("GET", "/api/v1/clients", nil)
	if code != 401 || strings.Contains(out["error"].(string), "address") {
		t.Fatalf("a key used from another address must look like a wrong key: %d %v", code, out)
	}
	var n int
	for i := 0; i < 50 && n == 0; i++ { // the audit writer is asynchronous
		a.db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE action='auth.key_ip_refused' AND object='no-key' AND ip='203.0.113.9'`).Scan(&n)
		time.Sleep(50 * time.Millisecond)
	}
	if n != 1 {
		t.Fatalf("the refusal must be audited, rows=%d", n)
	}
}

func TestAPIKeyHourlyWriteLimit(t *testing.T) {
	a := keyApp(t)
	k, id := a.newKeyClient(t, map[string]any{"name": "limited", "role": "integration", "write_per_hour": 3})
	mk := func(ref string) int {
		code, _ := k.do("POST", "/api/v1/clients", map[string]any{"ref": ref, "emails": []string{"real1@email.local"}})
		return code
	}
	for _, r := range []string{"c1", "c2", "c3"} {
		if code := mk(r); code != 200 {
			t.Fatalf("%s: %d", r, code)
		}
	}
	if code := mk("c4"); code != 429 {
		t.Fatalf("the 4th change in the hour must be refused with 429, got %d", code)
	}
	if code, _ := k.do("GET", "/api/v1/clients", nil); code != 200 {
		t.Fatalf("reading is never limited: %d", code)
	}
	var cnt int
	a.db.r.QueryRow(`SELECT COUNT(*) FROM clients WHERE ref='c4'`).Scan(&cnt)
	if cnt != 0 {
		t.Fatal("a refused change must not happen")
	}
	// the window slides: an hour later the key may write again
	now := time.Now()
	p := &Principal{Kind: "key", KeyID: id, KeyLimit: 3}
	if a.keyCharge(p, 1, now) {
		t.Fatal("still inside the hour")
	}
	if !a.keyCharge(p, 1, now.Add(61*time.Minute)) {
		t.Fatal("the window must slide after an hour")
	}
	// a person with a session is not limited by key rules
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	for i := 0; i < 5; i++ {
		if code, _ := su.do("POST", "/api/v1/clients", map[string]any{"ref": "u" + strconv.Itoa(i), "emails": []string{"real1@email.local"}}); code != 200 {
			t.Fatalf("session users are not limited: %d", code)
		}
	}
}

func TestAPIKeyBulkCountsOnePerClient(t *testing.T) {
	a := keyApp(t)
	k, _ := a.newKeyClient(t, map[string]any{"name": "bulker", "role": "integration", "write_per_hour": 4})
	items := func(n int) []map[string]any {
		var l []map[string]any
		for i := 0; i < n; i++ {
			l = append(l, map[string]any{"ref": "b" + strconv.Itoa(i), "emails": []string{"real1@email.local"}})
		}
		return l
	}
	code, out := k.do("POST", "/api/v1/clients/bulk", map[string]any{"items": items(5)})
	if code != 429 {
		t.Fatalf("a bulk of 5 over a limit of 4 must be refused: %d %v", code, out)
	}
	var cnt int
	a.db.r.QueryRow(`SELECT COUNT(*) FROM clients`).Scan(&cnt)
	if cnt != 0 {
		t.Fatal("nothing may be created by a refused bulk call")
	}
	if code, out := k.do("POST", "/api/v1/clients/bulk", map[string]any{"items": items(3)}); code != 200 {
		t.Fatalf("a bulk of 3 fits: %d %v", code, out)
	}
	if code, _ := k.do("POST", "/api/v1/clients/bulk", map[string]any{"items": items(2)}); code != 429 {
		t.Fatalf("3 used, 2 more would exceed 4: %d", code)
	}
}

func TestAPIKeyUnlimitedWhenZero(t *testing.T) {
	a := keyApp(t)
	k, _ := a.newKeyClient(t, map[string]any{"name": "free", "role": "integration", "write_per_hour": 0})
	for i := 0; i < 20; i++ {
		if code, _ := k.do("POST", "/api/v1/clients", map[string]any{"ref": "f" + strconv.Itoa(i), "emails": []string{"real1@email.local"}}); code != 200 {
			t.Fatalf("0 means no limit: %d", code)
		}
	}
}

// Changing the destinations of existing clients with a key is counted and shows up as an alert observation.
func TestAPIKeyDestinationChangesRaiseAlert(t *testing.T) {
	a := keyApp(t)
	a.setAlertSetting("key_changes_max", "2")
	k, id := a.newKeyClient(t, map[string]any{"name": "platform", "role": "integration", "write_per_hour": 0})
	var ids []string
	for i := 0; i < 4; i++ {
		_, out := k.do("POST", "/api/v1/clients", map[string]any{"ref": "d" + strconv.Itoa(i), "emails": []string{"real1@email.local"}})
		ids = append(ids, strconv.FormatInt(int64(out["id"].(float64)), 10))
	}
	level := func() string {
		for _, o := range a.keyChangeObs(time.Now()) {
			if o.component == "key:platform" {
				return o.level
			}
		}
		return "missing"
	}
	if level() != "ok" {
		t.Fatalf("creating clients is not a destination change: %s", level())
	}
	for i := 0; i < 3; i++ {
		if code, _ := k.do("PATCH", "/api/v1/clients/"+ids[i], map[string]any{"emails": []string{"real2@email.local"}}); code != 200 {
			t.Fatalf("patch: %d", code)
		}
	}
	if level() != "warn" {
		t.Fatalf("3 changes over a limit of 2 must warn: %s", level())
	}
	if a.keyDestChanges(id, time.Now().Add(11*time.Minute), 10) != 0 {
		t.Fatal("the 10-minute window must expire")
	}
	// deleting a client or a masked address, or renaming a masked address, also counts (delete + recreate = redirect)
	_, al := k.do("GET", "/api/v1/clients/"+ids[3]+"/aliases", nil)
	aid := strconv.FormatInt(int64(al["items"].([]any)[0].(map[string]any)["id"].(float64)), 10)
	k.do("PATCH", "/api/v1/aliases/"+aid, map[string]any{"address": "renamed-d3"})
	k.do("DELETE", "/api/v1/aliases/"+aid, nil)
	k.do("DELETE", "/api/v1/clients/"+ids[3], nil)
	if a.keyDestChanges(id, time.Now(), 10) != 6 {
		t.Fatalf("alias rename, alias delete and client delete must count: %d", a.keyDestChanges(id, time.Now(), 10))
	}
	// a rename of the client is not a destination change
	k.do("PATCH", "/api/v1/clients/"+ids[2], map[string]any{"name": "new name"})
	if a.keyDestChanges(id, time.Now(), 10) != 6 {
		t.Fatal("only destination changes count")
	}
	// the alert reaches the watcher
	obs := a.alertObservations(time.Now())
	found := false
	for _, o := range obs {
		if o.kind == "key_changes" && o.component == "key:platform" && o.level == "warn" && !strings.Contains(o.detail, "@") {
			found = true
		}
	}
	if !found {
		t.Fatalf("alert observation missing: %v", obs)
	}
}

func TestAPIKeyLimitsManagedThroughAPI(t *testing.T) {
	a := keyApp(t)
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	for _, bad := range []map[string]any{
		{"name": "key1", "role": "integration", "allowed_ips": "not-an-ip"},
		{"name": "key1", "role": "integration", "allowed_ips": "0.0.0.0/0"},
		{"name": "key1", "role": "integration", "allowed_ips": "::/0"},
		{"name": "key1", "role": "integration", "write_per_hour": -1},
	} {
		if code, out := su.do("POST", "/api/v1/apikeys", bad); code != 400 {
			t.Fatalf("%v must be refused: %d %v", bad, code, out)
		}
	}
	_, out := su.do("POST", "/api/v1/apikeys", map[string]any{"name": "key2", "role": "integration"})
	id := strconv.FormatInt(int64(out["id"].(float64)), 10)
	_, list := su.do("GET", "/api/v1/apikeys", nil)
	it := list["items"].([]any)[0].(map[string]any)
	if it["write_per_hour"].(float64) != defaultKeyWritesPerHour || it["allowed_ips"] != "" {
		t.Fatalf("defaults: %v", it)
	}
	if code, _ := su.do("PATCH", "/api/v1/apikeys/"+id, map[string]any{"allowed_ips": "203.0.113.5", "write_per_hour": 77}); code != 200 {
		t.Fatalf("patch: %d", code)
	}
	_, list = su.do("GET", "/api/v1/apikeys", nil)
	it = list["items"].([]any)[0].(map[string]any)
	if it["allowed_ips"] != "203.0.113.5" || it["write_per_hour"].(float64) != 77 {
		t.Fatalf("stored: %v", it)
	}
	if code, _ := su.do("PATCH", "/api/v1/apikeys/"+id, map[string]any{}); code != 400 {
		t.Fatalf("empty patch: %d", code)
	}
	var d string
	a.db.r.QueryRow(`SELECT detail FROM audit WHERE action='apikey.update' ORDER BY id DESC LIMIT 1`).Scan(&d)
	var m map[string]any
	json.Unmarshal([]byte(d), &m)
	if m["allowed_ips"] != "203.0.113.5" {
		t.Fatalf("audit detail: %s", d)
	}
}
