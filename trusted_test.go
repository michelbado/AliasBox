package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"testing"
)

// Trusted login addresses (B-032 / C-055): addresses on the list are never locked out by the login throttle, so
// outsiders cannot keep the admin out by failing logins for the admin's username. They still need the right
// username and password.

func loginFrom(t *testing.T, a *App, ip, user, pw string) int {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"username": user, "password": pw})
	req := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(b))
	req.RemoteAddr = net.JoinHostPort(ip, "40000")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	a.newHTTPServer().Handler.ServeHTTP(rec, req)
	return rec.Code
}

func TestTrustedAddressesCanSignInWhileBlockedAndNeverLockAnyoneOut(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	a.addUser(t, "aud", "auditor", pw1)
	sa := a.newHTTP(t)
	sa.login("root", pw1)
	code, out := sa.do("POST", "/api/v1/trusted-logins", map[string]string{"name": "head-office", "cidrs": "192.0.2.0/24, 2001:db8:1::/48"})
	if code != 200 {
		t.Fatalf("create trusted entry: %d %v", code, out)
	}
	id := int(out["id"].(float64))

	// an outsider fails 8 times for "root": that user name from his address is blocked, even for the right password
	for i := 0; i < 8; i++ {
		if c := loginFrom(t, a, "198.51.100.50", "root", "wrong-password-1"); c != 401 {
			t.Fatalf("failure %d: want 401, got %d", i+1, c)
		}
	}
	if c := loginFrom(t, a, "198.51.100.50", "root", pw1); c != 429 {
		t.Fatalf("blocked outsider with the right password: want 429, got %d", c)
	}
	if c := loginFrom(t, a, "198.51.100.99", "root", pw1); c != 200 {
		t.Fatalf("B-032: failures from one address must not lock the user for everybody else: want 200, got %d", c)
	}
	// ... but the admin at a trusted address signs in (IPv4 and IPv6 ranges)
	if c := loginFrom(t, a, "192.0.2.10", "root", pw1); c != 200 {
		t.Errorf("trusted IPv4 address with the right password while the username is blocked: want 200, got %d", c)
	}
	if c := loginFrom(t, a, "2001:db8:1::77", "root", pw1); c != 200 {
		t.Errorf("trusted IPv6 address: want 200, got %d", c)
	}
	// a trusted address still needs the right password, and is never throttled itself
	for i := 0; i < 30; i++ {
		if c := loginFrom(t, a, "192.0.2.10", "root", "wrong-password-1"); c != 401 {
			t.Fatalf("trusted address, wrong password, attempt %d: want 401 (no lockout, no bypass), got %d", i+1, c)
		}
	}
	if c := loginFrom(t, a, "192.0.2.10", "root", pw1); c != 200 {
		t.Errorf("30 failures from a trusted address must not block it: got %d", c)
	}
	// failures from a trusted address do not lock the account for everybody else
	for i := 0; i < 30; i++ {
		loginFrom(t, a, "192.0.2.11", "aud", "wrong-password-1")
	}
	if c := loginFrom(t, a, "198.51.100.60", "aud", pw1); c != 200 {
		t.Errorf("failures made from a trusted address must not lock the user for others: got %d", c)
	}
	// near misses are not trusted: they are throttled like any other address
	for i := 0; i < 8; i++ {
		loginFrom(t, a, "192.0.3.10", "root", "wrong-password-1")
	}
	if c := loginFrom(t, a, "192.0.3.10", "root", pw1); c != 429 {
		t.Errorf("an address outside the trusted range is throttled: got %d", c)
	}
	if c := loginFrom(t, a, "192.0.2.10", "root", pw1); c != 200 {
		t.Errorf("while the trusted address is not: got %d", c)
	}
	// a disabled entry no longer exempts anyone
	if c, _ := sa.do("PATCH", fmt.Sprintf("/api/v1/trusted-logins/%d", id), map[string]any{"disabled": true}); c != 200 {
		t.Fatalf("disable: %d", c)
	}
	for i := 0; i < 8; i++ {
		loginFrom(t, a, "192.0.2.10", "root", "wrong-password-1")
	}
	if c := loginFrom(t, a, "192.0.2.10", "root", pw1); c != 429 {
		t.Errorf("after disabling the entry the address is throttled like any other: got %d", c)
	}
}

func TestTrustedLoginListIsSuperadminOnlyValidatedAndAudited(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	a.addUser(t, "boss", "admin", pw1)
	a.addUser(t, "aud", "auditor", pw1)
	for _, who := range []string{"boss", "aud"} {
		c := a.newHTTP(t)
		c.login(who, pw1)
		if code, _ := c.do("GET", "/api/v1/trusted-logins", nil); code != 403 {
			t.Errorf("%s must not manage trusted addresses: %d", who, code)
		}
		if code, _ := c.do("POST", "/api/v1/trusted-logins", map[string]string{"name": "mine", "cidrs": "203.0.113.9"}); code != 403 {
			t.Errorf("%s must not add a trusted address: %d", who, code)
		}
	}
	if code, _ := a.newHTTP(t).do("GET", "/api/v1/trusted-logins", nil); code != 401 {
		t.Errorf("anonymous: %d", code)
	}
	sa := a.newHTTP(t)
	sa.login("root", pw1)
	for _, bad := range []string{"", "not-an-ip", "0.0.0.0/0", "::/0", "10.0.0.0/7", "2001:db8::/31", "192.0.2.1/33", "192.0.2.1;rm"} {
		if code, _ := sa.do("POST", "/api/v1/trusted-logins", map[string]string{"name": "x-entry", "cidrs": bad}); code != 400 {
			t.Errorf("cidrs %q must be refused, got %d", bad, code)
		}
	}
	if code, _ := sa.do("POST", "/api/v1/trusted-logins", map[string]string{"name": "x", "cidrs": "203.0.113.9"}); code != 400 {
		t.Errorf("short name must be refused: %d", code)
	}
	for _, ok := range []string{"203.0.113.9", "10.0.0.0/8", "172.16.0.0/12", "2001:db8::/32", "2001:db8::1"} {
		if code, o := sa.do("POST", "/api/v1/trusted-logins", map[string]string{"name": "ok-" + fmt.Sprint(len(ok)) + ok[:3], "cidrs": ok}); code != 200 {
			t.Errorf("cidrs %q must be accepted: %d %v", ok, code, o)
		}
	}
	code, list := sa.do("GET", "/api/v1/trusted-logins", nil)
	if code != 200 || list["your_ip"] != "203.0.113.9" || len(list["items"].([]any)) != 5 {
		t.Errorf("list must show entries and the caller's own address: %d %v", code, list)
	}
	first := int(list["items"].([]any)[0].(map[string]any)["id"].(float64))
	if code, _ := sa.do("DELETE", fmt.Sprintf("/api/v1/trusted-logins/%d", first), nil); code != 200 {
		t.Errorf("delete: %d", code)
	}
	if n := auditCount(t, a, `action IN ('trusted_login.create','trusted_login.delete')`); n != 6 {
		t.Errorf("every change must be audited (5 creates + 1 delete), got %d", n)
	}
}
