package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func authApp(t *testing.T, on bool) *App {
	t.Helper()
	a := newTestApp(t)
	a.cfg.SMTPAuth = on
	a.cfg.SMTPAuthFile = filepath.Join(t.TempDir(), "smtp-users")
	a.cfg.PostfixQueueDir = t.TempDir()
	a.cfg.SMTPAuthSocket = "private/aliasbox-auth"
	a.addUser(t, "boss", "superadmin", "Passw0rd-long-enough")
	a.addUser(t, "adm", "admin", "Passw0rd-long-enough")
	a.addClient(t, "123", []string{"real1@email.local"}, "123@clients.example.test")
	return a
}

func (a *App) mkSource(t *testing.T, su *httpClient, name, cidrs string) string {
	t.Helper()
	code, out := su.do("POST", "/api/v1/sources", map[string]any{"name": name, "cidrs": cidrs})
	if code != 200 {
		t.Fatalf("source: %d %v", code, out)
	}
	return itoa64(int64(out["id"].(float64)))
}

func checkHash(t *testing.T, h, pw string) {
	t.Helper()
	if !strings.HasPrefix(h, "{SSHA256}") {
		t.Fatalf("hash format: %q", h)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "{SSHA256}"))
	if err != nil || len(raw) != 32+8 {
		t.Fatalf("hash layout: %v %d", err, len(raw))
	}
	sum := sha256.Sum256(append([]byte(pw), raw[32:]...))
	if string(sum[:]) != string(raw[:32]) {
		t.Fatal("the hash does not match the password in Dovecot's {SSHA256} form")
	}
}

func TestSMTPLoginCredentialsAndPasswordFile(t *testing.T) {
	a := authApp(t, true)
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	id := a.mkSource(t, su, "mobile-platform", "198.51.100.0/24")
	code, out := su.do("POST", "/api/v1/sources/"+id+"/login", nil)
	if code != 200 {
		t.Fatalf("create login: %d %v", code, out)
	}
	user, pw := out["user"].(string), out["password"].(string)
	if !strings.HasPrefix(user, "src-") || len(pw) != 32 {
		t.Fatalf("user %q password length %d", user, len(pw))
	}
	b, err := os.ReadFile(a.cfg.SMTPAuthFile)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(b))
	if !strings.HasPrefix(line, user+":") || strings.Contains(string(b), pw) {
		t.Fatalf("password file: %q", b)
	}
	checkHash(t, strings.TrimPrefix(line, user+":"), pw)
	if fi, _ := os.Stat(a.cfg.SMTPAuthFile); fi.Mode().Perm() != 0o640 {
		t.Fatalf("file mode %v", fi.Mode().Perm())
	}
	// the database keeps only the hash, the audit log keeps nothing secret
	var stored string
	a.db.r.QueryRow(`SELECT pass_hash FROM sources WHERE id=?`, id).Scan(&stored)
	if strings.Contains(stored, pw) {
		t.Fatal("plaintext password stored")
	}
	time.Sleep(200 * time.Millisecond)
	var n int
	a.db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE detail LIKE ?`, "%"+pw+"%").Scan(&n)
	if n != 0 {
		t.Fatal("password in the audit log")
	}
	// rotating gives a new password and the old one is gone from the file
	_, out2 := su.do("POST", "/api/v1/sources/"+id+"/login", nil)
	pw2, user2 := out2["password"].(string), out2["user"].(string)
	b, _ = os.ReadFile(a.cfg.SMTPAuthFile)
	if pw2 == pw || user2 == user || strings.Count(string(b), "\n") != 1 || strings.Contains(string(b), user+":") {
		t.Fatalf("rotation must give a new user name and password and drop the old one: %q", b)
	}
	checkHash(t, strings.TrimPrefix(strings.TrimSpace(string(b)), user2+":"), pw2)
	// the old login is refused by the policy at once, whatever Dovecot's cache still remembers
	if got := a.policyDecide(map[string]string{"client_address": "192.0.2.50", "protocol_state": "RCPT", "recipient": "123@clients.example.test", "sasl_username": user}); !strings.HasPrefix(got, "550") {
		t.Fatalf("the old login after a rotation: %q", got)
	}
	user = user2
	// listing shows that a login exists, never the secret
	_, list := su.do("GET", "/api/v1/sources", nil)
	it := list["items"].([]any)[0].(map[string]any)
	if it["has_login"] != true || it["smtp_user"] != user || list["smtp_auth"] != true || strings.Contains(asString(it), pw2) {
		t.Fatalf("listing: %v", list)
	}
	// disabling the source removes the login at once; enabling brings it back
	su.do("PATCH", "/api/v1/sources/"+id, map[string]any{"disabled": true})
	if b, _ := os.ReadFile(a.cfg.SMTPAuthFile); len(b) != 0 {
		t.Fatalf("a disabled source must not be in the password file: %q", b)
	}
	su.do("PATCH", "/api/v1/sources/"+id, map[string]any{"disabled": false})
	if b, _ := os.ReadFile(a.cfg.SMTPAuthFile); !strings.Contains(string(b), user) {
		t.Fatal("enabled again")
	}
	// removing the login, and deleting the source
	if code, _ := su.do("DELETE", "/api/v1/sources/"+id+"/login", nil); code != 200 {
		t.Fatalf("delete login: %d", code)
	}
	if b, _ := os.ReadFile(a.cfg.SMTPAuthFile); len(b) != 0 {
		t.Fatalf("login removed: %q", b)
	}
	// permissions: only people who manage sources
	ad := a.newHTTP(t)
	ad.login("adm", "Passw0rd-long-enough")
	if code, _ := ad.do("POST", "/api/v1/sources/"+id+"/login", nil); code != 403 {
		t.Fatalf("an admin must not create logins: %d", code)
	}
	if code, _ := su.do("POST", "/api/v1/sources/9999/login", nil); code != 404 {
		t.Fatalf("unknown source: %d", code)
	}
}

func asString(m map[string]any) string {
	return strings.ReplaceAll(strings.Join(keysAndValues(m), " "), "\n", " ")
}
func keysAndValues(m map[string]any) []string {
	var o []string
	for k, v := range m {
		o = append(o, k)
		if s, ok := v.(string); ok {
			o = append(o, s)
		}
	}
	return o
}

// With the feature off nothing is written, nothing can be created, and the policy behaves as before.
func TestSMTPLoginOffChangesNothing(t *testing.T) {
	a := authApp(t, false)
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	id := a.mkSource(t, su, "platform-a", "198.51.100.0/24")
	if code, out := su.do("POST", "/api/v1/sources/"+id+"/login", nil); code != 409 || !strings.Contains(out["error"].(string), "ALIASBOX_SMTP_AUTH") {
		t.Fatalf("creating a login while off: %d %v", code, out)
	}
	if _, err := os.Stat(a.cfg.SMTPAuthFile); err == nil {
		t.Fatal("no password file may be written while the feature is off")
	}
	if err := a.syncAuthFile(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(a.cfg.SMTPAuthFile); err == nil {
		t.Fatal("syncAuthFile must be a no-op while off")
	}
	// unknown address is refused right at connect (as before); a sasl_username in the request is ignored
	if got := a.policyDecide(map[string]string{"client_address": "192.0.2.50", "protocol_state": "CONNECT"}); !strings.HasPrefix(got, "550") {
		t.Fatalf("off: unknown address at connect: %q", got)
	}
	if got := a.policyDecide(map[string]string{"client_address": "192.0.2.50", "protocol_state": "RCPT", "sasl_username": "src-1-platform-a", "recipient": "123@clients.example.test"}); !strings.HasPrefix(got, "550") {
		t.Fatalf("off: a login name must mean nothing: %q", got)
	}
	_, list := su.do("GET", "/api/v1/sources", nil)
	if list["smtp_auth"] != false {
		t.Fatalf("listing must say the feature is off: %v", list)
	}
}

func TestSMTPLoginPolicyMapsLoginToSource(t *testing.T) {
	a := authApp(t, true)
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	a.addSource(t, "ip-platform", "203.0.113.0/24")
	id := a.mkSource(t, su, "roaming-platform", "198.51.100.0/24")
	_, out := su.do("POST", "/api/v1/sources/"+id+"/login", nil)
	user := out["user"].(string)
	rcpt := func(ip, sasl string) string {
		at := map[string]string{"client_address": ip, "protocol_state": "RCPT", "recipient": "123@clients.example.test", "sender": "x@trading.example"}
		if sasl != "" {
			at["sasl_username"] = sasl
		}
		return a.policyDecide(at)
	}
	// at connect an unknown address may continue (to log in); our own probe may not
	if got := a.policyDecide(map[string]string{"client_address": "192.0.2.50", "protocol_state": "CONNECT"}); got != "DUNNO" {
		t.Fatalf("connect from an unknown address with login on: %q", got)
	}
	// our own bare health probe sends nothing; whoever is on loopback still needs a login to get a recipient accepted
	if got := rcpt("127.0.0.1", ""); !strings.HasPrefix(got, "550 5.7.1") {
		t.Fatalf("loopback without a login: %q", got)
	}
	// without a login an unknown address is refused at the first recipient
	if got := rcpt("192.0.2.50", ""); !strings.HasPrefix(got, "550 5.7.1") {
		t.Fatalf("no login: %q", got)
	}
	// with a valid login, from any address
	if got := rcpt("192.0.2.50", user); got != "DUNNO" {
		t.Fatalf("login: %q", got)
	}
	// a login that is not a source (anything Dovecot's cache may still remember) is refused
	if got := rcpt("192.0.2.50", "src-99-gone"); !strings.HasPrefix(got, "550 5.7.1 Login not authorized") {
		t.Fatalf("unknown login: %q", got)
	}
	// disabled source or removed login: refused at once even though the address list does not matter
	su.do("PATCH", "/api/v1/sources/"+id, map[string]any{"disabled": true})
	if got := rcpt("192.0.2.50", user); !strings.HasPrefix(got, "550") {
		t.Fatalf("disabled source: %q", got)
	}
	su.do("PATCH", "/api/v1/sources/"+id, map[string]any{"disabled": false})
	su.do("DELETE", "/api/v1/sources/"+id+"/login", nil)
	if got := rcpt("192.0.2.50", user); !strings.HasPrefix(got, "550") {
		t.Fatalf("removed login: %q", got)
	}
	// IP-based sources keep working with no login at all
	if got := rcpt("203.0.113.7", ""); got != "DUNNO" {
		t.Fatalf("IP source: %q", got)
	}
}

// The login identifies the source, so that source's abuse limits apply to it, and "never limited" stays never limited.
func TestSMTPLoginUsesTheSourcesLimits(t *testing.T) {
	a := authApp(t, true)
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	id := a.mkSource(t, su, "roaming-platform", "198.51.100.0/24")
	_, out := su.do("POST", "/api/v1/sources/"+id+"/login", nil)
	user := out["user"].(string)
	at := map[string]string{"client_address": "192.0.2.50", "protocol_state": "RCPT", "recipient": "123@clients.example.test", "sasl_username": user}
	for i := 0; i < 50; i++ {
		if a.policyDecide(at) != "DUNNO" {
			t.Fatal("a source without limits is never limited, also through a login")
		}
	}
	su.do("PATCH", "/api/v1/sources/"+id, map[string]any{"limit_mode": "enforce", "limit_per_minute": 3})
	var held bool
	for i := 0; i < 10; i++ {
		if strings.HasPrefix(a.policyDecide(at), "DEFER_IF_PERMIT 4.7.1") {
			held = true
		}
	}
	if !held {
		t.Fatal("limits must apply to the login's source")
	}
}

func TestSMTPLoginHealthAndLegacyRows(t *testing.T) {
	a := authApp(t, true)
	if c := a.checkSMTPAuth(); c.Status != "crit" {
		t.Fatalf("no Dovecot socket: %+v", c)
	}
	sock := filepath.Join(a.cfg.PostfixQueueDir, "private", "aliasbox-auth")
	os.MkdirAll(filepath.Dir(sock), 0o755)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c := a.checkSMTPAuth(); c.Status != "warn" {
		t.Fatalf("socket but no list yet: %+v", c)
	}
	a.syncAuthFile()
	if c := a.checkSMTPAuth(); c.Status != "ok" {
		t.Fatalf("healthy: %+v", c)
	}
	// rows left from the old in-process SMTP server (a bcrypt hash) must not reach Dovecot or count as logins
	a.addSource(t, "legacy", "192.0.2.0/24")
	a.db.w.Exec(`UPDATE sources SET smtp_user='legacy-user', pass_hash='$2a$12$abcdefghijklmnopqrstuuvwxyz0123456789ABCDEFGHIJKLMNOP' WHERE name='legacy'`)
	a.src.Reload()
	a.syncAuthFile()
	if b, _ := os.ReadFile(a.cfg.SMTPAuthFile); strings.Contains(string(b), "legacy-user") {
		t.Fatalf("legacy row in the password file: %q", b)
	}
	if a.src.ByUser("legacy-user") != nil {
		t.Fatal("a legacy row must not be a login")
	}
}

func TestSMTPLoginUnauthorizedAttemptsAreCounted(t *testing.T) {
	a := authApp(t, true)
	a.policyDecide(map[string]string{"client_address": "192.0.2.50", "protocol_state": "RCPT", "recipient": "123@clients.example.test"})
	a.policyDecide(map[string]string{"client_address": "192.0.2.50", "protocol_state": "RCPT", "recipient": "123@clients.example.test", "sasl_username": "nobody"})
	if n := a.abuse.unauth.sum(time.Now(), 10); n != 2 {
		t.Fatalf("unauthorized attempts counted: %d", n)
	}
}
