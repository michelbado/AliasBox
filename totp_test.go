package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// RFC 6238 appendix B: SHA-1, secret "12345678901234567890", 8 digits; the last 6 digits are what we use.
func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for ts, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		if got := totpCode(secret, ts/30); got != want {
			t.Fatalf("t=%d: got %s want %s", ts, got, want)
		}
	}
	if _, ok := totpMatch(secret, "287082", time.Unix(59+30, 0)); !ok {
		t.Fatal("one step of clock drift must be accepted")
	}
	if _, ok := totpMatch(secret, "287082", time.Unix(59+90, 0)); ok {
		t.Fatal("three steps of drift must not be accepted")
	}
}

type twoFA struct {
	t    *testing.T
	a    *App
	user string
	pw   string
	sec  []byte
}

func (f *twoFA) code(off int) string {
	return totpCode(f.sec, time.Now().Unix()/30+int64(off))
}

// enroll signs the user in with the password, sets up and enables two-factor, returns the recovery codes.
func (f *twoFA) enroll() []string {
	f.t.Helper()
	c := f.a.newHTTP(f.t)
	c.login(f.user, f.pw)
	code, out := c.do("POST", "/api/v1/me/2fa/setup", nil)
	if code != 200 {
		f.t.Fatalf("setup: %d %v", code, out)
	}
	f.sec, _ = b32.DecodeString(out["secret"].(string))
	if !strings.HasPrefix(out["uri"].(string), "otpauth://totp/") || !strings.Contains(out["uri"].(string), "secret="+out["secret"].(string)) {
		f.t.Fatalf("uri: %v", out["uri"])
	}
	if code, _ := c.do("POST", "/api/v1/me/2fa/enable", map[string]any{"code": "000000"}); code != 400 {
		f.t.Fatalf("a wrong code must not enable it: %d", code)
	}
	code, out = c.do("POST", "/api/v1/me/2fa/enable", map[string]any{"code": f.code(0)})
	if code != 200 {
		f.t.Fatalf("enable: %d %v", code, out)
	}
	var rc []string
	for _, x := range out["recovery_codes"].([]any) {
		rc = append(rc, x.(string))
	}
	if len(rc) != 10 {
		f.t.Fatalf("10 recovery codes expected: %v", rc)
	}
	return rc
}

func (f *twoFA) password() (int, map[string]any) {
	c := f.a.newHTTP(f.t)
	return c.do("POST", "/api/v1/auth/login", map[string]string{"username": f.user, "password": f.pw})
}

func TestTwoFactorLoginFlow(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "jane.doe", "auditor", "Passw0rd-long-enough")
	f := &twoFA{t: t, a: a, user: "jane.doe", pw: "Passw0rd-long-enough"}
	rc := f.enroll()

	// the password alone no longer gives a session
	c := a.newHTTP(t)
	code, out := c.do("POST", "/api/v1/auth/login", map[string]string{"username": f.user, "password": f.pw})
	if code != 200 || out["mfa_required"] != true || c.cookie != nil {
		t.Fatalf("password step: %d %v cookie=%v", code, out, c.cookie)
	}
	tok := out["mfa_token"].(string)
	if code, _ := c.do("GET", "/api/v1/clients", nil); code != 401 {
		t.Fatalf("no session before the code: %d", code)
	}
	// a wrong password never reaches the code step
	if code, _ := c.do("POST", "/api/v1/auth/login", map[string]string{"username": f.user, "password": "wrong-wrong-wrong"}); code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	if code, _ := c.do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": tok, "code": "123456"}); code != 401 {
		t.Fatalf("wrong code: %d", code)
	}
	// the enrollment code was already used: the same time step cannot be used again
	if code, _ := c.do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": tok, "code": f.code(0)}); code != 401 {
		t.Fatalf("a code must work only once (replay): %d", code)
	}
	// the next step works
	code, out = c.do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": tok, "code": f.code(1)})
	if code != 200 || c.cookie == nil {
		t.Fatalf("valid code: %d %v", code, out)
	}
	if code, _ := c.do("GET", "/api/v1/clients", nil); code != 200 {
		t.Fatalf("session works: %d", code)
	}
	// the token is single use
	if code, _ := a.newHTTP(t).do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": tok, "code": f.code(-1)}); code != 401 {
		t.Fatalf("token reuse: %d", code)
	}

	// recovery code: works once, case and dashes do not matter
	_, out = f.password()
	c2 := a.newHTTP(t)
	code, out = c2.do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": out["mfa_token"].(string), "code": strings.ToUpper(rc[0])})
	if code != 200 || out["recovery_left"].(float64) != 9 {
		t.Fatalf("recovery code: %d %v", code, out)
	}
	_, out = f.password()
	if code, _ := a.newHTTP(t).do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": out["mfa_token"].(string), "code": rc[0]}); code != 401 {
		t.Fatalf("a recovery code must work once: %d", code)
	}

	// five wrong codes end the sign-in; the password has to be entered again
	_, out = f.password()
	tok = out["mfa_token"].(string)
	for i := 0; i < 5; i++ {
		a.newHTTP(t).do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": tok, "code": "111111"})
	}
	if code, o := a.newHTTP(t).do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": tok, "code": f.code(0)}); code == 200 {
		t.Fatalf("after five failures even the right code must not sign in (token dead, user blocked for a while): %d %v", code, o)
	}
	// nothing secret in the audit log
	time.Sleep(300 * time.Millisecond)
	var leaked int
	a.db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE detail LIKE ? OR detail LIKE ?`, "%"+b32.EncodeToString(f.sec)+"%", "%"+rc[1]+"%").Scan(&leaked)
	if leaked != 0 {
		t.Fatal("secrets in the audit log")
	}
	// the stored secret is encrypted
	var enc []byte
	a.db.r.QueryRow(`SELECT totp_enc FROM users WHERE username='jane.doe'`).Scan(&enc)
	if strings.Contains(string(enc), string(f.sec)) || len(enc) == 0 {
		t.Fatal("TOTP secret must be stored encrypted")
	}
}

func TestTwoFactorRequiredRolesMustEnrol(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Require2FA = []string{"superadmin", "admin"}
	a.addUser(t, "boss", "superadmin", "Passw0rd-long-enough")
	a.addUser(t, "aud", "auditor", "Passw0rd-long-enough")
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	code, out := su.do("GET", "/api/v1/clients", nil)
	if code != 403 || out["need_2fa"] != true {
		t.Fatalf("an admin without two-factor may only set it up: %d %v", code, out)
	}
	if code, out := su.do("GET", "/api/v1/me", nil); code != 200 || out["need_2fa"] != true {
		t.Fatalf("/me must say setup is needed: %d %v", code, out)
	}
	if code, _ := su.do("POST", "/api/v1/me/2fa/setup", nil); code != 200 {
		t.Fatalf("setup must be reachable: %d", code)
	}
	// an auditor is not in the required list
	au := a.newHTTP(t)
	au.login("aud", "Passw0rd-long-enough")
	if code, _ := au.do("GET", "/api/v1/clients", nil); code != 200 {
		t.Fatalf("auditor not required: %d", code)
	}
	// after enrolling, the same session is released
	f := &twoFA{t: t, a: a, user: "boss", pw: "Passw0rd-long-enough"}
	f.enroll()
	c := a.newHTTP(t)
	_, o := f.password()
	c.do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": o["mfa_token"].(string), "code": f.code(1)})
	if code, _ := c.do("GET", "/api/v1/clients", nil); code != 200 {
		t.Fatalf("after enrolling: %d", code)
	}
	// a required role cannot turn it off
	if code, _ := c.do("POST", "/api/v1/me/2fa/disable", map[string]string{"password": f.pw, "code": f.code(2)}); code != 403 {
		t.Fatalf("disable for a required role: %d", code)
	}
}

func TestTwoFactorAPIKeysAreUnaffected(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Require2FA = []string{"superadmin", "admin", "auditor"}
	a.addUser(t, "boss", "superadmin", "Passw0rd-long-enough")
	f := &twoFA{t: t, a: a, user: "boss", pw: "Passw0rd-long-enough"}
	f.enroll()
	su := a.newHTTP(t)
	_, o := f.password()
	su.do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": o["mfa_token"].(string), "code": f.code(1)})
	code, out := su.do("POST", "/api/v1/apikeys", map[string]any{"name": "platform", "role": "integration"})
	if code != 200 {
		t.Fatalf("create key: %d %v", code, out)
	}
	k := a.newHTTP(t)
	k.bearer = out["key"].(string)
	if code, _ := k.do("GET", "/api/v1/clients", nil); code != 200 {
		t.Fatalf("an API key needs no second factor: %d", code)
	}
	if code, _ := k.do("POST", "/api/v1/clients", map[string]any{"ref": "k1", "emails": []string{"real1@email.local"}}); code != 200 {
		t.Fatalf("a key can write: %d", code)
	}
	if code, _ := k.do("POST", "/api/v1/me/2fa/setup", nil); code != 403 {
		t.Fatalf("a key cannot manage two-factor: %d", code)
	}
}

func TestTwoFactorResetAndRecoveryCodes(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "boss", "superadmin", "Passw0rd-long-enough")
	a.addUser(t, "jane.doe", "auditor", "Passw0rd-long-enough")
	f := &twoFA{t: t, a: a, user: "jane.doe", pw: "Passw0rd-long-enough"}
	old := f.enroll()
	// new recovery codes need the password and a code, and replace the old ones
	c := a.newHTTP(t)
	_, o := f.password()
	c.do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": o["mfa_token"].(string), "code": f.code(1)})
	if code, _ := c.do("POST", "/api/v1/me/2fa/recovery-codes", map[string]string{"password": "bad-bad-bad-bad", "code": f.code(0)}); code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	a.db.w.Exec(`UPDATE users SET totp_last_step=0`) // the test cannot wait 30 s for the next time step
	code, out := c.do("POST", "/api/v1/me/2fa/recovery-codes", map[string]string{"password": f.pw, "code": f.code(0)})
	if code != 200 || len(out["recovery_codes"].([]any)) != 10 {
		t.Fatalf("new codes: %d %v", code, out)
	}
	_, o = f.password()
	if code, _ := a.newHTTP(t).do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": o["mfa_token"].(string), "code": old[3]}); code != 401 {
		t.Fatalf("old recovery codes must stop working: %d", code)
	}
	// only a superadmin resets someone else
	var id string
	var n int64
	a.db.r.QueryRow(`SELECT id FROM users WHERE username='jane.doe'`).Scan(&n)
	id = strconv.FormatInt(n, 10)
	if code, _ := c.do("POST", "/api/v1/users/"+id+"/2fa/reset", nil); code != 403 {
		t.Fatalf("an auditor cannot reset: %d", code)
	}
	su := a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	if code, _ := su.do("POST", "/api/v1/users/"+id+"/2fa/reset", nil); code != 200 {
		t.Fatalf("reset: %d", code)
	}
	if code, out := f.password(); code != 200 || out["mfa_required"] == true {
		t.Fatalf("after a reset the password is enough again: %d %v", code, out)
	}
	if code, _ := c.do("GET", "/api/v1/clients", nil); code != 401 {
		t.Fatalf("a reset ends the user's sessions: %d", code)
	}
	_, list := su.do("GET", "/api/v1/users", nil)
	b, _ := json.Marshal(list)
	if !strings.Contains(string(b), `"totp":false`) {
		t.Fatalf("users list: %s", b)
	}
	// the local command path
	f.enroll()
	if err := a.clear2FA(0, "jane.doe", true); err != nil {
		t.Fatal(err)
	}
	if err := a.clear2FA(0, "nobody", true); err == nil {
		t.Fatal("unknown user must be an error")
	}
}

func TestTwoFactorConfigRoles(t *testing.T) {
	t.Setenv("ALIASBOX_DATA", t.TempDir())
	t.Setenv("ALIASBOX_LOG_DIR", t.TempDir())
	c, err := loadConfig()
	if err != nil || !c.requires2FA("admin") || !c.requires2FA("superadmin") || c.requires2FA("auditor") {
		t.Fatalf("default: %v %v", c, err)
	}
	t.Setenv("ALIASBOX_2FA_REQUIRED_ROLES", "none")
	if c, err = loadConfig(); err != nil || c.requires2FA("admin") {
		t.Fatalf("none: %v", err)
	}
	t.Setenv("ALIASBOX_2FA_REQUIRED_ROLES", "admin,integration")
	if _, err = loadConfig(); err == nil {
		t.Fatal("a key-only role must be refused")
	}
}

// Parallel guesses with one token cannot exceed the five tries: attempts are booked before they are checked.
func TestTwoFactorParallelGuessesAreLimited(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "jane.doe", "auditor", "Passw0rd-long-enough")
	f := &twoFA{t: t, a: a, user: "jane.doe", pw: "Passw0rd-long-enough"}
	f.enroll()
	_, o := f.password()
	tok := o["mfa_token"].(string)
	const n = 60
	res := make(chan string, n)
	for i := 0; i < n; i++ {
		go func(i int) {
			c := a.newHTTP(t)
			_, out := c.do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": tok, "code": fmt.Sprintf("%06d", 100000+i)})
			e, _ := out["error"].(string)
			res <- e
		}(i)
	}
	checked := 0
	for i := 0; i < n; i++ {
		if <-res == "invalid code" {
			checked++
		}
	}
	if checked > 5 {
		t.Fatalf("%d codes were checked with one token, at most 5 may be", checked)
	}
	// and the per-user limit holds when new tokens are minted for more guesses
	for i := 0; i < 10; i++ {
		_, o := f.password()
		a.newHTTP(t).do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": o["mfa_token"].(string), "code": "222222"})
	}
	a.lg.mu.Lock()
	k := len(a.lg.mfa["mfa|jane.doe"])
	a.lg.mu.Unlock()
	if k > 8 {
		t.Fatalf("per-user attempts booked: %d (limit 8)", k)
	}
	_, o = f.password()
	if code, _ := a.newHTTP(t).do("POST", "/api/v1/auth/login/2fa", map[string]string{"mfa_token": o["mfa_token"].(string), "code": f.code(1)}); code != 429 {
		t.Fatalf("a blocked user cannot sign in even with the right code: %d", code)
	}
}

// Turning on two-factor or replacing recovery codes ends the user's other sessions.
func TestTwoFactorEndsOtherSessions(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "jane.doe", "auditor", "Passw0rd-long-enough")
	old := a.newHTTP(t) // a session that exists before two-factor (could be stolen)
	old.login("jane.doe", "Passw0rd-long-enough")
	cur := a.newHTTP(t)
	cur.login("jane.doe", "Passw0rd-long-enough")
	_, out := cur.do("POST", "/api/v1/me/2fa/setup", nil)
	sec, _ := b32.DecodeString(out["secret"].(string))
	code, _ := cur.do("POST", "/api/v1/me/2fa/enable", map[string]any{"code": totpCode(sec, time.Now().Unix()/30)})
	if code != 200 {
		t.Fatalf("enable: %d", code)
	}
	if code, _ := old.do("GET", "/api/v1/clients", nil); code != 401 {
		t.Fatalf("the older session must end when two-factor is turned on: %d", code)
	}
	if code, _ := cur.do("GET", "/api/v1/clients", nil); code != 200 {
		t.Fatalf("the session that turned it on stays: %d", code)
	}
}
