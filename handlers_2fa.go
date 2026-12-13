package main

import (
	"database/sql"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Endpoints and login step of two-factor sign-in (totp.go has the primitives).

// allowedBefore2FA: what a user of a role that requires two-factor may call before the setup is done.
func allowedBefore2FA(path string) bool {
	switch path {
	case "/api/v1/me", "/api/v1/auth/logout", "/api/v1/me/password":
		return true
	}
	return strings.HasPrefix(path, "/api/v1/me/2fa")
}

// ---------- the step between password and code ----------

type mfaPending struct {
	userID int64
	name   string
	role   string
	must   bool
	ip     string
	exp    time.Time
	tries  int
	busy   bool // one verification at a time per token
}

type mfaStore struct {
	mu sync.Mutex
	m  map[string]*mfaPending
}

func (a *App) mfaBegin(id int64, name, role string, must bool, ip string) string {
	tok := randSecret(40)
	a.mfa.mu.Lock()
	defer a.mfa.mu.Unlock()
	if a.mfa.m == nil {
		a.mfa.m = map[string]*mfaPending{}
	}
	now := time.Now()
	for k, v := range a.mfa.m {
		if now.After(v.exp) {
			delete(a.mfa.m, k)
		}
	}
	a.mfa.m[sha256hex(tok)] = &mfaPending{userID: id, name: name, role: role, must: must, ip: ip, exp: now.Add(5 * time.Minute)}
	return tok
}

// login2FA completes a sign-in that is waiting for the second factor: a 6-digit code or a recovery code.
func (a *App) login2FA(w http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	var in struct {
		Token string `json:"mfa_token"`
		Code  string `json:"code"`
	}
	if err := readJSONMax(r, &in, 4<<10); err != nil {
		return nil, err
	}
	ip := a.clientIP(r)
	key := sha256hex(in.Token)
	// An attempt is booked BEFORE the code is checked, under one lock: parallel guesses with the same token cannot
	// all pass a "tries so far" check, and only one verification per token runs at a time.
	a.mfa.mu.Lock()
	pd := a.mfa.m[key]
	if pd != nil && (time.Now().After(pd.exp) || pd.ip != ip || pd.tries >= 5) {
		delete(a.mfa.m, key)
		pd = nil
	}
	if pd == nil {
		a.mfa.mu.Unlock()
		return nil, &apiErr{401, "sign in again: enter your password first"}
	}
	if pd.busy {
		a.mfa.mu.Unlock()
		return nil, &apiErr{429, "another attempt is still being checked"}
	}
	pd.busy = true
	pd.tries++
	a.mfa.mu.Unlock()
	lk := "mfa|" + strings.ToLower(pd.name) // not bypassed by trusted addresses: the code must not be guessable from anywhere
	if !a.lg.reserve(lk) {
		a.mfa.mu.Lock()
		pd.busy = false
		a.mfa.mu.Unlock()
		a.auditUnauth(Event{Kind: "admin", Actor: pd.name, IP: ip, Action: "auth.login_blocked", Object: pd.name, Detail: map[string]any{"step": "second_factor"}})
		return nil, &apiErr{429, "too many failed attempts, try again later"}
	}
	method, ok := a.verifySecondFactor(pd.userID, in.Code, time.Now())
	if !ok {
		metrics.loginFailed.Add(1)
		a.auditUnauth(Event{Kind: "admin", Actor: pd.name, IP: ip, Action: "auth.mfa_failed", Object: pd.name})
		a.mfa.mu.Lock()
		pd.busy = false
		if pd.tries >= 5 { // five wrong codes end this sign-in: the password must be entered again
			delete(a.mfa.m, key)
		}
		a.mfa.mu.Unlock()
		return nil, &apiErr{401, "invalid code"}
	}
	a.lg.refund(lk)
	a.mfa.mu.Lock()
	delete(a.mfa.m, key)
	a.mfa.mu.Unlock()
	out, err := a.startSession(w, r, pd.userID, pd.name, pd.role, pd.must, ip, method)
	if err == nil && method == "recovery" {
		left := a.recoveryLeft(pd.userID)
		a.auditUnauth(Event{Kind: "admin", Actor: pd.name, IP: ip, Action: "auth.recovery_code_used", Object: pd.name, Detail: map[string]any{"left": left}})
		if m, ok := out.(map[string]any); ok {
			m["recovery_left"] = left
		}
	}
	return out, err
}

// verifySecondFactor accepts a current TOTP code (each time step only once) or an unused recovery code (consumed).
func (a *App) verifySecondFactor(userID int64, code string, now time.Time) (string, bool) {
	code = normCode(code)
	var enc []byte
	var last int64
	var enabled int
	if a.db.w.QueryRow(`SELECT totp_enc,totp_last_step,totp_enabled FROM users WHERE id=?`, userID).Scan(&enc, &last, &enabled) != nil || enabled != 1 {
		return "", false
	}
	if len(code) == 6 {
		secret, err := open(a.keys.fields, enc, []byte("totp"))
		if err != nil {
			return "", false
		}
		step, ok := totpMatch(secret, code, now)
		if !ok || step <= last {
			return "", false
		}
		res, err := a.db.w.Exec(`UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step<?`, step, userID, step)
		if n, _ := res.RowsAffected(); err != nil || n != 1 { // a parallel request used the same code first
			return "", false
		}
		return "totp", true
	}
	if h := recoveryHash(code); h != "" {
		res, err := a.db.w.Exec(`DELETE FROM totp_recovery WHERE user_id=? AND code_hash=?`, userID, h)
		if n, _ := res.RowsAffected(); err == nil && n == 1 {
			return "recovery", true
		}
	}
	return "", false
}

func (a *App) recoveryLeft(userID int64) int {
	var n int
	a.db.w.QueryRow(`SELECT COUNT(*) FROM totp_recovery WHERE user_id=?`, userID).Scan(&n)
	return n
}

func (a *App) storeRecoveryCodes(tx *sql.Tx, userID int64) ([]string, error) {
	codes, hashes := newRecoveryCodes()
	if _, err := tx.Exec(`DELETE FROM totp_recovery WHERE user_id=?`, userID); err != nil {
		return nil, err
	}
	for _, h := range hashes {
		if _, err := tx.Exec(`INSERT INTO totp_recovery(user_id,code_hash) VALUES(?,?)`, userID, h); err != nil {
			return nil, err
		}
	}
	return codes, nil
}

// ---------- own two-factor settings ----------

func userOnly(p *Principal) error {
	if p.Kind != "user" {
		return forbidden("two-factor sign-in belongs to people; API keys do not use it")
	}
	return nil
}

func (a *App) twofaStatus(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if err := userOnly(p); err != nil {
		return nil, err
	}
	return map[string]any{"enabled": p.TOTP, "required": a.cfg.requires2FA(p.Role), "recovery_left": a.recoveryLeft(p.UserID)}, nil
}

func (a *App) twofaSetup(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if err := userOnly(p); err != nil {
		return nil, err
	}
	if p.TOTP {
		return nil, conflict("two-factor sign-in is already on")
	}
	secret := newTOTPSecret()
	if _, err := a.db.w.Exec(`UPDATE users SET totp_pending_enc=? WHERE id=?`, seal(a.keys.fields, secret, []byte("totp")), p.UserID); err != nil {
		return nil, err
	}
	issuer := "AliasBox (" + a.cfg.Hostname + ")"
	return map[string]any{"secret": b32.EncodeToString(secret), "uri": totpURI(issuer, p.Name, secret)}, nil
}

func (a *App) twofaEnable(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if err := userOnly(p); err != nil {
		return nil, err
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	lk := "mfa|" + strings.ToLower(p.Name)
	if !a.lg.reserve(lk) {
		return nil, &apiErr{429, "too many failed attempts, try again later"}
	}
	var pending []byte
	if a.db.w.QueryRow(`SELECT totp_pending_enc FROM users WHERE id=? AND totp_enabled=0`, p.UserID).Scan(&pending) != nil || len(pending) == 0 {
		return nil, bad("start the setup first")
	}
	secret, err := open(a.keys.fields, pending, []byte("totp"))
	if err != nil {
		return nil, bad("start the setup again")
	}
	step, ok := totpMatch(secret, normCode(in.Code), time.Now())
	if !ok {
		return nil, bad("that code is not right: check the clock of your phone and try the next code")
	}
	a.lg.refund(lk)
	tx, err := a.db.w.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE users SET totp_enc=?, totp_pending_enc=NULL, totp_enabled=1, totp_last_step=? WHERE id=?`, seal(a.keys.fields, secret, []byte("totp")), step, p.UserID); err != nil {
		return nil, err
	}
	codes, err := a.storeRecoveryCodes(tx, p.UserID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	a.endOtherSessions(r, p.UserID) // a session stolen before two-factor was on must not survive it
	a.adm(p, "user.2fa_enable", p.Name, nil)
	return map[string]any{"recovery_codes": codes}, nil // shown once
}

// checkOwnFactors asks for the password and a current code before a change to the second factor.
func (a *App) checkOwnFactors(p *Principal, password, code string) error {
	lk := "mfa|" + strings.ToLower(p.Name)
	if !a.lg.reserve(lk) {
		return &apiErr{429, "too many failed attempts, try again later"}
	}
	var hash string
	a.db.r.QueryRow(`SELECT pass_hash FROM users WHERE id=?`, p.UserID).Scan(&hash)
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return &apiErr{401, "password is wrong"}
	}
	if _, ok := a.verifySecondFactor(p.UserID, code, time.Now()); !ok {
		return &apiErr{401, "invalid code"}
	}
	a.lg.refund(lk)
	return nil
}

func (a *App) twofaDisable(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if err := userOnly(p); err != nil {
		return nil, err
	}
	var in struct{ Password, Code string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if a.cfg.requires2FA(p.Role) {
		return nil, forbidden("your role must use two-factor sign-in; a superadmin can reset it if you lose your device")
	}
	if !p.TOTP {
		return nil, bad("two-factor sign-in is not on")
	}
	if err := a.checkOwnFactors(p, in.Password, in.Code); err != nil {
		return nil, err
	}
	if err := a.clear2FA(p.UserID, "", false); err != nil {
		return nil, err
	}
	a.endOtherSessions(r, p.UserID)
	a.adm(p, "user.2fa_disable", p.Name, nil)
	return map[string]bool{"ok": true}, nil
}

func (a *App) twofaNewRecoveryCodes(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if err := userOnly(p); err != nil {
		return nil, err
	}
	var in struct{ Password, Code string }
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if !p.TOTP {
		return nil, bad("two-factor sign-in is not on")
	}
	if err := a.checkOwnFactors(p, in.Password, in.Code); err != nil {
		return nil, err
	}
	tx, err := a.db.w.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	codes, err := a.storeRecoveryCodes(tx, p.UserID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	a.endOtherSessions(r, p.UserID)
	a.adm(p, "user.2fa_new_recovery_codes", p.Name, nil)
	return map[string]any{"recovery_codes": codes}, nil
}

// clear2FA removes the second factor of a user (by id, or by name when id is 0) and ends their sessions.
func (a *App) clear2FA(id int64, name string, endSessions bool) error {
	var res sql.Result
	var err error
	if id != 0 {
		res, err = a.db.w.Exec(`UPDATE users SET totp_enc=NULL, totp_pending_enc=NULL, totp_enabled=0, totp_last_step=0 WHERE id=?`, id)
	} else {
		res, err = a.db.w.Exec(`UPDATE users SET totp_enc=NULL, totp_pending_enc=NULL, totp_enabled=0, totp_last_step=0 WHERE username=?`, name)
	}
	if n, _ := res.RowsAffected(); err != nil || n == 0 {
		return notFound("user not found")
	}
	if id != 0 {
		a.db.w.Exec(`DELETE FROM totp_recovery WHERE user_id=?`, id)
		if endSessions {
			a.db.w.Exec(`DELETE FROM sessions WHERE user_id=?`, id)
		}
	} else {
		a.db.w.Exec(`DELETE FROM totp_recovery WHERE user_id=(SELECT id FROM users WHERE username=?)`, name)
		a.db.w.Exec(`DELETE FROM sessions WHERE user_id=(SELECT id FROM users WHERE username=?)`, name)
	}
	return nil
}

// twofaReset: a superadmin removes someone's second factor (lost phone and lost recovery codes).
func (a *App) twofaReset(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var name string
	if err := a.db.w.QueryRow(`SELECT username FROM users WHERE id=?`, id).Scan(&name); err != nil {
		return nil, notFound("user not found")
	}
	if err := a.clear2FA(id, "", true); err != nil {
		return nil, err
	}
	a.adm(p, "user.2fa_reset", name, nil)
	return map[string]bool{"ok": true}, nil
}

// endOtherSessions signs the user out everywhere except in the session that made this request.
func (a *App) endOtherSessions(r *http.Request, userID int64) {
	cur := ""
	if c, err := r.Cookie(sessionCookie); err == nil {
		cur = sha256hex(c.Value)
	}
	a.db.w.Exec(`DELETE FROM sessions WHERE user_id=? AND token_hash<>?`, userID, cur)
}
