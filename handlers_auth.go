package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func (a *App) registerRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /healthz", a.route("-", a.healthz))
	m.HandleFunc("GET /metrics", a.route("metrics:read", a.metricsHandler))
	const v = "/api/v1"
	m.HandleFunc("POST "+v+"/auth/login", a.route("-", a.login))
	m.HandleFunc("POST "+v+"/auth/login/2fa", a.route("-", a.login2FA))
	m.HandleFunc("GET "+v+"/me/2fa", a.route("", a.twofaStatus))
	m.HandleFunc("POST "+v+"/me/2fa/setup", a.route("", a.twofaSetup))
	m.HandleFunc("POST "+v+"/me/2fa/enable", a.route("", a.twofaEnable))
	m.HandleFunc("POST "+v+"/me/2fa/disable", a.route("", a.twofaDisable))
	m.HandleFunc("POST "+v+"/me/2fa/recovery-codes", a.route("", a.twofaNewRecoveryCodes))
	m.HandleFunc("POST "+v+"/users/{id}/2fa/reset", a.route("users:manage", a.twofaReset))
	m.HandleFunc("POST "+v+"/auth/logout", a.route("", a.logout))
	m.HandleFunc("GET "+v+"/me", a.route("", a.me))
	m.HandleFunc("GET "+v+"/session", a.route("-", a.session))
	m.HandleFunc("POST "+v+"/me/password", a.route("", a.changePassword))

	m.HandleFunc("GET "+v+"/health", a.route("health:read", a.healthDetailHandler))
	m.HandleFunc("GET "+v+"/stats", a.route("stats:read", a.stats))

	m.HandleFunc("GET "+v+"/clients", a.route("clients:read", a.listClients))
	m.HandleFunc("POST "+v+"/clients", a.route("clients:write", a.createClient))
	m.HandleFunc("POST "+v+"/clients/bulk", a.route("clients:write", a.bulkClients))
	m.HandleFunc("GET "+v+"/clients/{id}", a.route("clients:read", a.getClient))
	m.HandleFunc("GET "+v+"/clients/{id}/aliases", a.route("clients:read", a.listAliases))
	m.HandleFunc("PATCH "+v+"/clients/{id}", a.route("clients:write", a.patchClient))
	m.HandleFunc("DELETE "+v+"/clients/{id}", a.route("clients:write", a.deleteClient))
	m.HandleFunc("POST "+v+"/clients/{id}/aliases", a.route("clients:write", a.addAlias))
	m.HandleFunc("PATCH "+v+"/aliases/{id}", a.route("clients:write", a.patchAlias))
	m.HandleFunc("DELETE "+v+"/aliases/{id}", a.route("clients:write", a.deleteAlias))

	m.HandleFunc("GET "+v+"/activity", a.route("activity:read", a.recentActivity))
	m.HandleFunc("GET "+v+"/logs/search", a.route("logs:search", a.logSearch))
	m.HandleFunc("GET "+v+"/logs/verify", a.route("audit:verify", a.logsVerifyHandler))
	m.HandleFunc("GET "+v+"/bounces", a.route("logs:search", a.listBounces))
	m.HandleFunc("GET "+v+"/audit", a.route("audit:read", a.queryAudit))
	m.HandleFunc("GET "+v+"/audit/status", a.route("audit:read", a.auditStatus))
	m.HandleFunc("PUT "+v+"/audit/hold", a.route("audit:hold", a.auditSetHold))
	m.HandleFunc("POST "+v+"/audit/anchor/send", a.route("audit:hold", a.auditAnchorSendNow))
	m.HandleFunc("GET "+v+"/audit/anchor-check", a.route("audit:verify", a.auditAnchorCheck))
	m.HandleFunc("GET "+v+"/audit/verify", a.route("audit:verify", a.auditVerifyHandler))

	m.HandleFunc("GET "+v+"/queue", a.route("queue:read", a.listQueue))
	m.HandleFunc("POST "+v+"/queue/{id}/retry", a.route("queue:write", a.queueRetry))
	m.HandleFunc("POST "+v+"/queue/{id}/cancel", a.route("queue:write", a.queueCancel))

	m.HandleFunc("GET "+v+"/users", a.route("users:manage", a.listUsers))
	m.HandleFunc("POST "+v+"/users", a.route("users:manage", a.createUser))
	m.HandleFunc("PATCH "+v+"/users/{id}", a.route("users:manage", a.patchUser))
	m.HandleFunc("DELETE "+v+"/users/{id}", a.route("users:manage", a.deleteUser))

	m.HandleFunc("GET "+v+"/trusted-logins", a.route("trusted:manage", a.listTrusted))
	m.HandleFunc("POST "+v+"/trusted-logins", a.route("trusted:manage", a.createTrusted))
	m.HandleFunc("PATCH "+v+"/trusted-logins/{id}", a.route("trusted:manage", a.patchTrusted))
	m.HandleFunc("DELETE "+v+"/trusted-logins/{id}", a.route("trusted:manage", a.deleteTrusted))
	m.HandleFunc("GET "+v+"/certificates", a.route("certs:manage", a.listCertificates))
	m.HandleFunc("POST "+v+"/certificates/stage", a.route("certs:manage", a.stageCertificate))
	m.HandleFunc("POST "+v+"/certificates/install", a.route("certs:manage", a.installCertificate))
	m.HandleFunc("POST "+v+"/certificates/rollback", a.route("certs:manage", a.rollbackCertificate))
	m.HandleFunc("POST "+v+"/certificates/csr", a.route("certs:manage", a.createCertificateRequest))
	m.HandleFunc("DELETE "+v+"/certificates/csr/{id}", a.route("certs:manage", a.deleteCertificateRequest))
	m.HandleFunc("GET "+v+"/alerts/settings", a.route("alerts:read", a.alertsGetSettings))
	m.HandleFunc("PUT "+v+"/alerts/settings", a.route("alerts:manage", a.alertsPutSettings))
	m.HandleFunc("GET "+v+"/alerts/recipients", a.route("alerts:read", a.alertsListRecipients))
	m.HandleFunc("POST "+v+"/alerts/recipients", a.route("alerts:manage", a.alertsCreateRecipient))
	m.HandleFunc("PATCH "+v+"/alerts/recipients/{id}", a.route("alerts:manage", a.alertsPatchRecipient))
	m.HandleFunc("DELETE "+v+"/alerts/recipients/{id}", a.route("alerts:manage", a.alertsDeleteRecipient))
	m.HandleFunc("POST "+v+"/alerts/recipients/{id}/test", a.route("alerts:manage", a.alertsTestRecipient))
	m.HandleFunc("GET "+v+"/alerts/history", a.route("alerts:read", a.alertsHistory))
	m.HandleFunc("GET "+v+"/sources", a.route("sources:manage", a.listSources))
	m.HandleFunc("POST "+v+"/sources", a.route("sources:manage", a.createSource))
	m.HandleFunc("PATCH "+v+"/sources/{id}", a.route("sources:manage", a.patchSource))
	m.HandleFunc("POST "+v+"/sources/{id}/login", a.route("sources:manage", a.sourceLoginCreate))
	m.HandleFunc("DELETE "+v+"/sources/{id}/login", a.route("sources:manage", a.sourceLoginDelete))
	m.HandleFunc("DELETE "+v+"/sources/{id}", a.route("sources:manage", a.deleteSource))

	m.HandleFunc("GET "+v+"/apikeys", a.route("keys:manage", a.listKeys))
	m.HandleFunc("POST "+v+"/apikeys", a.route("keys:manage", a.createKey))
	m.HandleFunc("PATCH "+v+"/apikeys/{id}", a.route("keys:manage", a.patchKey))
	m.HandleFunc("DELETE "+v+"/apikeys/{id}", a.route("keys:manage", a.deleteKey))
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, bad("invalid id")
	}
	return id, nil
}

func checkPassword(pw string) error {
	if len(pw) < 12 {
		return bad("password must be at least 12 characters")
	}
	if len(pw) > 72 {
		return bad("password must be at most 72 characters")
	}
	return nil
}

func (a *App) login(w http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	var in struct{ Username, Password string }
	if err := readJSONMax(r, &in, 8<<10); err != nil { // a login body is tiny; refuse anything big before it is parsed
		return nil, err
	}
	in.Username = shortName(in.Username) // valid usernames are <= 64 bytes; never store or keep more of attacker text
	ip := a.clientIP(r)
	nk, lname := netKey(ip), strings.ToLower(in.Username) // IPv6 counts per /64
	kIP, kPair, kUser := "ip|"+nk, "up|"+lname+"|"+nk, "u|"+lname
	trusted := a.isTrustedLogin(ip) // trusted addresses are never blocked and never cause a block (right credentials still required)
	if !trusted {
		if a.lg.blockedAt(kIP, loginIPMax) || a.lg.blockedAt(kPair, loginPairMax) {
			a.auditUnauth(Event{Kind: "admin", Actor: in.Username, IP: ip, Action: "auth.login_blocked", Object: in.Username})
			return nil, &apiErr{429, "too many failed attempts, try again later"}
		}
		// a user name that is being guessed from many addresses is never locked (that would let anyone lock the real user out),
		// its attempts just wait a little longer the more failures there were
		if d := a.lg.loginDelay(a.lg.count(kUser)); d > 0 {
			// refused = this address already has several delayed attempts in flight. That alone could be an office behind one address,
			// so it is only a flood (429) when the address has ALSO failed repeatedly: a flood has failures by definition, a crowd of
			// people signing in has not.
			if _, _, refused := a.lg.wait(r.Context(), lname, nk, d); refused && a.lg.count(kIP) >= 3 {
				return nil, &apiErr{429, "too many sign-in attempts from your address at the moment, try again shortly"}
			}
		}
	}
	var id int64
	var hash, role string
	var disabled, must, totp int
	err := a.db.r.QueryRow(`SELECT id,pass_hash,role,disabled,must_change,totp_enabled FROM users WHERE username=?`, in.Username).Scan(&id, &hash, &role, &disabled, &must, &totp)
	if err == sql.ErrNoRows {
		bcrypt.CompareHashAndPassword(dummyHash, []byte(in.Password)) // equalise timing
	}
	if err != nil || disabled == 1 || bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Password)) != nil {
		if !trusted {
			a.lg.fail(kIP)
			a.lg.fail(kPair)
			a.lg.fail(kUser)
		}
		metrics.loginFailed.Add(1)
		a.auditUnauth(Event{Kind: "admin", Actor: in.Username, IP: ip, Action: "auth.login_failed", Object: in.Username})
		return nil, &apiErr{401, "invalid credentials"}
	}
	if totp == 1 { // password is right: the session starts only after a valid code (login2fa)
		return map[string]any{"mfa_required": true, "mfa_token": a.mfaBegin(id, in.Username, role, must == 1, ip)}, nil
	}
	return a.startSession(w, r, id, in.Username, role, must == 1, ip, "")
}

// startSession creates the session cookie after a complete sign-in (password, and the code when two-factor is on).
func (a *App) startSession(w http.ResponseWriter, r *http.Request, id int64, name, role string, must bool, ip, method string) (any, error) {
	tok := randSecret(48)
	now := time.Now()
	exp := now.Add(12 * time.Hour)
	if _, err := a.db.w.Exec(`INSERT INTO sessions(token_hash,user_id,created_at,expires_at,ip) VALUES(?,?,?,?,?)`, sha256hex(tok), id, now.Unix(), exp.Unix(), ip); err != nil {
		return nil, err
	}
	a.db.w.Exec(`UPDATE users SET last_login=? WHERE id=?`, now.Unix(), id)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", Expires: exp, HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
	var det map[string]any
	if method != "" {
		det = map[string]any{"second_factor": method}
	}
	a.audit.LogSync(Event{Kind: "admin", Actor: name, IP: ip, Action: "auth.login", Object: name, Detail: det})
	setActor(r, name) // only successful logins: a failed attempt may contain a mistyped password
	return map[string]any{"username": name, "role": role, "must_change": must}, nil
}

func (a *App) logout(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.db.w.Exec(`DELETE FROM sessions WHERE token_hash=?`, sha256hex(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
	a.adm(p, "auth.logout", p.Name, nil)
	return map[string]bool{"ok": true}, nil
}

func (a *App) me(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	perms := []string{}
	for k := range rolePerms[p.Role] {
		perms = append(perms, k)
	}
	return map[string]any{"username": p.Name, "role": p.Role, "must_change": p.Must, "permissions": perms, "need_2fa": p.Need2FA, "totp": p.TOTP}, nil
}

// session lets the UI ask "am I signed in?" without provoking a 401 (and a browser console error) when signed out.
func (a *App) session(w http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	p, err := a.authenticate(r)
	if err != nil || p.Kind != "user" {
		return map[string]any{"authenticated": false}, nil
	}
	out, _ := a.me(w, r, p)
	m := out.(map[string]any)
	m["authenticated"] = true
	return m, nil
}

func (a *App) changePassword(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if p.Kind != "user" {
		return nil, forbidden("only interactive users have passwords")
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if err := checkPassword(in.New); err != nil {
		return nil, err
	}
	var hash string
	a.db.r.QueryRow(`SELECT pass_hash FROM users WHERE id=?`, p.UserID).Scan(&hash)
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(in.Current)) != nil {
		return nil, &apiErr{401, "current password is wrong"}
	}
	h, _ := bcrypt.GenerateFromPassword([]byte(in.New), 12)
	a.db.w.Exec(`UPDATE users SET pass_hash=?, must_change=0 WHERE id=?`, string(h), p.UserID)
	// end every other session of this user
	cur := ""
	if c, err := r.Cookie(sessionCookie); err == nil {
		cur = sha256hex(c.Value)
	}
	a.db.w.Exec(`DELETE FROM sessions WHERE user_id=? AND token_hash<>?`, p.UserID, cur)
	a.adm(p, "user.password_change", p.Name, nil)
	return map[string]bool{"ok": true}, nil
}

// queryAudit serves the administrative audit log (SQLite, hash-chained) with filters and keyset pagination.
// Mail traffic is NOT in this table; it lives in the searchable log files (see logsearch.go).
func (a *App) queryAudit(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	q := r.URL.Query()
	where, args := []string{"kind='admin'"}, []any{}
	for _, f := range []string{"actor", "action", "object", "ip"} {
		if v := q.Get(f); v != "" {
			where = append(where, f+"=?")
			args = append(args, v)
		}
	}
	if v := q.Get("action_prefix"); v != "" {
		where = append(where, "action LIKE ?")
		args = append(args, strings.NewReplacer("%", "", "_", "").Replace(v)+"%")
	}
	if v := q.Get("q"); v != "" {
		where = append(where, "(instr(object,?)>0 OR instr(detail,?)>0)")
		args = append(args, v, v)
	}
	if t, ok := parseTime(q.Get("from")); ok {
		where = append(where, "ts>=?")
		args = append(args, t)
	}
	if t, ok := parseTime(q.Get("to")); ok {
		where = append(where, "ts<=?")
		args = append(args, t)
	}
	if v, err := strconv.ParseInt(q.Get("before_id"), 10, 64); err == nil {
		where = append(where, "id<?")
		args = append(args, v)
	}
	limit := 100
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 1000 {
		limit = n
	}
	rows, err := a.db.r.Query(`SELECT id,ts,actor,ip,action,object,detail FROM audit WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	var last int64
	for rows.Next() {
		var id, ts int64
		var actor, ip, action, object, detail string
		rows.Scan(&id, &ts, &actor, &ip, &action, &object, &detail)
		items = append(items, map[string]any{"id": id, "ts": ts, "actor": actor, "ip": ip, "action": action, "object": object, "detail": json.RawMessage(detail)})
		last = id
	}
	return map[string]any{"items": items, "next_before_id": last}, nil
}

func parseTime(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UnixMilli(), true
	}
	return 0, false
}
