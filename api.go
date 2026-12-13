package main

import (
	"crypto/tls"
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

//go:embed web
var webFS embed.FS

// ---------- roles & permissions ----------

var rolePerms = map[string]map[string]bool{
	"superadmin": {"clients:read": true, "clients:reveal": true, "clients:write": true, "queue:read": true, "queue:write": true,
		"activity:read": true, "logs:search": true, "audit:read": true, "audit:verify": true, "users:manage": true, "sources:manage": true, "keys:manage": true, "stats:read": true, "health:read": true, "metrics:read": true, "trusted:manage": true, "certs:manage": true, "alerts:manage": true, "alerts:read": true},
	"admin": {"clients:read": true, "clients:reveal": true, "clients:write": true, "queue:read": true, "queue:write": true,
		"activity:read": true, "logs:search": true, "stats:read": true, "health:read": true, "alerts:manage": true, "alerts:read": true},
	"auditor":     {"clients:read": true, "queue:read": true, "activity:read": true, "logs:search": true, "audit:read": true, "audit:verify": true, "stats:read": true, "health:read": true, "alerts:read": true},
	"integration": {"clients:read": true, "clients:write": true, "stats:read": true}, // for platform API keys; cannot reveal real e-mails
	"monitor":     {"metrics:read": true, "health:read": true},                       // for monitoring API keys (Prometheus); sees no client data
}

func validRole(r string) bool { _, ok := rolePerms[r]; return ok }

type Principal struct {
	Kind   string // "user" | "key"
	Name   string
	Role   string
	UserID int64
	IP     string
	Must   bool

	TOTP     bool  // two-factor sign-in is set up for this user
	Need2FA  bool  // a role that must use two-factor sign-in has not set it up yet: only the setup endpoints work
	KeyID    int64 // API keys only
	KeyLimit int   // changes per hour allowed for the key (0 = no limit)
}

func (p *Principal) can(perm string) bool { return rolePerms[p.Role][perm] }
func (p *Principal) actor() string {
	if p.Kind == "key" {
		return "key:" + p.Name
	}
	return p.Name
}

// ---------- plumbing ----------

type apiErr struct {
	code int
	msg  string
}

func (e *apiErr) Error() string { return e.msg }

func bad(msg string) error       { return &apiErr{400, msg} }
func notFound(msg string) error  { return &apiErr{404, msg} }
func conflict(msg string) error  { return &apiErr{409, msg} }
func forbidden(msg string) error { return &apiErr{403, msg} }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) error { return readJSONMax(r, v, 1<<20) }

func readJSONMax(r *http.Request, v any, max int64) error {
	d := json.NewDecoder(http.MaxBytesReader(nil, r.Body, max))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return bad("invalid JSON: " + err.Error())
	}
	return nil
}

func (a *App) clientIP(r *http.Request) string {
	if a.cfg.TrustProxy && a.cfg.fromTrustedProxy(r.RemoteAddr) {
		if x := r.Header.Get("X-Forwarded-For"); x != "" {
			parts := strings.Split(x, ",")
			// last hop = added by our trusted proxy; anything that is not an address is ignored
			if ip, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
				return ip.Unmap().String()
			}
		}
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

type handler func(w http.ResponseWriter, r *http.Request, p *Principal) (any, error)

// route wraps a handler with authentication, permission check and uniform JSON/error output.
// perm "" = any authenticated user; perm "-" = public.
func (a *App) route(perm string, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var p *Principal
		if perm != "-" {
			var err error
			if p, err = a.authenticate(r); err != nil {
				writeJSON(w, 401, map[string]string{"error": "authentication required"})
				return
			}
			setActor(r, p.actor())
			if p.Must && r.URL.Path != "/api/v1/me/password" && r.URL.Path != "/api/v1/auth/logout" && r.URL.Path != "/api/v1/me" {
				writeJSON(w, 403, map[string]string{"error": "password change required"})
				return
			}
			if p.Need2FA && !allowedBefore2FA(r.URL.Path) {
				writeJSON(w, 403, map[string]any{"error": "two-factor setup required", "need_2fa": true})
				return
			}
			if perm != "" && !p.can(perm) {
				a.audit.Log(Event{Kind: "admin", Actor: p.actor(), IP: p.IP, Action: "auth.denied", Object: r.Method + " " + r.URL.Path, Detail: map[string]any{"need": perm}})
				writeJSON(w, 403, map[string]string{"error": "forbidden"})
				return
			}
		}
		if p != nil && p.Kind == "key" && r.Method != "GET" && r.Method != "HEAD" && !a.keyCharge(p, 1, time.Now()) {
			a.auditUnauth(Event{Kind: "admin", Actor: p.actor(), IP: p.IP, Action: "auth.key_limit", Object: p.Name, Detail: map[string]any{"limit": p.KeyLimit}})
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": keyLimitError(p.KeyLimit).Error()})
			return
		}
		out, err := h(w, r, p)
		if err != nil {
			code, msg := 500, "internal error"
			if ae, ok := err.(*apiErr); ok {
				code, msg = ae.code, ae.msg
				if code == http.StatusTooManyRequests {
					w.Header().Set("Retry-After", "60")
				}
			} else {
				log.Printf("api error %s: %v", r.URL.Path, err)
			}
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		if out != nil {
			writeJSON(w, 200, out)
		}
	}
}

const sessionCookie = "ab_session"

func (a *App) authenticate(r *http.Request) (*Principal, error) {
	ip := a.clientIP(r)
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		hash := sha256hex(strings.TrimPrefix(h, "Bearer "))
		var id int64
		var name, role, allowed string
		var limit int
		err := a.db.r.QueryRow(`SELECT id,name,role,allowed_ips,write_per_hour FROM api_keys WHERE key_hash=? AND disabled=0`, hash).Scan(&id, &name, &role, &allowed, &limit)
		if err != nil {
			return nil, err
		}
		if !keyIPAllowed(allowed, ip) { // answered like a wrong key: the caller learns nothing about the key
			a.auditUnauth(Event{Kind: "admin", Actor: "key:" + name, IP: ip, Action: "auth.key_ip_refused", Object: name})
			return nil, http.ErrNoCookie
		}
		go a.db.w.Exec(`UPDATE api_keys SET last_used=? WHERE id=?`, time.Now().Unix(), id)
		return &Principal{Kind: "key", Name: name, Role: role, IP: ip, KeyID: id, KeyLimit: limit}, nil
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil, err
	}
	// cookie-authenticated state changes need a custom header: cross-site forms/fetches cannot set it
	if r.Method != "GET" && r.Method != "HEAD" && r.Header.Get("X-AliasBox") != "1" {
		return nil, http.ErrNoCookie
	}
	p := &Principal{Kind: "user", IP: ip}
	var must, totp int
	err = a.db.r.QueryRow(`SELECT u.id,u.username,u.role,u.must_change,u.totp_enabled FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.token_hash=? AND s.expires_at>? AND u.disabled=0`, sha256hex(c.Value), time.Now().Unix()).Scan(&p.UserID, &p.Name, &p.Role, &must, &totp)
	if err != nil {
		return nil, err
	}
	p.Must = must == 1
	p.TOTP = totp == 1
	p.Need2FA = a.cfg.requires2FA(p.Role) && !p.TOTP
	return p, nil
}

// adm records an administrative action; it returns after the event is committed.
func (a *App) adm(p *Principal, action, object string, detail map[string]any) {
	a.audit.LogSync(Event{Kind: "admin", Actor: p.actor(), IP: p.IP, Action: action, Object: object, Detail: detail})
}

// ---------- login throttling ----------

type loginLimiter struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{m: map[string][]time.Time{}} }

func (l *loginLimiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-15 * time.Minute)
	v := l.m[key][:0]
	for _, t := range l.m[key] {
		if t.After(cut) {
			v = append(v, t)
		}
	}
	l.m[key] = v
	return len(v) >= 8
}

// reserve books an attempt before it is checked (check and booking under one lock, so parallel guesses cannot all slip
// through); the caller refunds it when the attempt turns out to be right.
func (l *loginLimiter) reserve(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-15 * time.Minute)
	v := l.m[key][:0]
	for _, t := range l.m[key] {
		if t.After(cut) {
			v = append(v, t)
		}
	}
	if len(v) >= 8 {
		l.m[key] = v
		return false
	}
	l.m[key] = append(v, time.Now())
	return true
}

func (l *loginLimiter) refund(key string) {
	l.mu.Lock()
	if n := len(l.m[key]); n > 0 {
		l.m[key] = l.m[key][:n-1]
	}
	l.mu.Unlock()
}

func (l *loginLimiter) fail(key string) {
	l.mu.Lock()
	l.m[key] = append(l.m[key], time.Now())
	l.mu.Unlock()
}

var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("dummy-password-for-timing"), 12)

// ---------- HTTP server ----------

func (a *App) newHTTPServer() *http.Server {
	mux := http.NewServeMux()
	a.registerRoutes(mux)
	sub, _ := fs.Sub(webFS, "web")
	files := http.FileServer(http.FS(sub))
	mux.Handle("/", files)

	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if a.cfg.HTTPCert != "" || a.cfg.HTTPBehindProxy { // the browser must stay on HTTPS
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		mux.ServeHTTP(w, r)
	})
	s := &http.Server{Addr: a.cfg.HTTPAddr, Handler: a.withAccessLog(root), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second}
	min := uint16(tls.VersionTLS13)
	if a.cfg.HTTPMinTLS == "1.2" {
		min = tls.VersionTLS12
	}
	s.TLSConfig = &tls.Config{MinVersion: min, CurvePreferences: a.cfg.httpCurves()}
	if a.cfg.HTTPCert != "" && a.initWebCert() == nil { // a renewed certificate is picked up without a restart (certs.go)
		s.TLSConfig.GetCertificate = a.webCert.GetCertificate
	}
	if a.cfg.HTTPTLSPQ == "require" {
		s.TLSConfig.MinVersion = tls.VersionTLS13 // the hybrid key exchange exists in TLS 1.3 only
	}
	return s
}
