package main

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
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
		"activity:read": true, "logs:search": true, "audit:read": true, "audit:verify": true, "users:manage": true, "sources:manage": true, "keys:manage": true, "stats:read": true, "health:read": true, "metrics:read": true, "trusted:manage": true, "certs:manage": true, "alerts:manage": true, "alerts:read": true, "audit:hold": true},
	"admin": {"clients:read": true, "clients:reveal": true, "clients:write": true, "queue:read": true, "queue:write": true,
		"activity:read": true, "logs:search": true, "stats:read": true, "health:read": true, "alerts:manage": true, "alerts:read": true},
	"auditor":     {"clients:read": true, "queue:read": true, "activity:read": true, "logs:search": true, "audit:read": true, "audit:verify": true, "stats:read": true, "health:read": true, "alerts:read": true},
	"integration": {"clients:read": true, "clients:write": true, "stats:read": true}, // for API keys of sending systems; cannot reveal real e-mails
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

// Login throttling (B-032). Failures are counted in 15-minute windows under three keys:
//
//	up|<user>|<ip>  one user name from one address: 8 failures block that pair only, so nobody can lock a user out for everybody
//	                else by failing logins for the name from elsewhere;
//	ip|<ip>         one address: 20 failures (any names) block the address, the answer to password spraying from one place;
//	u|<user>        one user name from everywhere: never a block, only a growing delay (loginDelay) on that name's attempts, which
//	                slows a distributed guess without handing anyone a way to lock the real user out.
//
// Trusted addresses are exempt from all three (handlers_trusted.go). Keys of quiet clients are forgotten (prune).
const (
	loginPairMax    = 8
	loginIPMax      = 20
	loginWindow     = 15 * time.Minute
	loginMaxKeys    = 500000
	loginMaxSleeper = 256 // delayed logins sleeping at the same time, all names together
	loginNameSleep  = 16  // ... and for one user name; past either cap an attempt simply goes on WITHOUT the delay
	loginIPSleep    = 2   // delayed attempts in flight from one address (one person has one): a flood from a single address is refused (429)
)

type loginLimiter struct {
	mu       sync.Mutex
	m        map[string][]time.Time
	mfa      map[string][]time.Time // two-factor codes, keyed by real user names (bounded by the number of users): never subject to the cap
	delay    time.Duration          // base unit of the growing delay (default 100 ms; tests make it tiny)
	sleepers int
	byName   map[string]int
	byIP     map[string]int
	sleep    func(ctx context.Context, d time.Duration) // replaceable in tests
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{m: map[string][]time.Time{}, mfa: map[string][]time.Time{}, byName: map[string]int{}, byIP: map[string]int{}, delay: 100 * time.Millisecond, sleep: ctxSleep}
}

func ctxSleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// recent returns the timestamps of key inside the window (pruned in place).
func (l *loginLimiter) recent(key string) []time.Time {
	cut := time.Now().Add(-loginWindow)
	v := l.m[key][:0]
	for _, t := range l.m[key] {
		if t.After(cut) {
			v = append(v, t)
		}
	}
	if len(v) == 0 {
		delete(l.m, key)
		return nil
	}
	l.m[key] = v
	return v
}

func (l *loginLimiter) blocked(key string) bool { return l.blockedAt(key, loginPairMax) }

func (l *loginLimiter) blockedAt(key string, max int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(key)) >= max
}

func (l *loginLimiter) count(key string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(key))
}

// loginDelay is how long attempts for a user name wait after n failures in the window (from everywhere): nothing up to 4, then
// 2x per extra failure from one unit (100 ms), at most 3 s.
func (l *loginLimiter) loginDelay(n int) time.Duration {
	if n < 5 {
		return 0
	}
	d := l.delay
	for i := 5; i < n && d < 3*time.Second; i++ {
		d *= 2
	}
	if d > 3*time.Second {
		d = 3 * time.Second
	}
	return d
}

// wait delays an attempt for a user name by d (the growing delay).
//   - refused: this address already has loginIPSleep delayed attempts in flight, so it is flooding: the caller answers 429. A person
//     has one attempt at a time; the real user is never refused because of somebody else's flood.
//   - capped: all delay slots (all names together, or this name's) are taken: the attempt goes on WITHOUT the delay, whoever it is
//     from, so filling the slots can never keep the real user out.
//   - slept: it waited d.
func (l *loginLimiter) wait(ctx context.Context, name, ip string, d time.Duration) (slept, capped, refused bool) {
	l.mu.Lock()
	if l.byIP[ip] >= loginIPSleep {
		l.mu.Unlock()
		return false, false, true
	}
	if l.sleepers >= loginMaxSleeper || l.byName[name] >= loginNameSleep {
		l.mu.Unlock()
		return false, true, false
	}
	l.sleepers++
	l.byName[name]++
	l.byIP[ip]++
	l.mu.Unlock()
	l.sleep(ctx, d)
	l.mu.Lock()
	l.sleepers--
	if l.byName[name]--; l.byName[name] <= 0 {
		delete(l.byName, name)
	}
	if l.byIP[ip]--; l.byIP[ip] <= 0 {
		delete(l.byIP, ip)
	}
	l.mu.Unlock()
	return true, false, false
}

// prune forgets the keys that have had no failure in the window and keeps the table bounded: if it is still over the cap, the keys
// with the oldest last failure go, in one sort (not one scan per key). Returns how many keys it removed.
func (l *loginLimiter) prune() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for k := range l.m {
		if l.recent(k) == nil {
			n++
		}
	}
	if over := len(l.m) - loginMaxKeys; over > 0 {
		l.evictLocked(over)
		n += over
	}
	// two-factor keys of users that have been quiet for a window
	for k := range l.mfa {
		cut := time.Now().Add(-loginWindow)
		quiet := true
		for _, t := range l.mfa[k] {
			if t.After(cut) {
				quiet = false
				break
			}
		}
		if quiet {
			delete(l.mfa, k)
			n++
		}
	}
	return n
}

// hotUsers lists the user names with at least min failures in the window, from all addresses together (for the alert).
func (l *loginLimiter) hotUsers(min int) map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]int{}
	for k := range l.m {
		if strings.HasPrefix(k, "u|") {
			if n := len(l.recent(k)); n >= min {
				out[k[2:]] = n
			}
		}
	}
	return out
}

// netKey is the address as the throttle sees it: an IPv4 address as it is, an IPv6 address as its /64 (one subscriber owns a whole
// /64, so counting single addresses would let one machine dodge every limit by rotating addresses).
func netKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.String()
		}
	}
	return a.String()
}

// reserve books an attempt before it is checked (check and booking under one lock, so parallel guesses cannot all slip
// through); the caller refunds it when the attempt turns out to be right. Used for the two-factor code, per real user name, in a
// table of its own: it is bounded by the number of users and cannot be pushed out or filled by junk keys.
func (l *loginLimiter) reserve(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-loginWindow)
	v := l.mfa[key][:0]
	for _, t := range l.mfa[key] {
		if t.After(cut) {
			v = append(v, t)
		}
	}
	if len(v) >= loginPairMax {
		l.mfa[key] = v
		return false
	}
	l.mfa[key] = append(v, time.Now())
	return true
}

func (l *loginLimiter) refund(key string) {
	l.mu.Lock()
	if n := len(l.mfa[key]); n > 0 {
		l.mfa[key] = l.mfa[key][:n-1]
	}
	l.mu.Unlock()
}

// fail records a failure. At the cap the oldest tenth of the keys is dropped first (one sort), so the newest failures, which are the
// ones that matter, are always recorded and the table cannot grow without bound.
func (l *loginLimiter) fail(key string) {
	l.mu.Lock()
	if _, known := l.m[key]; !known && len(l.m) >= loginMaxKeys {
		l.evictLocked(loginMaxKeys / 10)
	}
	l.m[key] = append(l.m[key], time.Now())
	l.mu.Unlock()
}

// evictLocked removes the n keys with the oldest last failure.
func (l *loginLimiter) evictLocked(n int) {
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(l.m))
	for k, v := range l.m {
		all = append(all, kv{k, v[len(v)-1]})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	if n > len(all) {
		n = len(all)
	}
	for _, e := range all[:n] {
		delete(l.m, e.k)
	}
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
