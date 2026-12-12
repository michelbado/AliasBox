package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// B-035: the web UI and API are served over HTTPS (own certificate), or plain HTTP behind a proxy that the operator
// declares terminates HTTPS, or plain HTTP on this machine only. A listener open to the network that is none of those
// refuses to start instead of silently sending passwords and session cookies in clear.

func TestHTTPExposureRules(t *testing.T) {
	cases := []struct {
		name     string
		c        Config
		wantMode string
		wantErr  string
	}{
		{"loopback, plain: fine", Config{HTTPAddr: "127.0.0.1:8080"}, "loopback", ""},
		{"localhost, plain: fine", Config{HTTPAddr: "localhost:8080"}, "loopback", ""},
		{"IPv6 loopback, plain: fine", Config{HTTPAddr: "[::1]:8080"}, "loopback", ""},
		{"all interfaces, plain: refused", Config{HTTPAddr: "0.0.0.0:8080"}, "", "ALIASBOX_BEHIND_PROXY"},
		{"no host (all interfaces), plain: refused", Config{HTTPAddr: ":8080"}, "", "ALIASBOX_HTTP_CERT"},
		{"private address, plain: refused (still the network)", Config{HTTPAddr: "10.0.0.5:8080"}, "", "ALIASBOX_ALLOW_PLAIN_HTTP"},
		{"own certificate", Config{HTTPAddr: "0.0.0.0:8443", HTTPCert: "c", HTTPKey: "k"}, "tls", ""},
		{"behind a declared TLS proxy", Config{HTTPAddr: "0.0.0.0:8080", HTTPBehindProxy: true}, "proxy", ""},
		{"behind a proxy on loopback", Config{HTTPAddr: "127.0.0.1:8080", HTTPBehindProxy: true}, "proxy", ""},
		{"proxy that re-encrypts to us", Config{HTTPAddr: "0.0.0.0:8443", HTTPBehindProxy: true, HTTPCert: "c", HTTPKey: "k"}, "tls", ""},
		{"plain HTTP explicitly acknowledged", Config{HTTPAddr: "0.0.0.0:8080", AllowPlainHTTP: true}, "plain-acknowledged", ""},
		{"certificate without key", Config{HTTPAddr: "127.0.0.1:8080", HTTPCert: "c"}, "", "HTTP_KEY"},
		{"key without certificate", Config{HTTPAddr: "127.0.0.1:8080", HTTPKey: "k"}, "", "HTTP_CERT"},
		{"minimum TLS version must be 1.2 or 1.3", Config{HTTPAddr: "127.0.0.1:8080", HTTPMinTLS: "1.0"}, "", "ALIASBOX_HTTP_TLS_MIN"},
		{"minimum TLS 1.2 accepted", Config{HTTPAddr: "127.0.0.1:8080", HTTPMinTLS: "1.2"}, "loopback", ""},
	}
	for _, c := range cases {
		mode, err := c.c.httpExposure()
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: want an error mentioning %q, got mode %q err %v", c.name, c.wantErr, mode, err)
			}
			continue
		}
		if err != nil || mode != c.wantMode {
			t.Errorf("%s: want mode %q, got %q err %v", c.name, c.wantMode, mode, err)
		}
	}
}

func TestCookieSecureFollowsHowTheWebInterfaceIsExposed(t *testing.T) {
	load := func(env map[string]string) *Config {
		dir := t.TempDir()
		for _, k := range []string{"ALLOW_PLAIN_HTTP", "BEHIND_PROXY", "COOKIE_SECURE", "HTTP_CERT"} {
			t.Setenv("ALIASBOX_"+k, "")
		}
		t.Setenv("ALIASBOX_DATA", dir+"/d")
		t.Setenv("ALIASBOX_LOG_DIR", dir+"/l")
		for k, v := range env {
			t.Setenv("ALIASBOX_"+k, v)
		}
		c, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if !load(nil).CookieSecure {
		t.Error("default: session cookies are Secure")
	}
	if !load(map[string]string{"BEHIND_PROXY": "true"}).CookieSecure {
		t.Error("behind a TLS proxy the browser speaks HTTPS: cookies stay Secure")
	}
	if load(map[string]string{"ALLOW_PLAIN_HTTP": "true"}).CookieSecure {
		t.Error("acknowledged plain HTTP: a Secure cookie would never be accepted by the browser, so it must not be set")
	}
	if !load(map[string]string{"ALLOW_PLAIN_HTTP": "true", "COOKIE_SECURE": "true"}).CookieSecure {
		t.Error("an explicit COOKIE_SECURE=true always wins")
	}
}

func selfSigned(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "aliasbox.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	kb, _ := x509.MarshalECPrivateKey(k)
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return
}

func serveTLS(t *testing.T, a *App) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := a.newHTTPServer()
	go srv.ServeTLS(ln, "", "") // the certificate comes from GetCertificate (hot reload)
	t.Cleanup(func() { srv.Close() })
	return "https://" + ln.Addr().String()
}

func tlsClient(min, max uint16) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: min, MaxVersion: max}}}
}

func TestBuiltInHTTPSServesTLS13ByDefaultAndTLS12WhenAllowed(t *testing.T) {
	a := newTestApp(t)
	a.cfg.HTTPCert, a.cfg.HTTPKey = selfSigned(t)
	url := serveTLS(t, a)

	resp, err := tlsClient(tls.VersionTLS13, tls.VersionTLS13).Get(url + "/healthz")
	if err != nil {
		t.Fatalf("a TLS 1.3 client must connect: %v", err)
	}
	resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Errorf("not TLS 1.3: %+v", resp.TLS)
	}
	if resp.Header.Get("Strict-Transport-Security") == "" {
		t.Error("HTTPS responses must carry HSTS")
	}
	if _, err := tlsClient(tls.VersionTLS12, tls.VersionTLS12).Get(url + "/healthz"); err == nil {
		t.Error("by default a TLS 1.2-only client must be refused")
	}
	// an operator with older API clients can lower the minimum to TLS 1.2
	b := newTestApp(t)
	b.cfg.HTTPCert, b.cfg.HTTPKey, b.cfg.HTTPMinTLS = a.cfg.HTTPCert, a.cfg.HTTPKey, "1.2"
	url2 := serveTLS(t, b)
	resp, err = tlsClient(tls.VersionTLS12, tls.VersionTLS12).Get(url2 + "/healthz")
	if err != nil {
		t.Fatalf("with HTTP_TLS_MIN=1.2 a TLS 1.2 client must connect: %v", err)
	}
	resp.Body.Close()
	if _, err := tlsClient(tls.VersionTLS10, tls.VersionTLS11).Get(url2 + "/healthz"); err == nil {
		t.Error("TLS 1.0/1.1 must never be accepted")
	}
}

func TestProxyModeServesPlainHTTPWithHSTSAndSecureCookies(t *testing.T) {
	a := newTestApp(t)
	a.cfg.HTTPBehindProxy, a.cfg.CookieSecure = true, true
	a.addUser(t, "root", "superadmin", pw1)
	h := a.newHTTPServer().Handler
	req := httptest.NewRequest("GET", "/api/v1/session", nil) // public, needs no Postfix hooks
	req.RemoteAddr = "127.0.0.1:5000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("plain HTTP from the proxy must work: %d", rec.Code)
	}
	if rec.Header().Get("Strict-Transport-Security") == "" {
		t.Error("behind a TLS proxy the browser must be told to stay on HTTPS (HSTS)")
	}
	b := httptest.NewRecorder()
	lr := httptest.NewRequest("POST", "/api/v1/auth/login", strings.NewReader(`{"username":"root","password":"`+pw1+`"}`))
	lr.RemoteAddr = "127.0.0.1:5000"
	h.ServeHTTP(b, lr)
	if c := b.Result().Cookies(); len(c) == 0 || !c[0].Secure || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie must be Secure, HttpOnly and SameSite=Strict: %+v", c)
	}
}

func TestHealthShowsHowTheWebInterfaceIsProtected(t *testing.T) {
	a := newTestApp(t)
	for _, c := range []struct {
		cfg    Config
		status string
		text   string
	}{
		{Config{HTTPAddr: "127.0.0.1:8080"}, "ok", "this machine only"},
		{Config{HTTPAddr: "0.0.0.0:8443", HTTPCert: "c", HTTPKey: "k"}, "ok", "HTTPS"},
		{Config{HTTPAddr: "127.0.0.1:8080", HTTPBehindProxy: true}, "ok", "proxy"},
		{Config{HTTPAddr: "0.0.0.0:8080", AllowPlainHTTP: true}, "warn", "not encrypted"},
	} {
		a.cfg.HTTPAddr, a.cfg.HTTPCert, a.cfg.HTTPKey, a.cfg.HTTPBehindProxy, a.cfg.AllowPlainHTTP = c.cfg.HTTPAddr, c.cfg.HTTPCert, c.cfg.HTTPKey, c.cfg.HTTPBehindProxy, c.cfg.AllowPlainHTTP
		got := a.checkWebTLS()
		if got.Name != "web_tls" || got.Status != c.status || !strings.Contains(got.Detail, c.text) {
			t.Errorf("%+v: got %+v, want %s containing %q", c.cfg, got, c.status, c.text)
		}
	}
}

// ---- post-quantum key exchange (ML-KEM hybrid) policy for the built-in HTTPS: off | prefer (default) | require ----

func pqClient(curves ...tls.CurveID) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: curves}}}
}

func negotiated(t *testing.T, c *http.Client, url string) (tls.CurveID, error) {
	t.Helper()
	resp, err := c.Get(url + "/api/v1/session")
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.TLS.CurveID, nil
}

func TestHTTPSPostQuantumPolicy(t *testing.T) {
	cert, key := selfSigned(t)
	start := func(pq string) string {
		a := newTestApp(t)
		a.cfg.HTTPCert, a.cfg.HTTPKey, a.cfg.HTTPTLSPQ = cert, key, pq
		return serveTLS(t, a)
	}
	hybrid, classical := pqClient(tls.X25519MLKEM768, tls.X25519), pqClient(tls.X25519)
	for _, pq := range []string{"", "prefer"} { // "" = the default = prefer
		url := start(pq)
		if id, err := negotiated(t, hybrid, url); err != nil || id != tls.X25519MLKEM768 {
			t.Errorf("prefer(%q): a client that supports ML-KEM must get the hybrid, got %v err %v", pq, id, err)
		}
		if id, err := negotiated(t, classical, url); err != nil || id != tls.X25519 {
			t.Errorf("prefer(%q): a classical-only client must still connect (X25519), got %v err %v", pq, id, err)
		}
	}
	url := start("off")
	if id, err := negotiated(t, hybrid, url); err != nil || id == tls.X25519MLKEM768 {
		t.Errorf("off: the hybrid must not be used, got %v err %v", id, err)
	}
	url = start("require")
	if id, err := negotiated(t, hybrid, url); err != nil || id != tls.X25519MLKEM768 {
		t.Errorf("require: a client with ML-KEM connects with the hybrid, got %v err %v", id, err)
	}
	if _, err := negotiated(t, classical, url); err == nil {
		t.Error("require: a classical-only client must be refused")
	}
	if _, err := tlsClient(tls.VersionTLS12, tls.VersionTLS12).Get(url + "/api/v1/session"); err == nil {
		t.Error("require implies TLS 1.3: a TLS 1.2 client must be refused")
	}
}

func TestHTTPPostQuantumConfigurationRules(t *testing.T) {
	cases := []struct {
		name    string
		c       Config
		wantErr string
	}{
		{"default (prefer) with a certificate", Config{HTTPAddr: "0.0.0.0:8443", HTTPCert: "c", HTTPKey: "k"}, ""},
		{"off with a certificate", Config{HTTPAddr: "0.0.0.0:8443", HTTPCert: "c", HTTPKey: "k", HTTPTLSPQ: "off"}, ""},
		{"require with a certificate", Config{HTTPAddr: "0.0.0.0:8443", HTTPCert: "c", HTTPKey: "k", HTTPTLSPQ: "require"}, ""},
		{"unknown value", Config{HTTPAddr: "127.0.0.1:8080", HTTPTLSPQ: "maybe"}, "ALIASBOX_HTTP_TLS_PQ"},
		{"require needs the built-in HTTPS (a proxy decides for itself)", Config{HTTPAddr: "127.0.0.1:8080", HTTPBehindProxy: true, HTTPTLSPQ: "require"}, "built-in HTTPS"},
		{"require is TLS 1.3 only", Config{HTTPAddr: "0.0.0.0:8443", HTTPCert: "c", HTTPKey: "k", HTTPMinTLS: "1.2", HTTPTLSPQ: "require"}, "TLS 1.3"},
		{"prefer behind a proxy is just ignored", Config{HTTPAddr: "127.0.0.1:8080", HTTPBehindProxy: true, HTTPTLSPQ: "prefer"}, ""},
	}
	for _, c := range cases {
		_, err := c.c.httpExposure()
		if c.wantErr == "" && err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
		}
		if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: want an error mentioning %q, got %v", c.name, c.wantErr, err)
		}
	}
}
