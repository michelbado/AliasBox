package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// B-044: a renewed web certificate is picked up without restarting AliasBox (a restart makes Postfix defer new mail),
// a broken replacement never takes the HTTPS listener down, and certificates that are about to expire show up in Health.

type testCert struct {
	certPEM, keyPEM []byte
	serial          int64
}

func newTestCert(t *testing.T, serial int64, notAfter time.Time) testCert {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "aliasbox.test"}, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	return testCert{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), serial}
}

func (c testCert) write(t *testing.T, certFile, keyFile string) {
	t.Helper()
	if err := os.WriteFile(certFile, c.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, c.keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
}

func servedSerial(t *testing.T, url string) int64 {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", strings.TrimPrefix(url, "https://"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
}

func waitSerial(t *testing.T, url string, want int64) bool {
	t.Helper()
	for i := 0; i < 100; i++ {
		if servedSerial(t, url) == want {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestRenewedWebCertificateIsServedWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	newTestCert(t, 1, time.Now().Add(60*24*time.Hour)).write(t, certFile, keyFile)

	a := newTestApp(t)
	a.cfg.HTTPCert, a.cfg.HTTPKey = certFile, keyFile
	if err := a.initWebCert(); err != nil {
		t.Fatal(err)
	}
	a.webCert.interval = 10 * time.Millisecond
	url := serveTLS(t, a)
	if got := servedSerial(t, url); got != 1 {
		t.Fatalf("first certificate: serial %d", got)
	}

	// 1. renewal: both files replaced -> the next connections get the new certificate, same listener, same process
	newTestCert(t, 2, time.Now().Add(90*24*time.Hour)).write(t, certFile, keyFile)
	if !waitSerial(t, url, 2) {
		t.Fatal("the renewed certificate was not picked up")
	}

	// 2. a renewal that is half written (new certificate, old key): the old certificate keeps being served, the error is recorded
	c3, c2key := newTestCert(t, 3, time.Now().Add(90*24*time.Hour)), newTestCert(t, 99, time.Now().Add(time.Hour))
	os.WriteFile(certFile, c3.certPEM, 0o644)
	os.WriteFile(keyFile, c2key.keyPEM, 0o600) // a key that does not belong to the certificate
	time.Sleep(100 * time.Millisecond)
	if got := servedSerial(t, url); got != 2 {
		t.Errorf("a mismatching pair must not replace the working certificate, serving serial %d", got)
	}
	if a.webCert.LastError() == "" {
		t.Error("the failed reload must be recorded")
	}
	// ... and when the matching key arrives it is loaded
	c3.write(t, certFile, keyFile)
	if !waitSerial(t, url, 3) {
		t.Fatal("the completed renewal was not picked up")
	}
	if a.webCert.LastError() != "" {
		t.Errorf("the error must clear after a good reload, got %q", a.webCert.LastError())
	}

	// 3. garbage or an empty file: still serving the last good certificate
	os.WriteFile(certFile, []byte("not a certificate"), 0o644)
	time.Sleep(100 * time.Millisecond)
	if got := servedSerial(t, url); got != 3 {
		t.Errorf("garbage must not take the listener down, serving serial %d", got)
	}
	os.WriteFile(certFile, nil, 0o644)
	time.Sleep(100 * time.Millisecond)
	if got := servedSerial(t, url); got != 3 {
		t.Errorf("an empty file must not take the listener down, serving serial %d", got)
	}
}

func TestForcedReloadAndStartupValidation(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	c := newTestCert(t, 1, time.Now().Add(30*24*time.Hour))
	c.write(t, certFile, keyFile)
	r, err := newCertReloader(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	r.interval = time.Hour // automatic checks effectively off: only a forced reload (SIGHUP) may pick it up
	newTestCert(t, 2, time.Now().Add(30*24*time.Hour)).write(t, certFile, keyFile)
	got, _ := r.GetCertificate(nil)
	if leaf, _ := x509.ParseCertificate(got.Certificate[0]); leaf.SerialNumber.Int64() != 1 {
		t.Error("with automatic checks off the old certificate is served until a forced reload")
	}
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	got, _ = r.GetCertificate(nil)
	if leaf, _ := x509.ParseCertificate(got.Certificate[0]); leaf.SerialNumber.Int64() != 2 {
		t.Error("a forced reload (SIGHUP) must load the new certificate")
	}
	// startup with an unusable certificate fails fast with a clear error
	if _, err := newCertReloader(filepath.Join(dir, "missing.pem"), keyFile); err == nil {
		t.Error("a missing certificate file must be an error at startup")
	}
	os.WriteFile(certFile, []byte("junk"), 0o644)
	if _, err := newCertReloader(certFile, keyFile); err == nil {
		t.Error("an invalid certificate must be an error at startup")
	}
}

func TestCertificateExpiryThresholds(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		left   time.Duration
		status string
		text   string
	}{
		{90 * 24 * time.Hour, "ok", "90 more days"},
		{22 * 24 * time.Hour, "ok", ""},
		{21 * 24 * time.Hour, "warn", "21 days"},
		{10 * 24 * time.Hour, "warn", "10 days"},
		{7 * 24 * time.Hour, "crit", "7 days"},
		{36 * time.Hour, "crit", ""},
		{-5 * 24 * time.Hour, "crit", "EXPIRED 5 days ago"},
	} {
		st, detail := certExpiryStatus(now.Add(c.left), now)
		if st != c.status || !strings.Contains(detail, c.text) {
			t.Errorf("%v left: got %s %q, want %s containing %q", c.left, st, detail, c.status, c.text)
		}
	}
}

func TestHealthReportsCertificateExpiryOfWebAndInboundSMTP(t *testing.T) {
	a, _, _, _ := healthApp(t)
	has := func(name string) bool {
		_, d := comp(map[string]any{"components": componentsAsAny(a.healthDetail().Components)}, name)
		return d != ""
	}
	if has("web_cert") || has("smtp_cert") {
		t.Fatal("no certificates configured: no expiry components expected")
	}
	dir := t.TempDir()
	webCert, webKey := filepath.Join(dir, "web.pem"), filepath.Join(dir, "web.key")
	smtpCert := filepath.Join(dir, "smtp.pem")
	newTestCert(t, 1, time.Now().Add(10*24*time.Hour)).write(t, webCert, webKey)
	newTestCert(t, 2, time.Now().Add(3*24*time.Hour)).write(t, smtpCert, filepath.Join(dir, "smtp.key"))
	a.cfg.HTTPCert, a.cfg.HTTPKey, a.cfg.SMTPTLSCert = webCert, webKey, smtpCert
	if err := a.initWebCert(); err != nil {
		t.Fatal(err)
	}
	if got := a.checkWebCert(); got.Name != "web_cert" || got.Status != "warn" || !strings.Contains(got.Detail, "10 days") {
		t.Errorf("web certificate 10 days left: %+v", got)
	}
	if got := a.checkSMTPCert(); got.Name != "smtp_cert" || got.Status != "crit" || !strings.Contains(got.Detail, "3 days") {
		t.Errorf("SMTP certificate 3 days left: %+v", got)
	}
	for _, c := range []compStatus{a.checkWebCert(), a.checkSMTPCert()} {
		if strings.Contains(c.Detail, dir) || strings.Contains(c.Detail, ".pem") {
			t.Errorf("health detail must not contain file paths: %q", c.Detail)
		}
	}
	// a renewal that cannot be loaded is a warning even when the old certificate is still fine
	os.WriteFile(webCert, []byte("junk"), 0o644)
	a.webCert.interval = 0
	a.webCert.maybeReload()
	if got := a.checkWebCert(); got.Status == "ok" || !strings.Contains(got.Detail, "could not be loaded") {
		t.Errorf("a failed renewal must be visible: %+v", got)
	}
	// an unreadable SMTP certificate cannot be checked
	a.cfg.SMTPTLSCert = filepath.Join(dir, "nope.pem")
	if got := a.checkSMTPCert(); got.Status != "warn" {
		t.Errorf("unreadable certificate file: %+v", got)
	}
	if !has("web_cert") || !has("smtp_cert") {
		t.Error("the components must appear in the health report")
	}
}

func TestMetricsExposeCertificateExpiry(t *testing.T) {
	a, _, _, _ := healthApp(t)
	dir := t.TempDir()
	smtpCert := filepath.Join(dir, "smtp.pem")
	newTestCert(t, 2, time.Now().Add(48*time.Hour)).write(t, smtpCert, filepath.Join(dir, "smtp.key"))
	a.cfg.SMTPTLSCert = smtpCert
	a.addUser(t, "root", "superadmin", pw1)
	c := a.newHTTP(t)
	c.login("root", pw1)
	req := httptest.NewRequest("GET", "/metrics", nil)
	req.RemoteAddr = "203.0.113.9:1"
	req.AddCookie(c.cookie)
	rec := httptest.NewRecorder()
	a.newHTTPServer().Handler.ServeHTTP(rec, req)
	body := rec.Body.String()
	if !strings.Contains(body, `aliasbox_certificate_expiry_seconds{cert="smtp"}`) {
		t.Fatalf("certificate expiry gauge missing:\n%s", body)
	}
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, `aliasbox_certificate_expiry_seconds{cert="smtp"}`) {
			var v float64
			fmt.Sscan(l[strings.LastIndex(l, " ")+1:], &v)
			if v < 40*3600 || v > 49*3600 {
				t.Errorf("about 48 hours expected, got %v seconds", v)
			}
		}
	}
}
