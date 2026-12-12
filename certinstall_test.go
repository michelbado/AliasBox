package main

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// B-045, installer: replacing the web and inbound SMTP certificates safely: stage in memory, write atomically, keep
// backups, reload (web: hot, Postfix: graceful), verify, roll back on failure, audit without any secret.

type certEnv struct {
	a                         *App
	dir                       string
	webCert, webKey           string
	smtpCert, smtpKey         string
	rec                       string
	old                       *pki
	superadmin                *Principal
	oldWebFP, oldSMTPFP, cert string
}

func newCertEnv(t *testing.T) *certEnv {
	t.Helper()
	e := &certEnv{a: newTestApp(t), dir: t.TempDir()}
	e.webCert, e.webKey = filepath.Join(e.dir, "web", "fullchain.pem"), filepath.Join(e.dir, "web", "privkey.pem")
	e.smtpCert, e.smtpKey = filepath.Join(e.dir, "smtp", "fullchain.pem"), filepath.Join(e.dir, "smtp", "privkey.pem")
	os.MkdirAll(filepath.Dir(e.webCert), 0o755)
	os.MkdirAll(filepath.Dir(e.smtpCert), 0o755)
	e.old = newPKI(t, 60*24*time.Hour, "mx.example.com")
	for _, f := range [][2]string{{e.webCert, e.webKey}, {e.smtpCert, e.smtpKey}} {
		os.WriteFile(f[0], []byte(e.old.leafPEM()+e.old.interPEM()), 0o644)
		os.WriteFile(f[1], []byte(keyPEMOf(t, e.old.leafKey)), 0o600)
	}
	e.a.cfg.HTTPCert, e.a.cfg.HTTPKey, e.a.cfg.SMTPTLSCert, e.a.cfg.SMTPTLSKey = e.webCert, e.webKey, e.smtpCert, e.smtpKey
	if err := e.a.initWebCert(); err != nil {
		t.Fatal(err)
	}
	// a fake postfix first on PATH records its calls; creating <rec>.fail makes it fail
	bin := t.TempDir()
	e.rec = filepath.Join(bin, "calls.txt")
	os.WriteFile(filepath.Join(bin, "postfix"), []byte("#!/bin/sh\necho \"postfix $*\" >> "+e.rec+"\n[ -e "+e.rec+".fail ] && { echo boom >&2; exit 1; }\nexit 0\n"), 0o755)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	e.a.cfg.PostfixSudo = false
	e.a.cfg.PostfixConfigDir = ""
	e.superadmin = &Principal{Kind: "user", Name: "root", Role: "superadmin", IP: "203.0.113.9"}
	return e
}

func (e *certEnv) calls() string { b, _ := os.ReadFile(e.rec); return strings.TrimSpace(string(b)) }

func (e *certEnv) newBundle(t *testing.T, names ...string) (*pki, *certBundle) {
	t.Helper()
	p := newPKI(t, 90*24*time.Hour, names...)
	b := inspectCert(certInput{CertPEM: p.leafPEM(), ChainPEM: p.interPEM(), KeyPEM: keyPEMOf(t, p.leafKey)}, nil, time.Now())
	if len(b.Errors) != 0 {
		t.Fatal(b.Errors)
	}
	return p, b
}

func readFP(t *testing.T, certFile string) string {
	t.Helper()
	b, _ := os.ReadFile(certFile)
	blk, _ := pem.Decode(b)
	return fingerprintOf(blk.Bytes)
}

func TestInstallReplacesWebAndSMTPCertificatesSafely(t *testing.T) {
	e := newCertEnv(t)
	oldFP := readFP(t, e.webCert)
	p, b := e.newBundle(t, "mx.example.com", "admin.example.com")
	tok := e.a.stageCert(b)
	if tok == "" {
		t.Fatal("a valid bundle must be staged")
	}
	res, err := e.a.installCert(tok, []string{"web", "smtp"}, true, e.superadmin)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 {
		t.Fatalf("results: %+v", res)
	}
	for _, r := range res {
		if !r.Applied || r.Error != "" || r.BackupID == "" {
			t.Errorf("%s: %+v", r.Target, r)
		}
	}
	newFP := fingerprintOf(p.leafDER)
	if got := readFP(t, e.webCert); got != newFP || got == oldFP {
		t.Errorf("web certificate file not replaced: %s", got)
	}
	if got := readFP(t, e.smtpCert); got != newFP {
		t.Errorf("SMTP certificate file not replaced: %s", got)
	}
	if got := e.a.webCert.Fingerprint(); got != newFP {
		t.Errorf("the listener must serve the new certificate at once (hot reload), serving %s", got)
	}
	if e.calls() != "postfix reload" {
		t.Errorf("Postfix must be reloaded exactly once (graceful), calls: %q", e.calls())
	}
	for _, f := range []string{e.webKey, e.smtpKey} {
		if st, _ := os.Stat(f); st.Mode().Perm() != 0o600 {
			t.Errorf("%s must be mode 0600, is %v", f, st.Mode().Perm())
		}
		if kb, _ := os.ReadFile(f); !strings.Contains(string(kb), "BEGIN PRIVATE KEY") {
			t.Errorf("%s: key not written", f)
		}
	}
	if st, _ := os.Stat(e.webCert); st.Mode().Perm() != 0o644 {
		t.Errorf("certificate mode %v", st.Mode().Perm())
	}
	// a token is single use
	if _, err := e.a.installCert(tok, []string{"web"}, true, e.superadmin); err == nil {
		t.Error("a staged upload must be usable once")
	}
	// the old certificate is kept as a backup for each target
	for _, tg := range []string{"web", "smtp"} {
		bk := e.a.listCertBackups(tg)
		if len(bk) != 1 || bk[0].Fingerprint != oldFP {
			t.Errorf("%s backups: %+v", tg, bk)
		}
	}
	// audit: what was installed, never any secret
	e.a.audit.LogSync(Event{Kind: "admin", Actor: "test", IP: "-", Action: "test.barrier"})
	rows, _ := e.a.db.r.Query(`SELECT action,object,detail FROM audit WHERE action LIKE 'certificate.%'`)
	n := 0
	for rows.Next() {
		var action, object, detail string
		rows.Scan(&action, &object, &detail)
		n++
		for _, bad := range []string{"PRIVATE KEY", "BEGIN", string(b.keyPEM)[40:80]} {
			if strings.Contains(detail+object, bad) {
				t.Errorf("audit row %s leaks %q: %s", action, bad, detail)
			}
		}
		if action == "certificate.install" && !strings.Contains(detail, newFP) {
			t.Errorf("the audit must record the fingerprint: %s", detail)
		}
	}
	if n < 2 { // staging is audited by the HTTP handler; the installer writes one row per installed target
		t.Errorf("expected an audit row per installed target, got %d", n)
	}
}

func TestInstallNeedsAcknowledgedWarningsAndKnownWritableTargets(t *testing.T) {
	e := newCertEnv(t)
	_, b := e.newBundle(t, "mx.example.com") // a private CA: warning "not publicly trusted"
	if len(b.Warnings) == 0 {
		t.Fatal("test setup: expected a warning")
	}
	before := readFP(t, e.webCert)
	tok := e.a.stageCert(b)
	if _, err := e.a.installCert(tok, []string{"web"}, false, e.superadmin); err == nil || !strings.Contains(err.Error(), "warning") {
		t.Fatalf("unacknowledged warnings must stop the install, got %v", err)
	}
	if readFP(t, e.webCert) != before {
		t.Error("nothing may change when the install is refused")
	}
	// the token survives a refused attempt
	if _, err := e.a.installCert(tok, []string{"web"}, true, e.superadmin); err != nil {
		t.Errorf("after acknowledging: %v", err)
	}
	// unknown / unconfigured / unwritable targets are refused before anything is touched
	tok = e.a.stageCert(b)
	e.a.cfg.SMTPTLSCert = ""
	if _, err := e.a.installCert(tok, []string{"smtp"}, true, e.superadmin); err == nil {
		t.Error("an unconfigured target must be refused")
	}
	if _, err := e.a.installCert(tok, []string{"ftp"}, true, e.superadmin); err == nil {
		t.Error("an unknown target must be refused")
	}
	e.a.cfg.SMTPTLSCert = filepath.Join(e.dir, "no-such-dir", "c.pem")
	before = readFP(t, e.webCert)
	if _, err := e.a.installCert(tok, []string{"web", "smtp"}, true, e.superadmin); err == nil || !strings.Contains(err.Error(), "write") {
		t.Errorf("a target whose directory cannot be written must stop everything before any change: %v", err)
	}
	if readFP(t, e.webCert) != before {
		t.Error("web must be untouched when smtp cannot be written (preflight)")
	}
	if _, err := e.a.installCert("does-not-exist", []string{"web"}, true, e.superadmin); err == nil {
		t.Error("an unknown token must be refused")
	}
}

func TestFailedPostfixReloadRestoresTheOldCertificate(t *testing.T) {
	e := newCertEnv(t)
	before := readFP(t, e.smtpCert)
	keyBefore, _ := os.ReadFile(e.smtpKey)
	_, b := e.newBundle(t, "mx.example.com")
	tok := e.a.stageCert(b)
	os.WriteFile(e.rec+".fail", nil, 0o644)
	res, err := e.a.installCert(tok, []string{"smtp"}, true, e.superadmin)
	if err != nil {
		t.Fatal(err)
	}
	if res[0].Applied || res[0].Error == "" {
		t.Errorf("a failed reload must be reported: %+v", res[0])
	}
	if readFP(t, e.smtpCert) != before {
		t.Error("the old certificate must be restored")
	}
	if kb, _ := os.ReadFile(e.smtpKey); string(kb) != string(keyBefore) {
		t.Error("the old key must be restored")
	}
	if !strings.Contains(e.calls(), "postfix reload") {
		t.Error("reload was not attempted")
	}
}

func TestRollbackRestoresAnEarlierCertificateAndKeepsFiveBackups(t *testing.T) {
	e := newCertEnv(t)
	for i := 0; i < 7; i++ { // seven replacements
		_, b := e.newBundle(t, "mx.example.com")
		if _, err := e.a.installCert(e.a.stageCert(b), []string{"smtp"}, true, e.superadmin); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Millisecond) // backup ids carry microseconds: newest sorts last
	}
	bk := e.a.listCertBackups("smtp")
	if len(bk) != 5 {
		t.Fatalf("keep the 5 newest backups, got %d", len(bk))
	}
	current := readFP(t, e.smtpCert)
	target := bk[len(bk)-1] // the oldest kept
	if target.Fingerprint == current {
		t.Fatal("test setup")
	}
	e.a.audit.LogSync(Event{Kind: "admin", Actor: "test", IP: "-", Action: "test.barrier"})
	res, err := e.a.rollbackCert("smtp", target.ID, e.superadmin)
	if err != nil || !res.Applied {
		t.Fatalf("rollback: %v %+v", err, res)
	}
	if readFP(t, e.smtpCert) != target.Fingerprint {
		t.Error("rollback must restore the chosen certificate")
	}
	if !hasFingerprint(e.a.listCertBackups("smtp"), current) {
		t.Error("the certificate that was replaced by the rollback must itself become a backup (rollback is reversible)")
	}
	if _, err := e.a.rollbackCert("smtp", "../../etc/passwd", e.superadmin); err == nil {
		t.Error("backup ids are validated")
	}
}

func hasFingerprint(l []certBackup, fp string) bool {
	for _, b := range l {
		if b.Fingerprint == fp {
			return true
		}
	}
	return false
}

func TestStagedUploadsExpireAndAreLimited(t *testing.T) {
	e := newCertEnv(t)
	_, b := e.newBundle(t, "mx.example.com")
	e.a.certStageTTL = 50 * time.Millisecond
	tok := e.a.stageCert(b)
	time.Sleep(120 * time.Millisecond)
	if _, err := e.a.installCert(tok, []string{"web"}, true, e.superadmin); err == nil {
		t.Error("a staged upload must expire")
	}
	e.a.certStageTTL = time.Hour
	var first string
	for i := 0; i < 12; i++ {
		tk := e.a.stageCert(b)
		if i == 0 {
			first = tk
		}
	}
	if _, err := e.a.installCert(first, []string{"web"}, true, e.superadmin); err == nil {
		t.Error("only the newest uploads are kept in memory")
	}
	if e.a.stageCert(&certBundle{Errors: []string{"x"}}) != "" {
		t.Error("a bundle with errors must never be staged")
	}
}

func TestCSRFlowKeepsTheKeyOnTheServerAndMatchesTheSignedCertificate(t *testing.T) {
	e := newCertEnv(t)
	id, csrPEM, err := e.a.createCSR([]string{"mx.example.com", "alt.example.com", "203.0.113.9"}, "ecdsa-p256", e.superadmin)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("the CSR must be valid: %v", err)
	}
	if csr.Subject.CommonName != "mx.example.com" || len(csr.DNSNames) != 2 || len(csr.IPAddresses) != 1 {
		t.Errorf("CSR contents: %+v", csr)
	}
	if strings.Contains(csrPEM, "PRIVATE") {
		t.Error("the CSR response must never contain the key")
	}
	if l := e.a.listCSR(); len(l) != 1 || l[0].ID != id || len(l[0].Names) != 3 {
		t.Errorf("pending list: %+v", l)
	}
	// the CA signs it
	ca := newPKI(t, 60*24*time.Hour, "ca-host.example.com")
	tpl := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: csr.Subject, DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	signedDER, _ := x509.CreateCertificate(rand.Reader, tpl, ca.inter, csr.PublicKey, ca.interKey)
	key, err := e.a.pendingKeyPEM(id)
	if err != nil {
		t.Fatal(err)
	}
	b := inspectCert(certInput{CertPEM: pemOf("CERTIFICATE", signedDER), ChainPEM: ca.interPEM(), PendingKey: key}, nil, time.Now())
	if len(b.Errors) != 0 {
		t.Fatalf("the certificate for the pending key must be accepted without uploading any key: %v", b.Errors)
	}
	if _, err := e.a.installCert(e.a.stageCert(b), []string{"web"}, true, e.superadmin); err != nil {
		t.Fatal(err)
	}
	if got := e.a.webCert.Fingerprint(); got != fingerprintOf(signedDER) {
		t.Error("the signed certificate is served")
	}
	// a certificate for another key is refused
	other := newPKI(t, time.Hour, "other.example.com")
	if b := inspectCert(certInput{CertPEM: other.leafPEM(), PendingKey: key}, nil, time.Now()); len(b.Errors) == 0 {
		t.Error("a certificate that does not belong to the pending key must be refused")
	}
	// bad requests
	for _, c := range []struct {
		names []string
		kt    string
	}{{nil, "ecdsa-p256"}, {[]string{"bad name!"}, "ecdsa-p256"}, {[]string{"a.example.com"}, "dsa-512"}, {make([]string, 25), "ecdsa-p256"}} {
		if _, _, err := e.a.createCSR(c.names, c.kt, e.superadmin); err == nil {
			t.Errorf("CSR for %v / %s must be refused", c.names, c.kt)
		}
	}
	if err := e.a.deleteCSR(id, e.superadmin); err != nil {
		t.Error(err)
	}
	if _, err := e.a.pendingKeyPEM(id); err == nil {
		t.Error("a deleted pending key is gone")
	}
	if _, err := e.a.pendingKeyPEM("../../etc/passwd"); err == nil {
		t.Error("ids are validated")
	}
}
