package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// B-045: the Certificates page replaces the web UI and inbound SMTP certificates from an uploaded certificate + key
// (PEM, DER, encrypted key, PKCS#12), after strict validation. These tests cover the validation core.

type pki struct {
	rootKey, interKey, leafKey crypto.Signer
	root, inter, leaf          *x509.Certificate
	rootDER, interDER, leafDER []byte
}

func mkCert(t *testing.T, tpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, der
}

// newPKI: root CA -> intermediate CA -> leaf for names (valid for `valid`, which may be negative = already expired).
func newPKI(t *testing.T, valid time.Duration, names ...string) *pki {
	t.Helper()
	p := &pki{}
	p.rootKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.interKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.leafKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := func(serial int64, cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-1000 * time.Hour), NotAfter: time.Now().Add(5000 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	}
	rootTpl := ca(1, "Test Root CA")
	p.root, p.rootDER = mkCert(t, rootTpl, rootTpl, p.rootKey.Public(), p.rootKey)
	p.inter, p.interDER = mkCert(t, ca(2, "Test Intermediate CA"), p.root, p.interKey.Public(), p.rootKey)
	notBefore, notAfter := time.Now().Add(-2*time.Hour), time.Now().Add(valid)
	if valid < 0 {
		notBefore, notAfter = time.Now().Add(-1000*time.Hour), time.Now().Add(valid)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: names[0]}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, n)
		}
	}
	p.leaf, p.leafDER = mkCert(t, tpl, p.inter, p.leafKey.Public(), p.interKey)
	return p
}

func pemOf(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}
func keyPEMOf(t *testing.T, k crypto.Signer) string {
	t.Helper()
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf("PRIVATE KEY", b)
}

func (p *pki) leafPEM() string  { return pemOf("CERTIFICATE", p.leafDER) }
func (p *pki) interPEM() string { return pemOf("CERTIFICATE", p.interDER) }
func (p *pki) rootPEM() string  { return pemOf("CERTIFICATE", p.rootDER) }

func fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	parts := make([]string, len(s))
	for i, b := range s {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func hasMsg(list []string, sub string) bool {
	for _, m := range list {
		if strings.Contains(strings.ToLower(m), strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

func TestInspectAcceptsAProperChainAndKey(t *testing.T) {
	p := newPKI(t, 90*24*time.Hour, "mx.example.com", "alt.example.com", "203.0.113.7")
	b := inspectCert(certInput{CertPEM: p.leafPEM(), ChainPEM: p.interPEM(), KeyPEM: keyPEMOf(t, p.leafKey)}, []hostCheck{{"inbound SMTP", "mx.example.com"}}, time.Now())
	if len(b.Errors) != 0 {
		t.Fatalf("errors: %v", b.Errors)
	}
	s := b.Summary
	if s.Subject != "mx.example.com" || s.Issuer != "Test Intermediate CA" || s.ChainLen != 2 || s.KeyType != "ECDSA" || s.KeyBits != 256 || s.SelfSigned {
		t.Errorf("summary: %+v", s)
	}
	if s.Fingerprint != fingerprint(p.leafDER) {
		t.Errorf("fingerprint %s", s.Fingerprint)
	}
	if got := strings.Join(s.SANs, ","); got != "mx.example.com,alt.example.com,203.0.113.7" {
		t.Errorf("SANs %s", got)
	}
	if s.DaysLeft < 89 || s.DaysLeft > 90 {
		t.Errorf("days left %d", s.DaysLeft)
	}
	if !hasMsg(b.Warnings, "not publicly trusted") {
		t.Errorf("a private CA must be flagged as not publicly trusted: %v", b.Warnings)
	}
	// what gets installed: leaf then intermediate, no root, key as unencrypted PKCS#8
	full := b.fullchainPEM()
	if strings.Count(string(full), "BEGIN CERTIFICATE") != 2 || !bytes.HasPrefix(full, []byte(p.leafPEM())) {
		t.Errorf("fullchain must be leaf + intermediate:\n%s", full)
	}
	if !strings.Contains(string(b.keyPEM), "BEGIN PRIVATE KEY") {
		t.Error("the key is stored as unencrypted PKCS#8")
	}
}

func TestInspectFixesChainOrderAndDropsTheRoot(t *testing.T) {
	p := newPKI(t, 30*24*time.Hour, "mx.example.com")
	// everything in one file, in the worst order: root, leaf, intermediate
	b := inspectCert(certInput{CertPEM: p.rootPEM() + p.leafPEM() + p.interPEM(), KeyPEM: keyPEMOf(t, p.leafKey)}, nil, time.Now())
	if len(b.Errors) != 0 {
		t.Fatalf("errors: %v", b.Errors)
	}
	if b.Summary.Subject != "mx.example.com" || b.Summary.ChainLen != 2 {
		t.Errorf("the leaf must be found by its key and the chain ordered: %+v", b.Summary)
	}
	if strings.Contains(string(b.fullchainPEM()), strings.TrimSpace(strings.Split(p.rootPEM(), "\n")[1])) {
		t.Error("the root must not be part of the installed chain")
	}
	// an unrelated extra certificate is ignored with a note
	other := newPKI(t, time.Hour, "other.example.com")
	b = inspectCert(certInput{CertPEM: p.leafPEM() + other.leafPEM(), KeyPEM: keyPEMOf(t, p.leafKey)}, nil, time.Now())
	if len(b.Errors) != 0 || !hasMsg(b.Warnings, "ignored") {
		t.Errorf("unrelated certificate: errors %v warnings %v", b.Errors, b.Warnings)
	}
}

func TestInspectRefusesWhatWouldBreakTLS(t *testing.T) {
	good := newPKI(t, 60*24*time.Hour, "mx.example.com")
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsa1024, _ := rsa.GenerateKey(rand.Reader, 1024)
	weakTpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "weak.example.com"}, DNSNames: []string{"weak.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	_, weakDER := mkCert(t, weakTpl, weakTpl, &rsa1024.PublicKey, rsa1024)
	clientOnly := &x509.Certificate{SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "c.example.com"}, DNSNames: []string{"c.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	ck, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, clientDER := mkCert(t, clientOnly, clientOnly, ck.Public(), ck)
	future := newPKI(t, 60*24*time.Hour, "mx.example.com")
	future.leaf.NotBefore = time.Now().Add(72 * time.Hour)
	tplF := &x509.Certificate{SerialNumber: big.NewInt(11), Subject: pkix.Name{CommonName: "f.example.com"}, DNSNames: []string{"f.example.com"}, NotBefore: time.Now().Add(72 * time.Hour), NotAfter: time.Now().Add(100 * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	fk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, futureDER := mkCert(t, tplF, tplF, fk.Public(), fk)
	expired := newPKI(t, -48*time.Hour, "mx.example.com")

	cases := []struct {
		name string
		in   certInput
		want string
	}{
		{"key does not belong to the certificate", certInput{CertPEM: good.leafPEM(), KeyPEM: keyPEMOf(t, otherKey)}, "does not match"},
		{"no private key", certInput{CertPEM: good.leafPEM()}, "private key"},
		{"expired", certInput{CertPEM: expired.leafPEM(), KeyPEM: keyPEMOf(t, expired.leafKey)}, "expired"},
		{"not valid yet", certInput{CertPEM: pemOf("CERTIFICATE", futureDER), KeyPEM: keyPEMOf(t, fk)}, "not valid yet"},
		{"RSA key below 2048 bits", certInput{CertPEM: pemOf("CERTIFICATE", weakDER), KeyPEM: keyPEMOf(t, rsa1024)}, "2048"},
		{"not meant for TLS servers", certInput{CertPEM: pemOf("CERTIFICATE", clientDER), KeyPEM: keyPEMOf(t, ck)}, "server"},
		{"nothing usable", certInput{CertPEM: "hello", KeyPEM: "world"}, "no certificate"},
		{"empty", certInput{}, "no certificate"},
		{"key is not a key", certInput{CertPEM: good.leafPEM(), KeyPEM: good.leafPEM()}, "private key"},
	}
	for _, c := range cases {
		b := inspectCert(c.in, nil, time.Now())
		if len(b.Errors) == 0 || !hasMsg(b.Errors, c.want) {
			t.Errorf("%s: want an error mentioning %q, got errors %v", c.name, c.want, b.Errors)
		}
	}
	for _, sa := range []x509.SignatureAlgorithm{x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1} {
		if !weakSignature(sa) {
			t.Errorf("%v must be refused", sa)
		}
	}
	for _, sa := range []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.PureEd25519, x509.SHA256WithRSAPSS} {
		if weakSignature(sa) {
			t.Errorf("%v is fine", sa)
		}
	}
}

func TestInspectWarnsAboutNamesSelfSignedAndNearExpiry(t *testing.T) {
	p := newPKI(t, 5*24*time.Hour, "mx.example.com")
	b := inspectCert(certInput{CertPEM: p.leafPEM(), ChainPEM: p.interPEM(), KeyPEM: keyPEMOf(t, p.leafKey)}, []hostCheck{{"inbound SMTP", "mx.example.com"}, {"web UI", "admin.example.org"}}, time.Now())
	if !hasMsg(b.Warnings, "admin.example.org") || hasMsg(b.Warnings, "does not cover mx.example.com") {
		t.Errorf("name coverage warnings: %v", b.Warnings)
	}
	if !hasMsg(b.Warnings, "expires in") {
		t.Errorf("a certificate that expires within 7 days is a warning: %v", b.Warnings)
	}
	// self-signed
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "lab.example.com"}, DNSNames: []string{"lab.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(400 * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	_, der := mkCert(t, tpl, tpl, k.Public(), k)
	b = inspectCert(certInput{CertPEM: pemOf("CERTIFICATE", der), KeyPEM: keyPEMOf(t, k)}, nil, time.Now())
	if len(b.Errors) != 0 || !b.Summary.SelfSigned || !hasMsg(b.Warnings, "self-signed") {
		t.Errorf("self-signed: %+v %v %v", b.Summary, b.Errors, b.Warnings)
	}
	// a CA certificate as the server certificate
	ca := newPKI(t, time.Hour, "x.example.com")
	b = inspectCert(certInput{CertPEM: ca.interPEM(), KeyPEM: keyPEMOf(t, ca.interKey)}, nil, time.Now())
	if !hasMsg(b.Warnings, "certificate authority") {
		t.Errorf("a CA certificate used as server certificate: %v %v", b.Warnings, b.Errors)
	}
}

func TestInspectDERCertificateAndLegacyKeyFormats(t *testing.T) {
	p := newPKI(t, 30*24*time.Hour, "mx.example.com")
	b := inspectCert(certInput{CertDER: p.leafDER, ChainPEM: p.interPEM(), KeyPEM: keyPEMOf(t, p.leafKey)}, nil, time.Now())
	if len(b.Errors) != 0 {
		t.Fatalf("DER certificate: %v", b.Errors)
	}
	ec, _ := x509.MarshalECPrivateKey(p.leafKey.(*ecdsa.PrivateKey))
	if b := inspectCert(certInput{CertPEM: p.leafPEM(), KeyPEM: pemOf("EC PRIVATE KEY", ec)}, nil, time.Now()); len(b.Errors) != 0 {
		t.Errorf("SEC1 EC key: %v", b.Errors)
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "rsa.example.com"}, DNSNames: []string{"rsa.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(100 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	_, rder := mkCert(t, tpl, tpl, &rk.PublicKey, rk)
	if b := inspectCert(certInput{CertPEM: pemOf("CERTIFICATE", rder), KeyPEM: pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk))}, nil, time.Now()); len(b.Errors) != 0 || b.Summary.KeyType != "RSA" || b.Summary.KeyBits != 2048 {
		t.Errorf("PKCS#1 RSA key: %v %+v", b.Errors, b.Summary)
	}
}

func needOpenSSL(t *testing.T) string {
	p, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	return p
}

func TestInspectEncryptedKeyAndPKCS12ThroughOpenSSL(t *testing.T) {
	ossl := needOpenSSL(t)
	p := newPKI(t, 30*24*time.Hour, "mx.example.com")
	dir := t.TempDir()
	keyFile, certFile, chainFile := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem"), filepath.Join(dir, "ch.pem")
	os.WriteFile(keyFile, []byte(keyPEMOf(t, p.leafKey)), 0o600)
	os.WriteFile(certFile, []byte(p.leafPEM()), 0o644)
	os.WriteFile(chainFile, []byte(p.interPEM()), 0o644)
	run := func(args ...string) []byte {
		out, err := exec.Command(ossl, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
		return out
	}
	enc := run("pkcs8", "-topk8", "-in", keyFile, "-v2", "aes-256-cbc", "-passout", "pass:s3cret-pass")
	good := certInput{CertPEM: p.leafPEM(), KeyPEM: string(enc), KeyPass: "s3cret-pass"}
	if b := inspectCert(good, nil, time.Now()); len(b.Errors) != 0 || !strings.Contains(string(b.keyPEM), "BEGIN PRIVATE KEY") {
		t.Fatalf("encrypted key with the right passphrase: %v", b.Errors)
	}
	if b := inspectCert(certInput{CertPEM: p.leafPEM(), KeyPEM: string(enc), KeyPass: "wrong"}, nil, time.Now()); !hasMsg(b.Errors, "passphrase") {
		t.Errorf("wrong passphrase: %v", b.Errors)
	}
	if b := inspectCert(certInput{CertPEM: p.leafPEM(), KeyPEM: string(enc)}, nil, time.Now()); !hasMsg(b.Errors, "passphrase") {
		t.Errorf("missing passphrase: %v", b.Errors)
	}
	// PKCS#12 bundle (what Windows and many CAs hand out)
	pfx := run("pkcs12", "-export", "-inkey", keyFile, "-in", certFile, "-certfile", chainFile, "-passout", "pass:pfx-pass")
	b := inspectCert(certInput{P12: pfx, P12Pass: "pfx-pass"}, nil, time.Now())
	if len(b.Errors) != 0 || b.Summary.Subject != "mx.example.com" || b.Summary.ChainLen != 2 {
		t.Fatalf("PKCS#12: %v %+v", b.Errors, b.Summary)
	}
	if b := inspectCert(certInput{P12: pfx, P12Pass: "nope"}, nil, time.Now()); len(b.Errors) == 0 || !hasMsg(b.Errors, "passphrase") {
		t.Errorf("wrong PKCS#12 password: %v", b.Errors)
	}
	if b := inspectCert(certInput{P12: []byte("not a pfx"), P12Pass: "x"}, nil, time.Now()); len(b.Errors) == 0 {
		t.Error("garbage PKCS#12 must be an error")
	}
}
