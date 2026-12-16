package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Certificate inspection for the Certificates page: parse what the operator uploads (PEM, DER, encrypted key, PKCS#12),
// find the leaf by its key, order the chain, and refuse anything that would break TLS (key mismatch, expired, weak key,
// weak signature, not meant for servers). Warnings (not publicly trusted, names not covered, self-signed, expires soon)
// do not block but must be acknowledged. Private key material never leaves this package except to be written to disk
// by the installer, and is never logged, audited or returned.

type certInput struct {
	CertPEM, ChainPEM string
	CertDER           []byte
	KeyPEM, KeyPass   string
	P12               []byte
	P12Pass           string
	PendingKey        []byte // private key of a pending CSR (PEM)
}

type hostCheck struct{ Label, Host string }

type certSummary struct {
	Subject     string   `json:"subject"`
	SANs        []string `json:"sans"`
	Issuer      string   `json:"issuer"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	DaysLeft    int      `json:"days_left"`
	KeyType     string   `json:"key_type"`
	KeyBits     int      `json:"key_bits"`
	SigAlg      string   `json:"signature_algorithm"`
	Fingerprint string   `json:"fingerprint_sha256"`
	ChainLen    int      `json:"chain_length"`
	SelfSigned  bool     `json:"self_signed"`
	Trusted     bool     `json:"publicly_trusted"`
}

type certBundle struct {
	Summary  certSummary
	Warnings []string
	Errors   []string
	chain    []*x509.Certificate // leaf first, root not included
	keyPEM   []byte              // unencrypted PKCS#8
}

func (b *certBundle) errf(format string, a ...any) {
	b.Errors = append(b.Errors, fmt.Sprintf(format, a...))
}
func (b *certBundle) warnf(format string, a ...any) {
	b.Warnings = append(b.Warnings, fmt.Sprintf(format, a...))
}

func (b *certBundle) fullchainPEM() []byte {
	var out bytes.Buffer
	for _, c := range b.chain {
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return out.Bytes()
}

func fingerprintOf(der []byte) string {
	s := sha256.Sum256(der)
	parts := make([]string, len(s))
	for i, b := range s {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func weakSignature(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

func parseCertsPEM(s string) []*x509.Certificate {
	var out []*x509.Certificate
	b := []byte(s)
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out
		}
		if blk.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
}

func isEncryptedKeyPEM(s string) bool {
	return strings.Contains(s, "ENCRYPTED PRIVATE KEY") || strings.Contains(s, "Proc-Type: 4,ENCRYPTED")
}

// ---------- openssl helpers (encrypted keys and PKCS#12 are handled by the openssl command when it is installed) ----------

func opensslBin() (string, error) {
	p, err := exec.LookPath("openssl")
	if err != nil {
		return "", errors.New("this needs the openssl command on the server (not installed)")
	}
	return p, nil
}

func opensslRun(stdin string, args ...string) ([]byte, error) {
	bin, err := opensslBin()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"} // nothing from the service environment reaches openssl
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err = cmd.Run()
	if err != nil {
		return nil, errors.New(strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

func tempSecretFile(data []byte) (string, error) {
	f, err := os.CreateTemp("", "aliasbox-cert-*") // mode 0600
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func wrongSecret(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "bad decrypt") || strings.Contains(m, "mac verify") || strings.Contains(m, "invalid password") ||
		strings.Contains(m, "bad password") || strings.Contains(m, "wrong tag") || strings.Contains(m, "maybe wrong password")
}

// pkcs12ToPEM converts a .pfx/.p12 into PEM certificates and an unencrypted private key.
func pkcs12ToPEM(p12 []byte, pass string) (certs, key string, err error) {
	f, err := tempSecretFile(p12)
	if err != nil {
		return "", "", err
	}
	defer os.Remove(f)
	out, err := opensslRun(pass+"\n", "pkcs12", "-in", f, "-nodes", "-passin", "stdin")
	if err != nil && !wrongSecret(err.Error()) { // OpenSSL 3 refuses old RC2/3DES bundles unless told otherwise
		out, err = opensslRun(pass+"\n", "pkcs12", "-in", f, "-nodes", "-passin", "stdin", "-legacy")
	}
	if err != nil {
		if wrongSecret(err.Error()) {
			return "", "", errors.New("wrong passphrase for the PKCS#12 file")
		}
		if strings.Contains(err.Error(), "needs the openssl") {
			return "", "", errors.New("PKCS#12 import " + err.Error())
		}
		return "", "", errors.New("cannot read the PKCS#12 file (is it a valid .pfx/.p12 file?)")
	}
	b := out
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		switch {
		case blk.Type == "CERTIFICATE":
			certs += string(pem.EncodeToMemory(blk))
		case strings.HasSuffix(blk.Type, "PRIVATE KEY") && key == "":
			key = string(pem.EncodeToMemory(blk))
		}
	}
	return certs, key, nil
}

// parseKeyPEM returns the signer and the key as unencrypted PKCS#8 PEM.
func parseKeyPEM(keyPEM, pass string) (crypto.Signer, []byte, error) {
	if isEncryptedKeyPEM(keyPEM) {
		if pass == "" {
			return nil, nil, errors.New("the private key is encrypted: enter its passphrase")
		}
		f, err := tempSecretFile([]byte(keyPEM))
		if err != nil {
			return nil, nil, err
		}
		defer os.Remove(f)
		out, err := opensslRun(pass+"\n", "pkey", "-in", f, "-passin", "stdin")
		if err != nil {
			if wrongSecret(err.Error()) || strings.Contains(strings.ToLower(err.Error()), "password") {
				return nil, nil, errors.New("wrong passphrase for the private key")
			}
			return nil, nil, fmt.Errorf("cannot decrypt the private key: %s", firstLine(err.Error()))
		}
		keyPEM = string(out)
	}
	b := []byte(keyPEM)
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return nil, nil, errors.New("no usable private key found in the key input (expected PEM: BEGIN PRIVATE KEY, RSA PRIVATE KEY or EC PRIVATE KEY)")
		}
		var k any
		var err error
		switch blk.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(blk.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(blk.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(blk.Bytes)
		default:
			continue
		}
		if err != nil {
			return nil, nil, errors.New("the private key could not be parsed: " + firstLine(err.Error()))
		}
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, nil, errors.New("unsupported private key type")
		}
		der, err := x509.MarshalPKCS8PrivateKey(signer)
		if err != nil {
			return nil, nil, err
		}
		return signer, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func samePublicKey(a, b crypto.PublicKey) bool {
	type eq interface{ Equal(crypto.PublicKey) bool }
	if e, ok := a.(eq); ok {
		return e.Equal(b)
	}
	return false
}

func isSelfSignedCert(c *x509.Certificate) bool {
	// CheckSignature, not CheckSignatureFrom: a self-signed server certificate is usually not marked as a CA
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// inspectCert validates an upload. The returned bundle always exists; it is installable only when Errors is empty.
func inspectCert(in certInput, hosts []hostCheck, now time.Time) *certBundle {
	b := &certBundle{}
	certPEM, keyPEM := in.CertPEM, in.KeyPEM
	if len(in.P12) > 0 {
		c, k, err := pkcs12ToPEM(in.P12, in.P12Pass)
		if err != nil {
			b.errf("%s", err.Error())
			return b
		}
		certPEM, keyPEM = c+"\n"+certPEM, k
	}
	certs := parseCertsPEM(certPEM + "\n" + in.ChainPEM)
	if len(in.CertDER) > 0 {
		if c, err := x509.ParseCertificate(in.CertDER); err == nil {
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		b.errf("no certificate found: expected PEM (BEGIN CERTIFICATE), a DER .cer/.crt file, or a PKCS#12 bundle")
		return b
	}

	var signer crypto.Signer
	switch {
	case len(in.PendingKey) > 0:
		s, k, err := parseKeyPEM(string(in.PendingKey), "")
		if err != nil {
			b.errf("%s", err.Error())
			return b
		}
		signer, b.keyPEM = s, k
	case strings.TrimSpace(keyPEM) == "":
		b.errf("no private key: upload the private key that belongs to the certificate (or use a PKCS#12 bundle, or a certificate for a pending signing request)")
		return b
	default:
		s, k, err := parseKeyPEM(keyPEM, in.KeyPass)
		if err != nil {
			b.errf("%s", err.Error())
			return b
		}
		signer, b.keyPEM = s, k
	}

	var leaf *x509.Certificate
	for _, c := range certs {
		if samePublicKey(c.PublicKey, signer.Public()) {
			leaf = c
			break
		}
	}
	if leaf == nil {
		b.errf("the private key does not match any of the certificates (wrong key file, or the certificate was issued for a different key)")
		return b
	}

	// chain: leaf, then its issuers as far as they were provided; a self-signed root is not installed
	chain, used := []*x509.Certificate{leaf}, map[*x509.Certificate]bool{leaf: true}
	for cur := leaf; !isSelfSignedCert(cur); {
		var parent *x509.Certificate
		for _, c := range certs {
			if !used[c] && !bytes.Equal(c.Raw, cur.Raw) && cur.CheckSignatureFrom(c) == nil {
				parent = c
				break
			}
		}
		if parent == nil {
			break
		}
		used[parent] = true
		if isSelfSignedCert(parent) {
			break // the root: clients have it, it is not sent
		}
		chain = append(chain, parent)
		cur = parent
	}
	if n := len(certs) - len(used); n > 0 {
		b.warnf("ignored %d certificate(s) that are not part of this certificate's chain", n)
	}
	b.chain = chain

	s := &b.Summary
	s.Subject, s.Issuer = leaf.Subject.CommonName, leaf.Issuer.CommonName
	if s.Subject == "" {
		s.Subject = leaf.Subject.String()
	}
	s.SANs = append(append([]string{}, leaf.DNSNames...), ipStrings(leaf)...)
	s.NotBefore, s.NotAfter = leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339)
	s.DaysLeft = int(math.Floor(leaf.NotAfter.Sub(now).Hours() / 24))
	s.SigAlg, s.Fingerprint, s.ChainLen = leaf.SignatureAlgorithm.String(), fingerprintOf(leaf.Raw), len(chain)
	s.SelfSigned = len(chain) == 1 && isSelfSignedCert(leaf)
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		s.KeyType, s.KeyBits = "RSA", k.N.BitLen()
		if s.KeyBits < 2048 {
			b.errf("RSA keys shorter than 2048 bits are refused (this one has %d)", s.KeyBits)
		}
	case *ecdsa.PublicKey:
		s.KeyType, s.KeyBits = "ECDSA", k.Curve.Params().BitSize
		if s.KeyBits < 256 {
			b.errf("elliptic-curve keys smaller than P-256 are refused")
		}
	case ed25519.PublicKey:
		s.KeyType, s.KeyBits = "Ed25519", 256
		b.warnf("Ed25519 certificates are not supported by all TLS clients")
	default:
		s.KeyType = "unknown"
		b.errf("unsupported public key type")
	}
	if weakSignature(leaf.SignatureAlgorithm) {
		b.errf("the certificate is signed with a weak algorithm (%s): SHA-1 and MD5 signatures are refused", leaf.SignatureAlgorithm)
	}
	if now.After(leaf.NotAfter) {
		b.errf("the certificate expired on %s", leaf.NotAfter.UTC().Format("2006-01-02"))
	} else if leaf.NotBefore.After(now.Add(24 * time.Hour)) {
		b.errf("the certificate is not valid yet (starts %s)", leaf.NotBefore.UTC().Format("2006-01-02"))
	} else if leaf.NotBefore.After(now) {
		b.warnf("the certificate becomes valid within the next 24 hours (%s): clients with a wrong clock may refuse it", leaf.NotBefore.UTC().Format("2006-01-02 15:04"))
	} else if s.DaysLeft <= 7 {
		b.warnf("the certificate expires in %d days (%s)", s.DaysLeft, leaf.NotAfter.UTC().Format("2006-01-02"))
	}
	if len(leaf.ExtKeyUsage) > 0 {
		ok := false
		for _, u := range leaf.ExtKeyUsage {
			if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
				ok = true
			}
		}
		if !ok {
			b.errf("this certificate is not valid for TLS servers (its extended key usage lacks \"server authentication\")")
		}
	}
	if leaf.IsCA {
		b.warnf("this is a certificate authority certificate, not a normal server certificate")
	}
	for _, h := range hosts {
		if h.Host != "" && leaf.VerifyHostname(h.Host) != nil {
			b.warnf("the certificate does not cover %s (used for %s); clients that check the name will refuse it", h.Host, h.Label)
		}
	}
	if s.SelfSigned {
		b.warnf("self-signed: clients and sending systems that verify certificates will refuse it; only use it where nobody verifies the certificate")
	} else {
		inter := x509.NewCertPool()
		for _, c := range chain[1:] {
			inter.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
			s.Trusted = true
		} else if len(b.Errors) == 0 {
			b.warnf("not publicly trusted: the chain does not lead to a root in the server's CA store. That is normal for an internal/private CA (clients must trust it); if you expected a public CA, the intermediate certificate is probably missing")
		}
	}
	return b
}

func ipStrings(c *x509.Certificate) []string {
	var out []string
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}
