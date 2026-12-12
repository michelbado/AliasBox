package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Certificates page API (superadmin, permission certs:manage). Private keys are accepted only over HTTPS (or a declared
// TLS proxy, or a loopback-only listener) and are never returned, logged or audited.

func (a *App) secureForSecrets(r *http.Request) bool {
	return r.TLS != nil || a.cfg.HTTPBehindProxy || isLoopbackAddr(a.cfg.HTTPAddr)
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func decodeB64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
}

type certCurrent struct {
	Summary certSummary `json:"summary"`
	Error   string      `json:"error,omitempty"`
}

// currentCert describes what is installed now (from the certificate file).
func currentCert(path string) *certCurrent {
	b, err := os.ReadFile(path)
	if err != nil {
		return &certCurrent{Error: "the certificate file cannot be read"}
	}
	cs := parseCertsPEM(string(b))
	if len(cs) == 0 {
		return &certCurrent{Error: "the certificate file contains no certificate"}
	}
	c := cs[0]
	s := certSummary{Subject: c.Subject.CommonName, Issuer: c.Issuer.CommonName, SANs: append(append([]string{}, c.DNSNames...), ipStrings(c)...),
		NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339), DaysLeft: int(time.Until(c.NotAfter).Hours() / 24),
		SigAlg: c.SignatureAlgorithm.String(), Fingerprint: fingerprintOf(c.Raw), ChainLen: len(cs), SelfSigned: len(cs) == 1 && isSelfSignedCert(c)}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		s.KeyType, s.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		s.KeyType, s.KeyBits = "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		s.KeyType, s.KeyBits = "Ed25519", 256
	}
	return &certCurrent{Summary: s}
}

func (a *App) listCertificates(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	labels := map[string]string{"web": "Web UI and API", "smtp": "Inbound SMTP (ports 25 and 465)"}
	targets := []map[string]any{}
	for _, name := range []string{"web", "smtp"} {
		t := a.certTargets()[name]
		m := map[string]any{"target": name, "label": labels[name], "configured": t.configured(), "writable": t.writable(), "plan": a.certPlan(name), "backups": a.listCertBackups(name)}
		if t.configured() {
			m["current"] = currentCert(t.CertPath)
		}
		targets = append(targets, m)
	}
	return map[string]any{"targets": targets, "pending_csr": a.listCSR(), "can_upload_keys": a.secureForSecrets(r)}, nil
}

func (a *App) stageCertificate(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		CertPEM   string `json:"cert_pem"`
		ChainPEM  string `json:"chain_pem"`
		CertB64   string `json:"cert_b64"`
		KeyPEM    string `json:"key_pem"`
		KeyPass   string `json:"key_pass"`
		P12B64    string `json:"p12_b64"`
		P12Pass   string `json:"p12_pass"`
		PendingID string `json:"pending_id"`
	}
	if err := readJSONMax(r, &in, 768<<10); err != nil {
		return nil, err
	}
	ci := certInput{CertPEM: in.CertPEM, ChainPEM: in.ChainPEM, KeyPEM: in.KeyPEM, KeyPass: in.KeyPass, P12Pass: in.P12Pass}
	if in.KeyPEM != "" || in.P12B64 != "" {
		if !a.secureForSecrets(r) {
			return nil, bad("private keys can only be uploaded over HTTPS (or behind a declared TLS proxy, or on a loopback-only listener): this connection is plain HTTP over the network")
		}
	}
	if in.CertB64 != "" {
		d, err := decodeB64(in.CertB64)
		if err != nil {
			return nil, bad("cert_b64 is not valid base64")
		}
		ci.CertDER = d
	}
	if in.P12B64 != "" {
		d, err := decodeB64(in.P12B64)
		if err != nil {
			return nil, bad("p12_b64 is not valid base64")
		}
		ci.P12 = d
	}
	if in.PendingID != "" {
		k, err := a.pendingKeyPEM(in.PendingID)
		if err != nil {
			return nil, err
		}
		ci.PendingKey = k
	}
	var hosts []hostCheck
	if h := a.cfg.Hostname; h != "" && h != "aliasbox.local" {
		hosts = append(hosts, hostCheck{"inbound SMTP", h})
	}
	if h := hostOnly(r.Host); h != "" && h != "localhost" && !(net.ParseIP(h) != nil && net.ParseIP(h).IsLoopback()) {
		hosts = append(hosts, hostCheck{"the web UI", h})
	}
	b := inspectCert(ci, hosts, time.Now())
	a.adm(p, "certificate.stage", "upload", map[string]any{"subject": b.Summary.Subject, "fingerprint_sha256": b.Summary.Fingerprint, "errors": len(b.Errors), "warnings": len(b.Warnings)})
	out := map[string]any{"ok": len(b.Errors) == 0, "errors": nonNil(b.Errors), "warnings": nonNil(b.Warnings)}
	if len(b.chain) > 0 {
		out["summary"] = b.Summary
	}
	if tok := a.stageCert(b); tok != "" {
		out["token"] = tok
		tg := []map[string]any{}
		for _, name := range []string{"web", "smtp"} {
			t := a.certTargets()[name]
			tg = append(tg, map[string]any{"target": name, "configured": t.configured(), "writable": t.writable(), "plan": a.certPlan(name)})
		}
		out["targets"] = tg
	}
	return out, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (a *App) installCertificate(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Token          string   `json:"token"`
		Targets        []string `json:"targets"`
		AcceptWarnings bool     `json:"accept_warnings"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	res, err := a.installCert(in.Token, in.Targets, in.AcceptWarnings, p)
	if err != nil {
		return nil, err
	}
	return map[string]any{"results": res}, nil
}

func (a *App) rollbackCertificate(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Target   string `json:"target"`
		BackupID string `json:"backup_id"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	res, err := a.rollbackCert(in.Target, in.BackupID, p)
	if err != nil {
		return nil, err
	}
	return map[string]any{"result": res}, nil
}

func (a *App) createCertificateRequest(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Names   []string `json:"names"`
		KeyType string   `json:"key_type"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	id, csr, err := a.createCSR(in.Names, in.KeyType, p)
	if err != nil {
		return nil, err
	}
	return map[string]any{"id": id, "csr_pem": csr}, nil
}

func (a *App) deleteCertificateRequest(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if err := a.deleteCSR(r.PathValue("id"), p); err != nil {
		return nil, err
	}
	return map[string]bool{"ok": true}, nil
}
