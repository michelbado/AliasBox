package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Installing a validated certificate on the web UI/API and/or the inbound SMTP (Postfix, ports 25 and 465):
// stage in memory (the key is uploaded once), write atomically (key 0600), keep the 5 latest backups, reload
// (web: hot reload, no restart; Postfix: graceful reload), verify, restore on failure, audit without secrets.

const (
	maxStaged     = 8
	keepBackups   = 5
	pendingMaxAge = 30 * 24 * time.Hour
)

var (
	backupIDRe = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}\.[0-9]{6}Z-[0-9a-f]{4}$`)
	pendingRe  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	dnsNameRe  = regexp.MustCompile(`^(\*\.)?([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

type stagedCert struct {
	bundle  *certBundle
	created time.Time
}

// ---------- staging (memory only: the private key is never written until the operator confirms the install) ----------

func (a *App) stageCert(b *certBundle) string {
	if b == nil || len(b.Errors) > 0 || len(b.chain) == 0 {
		return ""
	}
	a.certMu.Lock()
	defer a.certMu.Unlock()
	if a.certStaged == nil {
		a.certStaged = map[string]*stagedCert{}
	}
	a.purgeStagedLocked()
	for len(a.certStaged) >= maxStaged { // drop the oldest
		var oldest string
		for k, v := range a.certStaged {
			if oldest == "" || v.created.Before(a.certStaged[oldest].created) {
				oldest = k
			}
		}
		delete(a.certStaged, oldest)
	}
	tok := randHex(16)
	a.certStaged[tok] = &stagedCert{bundle: b, created: time.Now()}
	return tok
}

func (a *App) purgeStagedLocked() {
	ttl := a.certStageTTL
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	for k, v := range a.certStaged {
		if time.Since(v.created) > ttl {
			wipe(v.bundle.keyPEM)
			delete(a.certStaged, k)
		}
	}
}

func (a *App) peekStaged(tok string) *certBundle {
	a.certMu.Lock()
	defer a.certMu.Unlock()
	a.purgeStagedLocked()
	if s := a.certStaged[tok]; s != nil {
		return s.bundle
	}
	return nil
}

func (a *App) dropStaged(tok string) {
	a.certMu.Lock()
	defer a.certMu.Unlock()
	if s := a.certStaged[tok]; s != nil {
		wipe(s.bundle.keyPEM)
		delete(a.certStaged, tok)
	}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ---------- targets ----------

type certTarget struct {
	Name, CertPath, KeyPath string
}

func (a *App) certTargets() map[string]*certTarget {
	return map[string]*certTarget{
		"web":  {"web", a.cfg.HTTPCert, a.cfg.HTTPKey},
		"smtp": {"smtp", a.cfg.SMTPTLSCert, a.cfg.SMTPTLSKey},
	}
}

func (t *certTarget) configured() bool { return t.CertPath != "" && t.KeyPath != "" }

func dirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".aliasbox-write-test-*")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

func (t *certTarget) writable() bool {
	return t.configured() && dirWritable(filepath.Dir(t.CertPath)) && dirWritable(filepath.Dir(t.KeyPath))
}

// plan = what installing on this target will do, in words, shown before the operator confirms.
func (a *App) certPlan(target string) string {
	switch target {
	case "web":
		return "Hot reload: new connections to the web UI and API get the new certificate immediately. No restart, no downtime."
	case "smtp":
		q := 0
		if s, err := a.queueSnapshot(); err == nil {
			for _, n := range s.Counts {
				q += n
			}
		}
		return fmt.Sprintf("Postfix reloads gracefully: sessions in progress finish, the mail queue (%d messages now) is untouched and no mail is lost. Applies to port 25 and, if enabled, the SSL-on-connect port.", q)
	}
	return ""
}

func (a *App) certReload(target string) error {
	switch target {
	case "web":
		if a.webCert == nil {
			return errors.New("the web certificate is not loaded")
		}
		return a.webCert.Reload()
	case "smtp":
		ctx, cancel := contextWithTimeout(30 * time.Second)
		defer cancel()
		if out, err := a.pfCmd(ctx, "postfix", "reload").CombinedOutput(); err != nil {
			return fmt.Errorf("postfix reload failed: %s", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// certVerify reports what could be checked after the reload.
func (a *App) certVerify(target string, b *certBundle) string {
	want := b.Summary.Fingerprint
	switch target {
	case "web":
		if a.webCert != nil && a.webCert.Fingerprint() == want {
			return "verified: the HTTPS listener now serves the new certificate"
		}
		return "NOT verified: the listener is not serving the new certificate yet"
	case "smtp":
		if a.cfg.SMTPSAddr == "" {
			return "reloaded; not verified automatically (enable the SSL-on-connect port ALIASBOX_SMTPS_PORT to let AliasBox check what Postfix serves)"
		}
		var last string
		for i := 0; i < 15; i++ { // new smtpd processes start a moment after the reload
			fp, err := servedFingerprint(probeAddrForSMTPS(a.cfg.SMTPSAddr))
			if err == nil && fp == want {
				return "verified: Postfix now serves the new certificate (checked on the SSL-on-connect port)"
			}
			if err != nil {
				last = err.Error()
			}
			time.Sleep(200 * time.Millisecond)
		}
		if last != "" {
			return "reloaded; could not verify: " + last
		}
		return "NOT verified: Postfix still presents the previous certificate on the SSL-on-connect port"
	}
	return ""
}

func servedFingerprint(addr string) (string, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return fingerprintOf(conn.ConnectionState().PeerCertificates[0].Raw), nil
}

// ---------- files ----------

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".new-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(name)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

type certBackup struct {
	ID          string `json:"id"`
	CreatedAt   string `json:"created_at"`
	Subject     string `json:"subject"`
	NotAfter    string `json:"not_after"`
	Fingerprint string `json:"fingerprint_sha256"`
}

func (a *App) backupDir(target string) string {
	return filepath.Join(a.cfg.DataDir, "certs", "backups", target)
}

func (a *App) listCertBackups(target string) []certBackup {
	ents, _ := os.ReadDir(a.backupDir(target))
	out := []certBackup{} // never nil: the UI iterates the JSON array
	for _, e := range ents {
		if !backupIDRe.MatchString(e.Name()) {
			continue
		}
		var m certBackup
		if b, err := os.ReadFile(filepath.Join(a.backupDir(target), e.Name(), "meta.json")); err == nil {
			json.Unmarshal(b, &m)
		}
		m.ID = e.Name()
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID }) // newest first
	return out
}

// backupCurrent copies the files now in place into a new backup; returns "" if there is nothing to back up.
func (a *App) backupCurrent(t *certTarget) (string, error) {
	cert, err := os.ReadFile(t.CertPath)
	if err != nil {
		return "", nil
	}
	key, err := os.ReadFile(t.KeyPath)
	if err != nil {
		return "", nil
	}
	id := time.Now().UTC().Format("20060102T150405.000000Z") + "-" + randHex(2)
	dir := filepath.Join(a.backupDir(t.Name), id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	meta := certBackup{CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	if cs := parseCertsPEM(string(cert)); len(cs) > 0 {
		meta.Subject, meta.NotAfter, meta.Fingerprint = cs[0].Subject.CommonName, cs[0].NotAfter.UTC().Format(time.RFC3339), fingerprintOf(cs[0].Raw)
	}
	mb, _ := json.Marshal(meta)
	for name, data := range map[string][]byte{"cert.pem": cert, "key.pem": key, "meta.json": mb} {
		mode := os.FileMode(0o600)
		if err := writeFileAtomic(filepath.Join(dir, name), data, mode); err != nil {
			return "", err
		}
	}
	if all := a.listCertBackups(t.Name); len(all) > keepBackups {
		for _, old := range all[keepBackups:] {
			os.RemoveAll(filepath.Join(a.backupDir(t.Name), old.ID))
		}
	}
	return id, nil
}

func writePair(t *certTarget, cert, key []byte) error {
	if err := writeFileAtomic(t.KeyPath, key, 0o600); err != nil {
		return err
	}
	return writeFileAtomic(t.CertPath, cert, 0o644)
}

// ---------- install / rollback ----------

type certInstallResult struct {
	Target   string `json:"target"`
	Plan     string `json:"plan"`
	Applied  bool   `json:"applied"`
	Error    string `json:"error,omitempty"`
	BackupID string `json:"backup_id,omitempty"`
	Verified string `json:"verified,omitempty"`
}

func expandTargets(in []string) ([]string, error) {
	seen, out := map[string]bool{}, []string{}
	for _, t := range in {
		for _, n := range map[bool][]string{true: {"web", "smtp"}, false: {t}}[t == "both"] {
			if n != "web" && n != "smtp" {
				return nil, bad("unknown target " + fmt.Sprintf("%q", n) + " (use web, smtp or both)")
			}
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	if len(out) == 0 {
		return nil, bad("choose where to install the certificate: web, smtp or both")
	}
	return out, nil
}

func (a *App) installCert(token string, targetNames []string, acceptWarnings bool, p *Principal) ([]certInstallResult, error) {
	b := a.peekStaged(token)
	if b == nil {
		return nil, bad("the uploaded certificate is no longer staged (it expires after 10 minutes): upload it again")
	}
	if len(b.Warnings) > 0 && !acceptWarnings {
		return nil, &apiErr{409, "the certificate has warnings that must be acknowledged first: " + strings.Join(b.Warnings, "; ")}
	}
	names, err := expandTargets(targetNames)
	if err != nil {
		return nil, err
	}
	targets := a.certTargets()
	for _, n := range names { // preflight everything before touching anything
		t := targets[n]
		if !t.configured() {
			return nil, bad(fmt.Sprintf("target %q is not configured (set ALIASBOX_%s)", n, map[string]string{"web": "HTTP_CERT and ALIASBOX_HTTP_KEY", "smtp": "SMTP_TLS_CERT and ALIASBOX_SMTP_TLS_KEY"}[n]))
		}
		if !t.writable() {
			return nil, bad(fmt.Sprintf("AliasBox cannot write the %s certificate files: give the AliasBox service user write access to their directories", n))
		}
	}
	var out []certInstallResult
	for _, n := range names {
		t := targets[n]
		res := certInstallResult{Target: n, Plan: a.certPlan(n)}
		backup, err := a.backupCurrent(t)
		if err != nil {
			res.Error = "could not back up the current certificate: " + err.Error()
			out = append(out, res)
			continue
		}
		res.BackupID = backup
		oldCert, _ := os.ReadFile(t.CertPath)
		oldKey, _ := os.ReadFile(t.KeyPath)
		if err := writePair(t, b.fullchainPEM(), b.keyPEM); err != nil {
			res.Error = "could not write the certificate files: " + err.Error()
			writePair(t, oldCert, oldKey)
			out = append(out, res)
			continue
		}
		if err := a.certReload(n); err != nil {
			res.Error = err.Error() + "; the previous certificate was restored"
			if len(oldCert) > 0 {
				writePair(t, oldCert, oldKey)
				a.certReload(n) // best effort: make the running service match the files again
			}
			out = append(out, res)
			continue
		}
		res.Applied = true
		res.Verified = a.certVerify(n, b)
		a.adm(p, "certificate.install", n, map[string]any{"subject": b.Summary.Subject, "issuer": b.Summary.Issuer, "not_after": b.Summary.NotAfter,
			"fingerprint_sha256": b.Summary.Fingerprint, "warnings": len(b.Warnings), "backup_id": backup, "verified": res.Verified})
		out = append(out, res)
	}
	ok := true
	for _, r := range out {
		ok = ok && r.Applied
	}
	if ok {
		a.dropStaged(token)
	}
	return out, nil
}

func (a *App) rollbackCert(target, id string, p *Principal) (certInstallResult, error) {
	res := certInstallResult{Target: target}
	t, okT := a.certTargets()[target]
	if !okT {
		return res, bad("unknown target")
	}
	if !backupIDRe.MatchString(id) {
		return res, bad("invalid backup id")
	}
	if !t.configured() || !t.writable() {
		return res, bad("the target is not configured or its files cannot be written")
	}
	dir := filepath.Join(a.backupDir(target), id)
	cert, err1 := os.ReadFile(filepath.Join(dir, "cert.pem"))
	key, err2 := os.ReadFile(filepath.Join(dir, "key.pem"))
	if err1 != nil || err2 != nil {
		return res, notFound("backup not found")
	}
	var meta certBackup
	if mb, err := os.ReadFile(filepath.Join(dir, "meta.json")); err == nil {
		json.Unmarshal(mb, &meta)
	}
	res.Plan = a.certPlan(target)
	oldCert, _ := os.ReadFile(t.CertPath)
	oldKey, _ := os.ReadFile(t.KeyPath)
	pre, err := a.backupCurrent(t) // rolling back is itself reversible
	if err != nil {
		return res, err
	}
	res.BackupID = pre
	if err := writePair(t, cert, key); err != nil {
		writePair(t, oldCert, oldKey)
		return res, err
	}
	if err := a.certReload(target); err != nil {
		writePair(t, oldCert, oldKey)
		a.certReload(target)
		res.Error = err.Error() + "; the certificate that was in place was restored"
		return res, nil
	}
	res.Applied = true
	if cs := parseCertsPEM(string(cert)); len(cs) > 0 {
		res.Verified = a.certVerify(target, &certBundle{Summary: certSummary{Fingerprint: fingerprintOf(cs[0].Raw)}})
	}
	a.adm(p, "certificate.rollback", target, map[string]any{"restored_backup": id, "subject": meta.Subject, "fingerprint_sha256": meta.Fingerprint, "previous_saved_as": pre})
	return res, nil
}

// ---------- pending signing requests (the private key stays on the server) ----------

type csrInfo struct {
	ID        string   `json:"id"`
	Names     []string `json:"names"`
	KeyType   string   `json:"key_type"`
	CreatedAt string   `json:"created_at"`
}

func (a *App) pendingDir() string { return filepath.Join(a.cfg.DataDir, "certs", "pending") }

func (a *App) createCSR(names []string, keyType string, p *Principal) (string, string, error) {
	if len(names) == 0 || len(names) > 20 {
		return "", "", bad("give between 1 and 20 host names or IP addresses")
	}
	var dns []string
	var ips []net.IP
	for _, n := range names {
		n = strings.TrimSpace(n)
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else if len(n) <= 253 && dnsNameRe.MatchString(n) {
			dns = append(dns, strings.ToLower(n))
		} else {
			return "", "", bad(fmt.Sprintf("%q is not a valid host name or IP address", n))
		}
	}
	var key crypto.Signer
	var err error
	switch keyType {
	case "", "ecdsa-p256":
		keyType = "ecdsa-p256"
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "rsa-3072":
		key, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		return "", "", bad("key_type must be ecdsa-p256 or rsa-3072")
	}
	if err != nil {
		return "", "", err
	}
	cn := ""
	if len(dns) > 0 {
		cn = dns[0]
	} else {
		cn = ips[0].String()
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}, DNSNames: dns, IPAddresses: ips}, key)
	if err != nil {
		return "", "", err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	id := randHex(8)
	dir := filepath.Join(a.pendingDir(), id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	all := append(append([]string{}, dns...), func() []string {
		var s []string
		for _, ip := range ips {
			s = append(s, ip.String())
		}
		return s
	}()...)
	meta, _ := json.Marshal(csrInfo{ID: id, Names: all, KeyType: keyType, CreatedAt: time.Now().UTC().Format(time.RFC3339)})
	if err := writeFileAtomic(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(filepath.Join(dir, "meta.json"), meta, 0o600); err != nil {
		return "", "", err
	}
	a.adm(p, "certificate.csr_create", id, map[string]any{"names": all, "key_type": keyType})
	return id, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

func (a *App) listCSR() []csrInfo {
	ents, _ := os.ReadDir(a.pendingDir())
	out := []csrInfo{}
	for _, e := range ents {
		if !pendingRe.MatchString(e.Name()) {
			continue
		}
		var m csrInfo
		b, err := os.ReadFile(filepath.Join(a.pendingDir(), e.Name(), "meta.json"))
		if err != nil || json.Unmarshal(b, &m) != nil {
			continue
		}
		if t, err := time.Parse(time.RFC3339, m.CreatedAt); err == nil && time.Since(t) > pendingMaxAge {
			os.RemoveAll(filepath.Join(a.pendingDir(), e.Name())) // abandoned requests (and their keys) do not stay forever
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func (a *App) pendingKeyPEM(id string) ([]byte, error) {
	if !pendingRe.MatchString(id) {
		return nil, bad("invalid signing request id")
	}
	b, err := os.ReadFile(filepath.Join(a.pendingDir(), id, "key.pem"))
	if err != nil {
		return nil, notFound("signing request not found")
	}
	return b, nil
}

func (a *App) deleteCSR(id string, p *Principal) error {
	if !pendingRe.MatchString(id) {
		return bad("invalid signing request id")
	}
	dir := filepath.Join(a.pendingDir(), id)
	if _, err := os.Stat(dir); err != nil {
		return notFound("signing request not found")
	}
	os.RemoveAll(dir)
	a.adm(p, "certificate.csr_delete", id, nil)
	return nil
}
