package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertificatesAPIIsSuperadminOnly(t *testing.T) {
	e := newCertEnv(t)
	e.a.addUser(t, "root", "superadmin", pw1)
	e.a.addUser(t, "boss", "admin", pw1)
	e.a.addUser(t, "aud", "auditor", pw1)
	calls := [][2]string{{"GET", "/api/v1/certificates"}, {"POST", "/api/v1/certificates/stage"}, {"POST", "/api/v1/certificates/install"},
		{"POST", "/api/v1/certificates/rollback"}, {"POST", "/api/v1/certificates/csr"}, {"DELETE", "/api/v1/certificates/csr/0123456789abcdef"}}
	for _, c := range calls {
		if code, _ := e.a.newHTTP(t).do(c[0], c[1], map[string]string{}); code != 401 {
			t.Errorf("anonymous %s %s: %d", c[0], c[1], code)
		}
	}
	for _, who := range []string{"boss", "aud"} {
		cl := e.a.newHTTP(t)
		cl.login(who, pw1)
		for _, c := range calls {
			if code, _ := cl.do(c[0], c[1], map[string]string{}); code != 403 {
				t.Errorf("%s %s %s: want 403, got %d", who, c[0], c[1], code)
			}
		}
	}
	root := e.a.newHTTP(t)
	root.login("root", pw1)
	_, k := root.do("POST", "/api/v1/apikeys", map[string]string{"name": "mon", "role": "monitor"})
	mk := e.a.newHTTP(t)
	mk.bearer = k["key"].(string)
	if code, _ := mk.do("GET", "/api/v1/certificates", nil); code != 403 {
		t.Errorf("a monitor key must not manage certificates: %d", code)
	}
	code, out := root.do("GET", "/api/v1/certificates", nil)
	if code != 200 || len(out["targets"].([]any)) != 2 {
		t.Fatalf("superadmin list: %d %v", code, out)
	}
	// the UI iterates these arrays: they must be [] and never null
	if _, ok := out["pending_csr"].([]any); !ok {
		t.Errorf("pending_csr must be an array, got %v", out["pending_csr"])
	}
	for _, tg := range out["targets"].([]any) {
		if _, ok := tg.(map[string]any)["backups"].([]any); !ok {
			t.Errorf("backups must be an array, got %v", tg.(map[string]any)["backups"])
		}
	}
}

func TestPrivateKeysAreOnlyAcceptedOverATrustedTransport(t *testing.T) {
	e := newCertEnv(t)
	e.a.addUser(t, "root", "superadmin", pw1)
	p := newPKI(t, 60*24*time.Hour, "mx.example.com")
	body := map[string]string{"cert_pem": p.leafPEM(), "chain_pem": p.interPEM(), "key_pem": keyPEMOf(t, p.leafKey)}
	try := func() int {
		c := e.a.newHTTP(t)
		c.login("root", pw1)
		code, _ := c.do("POST", "/api/v1/certificates/stage", body)
		return code
	}
	// a plain-HTTP listener reachable from the network: refused
	e.a.cfg.HTTPAddr, e.a.cfg.AllowPlainHTTP = "0.0.0.0:8080", true
	if code := try(); code != 400 {
		t.Errorf("a private key over plain HTTP on a network listener must be refused, got %d", code)
	}
	// the same request behind a declared TLS proxy, or on a loopback-only listener: accepted
	e.a.cfg.HTTPBehindProxy = true
	if code := try(); code != 200 {
		t.Errorf("behind a declared TLS proxy: %d", code)
	}
	e.a.cfg.HTTPBehindProxy, e.a.cfg.HTTPAddr = false, "127.0.0.1:8080"
	if code := try(); code != 200 {
		t.Errorf("loopback-only listener: %d", code)
	}
	// a certificate alone is not secret and may be checked anywhere
	e.a.cfg.HTTPAddr = "0.0.0.0:8080"
	c := e.a.newHTTP(t)
	c.login("root", pw1)
	if code, out := c.do("POST", "/api/v1/certificates/stage", map[string]string{"cert_pem": p.leafPEM()}); code != 200 || out["ok"] != false {
		t.Errorf("certificate without key: %d %v", code, out)
	}
}

func TestUploadInstallRollbackThroughTheAPIWithoutLeakingSecrets(t *testing.T) {
	e := newCertEnv(t)
	e.a.addUser(t, "root", "superadmin", pw1)
	root := e.a.newHTTP(t)
	root.login("root", pw1)
	p := newPKI(t, 90*24*time.Hour, "mx.example.com", "admin.example.com")
	keyPEM := keyPEMOf(t, p.leafKey)
	keyBody := strings.Split(strings.TrimSpace(keyPEM), "\n")[1]
	const passphrase = "correct-horse-battery-staple-77"
	stage := map[string]string{"cert_pem": p.leafPEM(), "chain_pem": p.interPEM(), "key_pem": keyPEM, "key_pass": passphrase}
	code, out := root.do("POST", "/api/v1/certificates/stage", stage)
	if code != 200 || out["ok"] != true || out["token"] == nil {
		t.Fatalf("stage: %d %v", code, out)
	}
	if strings.Contains(fmt.Sprint(out), "PRIVATE") || strings.Contains(fmt.Sprint(out), keyBody) || strings.Contains(fmt.Sprint(out), passphrase) {
		t.Errorf("the stage response must not echo the key or the passphrase: %v", out)
	}
	sum := out["summary"].(map[string]any)
	if sum["subject"] != "mx.example.com" || int(sum["chain_length"].(float64)) != 2 {
		t.Errorf("summary: %v", sum)
	}
	tgs := out["targets"].([]any)
	if len(tgs) != 2 || !strings.Contains(fmt.Sprint(tgs[0]), "Hot reload") || !strings.Contains(fmt.Sprint(tgs[1]), "gracefully") || !strings.Contains(fmt.Sprint(tgs[1]), "queue") {
		t.Errorf("the plan per target must say what will be reloaded: %v", tgs)
	}
	tok := out["token"].(string)
	// the private CA is a warning: not acknowledged -> 409 with the reason
	if code, o := root.do("POST", "/api/v1/certificates/install", map[string]any{"token": tok, "targets": []string{"both"}}); code != 409 || !strings.Contains(fmt.Sprint(o), "warning") {
		t.Errorf("unacknowledged warnings: %d %v", code, o)
	}
	code, o := root.do("POST", "/api/v1/certificates/install", map[string]any{"token": tok, "targets": []string{"both"}, "accept_warnings": true})
	if code != 200 {
		t.Fatalf("install: %d %v", code, o)
	}
	for _, r := range o["results"].([]any) {
		m := r.(map[string]any)
		if m["applied"] != true || m["error"] != nil {
			t.Errorf("result: %v", m)
		}
	}
	if got := e.a.webCert.Fingerprint(); got != fingerprintOf(p.leafDER) {
		t.Error("the web listener must serve the new certificate")
	}
	// list shows the new certificate and the backup
	_, lst := root.do("GET", "/api/v1/certificates", nil)
	web := lst["targets"].([]any)[0].(map[string]any)
	if web["current"].(map[string]any)["summary"].(map[string]any)["subject"] != "mx.example.com" || len(web["backups"].([]any)) != 1 {
		t.Errorf("list after install: %v", web)
	}
	if strings.Contains(fmt.Sprint(lst), "PRIVATE") || strings.Contains(fmt.Sprint(lst), e.dir) {
		t.Errorf("the list must not contain keys or file paths: %v", lst)
	}
	// rollback through the API
	bid := web["backups"].([]any)[0].(map[string]any)["id"].(string)
	oldFP := web["backups"].([]any)[0].(map[string]any)["fingerprint_sha256"].(string)
	code, rb := root.do("POST", "/api/v1/certificates/rollback", map[string]string{"target": "web", "backup_id": bid})
	if code != 200 || rb["result"].(map[string]any)["applied"] != true || e.a.webCert.Fingerprint() != oldFP {
		t.Errorf("rollback: %d %v", code, rb)
	}
	if code, _ := root.do("POST", "/api/v1/certificates/rollback", map[string]string{"target": "web", "backup_id": "../../x"}); code != 400 {
		t.Errorf("bad backup id: %d", code)
	}
	// nothing secret anywhere in the audit
	e.a.audit.LogSync(Event{Kind: "admin", Actor: "test", IP: "-", Action: "test.barrier"})
	rows, _ := e.a.db.r.Query(`SELECT action,actor,object,detail FROM audit`)
	seen := map[string]bool{}
	for rows.Next() {
		var a, ac, ob, d string
		rows.Scan(&a, &ac, &ob, &d)
		seen[a] = true
		for _, bad := range []string{"PRIVATE", "BEGIN", keyBody, passphrase} {
			if strings.Contains(a+ac+ob+d, bad) {
				t.Errorf("audit row %s leaks %q: %s", a, bad, d)
			}
		}
	}
	for _, want := range []string{"certificate.stage", "certificate.install", "certificate.rollback"} {
		if !seen[want] {
			t.Errorf("missing audit action %s", want)
		}
	}
	// garbage input is a clean error, not a crash
	if code, o := root.do("POST", "/api/v1/certificates/stage", map[string]string{"cert_pem": "x", "key_pem": "y"}); code != 200 || o["ok"] != false || len(o["errors"].([]any)) == 0 {
		t.Errorf("garbage: %d %v", code, o)
	}
	if code, _ := root.do("POST", "/api/v1/certificates/stage", map[string]string{"cert_b64": "!!!not base64!!!"}); code != 400 {
		t.Errorf("bad base64: %d", code)
	}
}

func TestPKCS12UploadAndCSRFlowThroughTheAPI(t *testing.T) {
	ossl := needOpenSSL(t)
	e := newCertEnv(t)
	e.a.addUser(t, "root", "superadmin", pw1)
	root := e.a.newHTTP(t)
	root.login("root", pw1)
	p := newPKI(t, 90*24*time.Hour, "mx.example.com")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "k.pem"), []byte(keyPEMOf(t, p.leafKey)), 0o600)
	os.WriteFile(filepath.Join(dir, "c.pem"), []byte(p.leafPEM()), 0o644)
	os.WriteFile(filepath.Join(dir, "i.pem"), []byte(p.interPEM()), 0o644)
	if out, err := exec.Command(ossl, "pkcs12", "-export", "-inkey", filepath.Join(dir, "k.pem"), "-in", filepath.Join(dir, "c.pem"), "-certfile", filepath.Join(dir, "i.pem"), "-out", filepath.Join(dir, "b.pfx"), "-passout", "pass:pfx-pw-123").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	pfx, _ := os.ReadFile(filepath.Join(dir, "b.pfx"))
	code, out := root.do("POST", "/api/v1/certificates/stage", map[string]string{"p12_b64": base64.StdEncoding.EncodeToString(pfx), "p12_pass": "pfx-pw-123"})
	if code != 200 || out["ok"] != true {
		t.Fatalf("PKCS#12 stage: %d %v", code, out)
	}
	if strings.Contains(fmt.Sprint(out), "pfx-pw-123") {
		t.Error("the PKCS#12 password must not be echoed")
	}
	if code, o := root.do("POST", "/api/v1/certificates/install", map[string]any{"token": out["token"], "targets": []string{"web"}, "accept_warnings": true}); code != 200 {
		t.Fatalf("install: %d %v", code, o)
	}
	if e.a.webCert.Fingerprint() != fingerprintOf(p.leafDER) {
		t.Error("the certificate from the PKCS#12 bundle must be served")
	}
	// DER certificate upload (a .cer file) with a PEM key
	q := newPKI(t, 90*24*time.Hour, "mx.example.com")
	code, out = root.do("POST", "/api/v1/certificates/stage", map[string]string{"cert_b64": base64.StdEncoding.EncodeToString(q.leafDER), "chain_pem": q.interPEM(), "key_pem": keyPEMOf(t, q.leafKey)})
	if code != 200 || out["ok"] != true {
		t.Errorf("DER certificate: %d %v", code, out)
	}
	// CSR: create, list, install the signed certificate with no key upload, delete
	code, c := root.do("POST", "/api/v1/certificates/csr", map[string]any{"names": []string{"mx.example.com"}, "key_type": "ecdsa-p256"})
	if code != 200 || !strings.Contains(c["csr_pem"].(string), "BEGIN CERTIFICATE REQUEST") || strings.Contains(fmt.Sprint(c), "PRIVATE") {
		t.Fatalf("csr: %d %v", code, c)
	}
	id := c["id"].(string)
	_, lst := root.do("GET", "/api/v1/certificates", nil)
	if pend := lst["pending_csr"].([]any); len(pend) != 1 || strings.Contains(fmt.Sprint(lst), "PRIVATE") {
		t.Errorf("pending: %v", pend)
	}
	if code, _ := root.do("POST", "/api/v1/certificates/stage", map[string]string{"cert_pem": p.leafPEM(), "pending_id": id}); code != 200 {
		t.Errorf("stage with a pending id: %d", code)
	}
	if code, _ := root.do("DELETE", "/api/v1/certificates/csr/"+id, nil); code != 200 {
		t.Errorf("delete csr: %d", code)
	}
	if code, _ := root.do("POST", "/api/v1/certificates/stage", map[string]string{"cert_pem": p.leafPEM(), "pending_id": id}); code != 404 {
		t.Errorf("a deleted pending request: %d", code)
	}
	if code, _ := root.do("POST", "/api/v1/certificates/csr", map[string]any{"names": []string{"bad name"}}); code != 400 {
		t.Errorf("invalid names: %d", code)
	}
}
