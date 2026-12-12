package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// certReloader serves the web UI/API certificate from disk and picks up a renewed one WITHOUT restarting AliasBox
// (a restart would make Postfix defer new mail for a few seconds). It re-checks the two files at most every
// `interval` when a connection arrives, and immediately on SIGHUP (Reload). A replacement that cannot be loaded
// (half-written renewal, key that does not match, garbage, empty file) never replaces the working certificate: the
// old one keeps being served, the error is recorded and shown on the Health page, and the next change is tried again.
type certReloader struct {
	certFile, keyFile string
	interval          time.Duration // minimum time between file checks (default 5 s)
	onReload          func(leaf *x509.Certificate)

	cur atomic.Pointer[loadedCert]
	mu  sync.Mutex // serialises checks/reloads
	// guarded by mu:
	lastCheck time.Time
	lastErr   string
	failedSig string // signature of the files for which the last reload failed (logged once per change)
}

type loadedCert struct {
	cert *tls.Certificate
	leaf *x509.Certificate
	sig  string
}

func fileSig(cert, key string) (string, error) {
	a, err := os.Stat(cert)
	if err != nil {
		return "", err
	}
	b, err := os.Stat(key)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d|%d:%d", a.ModTime().UnixNano(), a.Size(), b.ModTime().UnixNano(), b.Size()), nil
}

func loadCertPair(certFile, keyFile string) (*loadedCert, error) {
	sig, err := fileSig(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile) // fails when the key does not belong to the certificate
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	pair.Leaf = leaf
	return &loadedCert{cert: &pair, leaf: leaf, sig: sig}, nil
}

// newCertReloader loads the pair once; an unusable certificate is an error at startup (fail fast with a clear message).
func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	lc, err := loadCertPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("web certificate: %w", err)
	}
	r := &certReloader{certFile: certFile, keyFile: keyFile, interval: 5 * time.Second, lastCheck: time.Now()}
	r.cur.Store(lc)
	return r, nil
}

// GetCertificate is the tls.Config hook: every handshake gets the current certificate.
func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.maybeReload()
	return r.cur.Load().cert, nil
}

func (r *certReloader) maybeReload() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.lastCheck) < r.interval {
		return
	}
	r.lastCheck = time.Now()
	sig, err := fileSig(r.certFile, r.keyFile)
	if err != nil {
		r.fail("", err)
		return
	}
	if sig == r.cur.Load().sig {
		return
	}
	r.reloadLocked(sig)
}

// Reload re-reads the files now (SIGHUP). Returns the error if the files cannot be loaded; the old certificate stays.
func (r *certReloader) Reload() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastCheck = time.Now()
	sig, err := fileSig(r.certFile, r.keyFile)
	if err != nil {
		r.fail("", err)
		return err
	}
	return r.reloadLocked(sig)
}

func (r *certReloader) reloadLocked(sig string) error {
	lc, err := loadCertPair(r.certFile, r.keyFile)
	if err != nil {
		r.fail(sig, err)
		return err
	}
	r.cur.Store(lc)
	r.lastErr, r.failedSig = "", ""
	log.Printf("web certificate reloaded (valid until %s)", lc.leaf.NotAfter.UTC().Format("2006-01-02"))
	if r.onReload != nil {
		r.onReload(lc.leaf)
	}
	return nil
}

func (r *certReloader) fail(sig string, err error) {
	r.lastErr = err.Error()
	if sig != r.failedSig || sig == "" && r.failedSig != "?" { // one log line per distinct bad state, not one per connection
		log.Printf("web certificate NOT reloaded, still serving the previous one: %v", err)
	}
	if sig == "" {
		r.failedSig = "?"
	} else {
		r.failedSig = sig
	}
}

func (r *certReloader) LastError() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

func (r *certReloader) NotAfter() time.Time { return r.cur.Load().leaf.NotAfter }

// Fingerprint of the certificate being served now (SHA-256 of the leaf, colon separated).
func (r *certReloader) Fingerprint() string { return fingerprintOf(r.cur.Load().leaf.Raw) }

// ---------- App wiring ----------

// initWebCert creates the reloader when the built-in HTTPS is configured. Call it at startup (fatal on error).
func (a *App) initWebCert() error {
	if a.cfg.HTTPCert == "" {
		return nil
	}
	var err error
	a.webCertOnce.Do(func() {
		var r *certReloader
		if r, err = newCertReloader(a.cfg.HTTPCert, a.cfg.HTTPKey); err != nil {
			return
		}
		r.onReload = func(leaf *x509.Certificate) {
			a.audit.Log(Event{Kind: "admin", Actor: "system", IP: "-", Action: "certificate.reload", Object: "web",
				Detail: map[string]any{"not_after": leaf.NotAfter.UTC().Format("2006-01-02")}})
		}
		a.webCert = r
	})
	if err == nil && a.webCert == nil {
		err = errors.New("web certificate could not be initialised")
	}
	return err
}

// ---------- expiry ----------

// certExpiryStatus: warn 21 days before the end, critical 7 days before (and after) it.
func certExpiryStatus(notAfter, now time.Time) (status, detail string) {
	left := notAfter.Sub(now)
	days := int(math.Ceil(left.Hours() / 24)) // "10 days" for 9 days 23 hours, never one day too few
	switch {
	case left <= 0:
		return "crit", fmt.Sprintf("EXPIRED %d days ago (%s)", int(-left.Hours()/24), notAfter.UTC().Format("2006-01-02"))
	case left <= 7*24*time.Hour:
		return "crit", fmt.Sprintf("expires in %d days (%s)", days, notAfter.UTC().Format("2006-01-02"))
	case left <= 21*24*time.Hour:
		return "warn", fmt.Sprintf("expires in %d days (%s)", days, notAfter.UTC().Format("2006-01-02"))
	}
	return "ok", fmt.Sprintf("valid for %d more days (until %s)", days, notAfter.UTC().Format("2006-01-02"))
}

// certNotAfterFromFile reads the first certificate (the leaf) of a PEM file.
func certNotAfterFromFile(path string) (time.Time, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return time.Time{}, errors.New("no certificate found in the file")
		}
		if blk.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return time.Time{}, err
			}
			return c.NotAfter, nil
		}
	}
}

func (a *App) checkWebCert() compStatus {
	if a.webCert == nil {
		return compStatus{"web_cert", "warn", "web certificate not loaded"}
	}
	st, detail := certExpiryStatus(a.webCert.NotAfter(), time.Now())
	if e := a.webCert.LastError(); e != "" {
		st = worse(st, "warn")
		detail += "; a renewed certificate on disk could not be loaded, the previous one is still served (check the certificate and key files)"
	}
	return compStatus{"web_cert", st, "web UI/API certificate " + detail}
}

func (a *App) checkSMTPCert() compStatus {
	na, err := certNotAfterFromFile(a.cfg.SMTPTLSCert)
	if err != nil {
		return compStatus{"smtp_cert", "warn", "inbound SMTP certificate cannot be read to check its expiry (the service user needs read access to the certificate file)"}
	}
	st, detail := certExpiryStatus(na, time.Now())
	if st != "ok" {
		detail += "; renew it and run: systemctl reload postfix"
	}
	return compStatus{"smtp_cert", st, "inbound SMTP certificate " + detail}
}

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
