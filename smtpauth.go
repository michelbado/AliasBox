package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SMTP login for sending systems without a fixed address (B-019). Only when ALIASBOX_SMTP_AUTH=true:
//   * each Source can have a login (user name + a generated password, shown once); AliasBox stores only a salted hash;
//   * AliasBox writes the list of logins as a Dovecot passwd-file (ALIASBOX_SMTP_AUTH_FILE); a small auth-only Dovecot
//     (deploy/dovecot-auth.sh) checks passwords for Postfix, with its answers cached;
//   * the policy service maps the authenticated user name to its Source (policyd.go), so limits, logging and "never limited"
//     work exactly as for IP-based sources. A user that is not (or no longer) an enabled Source is refused at once,
//     whatever Dovecot's cache still remembers.
// With the feature off nothing in this file runs: no file, no probe, no Dovecot needed.

const authHashPrefix = "{SSHA256}"

// dovecotHash returns Dovecot's {SSHA256} form: base64(sha256(password + salt) + salt). The passwords are 32 random
// characters (about 185 bits) generated here, so a fast salted hash is as safe as for the API keys, and costs microseconds
// per login instead of the tens of milliseconds of a slow hash.
func dovecotHash(pw string) string {
	salt := []byte(randHex(8))[:8]
	h := sha256.Sum256(append([]byte(pw), salt...))
	return authHashPrefix + base64.StdEncoding.EncodeToString(append(h[:], salt...))
}

func newSMTPPassword() string { return randSecret(32) }

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

// smtpUserFor builds the login name. It ends in a random part that changes with every new password: a rotated login is
// then a different user, so the old one stops at once on every Dovecot version (the policy refuses it, whatever Dovecot's
// cache of the old name still says; Dovecot 2.4 also flushes the cache, 2.3 does not).
func smtpUserFor(id int64, name string) string {
	s := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(s) > 32 {
		s = s[:32]
	}
	return fmt.Sprintf("src-%d-%s-%s", id, s, randHex(2))
}

type authSync struct {
	mu     sync.Mutex
	last   string // content last written
	warned bool
}

// syncAuthFile (re)writes the Dovecot password file from the enabled Sources that have a login. A no-op unless the feature is on.
func (a *App) syncAuthFile() error {
	if !a.cfg.SMTPAuth {
		return nil
	}
	rows, err := a.db.r.Query(`SELECT smtp_user,pass_hash FROM sources WHERE disabled=0 AND smtp_user IS NOT NULL AND smtp_user<>'' AND pass_hash LIKE ? ORDER BY id`, authHashPrefix+"%")
	if err != nil {
		return err
	}
	var b strings.Builder
	for rows.Next() {
		var u, h string
		if rows.Scan(&u, &h) == nil && !strings.ContainsAny(u+h, ":\n\r") {
			fmt.Fprintf(&b, "%s:%s\n", u, h)
		}
	}
	rows.Close()
	a.authFile.mu.Lock()
	defer a.authFile.mu.Unlock()
	if _, statErr := os.Stat(a.cfg.SMTPAuthFile); statErr == nil && a.authFile.last == b.String() {
		return nil
	}
	dir := filepath.Dir(a.cfg.SMTPAuthFile)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".smtp-users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if g := a.cfg.SMTPAuthGroup; g != "" { // let the Dovecot auth process read it (we must be a member of that group); not fatal
		if gr, err := user.LookupGroup(g); err == nil {
			if gid, err := strconv.Atoi(gr.Gid); err == nil {
				if err := tmp.Chown(-1, gid); err != nil && !a.authFile.warned {
					a.authFile.warned = true
					log.Printf("SMTP login: cannot give the password list to group %q (%v): Dovecot may not be able to read it", g, err)
				}
			}
		}
	}
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	if err := os.Rename(tmp.Name(), a.cfg.SMTPAuthFile); err != nil {
		return err
	}
	a.authFile.last = b.String()
	return nil
}

func (a *App) authOff() error {
	return &apiErr{http.StatusConflict, "SMTP login is switched off: set ALIASBOX_SMTP_AUTH=true (see the guide) and restart"}
}

// POST /sources/{id}/login: create or replace the login of a source. The password is returned once.
func (a *App) sourceLoginCreate(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if !a.cfg.SMTPAuth {
		return nil, a.authOff()
	}
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var name string
	if err := a.db.w.QueryRow(`SELECT name FROM sources WHERE id=?`, id).Scan(&name); err != nil {
		return nil, notFound("source not found")
	}
	user, pw := smtpUserFor(id, name), newSMTPPassword()
	if _, err := a.db.w.Exec(`UPDATE sources SET smtp_user=?, pass_hash=? WHERE id=?`, user, dovecotHash(pw), id); err != nil {
		return nil, err
	}
	a.src.Reload()
	if err := a.syncAuthFile(); err != nil {
		return nil, fmt.Errorf("password list: %w", err)
	}
	a.adm(p, "source.login_create", name, map[string]any{"user": user}) // never the password
	return map[string]any{"user": user, "password": pw}, nil
}

func (a *App) sourceLoginDelete(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var name string
	if err := a.db.w.QueryRow(`SELECT name FROM sources WHERE id=?`, id).Scan(&name); err != nil {
		return nil, notFound("source not found")
	}
	a.db.w.Exec(`UPDATE sources SET smtp_user=NULL, pass_hash=NULL WHERE id=?`, id)
	a.src.Reload()
	if err := a.syncAuthFile(); err != nil {
		return nil, fmt.Errorf("password list: %w", err)
	}
	a.adm(p, "source.login_delete", name, nil)
	return map[string]bool{"ok": true}, nil
}

// checkSMTPAuth: is Dovecot's auth socket answering (only asked when the feature is on).
func (a *App) checkSMTPAuth() compStatus {
	sock := a.cfg.SMTPAuthSocket
	if !filepath.IsAbs(sock) {
		sock = filepath.Join(a.cfg.PostfixQueueDir, sock)
	}
	c, err := net.DialTimeout("unix", sock, time.Second)
	if err != nil {
		return compStatus{"smtp_auth", "crit", "the SMTP login service (Dovecot) does not answer: sending systems that log in are refused (their mail is deferred)"}
	}
	c.Close()
	if _, err := os.Stat(a.cfg.SMTPAuthFile); err != nil {
		return compStatus{"smtp_auth", "warn", "the password list for SMTP logins has not been written yet"}
	}
	return compStatus{"smtp_auth", "ok", "login service answering"}
}
