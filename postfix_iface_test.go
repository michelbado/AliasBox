package main

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestNetstringRoundTrip(t *testing.T) {
	in := netstring("alias foo@clients.example.test") + netstring("x")
	r := bufio.NewReader(strings.NewReader(in))
	for _, want := range []string{"alias foo@clients.example.test", "x"} {
		got, err := readNetstring(r)
		if err != nil || got != want {
			t.Fatalf("got %q err %v want %q", got, err, want)
		}
	}
	for _, bad := range []string{"5:abc,", "x:abc,", "3:abcX", ":,", "99999999:a,"} {
		if _, err := readNetstring(bufio.NewReader(strings.NewReader(bad))); err == nil {
			t.Errorf("accepted malformed netstring %q", bad)
		}
	}
}

func TestSocketmapReplies(t *testing.T) {
	a := newTestApp(t)
	a.addClient(t, "1", []string{"a@gmail.com", "b@hotmail.com", "c@x.org"}, "one@clients.example.test")
	disabled := a.addClient(t, "2", []string{"d@gmail.com"}, "two@clients.example.test")
	a.db.w.Exec(`UPDATE clients SET disabled=1 WHERE id=?`, disabled)
	a.addClient(t, "3", nil, "empty@clients.example.test")
	offAlias := a.addClient(t, "4", []string{"e@gmail.com"}, "off@clients.example.test")
	a.db.w.Exec(`UPDATE aliases SET disabled=1 WHERE client_id=?`, offAlias)

	cases := map[string]string{
		"alias one@clients.example.test":    "OK a@gmail.com,b@hotmail.com,c@x.org", // fan-out to all destinations, in order
		"alias ONE@Clients.Example.Test":    "OK a@gmail.com,b@hotmail.com,c@x.org", // case-insensitive
		"alias two@clients.example.test":    "OK " + discardAddr,                    // disabled client -> discard
		"alias off@clients.example.test":    "OK " + discardAddr,                    // disabled alias -> discard
		"alias empty@clients.example.test":  "OK " + discardAddr,                    // nothing to forward to -> discard
		"alias nobody@clients.example.test": "NOTFOUND ",
		"alias @clients.example.test":       "NOTFOUND ", // never a catch-all
		"alias one@other.example":           "NOTFOUND ", // foreign domain
		"alias nodomain":                    "NOTFOUND ",
		"other one@clients.example.test":    "PERM unknown map",
	}
	for req, want := range cases {
		if got := a.mapReply(req); got != want {
			t.Errorf("%q => %q, want %q", req, got, want)
		}
	}
}

func TestPolicyDecisions(t *testing.T) {
	a := newTestApp(t)
	a.addSource(t, "sender", "10.1.0.0/16, 192.0.2.7")
	a.addClient(t, "1", []string{"a@gmail.com"}, "one@clients.example.test")
	off := a.addClient(t, "2", []string{"b@gmail.com"}, "off@clients.example.test")
	a.db.w.Exec(`UPDATE clients SET disabled=1 WHERE id=?`, off)
	a.addClient(t, "3", nil, "empty@clients.example.test")

	rc := func(ip, rcpt string) map[string]string {
		return map[string]string{"protocol_state": "RCPT", "client_address": ip, "sender": "alerts@trading.example", "recipient": rcpt}
	}
	cases := []struct {
		name string
		at   map[string]string
		want string
		ev   string
	}{
		{"unauthorized ip", rc("198.51.100.1", "one@clients.example.test"), "550 5.7.1 Client host not authorized", "mail.rejected_unauthorized"},
		{"relay denied", rc("10.1.2.3", "victim@gmail.com"), "550 5.7.1 Relay access denied", "mail.rejected_relay_denied"},
		{"unknown alias", rc("10.1.2.3", "nobody@clients.example.test"), "550 5.1.1 Unknown recipient", "mail.rejected_unknown_alias"},
		{"active alias", rc("192.0.2.7", "one@clients.example.test"), "DUNNO", "mail.rcpt_accepted"},
		{"disabled looks accepted", rc("10.1.2.3", "off@clients.example.test"), "DUNNO", "mail.ignored_disabled"},
		{"no destination", rc("10.1.2.3", "empty@clients.example.test"), "DUNNO", "mail.ignored_no_target"},
		{"unauthorized at connect", map[string]string{"protocol_state": "CONNECT", "client_address": "198.51.100.1"}, "550 5.7.1 Client host not authorized", "mail.rejected_unauthorized"},
		{"allowed at connect", map[string]string{"protocol_state": "CONNECT", "client_address": "10.1.2.3"}, "DUNNO", ""},
		{"end of message", map[string]string{"protocol_state": "END-OF-MESSAGE", "client_address": "10.1.2.3", "queue_id": "ABC123DEF45", "sender": "s@x.org", "size": "321", "recipient_count": "2"}, "DUNNO", "mail.received"},
	}
	before := a.cnt.Since(time.Hour)
	for _, c := range cases {
		if got := a.policyDecide(c.at); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	after := a.cnt.Since(time.Hour)
	for _, c := range cases {
		if c.ev != "" && after[c.ev] <= before[c.ev] {
			t.Errorf("%s: event %s was not logged", c.name, c.ev)
		}
	}
}

func TestActivityLogWritesSearchableJSONL(t *testing.T) {
	a := newTestApp(t)
	a.act.Log(ActEvent{Action: "mail.received", IP: "10.0.0.1", Sender: "s@x.org", QueueID: "QID1234567"})
	a.act.Close()
	got := readRecent(a.cfg.LogDir, 10, nil)
	if len(got) != 1 || got[0].QueueID != "QID1234567" || got[0].IP != "10.0.0.1" {
		t.Fatalf("recent = %+v", got)
	}
	a.act = newActLog(a.cfg.LogDir, a.cnt) // so Cleanup's Close works
}

func TestParseLogTimestamps(t *testing.T) {
	if ts, ok := parseLogTS("2026-12-12T06:13:29.123456+00:00 mx postfix/smtp[1]: A: x"); !ok || ts.UTC().Format(time.RFC3339) != "2026-12-12T06:13:29Z" {
		t.Errorf("rfc3339: %v %v", ts, ok)
	}
	ts, ok := parseLogTS("Dec 12 06:13:29 mx postfix/smtp[1]: A: x")
	if !ok || ts.Format("01-02 15:04:05") != "12-12 06:13:29" {
		t.Errorf("traditional: %v %v", ts, ok)
	}
	if _, ok := parseLogTS("garbage line"); ok {
		t.Error("garbage parsed")
	}
}

func TestClassifyMailLine(t *testing.T) {
	cases := map[string]string{
		"Dec 12 06:12:48 mx postfix/smtp[71142]: 5A9C2C91A: to=<a@gmail.com>, relay=r[1.2.3.4]:587, status=sent (250 OK)":                "mail.relayed",
		"Dec 12 06:13:13 mx postfix/discard[71265]: 61618C91A: to=<dropped@discard.aliasbox.invalid>, relay=none, status=sent (discard)": "mail.discarded",
		"Dec 12 06:13:13 mx postfix/smtp[1]: 61618C91A: to=<a@b.c>, status=deferred (connect refused)":                                   "mail.deferred",
		"Dec 12 06:13:13 mx postfix/smtp[1]: 61618C91A: to=<a@b.c>, status=bounced (550 no such user)":                                   "mail.failed",
		"Dec 12 06:13:13 mx postfix/qmgr[1]: 61618C91A: removed":                                                                         "",
	}
	for line, want := range cases {
		if got := classifyMailLine(line); got != want {
			t.Errorf("%q => %q want %q", line, got, want)
		}
	}
}

func TestAuditChainDetectsTamper(t *testing.T) {
	a := newTestApp(t)
	for i := 0; i < 25; i++ {
		a.audit.LogSync(Event{Kind: "admin", Actor: "t", IP: "1.1.1.1", Action: "x.y", Object: "o", Detail: map[string]any{"i": i}})
	}
	if r, err := a.audit.Verify(); err != nil || !r.OK || r.Rows != 25 {
		t.Fatalf("clean chain: %+v %v", r, err)
	}
	a.db.w.Exec(`UPDATE audit SET ip='9.9.9.9' WHERE id=10`)
	if r, _ := a.audit.Verify(); r.OK || r.BadID != 10 {
		t.Fatalf("tamper on id 10 not located: %+v", r)
	}
	a.db.w.Exec(`UPDATE audit SET ip='1.1.1.1' WHERE id=10`)
	a.db.w.Exec(`DELETE FROM audit WHERE id=5`)
	if r, _ := a.audit.Verify(); r.OK {
		t.Fatal("deleted row not detected")
	}
}

// Any SMTP relay must work, not one provider: STARTTLS (587/2525) and implicit TLS (465), with certificate
// verification by default, and a relay without a login.
func TestPostfixConfigSupportsStartTLSAndImplicitTLSRelays(t *testing.T) {
	postconf, err := exec.LookPath("postconf")
	if err != nil {
		t.Skip("postconf not installed")
	}
	cases := []struct {
		name                                  string
		env                                   []string
		level, wrapper, relayhost, sasl, host string
	}{
		{"STARTTLS 587 (default: verified)", []string{"ALIASBOX_RELAY_HOST=smtp-relay.example.net:587", "ALIASBOX_RELAY_USER=u", "ALIASBOX_RELAY_PASS=p"}, "verify", "no", "[smtp-relay.example.net]:587", "yes", ""},
		{"STARTTLS 2525", []string{"ALIASBOX_RELAY_HOST=smtp.example.org:2525", "ALIASBOX_RELAY_USER=u", "ALIASBOX_RELAY_PASS=p"}, "verify", "no", "[smtp.example.org]:2525", "yes", ""},
		{"implicit TLS on 465 is detected", []string{"ALIASBOX_RELAY_HOST=smtp.example.com:465", "ALIASBOX_RELAY_USER=u", "ALIASBOX_RELAY_PASS=p"}, "verify", "yes", "[smtp.example.com]:465", "yes", ""},
		{"implicit TLS forced on another port", []string{"ALIASBOX_RELAY_HOST=smtp.example.com:2465", "ALIASBOX_RELAY_TLS_WRAPPER=yes", "ALIASBOX_RELAY_USER=u", "ALIASBOX_RELAY_PASS=p"}, "verify", "yes", "[smtp.example.com]:2465", "yes", ""},
		{"STARTTLS forced on 465", []string{"ALIASBOX_RELAY_HOST=smtp.example.com:465", "ALIASBOX_RELAY_TLS_WRAPPER=no"}, "verify", "no", "[smtp.example.com]:465", "no", ""},
		{"relay without a login (allow-listed by IP)", []string{"ALIASBOX_RELAY_HOST=relay.example.com:587"}, "verify", "no", "[relay.example.com]:587", "no", ""},
		{"encrypted but not verified", []string{"ALIASBOX_RELAY_HOST=relay.example.com:587", "ALIASBOX_RELAY_TLS=encrypt"}, "encrypt", "no", "[relay.example.com]:587", "no", ""},
		{"lab: no TLS ignores wrapper mode", []string{"ALIASBOX_RELAY_HOST=127.0.0.1:2626", "ALIASBOX_RELAY_TLS=none", "ALIASBOX_RELAY_TLS_WRAPPER=yes"}, "none", "no", "[127.0.0.1]:2626", "no", ""},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			os.WriteFile(filepath.Join(dir, "main.cf"), []byte("queue_directory = "+dir+"\n"), 0o644)
			cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
			cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "ALIASBOX_DOMAINS=mask.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=bounce@example.test"}, c.env...)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("%s: config script failed: %v\n%s", c.name, err, out)
				return
			}
			get := func(k string) string {
				out, _ := exec.Command(postconf, "-c", dir, "-h", k).Output()
				return strings.TrimSpace(string(out))
			}
			if got := get("smtp_tls_security_level"); got != c.level {
				t.Errorf("%s: security level %q, want %q", c.name, got, c.level)
			}
			if got := get("smtp_tls_wrappermode"); got != c.wrapper {
				t.Errorf("%s: wrappermode %q, want %q", c.name, got, c.wrapper)
			}
			if got := get("relayhost"); got != c.relayhost {
				t.Errorf("%s: relayhost %q, want %q", c.name, got, c.relayhost)
			}
			if got := get("smtp_sasl_auth_enable"); got != c.sasl {
				t.Errorf("%s: sasl %q, want %q", c.name, got, c.sasl)
			}
			if c.level != "none" && get("smtp_tls_CAfile") == "" {
				t.Errorf("%s: no CA file configured, certificates cannot be verified", c.name)
			}
		})
	}
	// a bad value is refused instead of silently ignored
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.cf"), []byte("queue_directory = "+dir+"\n"), 0o644)
	cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "ALIASBOX_DOMAINS=m.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=b@example.test", "ALIASBOX_RELAY_HOST=r.example.com:587", "ALIASBOX_RELAY_TLS_WRAPPER=maybe"}
	if err := cmd.Run(); err == nil {
		t.Error("ALIASBOX_RELAY_TLS_WRAPPER=maybe must be refused")
	}
}

// Inbound TLS (sending system -> AliasBox on port 25): off unless a certificate is configured, "may" by default once it is,
// "encrypt" refuses clients that do not use STARTTLS; wrong combinations are refused instead of silently ignored.
func TestPostfixConfigInboundTLSModes(t *testing.T) {
	postconf, err := exec.LookPath("postconf")
	if err != nil {
		t.Skip("postconf not installed")
	}
	files := t.TempDir()
	cert, key := filepath.Join(files, "cert.pem"), filepath.Join(files, "key.pem")
	os.WriteFile(cert, []byte("x"), 0o644)
	os.WriteFile(key, []byte("x"), 0o600)
	cases := []struct {
		name      string
		env       []string
		wantFail  bool
		level, mi string
	}{
		{"no certificate: TLS off (as before)", nil, false, "none", ""},
		{"certificate set: STARTTLS offered, clear text still allowed", []string{"ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + key}, false, "may", ">=TLSv1.2"},
		{"encrypt: STARTTLS required", []string{"ALIASBOX_SMTP_TLS=encrypt", "ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + key}, false, "encrypt", ">=TLSv1.2"},
		{"minimum protocol TLS 1.3", []string{"ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + key, "ALIASBOX_SMTP_TLS_MIN=TLSv1.3"}, false, "may", ">=TLSv1.3"},
		{"old sending system: minimum protocol TLS 1.0", []string{"ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + key, "ALIASBOX_SMTP_TLS_MIN=TLSv1"}, false, "may", ">=TLSv1"},
		{"explicit none with a certificate present", []string{"ALIASBOX_SMTP_TLS=none", "ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + key}, false, "none", ""},
		{"encrypt without certificate is refused", []string{"ALIASBOX_SMTP_TLS=encrypt"}, true, "", ""},
		{"certificate without key is refused", []string{"ALIASBOX_SMTP_TLS_CERT=" + cert}, true, "", ""},
		{"unreadable certificate is refused", []string{"ALIASBOX_SMTP_TLS_CERT=/nonexistent/c.pem", "ALIASBOX_SMTP_TLS_KEY=" + key}, true, "", ""},
		{"unknown mode is refused", []string{"ALIASBOX_SMTP_TLS=sometimes", "ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + key}, true, "", ""},
		{"unknown protocol is refused", []string{"ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + key, "ALIASBOX_SMTP_TLS_MIN=SSLv3"}, true, "", ""},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			os.WriteFile(filepath.Join(dir, "main.cf"), []byte("queue_directory = "+dir+"\n"), 0o644)
			cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
			cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "ALIASBOX_DOMAINS=mask.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=bounce@example.test", "ALIASBOX_RELAY_HOST=relay.example.com:587"}, c.env...)
			out, err := cmd.CombinedOutput()
			if c.wantFail {
				if err == nil {
					t.Fatalf("must be refused")
				}
				return
			}
			if err != nil {
				t.Fatalf("config script failed: %v\n%s", err, out)
			}
			get := func(k string) string {
				b, _ := exec.Command(postconf, "-c", dir, "-h", k).Output()
				return strings.TrimSpace(string(b))
			}
			if got := get("smtpd_tls_security_level"); got != c.level {
				t.Errorf("smtpd_tls_security_level = %q, want %q", got, c.level)
			}
			if c.level != "none" {
				if got := get("smtpd_tls_protocols"); got != c.mi {
					t.Errorf("smtpd_tls_protocols = %q, want %q", got, c.mi)
				}
				if got := get("smtpd_tls_mandatory_protocols"); got != c.mi {
					t.Errorf("smtpd_tls_mandatory_protocols = %q, want %q", got, c.mi)
				}
				if get("smtpd_tls_cert_file") == "" || get("smtpd_tls_key_file") == "" {
					t.Errorf("certificate or key not configured")
				}
			}
		})
	}
}

// Post-quantum key exchange (ML-KEM hybrid) for INBOUND mail only: set as a per-service override on the smtpd listeners
// in master.cf, so the connection to the relay (smtp client) is untouched. A fake `openssl` stands in for hosts with and
// without ML-KEM support (OpenSSL 3.5+).
func TestPostfixConfigPostQuantumPolicy(t *testing.T) {
	postconf, err := exec.LookPath("postconf")
	if err != nil {
		t.Skip("postconf not installed")
	}
	shim := func(withMLKEM bool) string {
		d := t.TempDir()
		groups := "secp256r1:x25519"
		if withMLKEM {
			groups += ":X25519MLKEM768"
		}
		os.WriteFile(filepath.Join(d, "openssl"), []byte("#!/bin/sh\ncase \"$*\" in\n\"list -tls1_3 -tls-groups\") echo '"+groups+"';;\n\"version\") echo 'OpenSSL test';;\nesac\n"), 0o755)
		return d
	}
	files := t.TempDir()
	cert, key := filepath.Join(files, "cert.pem"), filepath.Join(files, "key.pem")
	os.WriteFile(cert, []byte("x"), 0o644)
	os.WriteFile(key, []byte("x"), 0o600)
	const master = "smtp      inet  n       -       n       -       -       smtpd\n127.0.0.1:2599 inet n   -       n       -       -       smtpd\nsmtp      unix  -       -       n       -       -       smtp\n"
	run := func(dir string, shimDir string, env ...string) error {
		cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
		cmd.Env = append([]string{"PATH=" + shimDir + string(os.PathListSeparator) + os.Getenv("PATH"), "ALIASBOX_DOMAINS=mask.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=bounce@example.test", "ALIASBOX_RELAY_HOST=relay.example.com:587"}, env...)
		return cmd.Run()
	}
	newDir := func() string {
		d := t.TempDir()
		os.WriteFile(filepath.Join(d, "main.cf"), []byte("queue_directory = "+d+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, "master.cf"), []byte(master), 0o644)
		return d
	}
	curves := func(dir, svc string) string {
		b, _ := exec.Command(postconf, "-c", dir, "-P", svc+"/inet/tls_eecdh_auto_curves").Output()
		_, v, _ := strings.Cut(strings.TrimSpace(string(b)), " = ")
		return v
	}
	tlsOn := []string{"ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + key}
	hybrids := "X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024"

	t.Run("auto with ML-KEM and a certificate: hybrid preferred, classical kept, on every inbound listener only", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		if err := run(d, shim(true), tlsOn...); err != nil {
			t.Fatal(err)
		}
		for _, svc := range []string{"smtp", "127.0.0.1:2599"} {
			got := curves(d, svc)
			if !strings.HasPrefix(got, hybrids+",") || !strings.Contains(got, "X25519,") || !strings.Contains(got, "prime256v1") {
				t.Errorf("%s: curves %q", svc, got)
			}
		}
		raw, _ := os.ReadFile(filepath.Join(d, "master.cf"))
		if strings.Count(string(raw), "tls_eecdh_auto_curves") != 2 || strings.Contains(strings.SplitN(string(raw), "smtp      unix", 2)[1], "tls_eecdh") {
			t.Errorf("the relay connection (smtp client) must keep Postfix's defaults:\n%s", raw)
		}
	})
	t.Run("auto without ML-KEM support: off, no error", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		if err := run(d, shim(false), tlsOn...); err != nil {
			t.Fatal(err)
		}
		if got := curves(d, "smtp"); got != "" {
			t.Errorf("no override expected, got %q", got)
		}
	})
	t.Run("auto without inbound TLS: off", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		if err := run(d, shim(true)); err != nil {
			t.Fatal(err)
		}
		if got := curves(d, "smtp"); got != "" {
			t.Errorf("no override expected, got %q", got)
		}
	})
	t.Run("off removes an earlier override (re-running the script is idempotent)", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		if err := run(d, shim(true), append(tlsOn, "ALIASBOX_SMTP_TLS_PQ=prefer")...); err != nil || curves(d, "smtp") == "" {
			t.Fatalf("prefer: %v %q", err, curves(d, "smtp"))
		}
		if err := run(d, shim(true), append(tlsOn, "ALIASBOX_SMTP_TLS_PQ=off")...); err != nil {
			t.Fatal(err)
		}
		if got := curves(d, "smtp"); got != "" {
			t.Errorf("override must be removed, got %q", got)
		}
	})
	t.Run("require: hybrids only, TLS 1.3 only, with encrypt", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		if err := run(d, shim(true), append(tlsOn, "ALIASBOX_SMTP_TLS=encrypt", "ALIASBOX_SMTP_TLS_PQ=require")...); err != nil {
			t.Fatal(err)
		}
		if got := curves(d, "smtp"); got != hybrids {
			t.Errorf("require: curves %q, want only %q", got, hybrids)
		}
		for _, k := range []string{"smtpd_tls_protocols", "smtpd_tls_mandatory_protocols"} {
			if b, _ := exec.Command(postconf, "-c", d, "-h", k).Output(); strings.TrimSpace(string(b)) != ">=TLSv1.3" {
				t.Errorf("%s = %q, want >=TLSv1.3", k, b)
			}
		}
	})
	refused := []struct {
		name string
		shim bool
		env  []string
	}{
		{"prefer on a host without ML-KEM", false, append(append([]string{}, tlsOn...), "ALIASBOX_SMTP_TLS_PQ=prefer")},
		{"require on a host without ML-KEM", false, append(append([]string{}, tlsOn...), "ALIASBOX_SMTP_TLS=encrypt", "ALIASBOX_SMTP_TLS_PQ=require")},
		{"prefer without inbound TLS", true, []string{"ALIASBOX_SMTP_TLS_PQ=prefer"}},
		{"require with 'may' (a client without ML-KEM would just continue in clear text)", true, append(append([]string{}, tlsOn...), "ALIASBOX_SMTP_TLS_PQ=require")},
		{"require with an older minimum protocol", true, append(append([]string{}, tlsOn...), "ALIASBOX_SMTP_TLS=encrypt", "ALIASBOX_SMTP_TLS_PQ=require", "ALIASBOX_SMTP_TLS_MIN=TLSv1.2")},
		{"unknown value", true, append(append([]string{}, tlsOn...), "ALIASBOX_SMTP_TLS_PQ=quantum")},
	}
	for _, c := range refused {
		c := c
		t.Run("refused: "+c.name, func(t *testing.T) {
			t.Parallel()
			if err := run(newDir(), shim(c.shim), c.env...); err == nil {
				t.Error("must be refused")
			}
		})
	}
}

// Implicit TLS ("SSL on connect", port 465) for INBOUND mail: an extra smtpd listener in master.cf that is TLS from the
// first byte. It is independent of the port-25 mode, needs a certificate, follows the post-quantum policy, and is
// removed again when the setting is cleared or moved.
func TestPostfixConfigImplicitTLSListener(t *testing.T) {
	postconf, err := exec.LookPath("postconf")
	if err != nil {
		t.Skip("postconf not installed")
	}
	files := t.TempDir()
	cert, key := filepath.Join(files, "cert.pem"), filepath.Join(files, "key.pem")
	os.WriteFile(cert, []byte("x"), 0o644)
	os.WriteFile(key, []byte("x"), 0o600)
	shimDir := t.TempDir() // a host with ML-KEM support
	os.WriteFile(filepath.Join(shimDir, "openssl"), []byte("#!/bin/sh\ncase \"$*\" in\n\"list -tls1_3 -tls-groups\") echo 'secp256r1:x25519:X25519MLKEM768';;\nesac\n"), 0o755)
	const master = "smtp      inet  n       -       n       -       -       smtpd\nsmtp      unix  -       -       n       -       -       smtp\n"
	newDir := func() string {
		d := t.TempDir()
		os.WriteFile(filepath.Join(d, "main.cf"), []byte("queue_directory = "+d+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, "master.cf"), []byte(master), 0o644)
		return d
	}
	run := func(dir string, env ...string) error {
		cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
		cmd.Env = append([]string{"PATH=" + shimDir + string(os.PathListSeparator) + os.Getenv("PATH"), "ALIASBOX_DOMAINS=mask.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=bounce@example.test", "ALIASBOX_RELAY_HOST=relay.example.com:587"}, env...)
		return cmd.Run()
	}
	param := func(dir, svc, name string) string {
		b, _ := exec.Command(postconf, "-c", dir, "-P", svc+"/inet/"+name).Output()
		_, v, _ := strings.Cut(strings.TrimSpace(string(b)), " = ")
		return v
	}
	services := func(dir string) string { b, _ := exec.Command(postconf, "-c", dir, "-M").Output(); return string(b) }
	hasService := func(dir, name string) bool { // postconf pads the columns: "465        inet ..."
		return regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `\s+inet\s`).MatchString(services(dir))
	}
	tlsOn := []string{"ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + key}

	t.Run("465: TLS from the first byte, strict, own certificate, port 25 untouched", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		if err := run(d, append(tlsOn, "ALIASBOX_SMTPS_PORT=465")...); err != nil {
			t.Fatal(err)
		}
		if !hasService(d, "465") {
			t.Fatalf("no listener on 465:\n%s", services(d))
		}
		want := map[string]string{"smtpd_tls_wrappermode": "yes", "smtpd_tls_security_level": "encrypt", "smtpd_tls_cert_file": cert, "smtpd_tls_key_file": key,
			"smtpd_tls_protocols": ">=TLSv1.2", "smtpd_tls_mandatory_protocols": ">=TLSv1.2"}
		for k, v := range want {
			if got := param(d, "465", k); got != v {
				t.Errorf("465: %s = %q, want %q", k, got, v)
			}
		}
		if param(d, "smtp", "smtpd_tls_wrappermode") != "" {
			t.Error("port 25 must not become implicit TLS")
		}
	})
	t.Run("host:port form (private listener)", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		if err := run(d, append(tlsOn, "ALIASBOX_SMTPS_PORT=127.0.0.1:2465")...); err != nil {
			t.Fatal(err)
		}
		if param(d, "127.0.0.1:2465", "smtpd_tls_wrappermode") != "yes" {
			t.Errorf("no implicit TLS listener:\n%s", services(d))
		}
	})
	t.Run("independent of the port-25 mode: certificate only on the 465 listener when port 25 has TLS off", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		if err := run(d, append(tlsOn, "ALIASBOX_SMTPS_PORT=465", "ALIASBOX_SMTP_TLS=none")...); err != nil {
			t.Fatal(err)
		}
		if b, _ := exec.Command(postconf, "-c", d, "-h", "smtpd_tls_security_level").Output(); strings.TrimSpace(string(b)) != "none" {
			t.Errorf("port 25 must stay without TLS, got %q", b)
		}
		if param(d, "465", "smtpd_tls_cert_file") != cert {
			t.Error("the 465 listener needs its own certificate settings")
		}
	})
	t.Run("follows the post-quantum policy (also when only 465 has TLS)", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		if err := run(d, append(tlsOn, "ALIASBOX_SMTPS_PORT=465", "ALIASBOX_SMTP_TLS=none")...); err != nil {
			t.Fatal(err)
		}
		if got := param(d, "465", "tls_eecdh_auto_curves"); !strings.HasPrefix(got, "X25519MLKEM768,") {
			t.Errorf("465 must prefer the hybrid, got %q", got)
		}
		if param(d, "smtp", "tls_eecdh_auto_curves") != "" {
			t.Error("port 25 has no TLS in this setup and needs no override")
		}
	})
	t.Run("moving the port removes the old listener, clearing it removes the listener", func(t *testing.T) {
		t.Parallel()
		d := newDir()
		for _, p := range []string{"465", "2465"} {
			if err := run(d, append(tlsOn, "ALIASBOX_SMTPS_PORT="+p)...); err != nil {
				t.Fatal(err)
			}
		}
		if hasService(d, "465") || !hasService(d, "2465") {
			t.Errorf("only the 2465 listener may remain:\n%s", services(d))
		}
		if err := run(d, tlsOn...); err != nil {
			t.Fatal(err)
		}
		if hasService(d, "465") || hasService(d, "2465") || !hasService(d, "smtp") {
			t.Errorf("no implicit-TLS listener expected, port 25 must remain:\n%s", services(d))
		}
	})
	for _, c := range []struct {
		name string
		env  []string
	}{
		{"needs a certificate", []string{"ALIASBOX_SMTPS_PORT=465"}},
		{"not a port", append([]string{"ALIASBOX_SMTPS_PORT=smtps"}, tlsOn...)},
		{"shell metacharacters", append([]string{"ALIASBOX_SMTPS_PORT=465;id"}, tlsOn...)},
		{"unreadable certificate", []string{"ALIASBOX_SMTPS_PORT=465", "ALIASBOX_SMTP_TLS_CERT=/nonexistent/c.pem", "ALIASBOX_SMTP_TLS_KEY=" + key}},
	} {
		c := c
		t.Run("refused: "+c.name, func(t *testing.T) {
			t.Parallel()
			if err := run(newDir(), c.env...); err == nil {
				t.Error("must be refused")
			}
		})
	}
}

func TestHealthProbesTheImplicitTLSListenerWhenConfigured(t *testing.T) {
	a, _, _, _ := healthApp(t)
	if _, d := comp(map[string]any{"components": componentsAsAny(a.healthDetail().Components)}, "postfix_smtps"); d != "" {
		t.Errorf("no 465 listener configured: no component expected, got %q", d)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	a.cfg.SMTPSAddr = ln.Addr().String()
	if got := a.checkSMTPS(); got.Name != "postfix_smtps" || got.Status != "ok" {
		t.Errorf("listener up: %+v", got)
	}
	ln.Close()
	if got := a.checkSMTPS(); got.Status != "crit" {
		t.Errorf("listener down must be critical: %+v", got)
	}
	a.cfg.SMTPSAddr = "465"
	if got := probeAddrForSMTPS("465"); got != "127.0.0.1:465" {
		t.Errorf("a bare port is probed on loopback, got %q", got)
	}
}

func componentsAsAny(in []compStatus) []any {
	out := make([]any, len(in))
	for i, c := range in {
		out[i] = map[string]any{"name": c.Name, "status": c.Status, "detail": c.Detail}
	}
	return out
}

// Regression (C-066): the envelope-sender rewrite must leave Postfix's own senders alone. The null sender
// (looked up as the two characters ""), MAILER-DAEMON and double-bounce are not rewritten, so a notification
// the relay refuses becomes a double bounce that Postfix discards. When they were rewritten to the bounce
// address, every refused notification created a new one, and a relay that refused everything (exhausted quota,
// suspended account) made 500 mails produce 360,000 bounces.
func TestPostfixConfigDoesNotRewriteNotificationSenders(t *testing.T) {
	postconf, err := exec.LookPath("postconf")
	if err != nil {
		t.Skip("postconf not installed")
	}
	postmap, err := exec.LookPath("postmap")
	if err != nil {
		t.Skip("postmap not installed")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.cf"), []byte("queue_directory = "+dir+"\n"), 0o644)
	cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "ALIASBOX_DOMAINS=mask.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=bounce@example.test", "ALIASBOX_RELAY_HOST=127.0.0.1:2626", "ALIASBOX_RELAY_TLS=none"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("config script failed: %v\n%s", err, out)
	}
	out, _ := exec.Command(postconf, "-c", dir, "-xh", "sender_canonical_maps").Output()
	table := strings.TrimSpace(string(out))
	if table == "" {
		t.Fatal("sender_canonical_maps is empty")
	}
	for _, c := range []struct{ key, want string }{
		{"alerts@sender.example", "bounce@example.test"}, // a sending system's sender is hidden behind the bounce address
		{"jane.doe@sender.example", "bounce@example.test"},
		{`""`, ""}, // null sender: notifications
		{"MAILER-DAEMON@mx.example.test", ""},
		{"double-bounce@mx.example.test", ""},
		{"MAILER-DAEMON@mx.example.test.evil.test", "bounce@example.test"}, // look-alikes are still rewritten
		{"MAILER-DAEMON@other.test", "bounce@example.test"},
		{"mailer-daemon@MX.example.test", ""}, // matching is case-insensitive in both tables
	} {
		got, _ := exec.Command(postmap, "-c", dir, "-q", c.key, table).Output()
		if strings.TrimSpace(string(got)) != c.want {
			t.Errorf("sender %q rewritten to %q, want %q", c.key, strings.TrimSpace(string(got)), c.want)
		}
	}
}

// The network-facing refusal of the reserved senders must match the same forms as the rewrite exemption
// (case-insensitively), and unqualified senders and %/! routing tricks must not be able to reach them.
func TestPostfixConfigReservedSendersRefusedFromNetwork(t *testing.T) {
	postconf, err := exec.LookPath("postconf")
	if err != nil {
		t.Skip("postconf not installed")
	}
	postmap, err := exec.LookPath("postmap")
	if err != nil {
		t.Skip("postmap not installed")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.cf"), []byte("queue_directory = "+dir+"\n"), 0o644)
	cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "ALIASBOX_DOMAINS=mask.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=bounce@example.test", "ALIASBOX_RELAY_HOST=127.0.0.1:2626", "ALIASBOX_RELAY_TLS=none"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("config script failed: %v\n%s", err, out)
	}
	get := func(k string) string {
		o, _ := exec.Command(postconf, "-c", dir, "-xh", k).Output()
		return strings.TrimSpace(string(o))
	}
	for k, want := range map[string]string{"allow_percent_hack": "no", "swap_bangpath": "no"} {
		if got := get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	restr := get("smtpd_sender_restrictions")
	if !strings.Contains(restr, "reject_non_fqdn_sender") {
		t.Errorf("unqualified senders are not refused: %s", restr)
	}
	table := restr[strings.Index(restr, "regexp:"):]
	table = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(table), ","))
	for _, k := range []string{"MAILER-DAEMON@mx.example.test", "mailer-daemon@MX.example.test", "Double-Bounce@mx.example.test"} {
		got, _ := exec.Command(postmap, "-c", dir, "-q", k, table).Output()
		if !strings.HasPrefix(strings.TrimSpace(string(got)), "REJECT") {
			t.Errorf("sender %q is not refused from the network: %q", k, got)
		}
	}
	if got, _ := exec.Command(postmap, "-c", dir, "-q", "alerts@sender.example", table).Output(); strings.TrimSpace(string(got)) != "" {
		t.Errorf("an ordinary sender is refused: %q", got)
	}
}

// C-068: burst and refusal behaviour. A temporary relay refusal is retried after a minute (not Postfix's five),
// all relay connections open at once, and the queue refuses new mail before the disk is full.
func TestPostfixConfigRetryAndBurstSettings(t *testing.T) {
	postconf, err := exec.LookPath("postconf")
	if err != nil {
		t.Skip("postconf not installed")
	}
	run := func(extra ...string) (string, map[string]string, error) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "main.cf"), []byte("queue_directory = "+dir+"\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "master.cf"), []byte("smtp unix - - n - - smtp\n"), 0o644) // the smtp_* parameters only exist once the smtp service does
		cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "ALIASBOX_DOMAINS=mask.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=bounce@example.test", "ALIASBOX_RELAY_HOST=127.0.0.1:2626", "ALIASBOX_RELAY_TLS=none"}, extra...)
		out, err := cmd.CombinedOutput()
		got := map[string]string{}
		for _, k := range []string{"minimal_backoff_time", "maximal_backoff_time", "queue_run_delay", "smtp_destination_concurrency_limit", "smtp_initial_destination_concurrency", "queue_minfree", "message_size_limit", "default_process_limit", "smtpd_client_connection_count_limit"} {
			o, _ := exec.Command(postconf, "-c", dir, "-xh", k).Output()
			got[k] = strings.TrimSpace(string(o))
		}
		return string(out), got, err
	}
	_, g, err := run()
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"minimal_backoff_time": "60s", "maximal_backoff_time": "600s", "queue_run_delay": "60s",
		"smtp_destination_concurrency_limit": "20", "smtp_initial_destination_concurrency": "20", "queue_minfree": "536870912", "default_process_limit": "200", "smtpd_client_connection_count_limit": "50"} {
		if g[k] != want {
			t.Errorf("%s = %q, want %q", k, g[k], want)
		}
	}
	_, g, err = run("ALIASBOX_RELAY_CONCURRENCY=40", "ALIASBOX_RETRY_MIN=30s", "ALIASBOX_RETRY_MAX=5m", "ALIASBOX_MAX_MSG_BYTES=262144000")
	if err != nil {
		t.Fatal(err)
	}
	if g["smtp_initial_destination_concurrency"] != "40" || g["minimal_backoff_time"] != "30s" || g["maximal_backoff_time"] != "5m" || g["queue_minfree"] != "1048576000" {
		t.Errorf("overrides not applied: %v", g)
	}
	for _, bad := range []string{"ALIASBOX_RELAY_CONCURRENCY=0", "ALIASBOX_RELAY_CONCURRENCY=many", "ALIASBOX_RETRY_MIN=soon", "ALIASBOX_RETRY_MAX=0s", "ALIASBOX_QUEUE_MINFREE=1GB"} {
		if _, _, err := run(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

// B-024: where failure notices go. By default they are dropped locally (nothing leaves through the relay, nothing can loop);
// "mailbox" delivers them to the envelope address through the relay; anything else is refused.
func TestPostfixConfigBounceDelivery(t *testing.T) {
	postconf, err := exec.LookPath("postconf")
	if err != nil {
		t.Skip("postconf not installed")
	}
	run := func(extra ...string) (string, error) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "main.cf"), []byte("queue_directory = "+dir+"\n"), 0o644)
		cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "ALIASBOX_DOMAINS=mask.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=bounce@example.test", "ALIASBOX_RELAY_HOST=127.0.0.1:2626", "ALIASBOX_RELAY_TLS=none"}, extra...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return string(out), err
		}
		o, _ := exec.Command(postconf, "-c", dir, "-xh", "transport_maps").Output()
		return strings.TrimSpace(string(o)), nil
	}
	for _, c := range []struct {
		env  []string
		want bool
	}{{nil, true}, {[]string{"ALIASBOX_BOUNCE_DELIVERY=discard"}, true}, {[]string{"ALIASBOX_BOUNCE_DELIVERY=mailbox"}, false}} {
		got, err := run(c.env...)
		if err != nil {
			t.Fatalf("%v: %v %s", c.env, err, got)
		}
		if has := strings.Contains(got, "bounce@example.test = discard:"); has != c.want {
			t.Errorf("%v: transport_maps %q, notices dropped locally = %v, want %v", c.env, got, has, c.want)
		}
		if !strings.Contains(got, "discard.aliasbox.invalid = discard:") {
			t.Errorf("%v: the discard route for disabled clients is gone: %q", c.env, got)
		}
	}
	if _, err := run("ALIASBOX_BOUNCE_DELIVERY=forward"); err == nil {
		t.Error("an unknown ALIASBOX_BOUNCE_DELIVERY must be refused")
	}
}

// SMTP login (B-019): off by default (nothing offered), on only with TLS, sensible values, nothing relays.
func TestPostfixConfigSMTPAuth(t *testing.T) {
	postconf, err := exec.LookPath("postconf")
	if err != nil {
		t.Skip("postconf not installed")
	}
	cert := filepath.Join(t.TempDir(), "c.pem")
	os.WriteFile(cert, []byte("x"), 0o644)
	run := func(extra ...string) (map[string]string, string, error) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "main.cf"), []byte("queue_directory = "+dir+"\n"), 0o644)
		cmd := exec.Command("bash", "deploy/postfix-config.sh", dir)
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "ALIASBOX_DOMAINS=mask.example.test", "ALIASBOX_HOSTNAME=mx.example.test", "ALIASBOX_ENVELOPE_FROM=bounce@example.test", "ALIASBOX_RELAY_HOST=127.0.0.1:2626", "ALIASBOX_RELAY_TLS=none"}, extra...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, string(out), err
		}
		got := map[string]string{}
		for _, k := range []string{"smtpd_sasl_auth_enable", "smtpd_sasl_type", "smtpd_sasl_path", "smtpd_tls_auth_only", "smtpd_client_auth_rate_limit", "smtpd_recipient_restrictions", "smtpd_relay_restrictions"} {
			o, _ := exec.Command(postconf, "-c", dir, "-xh", k).Output()
			got[k] = strings.TrimSpace(string(o))
		}
		return got, "", nil
	}
	tlsEnv := []string{"ALIASBOX_SMTP_TLS_CERT=" + cert, "ALIASBOX_SMTP_TLS_KEY=" + cert}
	// off: nothing offered, and the script is idempotent when it was on before
	off, out, err := run()
	if err != nil || off["smtpd_sasl_auth_enable"] != "no" || off["smtpd_sasl_type"] == "dovecot" || off["smtpd_tls_auth_only"] != "no" {
		t.Fatalf("default must offer no login: %v %s %v", off, out, err)
	}
	// on, with TLS
	on, out, err := run(append(tlsEnv, "ALIASBOX_SMTP_AUTH=true")...)
	if err != nil {
		t.Fatalf("on: %v %s", err, out)
	}
	if on["smtpd_sasl_auth_enable"] != "yes" || on["smtpd_sasl_type"] != "dovecot" || on["smtpd_sasl_path"] != "private/aliasbox-auth" ||
		on["smtpd_tls_auth_only"] != "yes" || on["smtpd_client_auth_rate_limit"] != "0" {
		t.Fatalf("settings with login on: %v", on)
	}
	if strings.Contains(on["smtpd_recipient_restrictions"]+on["smtpd_relay_restrictions"], "permit_sasl_authenticated") {
		t.Fatal("a login must never open relaying: permit_sasl_authenticated must not appear")
	}
	// custom socket and rate
	on2, _, err := run(append(tlsEnv, "ALIASBOX_SMTP_AUTH=true", "ALIASBOX_SMTP_AUTH_SOCKET=/run/x/auth", "ALIASBOX_SMTP_AUTH_RATE=5")...)
	if err != nil || on2["smtpd_sasl_path"] != "/run/x/auth" || on2["smtpd_client_auth_rate_limit"] != "5" {
		t.Fatalf("custom values: %v %v", on2, err)
	}
	// refused: no TLS at all (passwords would cross the network in clear), bad values
	for _, bad := range [][]string{
		{"ALIASBOX_SMTP_AUTH=true"},
		append(append([]string{}, tlsEnv...), "ALIASBOX_SMTP_AUTH=maybe"),
		append(append([]string{}, tlsEnv...), "ALIASBOX_SMTP_AUTH=true", "ALIASBOX_SMTP_AUTH_RATE=lots"),
	} {
		if _, out, err := run(bad...); err == nil {
			t.Errorf("%v must be refused (%s)", bad, out)
		}
	}
	// lab override: AUTH without TLS is possible only on request
	lab, _, err := run("ALIASBOX_SMTP_AUTH=true", "ALIASBOX_SMTP_AUTH_ALLOW_PLAIN=true")
	if err != nil || lab["smtpd_tls_auth_only"] != "no" {
		t.Fatalf("lab override: %v %v", lab, err)
	}
}
