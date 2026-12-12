package main

import (
	"bufio"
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
		"alias one@other.example":        "NOTFOUND ", // foreign domain
		"alias nodomain":                 "NOTFOUND ",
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
	a.addSource(t, "platform", "10.1.0.0/16, 192.0.2.7")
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
