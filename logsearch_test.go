package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func plog(ts time.Time, qid, rest string) string {
	return fmt.Sprintf("%s mx postfix/smtp[100]: %s: %s", ts.Format("Jan _2 15:04:05"), qid, rest)
}

func writeGz(t *testing.T, path string, lines []string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	zw.Write([]byte(strings.Join(lines, "\n") + "\n"))
	zw.Close()
	f.Close()
}

// fixture: yesterday's rotated+gzipped log, today's live log; message AAAAAAAAAA1 spans the rotation boundary.
func logFixture(t *testing.T, a *App) (rot time.Time) {
	now := time.Now()
	rot = now.Add(-3 * time.Hour).Truncate(time.Second)
	old := rot.Add(-10 * time.Hour)
	writeGz(t, a.cfg.MailLog+"."+rot.Format("20060102-150405")+".gz", []string{
		plog(old, "OLDOLDOLD01", "to=<real1@email.local>, orig_to=<123@clients.example.test>, relay=r[1.1.1.1]:587, status=sent (250 OK id=old)"),
		fmt.Sprintf("%s mx postfix/smtpd[9]: AAAAAAAAAA1: client=trader[203.0.113.5]", rot.Add(-time.Second).Format("Jan _2 15:04:05")),
	})
	live := []string{
		plog(rot.Add(2*time.Second), "AAAAAAAAAA1", "from=<bounce@example.test>, size=300, nrcpt=1 (queue active)"),
		plog(rot.Add(3*time.Second), "AAAAAAAAAA1", "to=<real1@email.local>, orig_to=<123@clients.example.test>, relay=r[1.1.1.1]:587, status=deferred (host said: 450 <real1@email.local> try later)"),
		fmt.Sprintf("%s mx postfix/smtpd[9]: BBBBBBBBBB2: client=other[198.51.100.77]", now.Add(-time.Hour).Format("Jan _2 15:04:05")),
		plog(now.Add(-time.Hour), "BBBBBBBBBB2", "from=<bounce@example.test>, size=200, nrcpt=1 (queue active)"),
		plog(now.Add(-time.Hour), "BBBBBBBBBB2", "to=<someone.else@yahoo.com>, orig_to=<456@clients.example.test>, relay=r[1.1.1.1]:587, status=sent (250 OK)"),
		fmt.Sprintf("%s mx postfix/smtpd[9]: NOQUEUE: reject: RCPT from x[198.51.100.99]: 550 5.1.1 <ghost@clients.example.test>: Unknown recipient; from=<a@b.c> to=<ghost@clients.example.test>", now.Add(-30*time.Minute).Format("Jan _2 15:04:05")),
	}
	os.WriteFile(a.cfg.MailLog, []byte(strings.Join(live, "\n")+"\n"), 0o640)
	ev := ActEvent{TS: now.UTC().Add(-2 * time.Hour), Action: "mail.received", IP: "203.0.113.5", Sender: "alerts@trading.example", QueueID: "AAAAAAAAAA1", Source: "platform"}
	b, _ := jsonLine(ev)
	os.WriteFile(filepath.Join(a.cfg.LogDir, actFileName(ev.TS.Format("2006-01-02"))), []byte(b+"\n"), 0o640)
	return rot
}

func jsonLine(e ActEvent) (string, error) {
	var sb strings.Builder
	err := json_NewEncoder(&sb, e)
	return strings.TrimSpace(sb.String()), err
}

func TestLogSearchFindsWholeStoryAcrossRotationAndGzip(t *testing.T) {
	for _, bin := range []string{"rg", "no-such-binary"} { // ripgrep and the built-in fallback must agree
		t.Run(bin, func(t *testing.T) {
			a := newTestApp(t)
			a.cfg.SearchBin = bin
			logFixture(t, a)
			res, err := a.searchLogs(context.Background(), "real1@email.local", time.Now().AddDate(0, 0, -3), time.Now(), true)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Transactions) != 2 {
				t.Fatalf("want 2 transactions (live + gzipped), got %d: %+v", len(res.Transactions), res.Transactions)
			}
			var span *Tx
			for _, tx := range res.Transactions {
				if tx.QueueID == "AAAAAAAAAA1" {
					span = tx
				}
			}
			if span == nil {
				t.Fatal("message spanning the rotation boundary missing")
			}
			if span.ClientIP != "trader[203.0.113.5]" || span.Sender != "alerts@trading.example" {
				t.Errorf("client/sender not joined from both files + activity log: %+v", span)
			}
			if len(span.To) != 1 || span.To[0].Addr != "real1@email.local" || span.To[0].OrigTo != "123@clients.example.test" || span.To[0].Status != "deferred" {
				t.Errorf("destination summary wrong: %+v", span.To)
			}
			if len(span.Lines) < 4 {
				t.Errorf("expected full lifecycle (client, from, to, activity), got %d lines", len(span.Lines))
			}
		})
	}
}

func TestLogSearchByIPAliasAndRange(t *testing.T) {
	a := newTestApp(t)
	logFixture(t, a)
	byIP, _ := a.searchLogs(context.Background(), "198.51.100.77", time.Now().AddDate(0, 0, -3), time.Now(), true)
	if len(byIP.Transactions) != 1 || byIP.Transactions[0].To[0].Addr != "someone.else@yahoo.com" {
		t.Errorf("search by client IP: %+v", byIP.Transactions)
	}
	byAlias, _ := a.searchLogs(context.Background(), "456@clients.example.test", time.Now().AddDate(0, 0, -3), time.Now(), true)
	if len(byAlias.Transactions) != 1 {
		t.Errorf("search by alias: %d", len(byAlias.Transactions))
	}
	rej, _ := a.searchLogs(context.Background(), "ghost@clients.example.test", time.Now().AddDate(0, 0, -3), time.Now(), true)
	if len(rej.Events) != 1 || !contains(rej.Events[0].Text, "NOQUEUE", "Unknown recipient") {
		t.Errorf("rejection without queue id should be a standalone event: %+v", rej.Events)
	}
	// date range: the old gzipped message is outside the last hour
	recent, _ := a.searchLogs(context.Background(), "real1@email.local", time.Now().Add(-90*time.Minute), time.Now(), true)
	for _, tx := range recent.Transactions {
		if tx.QueueID == "OLDOLDOLD01" {
			t.Error("message outside the requested range was returned")
		}
	}
}

func TestLogSearchMasksRealAddressesForRolesWithoutReveal(t *testing.T) {
	a := newTestApp(t)
	logFixture(t, a)
	res, _ := a.searchLogs(context.Background(), "real1@email.local", time.Now().AddDate(0, 0, -3), time.Now(), false)
	rawb, _ := json.Marshal(res)
	raw := string(rawb)
	if strings.Contains(raw, "real1@email.local") {
		t.Error("real address leaked to a role without clients:reveal")
	}
	if !strings.Contains(raw, "r***@email.local") || !strings.Contains(raw, "123@clients.example.test") || !strings.Contains(raw, "bounce@example.test") {
		t.Errorf("masking too aggressive or missing: our alias/sender must stay readable: %s", raw)
	}
}

func TestLogSearchTermIsNeverAnOption(t *testing.T) {
	a := newTestApp(t)
	logFixture(t, a)
	for _, term := range []string{"--files", "-e foo", "--pre=/bin/true", "$(id)", "';--"} {
		if _, err := a.searchLogs(context.Background(), term, time.Now().AddDate(0, 0, -3), time.Now(), true); err != nil {
			t.Errorf("term %q caused an error: %v", term, err)
		}
	}
}

func TestMaskLine(t *testing.T) {
	a := newTestApp(t)
	in := "from=<alerts@trading.example> to=<john.doe@gmail.com> orig_to=<12@clients.example.test> said: 550 <john.doe@gmail.com> unknown"
	got := a.maskLine(in)
	if strings.Contains(got, "john.doe") || !strings.Contains(got, "alerts@trading.example") || !strings.Contains(got, "12@clients.example.test") {
		t.Errorf("maskLine: %s", got)
	}
}

func TestMaintainMailLogsCompressesOldAndExpiresOlder(t *testing.T) {
	dir := t.TempDir()
	base := dir + "/mail.log"
	mk := func(age time.Duration) string {
		p := base + "." + time.Now().Add(-age).Format("20060102-150405")
		os.WriteFile(p, []byte("Dec 1 00:00:00 mx postfix/smtp[1]: AAAAAAAA11: to=<a@b.c>\n"), 0o640)
		return p
	}
	recent, mid, old := mk(2*time.Hour), mk(5*24*time.Hour), mk(100*24*time.Hour)
	os.WriteFile(base, []byte("current\n"), 0o640)
	maintainMailLogs(base, 3, 90)
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	if !exists(recent) || exists(recent+".gz") {
		t.Error("recent rotated log must stay uncompressed (fast to search)")
	}
	if exists(mid) || !exists(mid+".gz") {
		t.Error("5-day-old log must be gzipped")
	}
	if exists(old) || exists(old+".gz") {
		t.Error("log beyond retention must be deleted")
	}
	if !exists(base) {
		t.Error("live log must never be touched")
	}
	var lines []string
	scanFile(mid+".gz", func(l string) bool { lines = append(lines, l); return true })
	if len(lines) != 1 {
		t.Error("compressed file unreadable")
	}
}

// ALIASBOX_BENCH_DIR=<dir with mail.log.<stamp>[.gz] files>  ALIASBOX_BENCH_TERM=<address>
func TestLogSearchBenchmark(t *testing.T) {
	dir := os.Getenv("ALIASBOX_BENCH_DIR")
	if dir == "" {
		t.Skip("set ALIASBOX_BENCH_DIR to run")
	}
	a := newTestApp(t)
	a.cfg.MailLog = dir + "/mail.log"
	a.cfg.SearchSecs = 600
	for _, w := range []string{os.Getenv("ALIASBOX_BENCH_TERM"), "10.1.2.3-not-present"} {
		st := time.Now()
		res, err := a.searchLogs(context.Background(), w, time.Now().AddDate(0, 0, -60), time.Now(), true)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("term %-26q %d files, %d tx, truncated=%v, back to %s: %.1fs", w, res.Files, len(res.Transactions), res.Truncated, res.SearchedBackTo, time.Since(st).Seconds())
	}
}

func TestTokenContainsMatchesWholeTokensOnly(t *testing.T) {
	cases := []struct {
		line, term string
		want       bool
	}{
		{"to=<real1@email.local>, orig_to=<m@x>", "real1@email.local", true},
		{"to=<notreal1@email.local>", "real1@email.local", false}, // longer local part
		{"to=<real1@email.local.au>", "real1@email.local", false}, // longer domain
		{"to=<x.real1@email.local>", "real1@email.local", false},  // dotted local part
		{"said: 550 <REAL1@Email.Local>: gone.", "real1@email.local", true},
		{"rejected real1@email.local.", "real1@email.local", true}, // sentence-ending dot
		{"client=host[203.0.113.5]", "203.0.113.5", true},
		{"client=host[1203.0.113.55]", "203.0.113.5", false},
		{"nothing here", "real1@email.local", false},
		{"first notreal1@email.local then real1@email.local", "real1@email.local", true}, // later occurrence counts
	}
	for _, c := range cases {
		if got := tokenContains(c.line, c.term); got != c.want {
			t.Errorf("tokenContains(%q, %q) = %v, want %v", c.line, c.term, got, c.want)
		}
	}
}

func TestLogSearchRolesWithoutRevealNeedExactTerms(t *testing.T) {
	a := newTestApp(t)
	logFixture(t, a)
	a.addUser(t, "aud", "auditor", pw1)
	a.addUser(t, "boss", "admin", pw1)
	aud := a.newHTTP(t)
	aud.login("aud", pw1)
	for _, q := range []string{"real", "real1", "ghost", "email.local"} {
		if code, _ := aud.do("GET", "/api/v1/logs/search?q="+q, nil); code != 400 {
			t.Errorf("auditor partial term %q must be refused (400), got %d", q, code)
		}
	}
	for _, q := range []string{"real1@email.local", "198.51.100.77", "AAAAAAAAAA1", "123@clients.example.test"} {
		if code, _ := aud.do("GET", "/api/v1/logs/search?q="+q, nil); code != 200 {
			t.Errorf("auditor exact term %q must work, got %d", q, code)
		}
	}
	adm := a.newHTTP(t)
	adm.login("boss", pw1)
	if code, _ := adm.do("GET", "/api/v1/logs/search?q=real", nil); code != 200 {
		t.Errorf("a role that may reveal addresses can use partial terms, got %d", code)
	}
}

func TestLogSearchWithoutRevealIgnoresLongerAddressesContainingTheTerm(t *testing.T) {
	a := newTestApp(t)
	now := time.Now()
	os.WriteFile(a.cfg.MailLog, []byte(strings.Join([]string{
		plog(now.Add(-time.Hour), "CCCCCCCCCC3", "to=<notreal1@email.local>, orig_to=<5@clients.example.test>, relay=r[1.1.1.1]:587, status=sent (250 OK)"),
		plog(now.Add(-time.Hour), "DDDDDDDDDD4", "to=<real1@email.local>, orig_to=<6@clients.example.test>, relay=r[1.1.1.1]:587, status=sent (250 OK)"),
	}, "\n")+"\n"), 0o640)
	res, err := a.searchLogs(context.Background(), "real1@email.local", now.AddDate(0, 0, -1), now, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Transactions) != 1 || res.Transactions[0].QueueID != "DDDDDDDDDD4" {
		t.Errorf("only the exact address may match for a role without reveal: %+v", res.Transactions)
	}
	rev, _ := a.searchLogs(context.Background(), "real1@email.local", now.AddDate(0, 0, -1), now, true)
	if len(rev.Transactions) != 2 {
		t.Errorf("a role with reveal keeps substring search: %d", len(rev.Transactions))
	}
}

func TestMaskLineCoversTheWholeLocalPartCharacterSet(t *testing.T) {
	a := newTestApp(t)
	for _, e := range []string{"o'brien@example.org", "a+b=c@example.org", "x!y#z@example.org", "first.last@example.org"} {
		got := a.maskLine("to=<" + e + ">")
		if strings.Contains(got, e[1:strings.Index(e, "@")]) || !strings.Contains(got, "***@example.org") {
			t.Errorf("%s not fully masked: %s", e, got)
		}
	}
}

func TestQueueViewHidesRealAddressesFromRolesWithoutReveal(t *testing.T) {
	a := newTestApp(t)
	e := qEntry{QueueID: "QUEUEID0001", Sender: "bounce@example.test", Recipients: []qRecipient{{Address: "real1@email.local", DelayReason: "host mx said: 450 <real1@email.local> try later"}}}
	// filter: cannot probe real addresses, can still use queue id, sender and the masked text
	for _, q := range []string{"real1", "real1@email.local", "email.local>"} {
		if queueEntryMatches(e, q, false) {
			t.Errorf("filter %q matched a real address for a role without reveal", q)
		}
	}
	for _, q := range []string{"queueid0001", "bounce@", "r***@email.local"} {
		if !queueEntryMatches(e, q, false) {
			t.Errorf("filter %q should still work without reveal", q)
		}
	}
	if !queueEntryMatches(e, "real1", true) {
		t.Error("a role with reveal can filter by real address")
	}
	masked := a.queueRecipients(e, false)
	if strings.Contains(masked[0]["address"]+masked[0]["reason"], "real1") {
		t.Errorf("queue view leaked the real address (address or delay reason): %v", masked)
	}
	if full := a.queueRecipients(e, true); !strings.Contains(full[0]["reason"], "real1@email.local") {
		t.Errorf("role with reveal sees the original text: %v", full)
	}
}

// Real destinations are not always plain ASCII (internationalised local parts and domains, domain literals):
// a role without reveal must never see ANY part of them. Found by the security review (C-052).
func TestMaskLineHidesNonASCIIAndDomainLiteralAddresses(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Domains = []string{"notify.maskdomain.local"}
	// maskEmail keeps the first character and the domain (like "j***@gmail.com"): only the rest of the local part is secret
	real := []struct{ addr, secret string }{
		{"jörg@bücher.de", "örg"}, {"ahmed@مثال.com", "hmed"}, {"müller@example.com", "üller"}, {"user@[203.0.113.5]", "ser"},
		{"user@[IPv6:2001:db8::1]", "ser"}, {"名前@例え.jp", "前"}, {"o'brien+tag@example.org", "brien"},
	}
	for _, c := range real {
		for _, line := range []string{
			"Dec 12 00:00:01 mx postfix/smtp[9]: ABC123DEF0: to=<" + c.addr + ">, orig_to=<mask1@notify.maskdomain.local>, relay=r[203.0.113.9]:587, status=sent (250 OK)",
			"Dec 12 00:00:01 mx postfix/smtp[9]: ABC123DEF0: to=<" + c.addr + ">, status=deferred (host r said: 450 <" + c.addr + ">: try later)",
			"host r said: 550 5.1.1 " + c.addr + ": mailbox unavailable.",
		} {
			got := a.maskLine(line)
			if strings.Contains(got, c.secret) {
				t.Errorf("address %q leaks %q through maskLine:\n  in : %s\n  out: %s", c.addr, c.secret, line, got)
			}
			if !strings.Contains(got, "***") {
				t.Errorf("address %q was not masked at all: %s", c.addr, got)
			}
			if !utf8.ValidString(got) {
				t.Errorf("masking %q produced invalid UTF-8: %q", c.addr, got)
			}
		}
	}
	// what must stay readable: our masking domains, the discard domain and the envelope sender
	got := a.maskLine("from=<alerts@platform.example> to=<x@gmail.com> orig_to=<mask1@notify.maskdomain.local>: dropped@discard.aliasbox.invalid.")
	for _, keep := range []string{"alerts@platform.example", "mask1@notify.maskdomain.local", "dropped@discard.aliasbox.invalid"} {
		if !strings.Contains(got, keep) {
			t.Errorf("%q should stay readable: %s", keep, got)
		}
	}
	if strings.Contains(got, "x@gmail") {
		t.Errorf("real address left in the clear: %s", got)
	}
}

// A role without reveal may search for complete ASCII addresses only. A non-ASCII neighbour must count as part of
// the token, otherwise "ller@example.com" would confirm that "müller@example.com" exists.
func TestTokenContainsTreatsNonASCIINeighboursAsPartOfTheToken(t *testing.T) {
	cases := []struct {
		line, term string
		want       bool
	}{
		{"to=<müller@example.com>", "ller@example.com", false},
		{"to=<müller@example.com>", "example.com", false},
		{"to=<real1@example.com>", "real1@example.com", true},
		{"to=<real1@example.comü>", "real1@example.com", false},
		{"to=<名前real1@example.com>", "real1@example.com", false},
	}
	for _, c := range cases {
		if got := tokenContains(c.line, c.term); got != c.want {
			t.Errorf("tokenContains(%q, %q) = %v, want %v", c.line, c.term, got, c.want)
		}
	}
}

func TestMaskEmailKeepsValidUTF8(t *testing.T) {
	for _, e := range []string{"müller@example.com", "名前@例え.jp", "a@b.c", "ñ@x.y"} {
		if got := maskEmail(e); !utf8.ValidString(got) || !strings.Contains(got, "***@") {
			t.Errorf("maskEmail(%q) = %q", e, got)
		}
	}
}

func TestQueueViewMasksNonASCIIDelayReasonsForRolesWithoutReveal(t *testing.T) {
	a := newTestApp(t)
	e := qEntry{QueueID: "QUEUEID0002", Recipients: []qRecipient{{Address: "ahmed@مثال.com", DelayReason: "host mx said: 450 <ahmed@مثال.com> try later"}}}
	got := fmt.Sprint(a.queueRecipients(e, false))
	if strings.Contains(got, "hmed") || !strings.Contains(got, "***") {
		t.Errorf("queue view leaked a non-ASCII real address: %s", got)
	}
	if got := fmt.Sprint(a.queueRecipients(e, true)); !strings.Contains(got, "ahmed@مثال.com") {
		t.Errorf("a role with reveal must still see the real address: %s", got)
	}
}

// A token with several "@" must not be left readable just because its LAST domain is ours or it follows "from=<"
// (automated review of C-052).
func TestMaskLineMasksTokensWithSeveralAtSignsEvenWhenTheLastDomainIsOurs(t *testing.T) {
	a := newTestApp(t)
	a.cfg.Domains = []string{"notify.maskdomain.local"}
	for _, line := range []string{
		"to=<real1@gmail.com@notify.maskdomain.local> status=bounced",
		"rejected real1@gmail.com@notify.maskdomain.local: no such user",
		"from=<real1@gmail.com@platform.example> size=100",
		"to=<real1@gmail.com@dropped@discard.aliasbox.invalid>",
	} {
		got := a.maskLine(line)
		if strings.Contains(got, "real1") || strings.Contains(got, "eal1") || !strings.Contains(got, "***") {
			t.Errorf("real address left readable:\n  in : %s\n  out: %s", line, got)
		}
	}
	// single-address tokens on our domains and the sender stay readable
	got := a.maskLine("from=<alerts@platform.example> orig_to=<mask1@notify.maskdomain.local>")
	if !strings.Contains(got, "alerts@platform.example") || !strings.Contains(got, "mask1@notify.maskdomain.local") {
		t.Errorf("single-address tokens must stay readable: %s", got)
	}
}
