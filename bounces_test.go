package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// B-024: permanent failures are listed per client from the Postfix log; real addresses stay masked for roles that may not reveal them;
// failure notices to the envelope address are not shown or counted as client mail.
func TestBouncesListedPerClientAndMasked(t *testing.T) {
	a := newTestApp(t)
	a.cfg.EnvelopeFrom = "bounce@example.test"
	a.addClient(t, "123", []string{"real1@email.local"}, "123@clients.example.test")
	a.addClient(t, "456", []string{"jane.doe@gmail.com"}, "456@clients.example.test")
	a.addUser(t, "root1", "superadmin", "a-Very-Long-Passw0rd!")
	a.addUser(t, "aud", "auditor", "a-Very-Long-Passw0rd!")
	ts := func(ago time.Duration) string { return time.Now().Add(-ago).Format("Jan _2 15:04:05") }
	lines := []string{
		fmt.Sprintf("%s mx postfix/smtp[11]: AAAA1111: to=<real1@email.local>, orig_to=<123@clients.example.test>, relay=r.example[1.2.3.4]:587, delay=1, dsn=5.1.1, status=bounced (host r.example[1.2.3.4] said: 550 5.1.1 <real1@email.local>: Recipient address rejected: user unknown)", ts(time.Hour)),
		fmt.Sprintf("%s mx postfix/smtp[11]: AAAA2222: to=<jane.doe@gmail.com>, orig_to=<456@clients.example.test>, relay=r.example[1.2.3.4]:587, delay=1, dsn=5.7.1, status=bounced (host r.example[1.2.3.4] said: 552 5.7.1 quota exceeded)", ts(30*time.Minute)),
		fmt.Sprintf("%s mx postfix/smtp[11]: AAAA3333: to=<real1@email.local>, orig_to=<123@clients.example.test>, relay=r.example[1.2.3.4]:587, delay=1, dsn=5.1.1, status=bounced (host r.example[1.2.3.4] said: 550 5.1.1 user unknown)", ts(10*time.Minute)),
		fmt.Sprintf("%s mx postfix/smtp[11]: AAAA4444: to=<real1@email.local>, orig_to=<123@clients.example.test>, relay=r.example[1.2.3.4]:587, delay=1, dsn=4.2.0, status=deferred (try later)", ts(10*time.Minute)),
		fmt.Sprintf("%s mx postfix/smtp[11]: AAAA5555: to=<bounce@example.test>, relay=r.example[1.2.3.4]:587, delay=1, dsn=5.1.1, status=bounced (a failure notice that could not be delivered either)", ts(5*time.Minute)),
		fmt.Sprintf("%s mx postfix/qmgr[10]: AAAA6666: from=<bounce@example.test>, status=expired, returned to sender", ts(2*time.Minute)),
		fmt.Sprintf("%s mx postfix/smtp[11]: ZZZZ0000: to=<real1@email.local>, orig_to=<123@clients.example.test>, relay=r.example[1.2.3.4]:587, delay=1, dsn=5.1.1, status=bounced (too old)", ts(5*24*time.Hour)),
	}
	if err := os.WriteFile(a.cfg.MailLog, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := a.newHTTP(t)
	c.login("root1", "a-Very-Long-Passw0rd!")
	code, out := c.do("GET", "/api/v1/bounces?days=1", nil)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	items := out["items"].([]any)
	if len(items) != 4 { // 3 bounced recipients + 1 expired; no deferral, no failure notice, nothing older than a day
		t.Fatalf("want 4 rows, got %d: %v", len(items), items)
	}
	first := items[0].(map[string]any)
	if first["queue_id"] != "AAAA6666" || first["kind"] != "expired" {
		t.Errorf("newest first: %v", first)
	}
	byClient := map[string]float64{}
	for _, p := range out["by_client"].([]any) {
		m := p.(map[string]any)
		byClient[m["key"].(string)] = m["count"].(float64)
	}
	if byClient["123"] != 2 || byClient["456"] != 1 {
		t.Errorf("per client: %v", byClient)
	}
	// filter by client ref and by alias
	_, one := c.do("GET", "/api/v1/bounces?days=1&client=456", nil)
	if n := len(one["items"].([]any)); n != 1 {
		t.Errorf("client filter: %d rows", n)
	}
	_, two := c.do("GET", "/api/v1/bounces?days=1&alias=123@clients.example.test", nil)
	if n := len(two["items"].([]any)); n != 2 {
		t.Errorf("alias filter: %d rows", n)
	}
	// a superadmin may see real addresses, an auditor may not
	if raw := fmt.Sprint(out["items"]); !strings.Contains(raw, "real1@email.local") {
		t.Errorf("superadmin should see the real address: %s", raw)
	}
	d := a.newHTTP(t)
	d.login("aud", "a-Very-Long-Passw0rd!")
	code, mo := d.do("GET", "/api/v1/bounces?days=7", nil)
	raw := fmt.Sprint(mo)
	if code != 200 || strings.Contains(raw, "real1@email.local") || strings.Contains(raw, "jane.doe@gmail.com") {
		t.Errorf("auditor must not see real addresses (%d): %s", code, raw)
	}
	if !strings.Contains(raw, "123@clients.example.test") || !strings.Contains(raw, "too old") {
		t.Errorf("masked rows must still show the alias and the 7-day window: %s", raw)
	}
	// the endpoint needs the log permission
	a.addUser(t, "mon", "admin", "a-Very-Long-Passw0rd!")
	if code, _ := (&httpClient{t: t, h: a.newHTTPServer().Handler}).do("GET", "/api/v1/bounces", nil); code != 401 {
		t.Errorf("anonymous: %d", code)
	}
}

// failure notices must not be counted as mail of a client (relayed / discarded counters)
func TestFailureNoticesAreNotCountedAsClientMail(t *testing.T) {
	a := newTestApp(t)
	a.cfg.EnvelopeFrom = "bounce@example.test"
	notice := "Dec 12 10:00:00 mx postfix/discard[5]: AAAA7777: to=<bounce@example.test>, relay=none, delay=0, dsn=2.0.0, status=sent (example.test)"
	client := "Dec 12 10:00:00 mx postfix/smtp[5]: AAAA8888: to=<real1@email.local>, relay=r.example[1.2.3.4]:587, dsn=2.0.0, status=sent (250 ok)"
	if !a.isFailureNotice(notice) || a.isFailureNotice(client) {
		t.Error("notice detection wrong")
	}
	a.cfg.EnvelopeFrom = ""
	if a.isFailureNotice(notice) {
		t.Error("without a configured envelope address nothing is a notice")
	}
}
