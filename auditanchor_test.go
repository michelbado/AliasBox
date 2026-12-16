package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func anchorApp(t *testing.T) (*App, *mailBox) {
	t.Helper()
	a, mb := alertApp(t)
	a.cfg.AuditAnchorFile = filepath.Join(t.TempDir(), "audit-anchors.jsonl")
	a.cfg.AuditAnchorSendHours = 24
	return a, mb
}

func logN(a *App, n int, tag string) {
	for i := 0; i < n; i++ {
		a.audit.LogSync(Event{Kind: "admin", Actor: "tester", IP: "203.0.113.9", Action: "test." + tag, Object: fmt.Sprintf("obj%d", i)})
	}
}

// rewriteFrom edits the actor of entry id and recomputes every hash from there to the end with hashFn (an attacker who writes the DB).
func rewriteFrom(t *testing.T, a *App, id int64, hashFn func(id int64, prev string, ts int64, kind, actor, ip, action, object, detail string) string) {
	t.Helper()
	rows, err := a.db.r.Query(`SELECT id,ts,kind,actor,ip,action,object,detail,prev_hash FROM audit WHERE id>=? ORDER BY id`, id)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		id, ts                                        int64
		kind, actor, ip, action, object, detail, prev string
	}
	var rs []row
	for rows.Next() {
		var r row
		rows.Scan(&r.id, &r.ts, &r.kind, &r.actor, &r.ip, &r.action, &r.object, &r.detail, &r.prev)
		rs = append(rs, r)
	}
	rows.Close()
	prev := rs[0].prev
	for i, r := range rs {
		if i == 0 {
			r.actor = "mallory"
		}
		h := hashFn(r.id, prev, r.ts, r.kind, r.actor, r.ip, r.action, r.object, r.detail)
		if _, err := a.db.w.Exec(`UPDATE audit SET actor=?, prev_hash=?, hash=? WHERE id=?`, r.actor, prev, h, r.id); err != nil {
			t.Fatal(err)
		}
		prev = h
	}
}

func TestAuditChainIsKeyedAndPlainRecomputationFails(t *testing.T) {
	a, _ := anchorApp(t)
	logN(a, 8, "k")
	if v, _ := a.audit.Verify(); !v.OK || a.audit.keyedFrom != 1 {
		t.Fatalf("a new database is keyed from the first entry: %+v keyedFrom=%d", v, a.audit.keyedFrom)
	}
	var h string
	var id, ts int64
	var kind, actor, ip, action, object, detail, prev string
	a.db.r.QueryRow(`SELECT id,ts,kind,actor,ip,action,object,detail,prev_hash,hash FROM audit WHERE id=3`).Scan(&id, &ts, &kind, &actor, &ip, &action, &object, &detail, &prev, &h)
	if h == chainHash(prev, ts, kind, actor, ip, action, object, detail) || h != chainMAC(a.keys.audit, prev, ts, kind, actor, ip, action, object, detail) {
		t.Fatal("the hash of an entry must be the HMAC, not the plain SHA-256")
	}
	// an attacker with the database but without the key rewrites entry 3 and everything after it with plain SHA-256
	rewriteFrom(t, a, 3, func(id int64, prev string, ts int64, kind, actor, ip, action, object, detail string) string {
		return chainHash(prev, ts, kind, actor, ip, action, object, detail)
	})
	if v, _ := a.audit.Verify(); v.OK || v.BadID != 3 {
		t.Fatalf("a plain recomputation must be detected at the first rewritten entry: %+v", v)
	}
}

// With the key (a full compromise) the chain can be forged; the anchors are what still catches it.
func TestAnchorsCatchARewriteEvenWithTheKeyAndATruncation(t *testing.T) {
	a, _ := anchorApp(t)
	logN(a, 6, "a")
	if _, wrote, err := a.writeAuditAnchor(time.Now()); err != nil || !wrote {
		t.Fatalf("anchor: %v %v", wrote, err)
	}
	logN(a, 6, "b")
	a.writeAuditAnchor(time.Now().Add(time.Hour))
	if v := a.verifyAuditAnchors(); !v.OK || v.Checked != 2 {
		t.Fatalf("anchors of an intact log: %+v", v)
	}
	// 1. an attacker WITH the key rewrites entry 4 and recomputes the chain correctly: the chain verifies, the anchors do not
	rewriteFrom(t, a, 4, func(id int64, prev string, ts int64, kind, actor, ip, action, object, detail string) string {
		return chainMAC(a.keys.audit, prev, ts, kind, actor, ip, action, object, detail)
	})
	if v, _ := a.audit.Verify(); !v.OK {
		t.Fatalf("a forged chain made with the key verifies on its own: %+v", v)
	}
	av := a.verifyAuditAnchors()
	if av.OK || !strings.Contains(strings.Join(av.Problems, " "), "was changed after it was anchored") {
		t.Fatalf("the anchors must catch the rewrite: %+v", av)
	}
	// 2. the newest entries are cut off: the chain is fine, the anchors show it
	b, _ := anchorApp(t)
	logN(b, 10, "c")
	b.writeAuditAnchor(time.Now())
	b.db.w.Exec(`DELETE FROM audit WHERE id>6`)
	if v, _ := b.audit.Verify(); !v.OK {
		t.Fatalf("a truncated chain still verifies by itself: %+v", v)
	}
	if av := b.verifyAuditAnchors(); av.OK || !strings.Contains(strings.Join(av.Problems, " "), "newest 4 entries were removed") {
		t.Fatalf("the anchors must catch the truncation: %+v", av)
	}
	// 3. an entry in the middle is removed: the chain itself catches the gap (the anchors are for rewrites and cut-off tails)
	c, _ := anchorApp(t)
	logN(c, 10, "d")
	c.writeAuditAnchor(time.Now())
	c.db.w.Exec(`DELETE FROM audit WHERE id=5`)
	if v, _ := c.audit.Verify(); v.OK || v.BadID != 6 {
		t.Fatalf("a removed middle entry breaks the chain at the next one: %+v", v)
	}
}

func TestAnchorFileCutOrEditedIsDetected(t *testing.T) {
	a, _ := anchorApp(t)
	for i := 0; i < 4; i++ {
		logN(a, 2, "f")
		a.writeAuditAnchor(time.Now().Add(time.Duration(i) * time.Hour))
	}
	if v := a.verifyAuditAnchors(); !v.OK || v.Checked != 4 {
		t.Fatalf("%+v", v)
	}
	b, _ := os.ReadFile(a.cfg.AuditAnchorFile)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	// a middle line removed
	os.WriteFile(a.cfg.AuditAnchorFile, []byte(strings.Join([]string{lines[0], lines[2], lines[3]}, "\n")+"\n"), 0o640)
	if v := a.verifyAuditAnchors(); v.OK || !strings.Contains(strings.Join(v.Problems, " "), "cut or edited") {
		t.Fatalf("a removed line: %+v", v)
	}
	// a line edited
	var l anchorLine
	json.Unmarshal([]byte(lines[1]), &l)
	l.Hash = strings.Repeat("0", 64)
	edited, _ := json.Marshal(l)
	os.WriteFile(a.cfg.AuditAnchorFile, []byte(strings.Join([]string{lines[0], string(edited), lines[2], lines[3]}, "\n")+"\n"), 0o640)
	if v := a.verifyAuditAnchors(); v.OK {
		t.Fatalf("an edited line: %+v", v)
	}
	// no new entries: no new line
	os.WriteFile(a.cfg.AuditAnchorFile, []byte(strings.Join(lines, "\n")+"\n"), 0o640)
	n1, _, _ := readAnchorLines(a.cfg.AuditAnchorFile)
	a.writeAuditAnchor(time.Now().Add(10 * time.Hour))
	n2, _, _ := readAnchorLines(a.cfg.AuditAnchorFile)
	if len(n2) != len(n1)+1 && len(n2) != len(n1) { // the anchor call itself may have logged nothing new
		t.Fatalf("lines %d -> %d", len(n1), len(n2))
	}
	a.writeAuditAnchor(time.Now().Add(11 * time.Hour))
	n3, _, _ := readAnchorLines(a.cfg.AuditAnchorFile)
	if len(n3) != len(n2) {
		t.Fatalf("an anchor without new entries must not add a line: %d -> %d", len(n2), len(n3))
	}
}

// An existing plain chain is continued, not rewritten: the upgrade is an entry of its own and both parts verify.
func TestAuditChainUpgradeFromAPlainChain(t *testing.T) {
	dir := t.TempDir()
	db, err := openDB(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	prev := "genesis"
	for i := 1; i <= 5; i++ {
		h := chainHash(prev, int64(1000+i), "admin", "old", "-", "old.event", fmt.Sprintf("o%d", i), "{}")
		db.w.Exec(`INSERT INTO audit(id,ts,kind,actor,ip,action,object,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?,?)`, i, 1000+i, "admin", "old", "-", "old.event", fmt.Sprintf("o%d", i), "{}", prev, h)
		prev = h
	}
	key := newKeys(make([]byte, 32)).audit
	au, _ := newAuditor(db, key)
	defer au.Close()
	if au.keyedFrom != 6 {
		t.Fatalf("keyed from the next entry: %d", au.keyedFrom)
	}
	au.LogSync(Event{Kind: "admin", Actor: "x", IP: "-", Action: "after.upgrade", Object: "o"})
	var n int
	for i := 0; i < 40 && n == 0; i++ {
		db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE action='audit.chain_keyed'`).Scan(&n)
		time.Sleep(25 * time.Millisecond)
	}
	if n != 1 {
		t.Fatalf("the upgrade must be an audit entry: %d", n)
	}
	if v, _ := au.Verify(); !v.OK || v.Rows < 7 {
		t.Fatalf("mixed chain: %+v", v)
	}
	// the old, plain part is still verified: editing it breaks the chain
	db.w.Exec(`UPDATE audit SET actor='mallory' WHERE id=2`)
	if v, _ := au.Verify(); v.OK || v.BadID != 2 {
		t.Fatalf("an edit in the plain part: %+v", v)
	}
	// restarting does not change anything
	db.w.Exec(`UPDATE audit SET actor='old' WHERE id=2`)
	au2, _ := newAuditor(db, key)
	defer au2.Close()
	if au2.keyedFrom != 6 {
		t.Fatalf("keyedFrom after a restart: %d", au2.keyedFrom)
	}
	if v, _ := au2.Verify(); !v.OK {
		t.Fatalf("after a restart: %+v", v)
	}
}

func TestAuditAnchorIsSentOffServerOnceADay(t *testing.T) {
	a, mb := anchorApp(t)
	logN(a, 5, "o")
	now := time.Now()
	if a.sendAuditAnchor(now) {
		t.Fatal("nobody receives the anchor yet: nothing may be sent (and it must not count as sent)")
	}
	a.addRecipient(t, "witness", "email", "witness1@email.local", "audit_anchor")
	a.addRecipient(t, "ops", "email", "ops1@email.local", "disk") // does not want it
	if !a.sendAuditAnchor(now) {
		t.Fatal("the anchor must be sent once somebody receives it")
	}
	if mb.count() != 1 || !strings.HasPrefix(mb.sent[0], "witness1@email.local|[AliasBox] audit anchor (box.example.test)|") {
		t.Fatalf("exactly the recipient that chose the kind gets it: %v", mb.sent)
	}
	id, hash, _ := a.newestEntry()
	body := mb.sent[0]
	if !strings.Contains(body, fmt.Sprintf("#%d", id)) || !strings.Contains(body, hash) || !strings.Contains(body, "verify-audit-anchor") {
		t.Fatalf("the message carries the entry number, the hash and how to check it: %s", body)
	}
	if strings.Contains(strings.SplitN(body, "|", 3)[2], "@email.local") {
		t.Fatal("no address in the text")
	}
	if a.sendAuditAnchor(now.Add(23*time.Hour)) || mb.count() != 1 {
		t.Fatal("not again within 24 hours")
	}
	logN(a, 2, "p")
	if !a.sendAuditAnchor(now.Add(25*time.Hour)) || mb.count() != 2 {
		t.Fatal("again after 24 hours")
	}
	// switched off by the hours setting and by the alert kind
	a.cfg.AuditAnchorSendHours = 0
	if a.sendAuditAnchor(now.Add(100 * time.Hour)) {
		t.Fatal("0 hours = never")
	}
	a.cfg.AuditAnchorSendHours = 24
	a.setAlertSetting("kind.audit_anchor", "0")
	if a.sendAuditAnchor(now.Add(100 * time.Hour)) {
		t.Fatal("the kind switched off on the Alerts page")
	}
}

func TestAuditAnchorCheckAgainstAnOffServerCopy(t *testing.T) {
	a, _ := anchorApp(t)
	a.addUser(t, "aud", "auditor", "Passw0rd-long-enough")
	logN(a, 6, "x")
	id, hash, _ := a.newestEntry()
	c := a.newHTTP(t)
	c.login("aud", "Passw0rd-long-enough")
	call := func(id int64, h string) map[string]any {
		_, out := c.do("GET", fmt.Sprintf("/api/v1/audit/anchor-check?id=%d&hash=%s", id, h), nil)
		return out
	}
	if out := call(id, strings.ToUpper(hash)); out["match"] != true || out["status"] != "match" {
		t.Fatalf("a genuine anchor: %v", out)
	}
	if out := call(id, strings.Repeat("a", 64)); out["match"] != false || out["status"] != "different" {
		t.Fatalf("a different hash: %v", out)
	}
	a.db.w.Exec(`DELETE FROM audit WHERE id>4`)
	if out := call(id, hash); out["match"] != false || out["status"] != "missing" || !strings.Contains(out["detail"].(string), "removed") {
		t.Fatalf("the newest entries are gone: %v", out)
	}
	if code, _ := c.do("GET", "/api/v1/audit/anchor-check?id=abc&hash=x", nil); code != 400 {
		t.Fatalf("bad input: %d", code)
	}
	adm := a.newHTTP(t)
	a.addUser(t, "adm", "admin", "Passw0rd-long-enough")
	adm.login("adm", "Passw0rd-long-enough")
	if code, _ := adm.do("GET", "/api/v1/audit/anchor-check?id=1&hash="+strings.Repeat("a", 64), nil); code != 403 {
		t.Fatalf("an admin has no audit:verify: %d", code)
	}
}

func TestAuditVerifyEndpointAndHealthShowKeyAndAnchors(t *testing.T) {
	a, _ := anchorApp(t)
	a.addUser(t, "aud", "auditor", "Passw0rd-long-enough")
	logN(a, 5, "v")
	a.writeAuditAnchor(time.Now())
	c := a.newHTTP(t)
	c.login("aud", "Passw0rd-long-enough")
	code, out := c.do("GET", "/api/v1/audit/verify", nil)
	if code != 200 || out["ok"] != true || out["keyed_from"].(float64) != 1 || out["anchors"].(map[string]any)["ok"] != true {
		t.Fatalf("verify: %d %v", code, out)
	}
	if m := out["message"].(string); !strings.Contains(m, "anchors match") || !strings.Contains(m, "keyed since #1") {
		t.Fatalf("message: %q", m)
	}
	a.runAuditCheck()
	if h := a.checkAuditAnchor(); h.Status != "ok" || !strings.Contains(h.Detail, "keyed since entry #1") {
		t.Fatalf("health: %+v", h)
	}
	// tampering turns the health component critical and the verify answer false
	rewriteFrom(t, a, 3, func(id int64, prev string, ts int64, kind, actor, ip, action, object, detail string) string {
		return chainMAC(a.keys.audit, prev, ts, kind, actor, ip, action, object, detail)
	})
	a.runAuditCheck()
	if h := a.checkAuditAnchor(); h.Status != "crit" || !strings.Contains(h.Detail, "anchors") {
		t.Fatalf("health after a forgery: %+v", h)
	}
	if _, out := c.do("GET", "/api/v1/audit/verify", nil); out["ok"] != false {
		t.Fatalf("verify after a forgery: %v", out)
	}
	// the alert watcher maps it to the audit-integrity kind
	if alertKindOf("audit_anchor") != "audit_integrity" {
		t.Fatal("component mapping")
	}
}

// Entries archived or not, ids only grow: a new entry never reuses an archived id.
func TestAuditIdsKeepGrowingAfterEverythingWasArchived(t *testing.T) {
	a := retentionApp(t)
	seedAudit(t, a, 10, 500)
	if n, _ := a.archiveAudit(contextBG(), time.Now()); n != 10 {
		t.Fatalf("archive: %d", n)
	}
	time.Sleep(150 * time.Millisecond)
	a.db.w.Exec(`DELETE FROM audit`)
	na, _ := newAuditor(a.db, a.keys.audit)
	defer na.Close()
	na.LogSync(Event{Kind: "admin", Actor: "x", IP: "-", Action: "n", Object: "o"})
	var id int64
	a.db.r.QueryRow(`SELECT MIN(id) FROM audit`).Scan(&id)
	if aid, _ := a.db.anchor(); id <= aid {
		t.Fatalf("a new entry (%d) must come after the archive anchor (%d)", id, aid)
	}
	if v, _ := na.Verify(); !v.OK {
		t.Fatalf("%+v", v)
	}
}

func TestAnchorConfigRules(t *testing.T) {
	t.Setenv("ALIASBOX_DATA", t.TempDir())
	t.Setenv("ALIASBOX_LOG_DIR", t.TempDir())
	c, err := loadConfig()
	if err != nil || c.AuditAnchorSendHours != 24 || !strings.HasSuffix(c.AuditAnchorFile, "audit-anchors.jsonl") {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	t.Setenv("ALIASBOX_AUDIT_ANCHOR_SEND_HOURS", "-1")
	if _, err := loadConfig(); err == nil {
		t.Fatal("negative hours must be refused")
	}
	t.Setenv("ALIASBOX_AUDIT_ANCHOR_SEND_HOURS", "0")
	if c, err := loadConfig(); err != nil || c.AuditAnchorSendHours != 0 {
		t.Fatalf("0 = never send: %v", err)
	}
}

func TestSuperadminCanSendTheAnchorNowAndOthersCannot(t *testing.T) {
	a, mb := anchorApp(t)
	a.addUser(t, "boss", "superadmin", "Passw0rd-long-enough")
	a.addUser(t, "adm", "admin", "Passw0rd-long-enough")
	su, ad := a.newHTTP(t), a.newHTTP(t)
	su.login("boss", "Passw0rd-long-enough")
	ad.login("adm", "Passw0rd-long-enough")
	if code, _ := ad.do("POST", "/api/v1/audit/anchor/send", nil); code != 403 {
		t.Fatalf("an admin must not: %d", code)
	}
	if code, out := su.do("POST", "/api/v1/audit/anchor/send", nil); code != 409 || !strings.Contains(out["error"].(string), "nobody receives") {
		t.Fatalf("without a recipient: %d %v", code, out)
	}
	a.addRecipient(t, "witness", "email", "witness1@email.local", "audit_anchor")
	for i := 0; i < 2; i++ { // forced: twice in a row both go out, whatever the schedule says
		if code, out := su.do("POST", "/api/v1/audit/anchor/send", nil); code != 200 || out["sent"] != true || out["recipients"].(float64) != 1 {
			t.Fatalf("send now: %d %v", code, out)
		}
	}
	if mb.count() != 2 {
		t.Fatalf("two messages: %d", mb.count())
	}
}
