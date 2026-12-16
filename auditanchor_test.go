package main

import (
	"compress/gzip"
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

func restart(t *testing.T, a *App) *Auditor {
	t.Helper()
	na, err := newAuditor(a.db, a.keys.audit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(na.Close)
	return na
}

func plainRewrite(t *testing.T, a *App) {
	t.Helper()
	rewriteFrom(t, a, 1, func(id int64, prev string, ts int64, kind, actor, ip, action, object, detail string) string {
		return chainHash(prev, ts, kind, actor, ip, action, object, detail)
	})
}

// B-040 review: the boundary of the keyed part must not be movable or removable by someone with only the database.
func TestKeyedBoundaryCannotBeMovedOrRemoved(t *testing.T) {
	// a) moved while the server runs: the running process still knows the real value
	a, _ := anchorApp(t)
	logN(a, 6, "m")
	a.db.w.Exec(`UPDATE meta SET v='100' WHERE k=?`, metaKeyedFrom)
	if v, _ := a.audit.Verify(); v.OK || !strings.Contains(v.Message, "boundary") {
		t.Fatalf("a boundary moved while running: %+v", v)
	}
	// b) moved, then the server restarts: the stored MAC does not fit the new value
	na := restart(t, a)
	if v, _ := na.Verify(); v.OK || !strings.Contains(v.Message, "moved") {
		t.Fatalf("a moved boundary after a restart: %+v", v)
	}
	// c) removed (value and MAC) while the rows are still keyed: it is recovered from the chain and reported
	c, _ := anchorApp(t)
	logN(c, 6, "r")
	c.db.w.Exec(`DELETE FROM meta WHERE k IN (?,?)`, metaKeyedFrom, metaKeyedFromMAC)
	nc := restart(t, c)
	if nc.keyedFrom != 1 {
		t.Fatalf("the boundary must be recovered from the chain itself: %d", nc.keyedFrom)
	}
	if v, _ := nc.Verify(); v.OK || !strings.Contains(v.Message, "removed") {
		t.Fatalf("a removed boundary must be reported: %+v", v)
	}
	// d) the full downgrade (boundary deleted AND every row recomputed as plain): the chain alone cannot tell, the anchors can
	d, _ := anchorApp(t)
	logN(d, 6, "d")
	d.writeAuditAnchor(time.Now())
	plainRewrite(t, d)
	d.db.w.Exec(`DELETE FROM meta WHERE k IN (?,?)`, metaKeyedFrom, metaKeyedFromMAC)
	nd := restart(t, d)
	if v, _ := nd.Verify(); !v.OK {
		t.Logf("(the chain by itself: %+v)", v)
	}
	d.audit = nd
	if av := d.verifyAuditAnchors(); av.OK || !strings.Contains(strings.Join(av.Problems, " "), "boundary") {
		t.Fatalf("the anchors must expose the downgrade: %+v", av)
	}
	// e) an upgrade from the version before the boundary was authenticated: value but no MAC; adopted only if the chain agrees
	e, _ := anchorApp(t)
	logN(e, 6, "e")
	e.db.w.Exec(`DELETE FROM meta WHERE k IN (?,?,?,?,?)`, metaKeyedFromMAC, metaAnchorN, metaAnchorLine, metaAnchorMAC, metaWitnessInit) // what an earlier version left behind
	ne := restart(t, e)
	if v, _ := ne.Verify(); v.OK || !strings.Contains(v.Message, "adopt-audit-boundary") {
		t.Fatalf("an untagged boundary is flagged, not adopted by itself: %+v", v)
	}
	if kf, err := ne.AdoptLegacyBoundary(); err != nil || kf != 1 {
		t.Fatalf("the explicit adoption of a boundary the chain proves: %d %v", kf, err)
	}
	if e.db.metaGet(metaKeyedFromMAC) == "" {
		t.Fatal("adopting must store the MAC")
	}
	if v, _ := restart(t, e).Verify(); !v.OK {
		t.Fatalf("after the adoption and a restart: %+v", v)
	}
	if _, err := ne.AdoptLegacyBoundary(); err == nil {
		t.Fatal("adopting twice must say it is already authenticated")
	}
	f, _ := anchorApp(t)
	logN(f, 6, "f")
	f.db.w.Exec(`DELETE FROM meta WHERE k IN (?,?,?,?,?)`, metaKeyedFromMAC, metaAnchorN, metaAnchorLine, metaAnchorMAC, metaWitnessInit)
	f.db.w.Exec(`UPDATE meta SET v='4' WHERE k=?`, metaKeyedFrom) // inconsistent: entry 4 is keyed but entry 3 is too
	nf := restart(t, f)
	if v, _ := nf.Verify(); v.OK {
		t.Fatalf("an inconsistent boundary without a MAC must not be adopted: %+v", v)
	}
	if _, err := nf.AdoptLegacyBoundary(); err == nil {
		t.Fatal("the explicit command must refuse a boundary the chain does not prove")
	}
}

func TestAnchorWitnessCatchesAMissingEmptiedCutOrReplacedAnchorFile(t *testing.T) {
	mk := func() *App {
		a, _ := anchorApp(t)
		for i := 0; i < 3; i++ {
			logN(a, 2, "w")
			a.writeAuditAnchor(time.Now().Add(time.Duration(i) * time.Hour))
		}
		if v := a.verifyAuditAnchors(); !v.OK || v.Checked != 3 {
			t.Fatalf("setup: %+v", v)
		}
		return a
	}
	has := func(a *App, want string) {
		t.Helper()
		v := a.verifyAuditAnchors()
		all := strings.Join(v.Problems, " ")
		// the keyed chain itself (it records every anchor) may notice first, with its own wording
		if v.OK || (!strings.Contains(all, want) && !strings.Contains(all, "audit log records that at least")) {
			t.Fatalf("want a problem containing %q, got %+v", want, v)
		}
	}
	a := mk()
	os.Remove(a.cfg.AuditAnchorFile)
	has(a, "must hold at least 3")
	b := mk()
	os.WriteFile(b.cfg.AuditAnchorFile, nil, 0o640)
	has(b, "must hold at least 3")
	c := mk()
	raw, _ := os.ReadFile(c.cfg.AuditAnchorFile)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	os.WriteFile(c.cfg.AuditAnchorFile, []byte(strings.Join(lines[:2], "\n")+"\n"), 0o640)
	has(c, "must hold at least 3")
	// replaced by a file with three different lines
	d := mk()
	var forged []string
	for i := int64(1); i <= 3; i++ {
		l := anchorLine{N: i, T: 1, ID: 1, Hash: strings.Repeat("0", 64), KeyedFrom: 1}
		if i > 1 {
			l.Prev = "x"
		}
		b, _ := json.Marshal(l)
		forged = append(forged, string(b))
	}
	os.WriteFile(d.cfg.AuditAnchorFile, []byte(strings.Join(forged, "\n")+"\n"), 0o640)
	has(d, "replaced or edited")
	// the witness itself is protected by the key
	e := mk()
	e.db.w.Exec(`UPDATE meta SET v='1' WHERE k=?`, metaAnchorN)
	has(e, "record of how many anchors")
	// numbers out of place (two lines swapped)
	f := mk()
	rawf, _ := os.ReadFile(f.cfg.AuditAnchorFile)
	lf := strings.Split(strings.TrimSpace(string(rawf)), "\n")
	os.WriteFile(f.cfg.AuditAnchorFile, []byte(strings.Join([]string{lf[1], lf[0], lf[2]}, "\n")+"\n"), 0o640)
	has(f, "out of place")
	// nothing ever anchored and no file: fine
	g, _ := anchorApp(t)
	if v := g.verifyAuditAnchors(); !v.OK || !strings.Contains(v.Message, "no anchors recorded yet") {
		t.Fatalf("no anchors yet is not a failure: %+v", v)
	}
	// an anchor copy with the wrong boundary number is reported
	h := mk()
	h.addUser(t, "aud", "auditor", "Passw0rd-long-enough")
	id, hash, _ := h.newestEntry()
	c2 := h.newHTTP(t)
	c2.login("aud", "Passw0rd-long-enough")
	_, out := c2.do("GET", fmt.Sprintf("/api/v1/audit/anchor-check?id=%d&hash=%s&keyed_from=9", id, hash), nil)
	if out["match"] != false || !strings.Contains(out["detail"].(string), "boundary") {
		t.Fatalf("a wrong keyed_from: %v", out)
	}
	_, out = c2.do("GET", fmt.Sprintf("/api/v1/audit/anchor-check?id=%d&hash=%s&keyed_from=1", id, hash), nil)
	if out["match"] != true {
		t.Fatalf("the right keyed_from: %v", out)
	}
}

// The entry number of an archived row comes from the file name and a strict sequence, not from the row.
func TestArchiveRowsCannotChooseTheirOwnHashAlgorithmOrSequence(t *testing.T) {
	a := retentionApp(t)
	seedAudit(t, a, 30, 500)
	if n, err := a.archiveAudit(contextBG(), time.Now()); err != nil || n != 30 {
		t.Fatalf("archive: %d %v", n, err)
	}
	files, _ := os.ReadDir(a.cfg.AuditArchiveDir)
	var arch string
	for _, f := range files {
		if archiveNameRe.MatchString(f.Name()) {
			arch = filepath.Join(a.cfg.AuditArchiveDir, f.Name())
		}
	}
	read := func() []archivedRow {
		fh, _ := os.Open(arch)
		defer fh.Close()
		zr, _ := gzip.NewReader(fh)
		dec := json.NewDecoder(zr)
		var rows []archivedRow
		for dec.More() {
			var r archivedRow
			dec.Decode(&r)
			rows = append(rows, r)
		}
		return rows
	}
	orig := read()
	// a row that claims a different number (so that the verifier would pick the other algorithm)
	forged := append([]archivedRow{}, orig...)
	forged[5].ID = 0
	forged[5].Hash = chainHash(forged[5].Prev, forged[5].TS, forged[5].Kind, forged[5].Actor, forged[5].IP, forged[5].Action, forged[5].Object, forged[5].Detail)
	writeArchive(arch, forged)
	if av := a.verifyAuditArchives(); av.OK || !strings.Contains(av.Message, "out of sequence") {
		t.Fatalf("a row with the wrong number: %+v", av)
	}
	// a file that ends early (rows removed from its end)
	writeArchive(arch, orig[:20])
	if av := a.verifyAuditArchives(); av.OK {
		t.Fatalf("a shortened archive file: %+v", av)
	}
	writeArchive(arch, orig)
	if av := a.verifyAuditArchives(); !av.OK {
		t.Fatalf("restored: %+v", av)
	}
	// ids that are not consecutive stop the archiving (nothing deleted)
	b := retentionApp(t)
	seedAudit(t, b, 20, 500)
	b.db.w.Exec(`DELETE FROM audit WHERE id=10`)
	if n, err := b.archiveAudit(contextBG(), time.Now()); err == nil || n != 0 {
		t.Fatalf("a gap in the entry numbers must stop archiving: %d %v", n, err)
	}
	if auditRows(b) != 19 {
		t.Fatal("nothing may be deleted")
	}
}

// B-040 review: an unauthenticated boundary is adopted only when the chain proves it.
func TestBoundaryAdoptionIsStrict(t *testing.T) {
	legacy := func(a *App) { // the state an earlier version left: a boundary value, no MAC, no anchor record
		a.db.w.Exec(`DELETE FROM meta WHERE k IN (?,?,?,?)`, metaKeyedFromMAC, metaAnchorN, metaAnchorLine, metaAnchorMAC)
		a.db.w.Exec(`DELETE FROM meta WHERE k=?`, metaWitnessInit)
	}
	refused := func(name string, setup func(a *App)) {
		a, _ := anchorApp(t)
		logN(a, 6, "s")
		legacy(a)
		setup(a)
		na := restart(t, a)
		if v, _ := na.Verify(); v.OK {
			t.Errorf("%s: must not be adopted: %+v", name, v)
		}
		if _, err := na.AdoptLegacyBoundary(); err == nil {
			t.Errorf("%s: the explicit command must refuse it as well", name)
		}
	}
	refused("a boundary far beyond the last entry", func(a *App) { a.db.w.Exec(`UPDATE meta SET v='500' WHERE k=?`, metaKeyedFrom) })
	refused("a boundary right after the last entry while the last entries are keyed", func(a *App) { a.db.w.Exec(`UPDATE meta SET v='7' WHERE k=?`, metaKeyedFrom) })
	refused("a boundary of zero", func(a *App) { a.db.w.Exec(`UPDATE meta SET v='0' WHERE k=?`, metaKeyedFrom) })
	// the earlier entries are keyed-looking: the entry before the boundary must be plain
	refused("a boundary whose previous entry is not plain", func(a *App) { a.db.w.Exec(`UPDATE meta SET v='3' WHERE k=?`, metaKeyedFrom) })
	// once the anchor record exists, no boundary without its MAC is adopted (a version that wrote the record wrote the MAC too)
	a, _ := anchorApp(t)
	logN(a, 6, "z")
	a.writeAuditAnchor(time.Now())
	a.db.w.Exec(`DELETE FROM meta WHERE k=?`, metaKeyedFromMAC)
	if v, _ := restart(t, a).Verify(); v.OK {
		t.Fatalf("a missing boundary MAC next to an anchor record must not be adopted: %+v", v)
	}
}

// B-040 review: the record of how many anchors exist cannot be removed or rolled back without being noticed.
func TestAnchorRecordRemovalAndRollbackAreDetected(t *testing.T) {
	has := func(a *App, want string) {
		t.Helper()
		v := a.verifyAuditAnchors()
		all := strings.Join(v.Problems, " ")
		// the keyed chain itself (it records every anchor) may notice first, with its own wording
		if v.OK || (!strings.Contains(all, want) && !strings.Contains(all, "audit log records that at least")) {
			t.Fatalf("want a problem containing %q, got %+v", want, v)
		}
	}
	mk := func() *App {
		a, _ := anchorApp(t)
		for i := 0; i < 3; i++ {
			logN(a, 2, "q")
			a.writeAuditAnchor(time.Now().Add(time.Duration(i) * time.Hour))
		}
		return a
	}
	// a fresh database: initialised, nothing anchored, fine
	f, _ := anchorApp(t)
	if v := f.verifyAuditAnchors(); !v.OK {
		t.Fatalf("a fresh database: %+v", v)
	}
	// the record deleted, marker still there
	a := mk()
	a.db.w.Exec(`DELETE FROM meta WHERE k IN (?,?,?)`, metaAnchorN, metaAnchorLine, metaAnchorMAC)
	has(a, "was removed from the database")
	// the record deleted and the anchor file deleted with it
	os.Remove(a.cfg.AuditAnchorFile)
	has(a, "was removed from the database")
	// the record AND the marker deleted while the server keeps running: the process still remembers
	b := mk()
	b.db.w.Exec(`DELETE FROM meta WHERE k IN (?,?,?,?)`, metaAnchorN, metaAnchorLine, metaAnchorMAC, metaWitnessInit)
	os.Remove(b.cfg.AuditAnchorFile)
	has(b, "was removed from the database")
	// a rollback: an older (valid) record is put back together with the matching shorter anchor file
	c, _ := anchorApp(t)
	logN(c, 2, "r1")
	c.writeAuditAnchor(time.Now())
	old := map[string]string{metaAnchorN: c.db.metaGet(metaAnchorN), metaAnchorLine: c.db.metaGet(metaAnchorLine), metaAnchorMAC: c.db.metaGet(metaAnchorMAC)}
	oldFile, _ := os.ReadFile(c.cfg.AuditAnchorFile)
	logN(c, 2, "r2")
	c.writeAuditAnchor(time.Now().Add(time.Hour))
	for k, v := range old {
		c.db.w.Exec(`UPDATE meta SET v=? WHERE k=?`, v, k)
	}
	os.WriteFile(c.cfg.AuditAnchorFile, oldFile, 0o640)
	has(c, "rolled back or replaced")
}

// B-040 review: anchors are logged in the keyed chain, so a record that is reset or replayed (also across a restart) is contradicted.
func TestAnchorsLoggedInTheChainContradictAResetOrReplayedRecord(t *testing.T) {
	a, _ := anchorApp(t)
	logN(a, 2, "c1")
	a.writeAuditAnchor(time.Now())
	oldMeta := map[string]string{metaAnchorN: a.db.metaGet(metaAnchorN), metaAnchorLine: a.db.metaGet(metaAnchorLine), metaAnchorMAC: a.db.metaGet(metaAnchorMAC)}
	oldFile, _ := os.ReadFile(a.cfg.AuditAnchorFile)
	for i := 2; i <= 3; i++ {
		logN(a, 2, fmt.Sprintf("c%d", i))
		a.writeAuditAnchor(time.Now().Add(time.Duration(i) * time.Hour))
	}
	var n int
	a.db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE action='audit.anchor'`).Scan(&n)
	if n != 3 {
		t.Fatalf("every anchor must be an entry of the chain: %d", n)
	}
	if v := a.verifyAuditAnchors(); !v.OK {
		t.Fatalf("an intact log: %+v", v)
	}
	// a normal restart changes nothing
	a.anchorMem = anchorMem{}
	restart(t, a)
	if v := a.verifyAuditAnchors(); !v.OK {
		t.Fatalf("after a restart: %+v", v)
	}
	// the old (valid) record put back with the matching short file, and the process restarted so that it remembers nothing
	for k, v := range oldMeta {
		a.db.w.Exec(`UPDATE meta SET v=? WHERE k=?`, v, k)
	}
	os.WriteFile(a.cfg.AuditAnchorFile, oldFile, 0o640)
	a.anchorMem = anchorMem{}
	v := a.verifyAuditAnchors()
	if v.OK || !strings.Contains(strings.Join(v.Problems, " "), "records that at least 3 anchors") {
		t.Fatalf("a replayed record must be contradicted by the chain: %+v", v)
	}
	// the record and its marker deleted, the file kept, the server restarted (which re-initialises the record at 0)
	b, _ := anchorApp(t)
	for i := 0; i < 3; i++ {
		logN(b, 2, "d")
		b.writeAuditAnchor(time.Now().Add(time.Duration(i) * time.Hour))
	}
	b.db.w.Exec(`DELETE FROM meta WHERE k IN (?,?,?,?)`, metaAnchorN, metaAnchorLine, metaAnchorMAC, metaWitnessInit)
	restart(t, b)
	b.anchorMem = anchorMem{}
	if v := b.verifyAuditAnchors(); v.OK || !strings.Contains(strings.Join(v.Problems, " "), "records that at least 3 anchors") {
		t.Fatalf("a re-initialised record must be contradicted by the chain: %+v", v)
	}
	// an anchor entry alone is not new activity: no endless anchoring
	c, _ := anchorApp(t)
	logN(c, 2, "e")
	c.writeAuditAnchor(time.Now())
	lines1, _, _ := readAnchorLines(c.cfg.AuditAnchorFile)
	for i := 1; i <= 3; i++ {
		c.writeAuditAnchor(time.Now().Add(time.Duration(i) * time.Hour))
	}
	lines2, _, _ := readAnchorLines(c.cfg.AuditAnchorFile)
	if len(lines2) != len(lines1) {
		t.Fatalf("anchors must not chase their own entries: %d -> %d lines", len(lines1), len(lines2))
	}
}
