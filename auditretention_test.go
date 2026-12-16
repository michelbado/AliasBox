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
)

// seedAudit appends n chain rows whose timestamps are ageDays old (the chain is continued exactly as the auditor does it).
func seedAudit(t *testing.T, a *App, n int, ageDays int) {
	t.Helper()
	tx, err := a.db.w.Begin()
	if err != nil {
		t.Fatal(err)
	}
	prev := a.audit.last
	base := time.Now().AddDate(0, 0, -ageDays).UnixMilli()
	for i := 0; i < n; i++ {
		ts := base + int64(i)
		detail := fmt.Sprintf(`{"n":%d}`, i)
		a.audit.lastID++
		h := a.audit.hash(a.audit.lastID, prev, ts, "admin", "tester", "203.0.113.9", "test.event", fmt.Sprintf("obj%d", i), detail)
		if _, err := tx.Exec(`INSERT INTO audit(id,ts,kind,actor,ip,action,object,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?,?)`, a.audit.lastID, ts, "admin", "tester", "203.0.113.9", "test.event", fmt.Sprintf("obj%d", i), detail, prev, h); err != nil {
			t.Fatal(err)
		}
		prev = h
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	a.audit.last = prev
}

func retentionApp(t *testing.T) *App {
	t.Helper()
	a := newTestApp(t)
	a.cfg.AuditRetainDays = 365
	a.cfg.AuditArchiveDir = filepath.Join(t.TempDir(), "archive")
	return a
}

func auditRows(a *App) int {
	var n int
	a.db.r.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&n)
	return n
}

func TestAuditRetentionArchivesAndKeepsTheChainVerifiable(t *testing.T) {
	a := retentionApp(t)
	seedAudit(t, a, 120, 400)
	seedAudit(t, a, 30, 1)
	n, err := a.archiveAudit(context.Background(), time.Now())
	if err != nil || n != 120 {
		t.Fatalf("archive: %d %v", n, err)
	}
	if left := auditRows(a); left < 30 || left > 31 { // the 30 recent rows (+ the audit.archive event once it is written)
		t.Fatalf("rows left in the database: %d", left)
	}
	if v, _ := a.audit.Verify(); !v.OK || v.Rows < 30 {
		t.Fatalf("the chain in the database must verify from the anchor: %+v", v)
	}
	if av := a.verifyAuditArchives(); !av.OK || av.Rows != 120 || av.Files != 1 {
		t.Fatalf("archives: %+v", av)
	}
	// new events continue the chain
	a.audit.LogSync(Event{Kind: "admin", Actor: "x", IP: "-", Action: "after.archive", Object: "o"})
	if v, _ := a.audit.Verify(); !v.OK {
		t.Fatalf("after a new event: %+v", v)
	}
	// nothing more to do on a second run
	if n, _ := a.archiveAudit(context.Background(), time.Now()); n != 0 {
		t.Fatalf("second run archived %d", n)
	}

	// tampering with the rows that stayed in the database
	a.db.w.Exec(`UPDATE audit SET actor='mallory' WHERE id=(SELECT MIN(id) FROM audit)`)
	if v, _ := a.audit.Verify(); v.OK {
		t.Fatal("an edited row must break the chain")
	}
	a.db.w.Exec(`UPDATE audit SET actor='tester' WHERE id=(SELECT MIN(id) FROM audit)`)
	if v, _ := a.audit.Verify(); !v.OK {
		t.Fatalf("restored: %+v", v)
	}
	// ... with the archive file
	files, _ := os.ReadDir(a.cfg.AuditArchiveDir)
	var arch string
	for _, f := range files {
		if archiveNameRe.MatchString(f.Name()) {
			arch = filepath.Join(a.cfg.AuditArchiveDir, f.Name())
		}
	}
	if arch == "" {
		t.Fatal("no archive file")
	}
	orig, _ := os.ReadFile(arch)
	rewrite := func(edit func(r *archivedRow)) {
		fh, _ := os.Open(arch)
		zr, _ := gzip.NewReader(fh)
		dec := json.NewDecoder(zr)
		var rows []archivedRow
		for dec.More() {
			var r archivedRow
			dec.Decode(&r)
			rows = append(rows, r)
		}
		fh.Close()
		edit(&rows[7])
		if err := writeArchive(arch, rows); err != nil {
			t.Fatal(err)
		}
	}
	rewrite(func(r *archivedRow) { r.Actor = "mallory" })
	if av := a.verifyAuditArchives(); av.OK || !strings.Contains(av.Message, "does not continue") {
		t.Fatalf("an edited archived row must be found: %+v", av)
	}
	os.WriteFile(arch, orig, 0o640)
	if av := a.verifyAuditArchives(); !av.OK {
		t.Fatalf("restored archive: %+v", av)
	}
	os.Remove(arch)
	if av := a.verifyAuditArchives(); av.OK {
		t.Fatal("a missing archive file must be found")
	}
	os.WriteFile(arch, orig, 0o640)
	// a forged anchor
	a.db.w.Exec(`UPDATE meta SET v='deadbeef' WHERE k=?`, metaAnchorHash)
	if v, _ := a.audit.Verify(); v.OK {
		t.Fatal("a forged anchor must break the chain in the database")
	}
	if av := a.verifyAuditArchives(); av.OK {
		t.Fatal("a forged anchor must not match the archives")
	}
}

func TestAuditRetentionOffAndLegalHold(t *testing.T) {
	a := retentionApp(t)
	seedAudit(t, a, 50, 500)
	a.cfg.AuditRetainDays = 0
	if n, _ := a.archiveAudit(context.Background(), time.Now()); n != 0 || auditRows(a) != 50 {
		t.Fatal("retention 0 keeps everything")
	}
	a.cfg.AuditRetainDays = 365
	a.cfg.AuditLegalHold = true
	if n, _ := a.archiveAudit(context.Background(), time.Now()); n != 0 || auditRows(a) != 50 {
		t.Fatal("an environment legal hold stops all archiving")
	}
	a.cfg.AuditLegalHold = false
	// a hold set from the page
	raw, _ := json.Marshal(holdInfo{On: true, Reason: "court order 17", By: "boss"})
	a.db.w.Exec(`INSERT INTO meta(k,v) VALUES(?,?)`, metaHold, string(raw))
	if h := a.legalHold(); !h.On || h.Source != "page" || h.Reason != "court order 17" {
		t.Fatalf("hold: %+v", h)
	}
	if n, _ := a.archiveAudit(context.Background(), time.Now()); n != 0 || auditRows(a) != 50 {
		t.Fatal("a page legal hold stops all archiving")
	}
	a.db.w.Exec(`UPDATE meta SET v='' WHERE k=?`, metaHold)
	if n, _ := a.archiveAudit(context.Background(), time.Now()); n != 50 {
		t.Fatalf("after the hold is lifted: %d", n)
	}
}

// A run that died after writing the archive file but before deleting the rows must be repeatable without duplicates.
func TestAuditRetentionSurvivesAnInterruptedRun(t *testing.T) {
	a := retentionApp(t)
	seedAudit(t, a, 40, 500)
	rows, _ := a.db.r.Query(`SELECT id,ts,kind,actor,ip,action,object,detail,prev_hash,hash FROM audit ORDER BY id`)
	var batch []archivedRow
	for rows.Next() {
		var r archivedRow
		rows.Scan(&r.ID, &r.TS, &r.Kind, &r.Actor, &r.IP, &r.Action, &r.Object, &r.Detail, &r.Prev, &r.Hash)
		batch = append(batch, r)
	}
	rows.Close()
	os.MkdirAll(a.cfg.AuditArchiveDir, 0o750)
	writeArchive(filepath.Join(a.cfg.AuditArchiveDir, fmt.Sprintf("audit-%012d-%012d.jsonl.gz", batch[0].ID, batch[len(batch)-1].ID)), batch)
	if n, err := a.archiveAudit(context.Background(), time.Now()); err != nil || n != 40 {
		t.Fatalf("repeat: %d %v", n, err)
	}
	if av := a.verifyAuditArchives(); !av.OK || av.Rows != 40 || av.Files != 1 {
		t.Fatalf("no duplicates after an interrupted run: %+v", av)
	}
}

func TestAuditRetentionRefusesToArchiveABrokenChain(t *testing.T) {
	a := retentionApp(t)
	seedAudit(t, a, 30, 500)
	a.db.w.Exec(`UPDATE audit SET object='tampered' WHERE id=(SELECT id FROM audit ORDER BY id LIMIT 1 OFFSET 10)`)
	if n, err := a.archiveAudit(context.Background(), time.Now()); err == nil || n != 0 || auditRows(a) != 30 {
		t.Fatalf("a broken chain must stop archiving and delete nothing: %d %v rows=%d", n, err, auditRows(a))
	}
	if ents, _ := os.ReadDir(a.cfg.AuditArchiveDir); len(ents) != 0 {
		t.Fatalf("no archive file may be left: %v", ents)
	}
}

// When every row was archived the auditor must continue from the anchor, not from "genesis" (after a restart).
func TestAuditorContinuesFromTheAnchorWhenNoRowsAreLeft(t *testing.T) {
	a := retentionApp(t)
	seedAudit(t, a, 20, 500)
	if n, _ := a.archiveAudit(context.Background(), time.Now()); n != 20 {
		t.Fatalf("archive: %d", n)
	}
	time.Sleep(200 * time.Millisecond) // the audit.archive event
	a.db.w.Exec(`DELETE FROM audit`)
	_, anchor := a.db.anchor()
	na, _ := newAuditor(a.db, a.keys.audit)
	defer na.Close()
	if na.last != anchor {
		t.Fatalf("after a restart with an empty table the chain must continue from the anchor: %q vs %q", na.last, anchor)
	}
	na.LogSync(Event{Kind: "admin", Actor: "x", IP: "-", Action: "again", Object: "o"})
	if v, _ := na.Verify(); !v.OK {
		t.Fatalf("verify: %+v", v)
	}
}

func TestAuditRetentionConfigRules(t *testing.T) {
	t.Setenv("ALIASBOX_DATA", t.TempDir())
	t.Setenv("ALIASBOX_LOG_DIR", t.TempDir())
	for v, ok := range map[string]bool{"0": true, "97": true, "365": true, "30": false, "96": false, "-5": false} {
		t.Setenv("ALIASBOX_AUDIT_RETAIN_DAYS", v) // ALIASBOX_RETAIN_DAYS stays at 90: the seals of the mail logs need 97 days at least
		if _, err := loadConfig(); (err == nil) != ok {
			t.Errorf("AUDIT_RETAIN_DAYS=%s: err=%v, want ok=%v", v, err, ok)
		}
	}
}

func TestAuditStatusAndLegalHoldAPI(t *testing.T) {
	a := retentionApp(t)
	seedAudit(t, a, 10, 500) // old rows first: the chain is in time order, so rows written later (logins, the hold) are newer
	a.addUser(t, "boss", "superadmin", pw1)
	a.addUser(t, "adm", "admin", pw1)
	a.addUser(t, "aud", "auditor", pw1)
	su, ad, au := a.newHTTP(t), a.newHTTP(t), a.newHTTP(t)
	su.login("boss", pw1)
	ad.login("adm", pw1)
	au.login("aud", pw1)
	if code, out := au.do("GET", "/api/v1/audit/status", nil); code != 200 || out["retain_days"].(float64) != 365 {
		t.Fatalf("status: %d %v", code, out)
	}
	if code, _ := au.do("PUT", "/api/v1/audit/hold", map[string]any{"on": true, "reason": "audit in progress"}); code != 403 {
		t.Fatalf("an auditor must not set a hold: %d", code)
	}
	if code, _ := ad.do("PUT", "/api/v1/audit/hold", map[string]any{"on": true, "reason": "audit in progress"}); code != 403 {
		t.Fatalf("an admin must not set a hold: %d", code)
	}
	if code, _ := su.do("PUT", "/api/v1/audit/hold", map[string]any{"on": true, "reason": "x"}); code != 400 {
		t.Fatalf("a hold needs a real reason: %d", code)
	}
	if code, out := su.do("PUT", "/api/v1/audit/hold", map[string]any{"on": true, "reason": "regulator request 42"}); code != 200 {
		t.Fatalf("set hold: %d %v", code, out)
	}
	_, st := au.do("GET", "/api/v1/audit/status", nil)
	if h, _ := st["legal_hold"].(map[string]any); h["on"] != true || h["reason"] != "regulator request 42" || h["by"] != "boss" {
		t.Fatalf("status after the hold: %v", st)
	}
	if n, _ := a.archiveAudit(context.Background(), time.Now()); n != 0 {
		t.Fatal("the hold must stop archiving")
	}
	if code, _ := su.do("PUT", "/api/v1/audit/hold", map[string]any{"on": false}); code != 200 {
		t.Fatalf("lift: %d", code)
	}
	if n, _ := a.archiveAudit(context.Background(), time.Now()); n != 10 {
		t.Fatalf("after the hold: %d", n)
	}
	a.cfg.AuditLegalHold = true
	if code, _ := su.do("PUT", "/api/v1/audit/hold", map[string]any{"on": false}); code != 409 {
		t.Fatalf("the environment hold cannot be lifted from the page: %d", code)
	}
	a.cfg.AuditLegalHold = false
	// the verify endpoint reports the archive too
	code, out := au.do("GET", "/api/v1/audit/verify", nil)
	if code != 200 || out["ok"] != true || out["archived_rows"].(float64) != 10 {
		t.Fatalf("verify with archives: %d %v", code, out)
	}
	if m, _ := out["message"].(string); !strings.Contains(m, "10 archived rows verified") {
		t.Fatalf("message: %q", m)
	}
	// the hold and its lifting are audited
	var n int
	for i := 0; i < 40 && n < 2; i++ {
		a.db.r.QueryRow(`SELECT COUNT(*) FROM audit WHERE action='audit.legal_hold'`).Scan(&n)
		time.Sleep(25 * time.Millisecond)
	}
	if n < 2 {
		t.Fatalf("legal hold changes must be audited: %d", n)
	}
}

func TestAuditArchiveHealth(t *testing.T) {
	a := retentionApp(t)
	if c := a.checkAuditArchive(); c.Status != "ok" {
		t.Fatalf("%+v", c)
	}
	a.auditArchive.lastErr = "disk full"
	if c := a.checkAuditArchive(); c.Status != "warn" || !strings.Contains(c.Detail, "nothing was deleted") {
		t.Fatalf("%+v", c)
	}
}
