package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func logLines(prefix string, n int) []byte {
	var b bytes.Buffer
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%s line %04d with some padding text to make it longer\n", prefix, i)
	}
	return b.Bytes()
}

type sealEnv struct {
	t         *testing.T
	a         *App
	closed    string // yesterday's activity log
	open      string // today's activity log
	mail      string // live Postfix log
	yesterday string
}

func newSealEnv(t *testing.T) *sealEnv {
	t.Helper()
	a := newTestApp(t)
	e := &sealEnv{t: t, a: a}
	e.yesterday = time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02")
	e.closed = filepath.Join(a.cfg.LogDir, "activity-"+e.yesterday+".jsonl")
	e.open = filepath.Join(a.cfg.LogDir, "activity-"+time.Now().UTC().Format("2006-01-02")+".jsonl")
	e.mail = a.cfg.MailLog
	for p, pre := range map[string]string{e.closed: "old", e.open: "today", e.mail: "postfix"} {
		if err := os.WriteFile(p, logLines(pre, 10), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *sealEnv) verify(days int) *logVerifyReport {
	e.t.Helper()
	rep, err := e.a.verifyLogs(contextBG(), days)
	if err != nil {
		e.t.Fatal(err)
	}
	return rep
}

func statusOf(rep *logVerifyReport) string {
	var s []string
	for _, p := range rep.Problems {
		s = append(s, p.Status+":"+p.Name)
	}
	return strings.Join(s, ",")
}

func TestLogSealIntactThenDetectsEveryKindOfTampering(t *testing.T) {
	e := newSealEnv(t)
	if n, err := e.a.sealRun(time.Now()); err != nil || n != 3 {
		t.Fatalf("seal run: %d %v", n, err)
	}
	if rep := e.verify(0); !rep.OK || rep.Intact != 3 {
		t.Fatalf("fresh seals must verify: %+v", rep)
	}
	// a second run with nothing new seals nothing and writes nothing
	if n, _ := e.a.sealRun(time.Now()); n != 0 {
		t.Fatalf("nothing changed, sealed %d", n)
	}

	// edited in the middle (same length)
	b, _ := os.ReadFile(e.closed)
	b[100] ^= 0x01
	os.WriteFile(e.closed, b, 0o600)
	if rep := e.verify(0); rep.OK || !strings.Contains(statusOf(rep), "modified:activity-"+e.yesterday) {
		t.Fatalf("an edit must be detected: %+v", rep)
	}
	b[100] ^= 0x01
	os.WriteFile(e.closed, b, 0o600)

	// a line removed (shorter)
	os.WriteFile(e.closed, b[:len(b)-60], 0o600)
	if rep := e.verify(0); rep.OK || !strings.Contains(statusOf(rep), "truncated:") {
		t.Fatalf("a removed tail must be detected: %+v", rep)
	}
	os.WriteFile(e.closed, b, 0o600)

	// deleted
	os.Remove(e.closed)
	if rep := e.verify(0); rep.OK || !strings.Contains(statusOf(rep), "missing:activity-"+e.yesterday) {
		t.Fatalf("a deleted file must be detected: %+v", rep)
	}
	os.WriteFile(e.closed, b, 0o600)
	if rep := e.verify(0); !rep.OK {
		t.Fatalf("restored file verifies again: %+v", rep)
	}
}

func TestLogSealSurvivesCompressionRotationAndGrowth(t *testing.T) {
	e := newSealEnv(t)
	e.a.sealRun(time.Now())

	// the housekeeper compresses an old file: same bytes, so the seal still holds
	raw, _ := os.ReadFile(e.closed)
	var zb bytes.Buffer
	zw := gzip.NewWriter(&zb)
	zw.Write(raw)
	zw.Close()
	os.Remove(e.closed)
	os.WriteFile(e.closed+".gz", zb.Bytes(), 0o600)
	if rep := e.verify(0); !rep.OK || rep.Intact != 3 {
		t.Fatalf("compression must not break a seal: %+v", rep)
	}

	// the open file grows: an incremental seal, and the old prefix still verifies
	f, _ := os.OpenFile(e.open, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(logLines("later", 20))
	f.Close()
	if n, _ := e.a.sealRun(time.Now()); n != 1 {
		t.Fatalf("only the grown file is sealed again: %d", n)
	}
	if rep := e.verify(0); !rep.OK || rep.Checked != 3 {
		t.Fatalf("after growth: %+v", rep)
	}

	// Postfix rotates its log: the old content moves to a new name, a new live file starts
	rotated := e.mail + ".20261201-000000"
	os.Rename(e.mail, rotated)
	os.WriteFile(e.mail, logLines("fresh", 10), 0o600)
	if rep := e.verify(0); !rep.OK {
		t.Fatalf("a rotated log is found by its content, not its name: %+v", rep)
	}
	e.a.sealRun(time.Now()) // the rotated file is closed now (final seal), the new live file gets its first seal
	if rep := e.verify(0); !rep.OK || rep.Checked != 4 {
		t.Fatalf("after rotation: %+v", rep)
	}
	// ...and tampering with the rotated file is caught
	b, _ := os.ReadFile(rotated)
	b[10] = 'X'
	os.WriteFile(rotated, b, 0o600)
	if rep := e.verify(0); rep.OK || !strings.Contains(statusOf(rep), "modified:") {
		t.Fatalf("tamper after rotation: %+v", rep)
	}
}

func TestLogSealShrinkingOpenFileIsAnAnomalyAndHealthIsCritical(t *testing.T) {
	e := newSealEnv(t)
	e.a.sealRun(time.Now())
	b, _ := os.ReadFile(e.open)
	os.WriteFile(e.open, b[:len(b)/2], 0o600)
	e.a.sealRun(time.Now())
	if c := e.a.checkLogSeal(); c.Status != "crit" || !strings.Contains(c.Detail, "shorter than sealed") {
		t.Fatalf("health: %+v", c)
	}
	if rep := e.verify(0); rep.OK {
		t.Fatal("verification must fail as well")
	}
}

// Edits made while AliasBox was not running are found at the next start.
func TestLogSealDetectsEditsMadeWhileDown(t *testing.T) {
	e := newSealEnv(t)
	e.a.sealRun(time.Now())
	b, _ := os.ReadFile(e.open)
	b[50] ^= 0x20
	os.WriteFile(e.open, b, 0o600)
	e.a.logSeal = logSealer{} // a new process
	f, _ := os.OpenFile(e.open, os.O_APPEND|os.O_WRONLY, 0)
	f.Write(logLines("more", 3))
	f.Close()
	e.a.sealRun(time.Now())
	if c := e.a.checkLogSeal(); c.Status != "crit" || !strings.Contains(c.Detail, "content changed") {
		t.Fatalf("health after restart: %+v", c)
	}
}

func TestLogSealExpiredAndTooSmallFiles(t *testing.T) {
	e := newSealEnv(t)
	os.WriteFile(filepath.Join(e.a.cfg.LogDir, "access-"+time.Now().UTC().Format("2006-01-02")+".jsonl"), []byte("tiny\n"), 0o600)
	if n, _ := e.a.sealRun(time.Now()); n != 3 {
		t.Fatalf("a young open file (under 256 bytes) is not sealed yet: %d", n)
	}
	e.a.cfg.RetainDays = 0 // everything sealed counts as past its retention
	os.Remove(e.closed)    // the housekeeper deleted it
	rep := e.verify(0)
	if !rep.OK || rep.Expired != 1 {
		t.Fatalf("a closed file removed after its retention is normal: %+v", rep)
	}
}

// The seals live in the hash-chained audit log: editing one breaks the chain.
func TestLogSealIsProtectedByTheAuditChain(t *testing.T) {
	e := newSealEnv(t)
	e.a.sealRun(time.Now())
	if r, _ := e.a.audit.Verify(); !r.OK {
		t.Fatalf("chain before: %+v", r)
	}
	e.a.db.w.Exec(`UPDATE audit SET detail=replace(detail,'"final":true','"final":false') WHERE action='logs.seal'`)
	if r, _ := e.a.audit.Verify(); r.OK {
		t.Fatal("editing a seal must break the audit chain")
	}
}

func TestLogVerifyEndpointAndPermissions(t *testing.T) {
	e := newSealEnv(t)
	e.a.addUser(t, "aud", "auditor", "Passw0rd-long-enough")
	e.a.addUser(t, "adm", "admin", "Passw0rd-long-enough")
	e.a.sealRun(time.Now())
	au, ad := e.a.newHTTP(t), e.a.newHTTP(t)
	au.login("aud", "Passw0rd-long-enough")
	ad.login("adm", "Passw0rd-long-enough")
	code, out := au.do("GET", "/api/v1/logs/verify?days=7", nil)
	if code != 200 || out["ok"] != true || out["checked"].(float64) != 3 {
		t.Fatalf("auditor verifies: %d %v", code, out)
	}
	if code, _ := ad.do("GET", "/api/v1/logs/verify", nil); code != 403 {
		t.Fatalf("admin has no audit:verify: %d", code)
	}
	if code, _ := au.do("GET", "/api/v1/logs/verify?days=9999", nil); code != 400 {
		t.Fatalf("days beyond retention: %d", code)
	}
	b, _ := os.ReadFile(e.closed)
	b[7] ^= 1
	os.WriteFile(e.closed, b, 0o600)
	_, out = au.do("GET", "/api/v1/logs/verify?days=7", nil)
	if out["ok"] != false || len(out["problems"].([]any)) != 1 {
		t.Fatalf("tampering through the API: %v", out)
	}
	if strings.Contains(fmt.Sprint(out), e.a.cfg.LogDir) {
		t.Fatal("no server paths in the answer")
	}
}

func contextBG() context.Context { return context.Background() }

// Cutting down or deleting a sealed open file, and editing the beginning of a closed one, is flagged when sealing too.
func TestLogSealFlagsTruncatedDeletedAndHeadEditedFiles(t *testing.T) {
	for name, tc := range map[string]struct {
		do   func(e *sealEnv)
		want string
	}{
		"truncated to a few bytes": {func(e *sealEnv) { os.WriteFile(e.open, []byte("x\n"), 0o600) }, "shorter than sealed"},
		"emptied":                  {func(e *sealEnv) { os.WriteFile(e.open, nil, 0o600) }, "shorter than sealed"},
		"deleted":                  {func(e *sealEnv) { os.Remove(e.open) }, "file is gone"},
		"closed file, first lines edited": {func(e *sealEnv) {
			b, _ := os.ReadFile(e.closed)
			b[5] ^= 1
			os.WriteFile(e.closed, b, 0o600)
		}, "content changed"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSealEnv(t)
			e.a.sealRun(time.Now())
			tc.do(e)
			e.a.sealRun(time.Now())
			if c := e.a.checkLogSeal(); c.Status != "crit" || !strings.Contains(c.Detail, tc.want) {
				t.Fatalf("health: %+v", c)
			}
		})
	}
}

// A verification that ran out of time is not a clean result.
func TestLogVerifyPartialIsNotOK(t *testing.T) {
	e := newSealEnv(t)
	e.a.sealRun(time.Now())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := e.a.verifyLogs(ctx, 0)
	if err != nil || rep.OK || !rep.Partial || !strings.Contains(rep.Message, "NOT everything") {
		t.Fatalf("partial: %+v %v", rep, err)
	}
	e.a.logSeal.mu.Lock()
	e.a.logSeal.verified, e.a.logSeal.verifyAt = rep, time.Now()
	e.a.logSeal.mu.Unlock()
	if c := e.a.checkLogSeal(); c.Status != "warn" || !strings.Contains(c.Detail, "could not finish") {
		t.Fatalf("health for an unfinished check: %+v", c)
	}
}
