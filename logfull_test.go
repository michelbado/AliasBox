package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// B-004: a log file that cannot be written (disk full, read-only) must not stop mail, must be visible (counter, health, metrics)
// and must recover by itself when writing works again. /dev/full fails every write with "no space left on device".
func TestActivityLogWriteFailuresAreCountedAndRecover(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full")
	}
	dir := t.TempDir()
	day := time.Now().UTC().Format("2006-01-02")
	path := filepath.Join(dir, actFileName(day))
	if err := os.Symlink("/dev/full", path); err != nil {
		t.Fatal(err)
	}
	before := metrics.actWriteErrors.Load()
	l := newActLog(dir, newCounters())
	for i := 0; i < 20; i++ {
		l.Log(ActEvent{Action: "mail.received"})
	}
	deadline := time.Now().Add(5 * time.Second)
	for metrics.actWriteErrors.Load() == before && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if metrics.actWriteErrors.Load() == before {
		t.Fatal("write errors on a full disk were not counted")
	}
	a := &App{cfg: &Config{MailLog: filepath.Join(dir, "mail.log")}}
	os.WriteFile(a.cfg.MailLog, nil, 0o644)
	if c := a.checkLogs(); c.Status != "crit" || !strings.Contains(c.Detail, "could not be written") {
		t.Errorf("health does not show the failing activity log: %+v", c)
	}
	// space is available again: the next events are written
	os.Remove(path)
	for i := 0; i < 5; i++ {
		l.Log(ActEvent{Action: "mail.received"})
	}
	l.Close()
	b, _ := os.ReadFile(path)
	if n := strings.Count(string(b), "mail.received"); n < 5 {
		t.Errorf("the log did not recover after the disk problem: %d lines written", n)
	}
}
