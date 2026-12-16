package main

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tamper evidence for the mail logs (B-023). Once an hour AliasBox records, in the hash-chained admin audit log, a
// "seal" for every log file: the SHA-256 of the file's first N bytes (N = its length at that moment). A file that
// is later edited, shortened or deleted no longer matches its seal, and the seal itself cannot be changed without
// breaking the audit chain. Files: the activity and access logs (including today's, hourly) and the Postfix mail log
// (the live file and rotated ones). Compression does not matter: the seal is over the uncompressed bytes.
//
// A file is identified by the hash of its first 256 bytes ("head"), not by its name, because Postfix renames its log
// when it rotates. What cannot be detected: lines appended after a seal by someone who can write the file (they are
// covered by the next hourly seal), and a rewrite of the whole server including the audit chain (B-040: keyed chain, anchors, off-server copy).

const sealHeadBytes = 256

type sealEntry struct {
	Name  string `json:"name"`
	Head  string `json:"head"`
	Len   int64  `json:"len"`
	SHA   string `json:"sha256"`
	Final bool   `json:"final"` // the file is closed: this seal covers all of it
	At    int64  `json:"-"`     // when the seal was recorded (ms)
}

type sealFile struct {
	path string
	name string
	open bool // may still grow (today's activity/access log, the live Postfix log)
	gz   bool
}

type sealRunState struct {
	h hash.Hash
	n int64
}

type sealAnomaly struct {
	At     time.Time
	Name   string
	Reason string
}

type logSealer struct {
	mu        sync.Mutex
	loaded    bool
	last      map[string]sealEntry
	state     map[string]*sealRunState
	lastRun   time.Time
	lastFiles int
	anomalies []sealAnomaly
	told      map[string]time.Time // anomaly already announced (name+reason): once per day
	verified  *logVerifyReport
	verifyAt  time.Time
}

func (a *App) sealFiles(now time.Time) []sealFile {
	var out []sealFile
	today := now.UTC().Format("2006-01-02")
	if ents, err := os.ReadDir(a.cfg.LogDir); err == nil {
		for _, e := range ents {
			m := actFileRe.FindStringSubmatch(e.Name())
			if m == nil {
				m = accessFileRe.FindStringSubmatch(e.Name())
			}
			if m == nil {
				continue
			}
			out = append(out, sealFile{filepath.Join(a.cfg.LogDir, e.Name()), strings.TrimSuffix(e.Name(), ".gz"), m[1] >= today, m[2] != ""})
		}
	}
	dir, base := filepath.Split(a.cfg.MailLog)
	if dir == "" {
		dir = "."
	}
	if ents, err := os.ReadDir(dir); err == nil {
		for _, e := range ents {
			if e.Name() == base {
				out = append(out, sealFile{filepath.Join(dir, e.Name()), e.Name(), true, false})
			} else if m := rotatedRe.FindStringSubmatch(e.Name()); m != nil && m[1] == base {
				out = append(out, sealFile{filepath.Join(dir, e.Name()), strings.TrimSuffix(e.Name(), ".gz"), false, m[3] != ""})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

type logReader struct {
	io.Reader
	closers []io.Closer
}

func (l *logReader) Close() {
	for i := len(l.closers) - 1; i >= 0; i-- {
		l.closers[i].Close()
	}
}

func openLogFile(f sealFile) (*logReader, error) {
	fh, err := os.Open(f.path)
	if err != nil {
		return nil, err
	}
	if !f.gz {
		return &logReader{fh, []io.Closer{fh}}, nil
	}
	zr, err := gzip.NewReader(fh)
	if err != nil {
		fh.Close()
		return nil, err
	}
	return &logReader{zr, []io.Closer{fh, zr}}, nil
}

// headOf: hash of the first 256 bytes (or of what there is, for a short closed file) and how many bytes were there.
func headOf(f sealFile) (string, int, error) {
	r, err := openLogFile(f)
	if err != nil {
		return "", 0, err
	}
	defer r.Close()
	buf := make([]byte, sealHeadBytes)
	n, err := io.ReadFull(r, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return "", 0, err
	}
	s := sha256.Sum256(buf[:n])
	return hex.EncodeToString(s[:]), n, nil
}

func (a *App) loadSeals() (map[string]sealEntry, error) {
	rows, err := a.db.r.Query(`SELECT ts,detail FROM audit WHERE action='logs.seal' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	last := map[string]sealEntry{}
	for rows.Next() {
		var ts int64
		var d string
		var det struct {
			Files []sealEntry `json:"files"`
		}
		if rows.Scan(&ts, &d) != nil || json.Unmarshal([]byte(d), &det) != nil {
			continue
		}
		for _, e := range det.Files {
			e.At = ts
			if p, ok := last[e.Head]; !ok || e.Len >= p.Len {
				last[e.Head] = e
			}
		}
	}
	return last, rows.Err()
}

func (a *App) sealAnomaly(s *logSealer, name, reason string) {
	if s.told == nil {
		s.told = map[string]time.Time{}
	}
	k := name + "|" + reason
	if t, ok := s.told[k]; ok && time.Since(t) < 24*time.Hour {
		return // the health state already says it; one audit row a day is enough
	}
	s.told[k] = time.Now()
	s.anomalies = append(s.anomalies, sealAnomaly{time.Now(), name, reason})
	if len(s.anomalies) > 50 {
		s.anomalies = s.anomalies[len(s.anomalies)-50:]
	}
	log.Printf("log seal: %s: %s", name, reason)
	a.audit.Log(Event{Kind: "admin", Actor: "system", IP: "-", Action: "logs.seal_anomaly", Object: name, Detail: map[string]any{"reason": reason}})
}

// sealRun records seals for everything that grew or closed since the last run; it returns how many files it sealed.
func (a *App) sealRun(now time.Time) (int, error) {
	s := &a.logSeal
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.loaded {
		last, err := a.loadSeals()
		if err != nil {
			return 0, err
		}
		s.last, s.state, s.loaded = last, map[string]*sealRunState{}, true
	}
	var entries []sealEntry
	files := a.sealFiles(now)
	present := map[string]bool{}
	names := map[string]bool{}
	for _, f := range files {
		names[f.name] = true
		if h, n, err := headOf(f); err == nil && n > 0 {
			present[h] = true
		}
	}
	for _, f := range files {
		head, n, err := headOf(f)
		if err != nil || n == 0 || (f.open && n < sealHeadBytes) { // unreadable, empty, or too young to be told apart
			if err == nil { // ...but a file that was sealed with more bytes than it has now was cut down
				for _, old := range s.last {
					if old.Name == f.name && old.Len > int64(n) {
						a.sealAnomaly(s, f.name, fmt.Sprintf("shorter than sealed (%d bytes sealed)", old.Len))
					}
				}
			}
			continue
		}
		prev, has := s.last[head]
		if has && prev.Final {
			continue
		}
		if !has { // a file with this name was sealed before, but its beginning is gone: someone edited the first lines
			changed := false
			for h, old := range s.last {
				if old.Name == f.name && !present[h] { // sealed under this name before (open or closed), beginning now different
					changed = true
				}
			}
			if changed {
				a.sealAnomaly(s, f.name, "content changed after it was sealed (its first lines are different)")
				continue
			}
		}
		st := s.state[head]
		if st == nil {
			st = &sealRunState{h: sha256.New()}
			if has { // after a restart: re-read what was sealed and compare, which also catches edits made while we were down
				r, err := openLogFile(f)
				if err != nil {
					continue
				}
				c, err := io.CopyN(st.h, r, prev.Len)
				r.Close()
				if err != nil || c != prev.Len {
					a.sealAnomaly(s, f.name, fmt.Sprintf("shorter than sealed (%d bytes sealed)", prev.Len))
					continue
				}
				if hex.EncodeToString(st.h.Sum(nil)) != prev.SHA {
					a.sealAnomaly(s, f.name, "content changed after it was sealed")
					continue
				}
				st.n = prev.Len
			}
		}
		if !f.gz {
			if fi, err := os.Stat(f.path); err != nil || fi.Size() < st.n {
				a.sealAnomaly(s, f.name, fmt.Sprintf("shorter than sealed (%d bytes sealed)", st.n))
				delete(s.state, head)
				continue
			}
		}
		r, err := openLogFile(f)
		if err != nil {
			continue
		}
		if _, err := io.CopyN(io.Discard, r, st.n); err != nil {
			r.Close()
			a.sealAnomaly(s, f.name, fmt.Sprintf("shorter than sealed (%d bytes sealed)", st.n))
			delete(s.state, head)
			continue
		}
		var src io.Reader = r
		if f.open { // a growing file: take what is there now and no more, so the seal matches an exact length
			if fi, err := os.Stat(f.path); err == nil {
				src = io.LimitReader(r, fi.Size()-st.n)
			}
		}
		c, err := io.Copy(st.h, src)
		r.Close()
		if err != nil {
			delete(s.state, head)
			continue
		}
		st.n += c
		if has && st.n == prev.Len && f.open {
			s.state[head] = st
			continue
		}
		e := sealEntry{Name: f.name, Head: head, Len: st.n, SHA: hex.EncodeToString(st.h.Sum(nil)), Final: !f.open}
		entries = append(entries, e)
		if f.open {
			s.state[head] = st
		} else {
			delete(s.state, head)
		}
	}
	for h, old := range s.last { // an open file that was sealed and has vanished (the retention only removes closed ones)
		if !old.Final && !present[h] && !names[old.Name] {
			a.sealAnomaly(s, old.Name, "file is gone although it was never closed")
		}
	}
	s.lastRun = now
	if len(entries) == 0 {
		return 0, nil
	}
	a.audit.LogSync(Event{Kind: "admin", Actor: "system", IP: "-", Action: "logs.seal", Object: "logs", Detail: map[string]any{"files": entries}})
	for _, e := range entries {
		s.last[e.Head] = e
	}
	s.lastFiles = len(entries)
	return len(entries), nil
}

// ---------- verification ----------

type logProblem struct {
	Name   string `json:"name"`
	Status string `json:"status"` // modified | truncated | missing | unreadable
	Detail string `json:"detail"`
}

type logVerifyReport struct {
	OK       bool         `json:"ok"`
	Checked  int          `json:"checked"`
	Intact   int          `json:"intact"`
	Expired  int          `json:"expired"`  // sealed files that the retention period deleted: normal
	Unsealed int          `json:"unsealed"` // closed files that no seal covers yet
	Bytes    int64        `json:"bytes"`
	Partial  bool         `json:"partial"` // the time limit ended the check early
	Problems []logProblem `json:"problems"`
	At       int64        `json:"at"`
	Days     int          `json:"days"`
	Message  string       `json:"message"`
}

// verifyLogs re-hashes the files covered by seals made in the last `days` days (0 = all) and compares them with the audit log.
func (a *App) verifyLogs(ctx context.Context, days int) (*logVerifyReport, error) {
	seals, err := a.loadSeals()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	rep := &logVerifyReport{OK: true, At: now.Unix(), Days: days, Problems: []logProblem{}}
	idx := map[string][]sealFile{}
	allFiles := a.sealFiles(now)
	for _, f := range allFiles {
		if ctx.Err() != nil {
			rep.Partial = true
			break
		}
		if head, n, err := headOf(f); err == nil && n > 0 {
			idx[head] = append(idx[head], f)
		}
	}
	var heads []string
	for h := range seals {
		heads = append(heads, h)
	}
	sort.Slice(heads, func(i, j int) bool { return seals[heads[i]].Name < seals[heads[j]].Name })
	cutoff := now.AddDate(0, 0, -days).UnixMilli()
	for _, h := range heads {
		e := seals[h]
		if days > 0 && e.At < cutoff {
			continue
		}
		if ctx.Err() != nil {
			rep.Partial = true
			break
		}
		rep.Checked++
		files := idx[h]
		if len(files) == 0 { // the first lines may have been edited (the head no longer matches): look for the sealed name
			for _, f := range allFiles {
				if f.name == e.Name {
					files = append(files, f)
				}
			}
		}
		if len(files) == 0 {
			if e.Final && now.Sub(time.UnixMilli(e.At)) > time.Duration(a.cfg.RetainDays)*24*time.Hour {
				rep.Expired++
				continue
			}
			rep.Problems = append(rep.Problems, logProblem{e.Name, "missing", "no file matches this seal: it was deleted, or its first lines were changed"})
			continue
		}
		f := files[0]
		for _, c := range files {
			if c.name == e.Name { // every candidate starts with the same bytes; prefer the one with the sealed name
				f = c
			}
		}
		r, err := openLogFile(f)
		if err != nil {
			rep.Problems = append(rep.Problems, logProblem{e.Name, "unreadable", "the file cannot be opened"})
			continue
		}
		hh := sha256.New()
		c, err := io.CopyN(hh, r, e.Len)
		r.Close()
		rep.Bytes += c
		switch {
		case err != nil && c < e.Len:
			rep.Problems = append(rep.Problems, logProblem{e.Name, "truncated", fmt.Sprintf("only %d of the %d sealed bytes are left", c, e.Len)})
		case hex.EncodeToString(hh.Sum(nil)) != e.SHA:
			rep.Problems = append(rep.Problems, logProblem{e.Name, "modified", fmt.Sprintf("the first %d bytes no longer match the seal", e.Len)})
		default:
			rep.Intact++
		}
	}
	for h, fs := range idx { // closed files that no seal covers yet
		if _, sealed := seals[h]; !sealed && !fs[0].open {
			rep.Unsealed++
		}
	}
	rep.OK = len(rep.Problems) == 0 && !rep.Partial // a check cut short is not a clean result
	switch {
	case len(rep.Problems) > 0:
		rep.Message = fmt.Sprintf("%d of %d sealed log files do NOT match their seal", len(rep.Problems), rep.Checked)
	case rep.Checked == 0:
		rep.Message = "no log seals recorded yet (the first seal is made within a few minutes of start-up and then every hour)"
	default:
		rep.Message = fmt.Sprintf("%d sealed log files checked, all intact", rep.Intact)
	}
	if rep.Partial {
		rep.Message += " (time limit reached: NOT everything was checked)"
	}
	return rep, nil
}

// ---------- loop, endpoint, health ----------

func (a *App) logSealLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(2 * time.Minute):
	}
	lastVerify := time.Time{}
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("log seal crashed (continuing): %v", r)
				}
			}()
			if n, err := a.sealRun(time.Now()); err != nil {
				log.Printf("log seal: %v", err)
			} else if n > 0 {
				log.Printf("log seal: %d files sealed", n)
			}
			if d := a.cfg.LogVerifyDays; d > 0 && time.Since(lastVerify) > 24*time.Hour {
				lastVerify = time.Now()
				vctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
				rep, err := a.verifyLogs(vctx, d)
				cancel()
				if err == nil {
					a.logSeal.mu.Lock()
					a.logSeal.verified, a.logSeal.verifyAt = rep, time.Now()
					a.logSeal.mu.Unlock()
					if len(rep.Problems) > 0 {
						log.Printf("log seal: VERIFICATION FAILED: %s", rep.Message)
						a.audit.Log(Event{Kind: "admin", Actor: "system", IP: "-", Action: "logs.verify_failed", Object: "logs", Detail: map[string]any{"problems": rep.Problems}})
					}
				}
			}
		}()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

func (a *App) logsVerifyHandler(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	days := 3
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > a.cfg.RetainDays {
			return nil, bad("days must be between 0 (everything) and the retention period")
		}
		days = n
	}
	select {
	case searchSem <- struct{}{}:
		defer func() { <-searchSem }()
	default:
		return nil, &apiErr{429, "another log check is running, try again in a moment"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(a.cfg.SearchSecs)*time.Second)
	defer cancel()
	rep, err := a.verifyLogs(ctx, days)
	if err != nil {
		return nil, err
	}
	a.audit.Log(Event{Kind: "admin", Actor: p.actor(), IP: p.IP, Action: "logs.verify", Object: "logs", Detail: map[string]any{"days": days, "ok": rep.OK, "problems": len(rep.Problems)}})
	return rep, nil
}

func (a *App) checkLogSeal() compStatus {
	s := &a.logSeal
	s.mu.Lock()
	defer s.mu.Unlock()
	st, notes := "ok", []string{}
	for _, an := range s.anomalies {
		if time.Since(an.At) < 24*time.Hour {
			st = worse(st, "crit")
			notes = append(notes, fmt.Sprintf("%s: %s", an.Name, an.Reason))
		}
	}
	if v := s.verified; v != nil && !v.OK && time.Since(s.verifyAt) < 48*time.Hour {
		if len(v.Problems) > 0 {
			st = worse(st, "crit")
			notes = append(notes, "the last verification found "+v.Message)
		} else {
			st = worse(st, "warn")
			notes = append(notes, "the last verification could not finish: "+v.Message)
		}
	}
	switch {
	case s.lastRun.IsZero() && time.Since(startedAt) > 3*time.Hour:
		st = worse(st, "warn")
		notes = append(notes, "no log seal has been made since start")
	case !s.lastRun.IsZero() && time.Since(s.lastRun) > 3*time.Hour:
		st = worse(st, "warn")
		notes = append(notes, "the last log seal is older than 3 hours")
	}
	if len(notes) == 0 {
		d := "logs are sealed hourly"
		if !s.lastRun.IsZero() {
			d += ", last run " + humanDur(int64(time.Since(s.lastRun).Seconds())) + " ago"
		}
		if s.verified != nil {
			d += "; last verification: " + s.verified.Message
		}
		return compStatus{"log_seal", "ok", d}
	}
	return compStatus{"log_seal", st, "log tamper evidence: " + strings.Join(notes, "; ")}
}
