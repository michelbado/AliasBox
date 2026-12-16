package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Log search: find every trace of an address / IP / queue id over a date range in the Postfix log and the
// AliasBox activity log. Two passes, both with ripgrep (fixed-string, case-insensitive, handles .gz):
//   1. find lines containing the term, newest files first, and collect their Postfix queue ids;
//   2. fetch ALL lines of those queue ids from the matching files (+ neighbours, since a message can span midnight)
//      so each hit shows the complete story: client IP, sender, alias -> real address, relay response.

type logFile struct {
	Path     string
	From, To time.Time // coverage
	Kind     string    // "postfix" | "activity"
}

var rotatedRe = regexp.MustCompile(`^(.*)\.(\d{8}-\d{6})(\.gz)?$`)

func (a *App) logFiles(from, to time.Time) []logFile {
	var out []logFile
	// AliasBox activity files: one per UTC day
	ents, _ := os.ReadDir(a.cfg.LogDir)
	for _, e := range ents {
		m := actFileRe.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		d, err := time.Parse("2006-01-02", m[1])
		if err != nil {
			continue
		}
		f := logFile{Path: filepath.Join(a.cfg.LogDir, e.Name()), From: d, To: d.Add(24 * time.Hour), Kind: "activity"}
		if f.To.After(from) && f.From.Before(to) {
			out = append(out, f)
		}
	}
	// Postfix: mail.log (current) + mail.log.YYYYMMDD-HHMMSS[.gz] (rotated; the stamp is the rotation time)
	dir, base := filepath.Split(a.cfg.MailLog)
	if dir == "" {
		dir = "."
	}
	type rot struct {
		path string
		at   time.Time
	}
	var rots []rot
	ents, _ = os.ReadDir(dir)
	for _, e := range ents {
		m := rotatedRe.FindStringSubmatch(e.Name())
		if m == nil || m[1] != base {
			continue
		}
		at, err := time.ParseInLocation("20060102-150405", m[2], time.Local)
		if err == nil {
			rots = append(rots, rot{filepath.Join(dir, e.Name()), at})
		}
	}
	sort.Slice(rots, func(i, j int) bool { return rots[i].at.Before(rots[j].at) })
	prev := time.Time{}
	for _, r := range rots {
		f := logFile{Path: r.path, From: prev, To: r.at, Kind: "postfix"}
		if f.To.After(from) && f.From.Before(to) {
			out = append(out, f)
		}
		prev = r.at
	}
	if _, err := os.Stat(a.cfg.MailLog); err == nil {
		f := logFile{Path: a.cfg.MailLog, From: prev, To: time.Now().Add(48 * time.Hour), Kind: "postfix"}
		if f.To.After(from) && f.From.Before(to) {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].To.After(out[j].To) }) // newest first
	return out
}

// grepLines streams the lines of path containing any of the fixed patterns (case-insensitive).
func (a *App) grepLines(ctx context.Context, path string, patterns []string, maxLines int, fn func(string) bool) error {
	if bin, err := exec.LookPath(a.cfg.SearchBin); err == nil {
		args := []string{"--no-config", "--no-messages", "-a", "-F", "-i", "--no-heading", "--no-line-number", "--no-filename"}
		if strings.HasSuffix(path, ".gz") {
			args = append(args, "-z")
		}
		if maxLines > 0 {
			args = append(args, "-m", itoa(maxLines))
		}
		for _, p := range patterns {
			args = append(args, "-e", p) // -e keeps a pattern like "-foo" from being read as an option
		}
		args = append(args, "--", path)
		cmd := exec.CommandContext(ctx, bin, args...)
		out, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		stopped := false
		for sc.Scan() {
			if !fn(sc.Text()) {
				stopped = true
				break
			}
		}
		if stopped {
			cmd.Process.Kill()
		}
		err = cmd.Wait()
		var ee *exec.ExitError
		if stopped || (errors.As(err, &ee) && ee.ExitCode() == 1) || err == nil { // 1 = no match
			return nil
		}
		return err
	}
	// built-in fallback (no ripgrep installed): slower but equivalent
	low := make([]string, len(patterns))
	for i, p := range patterns {
		low[i] = strings.ToLower(p)
	}
	n := 0
	return scanFile(path, func(line string) bool {
		if ctx.Err() != nil {
			return false
		}
		l := strings.ToLower(line)
		for _, p := range low {
			if strings.Contains(l, p) {
				n++
				if !fn(line) || (maxLines > 0 && n >= maxLines) {
					return false
				}
				break
			}
		}
		return true
	})
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

var actQidRe = regexp.MustCompile(`"queue_id":"([0-9A-Za-z]{8,20})"`)

func lineQID(line string) string {
	if m := qidRe.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	if len(line) > 0 && line[0] == '{' {
		if m := actQidRe.FindStringSubmatch(line); m != nil {
			return m[1]
		}
	}
	return ""
}

func lineTS(line string) (time.Time, bool) {
	if len(line) > 0 && line[0] == '{' {
		var e struct {
			TS time.Time `json:"ts"`
		}
		if json.Unmarshal([]byte(line), &e) == nil && !e.TS.IsZero() {
			return e.TS, true
		}
		return time.Time{}, false
	}
	return parseLogTS(line)
}

type LogLine struct {
	TS   string `json:"ts"`
	Src  string `json:"src"` // postfix | aliasbox
	Text string `json:"text"`
}

type TxTo struct {
	Addr     string `json:"addr"`
	OrigTo   string `json:"orig_to,omitempty"`
	Relay    string `json:"relay,omitempty"`
	Status   string `json:"status,omitempty"`
	Response string `json:"response,omitempty"`
}

type Tx struct {
	QueueID  string    `json:"queue_id"`
	TS       string    `json:"ts"`
	ClientIP string    `json:"client_ip,omitempty"`
	Sender   string    `json:"sender,omitempty"` // original sender as submitted (From above is the rewritten envelope sender)
	From     string    `json:"from,omitempty"`
	To       []TxTo    `json:"to"`
	Events   []string  `json:"events,omitempty"` // aliasbox decisions: mail.rcpt_accepted, mail.ignored_disabled...
	Lines    []LogLine `json:"lines"`
	t        time.Time
}

type SearchResult struct {
	Transactions   []*Tx     `json:"transactions"`
	Events         []LogLine `json:"events"` // matches that have no queue id (e.g. rejected at connect)
	Files          int       `json:"files_searched"`
	Truncated      bool      `json:"truncated"`
	SearchedBackTo string    `json:"searched_back_to"` // oldest day fully searched (differs from the requested start when the time limit hit)
	TookMS         int64     `json:"took_ms"`
	IndexSkipped   int       `json:"index_skipped"` // closed log files the search index proved free of the term (not scanned)
}

var (
	reClient = regexp.MustCompile(`client=([^\s,]+)`)
	reFrom   = regexp.MustCompile(`from=<([^>]*)>`)
	reTo     = regexp.MustCompile(`\bto=<([^>]*)>`)
	reOrig   = regexp.MustCompile(`orig_to=<([^>]*)>`)
	reRelay  = regexp.MustCompile(`relay=([^,]+)`)
	reStatus = regexp.MustCompile(`status=(\w+) \((.*)\)\s*$`)
	// Deny by default: ANY run of characters that contains an "@" is treated as an address, whatever it is made of
	// (ASCII atext, UTF-8 local parts and domains, domain literals like user@[203.0.113.5]). Only whitespace and the
	// punctuation Postfix puts around addresses end a token. An allow-list of address characters would let every
	// character outside it (the first non-ASCII letter, "[") end the match and leave part of the address readable.
	reEmail     = regexp.MustCompile(`[^\s<>,;()"]+@[^\s<>,;()"]+`)
	reFullEmail = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.\\-]+@[A-Za-z0-9.\\-]+$")
)

// maskLine hides real destination addresses for roles that may not see them. Our own masking domains and
// the sender (from=<...>, a sending system address) stay readable.
func (a *App) maskLine(s string) string {
	idx := reEmail.FindAllStringIndex(s, -1)
	if len(idx) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		tok := s[m[0]:m[1]]
		b.WriteString(s[last:m[0]])
		// sentence punctuation after an address ("...@example.com:" or "....") is not part of it
		e := strings.TrimRight(tok, ".:!?'`")
		tail := tok[len(e):]
		_, d, ok := splitAddr(e)
		// A token may stay readable only if it is ONE address (a single "@"): in "real@gmail.com@our.domain" the
		// last domain is ours but the front part is not, so such tokens are always masked.
		one := strings.Count(e, "@") == 1
		isSender := strings.HasSuffix(s[:m[0]], "from=<")
		if one && (isSender || (ok && (a.cfg.ownsDomain(d) || d == discardDomain))) {
			b.WriteString(e)
		} else {
			b.WriteString(maskEmail(e))
		}
		b.WriteString(tail)
		last = m[1]
	}
	b.WriteString(s[last:])
	return b.String()
}

// atext: characters that can be part of an address token; a match must not touch another of them.
// Bytes >= 0x80 (UTF-8) count as token characters: "ller@example.com" must not match inside "müller@example.com".
func isTokenChar(c byte) bool {
	return c >= 0x80 || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+/=?^_`{|}~.-@", c) >= 0
}

// tokenContains reports whether term occurs in line as a WHOLE token (case-insensitive): "real1@x.local" must not
// match inside "notreal1@x.local" or "real1@x.local.au". Used for roles that may not see real addresses.
func tokenContains(line, term string) bool {
	l, t := strings.ToLower(line), strings.ToLower(term)
	for from := 0; ; {
		i := strings.Index(l[from:], t)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(t)
		before := i == 0 || !isTokenChar(l[i-1])
		after := end >= len(l) || !isTokenChar(l[end])
		if !after && l[end] == '.' && (end+1 >= len(l) || !isTokenChar(l[end+1]) || l[end+1] == '.') { // sentence-ending dot
			after = true
		}
		if before && after {
			return true
		}
		from = i + 1
	}
}

// exactSearchTerm: what roles without clients:reveal may search for - a complete address, an IP or a queue id.
// A substring search would let them probe real addresses ("ja", "jan", ...) through the hit counts.
func exactSearchTerm(q string) bool {
	return reFullEmail.MatchString(q) || net.ParseIP(q) != nil || qidTermRe.MatchString(q)
}

var qidTermRe = regexp.MustCompile(`^[0-9A-Za-z]{8,20}$`)

const (
	searchMaxTx    = 200
	searchMaxLines = 5000
)

// forEachFile runs fn for the given file indexes with a few workers (newest first); decompression is the
// bottleneck, so searching several files at once scales with CPU cores.
func (a *App) forEachFile(ctx context.Context, idxs []int, fn func(i int)) {
	workers := runtime.NumCPU()
	if workers > 4 {
		workers = 4
	}
	ch := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				fn(i)
			}
		}()
	}
	for _, i := range idxs {
		if ctx.Err() != nil {
			break
		}
		ch <- i
	}
	close(ch)
	wg.Wait()
}

func (a *App) searchLogs(ctx context.Context, term string, from, to time.Time, reveal bool) (*SearchResult, error) {
	start := time.Now()
	files := a.logFiles(from, to)
	res := &SearchResult{Transactions: []*Tx{}, Events: []LogLine{}, Files: len(files)}
	var mu sync.Mutex
	qids := map[string]bool{}
	var qorder []string
	hitFile := map[int]bool{}
	done := make([]bool, len(files))
	matched := 0
	var firstErr error
	all := make([]int, len(files))
	for i := range all {
		all[i] = i
	}
	// the index can answer for a whole address / IPv4 / queue-id-like term (indexableTerm); anything else is scanned
	idxTok, useIndex := "", false
	if a.cfg.LogIndex {
		idxTok, useIndex = indexableTerm(term)
	}
	// pass 1: lines containing the term
	a.forEachFile(ctx, all, func(i int) {
		f := files[i]
		mu.Lock()
		stop := res.Truncated
		mu.Unlock()
		if stop {
			return
		}
		if useIndex && a.indexSaysNo(f.Path, idxTok) {
			mu.Lock()
			res.IndexSkipped++
			done[i] = ctx.Err() == nil
			mu.Unlock()
			return
		}
		if a.searchHook != nil {
			a.searchHook(f.Path)
		}
		err := a.grepLines(ctx, f.Path, []string{term}, searchMaxLines, func(line string) bool {
			if !reveal && !tokenContains(line, term) {
				return true
			}
			ts, ok := lineTS(line)
			if ok && (ts.Before(from) || ts.After(to)) {
				return true
			}
			mu.Lock()
			defer mu.Unlock()
			matched++
			hitFile[i] = true
			if q := lineQID(line); q != "" {
				if !qids[q] {
					qids[q] = true
					qorder = append(qorder, q)
				}
			} else {
				res.Events = append(res.Events, mkLine(line, f.Kind, ts))
			}
			if len(qorder) >= searchMaxTx || matched >= searchMaxLines {
				res.Truncated = true
			}
			return !res.Truncated
		})
		mu.Lock()
		if err != nil && ctx.Err() == nil && firstErr == nil {
			firstErr = err
		}
		done[i] = ctx.Err() == nil
		mu.Unlock()
	})
	if firstErr != nil {
		return nil, firstErr
	}
	// how far back did we really get? (files are newest first)
	res.SearchedBackTo = from.UTC().Format("2006-01-02")
	for i, f := range files {
		if !done[i] && !res.Truncated {
			res.SearchedBackTo = f.To.UTC().Format("2006-01-02")
			res.Truncated = true
			break
		}
	}
	// pass 2: complete history of every queue id found (files that had hits and their neighbours)
	if len(qorder) > 0 {
		want := map[int]bool{}
		for i := range hitFile {
			for d := -1; d <= 1; d++ {
				if i+d >= 0 && i+d < len(files) {
					want[i+d] = true
				}
			}
		}
		var idxs []int
		for i := range files {
			if want[i] {
				idxs = append(idxs, i)
			}
		}
		byQ := map[string]*Tx{}
		var p2err error
		a.forEachFile(ctx, idxs, func(i int) {
			f := files[i]
			err := a.grepLines(ctx, f.Path, qorder, 0, func(line string) bool {
				q := lineQID(line)
				if !qids[q] {
					return true
				}
				ts, _ := lineTS(line)
				ml := mkLine(line, f.Kind, ts)
				mu.Lock()
				defer mu.Unlock()
				tx := byQ[q]
				if tx == nil {
					tx = &Tx{QueueID: q, To: []TxTo{}, Lines: []LogLine{}}
					byQ[q] = tx
				}
				tx.Lines = append(tx.Lines, ml)
				return len(tx.Lines) < 500
			})
			if err != nil && ctx.Err() == nil {
				mu.Lock()
				p2err = err
				mu.Unlock()
			}
		})
		if p2err != nil {
			return nil, p2err
		}
		for _, q := range qorder {
			if tx := byQ[q]; tx != nil {
				a.summarize(tx)
				res.Transactions = append(res.Transactions, tx)
			}
		}
		sort.SliceStable(res.Transactions, func(i, j int) bool { return res.Transactions[i].t.After(res.Transactions[j].t) })
	}
	if ctx.Err() != nil {
		res.Truncated = true
	}
	sort.SliceStable(res.Events, func(i, j int) bool { return res.Events[i].TS > res.Events[j].TS })
	if !reveal {
		for _, tx := range res.Transactions {
			for i := range tx.To {
				tx.To[i].Addr, tx.To[i].OrigTo, tx.To[i].Response = a.maskLine(tx.To[i].Addr), a.maskLine(tx.To[i].OrigTo), a.maskLine(tx.To[i].Response)
			}
			for i := range tx.Lines {
				tx.Lines[i].Text = a.maskLine(tx.Lines[i].Text)
			}
		}
		for i := range res.Events {
			res.Events[i].Text = a.maskLine(res.Events[i].Text)
		}
	}
	res.TookMS = time.Since(start).Milliseconds()
	return res, nil
}

func mkLine(line, kind string, ts time.Time) LogLine {
	src := "postfix"
	if kind == "activity" {
		src = "aliasbox"
	}
	t := ""
	if !ts.IsZero() {
		t = ts.UTC().Format(time.RFC3339)
	}
	return LogLine{TS: t, Src: src, Text: line}
}

func (a *App) summarize(tx *Tx) {
	sort.SliceStable(tx.Lines, func(i, j int) bool { return tx.Lines[i].TS < tx.Lines[j].TS })
	for _, l := range tx.Lines {
		if tx.TS == "" {
			tx.TS = l.TS
			tx.t, _ = time.Parse(time.RFC3339, l.TS)
		}
		if l.Src == "aliasbox" {
			var e ActEvent
			if json.Unmarshal([]byte(l.Text), &e) == nil {
				tx.Events = append(tx.Events, e.Action)
				if e.Sender != "" && tx.Sender == "" {
					tx.Sender = e.Sender
				}
				if tx.ClientIP == "" {
					tx.ClientIP = e.IP
				}
			}
			continue
		}
		if m := reClient.FindStringSubmatch(l.Text); m != nil && tx.ClientIP == "" {
			tx.ClientIP = m[1]
		}
		if m := reFrom.FindStringSubmatch(l.Text); m != nil && tx.From == "" {
			tx.From = m[1]
		}
		if m := reTo.FindStringSubmatch(l.Text); m != nil && strings.Contains(l.Text, "status=") {
			t := TxTo{Addr: m[1]}
			if o := reOrig.FindStringSubmatch(l.Text); o != nil {
				t.OrigTo = o[1]
			}
			if r := reRelay.FindStringSubmatch(l.Text); r != nil {
				t.Relay = r[1]
			}
			if s := reStatus.FindStringSubmatch(l.Text); s != nil {
				t.Status, t.Response = s[1], s[2]
			}
			tx.To = append(tx.To, t)
		}
	}
}

// ---------- HTTP ----------

var searchSem = make(chan struct{}, 2)

func parseDay(s string, endOfDay bool) (time.Time, bool) {
	if t, err := time.Parse("2006-01-02", s); err == nil {
		if endOfDay {
			t = t.Add(24*time.Hour - time.Second)
		}
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func (a *App) logSearch(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 3 || len(q) > 200 || strings.ContainsAny(q, "\x00\r\n") {
		return nil, bad("search term must be 3-200 characters (an address, IP, alias or queue id)")
	}
	if !p.can("clients:reveal") && !exactSearchTerm(q) {
		return nil, bad("your role can search by a complete e-mail address, an IP address or a queue id (no partial text)")
	}
	now := time.Now().UTC()
	from, to := now.AddDate(0, 0, -7), now
	if v := r.URL.Query().Get("from"); v != "" {
		t, ok := parseDay(v, false)
		if !ok {
			return nil, bad("from: use YYYY-MM-DD")
		}
		from = t
	}
	if v := r.URL.Query().Get("to"); v != "" {
		t, ok := parseDay(v, true)
		if !ok {
			return nil, bad("to: use YYYY-MM-DD")
		}
		to = t
	}
	if to.Before(from) {
		return nil, bad("'to' is before 'from'")
	}
	if to.Sub(from) > time.Duration(a.cfg.RetainDays)*24*time.Hour {
		return nil, bad("range is longer than the retention of " + itoa(a.cfg.RetainDays) + " days")
	}
	select {
	case searchSem <- struct{}{}:
		defer func() { <-searchSem }()
	default:
		return nil, &apiErr{429, "two searches are already running, try again in a moment"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(a.cfg.SearchSecs)*time.Second)
	defer cancel()
	res, err := a.searchLogs(ctx, q, from, to, p.can("clients:reveal"))
	if err != nil {
		return nil, err
	}
	term := q
	if strings.Contains(q, "@") {
		term = maskEmail(q)
	}
	a.audit.Log(Event{Kind: "admin", Actor: p.actor(), IP: p.IP, Action: "logs.search", Object: term,
		Detail: map[string]any{"from": from.Format("2006-01-02"), "to": to.Format("2006-01-02"), "transactions": len(res.Transactions), "ms": res.TookMS}})
	return res, nil
}

// recentActivity: newest AliasBox policy decisions with simple filters (no search term needed).
func (a *App) recentActivity(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	q := r.URL.Query()
	action, ip, alias, sub := q.Get("action"), q.Get("ip"), strings.ToLower(q.Get("alias")), strings.ToLower(q.Get("q"))
	limit := 200
	if n, err := atoiSafe(q.Get("limit")); err == nil && n > 0 && n <= 1000 {
		limit = n
	}
	items := readRecent(a.cfg.LogDir, limit, func(e ActEvent) bool {
		return (action == "" || e.Action == action) && (ip == "" || e.IP == ip) && (alias == "" || e.Alias == alias) &&
			(sub == "" || strings.Contains(strings.ToLower(e.Sender+" "+e.Alias+" "+e.Client+" "+e.QueueID+" "+e.Source), sub))
	})
	return map[string]any{"items": items}, nil
}

func atoiSafe(s string) (int, error) {
	var n int
	err := json.Unmarshal([]byte(s), &n)
	return n, err
}
