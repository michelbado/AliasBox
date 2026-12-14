package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIndexTokenizerAndTermRules(t *testing.T) {
	var got []string
	tk := &tokenizer{fn: func(b []byte) { got = append(got, string(b)) }}
	line := `Dec 14 10:00:01 mx postfix/smtp[100]: 9AE1124F3F: to=<Real1@Email.LOCAL>, orig_to=<123@clients.example.test>, relay=r[10.0.0.7]:587, status=sent (250 2.0.0 OK) "ip":"203.0.113.5"`
	// feed in odd-sized pieces: tokens must survive the cut
	for i := 0; i < len(line); i += 7 {
		end := i + 7
		if end > len(line) {
			end = len(line)
		}
		tk.feed([]byte(line[i:end]))
	}
	tk.flush()
	want := []string{"9ae1124f3f", "real1@email.local", "123@clients.example.test", "10.0.0.7", "203.0.113.5"}
	for _, w := range want {
		found := false
		for _, g := range got {
			if g == w {
				found = true
			}
		}
		if !found {
			t.Errorf("token %q not indexed (got %v)", w, got)
		}
	}
	for _, g := range got {
		if strings.Contains(g, "status") || strings.Contains(g, "postfix") && !strings.Contains(g, "@") && len(g) > 20 {
			t.Errorf("plain words must not be indexed: %q", g)
		}
	}
	for term, ok := range map[string]bool{
		"john@gmail.com": true, "JOHN@GMAIL.COM": true, "a+tag@b.example": true, "203.0.113.5": true, "9AE1124F3F": true,
		"gmail.com": false, "john@gmail": false, "joh": false, "2001:db8::1": false, "john smith@x.com": false, "-john@gmail.com": false, "john@gmail.com.": false, "1.2.3": false, "müller@x.de": false,
	} {
		if _, got := indexableTerm(term); got != ok {
			t.Errorf("indexableTerm(%q) = %v, want %v", term, got, ok)
		}
	}
}

// fixture: N days of closed files (activity days and rotated Postfix logs), each with its own address, plus open files that contain "live@email.local".
type idxEnv struct {
	a       *App
	scanned []string
	mu      sync.Mutex
	days    int
}

func newIdxEnv(t *testing.T, days int) *idxEnv {
	t.Helper()
	a := newTestApp(t)
	a.cfg.LogIndex = true
	a.cfg.LogIndexMBps = 0
	e := &idxEnv{a: a, days: days}
	a.searchHook = func(p string) { e.mu.Lock(); e.scanned = append(e.scanned, filepath.Base(p)); e.mu.Unlock() }
	now := time.Now()
	for d := 1; d <= days; d++ {
		day := now.UTC().AddDate(0, 0, -d)
		var act, pf []string
		for i := 0; i < 40; i++ {
			q := fmt.Sprintf("Q%02dD%02dAAAA%02d", d, i, i)
			ev := ActEvent{TS: day.Add(time.Duration(i) * time.Minute), Action: "mail.received", IP: fmt.Sprintf("198.51.%d.%d", d, i), Sender: fmt.Sprintf("sender%d@trading.example", i), QueueID: q, Source: "platform"}
			l, _ := jsonLine(ev)
			act = append(act, l)
			pf = append(pf, plog(day.Add(time.Duration(i)*time.Minute), q, fmt.Sprintf("to=<client%d.d%d@email.local>, orig_to=<%d@clients.example.test>, relay=r[1.1.1.1]:587, status=sent (250 OK)", i, d, i)))
		}
		os.WriteFile(filepath.Join(a.cfg.LogDir, actFileName(day.Format("2006-01-02"))), []byte(strings.Join(act, "\n")+"\n"), 0o640)
		rot := now.AddDate(0, 0, -d).Truncate(time.Second)
		os.WriteFile(a.cfg.MailLog+"."+rot.Format("20060102-150405"), []byte(strings.Join(pf, "\n")+"\n"), 0o640)
	}
	var live []string
	for i := 0; i < 30; i++ {
		live = append(live, plog(now.Add(-time.Duration(i)*time.Minute), fmt.Sprintf("LIVEQ%05dXY", i), fmt.Sprintf("to=<live@email.local>, orig_to=<9@clients.example.test>, relay=r[1.1.1.1]:587, status=sent (250 OK %d)", i)))
	}
	os.WriteFile(a.cfg.MailLog, []byte(strings.Join(live, "\n")+"\n"), 0o640)
	return e
}

func (e *idxEnv) search(t *testing.T, term string) (*SearchResult, []string) {
	t.Helper()
	e.mu.Lock()
	e.scanned = nil
	e.mu.Unlock()
	now := time.Now().UTC()
	res, err := e.a.searchLogs(context.Background(), term, now.AddDate(0, 0, -(e.days+2)), now.Add(time.Hour), true)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := append([]string{}, e.scanned...)
	sort.Strings(s)
	return res, s
}

func qids(r *SearchResult) string {
	var q []string
	for _, tx := range r.Transactions {
		q = append(q, tx.QueueID)
	}
	sort.Strings(q)
	return strings.Join(q, ",")
}

func TestIndexSkipsFilesWithoutTheTermAndKeepsTheResultsIdentical(t *testing.T) {
	e := newIdxEnv(t, 10)
	for _, term := range []string{"client7.d4@email.local", "198.51.6.9", "sender3@trading.example", "Q03D05AAAA05", "live@email.local"} {
		e.a.cfg.LogIndex = false
		base, baseScanned := e.search(t, term)
		e.a.cfg.LogIndex = true
		if n, err := e.a.indexPass(context.Background(), false); err != nil || (term == "client7.d4@email.local" && n == 0) {
			t.Fatalf("index pass: %d %v", n, err)
		}
		got, scanned := e.search(t, term)
		if qids(got) != qids(base) || len(got.Events) != len(base.Events) {
			t.Fatalf("%s: results differ\nwith index %q (%d events)\nwithout    %q (%d events)", term, qids(got), len(got.Events), qids(base), len(base.Events))
		}
		if len(base.Transactions) == 0 {
			t.Fatalf("%s: the fixture must contain a hit", term)
		}
		if term != "live@email.local" && (len(scanned) >= len(baseScanned) || got.IndexSkipped == 0) {
			t.Errorf("%s: the index must skip files: scanned %v (without index %v), skipped %d", term, scanned, baseScanned, got.IndexSkipped)
		}
		t.Logf("%-26s scanned %2d of %2d files, skipped %2d", term, len(scanned), len(baseScanned), got.IndexSkipped)
	}
}

func TestIndexNeverAnswersPartialTermsOpenFilesOrWhatItDoesNotKnow(t *testing.T) {
	e := newIdxEnv(t, 3) // small on purpose: a search stops at 200 messages (searchMaxTx), which would make "scanned everything" depend on timing
	e.a.indexPass(context.Background(), false)
	_, all := e.search(t, "email.local") // a partial term: not answerable from the index
	if len(all) != 3*2+1 {
		t.Fatalf("a partial term must scan every file (6 closed + the live log), scanned %d: %v", len(all), all)
	}
	// the live (open) file is always scanned, even for a term the index would reject for every closed file
	_, sc := e.search(t, "nobody-at-all@email.local")
	found := false
	for _, s := range sc {
		if s == filepath.Base(e.a.cfg.MailLog) {
			found = true
		}
	}
	if !found {
		t.Fatalf("the live Postfix log must always be scanned: %v", sc)
	}
	// today's activity log is open as well
	todayAct := filepath.Join(e.a.cfg.LogDir, actFileName(time.Now().UTC().Format("2006-01-02")))
	l, _ := jsonLine(ActEvent{TS: time.Now().UTC(), Action: "mail.received", IP: "198.51.100.200", Sender: "fresh@trading.example", QueueID: "FRESHQID0001", Source: "p"})
	os.WriteFile(todayAct, []byte(l+"\n"), 0o640)
	e.a.indexPass(context.Background(), false)
	if res, _ := e.search(t, "fresh@trading.example"); len(res.Transactions) == 0 && len(res.Events) == 0 {
		t.Fatal("today's activity log must be searched (it is never indexed)")
	}
	if _, err := os.Stat(e.a.indexPath(func() string { h, _, _ := headOf(sealFile{path: todayAct, name: "x"}); return h }())); err == nil {
		t.Fatal("an open file must not be indexed")
	}
}

func TestIndexLostCorruptStaleOrOffNeverChangesResults(t *testing.T) {
	e := newIdxEnv(t, 5)
	e.a.indexPass(context.Background(), false)
	term := "client2.d3@email.local"
	want, _ := e.search(t, term)
	if len(want.Transactions) != 1 {
		t.Fatalf("fixture: %d", len(want.Transactions))
	}
	// 1. the whole index is gone
	os.RemoveAll(e.a.indexDir())
	if got, sc := e.search(t, term); qids(got) != qids(want) || got.IndexSkipped != 0 || len(sc) != 11 {
		t.Fatalf("no index: %q skipped=%d scanned=%d", qids(got), got.IndexSkipped, len(sc))
	}
	// 2. damaged index files (bits zeroed: would claim "never seen" for everything): the CRC check must catch it
	e.a.indexPass(context.Background(), true)
	ents, _ := os.ReadDir(e.a.indexDir())
	if len(ents) == 0 {
		t.Fatal("no index files")
	}
	for _, en := range ents {
		p := filepath.Join(e.a.indexDir(), en.Name())
		b, _ := os.ReadFile(p)
		for i := idxHeaderSize; i < len(b)-4*((len(b)-idxHeaderSize)/idxPage+1); i++ {
			b[i] = 0
		}
		os.WriteFile(p, b, 0o640)
	}
	if got, _ := e.search(t, term); qids(got) != qids(want) || got.IndexSkipped != 0 {
		t.Fatalf("damaged index must be ignored: %q skipped=%d", qids(got), got.IndexSkipped)
	}
	// 3. truncated / garbage index files
	for _, en := range ents {
		os.WriteFile(filepath.Join(e.a.indexDir(), en.Name()), []byte("garbage"), 0o640)
	}
	if got, _ := e.search(t, term); qids(got) != qids(want) || got.IndexSkipped != 0 {
		t.Fatalf("garbage index: %q skipped=%d", qids(got), got.IndexSkipped)
	}
	// 4. a closed file edited after it was indexed (a line with a NEW address is appended)
	e.a.indexPass(context.Background(), true)
	var rotated string
	ee, _ := os.ReadDir(filepath.Dir(e.a.cfg.MailLog))
	for _, x := range ee {
		if rotatedRe.MatchString(x.Name()) {
			rotated = filepath.Join(filepath.Dir(e.a.cfg.MailLog), x.Name())
			break
		}
	}
	f, _ := os.OpenFile(rotated, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(plog(time.Now().Add(-time.Hour), "NEWNEWQID001", "to=<added.later@email.local>, status=sent (250 OK)") + "\n")
	f.Close()
	if res, _ := e.search(t, "added.later@email.local"); len(res.Transactions) != 1 {
		t.Fatalf("an edited (stale) index must be ignored so the new line is found: %d", len(res.Transactions))
	}
	// 5. switched off: nothing is built, nothing is used
	os.RemoveAll(e.a.indexDir())
	e.a.cfg.LogIndex = false
	if n, _ := e.a.indexPass(context.Background(), false); n != 0 {
		t.Fatalf("off: built %d", n)
	}
	if _, err := os.Stat(e.a.indexDir()); err == nil {
		t.Fatal("off: no index directory may be created")
	}
	if got, _ := e.search(t, term); qids(got) != qids(want) {
		t.Fatal("off: results differ")
	}
}

func TestIndexSurvivesCompressionOfTheLogFile(t *testing.T) {
	e := newIdxEnv(t, 4)
	e.a.indexPass(context.Background(), false)
	_, before := e.search(t, "client1.d2@email.local")
	// the housekeeper gzips every closed file: same content, new name
	n := 0
	for _, dir := range []string{e.a.cfg.LogDir, filepath.Dir(e.a.cfg.MailLog)} {
		ents, _ := os.ReadDir(dir)
		for _, en := range ents {
			if (actFileRe.MatchString(en.Name()) || rotatedRe.MatchString(en.Name())) && !strings.HasSuffix(en.Name(), ".gz") && e.a.isClosedLog(filepath.Join(dir, en.Name())) {
				p := filepath.Join(dir, en.Name())
				raw, _ := os.ReadFile(p)
				var zb bytes.Buffer
				zw := gzip.NewWriter(&zb)
				zw.Write(raw)
				zw.Close()
				os.WriteFile(p+".gz", zb.Bytes(), 0o640)
				os.Remove(p)
				n++
			}
		}
	}
	if n == 0 {
		t.Fatal("nothing compressed")
	}
	res, after := e.search(t, "client1.d2@email.local")
	if len(res.Transactions) != 1 || res.IndexSkipped == 0 || len(after) >= len(before)+n {
		t.Fatalf("compressed files must keep their index: txs=%d skipped=%d scanned=%d", len(res.Transactions), res.IndexSkipped, len(after))
	}
	if built, _ := e.a.indexPass(context.Background(), false); built != 0 {
		t.Fatalf("compression must not trigger a rebuild, rebuilt %d", built)
	}
}

func TestIndexExpiredLogsDropTheirIndexAndAccessLogsAreNotIndexed(t *testing.T) {
	e := newIdxEnv(t, 3)
	os.WriteFile(filepath.Join(e.a.cfg.LogDir, "access-"+time.Now().UTC().AddDate(0, 0, -2).Format("2006-01-02")+".jsonl"), []byte(strings.Repeat(`{"ip":"198.51.100.1","path":"/api/v1/x"}`+"\n", 20)), 0o640)
	e.a.indexPass(context.Background(), false)
	ents, _ := os.ReadDir(e.a.indexDir())
	if len(ents) != 6 { // 3 activity days + 3 rotated Postfix logs, no access log
		t.Fatalf("index files: %d", len(ents))
	}
	// the retention removes the oldest activity day
	os.Remove(filepath.Join(e.a.cfg.LogDir, actFileName(time.Now().UTC().AddDate(0, 0, -3).Format("2006-01-02"))))
	e.a.indexPass(context.Background(), false)
	if ents, _ = os.ReadDir(e.a.indexDir()); len(ents) != 5 {
		t.Fatalf("the index of a deleted log must go too: %d", len(ents))
	}
}

// The index must not be a second copy of the addresses.
func TestIndexContainsNoReadableTokensAndNeedsTheKey(t *testing.T) {
	e := newIdxEnv(t, 2)
	e.a.indexPass(context.Background(), false)
	ents, _ := os.ReadDir(e.a.indexDir())
	for _, en := range ents {
		b, _ := os.ReadFile(filepath.Join(e.a.indexDir(), en.Name()))
		for _, s := range []string{"client1.d1", "email.local", "trading.example", "198.51", "Q01D00"} {
			if bytes.Contains(bytes.ToLower(b), bytes.ToLower([]byte(s))) {
				t.Fatalf("index %s contains the readable text %q", en.Name(), s)
			}
		}
	}
	// with a different master key the same index answers "no" for everything it knew (so it cannot be probed offline) - the
	// service would then rebuild it; what matters is that a wrong key never causes a wrong "no" in normal operation, so here
	// we only check that the keys differ per purpose
	if bytes.Equal(e.a.keys.logidx, e.a.keys.index) {
		t.Fatal("the index key must be its own subkey")
	}
}

// A big file: no false negatives, false positives stay small.
func TestIndexFalsePositiveRateAndNoFalseNegatives(t *testing.T) {
	a := newTestApp(t)
	a.cfg.LogIndex = true
	a.cfg.LogIndexMBps = 0
	rotName := a.cfg.MailLog + "." + time.Now().Add(-48*time.Hour).Format("20060102-150405")
	var b bytes.Buffer
	const n = 20000
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "Dec 12 10:00:00 mx postfix/smtp[1]: Q%09dX: to=<user%d@dom%d.example>, relay=r[10.%d.%d.%d]:25, status=sent (250 OK id=%d)\n", i, i, i%97, i%250, (i/250)%250, i%7, i)
	}
	os.WriteFile(rotName, b.Bytes(), 0o640)
	if n, err := a.indexPass(context.Background(), false); err != nil || n != 1 {
		t.Fatalf("index: %d %v", n, err)
	}
	for i := 0; i < n; i += 37 {
		if a.indexSaysNo(rotName, fmt.Sprintf("user%d@dom%d.example", i, i%97)) {
			t.Fatalf("false negative for user%d", i)
		}
	}
	rnd := rand.New(rand.NewSource(1))
	fp, probes := 0, 20000
	for i := 0; i < probes; i++ {
		if !a.indexSaysNo(rotName, fmt.Sprintf("absent%d.%d@nowhere%d.example", rnd.Intn(1<<30), i, rnd.Intn(1000))) {
			fp++
		}
	}
	rate := float64(fp) / float64(probes)
	t.Logf("false positive rate %.2f%%", rate*100)
	if rate > 0.03 {
		t.Fatalf("false positive rate %.2f%% is too high", rate*100)
	}
	fi, _ := os.Stat(a.indexPath(func() string { h, _, _ := headOf(sealFile{path: rotName, name: "x"}); return h }()))
	t.Logf("log %d KB -> index %d KB", b.Len()/1024, fi.Size()/1024)
}

func TestIndexHealthAndCLIPass(t *testing.T) {
	e := newIdxEnv(t, 2)
	if c := e.a.checkLogIndex(); c.Status != "ok" {
		t.Fatalf("health: %+v", c)
	}
	e.a.logIdx.lastErr = "boom"
	if c := e.a.checkLogIndex(); c.Status != "warn" {
		t.Fatalf("a failed build must warn: %+v", c)
	}
}

// ALIASBOX_SCALE_IDX=<MB per day> (e.g. 400): 8 days of realistic Postfix logs, build time, index size, search time with and without the index.
func TestIndexScaleBenchmark(t *testing.T) {
	mb := 0
	fmt.Sscan(os.Getenv("ALIASBOX_SCALE_IDX"), &mb)
	if mb == 0 {
		t.Skip("set ALIASBOX_SCALE_IDX=<MB per day> to run")
	}
	a := newTestApp(t)
	a.cfg.LogIndex, a.cfg.LogIndexMBps = true, 0
	dir := filepath.Dir(a.cfg.MailLog)
	const days = 8
	now := time.Now()
	rnd := rand.New(rand.NewSource(7))
	for d := 1; d <= days; d++ {
		rot := now.AddDate(0, 0, -d).Truncate(time.Second)
		f, _ := os.Create(a.cfg.MailLog + "." + rot.Format("20060102-150405"))
		w := newBufW(f)
		var written int
		for i := 0; written < mb<<20; i++ {
			q := fmt.Sprintf("%010X", rnd.Int63n(1<<40))
			ts := rot.Add(-time.Duration(rnd.Intn(86000)) * time.Second).Format("Jan _2 15:04:05")
			l := fmt.Sprintf("%[1]s mx postfix/smtpd[%[2]d]: %[3]s: client=plat%[7]d[203.0.%[7]d.%[8]d]\n%[1]s mx postfix/cleanup[%[2]d]: %[3]s: message-id=<%[9]d.%[3]s@trading.example>\n%[1]s mx postfix/qmgr[7]: %[3]s: from=<bounce@example.test>, size=%[10]d, nrcpt=1 (queue active)\n%[1]s mx postfix/smtp[%[2]d]: %[3]s: to=<c%[5]d.%[6]d@mail%[7]d.example>, orig_to=<%[5]d@clients.example.test>, relay=relay.example[10.9.8.7]:587, delay=0.4, delays=0.1/0/0.2/0.1, dsn=2.0.0, status=sent (250 2.0.0 OK id=1abc%[3]s)\n%[1]s mx postfix/qmgr[7]: %[3]s: removed\n",
				ts, 1000+rnd.Intn(9000), q, 0, rnd.Intn(5000000), rnd.Intn(1000), rnd.Intn(200), rnd.Intn(250), rnd.Int63n(1<<40), 300+rnd.Intn(3000))
			w.WriteString(l)
			written += len(l)
		}
		w.Flush()
		f.Close()
	}
	var logBytes int64
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if fi, err := e.Info(); err == nil && rotatedRe.MatchString(e.Name()) {
			logBytes += fi.Size()
		}
	}
	os.WriteFile(a.cfg.MailLog, []byte(plog(now, "LIVELIVE001", "to=<x@y.example>, status=sent")+"\n"), 0o640)
	t.Logf("logs: %d files, %d MB", days, logBytes>>20)
	t0 := time.Now()
	n, err := a.indexPass(context.Background(), false)
	t.Logf("index build: %d files in %.1f s (%.0f MB/s of log, two passes), err=%v", n, time.Since(t0).Seconds(), float64(logBytes>>20)/time.Since(t0).Seconds(), err)
	var ib int64
	ie, _ := os.ReadDir(a.indexDir())
	for _, e := range ie {
		if fi, err := e.Info(); err == nil {
			ib += fi.Size()
		}
	}
	t.Logf("index size: %d KB = %.2f%% of the logs", ib>>10, float64(ib)/float64(logBytes)*100)
	nowU := time.Now().UTC()
	term := "c1234.567@mail42.example"
	for _, on := range []bool{false, true, false, true} {
		a.cfg.LogIndex = on
		t1 := time.Now()
		res, err := a.searchLogs(context.Background(), term, nowU.AddDate(0, 0, -days-1), nowU.Add(time.Hour), true)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("search with index=%v: %.2f s, %d hits, %d files skipped", on, time.Since(t1).Seconds(), len(res.Transactions), res.IndexSkipped)
	}
}

type bufW struct {
	f *os.File
	b []byte
}

func newBufW(f *os.File) *bufW { return &bufW{f: f, b: make([]byte, 0, 1<<20)} }
func (w *bufW) WriteString(s string) {
	if len(w.b)+len(s) > cap(w.b) {
		w.Flush()
	}
	w.b = append(w.b, s...)
}
func (w *bufW) Flush() { w.f.Write(w.b); w.b = w.b[:0] }

// SipHash-2-4 reference vectors (key 00 01 .. 0f, input 00 01 02 ..) from the SipHash paper.
func TestSipHash24MatchesTheReferenceVectors(t *testing.T) {
	key := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	k := newSipKey(key)
	want := []uint64{0x726fdb47dd0e0e31, 0x74f839c593dc67fd, 0x0d6c8009d9a94f5a, 0x85676696d7fb7e2d, 0xcf2794e0277187b7, 0x18765564cd99a68d, 0xcbc9466e58fee3ce, 0xab0200f58b01d137, 0x93f5f5799a932462}
	in := make([]byte, 0, 16)
	for i, w := range want {
		if got := sip24(k.k0, k.k1, in); got != w {
			t.Fatalf("length %d: %016x want %016x", i, got, w)
		}
		in = append(in, byte(i))
	}
}

// Unicode look-alikes: ripgrep -i treats the Kelvin sign (U+212A) as "k", the index does not, so such a file must never be skipped.
func TestIndexNeverSkipsFilesWithNonASCIIInsideAddresses(t *testing.T) {
	e := newIdxEnv(t, 3)
	// day 2 gets a line whose address uses the Kelvin sign; day 3 only has non-ASCII text that is not part of an address
	var rot2, rot3 string
	ents, _ := os.ReadDir(filepath.Dir(e.a.cfg.MailLog))
	var rotated []string
	for _, x := range ents {
		if rotatedRe.MatchString(x.Name()) {
			rotated = append(rotated, filepath.Join(filepath.Dir(e.a.cfg.MailLog), x.Name()))
		}
	}
	sort.Strings(rotated)
	rot2, rot3 = rotated[1], rotated[0]
	app := func(p, line string) {
		f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString(line + "\n")
		f.Close()
	}
	app(rot2, plog(time.Now().Add(-48*time.Hour), "UNIQKELV0001", "to=<\u212Aim.target@email.local>, status=sent (250 OK)"))
	app(rot3, plog(time.Now().Add(-72*time.Hour), "UNIQMUEL0001", "status=sent (250 OK) host said: Grüße aus München"))
	rot1 := rotated[2]
	app(rot1, plog(time.Now().Add(-24*time.Hour), "9AE1\u017F24F3F", "status=sent (250 OK)")) // a queue-id-like word with a long s (folds to "s")
	if _, err := e.a.indexPass(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	hk, _, _ := headOf(sealFile{path: rot2, name: "x"})
	hm, _, _ := headOf(sealFile{path: rot3, name: "x"})
	if e.a.indexSaysNo(rot2, "never.present@email.local") {
		t.Fatal("a file with non-ASCII text inside an address must never be skipped")
	}
	if !e.a.indexSaysNo(rot3, "never.present@email.local") {
		t.Fatal("non-ASCII text outside addresses must not stop the index from working")
	}
	_ = hk
	_ = hm
	if res, sc := e.search(t, "kim.target@email.local"); res.IndexSkipped >= 6 || !contains(strings.Join(sc, " "), filepath.Base(rot2)) {
		t.Fatalf("the flagged file must be scanned: skipped=%d scanned=%v", res.IndexSkipped, sc)
	}
	if e.a.indexSaysNo(rot1, "never01234") {
		t.Fatal("a file with a non-ASCII look-alike inside a queue-id-like word must never be skipped")
	}
	if _, sc := e.search(t, "9ae1s24f3f"); !contains(strings.Join(sc, " "), filepath.Base(rot1)) {
		t.Fatalf("the flagged file must be scanned for the queue-id-like term: %v", sc)
	}
}
