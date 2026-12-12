package main

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ActEvent is one policy decision (who sent what to which mask). Written as JSON lines to
// LOG_DIR/activity-YYYY-MM-DD.jsonl (UTC days) so it can be searched with ripgrep like the Postfix log.
type ActEvent struct {
	TS      time.Time `json:"ts"`
	Action  string    `json:"action"`
	IP      string    `json:"ip,omitempty"`
	Source  string    `json:"source,omitempty"`
	Sender  string    `json:"sender,omitempty"`
	Alias   string    `json:"alias,omitempty"`
	Client  string    `json:"client,omitempty"`
	QueueID string    `json:"queue_id,omitempty"`
	Reason  string    `json:"reason,omitempty"`
	Size    int64     `json:"size,omitempty"`
	Rcpts   int       `json:"rcpts,omitempty"`
}

type ActLog struct {
	dir  string
	ch   chan ActEvent
	stop chan struct{}
	done chan struct{}
	cnt  *Counters
	f    *os.File
	w    *bufio.Writer
	day  string
}

func newActLog(dir string, cnt *Counters) *ActLog {
	l := &ActLog{dir: dir, ch: make(chan ActEvent, 50000), stop: make(chan struct{}), done: make(chan struct{}), cnt: cnt}
	go l.run()
	return l
}

func (l *ActLog) Log(e ActEvent) {
	e.TS = time.Now().UTC()
	l.cnt.Add(e.Action)
	select {
	case l.ch <- e:
	default:
		metrics.actDropped.Add(1)
		log.Printf("activity log buffer full, dropping %s", e.Action) // never block the mail path
	}
}

func (l *ActLog) Close() { close(l.stop); <-l.done }

func actFileName(day string) string { return "activity-" + day + ".jsonl" }

func (l *ActLog) write(e ActEvent) {
	day := e.TS.Format("2006-01-02")
	if day != l.day {
		l.rotate(day)
	}
	if l.w == nil {
		return
	}
	b, _ := json.Marshal(e)
	if _, err := l.w.Write(b); err != nil {
		l.failed(err)
		return
	}
	if err := l.w.WriteByte('\n'); err != nil {
		l.failed(err)
	}
}

// failed records a write error (disk full, read-only, I/O error), reports it at most every 30 s and drops the file handle so the
// next event reopens the file: the log recovers by itself when space is freed. Mail never waits for the log.
func (l *ActLog) failed(err error) {
	metrics.actWriteErrors.Add(1)
	now := time.Now().Unix()
	if now-metrics.actWriteErrAt.Swap(now) > 30 {
		log.Printf("activity log write failed (events are being lost until this is fixed, check the disk): %v", err)
	}
	if l.f != nil {
		l.f.Close()
	}
	l.w, l.f, l.day = nil, nil, ""
}

func (l *ActLog) rotate(day string) {
	if l.w != nil {
		l.w.Flush()
		l.f.Sync()
		l.f.Close()
		l.w, l.f = nil, nil
	}
	f, err := os.OpenFile(filepath.Join(l.dir, actFileName(day)), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
	if err != nil {
		l.failed(fmt.Errorf("open: %w", err))
		return
	}
	l.f, l.w, l.day = f, bufio.NewWriterSize(f, 64*1024), day
}

func (l *ActLog) run() {
	defer close(l.done)
	flush := time.NewTicker(250 * time.Millisecond)
	defer flush.Stop()
	syncT := time.NewTicker(2 * time.Second)
	defer syncT.Stop()
	for {
		select {
		case e := <-l.ch:
			l.write(e)
		case <-flush.C:
			if l.w != nil {
				if err := l.w.Flush(); err != nil {
					l.failed(err)
				}
			}
		case <-syncT.C:
			if l.f != nil {
				if err := l.f.Sync(); err != nil {
					l.failed(err)
				}
			}
		case <-l.stop:
			for {
				select {
				case e := <-l.ch:
					l.write(e)
				default:
					if l.w != nil {
						l.w.Flush()
						l.f.Sync()
						l.f.Close()
					}
					return
				}
			}
		}
	}
}

var actFileRe = regexp.MustCompile(`^activity-(\d{4}-\d{2}-\d{2})\.jsonl(\.gz)?$`)

// maintainMailLogs compresses rotated Postfix logs older than compressAfter days and deletes those older than retention.
// Recent days stay uncompressed on purpose: ripgrep reads plain text ~10x faster than gzip.
func maintainMailLogs(mailLog string, compressAfterDays, retainDays int) {
	dir, base := filepath.Split(mailLog)
	if dir == "" {
		dir = "."
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		m := rotatedRe.FindStringSubmatch(e.Name())
		if m == nil || m[1] != base {
			continue
		}
		at, err := time.ParseInLocation("20060102-150405", m[2], time.Local)
		if err != nil {
			continue
		}
		p := filepath.Join(dir, e.Name())
		age := time.Since(at)
		switch {
		case age > time.Duration(retainDays)*24*time.Hour:
			os.Remove(p)
		case m[3] == "" && age > time.Duration(compressAfterDays)*24*time.Hour:
			if err := gzipFile(p); err != nil {
				log.Printf("compress %s: %v", p, err)
			}
		}
	}
}

// maintainActLogs compresses finished days and deletes files older than the retention.
func maintainActLogs(dir string, retainDays, compressAfterDays int) {
	today := time.Now().UTC().Format("2006-01-02")
	ents, _ := os.ReadDir(dir)
	cutoff := time.Now().UTC().AddDate(0, 0, -retainDays).Format("2006-01-02")
	for _, e := range ents {
		m := actFileRe.FindStringSubmatch(e.Name())
		if m == nil {
			m = accessFileRe.FindStringSubmatch(e.Name()) // the HTTP access log is kept and compressed the same way
		}
		if m == nil {
			continue
		}
		p := filepath.Join(dir, e.Name())
		switch {
		case m[1] < cutoff:
			os.Remove(p)
		case m[2] == "" && m[1] < time.Now().UTC().AddDate(0, 0, -compressAfterDays).Format("2006-01-02") && m[1] < today:
			if err := gzipFile(p); err != nil {
				log.Printf("compress %s: %v", p, err)
			}
		}
	}
}

func gzipFile(p string) error {
	in, err := os.Open(p)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(p+".gz.tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(out)
	if _, err := io.Copy(zw, in); err != nil {
		out.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	out.Close()
	if err := os.Rename(p+".gz.tmp", p+".gz"); err != nil {
		return err
	}
	return os.Remove(p)
}

// readTail returns up to maxLines newest lines of the newest files (newest first), for the "recent activity" view.
func readRecent(dir string, maxLines int, keep func(ActEvent) bool) []ActEvent {
	ents, _ := os.ReadDir(dir)
	var days []string
	for _, e := range ents {
		if m := actFileRe.FindStringSubmatch(e.Name()); m != nil {
			days = append(days, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(days)))
	var out []ActEvent
	for _, name := range days {
		var lines []string
		if err := scanFile(filepath.Join(dir, name), func(line string) bool { lines = append(lines, line); return true }); err != nil {
			continue
		}
		for i := len(lines) - 1; i >= 0; i-- {
			var e ActEvent
			if json.Unmarshal([]byte(lines[i]), &e) != nil || (keep != nil && !keep(e)) {
				continue
			}
			out = append(out, e)
			if len(out) >= maxLines {
				return out
			}
		}
	}
	return out
}

// scanFile calls fn for each line of a plain or .gz file until fn returns false.
func scanFile(path string, fn func(string) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer zr.Close()
		r = zr
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		if !fn(sc.Text()) {
			return nil
		}
	}
	return sc.Err()
}

// ---------- hourly counters for the dashboard ----------

type Counters struct {
	mu  sync.Mutex
	m   map[int64]map[string]int64 // hour start (unix) -> action -> count
	tot map[string]int64           // since process start (monotonic, for /metrics)
}

func newCounters() *Counters {
	return &Counters{m: map[int64]map[string]int64{}, tot: map[string]int64{}}
}

// Totals returns a copy of the counts since the process started.
func (c *Counters) Totals() map[string]int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int64, len(c.tot))
	for k, v := range c.tot {
		out[k] = v
	}
	return out
}

func (c *Counters) Add(action string) { c.AddAt(time.Now(), action) }

func (c *Counters) AddAt(t time.Time, action string) {
	h := t.Truncate(time.Hour).Unix()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m[h] == nil {
		c.m[h] = map[string]int64{}
	}
	c.m[h][action]++
	c.tot[action]++
	for k := range c.m {
		if k < h-26*3600 {
			delete(c.m, k)
		}
	}
}

// Since sums the last d of activity (hour-granular).
func (c *Counters) Since(d time.Duration) map[string]int64 {
	from := time.Now().Add(-d).Truncate(time.Hour).Unix()
	out := map[string]int64{}
	c.mu.Lock()
	defer c.mu.Unlock()
	for h, m := range c.m {
		if h >= from {
			for k, v := range m {
				out[k] += v
			}
		}
	}
	return out
}
