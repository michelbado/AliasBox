package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// Postfix log lines are either "Dec 12 05:42:02 host postfix/smtp[123]: ..." (traditional) or start with an
// RFC 3339 timestamp. Both are understood.
var traditionalTS = regexp.MustCompile(`^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}:\d{2}:\d{2})`)

func parseLogTS(line string) (time.Time, bool) {
	if len(line) > 20 && line[4] == '-' && line[10] == 'T' {
		end := strings.IndexByte(line, ' ')
		if end > 0 {
			if t, err := time.Parse(time.RFC3339Nano, line[:end]); err == nil {
				return t, true
			}
		}
	}
	m := traditionalTS.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, false
	}
	now := time.Now()
	t, err := time.ParseInLocation("2006 Jan 2 15:04:05", now.Format("2006")+" "+m[1]+" "+m[2]+" "+m[3], time.Local)
	if err != nil {
		return time.Time{}, false
	}
	if t.After(now.Add(24 * time.Hour)) { // December log read in January
		t = t.AddDate(-1, 0, 0)
	}
	return t, true
}

var (
	statusRe = regexp.MustCompile(`\bstatus=(sent|deferred|bounced|expired)\b`)
	qidRe    = regexp.MustCompile(`postfix/[\w/-]+\[\d+\]: ([0-9A-Za-z]{8,20}): `)
)

// classify turns a Postfix delivery line into a counter name ("" = not a delivery result).
func classifyMailLine(line string) string {
	m := statusRe.FindStringSubmatch(line)
	if m == nil {
		return ""
	}
	switch m[1] {
	case "sent":
		if strings.Contains(line, "postfix/discard[") {
			return "mail.discarded"
		}
		return "mail.relayed"
	case "deferred":
		return "mail.deferred"
	default:
		return "mail.failed"
	}
}

// tailMailLog follows the Postfix log (surviving rotation) and feeds the dashboard counters.
func (a *App) tailMailLog(ctx context.Context) {
	var f *os.File
	var rd *bufio.Reader
	var pending string
	var off int64
	first := true
	closeF := func() {
		if f != nil {
			f.Close()
			f, rd, pending = nil, nil, ""
		}
	}
	defer closeF()
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		st, err := os.Stat(a.cfg.MailLog)
		if err != nil {
			closeF()
			continue
		}
		if f != nil {
			if cur, e2 := f.Stat(); e2 != nil || !os.SameFile(cur, st) || st.Size() < off {
				closeF() // rotated or truncated
				first = false
			}
		}
		if f == nil {
			nf, err := os.Open(a.cfg.MailLog)
			if err != nil {
				continue
			}
			f, rd, off = nf, bufio.NewReaderSize(nf, 256*1024), 0
			if first && st.Size() > 32<<20 { // prime from the last 32 MB only
				off = st.Size() - 32<<20
				f.Seek(off, io.SeekStart)
				rd.Reset(f)
				rd.ReadString('\n') // drop partial line
			}
			first = false
		}
		for {
			s, err := rd.ReadString('\n')
			off += int64(len(s))
			if err != nil { // partial line at EOF: keep for next tick
				pending += s
				break
			}
			line := strings.TrimRight(pending+s, "\r\n")
			pending = ""
			if a.isFailureNotice(line) {
				continue // Postfix's own failure notice to the envelope address: not mail of a client, must not count as relayed/discarded
			}
			if c := classifyMailLine(line); c != "" {
				if ts, ok := parseLogTS(line); ok {
					a.cnt.AddAt(ts, c)
				}
			}
		}
	}
}

// isFailureNotice: a delivery line whose recipient is the envelope address (ALIASBOX_ENVELOPE_FROM), i.e. a failure notice.
func (a *App) isFailureNotice(line string) bool {
	return a.cfg.EnvelopeFrom != "" && strings.Contains(strings.ToLower(line), "to=<"+a.cfg.EnvelopeFrom+">")
}
