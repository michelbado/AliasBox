package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// HTTP access log: one JSON line per request in LOG_DIR/access-YYYY-MM-DD.jsonl (UTC days), kept and compressed
// like the activity logs. It records who (IP, authenticated actor), what (method + path) and how it went
// (status, duration, bytes). It never records the query string, headers, cookies or bodies: search terms and
// e-mail addresses travel there. Responses with status >= 500 are also written to the service log (journald).

type accessEvent struct {
	TS     time.Time `json:"ts"`
	IP     string    `json:"ip"`
	Actor  string    `json:"actor,omitempty"`
	Method string    `json:"method"`
	Path   string    `json:"path"`
	Status int       `json:"status"`
	MS     int64     `json:"ms"`
	Bytes  int64     `json:"bytes"`
}

var accessFileRe = regexp.MustCompile(`^access-(\d{4}-\d{2}-\d{2})\.jsonl(\.gz)?$`)

type AccessLog struct {
	dir  string
	ch   chan accessEvent
	stop chan struct{}
	done chan struct{}
	f    *os.File
	w    *bufio.Writer
	day  string
}

func newAccessLog(dir string) *AccessLog {
	l := &AccessLog{dir: dir, ch: make(chan accessEvent, 10000), stop: make(chan struct{}), done: make(chan struct{})}
	go l.run()
	return l
}

func (l *AccessLog) Log(e accessEvent) {
	select {
	case l.ch <- e:
	default:
		metrics.accessDropped.Add(1) // never slow a request down because the disk is slow
	}
}

func (l *AccessLog) Close() { close(l.stop); <-l.done }

func (l *AccessLog) write(e accessEvent) {
	day := e.TS.Format("2006-01-02")
	if day != l.day {
		if l.w != nil {
			l.w.Flush()
			l.f.Close()
			l.w, l.f = nil, nil
		}
		f, err := os.OpenFile(filepath.Join(l.dir, "access-"+day+".jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o640)
		if err != nil {
			l.failed(fmt.Errorf("open: %w", err))
			l.day = day // do not retry on every request
			return
		}
		l.f, l.w, l.day = f, bufio.NewWriterSize(f, 32*1024), day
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

// failed: see ActLog.failed.
func (l *AccessLog) failed(err error) {
	metrics.accessWriteErrors.Add(1)
	now := time.Now().Unix()
	if now-metrics.accessWriteErrAt.Swap(now) > 30 {
		log.Printf("access log write failed (lines are being lost until this is fixed, check the disk): %v", err)
	}
	if l.f != nil {
		l.f.Close()
	}
	l.w, l.f, l.day = nil, nil, ""
}

func (l *AccessLog) run() {
	defer close(l.done)
	flush := time.NewTicker(500 * time.Millisecond)
	defer flush.Stop()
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

// accessInfo is filled in by route() once the caller is authenticated.
type accessInfo struct{ actor string }

type accessKey struct{}

func setActor(r *http.Request, actor string) {
	if ai, ok := r.Context().Value(accessKey{}).(*accessInfo); ok {
		ai.actor = actor
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = 200
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// withAccessLog wraps the whole HTTP handler: access log, status-class counters, 5xx lines in the service log.
func (a *App) withAccessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ai := &accessInfo{}
		r = r.WithContext(context.WithValue(r.Context(), accessKey{}, ai))
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = 200
		}
		metrics.countHTTP(rec.status)
		path := r.URL.Path
		if len(path) > 200 {
			path = path[:200]
		}
		path = strings.Map(func(c rune) rune {
			if c < 0x20 || c == 0x7f {
				return '?'
			}
			return c
		}, path)
		ev := accessEvent{TS: start.UTC(), IP: a.clientIP(r), Actor: ai.actor, Method: r.Method, Path: path,
			Status: rec.status, MS: time.Since(start).Milliseconds(), Bytes: rec.bytes}
		if a.acc != nil {
			a.acc.Log(ev)
		}
		if rec.status >= 500 {
			log.Printf("http %d %s %s from %s in %dms", rec.status, r.Method, path, ev.IP, ev.MS)
		}
	})
}
