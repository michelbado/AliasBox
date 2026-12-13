package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// metrics holds the process-wide counters exported by /metrics and shown on the health page.
// Plain atomics: they are touched on the mail path and must cost nothing.
var metrics Metrics

var startedAt = time.Now()

type Metrics struct {
	http          [6]atomic.Int64 // index = status/100 (1..5), 0 = other
	accessDropped atomic.Int64
	actDropped    atomic.Int64
	// Writes the log files refused (disk full, read-only, I/O error): the lines in the buffer at that moment are lost.
	actWriteErrors    atomic.Int64
	actWriteErrAt     atomic.Int64 // unix seconds of the last one
	accessWriteErrors atomic.Int64
	accessWriteErrAt  atomic.Int64
	auditFailures     atomic.Int64
	auditSuppressed   atomic.Int64 // failed/blocked logins not written to the audit because of the flood limit
	loginFailed       atomic.Int64
	alertsSent        atomic.Int64
	alertsFailed      atomic.Int64
	mapLat            Hist // socketmap lookups (Postfix -> alias -> destinations)
	mapErrors         atomic.Int64
	polLat            Hist // policy decisions
	polErrors         atomic.Int64
}

func (m *Metrics) countHTTP(status int) {
	c := status / 100
	if c < 1 || c > 5 {
		c = 0
	}
	m.http[c].Add(1)
}

// Hist is a lock-free latency histogram with Prometheus-style cumulative buckets.
var histBounds = []float64{0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1}

type Hist struct {
	b     [12]atomic.Int64 // one per bound + overflow
	count atomic.Int64
	sumNS atomic.Int64
}

func (h *Hist) Observe(d time.Duration) {
	s := d.Seconds()
	i := sort.SearchFloat64s(histBounds, s) // first bound >= s
	h.b[i].Add(1)
	h.count.Add(1)
	h.sumNS.Add(int64(d))
}

// Mean latency in milliseconds since start (0 if nothing was observed).
func (h *Hist) MeanMS() float64 {
	n := h.count.Load()
	if n == 0 {
		return 0
	}
	return float64(h.sumNS.Load()) / float64(n) / 1e6
}

// ---------- host/process facts shared by /metrics and the health page ----------

type diskInfo struct {
	Free  uint64 `json:"free_bytes"`
	Total uint64 `json:"total_bytes"`
	Err   string `json:"error,omitempty"`
}

func diskUsage(path string) diskInfo {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return diskInfo{Err: "unavailable"}
	}
	return diskInfo{Free: st.Bavail * uint64(st.Bsize), Total: st.Blocks * uint64(st.Bsize)}
}

func (d diskInfo) pctFree() float64 {
	if d.Total == 0 {
		return 0
	}
	return float64(d.Free) / float64(d.Total) * 100
}

func (a *App) dbSize() int64 {
	var n int64
	for _, suf := range []string{"", "-wal", "-shm"} {
		if st, err := os.Stat(filepath.Join(a.cfg.DataDir, "aliasbox.db"+suf)); err == nil {
			n += st.Size()
		}
	}
	return n
}

func goroutines() int { return runtime.NumGoroutine() }

func heapAlloc() uint64 {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

func openFDs() int {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(ents)
}

// relayFailure1h = share of relay outcomes in the last hour that were not a clean delivery (hour-granular).
func (a *App) relayFailure1h() (ratio float64, outcomes int64) {
	h := a.cnt.Since(time.Hour)
	bad := h["mail.failed"] + h["mail.deferred"]
	outcomes = bad + h["mail.relayed"]
	if outcomes == 0 {
		return 0, 0
	}
	return float64(bad) / float64(outcomes), outcomes
}

// ---------- GET /metrics (Prometheus text format; requires an API key or session with metrics:read) ----------

type prom struct{ b strings.Builder }

func (p *prom) head(name, typ, help string) {
	fmt.Fprintf(&p.b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}
func (p *prom) sample(name string, v any, labels ...string) {
	p.b.WriteString(name)
	if len(labels) > 0 {
		p.b.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				p.b.WriteByte(',')
			}
			fmt.Fprintf(&p.b, `%s="%s"`, labels[i], labels[i+1])
		}
		p.b.WriteByte('}')
	}
	fmt.Fprintf(&p.b, " %v\n", v)
}
func (p *prom) hist(name, help string, h *Hist) {
	p.head(name, "histogram", help)
	var cum int64
	for i, bound := range histBounds {
		cum += h.b[i].Load()
		p.sample(name+"_bucket", cum, "le", fmt.Sprint(bound))
	}
	p.sample(name+"_bucket", h.count.Load(), "le", "+Inf")
	p.sample(name+"_sum", float64(h.sumNS.Load())/1e9)
	p.sample(name+"_count", h.count.Load())
}

func (a *App) metricsHandler(w http.ResponseWriter, r *http.Request, pr *Principal) (any, error) {
	var p prom
	p.head("aliasbox_build_info", "gauge", "Version of the running binary.")
	p.sample("aliasbox_build_info", 1, "version", version)
	p.head("aliasbox_uptime_seconds", "gauge", "Seconds since the service started.")
	p.sample("aliasbox_uptime_seconds", int64(time.Since(startedAt).Seconds()))

	p.head("aliasbox_http_requests_total", "counter", "HTTP requests by status class.")
	for c := 1; c <= 5; c++ {
		p.sample("aliasbox_http_requests_total", metrics.http[c].Load(), "class", fmt.Sprintf("%dxx", c))
	}
	p.head("aliasbox_logins_failed_total", "counter", "Failed UI logins.")
	p.sample("aliasbox_logins_failed_total", metrics.loginFailed.Load())
	p.head("aliasbox_alert_deliveries_total", "counter", "Alert messages delivered (result=sent) or not delivered (result=failed)")
	p.sample(`aliasbox_alert_deliveries_total{result="sent"}`, metrics.alertsSent.Load())
	p.sample(`aliasbox_alert_deliveries_total{result="failed"}`, metrics.alertsFailed.Load())

	p.head("aliasbox_mail_events_total", "counter", "Mail events by action (policy decisions and Postfix delivery outcomes), since start.")
	tot := a.cnt.Totals()
	acts := make([]string, 0, len(tot))
	for k := range tot {
		acts = append(acts, k)
	}
	sort.Strings(acts)
	for _, k := range acts {
		p.sample("aliasbox_mail_events_total", tot[k], "action", k)
	}
	ratio, outcomes := a.relayFailure1h()
	p.head("aliasbox_relay_failure_ratio_1h", "gauge", "Share of relay outcomes in the last hour that were deferred or failed (hour granularity).")
	p.sample("aliasbox_relay_failure_ratio_1h", ratio)
	p.head("aliasbox_relay_outcomes_1h", "gauge", "Relay outcomes (delivered, deferred, failed) in the last hour.")
	p.sample("aliasbox_relay_outcomes_1h", outcomes)

	p.hist("aliasbox_socketmap_lookup_seconds", "Postfix alias lookups answered by AliasBox.", &metrics.mapLat)
	p.head("aliasbox_socketmap_errors_total", "counter", "Lookups answered TEMP (database error); Postfix defers those messages.")
	p.sample("aliasbox_socketmap_errors_total", metrics.mapErrors.Load())
	p.hist("aliasbox_policy_decision_seconds", "Postfix policy requests answered by AliasBox.", &metrics.polLat)
	p.head("aliasbox_policy_errors_total", "counter", "Policy requests answered with a temporary failure.")
	p.sample("aliasbox_policy_errors_total", metrics.polErrors.Load())

	p.head("aliasbox_log_dropped_total", "counter", "Log lines dropped because the writer could not keep up.")
	p.sample("aliasbox_log_dropped_total", metrics.actDropped.Load(), "log", "activity")
	p.sample("aliasbox_log_dropped_total", metrics.accessDropped.Load(), "log", "access")
	p.head("aliasbox_log_write_errors_total", "counter", "Failed writes to the log files (disk full, read-only file system, I/O error); buffered lines are lost.")
	p.sample("aliasbox_log_write_errors_total", metrics.actWriteErrors.Load(), "log", "activity")
	p.sample("aliasbox_log_write_errors_total", metrics.accessWriteErrors.Load(), "log", "access")
	p.head("aliasbox_audit_events_suppressed_total", "counter", "Failed or blocked logins not written to the audit chain because of the per-address and global limits.")
	p.sample("aliasbox_audit_events_suppressed_total", metrics.auditSuppressed.Load())
	p.head("aliasbox_audit_write_failures_total", "counter", "Failed attempts to write the admin audit chain (retried).")
	p.sample("aliasbox_audit_write_failures_total", metrics.auditFailures.Load())

	q, qerr := a.queueSnapshot()
	p.head("aliasbox_queue_up", "gauge", "1 if the Postfix queue could be read.")
	if qerr != nil {
		p.sample("aliasbox_queue_up", 0)
	} else {
		p.sample("aliasbox_queue_up", 1)
		p.head("aliasbox_queue_messages", "gauge", "Messages in the Postfix queue by queue name.")
		for _, name := range []string{"active", "deferred", "hold", "incoming"} {
			p.sample("aliasbox_queue_messages", q.Counts[name], "queue", name)
		}
		p.head("aliasbox_queue_oldest_age_seconds", "gauge", "Age of the oldest message in the Postfix queue (0 = empty).")
		p.sample("aliasbox_queue_oldest_age_seconds", q.oldestAge())
	}

	c, al := a.totals()
	p.head("aliasbox_clients", "gauge", "Clients (cached, about a minute old).")
	p.sample("aliasbox_clients", c)
	p.head("aliasbox_aliases", "gauge", "Masked addresses (cached, about a minute old).")
	p.sample("aliasbox_aliases", al)
	p.head("aliasbox_db_size_bytes", "gauge", "SQLite database including WAL.")
	p.sample("aliasbox_db_size_bytes", a.dbSize())

	p.head("aliasbox_disk_free_bytes", "gauge", "Free space for the data and log directories.")
	p.head("aliasbox_disk_total_bytes", "gauge", "Size of the file systems of the data and log directories.")
	for _, d := range []struct{ name, path string }{{"data", a.cfg.DataDir}, {"log", a.cfg.LogDir}} {
		u := diskUsage(d.path)
		p.sample("aliasbox_disk_free_bytes", u.Free, "dir", d.name)
		p.sample("aliasbox_disk_total_bytes", u.Total, "dir", d.name)
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	p.head("aliasbox_certificate_expiry_seconds", "gauge", "Seconds until the certificate expires (negative = expired). cert=web: web UI/API, cert=smtp: inbound SMTP.")
	if a.webCert != nil {
		p.sample("aliasbox_certificate_expiry_seconds", int64(time.Until(a.webCert.NotAfter()).Seconds()), "cert", "web")
	}
	if a.cfg.SMTPTLSCert != "" {
		if na, err := certNotAfterFromFile(a.cfg.SMTPTLSCert); err == nil {
			p.sample("aliasbox_certificate_expiry_seconds", int64(time.Until(na).Seconds()), "cert", "smtp")
		}
	}
	p.head("aliasbox_goroutines", "gauge", "Goroutines in the service.")
	p.sample("aliasbox_goroutines", runtime.NumGoroutine())
	p.head("aliasbox_memory_alloc_bytes", "gauge", "Go heap in use.")
	p.sample("aliasbox_memory_alloc_bytes", ms.HeapAlloc)
	p.head("aliasbox_memory_sys_bytes", "gauge", "Memory obtained from the OS by the service.")
	p.sample("aliasbox_memory_sys_bytes", ms.Sys)
	p.head("aliasbox_open_fds", "gauge", "Open file descriptors of the service (-1 if unknown).")
	p.sample("aliasbox_open_fds", openFDs())

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write([]byte(p.b.String()))
	return nil, nil
}
