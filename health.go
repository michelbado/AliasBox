package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Health has two faces:
//   - GET /healthz (public, for load balancers and uptime monitors): only {"ok":true|false} with 200/503.
//     "ok" means the pieces the mail path cannot live without work: database, socketmap, policy listener.
//   - GET /api/v1/health (permission health:read): every component with a status (ok|warn|crit) and a
//     human-readable detail. Never contains addresses, client refs or file-system paths.

type compStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | crit
	Detail string `json:"detail"`
}

type healthReport struct {
	Status     string       `json:"status"`
	CheckedAt  int64        `json:"checked_at"`
	Version    string       `json:"version"`
	UptimeSecs int64        `json:"uptime_seconds"`
	Components []compStatus `json:"components"`
}

type healthCache struct {
	mu   sync.Mutex
	at   time.Time
	full *healthReport
	ok   bool
	okAt time.Time
}

func worse(a, b string) string {
	rank := map[string]int{"ok": 0, "warn": 1, "crit": 2}
	if rank[b] > rank[a] {
		return b
	}
	return a
}

// dialAddr makes a listen address usable for a local probe (0.0.0.0 / :port -> 127.0.0.1).
func dialAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func probeTCP(addr string) (time.Duration, error) {
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", dialAddr(addr), time.Second)
	if err != nil {
		return 0, err
	}
	c.Close()
	return time.Since(t0), nil
}

func (a *App) checkDB() compStatus {
	c := compStatus{Name: "database", Status: "ok"}
	t0 := time.Now()
	var one int
	if err := a.db.r.QueryRow(`SELECT 1`).Scan(&one); err != nil {
		return compStatus{"database", "crit", "cannot read the database"}
	}
	// the writer is a single connection: a long import can hold it, which is slow but not down
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := a.db.w.QueryRowContext(ctx, `SELECT 1`).Scan(&one); err != nil {
		if ctx.Err() != nil {
			return compStatus{"database", "warn", "the database writer is busy (a long write is running)"}
		}
		return compStatus{"database", "crit", "cannot reach the database writer"}
	}
	c.Detail = fmt.Sprintf("read and write ok in %d ms, size %s", time.Since(t0).Milliseconds(), humanBytes(a.dbSize()))
	return c
}

// checkMap performs a real lookup through the socketmap port, exactly like Postfix does.
func (a *App) checkMap() compStatus {
	if len(a.cfg.Domains) == 0 {
		return compStatus{"socketmap", "warn", "no masking domain configured"}
	}
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", dialAddr(a.cfg.MapAddr), time.Second)
	if err != nil {
		return compStatus{"socketmap", "crit", "alias lookup service is not accepting connections: Postfix cannot resolve aliases (mail is deferred)"}
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte(netstring("alias healthcheck@" + a.cfg.Domains[0]))); err != nil {
		return compStatus{"socketmap", "crit", "alias lookup service does not accept requests"}
	}
	rep, err := readNetstring(bufio.NewReader(c))
	if err != nil {
		return compStatus{"socketmap", "crit", "alias lookup service does not answer"}
	}
	if strings.HasPrefix(rep, "TEMP") || strings.HasPrefix(rep, "PERM") {
		return compStatus{"socketmap", "crit", "alias lookup service answers with an error: " + strings.SplitN(rep, " ", 2)[0]}
	}
	return compStatus{"socketmap", "ok", fmt.Sprintf("lookup answered in %d ms", time.Since(t0).Milliseconds())}
}

func (a *App) checkPolicy() compStatus {
	d, err := probeTCP(a.cfg.PolicyAddr)
	if err != nil {
		return compStatus{"policy", "crit", "sender policy service is not accepting connections: Postfix cannot check senders (mail is deferred)"}
	}
	return compStatus{"policy", "ok", fmt.Sprintf("accepting connections (%d ms)", d.Milliseconds())}
}

func (a *App) checkSMTP() compStatus {
	d, err := probeTCP(a.cfg.SMTPCheck)
	if err != nil {
		return compStatus{"postfix_smtp", "crit", "Postfix is not accepting SMTP connections: sending systems cannot deliver"}
	}
	return compStatus{"postfix_smtp", "ok", fmt.Sprintf("SMTP port accepting connections (%d ms)", d.Milliseconds())}
}

// probeAddrForSMTPS turns ALIASBOX_SMTPS_PORT ("465" or host:port) into an address to probe.
func probeAddrForSMTPS(v string) string {
	if !strings.Contains(v, ":") {
		return "127.0.0.1:" + v
	}
	return v
}

// checkSMTPS probes the inbound implicit-TLS listener (only when ALIASBOX_SMTPS_PORT is configured). A bare TCP connect:
// Postfix logs it as a connection lost during the TLS handshake, which is harmless.
func (a *App) checkSMTPS() compStatus {
	d, err := probeTCP(probeAddrForSMTPS(a.cfg.SMTPSAddr))
	if err != nil {
		return compStatus{"postfix_smtps", "crit", "Postfix is not accepting connections on the implicit-TLS (SSL on connect) port: sending systems that use it cannot deliver"}
	}
	return compStatus{"postfix_smtps", "ok", fmt.Sprintf("implicit-TLS port accepting connections (%d ms)", d.Milliseconds())}
}

func (a *App) checkQueue() compStatus {
	q, err := a.queueSnapshot()
	if err != nil {
		return compStatus{"postfix_queue", "crit", "the Postfix queue cannot be read (postqueue failed: is Postfix running, and does the sudo rule exist?)"}
	}
	total := 0
	for _, n := range q.Counts {
		total += n
	}
	age := q.oldestAge()
	st := "ok"
	switch {
	case age > 4*3600:
		st = "crit"
	case age > 30*60:
		st = "warn"
	}
	d := fmt.Sprintf("%d queued (%d deferred, %d active), oldest %s", total, q.Counts["deferred"], q.Counts["active"], humanDur(age))
	if total == 0 {
		d = "queue is empty"
	}
	if st != "ok" {
		d += ": mail is not draining; check the relay"
	}
	return compStatus{"postfix_queue", st, d}
}

func (a *App) checkRelay() compStatus {
	ratio, n := a.relayFailure1h()
	switch {
	case n < 20:
		return compStatus{"relay", "ok", fmt.Sprintf("%d delivery outcomes in the last hour, too few to judge", n)}
	case ratio >= 0.5:
		return compStatus{"relay", "crit", fmt.Sprintf("%.0f%% of %d relay outcomes in the last hour were deferred or failed", ratio*100, n)}
	case ratio >= 0.1:
		return compStatus{"relay", "warn", fmt.Sprintf("%.0f%% of %d relay outcomes in the last hour were deferred or failed", ratio*100, n)}
	}
	return compStatus{"relay", "ok", fmt.Sprintf("%.1f%% of %d relay outcomes in the last hour were deferred or failed", ratio*100, n)}
}

func (a *App) checkDisk(name, path string) compStatus {
	d := diskUsage(path)
	if d.Err != "" {
		return compStatus{name, "warn", "cannot read disk usage"}
	}
	st := "ok"
	switch pct := d.pctFree(); {
	case pct < 5 || d.Free < 1<<30:
		st = "crit"
	case pct < 15 || d.Free < 5<<30:
		st = "warn"
	}
	return compStatus{name, st, fmt.Sprintf("%s free of %s (%.0f%%)", humanBytes(int64(d.Free)), humanBytes(int64(d.Total)), d.pctFree())}
}

func (a *App) checkLogs() compStatus {
	st, notes := "ok", []string{}
	if _, err := os.Stat(a.cfg.MailLog); err != nil {
		st = worse(st, "warn")
		notes = append(notes, "Postfix mail log not found (dashboard delivery counters and log search are incomplete)")
	}
	if n := metrics.actDropped.Load(); n > 0 {
		st = worse(st, "crit")
		notes = append(notes, fmt.Sprintf("%d activity log lines dropped since start", n))
	}
	if n := metrics.actWriteErrors.Load(); n > 0 {
		ago := time.Since(time.Unix(metrics.actWriteErrAt.Load(), 0))
		if ago < 10*time.Minute {
			st = worse(st, "crit")
		} else {
			st = worse(st, "warn")
		}
		notes = append(notes, fmt.Sprintf("activity log could not be written %d times since start, last %s ago: the disk may be full or read-only and mail events are being lost", n, ago.Round(time.Second)))
	}
	if n := metrics.accessWriteErrors.Load(); n > 0 {
		st = worse(st, "warn")
		notes = append(notes, fmt.Sprintf("access log could not be written %d times since start", n))
	}
	if n := metrics.accessDropped.Load(); n > 0 {
		st = worse(st, "warn")
		notes = append(notes, fmt.Sprintf("%d access log lines dropped since start", n))
	}
	if n := metrics.auditFailures.Load(); n > 0 {
		st = worse(st, "warn")
		notes = append(notes, fmt.Sprintf("%d audit write retries since start", n))
	}
	if len(notes) == 0 {
		return compStatus{"logs", "ok", "mail log present, nothing dropped"}
	}
	return compStatus{"logs", st, strings.Join(notes, "; ")}
}

// checkWebTLS says how the web UI and API are protected (the same decision the startup guard makes).
func (a *App) checkWebTLS() compStatus {
	mode, err := a.cfg.httpExposure()
	if err != nil {
		return compStatus{"web_tls", "crit", "the web interface configuration is invalid"}
	}
	switch mode {
	case "tls":
		min := "TLS 1.3"
		if a.cfg.HTTPMinTLS == "1.2" {
			min = "TLS 1.2 or newer"
		}
		pq := map[string]string{"off": "post-quantum key exchange off", "require": "post-quantum key exchange required (clients without ML-KEM are refused)"}[a.cfg.HTTPTLSPQ]
		if pq == "" {
			pq = "post-quantum key exchange preferred"
		}
		return compStatus{"web_tls", "ok", "served over HTTPS (" + min + ", " + pq + ")"}
	case "proxy":
		return compStatus{"web_tls", "ok", "plain HTTP behind a web proxy that terminates HTTPS (declared by the operator): only the proxy may reach this port"}
	case "loopback":
		return compStatus{"web_tls", "ok", "plain HTTP, reachable from this machine only"}
	}
	return compStatus{"web_tls", "warn", "plain HTTP reachable from the network (explicitly allowed): passwords and session cookies are not encrypted"}
}

func (a *App) checkProcess() compStatus {
	return compStatus{"process", "ok", fmt.Sprintf("%d goroutines, %s memory, %d open files, %d 5xx responses since start",
		goroutines(), humanBytes(int64(heapAlloc())), openFDs(), metrics.http[5].Load())}
}

// healthDetail runs every check (cached for healthTTL so polling cannot load Postfix or the database).
func (a *App) healthDetail() *healthReport {
	a.hc.mu.Lock()
	defer a.hc.mu.Unlock()
	if a.hc.full != nil && time.Since(a.hc.at) < a.healthTTL {
		return a.hc.full
	}
	rep := &healthReport{Status: "ok", CheckedAt: time.Now().Unix(), Version: version, UptimeSecs: int64(time.Since(startedAt).Seconds())}
	rep.Components = []compStatus{
		{"api", "ok", "answering requests"},
		a.checkDB(), a.checkMap(), a.checkPolicy(), a.checkSMTP(),
	}
	if a.cfg.SMTPSAddr != "" {
		rep.Components = append(rep.Components, a.checkSMTPS())
	}
	if a.cfg.HTTPCert != "" {
		rep.Components = append(rep.Components, a.checkWebCert())
	}
	if a.cfg.SMTPTLSCert != "" {
		rep.Components = append(rep.Components, a.checkSMTPCert())
	}
	if a.cfg.SMTPAuth {
		rep.Components = append(rep.Components, a.checkSMTPAuth())
	}
	rep.Components = append(rep.Components, a.checkQueue(), a.checkRelay(), a.checkWebTLS(),
		a.checkDisk("disk_data", a.cfg.DataDir), a.checkDisk("disk_log", a.cfg.LogDir), a.checkLogs(), a.checkLogSeal(), a.checkLogIndex(), a.checkAuditArchive(), a.checkAuditAnchor(), a.checkProcess())
	for _, c := range rep.Components {
		rep.Status = worse(rep.Status, c.Status)
	}
	a.hc.full, a.hc.at = rep, time.Now()
	return rep
}

// healthz is the public liveness/readiness answer: nothing but ok/not ok.
func (a *App) healthz(w http.ResponseWriter, r *http.Request, _ *Principal) (any, error) {
	a.hc.mu.Lock()
	cached := !a.hc.okAt.IsZero() && time.Since(a.hc.okAt) < a.healthTTL
	ok := a.hc.ok
	a.hc.mu.Unlock()
	if !cached {
		ok = a.checkDB().Status != "crit" && a.checkMap().Status != "crit" && a.checkPolicy().Status != "crit"
		a.hc.mu.Lock()
		a.hc.ok, a.hc.okAt = ok, time.Now()
		a.hc.mu.Unlock()
	}
	if !ok {
		writeJSON(w, 503, map[string]bool{"ok": false})
		return nil, nil
	}
	return map[string]bool{"ok": true}, nil
}

func (a *App) healthDetailHandler(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	return a.healthDetail(), nil
}

func humanBytes(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB", "TB"} {
		if f < 1024 || u == "TB" {
			if u == "B" {
				return fmt.Sprintf("%d B", n)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1024
	}
	return ""
}

func humanDur(s int64) string {
	switch {
	case s < 90:
		return fmt.Sprintf("%d s", s)
	case s < 5400:
		return fmt.Sprintf("%d min", s/60)
	case s < 48*3600:
		return fmt.Sprintf("%.1f h", float64(s)/3600)
	}
	return fmt.Sprintf("%d days", s/86400)
}
