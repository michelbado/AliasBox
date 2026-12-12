package main

import (
	"strings"
	"sync"
	"time"
)

// auditLimiter caps how many audit rows UNAUTHENTICATED callers can cause (failed and blocked logins). The admin
// audit is a hash chain that must never be pruned, so without a cap anyone who can reach the login endpoint could
// grow it without limit. The first failures of an address are always recorded (a mistyped password is audited);
// beyond that budget attempts are counted (metrics) and reported in a single summary row per address and window,
// plus one summary for the global cap. Memory is bounded: at most maxIPs tracked addresses.
type auditLimiter struct {
	mu        sync.Mutex
	per       map[string]*auditBucket
	lastSweep time.Time
	gStart    time.Time
	gN, gSupp int
	now       func() time.Time // test hook; nil = time.Now
}

type auditBucket struct {
	start time.Time
	n     int // rows allowed in this window
	supp  int // attempts suppressed in this window
}

type auditSummary struct {
	IP         string // "-" for the global cap
	Count      int
	WindowSecs int
	Scope      string // "ip" | "global"
}

const (
	auditPerIPMax    = 5
	auditPerIPWindow = 10 * time.Minute
	auditGlobalMax   = 100
	auditGlobalWin   = time.Minute
	auditMaxIPs      = 50000
)

// allow reports whether this failure may be written to the audit, plus summaries of suppressed events whose
// window just ended (the caller writes them).
func (l *auditLimiter) allow(ip string) (bool, []auditSummary) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	if l.per == nil {
		l.per = map[string]*auditBucket{}
	}
	var sums []auditSummary
	if now.Sub(l.lastSweep) >= time.Minute { // finished windows: report what was suppressed, forget the address
		for k, b := range l.per {
			if now.Sub(b.start) >= auditPerIPWindow {
				if b.supp > 0 {
					sums = append(sums, auditSummary{IP: k, Count: b.supp, WindowSecs: int(auditPerIPWindow.Seconds()), Scope: "ip"})
				}
				delete(l.per, k)
			}
		}
		l.lastSweep = now
	}
	if now.Sub(l.gStart) >= auditGlobalWin {
		if l.gSupp > 0 {
			sums = append(sums, auditSummary{IP: "-", Count: l.gSupp, WindowSecs: int(auditGlobalWin.Seconds()), Scope: "global"})
		}
		l.gStart, l.gN, l.gSupp = now, 0, 0
	}
	b := l.per[ip]
	if b == nil {
		if len(l.per) >= auditMaxIPs { // table full (a flood from very many addresses): only the global counter
			l.gSupp++
			return false, sums
		}
		b = &auditBucket{start: now}
		l.per[ip] = b
	}
	switch {
	case b.n >= auditPerIPMax:
		b.supp++
		return false, sums
	case l.gN >= auditGlobalMax:
		l.gSupp++
		return false, sums
	}
	b.n++
	l.gN++
	return true, sums
}

// auditUnauth records a failure caused by an unauthenticated caller, within the limits above.
func (a *App) auditUnauth(e Event) {
	ok, sums := a.authAudit.allow(e.IP)
	for _, s := range sums {
		a.audit.Log(Event{Kind: "admin", Actor: "system", IP: s.IP, Action: "auth.failures_suppressed", Object: s.IP,
			Detail: map[string]any{"count": s.Count, "scope": s.Scope, "window_seconds": s.WindowSecs}})
	}
	if ok {
		a.audit.Log(e)
	} else {
		metrics.auditSuppressed.Add(1)
	}
}

// shortName bounds attacker-controlled text before it is stored (valid usernames are at most 64 bytes).
func shortName(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.ToValidUTF8(s, "?")
}
