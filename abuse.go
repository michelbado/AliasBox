package main

import (
	"fmt"
	"sync"
	"time"
)

// Abuse limits per source (B-027), counted in the policy service. Design rule: a source whose mode is "none" (the default for
// every source) is exempt in the strongest sense: abuseCheck returns before touching any counter, so nothing about it
// can ever be limited, deferred or even counted. Modes:
//   none    - never counted, never limited (the safe choice for trusted sending systems)
//   alert   - counted; exceeding the limit raises an alert, mail is never held back
//   enforce - counted; over the limit the RCPT is answered 450 (temporary: the sender keeps the mail and retries, nothing is lost)
// The unit is recipients per minute / per hour. A deferred recipient is not counted, so the rate recovers by itself.

type abuseState struct {
	use     ring
	over    time.Time // last time the source was over a limit
	deferrd int64
}

type abuseStore struct {
	mu     sync.Mutex
	src    map[int64]*abuseState
	unauth ring
}

func (a *App) abuseCheck(src *Source, now time.Time) (held bool) {
	if src == nil || (src.Mode != "alert" && src.Mode != "enforce") || (src.PerMin <= 0 && src.PerHour <= 0) {
		return false // exempt: no counting at all
	}
	a.abuse.mu.Lock()
	defer a.abuse.mu.Unlock()
	if a.abuse.src == nil {
		a.abuse.src = map[int64]*abuseState{}
	}
	st := a.abuse.src[src.ID]
	if st == nil {
		st = &abuseState{}
		a.abuse.src[src.ID] = st
	}
	over := (src.PerMin > 0 && st.use.sum(now, 1)+1 > src.PerMin) || (src.PerHour > 0 && st.use.sum(now, 60)+1 > src.PerHour)
	if over {
		st.over = now
		if src.Mode == "enforce" {
			st.deferrd++
			return true
		}
	}
	st.use.add(now, 1)
	return false
}

func (a *App) abuseNoteUnauthorized(now time.Time) {
	a.abuse.mu.Lock()
	a.abuse.unauth.add(now, 1)
	a.abuse.mu.Unlock()
}

// abuseCounts: recipients seen from a source in the last minute and hour (0 for exempt sources).
func (a *App) abuseCounts(id int64, now time.Time) (min, hour int) {
	a.abuse.mu.Lock()
	defer a.abuse.mu.Unlock()
	if st := a.abuse.src[id]; st != nil {
		return st.use.sum(now, 1), st.use.sum(now, 60)
	}
	return 0, 0
}

// abuseObs feeds the alert watcher: one observation per source with limits on, plus the unauthorized-attempt flood.
func (a *App) abuseObs(now time.Time) []alertObs {
	var out []alertObs
	if l := a.src.p.Load(); l != nil {
		a.abuse.mu.Lock()
		for _, s := range *l {
			if (s.Mode != "alert" && s.Mode != "enforce") || (s.PerMin <= 0 && s.PerHour <= 0) {
				continue
			}
			lvl, det := "ok", fmt.Sprintf("within its limits (%s mode)", s.Mode)
			if st := a.abuse.src[s.ID]; st != nil && !st.over.IsZero() && now.Sub(st.over) < 10*time.Minute {
				if s.Mode == "enforce" {
					lvl, det = "crit", fmt.Sprintf("source %q exceeded its limit in the last 10 minutes and mail is being deferred (%d deferred so far)", s.Name, st.deferrd)
				} else {
					lvl, det = "warn", fmt.Sprintf("source %q exceeded its limit in the last 10 minutes (alert-only: mail is not held back)", s.Name)
				}
			}
			out = append(out, alertObs{"source_rate", "source:" + s.Name, lvl, det})
		}
		a.abuse.mu.Unlock()
	}
	max := a.alertSettingInt("unauth_max", 200)
	a.abuse.mu.Lock()
	n := a.abuse.unauth.sum(now, 10)
	a.abuse.mu.Unlock()
	lvl := "ok"
	if max > 0 {
		switch {
		case n > 5*max:
			lvl = "crit"
		case n > max:
			lvl = "warn"
		}
	}
	out = append(out, alertObs{"unauthorized_flood", "unauthorized_attempts", lvl, fmt.Sprintf("%d connection attempts from unauthorized addresses in the last 10 minutes (limit %d)", n, max)})
	return out
}

func checkSourceLimits(mode string, perMin, perHour int) error {
	switch mode {
	case "none":
		return nil
	case "alert", "enforce":
		if perMin <= 0 && perHour <= 0 {
			return bad("give a limit per minute and/or per hour, or choose mode none")
		}
	default:
		return bad("limit_mode must be none, alert or enforce")
	}
	if perMin < 0 || perMin > 100000000 || perHour < 0 || perHour > 100000000 {
		return bad("limits must be between 0 (unset) and 100000000")
	}
	return nil
}
