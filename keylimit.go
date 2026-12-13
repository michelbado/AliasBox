package main

import (
	"fmt"
	"net"
	"net/http"
	"time"
)

// Limits on what an API key can do (B-038). A leaked `integration` key can create clients and change where a client's
// mail goes; three controls limit the damage:
//  1. allowed_ips: the key works only from these addresses (empty = any address, the old behaviour);
//  2. write_per_hour: at most this many changes per hour (a bulk call counts one per client; 0 = no limit);
//  3. an alert (alerts.go kind key_changes) when one key changes the destinations of many existing clients.
// The counters live in memory (a restart starts them from zero), which is fine for a brake and a tripwire.

const defaultKeyWritesPerHour = 10000

// ring counts events in one-minute buckets for the last hour.
type ring struct {
	cnt [60]int
	at  [60]int64 // unix minute that bucket belongs to
}

func (r *ring) add(now time.Time, n int) {
	m := now.Unix() / 60
	i := m % 60
	if r.at[i] != m {
		r.at[i], r.cnt[i] = m, 0
	}
	r.cnt[i] += n
}

func (r *ring) sum(now time.Time, minutes int) int {
	m := now.Unix() / 60
	t := 0
	for i := range r.cnt {
		if age := m - r.at[i]; age >= 0 && age < int64(minutes) {
			t += r.cnt[i]
		}
	}
	return t
}

type keyUse struct {
	writes ring // every change made with the key
	dests  ring // destination changes of existing clients
}

func (a *App) keyUseOf(id int64) *keyUse {
	u := a.keyUses[id]
	if u == nil {
		if a.keyUses == nil {
			a.keyUses = map[int64]*keyUse{}
		}
		u = &keyUse{}
		a.keyUses[id] = u
	}
	return u
}

// keyCharge books n changes for the key; false means the hourly limit would be exceeded (nothing is booked).
func (a *App) keyCharge(p *Principal, n int, now time.Time) bool {
	if p.Kind != "key" || p.KeyLimit <= 0 || n <= 0 {
		return true
	}
	a.keyMu.Lock()
	defer a.keyMu.Unlock()
	u := a.keyUseOf(p.KeyID)
	if u.writes.sum(now, 60)+n > p.KeyLimit {
		return false
	}
	u.writes.add(now, n)
	return true
}

// keyNoteDestChange records that a key changed where an existing masked address delivers: new destinations, a deleted
// client or masked address (it can be recreated pointing elsewhere) or a renamed masked address.
func (a *App) keyNoteDestChange(p *Principal, now time.Time) {
	if p.Kind != "key" {
		return
	}
	a.keyMu.Lock()
	a.keyUseOf(p.KeyID).dests.add(now, 1)
	a.keyMu.Unlock()
}

func (a *App) keyDestChanges(id int64, now time.Time, minutes int) int {
	a.keyMu.Lock()
	defer a.keyMu.Unlock()
	if u := a.keyUses[id]; u != nil {
		return u.dests.sum(now, minutes)
	}
	return 0
}

// keyLimitError is the 429 answer; route adds Retry-After.
func keyLimitError(limit int) error {
	return &apiErr{http.StatusTooManyRequests, fmt.Sprintf("this API key reached its limit of %d changes per hour; try again later (an admin can raise the limit on the API keys page)", limit)}
}

// chargeBulk books the rest of a bulk call (route already booked one).
func (a *App) chargeBulk(p *Principal, items int) error {
	if !a.keyCharge(p, items-1, time.Now()) {
		a.auditUnauth(Event{Kind: "admin", Actor: p.actor(), IP: p.IP, Action: "auth.key_limit", Object: p.Name, Detail: map[string]any{"limit": p.KeyLimit, "bulk": items}})
		return keyLimitError(p.KeyLimit)
	}
	return nil
}

// keyIPAllowed: an empty list means any address.
func keyIPAllowed(list, ip string) bool {
	if list == "" {
		return true
	}
	nets, _ := parseCIDRs(list)
	addr := net.ParseIP(ip)
	if addr == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

func checkKeyIPs(list string) error {
	nets, err := parseCIDRs(list)
	if err != nil {
		return bad(err.Error())
	}
	for _, n := range nets {
		if ones, _ := n.Mask.Size(); ones == 0 {
			return bad("a range that matches every address is the same as no restriction: leave the list empty instead")
		}
	}
	return nil
}

// keyChangeObs: one observation per API key for the alert watcher.
func (a *App) keyChangeObs(now time.Time) []alertObs {
	max := a.alertSettingInt("key_changes_max", 50)
	rows, err := a.db.r.Query(`SELECT id,name FROM api_keys`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []alertObs
	for rows.Next() {
		var id int64
		var name string
		if rows.Scan(&id, &name) != nil {
			continue
		}
		n := a.keyDestChanges(id, now, 10)
		lvl := "ok"
		if max > 0 {
			switch {
			case n > 5*max:
				lvl = "crit"
			case n > max:
				lvl = "warn"
			}
		}
		out = append(out, alertObs{"key_changes", "key:" + name, lvl, fmt.Sprintf("API key %q changed or removed destinations/masked addresses of %d existing clients in the last 10 minutes (limit %d)", name, n, max)})
	}
	return out
}

func (a *App) keyWritesLastHour(id int64) int {
	a.keyMu.Lock()
	defer a.keyMu.Unlock()
	if u := a.keyUses[id]; u != nil {
		return u.writes.sum(time.Now(), 60)
	}
	return 0
}
