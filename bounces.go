package main

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Bounces (B-024). When the relay refuses a recipient for good (5xx: no such mailbox, blocked, quota, unverified sender) Postfix logs
// "status=bounced" and creates a failure notice for the sender. The sender is always the envelope address (ALIASBOX_ENVELOPE_FROM), never
// the sending system, so the sending system cannot learn anything about the real address. Where the notice goes is ALIASBOX_BOUNCE_DELIVERY
// (deploy/postfix-config.sh); this file makes the failures visible per client without needing any mailbox: it reads them from the
// Postfix log the same way log search does (ripgrep, rotated and compressed files included).

type bounceItem struct {
	TS      string `json:"ts"`
	QueueID string `json:"queue_id"`
	Kind    string `json:"kind"`   // bounced | expired
	Alias   string `json:"alias"`  // the masked address the sending system wrote (empty for expired: see the queue id in Log search)
	Client  string `json:"client"` // client ref, if the masked address still exists
	Name    string `json:"name,omitempty"`
	To      string `json:"to"` // real destination: masked unless the role may reveal
	DSN     string `json:"dsn,omitempty"`
	Reason  string `json:"reason"`
	Relay   string `json:"relay,omitempty"`
}

type bounceResult struct {
	Items     []bounceItem   `json:"items"`
	Total     int            `json:"total"` // counted up to the scan limit
	ByClient  []countPair    `json:"by_client"`
	ByDSN     []countPair    `json:"by_dsn"`
	Truncated bool           `json:"truncated"`
	From      string         `json:"from"`
	Files     int            `json:"files_searched"`
	TookMS    int64          `json:"took_ms"`
	Note      map[string]any `json:"note,omitempty"`
}

type countPair struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

var reDSN = regexp.MustCompile(`\bdsn=(\d\.\d{1,3}\.\d{1,3})`)

// parseBounceLine reads one Postfix log line; ok=false when it is not a permanent failure of a recipient we should show.
// Failure notices that Postfix itself delivers to the envelope address (to=<ENVELOPE_FROM>) are not mail of a client and are skipped.
func (a *App) parseBounceLine(line string) (bounceItem, bool) {
	m := statusRe.FindStringSubmatch(line)
	if m == nil || (m[1] != "bounced" && m[1] != "expired") {
		return bounceItem{}, false
	}
	ts, ok := parseLogTS(line)
	if !ok {
		return bounceItem{}, false
	}
	it := bounceItem{TS: ts.UTC().Format(time.RFC3339), QueueID: lineQID(line), Kind: m[1]}
	if m[1] == "expired" {
		it.Reason = "stayed in the queue until it expired (" + a.cfg.QueueLifetimeText() + "); see Log search for the queue id"
		return it, it.QueueID != ""
	}
	to := ""
	if x := reTo.FindStringSubmatch(line); x != nil {
		to = x[1]
	}
	if to == "" || (a.cfg.EnvelopeFrom != "" && strings.EqualFold(to, a.cfg.EnvelopeFrom)) {
		return bounceItem{}, false
	}
	if x := reOrig.FindStringSubmatch(line); x != nil {
		it.Alias = strings.ToLower(x[1])
	}
	it.To = to
	if x := reDSN.FindStringSubmatch(line); x != nil {
		it.DSN = x[1]
	}
	if x := reRelay.FindStringSubmatch(line); x != nil {
		it.Relay = x[1]
	}
	if x := reStatus.FindStringSubmatch(line); x != nil {
		it.Reason = x[2]
	}
	return it, true
}

func (a *App) listBounces(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	q := r.URL.Query()
	days := 1
	if n, err := atoiSafe(q.Get("days")); err == nil && n > 0 {
		days = n
	}
	if days > a.cfg.RetainDays {
		days = a.cfg.RetainDays
	}
	limit := 300
	if n, err := atoiSafe(q.Get("limit")); err == nil && n > 0 && n <= 1000 {
		limit = n
	}
	client, alias := strings.TrimSpace(q.Get("client")), strings.ToLower(strings.TrimSpace(q.Get("alias")))
	if len(client) > 200 || len(alias) > 320 || strings.ContainsAny(client+alias, "\x00\r\n") {
		return nil, bad("client or alias too long")
	}
	reveal := p.can("clients:reveal")
	select {
	case searchSem <- struct{}{}:
		defer func() { <-searchSem }()
	default:
		return nil, &apiErr{429, "two searches are already running, try again in a moment"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(a.cfg.SearchSecs)*time.Second)
	defer cancel()
	start := time.Now()
	now := time.Now().UTC()
	from := now.AddDate(0, 0, -days)
	res := &bounceResult{Items: []bounceItem{}, From: from.Format(time.RFC3339), ByClient: []countPair{}, ByDSN: []countPair{}}
	byClient, byDSN := map[string]int{}, map[string]int{}
	owner := map[string][2]string{} // masked address -> client ref, name
	lookup := func(al string) (string, string) {
		if v, ok := owner[al]; ok {
			return v[0], v[1]
		}
		var ref, name string
		a.db.r.QueryRow(`SELECT c.ref, c.name FROM aliases a JOIN clients c ON c.id=a.client_id WHERE a.address=?`, al).Scan(&ref, &name)
		owner[al] = [2]string{ref, name}
		return ref, name
	}
	const scanLimit = 50000
	var all []bounceItem
	for _, f := range a.logFiles(from, now) {
		if f.Kind != "postfix" || ctx.Err() != nil {
			continue
		}
		res.Files++
		err := a.grepLines(ctx, f.Path, []string{"status=bounced", "status=expired"}, 0, func(line string) bool {
			it, ok := a.parseBounceLine(line)
			if !ok {
				return true
			}
			if t, e := time.Parse(time.RFC3339, it.TS); e == nil && t.Before(from) {
				return true
			}
			if it.Alias != "" {
				it.Client, it.Name = lookup(it.Alias)
			}
			if (client != "" && !strings.EqualFold(it.Client, client)) || (alias != "" && it.Alias != alias && !strings.HasPrefix(it.Alias, alias+"@")) {
				return true
			}
			res.Total++
			k := it.Client
			if k == "" {
				k = "(unknown)"
			}
			byClient[k]++
			if it.DSN != "" {
				byDSN[it.DSN]++
			}
			all = append(all, it)
			if len(all) >= scanLimit {
				res.Truncated = true
				return false
			}
			return true
		})
		if err != nil && ctx.Err() == nil {
			return nil, err
		}
		if res.Truncated {
			break
		}
	}
	if ctx.Err() != nil {
		res.Truncated = true
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].TS > all[j].TS })
	if len(all) > limit {
		all = all[:limit]
	}
	for i := range all {
		if reveal {
			continue
		}
		if all[i].To != "" {
			all[i].To = maskEmail(all[i].To)
		}
		all[i].Reason = a.maskLine(all[i].Reason)
		all[i].Relay = a.maskLine(all[i].Relay)
	}
	res.Items = append(res.Items, all...)
	res.ByClient, res.ByDSN = topPairs(byClient, 10), topPairs(byDSN, 10)
	res.TookMS = time.Since(start).Milliseconds()
	a.audit.Log(Event{Kind: "admin", Actor: p.actor(), IP: p.IP, Action: "bounces.list", Object: "-",
		Detail: map[string]any{"days": days, "client": client, "alias": alias, "found": res.Total, "ms": res.TookMS}})
	return res, nil
}

func topPairs(m map[string]int, n int) []countPair {
	out := make([]countPair, 0, len(m))
	for k, v := range m {
		out = append(out, countPair{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
