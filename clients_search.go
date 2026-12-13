package main

import (
	"database/sql"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Built for millions of clients/aliases/destinations: nothing here enumerates the whole table.
//  - lists are keyset-paginated (id < after_id), never OFFSET, and never COUNT(*)ed per request
//  - search uses only indexes: exact alias / alias prefix, exact ref / ref prefix, name prefix,
//    and exact real e-mail (blind index; real addresses are encrypted so substring search is impossible by design)
//  - list rows are loaded in three batched queries, not per client

type searchPlan struct {
	sql  string
	args []any
}

func prefixRange(p string) (lo, hi string) { return p, p + "\xff" }

// planClientIDs builds the "which client ids match" query for a search string.
func (a *App) planClientIDs(q string) (searchPlan, error) {
	q = strings.ToLower(strings.TrimSpace(q))
	if strings.Contains(q, "@") {
		_, dom, ok := splitAddr(q)
		if strings.HasSuffix(q, "@") || (ok && a.cfg.ownsDomain(dom)) { // masked address (or "123@" prefix)
			lo, hi := prefixRange(q)
			return searchPlan{`SELECT client_id FROM aliases WHERE address>=? AND address<?`, []any{lo, hi}}, nil
		}
		if !ok {
			return searchPlan{}, bad("type a full e-mail address to search by real address")
		}
		return searchPlan{`SELECT client_id FROM client_emails WHERE email_idx=?`, []any{a.keys.blindIndex(q)}}, nil
	}
	if len(q) < 2 {
		return searchPlan{}, bad("type at least 2 characters")
	}
	lo, hi := prefixRange(q)
	return searchPlan{
		`SELECT id FROM clients WHERE lower(ref)>=? AND lower(ref)<?
		 UNION SELECT id FROM clients WHERE lower(name)>=? AND lower(name)<?
		 UNION SELECT client_id FROM aliases WHERE address>=? AND address<?`,
		[]any{lo, hi, lo, hi, lo, hi}}, nil
}

func (a *App) listClients(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	qs := r.URL.Query()
	limit := 50
	if n, err := strconv.Atoi(qs.Get("limit")); err == nil && n > 0 && n <= 200 {
		limit = n
	}
	after := int64(1) << 62
	if n, err := strconv.ParseInt(qs.Get("after_id"), 10, 64); err == nil && n > 0 {
		after = n
	}
	status := ""
	switch qs.Get("status") {
	case "active":
		status = " AND disabled=0"
	case "disabled":
		status = " AND disabled=1"
	}
	var rows *sql.Rows
	var err error
	if q := strings.TrimSpace(qs.Get("q")); q != "" {
		plan, perr := a.planClientIDs(q)
		if perr != nil {
			return nil, perr
		}
		rows, err = a.db.r.Query(`SELECT id FROM clients WHERE id<?`+status+` AND id IN (`+plan.sql+`) ORDER BY id DESC LIMIT ?`,
			append(append([]any{after}, plan.args...), limit+1)...)
	} else {
		rows, err = a.db.r.Query(`SELECT id FROM clients WHERE id<?`+status+` ORDER BY id DESC LIMIT ?`, after, limit+1)
	}
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	more := len(ids) > limit
	if more {
		ids = ids[:limit]
	}
	items, err := a.loadClientRows(ids)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"items": items, "has_more": more}
	if more {
		out["next_after_id"] = ids[len(ids)-1]
	}
	tc, ta := a.totals()
	out["approx_total_clients"], out["approx_total_aliases"] = tc, ta
	return out, nil
}

// loadClientRows loads list rows (masked addresses, first 5 aliases + total) for many clients in 3 queries.
func (a *App) loadClientRows(ids []int64) ([]*clientOut, error) {
	items := []*clientOut{}
	if len(ids) == 0 {
		return items, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	byID := map[int64]*clientOut{}
	rows, err := a.db.r.Query(`SELECT id,ref,name,disabled,created_at,updated_at FROM clients WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		c := &clientOut{Aliases: []aliasOut{}, Emails: []string{}}
		var d int
		rows.Scan(&c.ID, &c.Ref, &c.Name, &d, &c.CreatedAt, &c.UpdatedAt)
		c.Disabled = d == 1
		byID[c.ID] = c
	}
	rows.Close()
	rows, err = a.db.r.Query(`SELECT client_id,id,address,disabled,n FROM (
		SELECT client_id,id,address,disabled, ROW_NUMBER() OVER (PARTITION BY client_id ORDER BY id) AS rn,
		       COUNT(*) OVER (PARTITION BY client_id) AS n FROM aliases WHERE client_id IN (`+ph+`)) WHERE rn<=5`, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var cid int64
		var x aliasOut
		var d, n int
		rows.Scan(&cid, &x.ID, &x.Address, &d, &n)
		x.Disabled = d == 1
		if c := byID[cid]; c != nil {
			c.Aliases = append(c.Aliases, x)
			c.AliasCount = n
		}
	}
	rows.Close()
	rows, err = a.db.r.Query(`SELECT client_id,email_enc FROM client_emails WHERE client_id IN (`+ph+`) ORDER BY client_id,position`, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var cid int64
		var enc []byte
		rows.Scan(&cid, &enc)
		if c := byID[cid]; c != nil {
			c.Emails = append(c.Emails, maskEmail(a.keys.openEmail(enc))) // list views are always masked
		}
	}
	rows.Close()
	for _, id := range ids {
		if c := byID[id]; c != nil {
			items = append(items, c)
		}
	}
	return items, nil
}

// GET /clients/{id}/aliases?after_id=&limit=  (a client may own thousands of masked addresses)
func (a *App) listAliases(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	limit := 100
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 500 {
		limit = n
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after_id"), 10, 64)
	rows, err := a.db.r.Query(`SELECT id,address,disabled FROM aliases WHERE client_id=? AND id>? ORDER BY id LIMIT ?`, id, after, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []aliasOut{}
	for rows.Next() {
		var x aliasOut
		var d int
		rows.Scan(&x.ID, &x.Address, &d)
		x.Disabled = d == 1
		items = append(items, x)
	}
	out := map[string]any{"items": items, "has_more": false}
	if len(items) > limit {
		items = items[:limit]
		out["items"], out["has_more"], out["next_after_id"] = items, true, items[len(items)-1].ID
	}
	return out, nil
}

// ---------- cached totals (COUNT(*) on millions of rows is not done per request) ----------

var totalsCache atomic.Pointer[[3]int64] // clients, aliases, unix time

func (a *App) totals() (int64, int64) {
	if t := totalsCache.Load(); t != nil && time.Now().Unix()-t[2] < 60 {
		return t[0], t[1]
	}
	var c, al int64
	a.db.r.QueryRow(`SELECT COUNT(*) FROM clients`).Scan(&c)
	a.db.r.QueryRow(`SELECT COUNT(*) FROM aliases`).Scan(&al)
	totalsCache.Store(&[3]int64{c, al, time.Now().Unix()})
	return c, al
}

// ---------- bulk import ----------

type bulkItem struct {
	Ref     string   `json:"ref"`
	Name    string   `json:"name"`
	Emails  []string `json:"emails"`
	Aliases []string `json:"aliases"`
}

// POST /clients/bulk {"items":[...], "skip_existing":true}  (max 5000 per call, one transaction, one audit entry)
func (a *App) bulkClients(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Items        []bulkItem `json:"items"`
		SkipExisting bool       `json:"skip_existing"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if len(in.Items) == 0 || len(in.Items) > 5000 {
		return nil, bad("send between 1 and 5000 items per call")
	}
	if err := a.chargeBulk(p, len(in.Items)); err != nil { // an API key pays one change per client
		return nil, err
	}
	type prepared struct {
		bulkItem
		emails, aliases []string
	}
	var prep []prepared
	for i, it := range in.Items {
		it.Ref = strings.TrimSpace(it.Ref)
		if it.Ref == "" || len(it.Ref) > 100 || len(it.Name) > 200 {
			return nil, bad("item " + strconv.Itoa(i) + ": ref is required (max 100 chars)")
		}
		em, err := a.parseEmails(it.Emails)
		if err != nil {
			return nil, bad("item " + strconv.Itoa(i) + ": " + err.Error())
		}
		al := it.Aliases
		if len(al) == 0 {
			al = []string{strings.ToLower(it.Ref)}
		}
		var norm []string
		for _, x := range al {
			n, err := a.normAlias(x)
			if err != nil {
				return nil, bad("item " + strconv.Itoa(i) + ": " + err.Error())
			}
			norm = append(norm, n)
		}
		prep = append(prep, prepared{it, em, norm})
	}
	tx, err := a.db.w.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	created, skipped := 0, 0
	for i, it := range prep {
		res, err := tx.Exec(`INSERT INTO clients(ref,name,created_at,updated_at) VALUES(?,?,?,?)`, it.Ref, it.Name, now, now)
		if isUnique(err) {
			if in.SkipExisting {
				skipped++
				continue
			}
			return nil, conflict("item " + strconv.Itoa(i) + ": ref already exists: " + it.Ref)
		} else if err != nil {
			return nil, err
		}
		id, _ := res.LastInsertId()
		if err := setEmails(tx, a.keys, id, it.emails); err != nil {
			return nil, err
		}
		for _, ad := range it.aliases {
			if _, err := tx.Exec(`INSERT INTO aliases(address,client_id,created_at,updated_at) VALUES(?,?,?,?)`, ad, id, now, now); isUnique(err) {
				return nil, conflict("item " + strconv.Itoa(i) + ": alias already exists: " + ad)
			} else if err != nil {
				return nil, err
			}
		}
		created++
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	totalsCache.Store(nil)
	a.adm(p, "client.bulk_create", "bulk", map[string]any{"created": created, "skipped": skipped, "first_ref": prep[0].Ref, "last_ref": prep[len(prep)-1].Ref})
	return map[string]int{"created": created, "skipped": skipped}, nil
}

// ---------- dashboard stats ----------

func (a *App) stats(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	c, al := a.totals()
	var disabled int64
	a.db.r.QueryRow(`SELECT COUNT(*) FROM clients WHERE disabled=1`).Scan(&disabled)
	out := map[string]any{"clients": c, "aliases": al, "clients_disabled": disabled, "last_hour": a.cnt.Since(time.Hour), "last_24h": a.cnt.Since(24 * time.Hour)}
	if q, err := a.queueCounts(); err == nil {
		out["queue"] = q
	} else {
		out["queue_error"] = err.Error()
	}
	return out, nil
}

// cancelForClient is called when a client is disabled/deleted: it drops queued mail that is only for them.
func (a *App) cancelForClient(emails []string) map[string]any {
	del, shared, err := a.cancelQueuedFor(emails)
	out := map[string]any{"cancelled": del, "left_shared": shared}
	if err != nil {
		out["error"] = err.Error()
	}
	return out
}
