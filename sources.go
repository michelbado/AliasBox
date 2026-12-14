package main

import (
	"errors"
	"net"
	"strings"
	"sync/atomic"
)

// Source = a sending platform allowed to submit mail (identified by its IP/CIDR).
type Source struct {
	ID   int64
	Name string
	Nets []*net.IPNet
	// Abuse limits (B-027). Mode "none" (the default) means this source is exempt: nothing is counted, nothing is ever limited.
	SMTPUser string // login name of this source (empty = none); only set when ALIASBOX_SMTP_AUTH has a hash for it
	Mode     string // none | alert | enforce
	PerMin   int
	PerHour  int
}

type Sources struct {
	db    *DB
	table string // "sources" (default) or "trusted_logins": same columns, same matching
	p     atomic.Pointer[[]Source]
}

func parseCIDRs(s string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, c := range strings.Split(s, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !strings.Contains(c, "/") {
			if strings.Contains(c, ":") {
				c += "/128"
			} else {
				c += "/32"
			}
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, errors.New("invalid CIDR/IP: " + c)
		}
		out = append(out, n)
	}
	return out, nil
}

func (s *Sources) Reload() error {
	table := "sources"
	if s.table == "trusted_logins" { // never built from input: a fixed whitelist of two table names
		table = s.table
	}
	q := `SELECT id,name,cidrs,'none',0,0,'' FROM ` + table + ` WHERE disabled=0`
	if table == "sources" {
		q = `SELECT id,name,cidrs,limit_mode,limit_per_minute,limit_per_hour,CASE WHEN pass_hash LIKE '{SSHA256}%' THEN COALESCE(smtp_user,'') ELSE '' END FROM sources WHERE disabled=0`
	}
	rows, err := s.db.r.Query(q)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []Source
	for rows.Next() {
		var x Source
		var cidrs string
		if err := rows.Scan(&x.ID, &x.Name, &cidrs, &x.Mode, &x.PerMin, &x.PerHour, &x.SMTPUser); err != nil {
			return err
		}
		x.Nets, _ = parseCIDRs(cidrs)
		list = append(list, x)
	}
	s.p.Store(&list)
	return rows.Err()
}

func (s *Sources) ByIP(ip net.IP) *Source {
	l := s.p.Load()
	if l == nil || ip == nil {
		return nil
	}
	for i := range *l {
		for _, n := range (*l)[i].Nets {
			if n.Contains(ip) {
				return &(*l)[i]
			}
		}
	}
	return nil
}

// ByUser finds the enabled source whose SMTP login is this user name.
func (s *Sources) ByUser(user string) *Source {
	l := s.p.Load()
	if l == nil || user == "" {
		return nil
	}
	for i := range *l {
		if (*l)[i].SMTPUser == user {
			return &(*l)[i]
		}
	}
	return nil
}
