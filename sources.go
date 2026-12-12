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
	rows, err := s.db.r.Query(`SELECT id,name,cidrs FROM ` + table + ` WHERE disabled=0`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var list []Source
	for rows.Next() {
		var x Source
		var cidrs string
		if err := rows.Scan(&x.ID, &x.Name, &cidrs); err != nil {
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
