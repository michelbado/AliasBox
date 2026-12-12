package main

import (
	"net"
	"net/http"
	"time"
)

// Trusted login addresses: logins from these IPs/CIDRs are exempt from the login throttle. Without it anyone could
// keep the admin out of the UI by failing logins for the admin's username. They still need the right username and
// password, every failure is still audited (within the audit flood limit), and nothing else about the address is
// trusted (it grants no permission).

func (a *App) trustedSet() *Sources {
	a.trustedOnce.Do(func() {
		a.trusted = &Sources{db: a.db, table: "trusted_logins"}
		a.trusted.Reload()
	})
	return a.trusted
}

func (a *App) isTrustedLogin(ip string) bool {
	p := net.ParseIP(ip)
	return p != nil && a.trustedSet().ByIP(p) != nil
}

// checkTrustedNets refuses lists that would switch the throttle off for everyone.
func checkTrustedNets(list string) error {
	nets, err := parseCIDRs(list)
	if err != nil {
		return bad(err.Error())
	}
	if len(nets) == 0 {
		return bad("give at least one trusted IP or CIDR")
	}
	for _, n := range nets {
		ones, bits := n.Mask.Size()
		if (bits == 32 && ones < 8) || (bits == 128 && ones < 32) {
			return bad("range too broad: use at least /8 for IPv4 or /32 for IPv6 (a range that wide would switch the login throttle off for everyone)")
		}
	}
	return nil
}

func (a *App) listTrusted(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	rows, err := a.db.r.Query(`SELECT id,name,cidrs,disabled,created_at FROM trusted_logins ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, created int64
		var name, cidrs string
		var dis int
		rows.Scan(&id, &name, &cidrs, &dis, &created)
		items = append(items, map[string]any{"id": id, "name": name, "cidrs": cidrs, "disabled": dis == 1, "created_at": created})
	}
	return map[string]any{"items": items, "your_ip": p.IP}, nil
}

func (a *App) createTrusted(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Name  string `json:"name"`
		CIDRs string `json:"cidrs"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if !validName(in.Name) {
		return nil, bad("name: 3-64 chars of letters, digits . _ - @")
	}
	if err := checkTrustedNets(in.CIDRs); err != nil {
		return nil, err
	}
	res, err := a.db.w.Exec(`INSERT INTO trusted_logins(name,cidrs,created_at) VALUES(?,?,?)`, in.Name, in.CIDRs, time.Now().Unix())
	if isUnique(err) {
		return nil, conflict("name already exists")
	} else if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	a.trustedSet().Reload()
	a.adm(p, "trusted_login.create", in.Name, map[string]any{"id": id, "cidrs": in.CIDRs})
	return map[string]any{"id": id}, nil
}

func (a *App) patchTrusted(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		CIDRs    *string `json:"cidrs"`
		Disabled *bool   `json:"disabled"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	var name string
	if err := a.db.w.QueryRow(`SELECT name FROM trusted_logins WHERE id=?`, id).Scan(&name); err != nil {
		return nil, notFound("entry not found")
	}
	changes := map[string]any{}
	if in.CIDRs != nil {
		if err := checkTrustedNets(*in.CIDRs); err != nil {
			return nil, err
		}
		a.db.w.Exec(`UPDATE trusted_logins SET cidrs=? WHERE id=?`, *in.CIDRs, id)
		changes["cidrs"] = *in.CIDRs
	}
	if in.Disabled != nil {
		a.db.w.Exec(`UPDATE trusted_logins SET disabled=? WHERE id=?`, *in.Disabled, id)
		changes["disabled"] = *in.Disabled
	}
	a.trustedSet().Reload()
	a.adm(p, "trusted_login.update", name, changes)
	return map[string]bool{"ok": true}, nil
}

func (a *App) deleteTrusted(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var name string
	if err := a.db.w.QueryRow(`SELECT name FROM trusted_logins WHERE id=?`, id).Scan(&name); err != nil {
		return nil, notFound("entry not found")
	}
	a.db.w.Exec(`DELETE FROM trusted_logins WHERE id=?`, id)
	a.trustedSet().Reload()
	a.adm(p, "trusted_login.delete", name, nil)
	return map[string]bool{"ok": true}, nil
}
