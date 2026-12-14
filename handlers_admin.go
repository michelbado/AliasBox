package main

import (
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// ---------- users ----------

func (a *App) listUsers(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	rows, err := a.db.r.Query(`SELECT id,username,role,disabled,must_change,created_at,COALESCE(last_login,0),email_enc,totp_enabled FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, created, last int64
		var u, role string
		var dis, must int
		var enc []byte
		var totp int
		rows.Scan(&id, &u, &role, &dis, &must, &created, &last, &enc, &totp)
		items = append(items, map[string]any{"id": id, "username": u, "role": role, "disabled": dis == 1, "must_change": must == 1, "created_at": created, "last_login": last,
			"email": a.keys.openEmail(enc), "totp": totp == 1})
	}
	return map[string]any{"items": items}, nil
}

func validName(s string) bool {
	if len(s) < 3 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '@') {
			return false
		}
	}
	return true
}

func (a *App) createUser(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Username string `json:"username"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if !validName(in.Username) {
		return nil, bad("username: 3-64 chars of letters, digits . _ - @")
	}
	if !validRole(in.Role) || in.Role == "integration" || in.Role == "monitor" {
		return nil, bad("role must be superadmin, admin or auditor")
	}
	if err := checkPassword(in.Password); err != nil {
		return nil, err
	}
	h, _ := bcrypt.GenerateFromPassword([]byte(in.Password), 12)
	res, err := a.db.w.Exec(`INSERT INTO users(username,pass_hash,role,must_change,created_at) VALUES(?,?,?,1,?)`, in.Username, string(h), in.Role, time.Now().Unix())
	if isUnique(err) {
		return nil, conflict("username already exists")
	} else if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	a.adm(p, "user.create", in.Username, map[string]any{"id": id, "role": in.Role})
	return map[string]any{"id": id}, nil
}

func (a *App) activeSuperadmins(excl int64) int {
	var n int
	a.db.w.QueryRow(`SELECT COUNT(*) FROM users WHERE role='superadmin' AND disabled=0 AND id<>?`, excl).Scan(&n)
	return n
}

func (a *App) patchUser(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
		Password *string `json:"password"`
		Email    *string `json:"email"` // address for alert mail; "" removes it
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	var name, role string
	var dis int
	if err := a.db.w.QueryRow(`SELECT username,role,disabled FROM users WHERE id=?`, id).Scan(&name, &role, &dis); err != nil {
		return nil, notFound("user not found")
	}
	changes := map[string]any{}
	demote := (in.Role != nil && *in.Role != "superadmin") || (in.Disabled != nil && *in.Disabled)
	if role == "superadmin" && dis == 0 && demote && a.activeSuperadmins(id) == 0 {
		return nil, conflict("cannot remove the last active superadmin")
	}
	if id == p.UserID && in.Disabled != nil && *in.Disabled {
		return nil, conflict("you cannot disable yourself")
	}
	if in.Role != nil {
		if !validRole(*in.Role) || *in.Role == "integration" || *in.Role == "monitor" {
			return nil, bad("invalid role")
		}
		a.db.w.Exec(`UPDATE users SET role=? WHERE id=?`, *in.Role, id)
		changes["role"] = []string{role, *in.Role}
	}
	if in.Disabled != nil {
		a.db.w.Exec(`UPDATE users SET disabled=? WHERE id=?`, *in.Disabled, id)
		changes["disabled"] = *in.Disabled
		if *in.Disabled {
			a.db.w.Exec(`DELETE FROM sessions WHERE user_id=?`, id)
		}
	}
	if in.Password != nil {
		if err := checkPassword(*in.Password); err != nil {
			return nil, err
		}
		h, _ := bcrypt.GenerateFromPassword([]byte(*in.Password), 12)
		a.db.w.Exec(`UPDATE users SET pass_hash=?, must_change=1 WHERE id=?`, string(h), id)
		a.db.w.Exec(`DELETE FROM sessions WHERE user_id=?`, id)
		changes["password_reset"] = true
	}
	if in.Email != nil {
		em := strings.TrimSpace(*in.Email)
		if em == "" {
			a.db.w.Exec(`UPDATE users SET email_enc=NULL WHERE id=?`, id)
			changes["email"] = "removed"
		} else {
			ok, err := a.parseEmails([]string{em})
			if err != nil {
				return nil, err
			}
			a.db.w.Exec(`UPDATE users SET email_enc=? WHERE id=?`, a.keys.sealEmail(ok[0]), id)
			changes["email"] = maskEmail(ok[0])
		}
	}
	if in.Role != nil {
		a.db.w.Exec(`DELETE FROM sessions WHERE user_id=?`, id) // permissions changed: force re-login
	}
	a.adm(p, "user.update", name, changes)
	return map[string]bool{"ok": true}, nil
}

func (a *App) deleteUser(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	if id == p.UserID {
		return nil, conflict("you cannot delete yourself")
	}
	var name, role string
	var dis int
	if err := a.db.w.QueryRow(`SELECT username,role,disabled FROM users WHERE id=?`, id).Scan(&name, &role, &dis); err != nil {
		return nil, notFound("user not found")
	}
	if role == "superadmin" && dis == 0 && a.activeSuperadmins(id) == 0 {
		return nil, conflict("cannot delete the last active superadmin")
	}
	a.db.w.Exec(`DELETE FROM users WHERE id=?`, id)
	a.adm(p, "user.delete", name, nil)
	return map[string]bool{"ok": true}, nil
}

// ---------- SMTP sources ----------

func (a *App) listSources(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	rows, err := a.db.r.Query(`SELECT id,name,cidrs,disabled,created_at,limit_mode,limit_per_minute,limit_per_hour,COALESCE(smtp_user,''),COALESCE(pass_hash,'') FROM sources ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, created int64
		var name, cidrs, mode, suser, shash string
		var dis, pm, ph int
		rows.Scan(&id, &name, &cidrs, &dis, &created, &mode, &pm, &ph, &suser, &shash)
		m1, m60 := a.abuseCounts(id, time.Now())
		items = append(items, map[string]any{"id": id, "name": name, "cidrs": cidrs, "disabled": dis == 1, "created_at": created,
			"smtp_user": suser, "has_login": strings.HasPrefix(shash, authHashPrefix) && suser != "", "limit_mode": mode, "limit_per_minute": pm, "limit_per_hour": ph, "recipients_last_minute": m1, "recipients_last_hour": m60})
	}
	return map[string]any{"items": items, "smtp_auth": a.cfg.SMTPAuth}, nil
}

func (a *App) createSource(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Name    string `json:"name"`
		CIDRs   string `json:"cidrs"`
		Mode    string `json:"limit_mode"`
		PerMin  int    `json:"limit_per_minute"`
		PerHour int    `json:"limit_per_hour"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if in.Mode == "" {
		in.Mode = "none"
	}
	if err := checkSourceLimits(in.Mode, in.PerMin, in.PerHour); err != nil {
		return nil, err
	}
	if !validName(in.Name) {
		return nil, bad("name: 3-64 chars of letters, digits . _ - @")
	}
	nets, err := parseCIDRs(in.CIDRs)
	if err != nil {
		return nil, bad(err.Error())
	}
	if len(nets) == 0 {
		return nil, bad("give at least one allowed IP or CIDR")
	}
	res, err := a.db.w.Exec(`INSERT INTO sources(name,cidrs,created_at,limit_mode,limit_per_minute,limit_per_hour) VALUES(?,?,?,?,?,?)`, in.Name, in.CIDRs, time.Now().Unix(), in.Mode, in.PerMin, in.PerHour)
	if isUnique(err) {
		return nil, conflict("source name already exists")
	} else if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	a.src.Reload()
	a.adm(p, "source.create", in.Name, map[string]any{"id": id, "cidrs": in.CIDRs, "limit_mode": in.Mode, "limit_per_minute": in.PerMin, "limit_per_hour": in.PerHour})
	return map[string]any{"id": id}, nil
}

func (a *App) patchSource(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		CIDRs    *string `json:"cidrs"`
		Disabled *bool   `json:"disabled"`
		Mode     *string `json:"limit_mode"`
		PerMin   *int    `json:"limit_per_minute"`
		PerHour  *int    `json:"limit_per_hour"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	var name, curMode string
	var curMin, curHour int
	if err := a.db.w.QueryRow(`SELECT name,limit_mode,limit_per_minute,limit_per_hour FROM sources WHERE id=?`, id).Scan(&name, &curMode, &curMin, &curHour); err != nil {
		return nil, notFound("source not found")
	}
	changes := map[string]any{}
	if in.CIDRs != nil {
		nets, err := parseCIDRs(*in.CIDRs)
		if err != nil || len(nets) == 0 {
			return nil, bad("invalid or empty IP list")
		}
		a.db.w.Exec(`UPDATE sources SET cidrs=? WHERE id=?`, *in.CIDRs, id)
		changes["cidrs"] = *in.CIDRs
	}
	if in.Mode != nil || in.PerMin != nil || in.PerHour != nil {
		mode, pm, ph := curMode, curMin, curHour
		if in.Mode != nil {
			mode = *in.Mode
		}
		if in.PerMin != nil {
			pm = *in.PerMin
		}
		if in.PerHour != nil {
			ph = *in.PerHour
		}
		if err := checkSourceLimits(mode, pm, ph); err != nil {
			return nil, err
		}
		a.db.w.Exec(`UPDATE sources SET limit_mode=?, limit_per_minute=?, limit_per_hour=? WHERE id=?`, mode, pm, ph, id)
		changes["limits"] = map[string]any{"from": []any{curMode, curMin, curHour}, "to": []any{mode, pm, ph}}
	}
	if in.Disabled != nil {
		a.db.w.Exec(`UPDATE sources SET disabled=? WHERE id=?`, *in.Disabled, id)
		changes["disabled"] = *in.Disabled
	}
	a.src.Reload()
	a.syncAuthFile()
	a.adm(p, "source.update", name, changes)
	return map[string]bool{"ok": true}, nil
}

func (a *App) deleteSource(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var name string
	if err := a.db.w.QueryRow(`SELECT name FROM sources WHERE id=?`, id).Scan(&name); err != nil {
		return nil, notFound("source not found")
	}
	a.db.w.Exec(`DELETE FROM sources WHERE id=?`, id)
	a.src.Reload()
	a.syncAuthFile()
	a.adm(p, "source.delete", name, nil)
	return map[string]bool{"ok": true}, nil
}

// ---------- API keys ----------

func (a *App) listKeys(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	rows, err := a.db.r.Query(`SELECT id,name,role,disabled,created_at,COALESCE(last_used,0),allowed_ips,write_per_hour FROM api_keys ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, created, used int64
		var name, role, ips string
		var dis, limit int
		rows.Scan(&id, &name, &role, &dis, &created, &used, &ips, &limit)
		items = append(items, map[string]any{"id": id, "name": name, "role": role, "disabled": dis == 1, "created_at": created, "last_used": used,
			"allowed_ips": ips, "write_per_hour": limit, "changes_last_hour": a.keyWritesLastHour(id)})
	}
	return map[string]any{"items": items}, nil
}

func (a *App) createKey(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Name         string `json:"name"`
		Role         string `json:"role"`
		AllowedIPs   string `json:"allowed_ips"`
		WritePerHour *int   `json:"write_per_hour"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if !validName(in.Name) {
		return nil, bad("name: 3-64 chars of letters, digits . _ - @")
	}
	if in.Role == "" {
		in.Role = "integration"
	}
	if !validRole(in.Role) {
		return nil, bad("invalid role")
	}
	if err := checkKeyIPs(in.AllowedIPs); err != nil {
		return nil, err
	}
	limit := defaultKeyWritesPerHour
	if in.WritePerHour != nil {
		limit = *in.WritePerHour
	}
	if limit < 0 || limit > 100000000 {
		return nil, bad("write_per_hour must be between 0 (no limit) and 100000000")
	}
	in.AllowedIPs = strings.TrimSpace(in.AllowedIPs)
	key := "abk_" + randSecret(40)
	res, err := a.db.w.Exec(`INSERT INTO api_keys(name,key_hash,role,created_at,allowed_ips,write_per_hour) VALUES(?,?,?,?,?,?)`, in.Name, sha256hex(key), in.Role, time.Now().Unix(), in.AllowedIPs, limit)
	if isUnique(err) {
		return nil, conflict("key name already exists")
	} else if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	a.adm(p, "apikey.create", in.Name, map[string]any{"id": id, "role": in.Role, "allowed_ips": in.AllowedIPs, "write_per_hour": limit})
	return map[string]any{"id": id, "key": key}, nil // shown once
}

func (a *App) patchKey(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Disabled     *bool   `json:"disabled"`
		AllowedIPs   *string `json:"allowed_ips"`
		WritePerHour *int    `json:"write_per_hour"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if in.Disabled == nil && in.AllowedIPs == nil && in.WritePerHour == nil {
		return nil, bad("nothing to change")
	}
	var name string
	if err := a.db.w.QueryRow(`SELECT name FROM api_keys WHERE id=?`, id).Scan(&name); err != nil {
		return nil, notFound("key not found")
	}
	changes := map[string]any{}
	if in.AllowedIPs != nil {
		if err := checkKeyIPs(*in.AllowedIPs); err != nil {
			return nil, err
		}
		v := strings.TrimSpace(*in.AllowedIPs)
		a.db.w.Exec(`UPDATE api_keys SET allowed_ips=? WHERE id=?`, v, id)
		changes["allowed_ips"] = v
	}
	if in.WritePerHour != nil {
		if *in.WritePerHour < 0 || *in.WritePerHour > 100000000 {
			return nil, bad("write_per_hour must be between 0 (no limit) and 100000000")
		}
		a.db.w.Exec(`UPDATE api_keys SET write_per_hour=? WHERE id=?`, *in.WritePerHour, id)
		changes["write_per_hour"] = *in.WritePerHour
	}
	if in.Disabled != nil {
		a.db.w.Exec(`UPDATE api_keys SET disabled=? WHERE id=?`, *in.Disabled, id)
		changes["disabled"] = *in.Disabled
	}
	a.adm(p, "apikey.update", name, changes)
	return map[string]bool{"ok": true}, nil
}

func (a *App) deleteKey(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var name string
	if err := a.db.w.QueryRow(`SELECT name FROM api_keys WHERE id=?`, id).Scan(&name); err != nil {
		return nil, notFound("key not found")
	}
	a.db.w.Exec(`DELETE FROM api_keys WHERE id=?`, id)
	a.adm(p, "apikey.delete", name, nil)
	return map[string]bool{"ok": true}, nil
}
