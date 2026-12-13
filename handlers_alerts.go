package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// API of the Alerts page (alerts.go has the watcher and the delivery).

const alertEmailNotice = "E-mail alerts are sent through this server's Postfix and its relay. If Postfix or the relay is the thing that is broken, an e-mail alert may not arrive (it is queued and sent when mail flows again). Add at least one webhook recipient for the alert kinds you cannot afford to miss."

func (a *App) alertsGetSettings(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	kinds := make([]map[string]any, 0, len(alertKinds))
	for _, k := range alertKinds {
		kinds = append(kinds, map[string]any{"id": k.ID, "title": k.Title, "description": k.Desc, "enabled": a.alertKindEnabled(k.ID)})
	}
	e := a.alerts()
	e.mu.Lock()
	a.alertLoadStates()
	active := []map[string]any{}
	for _, s := range e.states {
		if s.reported != "ok" {
			active = append(active, map[string]any{"kind": s.kind, "title": alertTitle(s.kind), "component": s.comp, "level": s.reported, "since": s.since, "detail": s.detail})
		}
	}
	e.mu.Unlock()
	return map[string]any{
		"kinds": kinds, "active": active, "notice": alertEmailNotice,
		"reminder_hours":  a.alertSettingInt("reminder_hours", 6),
		"queue_size_max":  a.alertSettingInt("queue_size_max", 50000),
		"login_fail_max":  a.alertSettingInt("login_fail_max", 50),
		"key_changes_max": a.alertSettingInt("key_changes_max", 50),
		"unauth_max":      a.alertSettingInt("unauth_max", 200),
		"can_manage":      p.can("alerts:manage"),
	}, nil
}

func (a *App) alertsPutSettings(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Kinds         map[string]bool `json:"kinds"`
		ReminderHours *int            `json:"reminder_hours"`
		QueueSizeMax  *int            `json:"queue_size_max"`
		LoginFailMax  *int            `json:"login_fail_max"`
		KeyChangesMax *int            `json:"key_changes_max"`
		UnauthMax     *int            `json:"unauth_max"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	for id := range in.Kinds {
		if !alertKindOK(id) {
			return nil, bad("unknown alert kind: " + id)
		}
	}
	chk := func(v *int, name string, max int) error {
		if v != nil && (*v < 0 || *v > max) {
			return bad(name + " must be between 0 and " + strconv.Itoa(max))
		}
		return nil
	}
	if err := chk(in.ReminderHours, "reminder_hours", 168); err != nil {
		return nil, err
	}
	if err := chk(in.QueueSizeMax, "queue_size_max", 10000000); err != nil {
		return nil, err
	}
	if err := chk(in.LoginFailMax, "login_fail_max", 1000000); err != nil {
		return nil, err
	}
	changes := map[string]any{}
	for id, on := range in.Kinds {
		v := "0"
		if on {
			v = "1"
		}
		if err := a.setAlertSetting("kind."+id, v); err != nil {
			return nil, err
		}
		changes[id] = on
	}
	if err := chk(in.KeyChangesMax, "key_changes_max", 1000000); err != nil {
		return nil, err
	}
	if err := chk(in.UnauthMax, "unauth_max", 100000000); err != nil {
		return nil, err
	}
	for k, v := range map[string]*int{"unauth_max": in.UnauthMax, "key_changes_max": in.KeyChangesMax, "reminder_hours": in.ReminderHours, "queue_size_max": in.QueueSizeMax, "login_fail_max": in.LoginFailMax} {
		if v != nil {
			if err := a.setAlertSetting(k, strconv.Itoa(*v)); err != nil {
				return nil, err
			}
			changes[k] = *v
		}
	}
	a.adm(p, "alerts.settings", "alerts", changes)
	return map[string]bool{"ok": true}, nil
}

func validLabel(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}

func cleanKinds(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, k := range in {
		if !alertKindOK(k) {
			return nil, bad("unknown alert kind: " + k)
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out, nil
}

func (a *App) alertsListRecipients(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	manage := p.can("alerts:manage")
	names := map[int64]string{}
	userOpts := []map[string]any{}
	if rows, err := a.db.r.Query(`SELECT id,username,email_enc,disabled FROM users ORDER BY id`); err == nil {
		for rows.Next() {
			var id int64
			var n string
			var enc []byte
			var dis int
			rows.Scan(&id, &n, &enc, &dis)
			names[id] = n
			if manage && dis == 0 {
				userOpts = append(userOpts, map[string]any{"id": id, "username": n, "has_email": len(enc) > 0})
			}
		}
		rows.Close()
	}
	items := []map[string]any{}
	for _, rc := range a.loadRecipients() {
		shown := ""
		switch {
		case rc.Target == "":
			shown = ""
		case rc.Type == "webhook":
			shown = maskWebhook(rc.Target)
		case manage:
			shown = rc.Target
		default:
			shown = maskEmail(rc.Target)
		}
		kinds := rc.Kinds
		if kinds == nil {
			kinds = []string{}
		}
		items = append(items, map[string]any{"id": rc.ID, "label": rc.Label, "type": rc.Type, "user_id": rc.UserID, "username": names[rc.UserID],
			"target": shown, "kinds": kinds, "disabled": rc.Disabled, "missing_address": rc.Target == ""})
	}
	return map[string]any{"items": items, "users": userOpts, "notice": alertEmailNotice}, nil
}

func (a *App) alertsCreateRecipient(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Label  string   `json:"label"`
		Type   string   `json:"type"`
		UserID int64    `json:"user_id"`
		Target string   `json:"target"`
		Kinds  []string `json:"kinds"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.Label = strings.TrimSpace(in.Label)
	kinds, err := cleanKinds(in.Kinds)
	if err != nil {
		return nil, err
	}
	var enc []byte
	var uid any
	masked := ""
	switch in.Type {
	case "user":
		var uname string
		var e []byte
		if err := a.db.w.QueryRow(`SELECT username,email_enc FROM users WHERE id=? AND disabled=0`, in.UserID).Scan(&uname, &e); err != nil {
			return nil, bad("choose an active user")
		}
		if len(e) == 0 {
			return nil, bad("that user has no e-mail address yet: a superadmin sets it on the Users page")
		}
		uid = in.UserID
		if in.Label == "" {
			in.Label = uname
		}
		masked = uname
	case "email":
		ok, err := a.parseEmails([]string{in.Target})
		if err != nil {
			return nil, err
		}
		enc, masked = a.sealTarget(ok[0]), maskEmail(ok[0])
	case "webhook":
		u, err := a.validateWebhook(in.Target)
		if err != nil {
			return nil, err
		}
		enc, masked = a.sealTarget(u), maskWebhook(u)
	default:
		return nil, bad("type must be user, email or webhook")
	}
	if !validLabel(in.Label) {
		return nil, bad("label: 1-64 characters")
	}
	res, err := a.db.w.Exec(`INSERT INTO alert_recipients(label,type,user_id,target_enc,kinds,created_at) VALUES(?,?,?,?,?,?)`,
		in.Label, in.Type, uid, enc, strings.Join(kinds, ","), time.Now().Unix())
	if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	a.adm(p, "alerts.recipient.create", in.Label, map[string]any{"id": id, "type": in.Type, "target": masked, "kinds": kinds})
	return map[string]any{"id": id}, nil
}

func (a *App) alertsPatchRecipient(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Label    *string   `json:"label"`
		Kinds    *[]string `json:"kinds"`
		Disabled *bool     `json:"disabled"`
		Target   *string   `json:"target"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	var label, typ string
	if err := a.db.w.QueryRow(`SELECT label,type FROM alert_recipients WHERE id=?`, id).Scan(&label, &typ); err != nil {
		return nil, notFound("recipient not found")
	}
	changes := map[string]any{}
	if in.Label != nil {
		l := strings.TrimSpace(*in.Label)
		if !validLabel(l) {
			return nil, bad("label: 1-64 characters")
		}
		a.db.w.Exec(`UPDATE alert_recipients SET label=? WHERE id=?`, l, id)
		changes["label"] = l
	}
	if in.Kinds != nil {
		k, err := cleanKinds(*in.Kinds)
		if err != nil {
			return nil, err
		}
		a.db.w.Exec(`UPDATE alert_recipients SET kinds=? WHERE id=?`, strings.Join(k, ","), id)
		changes["kinds"] = k
	}
	if in.Disabled != nil {
		a.db.w.Exec(`UPDATE alert_recipients SET disabled=? WHERE id=?`, *in.Disabled, id)
		changes["disabled"] = *in.Disabled
	}
	if in.Target != nil {
		switch typ {
		case "email":
			ok, err := a.parseEmails([]string{*in.Target})
			if err != nil {
				return nil, err
			}
			a.db.w.Exec(`UPDATE alert_recipients SET target_enc=? WHERE id=?`, a.sealTarget(ok[0]), id)
			changes["target"] = maskEmail(ok[0])
		case "webhook":
			u, err := a.validateWebhook(*in.Target)
			if err != nil {
				return nil, err
			}
			a.db.w.Exec(`UPDATE alert_recipients SET target_enc=? WHERE id=?`, a.sealTarget(u), id)
			changes["target"] = maskWebhook(u)
		default:
			return nil, bad("the address of a user recipient is set on the Users page")
		}
	}
	a.adm(p, "alerts.recipient.update", label, changes)
	return map[string]bool{"ok": true}, nil
}

func (a *App) alertsDeleteRecipient(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var label string
	if err := a.db.w.QueryRow(`SELECT label FROM alert_recipients WHERE id=?`, id).Scan(&label); err != nil {
		return nil, notFound("recipient not found")
	}
	a.db.w.Exec(`DELETE FROM alert_recipients WHERE id=?`, id)
	a.adm(p, "alerts.recipient.delete", label, nil)
	return map[string]bool{"ok": true}, nil
}

// alertsTestRecipient sends a test message now and reports the result (a failure is an answer, not a server error).
func (a *App) alertsTestRecipient(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	for _, rc := range a.loadRecipients() {
		if rc.ID != id {
			continue
		}
		err := a.deliverTo(rc, nil, true)
		res := map[string]any{"ok": err == nil}
		det := map[string]any{"id": id, "ok": err == nil}
		if err != nil {
			res["error"] = err.Error()
			det["error"] = err.Error()
		}
		a.adm(p, "alerts.recipient.test", rc.Label, det)
		return res, nil
	}
	return nil, notFound("recipient not found")
}

func (a *App) alertsHistory(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	rows, err := a.db.r.Query(`SELECT ts,kind,component,state,level,detail,recipient,channel,result FROM alert_history ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var ts int64
		var kind, comp, state, level, detail, rcpt, ch, res string
		rows.Scan(&ts, &kind, &comp, &state, &level, &detail, &rcpt, &ch, &res)
		items = append(items, map[string]any{"ts": ts, "kind": kind, "title": alertTitle(kind), "component": comp, "state": state, "level": level,
			"detail": detail, "recipient": rcpt, "channel": ch, "result": res})
	}
	return map[string]any{"items": items}, nil
}
