package main

import (
	"database/sql"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

var localRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._+\-]{0,63}$`)

type clientOut struct {
	ID         int64      `json:"id"`
	Ref        string     `json:"ref"`
	Name       string     `json:"name"`
	Disabled   bool       `json:"disabled"`
	CreatedAt  int64      `json:"created_at"`
	UpdatedAt  int64      `json:"updated_at"`
	Aliases    []aliasOut `json:"aliases"`     // first page only (see AliasCount / GET /clients/{id}/aliases)
	AliasCount int        `json:"alias_count"` // total masked addresses of this client
	Emails     []string   `json:"emails"`      // real addresses (admins) or masked (auditors/integration keys)
	Revealed   bool       `json:"emails_full"` // true when Emails holds full addresses
}

type aliasOut struct {
	ID       int64  `json:"id"`
	Address  string `json:"address"`
	Disabled bool   `json:"disabled"`
}

func (a *App) loadClient(id int64, reveal bool) (*clientOut, error) {
	c := &clientOut{Revealed: reveal, Aliases: []aliasOut{}, Emails: []string{}}
	var dis int
	err := a.db.r.QueryRow(`SELECT id,ref,name,disabled,created_at,updated_at FROM clients WHERE id=?`, id).
		Scan(&c.ID, &c.Ref, &c.Name, &dis, &c.CreatedAt, &c.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, notFound("client not found")
	} else if err != nil {
		return nil, err
	}
	c.Disabled = dis == 1
	a.db.r.QueryRow(`SELECT COUNT(*) FROM aliases WHERE client_id=?`, id).Scan(&c.AliasCount)
	rows, err := a.db.r.Query(`SELECT id,address,disabled FROM aliases WHERE client_id=? ORDER BY id LIMIT 50`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var x aliasOut
		var d int
		rows.Scan(&x.ID, &x.Address, &d)
		x.Disabled = d == 1
		c.Aliases = append(c.Aliases, x)
	}
	rows.Close()
	rows, err = a.db.r.Query(`SELECT email_enc FROM client_emails WHERE client_id=? ORDER BY position`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var enc []byte
		rows.Scan(&enc)
		e := a.keys.openEmail(enc)
		if !reveal {
			e = maskEmail(e)
		}
		c.Emails = append(c.Emails, e)
	}
	return c, nil
}

func (a *App) emailsOf(id int64) []string {
	var out []string
	rows, err := a.db.r.Query(`SELECT email_enc FROM client_emails WHERE client_id=? ORDER BY position`, id)
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var enc []byte
		rows.Scan(&enc)
		out = append(out, a.keys.openEmail(enc))
	}
	return out
}

func maskAll(in []string) []string {
	out := make([]string, len(in))
	for i, e := range in {
		out[i] = maskEmail(e)
	}
	return out
}

func (a *App) getClient(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	reveal := p.can("clients:reveal")
	c, err := a.loadClient(id, reveal)
	if err != nil {
		return nil, err
	}
	if reveal {
		a.audit.Log(Event{Kind: "admin", Actor: p.actor(), IP: p.IP, Action: "client.reveal", Object: c.Ref, Detail: map[string]any{"id": id}})
	}
	return c, nil
}

func (a *App) parseEmails(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, e := range in {
		e = strings.TrimSpace(e)
		ad, err := mail.ParseAddress(e)
		if err != nil || ad.Address != e || len(e) > 254 || strings.ContainsAny(e, "\r\n<>\" ") {
			return nil, bad("invalid e-mail address: " + maskEmail(e))
		}
		k := strings.ToLower(e)
		if _, d, _ := splitAddr(e); a.cfg.ownsDomain(d) || d == discardDomain {
			return nil, bad("a destination cannot be one of our own masking domains (mail loop)")
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	if len(out) > 20 {
		return nil, bad("at most 20 destination addresses per client")
	}
	return out, nil
}

func (a *App) normAlias(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	local, dom := s, a.cfg.Domains[0]
	if i := strings.LastIndex(s, "@"); i >= 0 {
		local, dom = s[:i], s[i+1:]
	}
	if !localRe.MatchString(local) {
		return "", bad("alias local part must match [a-z0-9._+-], max 64 chars")
	}
	if !a.cfg.ownsDomain(dom) {
		return "", bad("alias domain is not one of ALIASBOX_DOMAINS")
	}
	return local + "@" + dom, nil
}

func setEmails(tx *sql.Tx, k *Keys, clientID int64, emails []string) error {
	if _, err := tx.Exec(`DELETE FROM client_emails WHERE client_id=?`, clientID); err != nil {
		return err
	}
	for i, e := range emails {
		if _, err := tx.Exec(`INSERT INTO client_emails(client_id,email_enc,email_idx,position) VALUES(?,?,?,?)`, clientID, k.sealEmail(e), k.blindIndex(e), i); err != nil {
			return err
		}
	}
	return nil
}

func isUnique(err error) bool { return err != nil && strings.Contains(err.Error(), "UNIQUE") }

func (a *App) createClient(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		Ref     string   `json:"ref"`
		Name    string   `json:"name"`
		Emails  []string `json:"emails"`
		Aliases []string `json:"aliases"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	in.Ref = strings.TrimSpace(in.Ref)
	if in.Ref == "" || len(in.Ref) > 100 || len(in.Name) > 200 {
		return nil, bad("ref is required (your sending system's client id, max 100 chars)")
	}
	emails, err := a.parseEmails(in.Emails)
	if err != nil {
		return nil, err
	}
	if len(in.Aliases) == 0 {
		in.Aliases = []string{strings.ToLower(in.Ref)} // default: ref@first-domain, e.g. 123@clients.example.com
	}
	var aliases []string
	for _, s := range in.Aliases {
		x, err := a.normAlias(s)
		if err != nil {
			return nil, err
		}
		aliases = append(aliases, x)
	}
	now := time.Now().Unix()
	tx, err := a.db.w.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO clients(ref,name,created_at,updated_at) VALUES(?,?,?,?)`, in.Ref, in.Name, now, now)
	if isUnique(err) {
		return nil, conflict("a client with this ref already exists")
	} else if err != nil {
		return nil, err
	}
	id, _ := res.LastInsertId()
	if err := setEmails(tx, a.keys, id, emails); err != nil {
		return nil, err
	}
	for _, ad := range aliases {
		if _, err := tx.Exec(`INSERT INTO aliases(address,client_id,created_at,updated_at) VALUES(?,?,?,?)`, ad, id, now, now); isUnique(err) {
			return nil, conflict("alias already exists: " + ad)
		} else if err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	a.adm(p, "client.create", in.Ref, map[string]any{"id": id, "aliases": aliases, "emails": maskAll(emails)})
	return a.loadClient(id, p.can("clients:reveal"))
}

func (a *App) patchClient(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Ref      *string   `json:"ref"`
		Name     *string   `json:"name"`
		Emails   *[]string `json:"emails"`
		Disabled *bool     `json:"disabled"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	old, err := a.loadClient(id, true)
	if err != nil {
		return nil, err
	}
	tx, err := a.db.w.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	changes := map[string]any{}
	now := time.Now().Unix()
	if in.Ref != nil && *in.Ref != old.Ref {
		if strings.TrimSpace(*in.Ref) == "" {
			return nil, bad("ref cannot be empty")
		}
		if _, err := tx.Exec(`UPDATE clients SET ref=? WHERE id=?`, strings.TrimSpace(*in.Ref), id); isUnique(err) {
			return nil, conflict("ref already used")
		} else if err != nil {
			return nil, err
		}
		changes["ref"] = []string{old.Ref, *in.Ref}
	}
	if in.Name != nil && *in.Name != old.Name {
		if len(*in.Name) > 200 {
			return nil, bad("name too long")
		}
		tx.Exec(`UPDATE clients SET name=? WHERE id=?`, *in.Name, id)
		changes["name"] = true
	}
	if in.Emails != nil {
		emails, err := a.parseEmails(*in.Emails)
		if err != nil {
			return nil, err
		}
		if err := setEmails(tx, a.keys, id, emails); err != nil {
			return nil, err
		}
		changes["emails"] = map[string]any{"from": maskAll(old.Emails), "to": maskAll(emails)}
		a.keyNoteDestChange(p, time.Now())
	}
	if in.Disabled != nil && *in.Disabled != old.Disabled {
		tx.Exec(`UPDATE clients SET disabled=? WHERE id=?`, *in.Disabled, id)
		changes["disabled"] = *in.Disabled
	}
	tx.Exec(`UPDATE clients SET updated_at=? WHERE id=?`, now, id)
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	if in.Disabled != nil && *in.Disabled && !old.Disabled {
		changes["queue"] = a.cancelForClient(old.Emails)
	}
	if len(changes) > 0 {
		action := "client.update"
		if d, ok := changes["disabled"].(bool); ok && len(changes) <= 2 {
			action = map[bool]string{true: "client.disable", false: "client.enable"}[d]
		}
		a.adm(p, action, old.Ref, changes)
	}
	return a.loadClient(id, p.can("clients:reveal"))
}

func (a *App) deleteClient(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	c, err := a.loadClient(id, false)
	if err != nil {
		return nil, err
	}
	qres := a.cancelForClient(a.emailsOf(id))
	// real addresses are erased here (right to erasure); the audit chain keeps only masked traces
	a.db.w.Exec(`DELETE FROM clients WHERE id=?`, id)
	a.keyNoteDestChange(p, time.Now()) // delete + recreate with the same masked address is a redirect too
	a.adm(p, "client.delete", c.Ref, map[string]any{"id": id, "aliases": c.AliasCount, "queue": qres})
	return map[string]bool{"ok": true}, nil
}

func (a *App) addAlias(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Address string `json:"address"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	ad, err := a.normAlias(in.Address)
	if err != nil {
		return nil, err
	}
	c, err := a.loadClient(id, false)
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if _, err := a.db.w.Exec(`INSERT INTO aliases(address,client_id,created_at,updated_at) VALUES(?,?,?,?)`, ad, id, now, now); isUnique(err) {
		return nil, conflict("alias already exists")
	} else if err != nil {
		return nil, err
	}
	a.adm(p, "alias.create", ad, map[string]any{"client": c.Ref})
	return a.loadClient(id, p.can("clients:reveal"))
}

func (a *App) aliasByID(id int64) (addr string, clientID int64, disabled bool, ref string, err error) {
	var d int
	err = a.db.r.QueryRow(`SELECT a.address,a.client_id,a.disabled,c.ref FROM aliases a JOIN clients c ON c.id=a.client_id WHERE a.id=?`, id).Scan(&addr, &clientID, &d, &ref)
	if err == sql.ErrNoRows {
		err = notFound("alias not found")
	}
	return addr, clientID, d == 1, ref, err
}

func (a *App) patchAlias(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	var in struct {
		Address  *string `json:"address"`
		Disabled *bool   `json:"disabled"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	addr, cid, dis, ref, err := a.aliasByID(id)
	if err != nil {
		return nil, err
	}
	changes := map[string]any{"client": ref}
	if in.Address != nil {
		na, err := a.normAlias(*in.Address)
		if err != nil {
			return nil, err
		}
		if na != addr {
			if _, err := a.db.w.Exec(`UPDATE aliases SET address=?, updated_at=? WHERE id=?`, na, time.Now().Unix(), id); isUnique(err) {
				return nil, conflict("alias already exists")
			} else if err != nil {
				return nil, err
			}
			changes["address"] = []string{addr, na}
			a.keyNoteDestChange(p, time.Now())
		}
	}
	action := "alias.update"
	if in.Disabled != nil && *in.Disabled != dis {
		a.db.w.Exec(`UPDATE aliases SET disabled=?, updated_at=? WHERE id=?`, *in.Disabled, time.Now().Unix(), id)
		changes["disabled"] = *in.Disabled
		if *in.Disabled { // mail already waiting in the queue for this masked address is cancelled too
			changes["queue"] = a.cancelForAlias(addr, a.emailsOf(cid))
		}
		action = map[bool]string{true: "alias.disable", false: "alias.enable"}[*in.Disabled]
	}
	a.adm(p, action, addr, changes)
	return a.loadClient(cid, p.can("clients:reveal"))
}

func (a *App) deleteAlias(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := pathID(r)
	if err != nil {
		return nil, err
	}
	addr, cid, _, ref, err := a.aliasByID(id)
	if err != nil {
		return nil, err
	}
	qres := a.cancelForAlias(addr, a.emailsOf(cid))
	a.db.w.Exec(`DELETE FROM aliases WHERE id=?`, id)
	a.keyNoteDestChange(p, time.Now())
	a.adm(p, "alias.delete", addr, map[string]any{"client": ref, "queue": qres})
	return map[string]bool{"ok": true}, nil
}
