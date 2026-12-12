package main

import (
	"database/sql"
	"strings"
)

// discardAddr is what a disabled alias resolves to. Postfix routes this domain to its "discard"
// delivery agent (see deploy/postfix-config.sh), so the mail is accepted, logged and dropped.
const discardDomain = "discard.aliasbox.invalid"
const discardAddr = "dropped@" + discardDomain

const (
	aliasActive         = "active"
	aliasNotFound       = "notfound"
	aliasDisabledAlias  = "alias_disabled"
	aliasDisabledClient = "client_disabled"
	aliasNoTarget       = "no_target"
)

type aliasResult struct {
	Status    string
	ClientID  int64
	ClientRef string
	Dests     []string // real destinations (only filled when asked for and active)
}

// lookupAlias is the single source of truth for "what happens to mail sent to this address".
// It is used by the Postfix socketmap (needs destinations) and the policy service (status only).
func (a *App) lookupAlias(addr string, wantDests bool) (aliasResult, error) {
	var r aliasResult
	var ad, cd int
	err := a.db.r.QueryRow(`SELECT a.client_id,a.disabled,c.disabled,c.ref FROM aliases a JOIN clients c ON c.id=a.client_id WHERE a.address=?`,
		strings.ToLower(addr)).Scan(&r.ClientID, &ad, &cd, &r.ClientRef)
	if err == sql.ErrNoRows {
		r.Status = aliasNotFound
		return r, nil
	}
	if err != nil {
		return r, err
	}
	switch {
	case cd == 1:
		r.Status = aliasDisabledClient
		return r, nil
	case ad == 1:
		r.Status = aliasDisabledAlias
		return r, nil
	}
	r.Status = aliasActive
	rows, err := a.db.r.Query(`SELECT email_enc FROM client_emails WHERE client_id=? ORDER BY position`, r.ClientID)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var enc []byte
		rows.Scan(&enc)
		n++
		if wantDests {
			if e := a.keys.openEmail(enc); e != "" {
				r.Dests = append(r.Dests, e)
			}
		}
	}
	if n == 0 || (wantDests && len(r.Dests) == 0) {
		r.Status = aliasNoTarget
	}
	return r, rows.Err()
}

// splitAddr returns (local, domain) of an e-mail address, lowercased.
func splitAddr(s string) (string, string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	i := strings.LastIndex(s, "@")
	if i < 1 || i == len(s)-1 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}
