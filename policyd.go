package main

import (
	"bufio"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
)

// Postfix policy server (check_policy_service). Decides who may send and logs every decision.
// Disabled aliases are NOT rejected here: they return DUNNO and the socketmap routes them to discard,
// so the sending platform sees a normal 250.

func (a *App) policyDecide(at map[string]string) string {
	ipStr := at["client_address"]
	ip := net.ParseIP(ipStr)
	src := a.src.ByIP(ip)
	ev := ActEvent{IP: ipStr, Sender: at["sender"], QueueID: at["queue_id"]}
	if u := at["sasl_username"]; u != "" && a.cfg.SMTPAuth {
		// the client logged in (Dovecot checked the password): the login names the source, and it wins over the address.
		// A login that is not, or no longer, an enabled source (credentials removed, source disabled) is refused at once,
		// whatever Dovecot's cache remembers.
		if src = a.src.ByUser(u); src == nil {
			ev.Action = "mail.rejected_unauthorized"
			ev.Alias = strings.ToLower(at["recipient"])
			a.abuseNoteUnauthorized(time.Now())
			a.act.Log(ev)
			return "550 5.7.1 Login not authorized"
		}
	}
	if src == nil {
		if !a.cfg.SMTPAuth && at["protocol_state"] == "CONNECT" && ip != nil && ip.IsLoopback() {
			return "550 5.7.1 Client host not authorized" // our own health probe (TCP connect to port 25): not worth a log line
		}
		if a.cfg.SMTPAuth && at["protocol_state"] == "CONNECT" {
			return "DUNNO" // may still log in (also our own bare health probe, which sends nothing); without a login it is refused at the first recipient
		}
		ev.Action = "mail.rejected_unauthorized"
		ev.Alias = strings.ToLower(at["recipient"])
		a.abuseNoteUnauthorized(time.Now())
		a.act.Log(ev)
		return "550 5.7.1 Client host not authorized"
	}
	ev.Source = src.Name
	switch at["protocol_state"] {
	case "END-OF-MESSAGE":
		// the message is queued: this is the only moment we know queue id, original sender, client IP and size together
		ev.Action = "mail.received"
		ev.Size, _ = strconv.ParseInt(at["size"], 10, 64)
		ev.Rcpts, _ = strconv.Atoi(at["recipient_count"])
		a.act.Log(ev)
		return "DUNNO"
	case "RCPT":
	default:
		return "DUNNO"
	}
	rcpt := strings.ToLower(at["recipient"])
	ev.Alias = rcpt
	if held := a.abuseCheck(src, time.Now()); held { // only sources that have limits switched on; everyone else skips this entirely
		ev.Action, ev.Reason = "mail.deferred_rate_limit", "source rate limit"
		a.act.Log(ev)
		return "DEFER_IF_PERMIT 4.7.1 Sending rate limit reached, please retry later"
	}
	local, dom, ok := splitAddr(rcpt)
	if !ok || !a.cfg.ownsDomain(dom) {
		ev.Action = "mail.rejected_relay_denied"
		a.act.Log(ev)
		return "550 5.7.1 Relay access denied"
	}
	res, err := a.lookupAlias(local+"@"+dom, false)
	if err != nil {
		log.Printf("policy lookup: %v", err)
		return "DEFER_IF_PERMIT 4.3.0 Temporary lookup failure"
	}
	ev.Client = res.ClientRef
	switch res.Status {
	case aliasNotFound:
		ev.Action = "mail.rejected_unknown_alias"
		a.act.Log(ev)
		return "550 5.1.1 Unknown recipient"
	case aliasDisabledAlias, aliasDisabledClient:
		ev.Action, ev.Reason = "mail.ignored_disabled", res.Status
	case aliasNoTarget:
		ev.Action = "mail.ignored_no_target"
	default:
		ev.Action = "mail.rcpt_accepted"
	}
	a.act.Log(ev)
	return "DUNNO"
}

func (a *App) servePolicy(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			r := bufio.NewReaderSize(c, 8192)
			at := map[string]string{}
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				line = strings.TrimRight(line, "\r\n")
				if line != "" {
					if k, v, ok := strings.Cut(line, "="); ok && len(at) < 100 {
						at[k] = v
					}
					continue
				}
				t0 := time.Now()
				action := a.policyDecide(at)
				metrics.polLat.Observe(time.Since(t0))
				if strings.HasPrefix(action, "DEFER") {
					metrics.polErrors.Add(1)
				}
				at = map[string]string{}
				if _, err := io.WriteString(c, "action="+action+"\n\n"); err != nil {
					return
				}
			}
		}()
	}
}
