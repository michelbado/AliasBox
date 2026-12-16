package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Queue visibility and control talk to Postfix's own tools (postqueue -j, postsuper). In production the
// unprivileged service user reaches them through a narrow sudoers rule (ALIASBOX_POSTFIX_SUDO=true).

var queueIDRe = regexp.MustCompile(`^[0-9A-Za-z]{6,20}$`)

type qRecipient struct {
	Address     string `json:"address"`
	DelayReason string `json:"delay_reason"`
}

type qEntry struct {
	QueueName   string       `json:"queue_name"`
	QueueID     string       `json:"queue_id"`
	ArrivalTime int64        `json:"arrival_time"`
	MessageSize int64        `json:"message_size"`
	Sender      string       `json:"sender"`
	Recipients  []qRecipient `json:"recipients"`
}

// queueHelper is the root-owned wrapper sudo is allowed to run (deploy/aliasbox-queue). It accepts five exact forms;
// the service never passes Postfix's root-run tools any other option through sudo.
const queueHelper = "/usr/local/sbin/aliasbox-queue"

// helperArgs maps the Postfix commands this service uses onto the helper's verbs (ok=false: not allowed).
func helperArgs(prog string, args []string) ([]string, bool) {
	switch {
	case prog == "postqueue" && len(args) == 1 && args[0] == "-j":
		return []string{"list"}, true
	case prog == "postqueue" && len(args) == 2 && args[0] == "-i" && queueIDRe.MatchString(args[1]):
		return []string{"retry", args[1]}, true
	case prog == "postfix" && len(args) == 1 && args[0] == "reload":
		return []string{"reload-postfix"}, true
	case prog == "postcat" && len(args) == 2 && args[0] == "-q" && queueIDRe.MatchString(args[1]):
		return []string{"recipients", args[1]}, true
	case prog == "postsuper" && len(args) == 2 && args[0] == "-d" && args[1] == "-":
		return []string{"delete-stdin"}, true
	case prog == "postsuper" && len(args) == 2 && args[0] == "-d" && queueIDRe.MatchString(args[1]):
		return []string{"delete", args[1]}, true
	}
	return nil, false
}

func (a *App) pfCmd(ctx context.Context, prog string, args ...string) *exec.Cmd {
	if a.cfg.PostfixSudo {
		if h, ok := helperArgs(prog, args); ok {
			return exec.CommandContext(ctx, "sudo", append([]string{"-n", queueHelper}, h...)...)
		}
		// not one of the five allowed operations: never send it to sudo (the call fails instead of escalating)
		return exec.CommandContext(ctx, "/bin/false")
	}
	var argv []string
	if path, err := exec.LookPath(prog); err == nil {
		prog = path
	} else {
		prog = "/usr/sbin/" + prog
	}
	argv = append(argv, prog)
	if a.cfg.PostfixConfigDir != "" {
		argv = append(argv, "-c", a.cfg.PostfixConfigDir)
	}
	argv = append(argv, args...)
	return exec.CommandContext(ctx, argv[0], argv[1:]...)
}

// walkQueue streams "postqueue -j" and calls fn for every queued message (stop by returning false).
func (a *App) walkQueue(ctx context.Context, fn func(qEntry) bool) error {
	cmd := a.pfCmd(ctx, "postqueue", "-j")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 8<<20)
	stopped := false
	for sc.Scan() {
		var e qEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if !fn(e) {
			stopped = true
			break
		}
	}
	if stopped {
		cmd.Process.Kill()
	}
	err = cmd.Wait()
	if stopped {
		return nil
	}
	if err != nil {
		return fmt.Errorf("postqueue: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

type queueSnap struct {
	Counts map[string]int
	Oldest int64 // arrival time (unix) of the oldest queued message, 0 if the queue is empty
}

// oldestAge in seconds (0 if the queue is empty).
func (q queueSnap) oldestAge() int64 {
	if q.Oldest == 0 {
		return 0
	}
	if d := time.Now().Unix() - q.Oldest; d > 0 {
		return d
	}
	return 0
}

var (
	qcMu    sync.Mutex
	qcAt    time.Time
	qcCache *queueSnap
)

// queueSnapshot = messages per queue and the age of the oldest one; cached because it walks the whole queue.
func (a *App) queueSnapshot() (queueSnap, error) {
	qcMu.Lock()
	defer qcMu.Unlock()
	if qcCache != nil && time.Since(qcAt) < 20*time.Second {
		return *qcCache, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	s := queueSnap{Counts: map[string]int{}}
	if err := a.walkQueue(ctx, func(e qEntry) bool {
		s.Counts[e.QueueName]++
		if e.ArrivalTime > 0 && (s.Oldest == 0 || e.ArrivalTime < s.Oldest) {
			s.Oldest = e.ArrivalTime
		}
		return true
	}); err != nil {
		return queueSnap{}, err
	}
	qcCache, qcAt = &s, time.Now()
	return s, nil
}

// queueCounts = messages per queue (active/deferred/hold/incoming).
func (a *App) queueCounts() (map[string]int, error) {
	s, err := a.queueSnapshot()
	return s.Counts, err
}

func (a *App) listQueue(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	which := r.URL.Query().Get("queue")
	limit := 100
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 500 {
		limit = n
	}
	reveal := p.can("clients:reveal")
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	items := []map[string]any{}
	scanned := 0
	err := a.walkQueue(ctx, func(e qEntry) bool {
		scanned++
		if which != "" && e.QueueName != which {
			return true
		}
		if q != "" && !queueEntryMatches(e, q, reveal) {
			return true
		}
		items = append(items, map[string]any{"queue_id": e.QueueID, "queue": e.QueueName, "arrival": e.ArrivalTime, "size": e.MessageSize, "sender": e.Sender, "recipients": a.queueRecipients(e, reveal)})
		return len(items) < limit
	})
	if err != nil {
		return nil, &apiErr{503, "queue unavailable: " + err.Error()}
	}
	counts, _ := a.queueCounts()
	return map[string]any{"items": items, "counts": counts, "scanned": scanned}, nil
}

// queueEntryMatches implements the queue filter. Roles without clients:reveal may only match the queue id, the
// sender or the MASKED recipient text: matching the real address (even as a substring) would let them probe
// which real addresses are queued, one letter at a time.
func queueEntryMatches(e qEntry, q string, reveal bool) bool {
	if strings.Contains(strings.ToLower(e.QueueID+" "+e.Sender), q) {
		return true
	}
	for _, rc := range e.Recipients {
		ad := rc.Address
		if !reveal {
			ad = maskEmail(ad)
		}
		if strings.Contains(strings.ToLower(ad), q) {
			return true
		}
	}
	return false
}

// queueRecipients returns the recipients of a queue entry; without reveal both the address and the delay
// reason (which Postfix fills with the remote server's text, often quoting the address) are masked.
func (a *App) queueRecipients(e qEntry, reveal bool) []map[string]string {
	out := []map[string]string{}
	for _, rc := range e.Recipients {
		ad, reason := rc.Address, rc.DelayReason
		if !reveal {
			ad, reason = maskEmail(ad), a.maskLine(reason)
		}
		out = append(out, map[string]string{"address": ad, "reason": reason})
	}
	return out
}

func (a *App) queueCancel(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id := r.PathValue("id")
	if !queueIDRe.MatchString(id) {
		return nil, bad("invalid queue id")
	}
	if out, err := a.pfCmd(r.Context(), "postsuper", "-d", id).CombinedOutput(); err != nil {
		return nil, &apiErr{503, "postsuper failed: " + strings.TrimSpace(string(out))}
	}
	qcMu.Lock()
	qcCache = nil
	qcMu.Unlock()
	a.adm(p, "queue.cancel", id, nil)
	return map[string]bool{"ok": true}, nil
}

func (a *App) queueRetry(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id := r.PathValue("id")
	if !queueIDRe.MatchString(id) {
		return nil, bad("invalid queue id")
	}
	if out, err := a.pfCmd(r.Context(), "postqueue", "-i", id).CombinedOutput(); err != nil {
		return nil, &apiErr{503, "postqueue failed: " + strings.TrimSpace(string(out))}
	}
	a.adm(p, "queue.retry", id, nil)
	return map[string]bool{"ok": true}, nil
}

// cancelQueuedFor removes queued messages whose recipients are ALL among the given real addresses
// (used when a client is disabled/deleted). Messages shared with other recipients are left alone and counted.
func (a *App) cancelQueuedFor(emails []string) (deleted, shared int, err error) {
	if len(emails) == 0 {
		return 0, 0, nil
	}
	set := map[string]bool{}
	for _, e := range emails {
		set[strings.ToLower(e)] = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var ids []string
	err = a.walkQueue(ctx, func(e qEntry) bool {
		any, all := false, true
		for _, rc := range e.Recipients {
			if set[strings.ToLower(rc.Address)] {
				any = true
			} else {
				all = false
			}
		}
		switch {
		case any && all && queueIDRe.MatchString(e.QueueID):
			ids = append(ids, e.QueueID)
		case any:
			shared++
		}
		return true
	})
	if err != nil {
		return 0, shared, err
	}
	if len(ids) == 0 {
		return 0, shared, nil
	}
	if err := a.deleteQueueIDs(ctx, ids); err != nil {
		return 0, shared, err
	}
	return len(ids), shared, nil
}

// deleteQueueIDs removes messages from the Postfix queue (postsuper -d, ids on stdin).
func (a *App) deleteQueueIDs(ctx context.Context, ids []string) error {
	cmd := a.pfCmd(ctx, "postsuper", "-d", "-")
	cmd.Stdin = strings.NewReader(strings.Join(ids, "\n") + "\n")
	if out, e := cmd.CombinedOutput(); e != nil {
		return errors.New("postsuper: " + strings.TrimSpace(string(out)))
	}
	qcMu.Lock()
	qcCache = nil
	qcMu.Unlock()
	return nil
}

// qRcpt is one recipient of a queued message together with the address the sending system wrote (the masked alias).
type qRcpt struct{ Orig, Addr string }

// queueFileRecipients reads the envelope recipients of one queued message from its queue file (postcat). Only the
// original_recipient / recipient records are used; the message itself is never read: through the sudo helper the output is
// cut before the message contents, and without sudo reading stops at the same place.
func (a *App) queueFileRecipients(ctx context.Context, id string) ([]qRcpt, error) {
	if !queueIDRe.MatchString(id) {
		return nil, errors.New("bad queue id")
	}
	cmd := a.pfCmd(ctx, "postcat", "-q", id)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var res []qRcpt
	orig := ""
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case strings.HasPrefix(l, "*** MESSAGE CONTENTS"):
			cmd.Process.Kill() // nothing after this point is needed, or wanted
			cmd.Wait()
			return res, nil
		case strings.HasPrefix(l, "original_recipient: "):
			orig = strings.TrimPrefix(l, "original_recipient: ")
		case strings.HasPrefix(l, "recipient: "):
			res = append(res, qRcpt{Orig: orig, Addr: strings.TrimPrefix(l, "recipient: ")})
			orig = ""
		}
	}
	if err := cmd.Wait(); err != nil && ctx.Err() == nil && len(res) == 0 {
		return nil, err
	}
	return res, nil
}

// cancelQueuedForAlias is used when ONE masked address is disabled or deleted. Queued mail for it is removed if every recipient
// of the message was reached through that alias (the queue file remembers the address the sending system used); messages that also
// carry the client's other aliases or other clients stay (shared); messages whose queue file does not say (unknown) also stay.
// The client's real addresses only narrow the search: postqueue lists them, the queue file says which alias they came from.
func (a *App) cancelQueuedForAlias(alias string, emails []string) (deleted, shared, unknown int, err error) {
	if len(emails) == 0 || alias == "" {
		return 0, 0, 0, nil
	}
	set := map[string]bool{}
	for _, e := range emails {
		set[strings.ToLower(e)] = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var cand []string
	err = a.walkQueue(ctx, func(e qEntry) bool {
		for _, rc := range e.Recipients {
			if set[strings.ToLower(rc.Address)] && queueIDRe.MatchString(e.QueueID) {
				cand = append(cand, e.QueueID)
				break
			}
		}
		return len(cand) < 50000
	})
	if err != nil {
		return 0, 0, 0, err
	}
	var ids []string
	for _, id := range cand {
		rs, e := a.queueFileRecipients(ctx, id)
		if e != nil || len(rs) == 0 {
			unknown++ // delivered or removed in the meantime, or not readable: leave it alone
			continue
		}
		match := 0
		for _, r := range rs {
			if strings.EqualFold(r.Orig, alias) {
				match++
			}
		}
		switch {
		case match == len(rs):
			ids = append(ids, id)
		case match > 0:
			shared++
		}
	}
	if len(ids) > 0 {
		if err := a.deleteQueueIDs(ctx, ids); err != nil {
			return 0, shared, unknown, err
		}
	}
	return len(ids), shared, unknown, nil
}

// cancelForAlias reports what happened for the audit entry.
func (a *App) cancelForAlias(alias string, emails []string) map[string]any {
	del, shared, unknown, err := a.cancelQueuedForAlias(alias, emails)
	out := map[string]any{"cancelled": del, "left_shared": shared, "left_unknown": unknown}
	if err != nil {
		out["error"] = err.Error()
	}
	return out
}
