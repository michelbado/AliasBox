package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Anchors of the admin audit chain (B-040). A hash chain proves that nothing in the middle was changed, but not that the END is
// still where it was: whoever can write the database can cut off the last entries, or rewrite a stretch of the chain, and the
// rest still verifies. So the newest entry id and hash are *anchored* somewhere the database cannot reach:
//   - locally, an append-only file (ALIASBOX_AUDIT_ANCHOR_FILE), a line every hour when something new was logged, each line
//     carrying the hash of the line before it (so cutting that file is detectable too);
//   - off the server, once a day (ALIASBOX_AUDIT_ANCHOR_SEND_HOURS) as a message through the alert recipients that chose the
//     kind "Daily audit-log anchor" (e-mail or webhook): somebody who does not live on this server keeps a copy.
// "Verify integrity" compares the database with the local file; an anchor from an off-server copy can be checked with
// `aliasbox verify-audit-anchor <id> <hash>` or the Audit page API. Honest limit: an attacker with full control of the server
// can also forge the local file; only the copies that left the server survive that.

type anchorLine struct {
	N         int64  `json:"n"` // 1, 2, 3, ...: a cut tail or a replaced file shows as a missing number
	T         int64  `json:"t"` // unix seconds
	ID        int64  `json:"id"`
	Hash      string `json:"hash"`
	KeyedFrom int64  `json:"keyed_from"`
	Prev      string `json:"prev"` // sha256 of the previous line (empty for the first)
}

type anchorVerify struct {
	OK       bool     `json:"ok"`
	Checked  int      `json:"checked"`
	Archived int      `json:"archived"` // anchors of entries that were archived (covered by the archive check)
	Problems []string `json:"problems"`
	Last     int64    `json:"last_anchor_at,omitempty"`
	Message  string   `json:"message"`
}

func sha256s(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// readAnchorLines returns the parsed lines and their raw bytes.
func readAnchorLines(path string) ([]anchorLine, [][]byte, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	var lines []anchorLine
	var raws [][]byte
	r := bufio.NewReaderSize(f, 1<<16)
	for {
		raw, err := r.ReadBytes('\n')
		if len(strings.TrimSpace(string(raw))) > 0 {
			var l anchorLine
			if jerr := json.Unmarshal(raw, &l); jerr != nil {
				return lines, raws, fmt.Errorf("an anchor line cannot be read")
			}
			lines = append(lines, l)
			raws = append(raws, append([]byte(nil), raw...))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return lines, raws, err
		}
	}
	return lines, raws, nil
}

// newestEntry is the newest audit row, or the archive anchor when every row was archived.
func (a *App) newestEntry() (id int64, hash string, ok bool) {
	if err := a.db.r.QueryRow(`SELECT id,hash FROM audit ORDER BY id DESC LIMIT 1`).Scan(&id, &hash); err == nil {
		return id, hash, true
	}
	if aid, ah := a.db.anchor(); aid > 0 {
		return aid, ah, true
	}
	return 0, "", false
}

// writeAuditAnchor appends an anchor line if something new was logged since the last one; it reports whether it wrote.
func (a *App) writeAuditAnchor(now time.Time) (anchorLine, bool, error) {
	id, hash, ok := a.newestEntry()
	if !ok {
		return anchorLine{}, false, nil
	}
	// an anchor entry (logged below) is not new activity: anchoring only because of it would write a line every hour for ever
	var newestAction string
	a.db.r.QueryRow(`SELECT action FROM audit WHERE id=?`, id).Scan(&newestAction)
	lines, raws, err := readAnchorLines(a.cfg.AuditAnchorFile)
	if err != nil {
		return anchorLine{}, false, fmt.Errorf("the anchor file cannot be read: %w", err)
	}
	if newestAction == "audit.anchor" && len(lines) > 0 {
		return lines[len(lines)-1], false, nil
	}
	var prev string
	if n := len(lines); n > 0 {
		if lines[n-1].ID == id && lines[n-1].Hash == hash {
			return lines[n-1], false, nil
		}
		prev = sha256s(raws[n-1])
	}
	l := anchorLine{N: int64(len(lines)) + 1, T: now.Unix(), ID: id, Hash: hash, KeyedFrom: a.audit.keyedFrom, Prev: prev}
	b, _ := json.Marshal(l)
	f, err := os.OpenFile(a.cfg.AuditAnchorFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return l, false, err
	}
	defer f.Close()
	line := append(b, '\n') // the verifier hashes a line WITH its newline (as read back)
	if _, err := f.Write(line); err != nil {
		return l, false, err
	}
	if err := f.Sync(); err != nil {
		return l, true, err
	}
	lh := sha256s(line)
	a.recordAnchorWitness(l.N, lh)
	// ...and in the keyed chain: without the key nobody can remove or rewrite that entry, and the numbers in it only grow, so a record
	// that is later reset, rolled back or replayed (also across a restart) is contradicted by the chain itself
	a.audit.LogSync(Event{Kind: "admin", Actor: "system", IP: "-", Action: "audit.anchor", Object: "audit", Detail: map[string]any{"n": l.N, "line": lh, "anchored_id": id}})
	return l, true, nil
}

// The witness: how many anchor lines exist and the hash of the newest one, in the database under an HMAC. If the anchor file is later
// deleted, emptied or cut, the verification still knows it should contain that many lines (a missing file is not "no anchors yet").
// Someone with the database but not the key cannot forge or move it; the off-server copies remain the defence against more.
const (
	metaAnchorN    = "audit_anchor_n"
	metaAnchorLine = "audit_anchor_line"
	metaAnchorMAC  = "audit_anchor_mac"
)

func anchorWitnessMAC(key []byte, n int64, lineHash string) string {
	return macKeyedFromString(key, fmt.Sprintf("anchor:%d:%s", n, lineHash))
}

// anchorMem is what this running process last wrote: if the database later holds less, somebody removed or rolled back the record.
type anchorMem struct {
	mu   sync.Mutex
	n    int64
	line string
}

func (a *App) recordAnchorWitness(n int64, lineHash string) {
	if len(a.audit.key) == 0 {
		return
	}
	a.anchorMem.mu.Lock()
	a.anchorMem.n, a.anchorMem.line = n, lineHash
	a.anchorMem.mu.Unlock()
	for k, v := range map[string]string{metaAnchorN: strconv.FormatInt(n, 10), metaAnchorLine: lineHash, metaAnchorMAC: anchorWitnessMAC(a.audit.key, n, lineHash)} {
		a.db.w.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	}
}

// verifyAuditAnchors compares every local anchor with the database.
func (a *App) verifyAuditAnchors() anchorVerify {
	res := anchorVerify{OK: true, Problems: []string{}}
	lines, raws, err := readAnchorLines(a.cfg.AuditAnchorFile)
	if err != nil {
		return anchorVerify{Problems: []string{err.Error()}, Message: "the anchor file is damaged"}
	}
	problem := func(format string, args ...any) {
		res.OK = false
		if len(res.Problems) < 10 {
			res.Problems = append(res.Problems, fmt.Sprintf(format, args...))
		}
	}
	// the witness says how many lines the file must hold, and which one is the newest
	if len(a.audit.key) > 0 {
		rawN := a.db.metaGet(metaAnchorN)
		wn, _ := strconv.ParseInt(rawN, 10, 64)
		wl, wm := a.db.metaGet(metaAnchorLine), a.db.metaGet(metaAnchorMAC)
		markerOK := hmac.Equal([]byte(a.db.metaGet(metaWitnessInit)), []byte(macKeyedFromString(a.audit.key, "witness_init")))
		a.anchorMem.mu.Lock()
		memN, memLine := a.anchorMem.n, a.anchorMem.line
		a.anchorMem.mu.Unlock()
		// what the chain itself says: the newest anchor entry (keyed, so it cannot be removed or rewritten without the key)
		var chainN int64
		var chainLine string
		var det string
		if a.db.r.QueryRow(`SELECT detail FROM audit WHERE action='audit.anchor' ORDER BY id DESC LIMIT 1`).Scan(&det) == nil {
			var d struct {
				N    int64  `json:"n"`
				Line string `json:"line"`
			}
			if json.Unmarshal([]byte(det), &d) == nil {
				chainN, chainLine = d.N, d.Line
			}
		}
		switch {
		case chainN > 0 && (wn < chainN || (wn == chainN && wl != chainLine) || int64(len(lines)) < chainN):
			problem("the audit log records that at least %d anchors were written, but the anchor record holds %d and the file %d: the record or the file was reset, rolled back or cut", chainN, wn, len(lines))
		case rawN == "" && wl == "" && wm == "" && (markerOK || memN > 0):
			problem("the record of how many anchors exist was removed from the database")
		case rawN == "" && wl == "" && wm == "":
			// a database from before the record existed (no marker yet): nothing to demand
		case !hmac.Equal([]byte(wm), []byte(anchorWitnessMAC(a.audit.key, wn, wl))):
			problem("the record of how many anchors exist was changed in the database")
		case wn < memN || (wn == memN && memN > 0 && wl != memLine):
			problem("the record of how many anchors exist was rolled back or replaced in the database while the server was running")
		case wn == 0:
			// initialised, nothing anchored yet: nothing to demand
		case int64(len(lines)) < wn:
			problem("the anchor file holds %d anchors but it must hold at least %d: it was deleted, emptied or cut", len(lines), wn)
		case sha256s(raws[wn-1]) != wl:
			problem("anchor %d in the anchor file is not the one that was written: the file was replaced or edited", wn)
		}
	}
	var maxID int64
	a.db.r.QueryRow(`SELECT COALESCE(MAX(id),0) FROM audit`).Scan(&maxID)
	archID, archHash := a.db.anchor()
	prev := ""
	for i, l := range lines {
		when := time.Unix(l.T, 0).UTC().Format("2006-01-02 15:04")
		if l.N != 0 && l.N != int64(i)+1 {
			problem("anchor number %d is out of place at line %d (%s)", l.N, i+1, when)
		}
		if l.KeyedFrom > 0 && a.audit.keyedFrom > 0 && l.KeyedFrom != a.audit.keyedFrom {
			problem("the keyed-chain boundary was entry #%d when anchor %d was made on %s, it is #%d now", l.KeyedFrom, i+1, when, a.audit.keyedFrom)
		}
		if l.Prev != prev {
			problem("the anchor file was cut or edited at line %d (%s)", i+1, when)
		}
		prev = sha256s(raws[i])
		res.Last = l.T
		switch {
		case archID > 0 && l.ID <= archID:
			res.Archived++
			if l.ID == archID && l.Hash != archHash {
				problem("the archived entry #%d does not match its anchor of %s", l.ID, when)
			}
			continue
		}
		res.Checked++
		var h string
		if err := a.db.r.QueryRow(`SELECT hash FROM audit WHERE id=?`, l.ID).Scan(&h); err != nil {
			if l.ID > maxID {
				problem("the audit log ends at #%d but #%d was anchored on %s: the newest %d entries were removed", maxID, l.ID, when, l.ID-maxID)
			} else {
				problem("audit entry #%d, anchored on %s, is missing", l.ID, when)
			}
			continue
		}
		if h != l.Hash {
			problem("audit entry #%d was changed after it was anchored on %s", l.ID, when)
		}
	}
	switch {
	case len(lines) == 0:
		res.Message = "no anchors recorded yet (the first one is written within a few minutes of start-up and then every hour)"
	case !res.OK:
		res.Message = fmt.Sprintf("%d problem(s) between the audit log and its anchors", len(res.Problems))
	default:
		res.Message = fmt.Sprintf("%d anchors match the audit log", len(lines))
	}
	return res
}

// ---------- off-server copy ----------

const metaAnchorSent = "audit_anchor_sent"

func (a *App) anchorRecipients() int {
	n := 0
	for _, r := range a.loadRecipients() {
		if !r.Disabled && r.Target != "" && r.wants("audit_anchor") {
			n++
		}
	}
	return n
}

// sendAuditAnchor sends the newest id and hash to the alert recipients that chose the "Daily audit-log anchor" kind, once per
// ALIASBOX_AUDIT_ANCHOR_SEND_HOURS. It returns true when it sent.
func (a *App) sendAuditAnchor(now time.Time) bool { return a.sendAuditAnchorMaybeForced(now, false) }

// sendAuditAnchorMaybeForced: force = send now whatever the schedule says (a superadmin testing the channel); the kind and the
// recipients still have to exist.
func (a *App) sendAuditAnchorMaybeForced(now time.Time, force bool) bool {
	hours := a.cfg.AuditAnchorSendHours
	if (hours <= 0 && !force) || !a.alertKindEnabled("audit_anchor") {
		return false
	}
	if last, _ := strconv.ParseInt(a.db.metaGet(metaAnchorSent), 10, 64); !force && last > 0 && now.Sub(time.Unix(last, 0)) < time.Duration(hours)*time.Hour {
		return false
	}
	if a.anchorRecipients() == 0 {
		return false // nobody receives it yet: try again once somebody does
	}
	id, hash, ok := a.newestEntry()
	if !ok {
		return false
	}
	ev := alertEvent{Key: "audit_anchor|audit", Kind: "audit_anchor", Component: "audit", State: "info", Level: "ok", At: now.Unix(),
		Detail: fmt.Sprintf("newest audit entry #%d, hash %s, at %s UTC (the chain has been keyed since entry #%d)", id, hash, now.UTC().Format("2006-01-02 15:04"), a.audit.keyedFrom)}
	a.alertDispatch([]alertEvent{ev})
	a.db.w.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, metaAnchorSent, strconv.FormatInt(now.Unix(), 10))
	return true
}

// ---------- self-check, loop, health ----------

type auditCheckState struct {
	mu       sync.Mutex
	at       time.Time
	chainOK  bool
	chainMsg string
	anchors  anchorVerify
	archive  *archiveVerify
	writeErr string
}

// runAuditCheck verifies the chain, its archives and its anchors and keeps the answer for the health page.
func (a *App) runAuditCheck() {
	v, err := a.audit.Verify()
	st := &a.auditCheck
	st.mu.Lock()
	defer st.mu.Unlock()
	st.at, st.chainOK, st.chainMsg = time.Now(), err == nil && v.OK, v.Message
	if err != nil {
		st.chainMsg = err.Error()
	}
	st.anchors = a.verifyAuditAnchors()
	st.archive = nil
	if id, _ := a.db.anchor(); id > 0 {
		av := a.verifyAuditArchives()
		st.archive = &av
	}
	if !st.chainOK || !st.anchors.OK || (st.archive != nil && !st.archive.OK) {
		log.Printf("AUDIT CHECK FAILED: chain=%q anchors=%v", st.chainMsg, st.anchors.Problems)
		a.audit.Log(Event{Kind: "admin", Actor: "system", IP: "-", Action: "audit.check_failed", Object: "audit", Detail: map[string]any{"chain": st.chainMsg, "anchor_problems": st.anchors.Problems}})
	}
}

func (a *App) auditAnchorLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(90 * time.Second):
	}
	lastCheck := time.Time{}
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("audit anchor crashed (continuing): %v", r)
				}
			}()
			if _, _, err := a.writeAuditAnchor(time.Now()); err != nil {
				a.auditCheck.mu.Lock()
				a.auditCheck.writeErr = err.Error()
				a.auditCheck.mu.Unlock()
				log.Printf("audit anchor: %v", err)
			} else {
				a.auditCheck.mu.Lock()
				a.auditCheck.writeErr = ""
				a.auditCheck.mu.Unlock()
			}
			a.sendAuditAnchor(time.Now())
			if time.Since(lastCheck) > 6*time.Hour {
				lastCheck = time.Now()
				a.runAuditCheck()
			}
		}()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

func (a *App) checkAuditAnchor() compStatus {
	st := &a.auditCheck
	st.mu.Lock()
	defer st.mu.Unlock()
	var notes []string
	level := "ok"
	if st.writeErr != "" {
		level = worse(level, "warn")
		notes = append(notes, "the anchor file cannot be written: "+st.writeErr)
	}
	if !st.at.IsZero() && time.Since(st.at) < 48*time.Hour {
		if !st.chainOK {
			level = worse(level, "crit")
			notes = append(notes, "the audit chain does not verify: "+st.chainMsg)
		}
		if !st.anchors.OK {
			level = worse(level, "crit")
			notes = append(notes, "the audit log does not match its anchors: "+strings.Join(st.anchors.Problems, "; "))
		}
		if st.archive != nil && !st.archive.OK {
			level = worse(level, "crit")
			notes = append(notes, "archived audit history: "+st.archive.Message)
		}
	} else if time.Since(startedAt) > 12*time.Hour {
		level = worse(level, "warn")
		notes = append(notes, "the audit log has not been checked against its anchors for 48 hours")
	}
	if level != "ok" {
		return compStatus{"audit_anchor", level, "audit log integrity: " + strings.Join(notes, "; ")}
	}
	d := fmt.Sprintf("the audit chain is keyed since entry #%d and anchored", a.audit.keyedFrom)
	if last, _ := strconv.ParseInt(a.db.metaGet(metaAnchorSent), 10, 64); last > 0 {
		d += "; off-server copy sent " + humanDur(int64(time.Since(time.Unix(last, 0)).Seconds())) + " ago"
	} else if a.anchorRecipients() == 0 {
		d += "; no recipient gets the daily off-server copy yet (add one on the Alerts page)"
	}
	return compStatus{"audit_anchor", "ok", d}
}

// ---------- API ----------

// auditAnchorCheck: does an anchor from an off-server copy (id and hash) match the audit log?
func (a *App) auditAnchorCheck(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	hash := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("hash")))
	if err != nil || id <= 0 || len(hash) != 64 {
		return nil, bad("give the entry number (id) and its 64-character hash")
	}
	kf, _ := strconv.ParseInt(r.URL.Query().Get("keyed_from"), 10, 64)
	res := a.checkAnchorValue(id, hash)
	if kf > 0 && a.audit.keyedFrom > 0 && kf != a.audit.keyedFrom {
		res = map[string]any{"match": false, "status": "different", "detail": fmt.Sprintf("the keyed-chain boundary was entry #%d when this anchor was made and is #%d now: the chain was rewritten", kf, a.audit.keyedFrom)}
	}
	return res, nil
}

func (a *App) checkAnchorValue(id int64, hash string) map[string]any {
	archID, archHash := a.db.anchor()
	var h string
	var maxID int64
	a.db.r.QueryRow(`SELECT COALESCE(MAX(id),0) FROM audit`).Scan(&maxID)
	switch {
	case a.db.r.QueryRow(`SELECT hash FROM audit WHERE id=?`, id).Scan(&h) == nil:
		if h == hash {
			return map[string]any{"match": true, "status": "match", "detail": fmt.Sprintf("entry #%d is exactly as it was when this anchor was made", id)}
		}
		return map[string]any{"match": false, "status": "different", "detail": fmt.Sprintf("entry #%d exists but its hash is different: the audit log was changed after this anchor", id)}
	case archID > 0 && id == archID:
		return map[string]any{"match": archHash == hash, "status": map[bool]string{true: "match", false: "different"}[archHash == hash], "detail": "this entry was archived; compared with the archive anchor"}
	case archID > 0 && id < archID:
		return map[string]any{"match": false, "status": "archived", "detail": "this entry was archived; run Verify integrity to check the archive files"}
	case id > maxID:
		return map[string]any{"match": false, "status": "missing", "detail": fmt.Sprintf("the audit log ends at #%d but this anchor is for #%d: the newest entries were removed", maxID, id)}
	}
	return map[string]any{"match": false, "status": "missing", "detail": fmt.Sprintf("entry #%d is missing from the audit log", id)}
}

// auditAnchorSendNow: POST /audit/anchor/send (superadmin) sends the newest anchor to the recipients now.
func (a *App) auditAnchorSendNow(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	if !a.alertKindEnabled("audit_anchor") {
		return nil, conflict("the alert kind \"Daily audit-log anchor\" is switched off on the Alerts page")
	}
	n := a.anchorRecipients()
	if n == 0 {
		return nil, conflict("nobody receives the anchor yet: on the Alerts page add a recipient and tick \"Daily audit-log anchor\"")
	}
	sent := a.sendAuditAnchorMaybeForced(time.Now(), true)
	a.adm(p, "audit.anchor_send", "audit", map[string]any{"recipients": n, "sent": sent})
	return map[string]any{"sent": sent, "recipients": n}, nil
}
