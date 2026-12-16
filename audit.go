package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Event is one audit record. kind is "admin" (operations) or "mail" (traffic/activity).
type Event struct {
	Kind   string
	Actor  string
	IP     string
	Action string
	Object string
	Detail map[string]any
	done   chan struct{}
}

// Auditor writes events to a tamper-evident hash chain: every row's hash covers the previous
// row's hash, so editing or deleting a past row is detectable with Verify.
type Auditor struct {
	db   *DB
	ch   chan Event
	stop chan struct{}
	done chan struct{}
	last string
	// B-040: from entry keyedFrom on, every hash is an HMAC-SHA256 with a key derived from the master key, so that someone who only
	// holds the database cannot recompute a valid chain. Older entries keep their plain SHA-256 (nothing is rewritten).
	key       []byte
	keyedFrom int64 // 0 = not keyed (no key given); the value held here, not the one in the database, is what verification trusts
	lastID    int64 // newest entry id ever used (ids only grow, also after archiving)

	mu       sync.Mutex
	boundary string // non-empty: the keyed-chain boundary stored in the database was missing, changed or inconsistent (tampering)
}

const (
	metaKeyedFrom    = "audit_keyed_from"
	metaWitnessInit  = "audit_witness_init"
	metaKeyedFromMAC = "audit_keyed_from_mac" // HMAC(key, "keyed_from:<n>"): the boundary cannot be moved without the key
)

func macKeyedFrom(key []byte, kf int64) string {
	return macKeyedFromString(key, fmt.Sprintf("keyed_from:%d", kf))
}

func macKeyedFromString(key []byte, msg string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil))
}

func (a *Auditor) setBoundaryProblem(msg string) {
	a.mu.Lock()
	if a.boundary == "" {
		a.boundary = msg
	}
	a.mu.Unlock()
}

// rowIsKeyed reports how entry id's stored hash verifies: keyed (HMAC), plain (SHA-256), or neither.
func (a *Auditor) rowVerifiesAs(id int64) (keyed, plain, exists bool) {
	var ts int64
	var kind, actor, ip, action, object, detail, prev, hash string
	if a.db.r.QueryRow(`SELECT ts,kind,actor,ip,action,object,detail,prev_hash,hash FROM audit WHERE id=?`, id).Scan(&ts, &kind, &actor, &ip, &action, &object, &detail, &prev, &hash) != nil {
		return false, false, false
	}
	return chainMAC(a.key, prev, ts, kind, actor, ip, action, object, detail) == hash, chainHash(prev, ts, kind, actor, ip, action, object, detail) == hash, true
}

func (a *Auditor) witnessMarkerOK() bool {
	return hmac.Equal([]byte(a.db.metaGet(metaWitnessInit)), []byte(macKeyedFromString(a.key, "witness_init")))
}

// storeBoundary writes the boundary with its tag and, if there is none, the initial anchor record with its marker.
func (a *Auditor) storeBoundary(kf int64) error {
	for k, v := range map[string]string{metaKeyedFrom: strconv.FormatInt(kf, 10), metaKeyedFromMAC: macKeyedFrom(a.key, kf)} {
		if _, err := a.db.w.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v); err != nil {
			return err
		}
	}
	return nil
}

func (a *Auditor) initWitness() {
	if a.witnessMarkerOK() {
		return
	}
	if a.db.metaGet(metaAnchorN) == "" && a.db.metaGet(metaAnchorLine) == "" && a.db.metaGet(metaAnchorMAC) == "" {
		for k, v := range map[string]string{metaAnchorN: "0", metaAnchorLine: "", metaAnchorMAC: anchorWitnessMAC(a.key, 0, "")} {
			a.db.w.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
		}
	}
	a.db.w.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, metaWitnessInit, macKeyedFromString(a.key, "witness_init"))
}

// AdoptLegacyBoundary is the explicit operator action (aliasbox adopt-audit-boundary) for a database that an earlier version keyed
// without tagging the boundary: it adopts the boundary only if the chain proves it (see boundaryAdoptable).
func (a *Auditor) AdoptLegacyBoundary() (int64, error) {
	kf, _ := strconv.ParseInt(a.db.metaGet(metaKeyedFrom), 10, 64)
	if kf == 0 {
		return 0, fmt.Errorf("no keyed-chain boundary is stored")
	}
	if hmac.Equal([]byte(a.db.metaGet(metaKeyedFromMAC)), []byte(macKeyedFrom(a.key, kf))) {
		return kf, fmt.Errorf("the boundary (entry #%d) is already authenticated", kf)
	}
	var maxID int64
	a.db.r.QueryRow(`SELECT COALESCE(MAX(id),0) FROM audit`).Scan(&maxID)
	if !a.boundaryAdoptable(kf, maxID) {
		return kf, fmt.Errorf("the chain does not prove entry #%d as the boundary (or this is not a database from an earlier version): it is NOT adopted", kf)
	}
	if err := a.storeBoundary(kf); err != nil {
		return kf, err
	}
	a.initWitness()
	return kf, nil
}

// boundaryAdoptable: may an unauthenticated boundary (written by an earlier version) be adopted? Only if the chain proves it: the
// boundary is not beyond the next entry, entry kf (when it exists) is really keyed, and entry kf-1 exists and is really plain.
// Anything else (rows missing, a number past the end, a keyed entry before the boundary) is treated as tampering. It is also refused
// once the database holds the anchor witness: a version that wrote that also wrote the authenticated boundary.
func (a *Auditor) boundaryAdoptable(kf, maxID int64) bool {
	if kf < 1 || kf > maxID || a.db.metaGet(metaAnchorMAC) != "" || a.witnessMarkerOK() {
		return false
	}
	if k, _, ok := a.rowVerifiesAs(kf); !ok || !k {
		return false
	}
	if kf > 1 {
		if _, p, ok := a.rowVerifiesAs(kf - 1); !ok || !p {
			return false
		}
	}
	return true
}

// newAuditor starts the audit writer. With a key the chain becomes keyed from the next entry on (for a new database: from the
// first entry); an existing plain chain is continued, not rewritten, and the upgrade is itself an audit entry.
func newAuditor(db *DB, key []byte) (*Auditor, error) {
	a := &Auditor{db: db, ch: make(chan Event, 20000), stop: make(chan struct{}), done: make(chan struct{}), key: key}
	err := db.r.QueryRow(`SELECT hash FROM audit ORDER BY id DESC LIMIT 1`).Scan(&a.last)
	if err != nil {
		_, a.last = db.anchor() // no rows left (all archived): the chain continues from the last archived row
	}
	var maxID int64
	db.r.QueryRow(`SELECT COALESCE(MAX(id),0) FROM audit`).Scan(&maxID)
	anchorID, _ := db.anchor()
	if anchorID > maxID {
		maxID = anchorID
	}
	a.lastID = maxID
	upgraded := false
	var problem string
	if len(key) > 0 {
		setMeta := a.storeBoundary
		kf, _ := strconv.ParseInt(db.metaGet(metaKeyedFrom), 10, 64)
		mac := db.metaGet(metaKeyedFromMAC)
		var rowsLeft int64
		db.r.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&rowsLeft)
		switch {
		case kf != 0 && hmac.Equal([]byte(mac), []byte(macKeyedFrom(key, kf))):
			// the boundary is authentic
		case kf != 0 && mac == "" && !a.witnessMarkerOK():
			// a database keyed by an earlier version, before the boundary carried a tag. It is NOT adopted automatically (that would
			// let a deleted tag pass as legacy): the operator confirms it with `aliasbox adopt-audit-boundary`, which checks the chain
			problem = fmt.Sprintf("the keyed-chain boundary (entry #%d) has no authentication tag, as written by an earlier version: run `aliasbox adopt-audit-boundary` once on the server to confirm it", kf)
		case kf != 0:
			problem = fmt.Sprintf("the keyed-chain boundary stored in the database (entry #%d) is not the one this server wrote: it was moved by somebody with write access to the database", kf)
		case rowsLeft > 0 && func() bool { k, _, ok := a.rowVerifiesAs(maxID); return ok && k }():
			// no boundary stored but the newest entry is keyed: the chain WAS keyed, so the boundary was deleted. Recover it by walking back.
			kf = maxID
			for kf > 1 {
				if k, _, ok := a.rowVerifiesAs(kf - 1); !ok || !k {
					break
				}
				kf--
			}
			problem = fmt.Sprintf("the keyed-chain boundary was removed from the database (recovered as entry #%d from the chain itself)", kf)
			if err := setMeta(kf); err != nil {
				return nil, err
			}
		default:
			// first start with a key: an existing plain chain is continued, a new database is keyed from its first entry
			kf = maxID + 1
			if err := setMeta(kf); err != nil {
				return nil, err
			}
			upgraded = maxID > 0
		}
		a.keyedFrom = kf
		// the record of how many anchors exist is initialised (n=0) the first time, together with a marker that says it exists: a
		// record that is missing while the marker is there was deleted (auditanchor.go); anchors written later are also logged in the
		// keyed chain itself, which contradicts a record that was reset or replayed
		if problem == "" || !strings.Contains(problem, "no authentication tag") {
			a.initWitness()
		}
	}
	if problem != "" {
		a.boundary = problem
		log.Printf("AUDIT CHAIN: %s", problem)
	}
	go a.run()
	if upgraded {
		a.Log(Event{Kind: "admin", Actor: "system", IP: "-", Action: "audit.chain_keyed", Object: "audit", Detail: map[string]any{"keyed_from": a.keyedFrom}})
	}
	if problem != "" {
		a.Log(Event{Kind: "admin", Actor: "system", IP: "-", Action: "audit.boundary_tampered", Object: "audit", Detail: map[string]any{"detail": problem}})
	}
	return a, nil
}

// hash is the chain hash of entry id: HMAC from keyedFrom on, plain SHA-256 before it.
func (a *Auditor) hash(id int64, prev string, ts int64, kind, actor, ip, action, object, detail string) string {
	if len(a.key) > 0 && a.keyedFrom > 0 && id >= a.keyedFrom {
		return chainMAC(a.key, prev, ts, kind, actor, ip, action, object, detail)
	}
	return chainHash(prev, ts, kind, actor, ip, action, object, detail)
}

func chainMAC(key []byte, prev string, ts int64, kind, actor, ip, action, object, detail string) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s\n%d\n%s\n%s\n%s\n%s\n%s\n%s", prev, ts, kind, actor, ip, action, object, detail)
	return hex.EncodeToString(m.Sum(nil))
}

// Log queues an event (non-blocking unless the buffer is full, which applies backpressure).
func (a *Auditor) Log(e Event) { a.ch <- e }

// LogSync returns once the event is committed. Used for admin operations.
func (a *Auditor) LogSync(e Event) {
	e.done = make(chan struct{})
	a.ch <- e
	<-e.done
}

func (a *Auditor) Close() {
	close(a.stop)
	<-a.done
}

func chainHash(prev string, ts int64, kind, actor, ip, action, object, detail string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%d\n%s\n%s\n%s\n%s\n%s\n%s", prev, ts, kind, actor, ip, action, object, detail)
	return hex.EncodeToString(h.Sum(nil))
}

func (a *Auditor) run() {
	defer close(a.done)
	for {
		var batch []Event
		select {
		case e := <-a.ch:
			batch = append(batch, e)
		case <-a.stop:
			// drain what is left, then exit
			for {
				select {
				case e := <-a.ch:
					batch = append(batch, e)
				default:
					if len(batch) > 0 {
						a.flush(batch)
					}
					return
				}
			}
		}
		deadline := time.After(15 * time.Millisecond)
	collect:
		for len(batch) < 1000 {
			select {
			case e := <-a.ch:
				batch = append(batch, e)
			case <-deadline:
				break collect
			}
		}
		a.flush(batch)
	}
}

func (a *Auditor) flush(batch []Event) {
	for attempt := 0; ; attempt++ {
		last, err := a.write(batch, a.last)
		if err == nil {
			a.last = last
			break
		}
		metrics.auditFailures.Add(1)
		log.Printf("audit write failed (attempt %d): %v", attempt+1, err)
		time.Sleep(time.Second)
	}
	for _, e := range batch {
		if e.done != nil {
			close(e.done)
		}
	}
}

func (a *Auditor) write(batch []Event, prev string) (string, error) {
	tx, err := a.db.w.Begin()
	if err != nil {
		return prev, err
	}
	st, err := tx.Prepare(`INSERT INTO audit(id,ts,kind,actor,ip,action,object,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return prev, err
	}
	defer st.Close()
	id := a.lastID
	for _, e := range batch {
		ts := time.Now().UnixMilli()
		d := "{}"
		if e.Detail != nil {
			if b, err := json.Marshal(e.Detail); err == nil {
				d = string(b)
			}
		}
		id++ // explicit ids: they only grow, even if every older row was archived and deleted
		h := a.hash(id, prev, ts, e.Kind, e.Actor, e.IP, e.Action, e.Object, d)
		if _, err := st.Exec(id, ts, e.Kind, e.Actor, e.IP, e.Action, e.Object, d, prev, h); err != nil {
			tx.Rollback()
			return prev, err
		}
		prev = h
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	a.lastID = id
	return prev, nil
}

type VerifyResult struct {
	OK       bool   `json:"ok"`
	Rows     int64  `json:"rows"`
	BadID    int64  `json:"bad_id,omitempty"`
	Message  string `json:"message"`
	LastHash string `json:"last_hash"`
	// retention (auditretention.go): rows moved to the archive files, and whether those files still lead to the anchor
	ArchivedRows int64          `json:"archived_rows,omitempty"`
	Archive      *archiveVerify `json:"archive,omitempty"`
	// keyed chain and anchors (auditanchor.go)
	KeyedFrom int64         `json:"keyed_from,omitempty"`
	Anchors   *anchorVerify `json:"anchors,omitempty"`
}

// Verify walks the whole chain in order.
func (a *Auditor) Verify() (VerifyResult, error) {
	if len(a.key) > 0 { // the boundary in the database must still be the one this process started with, and authentic
		cur, _ := strconv.ParseInt(a.db.metaGet(metaKeyedFrom), 10, 64)
		if cur != a.keyedFrom || !hmac.Equal([]byte(a.db.metaGet(metaKeyedFromMAC)), []byte(macKeyedFrom(a.key, a.keyedFrom))) {
			a.setBoundaryProblem(fmt.Sprintf("the keyed-chain boundary in the database no longer matches (entry #%d expected): it was changed by somebody with write access to the database", a.keyedFrom))
		}
	}
	a.mu.Lock()
	problem := a.boundary
	a.mu.Unlock()
	if problem != "" {
		return VerifyResult{OK: false, Message: problem, KeyedFrom: a.keyedFrom}, nil
	}
	rows, err := a.db.r.Query(`SELECT id,ts,kind,actor,ip,action,object,detail,prev_hash,hash FROM audit ORDER BY id`)
	if err != nil {
		return VerifyResult{}, err
	}
	defer rows.Close()
	_, prev := a.db.anchor() // after archiving, the first remaining row continues from the last archived row
	var n int64
	for rows.Next() {
		var id, ts int64
		var kind, actor, ip, action, object, detail, ph, h string
		if err := rows.Scan(&id, &ts, &kind, &actor, &ip, &action, &object, &detail, &ph, &h); err != nil {
			return VerifyResult{}, err
		}
		if ph != prev || a.hash(id, prev, ts, kind, actor, ip, action, object, detail) != h {
			return VerifyResult{OK: false, Rows: n, BadID: id, Message: "chain broken at row " + strconv.FormatInt(id, 10), LastHash: prev}, nil
		}
		prev = h
		n++
	}
	return VerifyResult{OK: true, Rows: n, Message: "audit chain intact", LastHash: prev}, rows.Err()
}
