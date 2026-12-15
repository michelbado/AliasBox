package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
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
}

func newAuditor(db *DB) (*Auditor, error) {
	a := &Auditor{db: db, ch: make(chan Event, 20000), stop: make(chan struct{}), done: make(chan struct{})}
	err := db.r.QueryRow(`SELECT hash FROM audit ORDER BY id DESC LIMIT 1`).Scan(&a.last)
	if err != nil {
		_, a.last = db.anchor() // no rows left (all archived): the chain continues from the last archived row
	}
	go a.run()
	return a, nil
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
	st, err := tx.Prepare(`INSERT INTO audit(ts,kind,actor,ip,action,object,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return prev, err
	}
	defer st.Close()
	for _, e := range batch {
		ts := time.Now().UnixMilli()
		d := "{}"
		if e.Detail != nil {
			if b, err := json.Marshal(e.Detail); err == nil {
				d = string(b)
			}
		}
		h := chainHash(prev, ts, e.Kind, e.Actor, e.IP, e.Action, e.Object, d)
		if _, err := st.Exec(ts, e.Kind, e.Actor, e.IP, e.Action, e.Object, d, prev, h); err != nil {
			tx.Rollback()
			return prev, err
		}
		prev = h
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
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
}

// Verify walks the whole chain in order.
func (a *Auditor) Verify() (VerifyResult, error) {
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
		if ph != prev || chainHash(prev, ts, kind, actor, ip, action, object, detail) != h {
			return VerifyResult{OK: false, Rows: n, BadID: id, Message: "chain broken at row " + strconv.FormatInt(id, 10), LastHash: prev}, nil
		}
		prev = h
		n++
	}
	return VerifyResult{OK: true, Rows: n, Message: "audit chain intact", LastHash: prev}, rows.Err()
}
