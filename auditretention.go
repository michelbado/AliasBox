package main

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Retention of the administrative audit log (B-006). By default nothing is ever deleted (ALIASBOX_AUDIT_RETAIN_DAYS=0). With a
// retention set, rows older than that are *archived*: written, in order and with their hashes, to compressed files in
// ALIASBOX_AUDIT_ARCHIVE_DIR, read back and checked, and only then deleted from the database. The hash chain survives
// because the hash of the last archived row is kept in the database as the anchor: the first remaining row must continue
// from it, and the archive files continue the chain from the very first row up to the anchor, so archived history can still be
// verified. A legal hold (environment or the Audit page) stops all archiving and deleting until it is lifted.
//
// The anchor lives in the same database as the chain, so someone who can rewrite the database can forge it (B-040 keeps
// keeping a copy of the latest hash outside the database); the archive files, if kept elsewhere, expose such a forgery.

const (
	metaAnchorID    = "audit_anchor_id"
	metaAnchorHash  = "audit_anchor_hash"
	metaArchived    = "audit_archived_rows"
	metaArchivedTS  = "audit_archived_until"
	metaHold        = "audit_hold"
	archiveBatchMax = 50000
)

var archiveNameRe = regexp.MustCompile(`^audit-(\d{12})-(\d{12})\.jsonl\.gz$`)

type archivedRow struct {
	ID     int64  `json:"id"`
	TS     int64  `json:"ts"`
	Kind   string `json:"kind"`
	Actor  string `json:"actor"`
	IP     string `json:"ip"`
	Action string `json:"action"`
	Object string `json:"object"`
	Detail string `json:"detail"`
	Prev   string `json:"prev_hash"`
	Hash   string `json:"hash"`
}

func (d *DB) metaGet(k string) string {
	var v string
	d.w.QueryRow(`SELECT v FROM meta WHERE k=?`, k).Scan(&v)
	return v
}

// anchor returns the id and hash of the last archived row (id 0 and "genesis" when nothing was archived).
func (d *DB) anchor() (int64, string) {
	id, _ := strconv.ParseInt(d.metaGet(metaAnchorID), 10, 64)
	h := d.metaGet(metaAnchorHash)
	if id == 0 || h == "" {
		return 0, "genesis"
	}
	return id, h
}

type holdInfo struct {
	On     bool   `json:"on"`
	Reason string `json:"reason,omitempty"`
	By     string `json:"by,omitempty"`
	Since  int64  `json:"since,omitempty"`
	Source string `json:"source,omitempty"` // "environment" | "page"
}

func (a *App) legalHold() holdInfo {
	if a.cfg.AuditLegalHold {
		return holdInfo{On: true, Source: "environment", Reason: "ALIASBOX_AUDIT_LEGAL_HOLD is set"}
	}
	var h holdInfo
	if raw := a.db.metaGet(metaHold); raw != "" && json.Unmarshal([]byte(raw), &h) == nil && h.On {
		h.Source = "page"
		return h
	}
	return holdInfo{}
}

// archiveAudit archives (and deletes) rows older than the retention, in batches; it returns how many rows it moved.
func (a *App) archiveAudit(ctx context.Context, now time.Time) (int, error) {
	if a.cfg.AuditRetainDays <= 0 {
		return 0, nil
	}
	if h := a.legalHold(); h.On {
		return 0, nil
	}
	cutoff := now.AddDate(0, 0, -a.cfg.AuditRetainDays).UnixMilli()
	total := 0
	for ctx.Err() == nil {
		n, err := a.archiveBatch(cutoff)
		total += n
		if err != nil || n < archiveBatchMax {
			return total, err
		}
	}
	return total, ctx.Err()
}

func (a *App) archiveBatch(cutoff int64) (int, error) {
	anchorID, anchorHash := a.db.anchor()
	rows, err := a.db.r.Query(`SELECT id,ts,kind,actor,ip,action,object,detail,prev_hash,hash FROM audit WHERE id>? ORDER BY id LIMIT ?`, anchorID, archiveBatchMax)
	if err != nil {
		return 0, err
	}
	var batch []archivedRow
	prev := anchorHash
	prevID := anchorID
	for rows.Next() {
		var r archivedRow
		if err := rows.Scan(&r.ID, &r.TS, &r.Kind, &r.Actor, &r.IP, &r.Action, &r.Object, &r.Detail, &r.Prev, &r.Hash); err != nil {
			rows.Close()
			return 0, err
		}
		if r.TS >= cutoff {
			break
		}
		if r.Prev != prev || a.audit.hash(r.ID, prev, r.TS, r.Kind, r.Actor, r.IP, r.Action, r.Object, r.Detail) != r.Hash {
			rows.Close()
			return 0, fmt.Errorf("the audit chain is broken at row %d: nothing is archived or deleted until that is understood", r.ID)
		}
		if anchorID > 0 && prevID != anchorID && r.ID != prevID+1 || len(batch) > 0 && r.ID != prevID+1 {
			rows.Close()
			return 0, fmt.Errorf("the audit entries are not consecutive at #%d (after #%d): nothing is archived until that is understood", r.ID, prevID)
		}
		prev, prevID = r.Hash, r.ID
		batch = append(batch, r)
	}
	rows.Close()
	if len(batch) == 0 {
		return 0, nil
	}
	first, last := batch[0], batch[len(batch)-1]
	if err := os.MkdirAll(a.cfg.AuditArchiveDir, 0o750); err != nil {
		return 0, err
	}
	// a leftover of an attempt that was interrupted before the rows were deleted: same first row, replace it
	if ents, err := os.ReadDir(a.cfg.AuditArchiveDir); err == nil {
		for _, e := range ents {
			if m := archiveNameRe.FindStringSubmatch(e.Name()); m != nil {
				if f, _ := strconv.ParseInt(m[1], 10, 64); f >= first.ID {
					os.Remove(filepath.Join(a.cfg.AuditArchiveDir, e.Name()))
				}
			}
		}
	}
	name := filepath.Join(a.cfg.AuditArchiveDir, fmt.Sprintf("audit-%012d-%012d.jsonl.gz", first.ID, last.ID))
	if err := writeArchive(name, batch); err != nil {
		return 0, err
	}
	// read it back before anything is deleted
	got, gotLast, err := a.readArchiveCheck(name, anchorHash)
	if err != nil || got != int64(len(batch)) || gotLast != last.Hash {
		os.Remove(name)
		return 0, fmt.Errorf("the archive file did not read back correctly (%v): nothing was deleted", err)
	}
	archivedBefore, _ := strconv.ParseInt(a.db.metaGet(metaArchived), 10, 64) // read BEFORE the transaction: the writer has one connection
	tx, err := a.db.w.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM audit WHERE id<=?`, last.ID); err != nil {
		return 0, err
	}
	for k, v := range map[string]string{metaAnchorID: strconv.FormatInt(last.ID, 10), metaAnchorHash: last.Hash,
		metaArchived: strconv.FormatInt(archivedBefore+int64(len(batch)), 10), metaArchivedTS: strconv.FormatInt(last.TS, 10)} {
		if _, err := tx.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	a.audit.Log(Event{Kind: "admin", Actor: "system", IP: "-", Action: "audit.archive", Object: filepath.Base(name),
		Detail: map[string]any{"rows": len(batch), "from_id": first.ID, "to_id": last.ID, "retain_days": a.cfg.AuditRetainDays}})
	return len(batch), nil
}

func writeArchive(path string, rows []archivedRow) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".audit-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	enc := json.NewEncoder(zw)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := zw.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// readArchiveCheck re-reads one archive file, checks every hash from prev on, and returns the row count and the last hash.
func (a *App) readArchiveCheck(path, prev string) (rows int64, last string, err error) {
	// the entry numbers come from the file name and a strict +1 sequence, never from the row itself: the number decides whether a
	// row must carry a keyed or a plain hash, so a row must not be able to pick its own algorithm
	m := archiveNameRe.FindStringSubmatch(filepath.Base(path))
	if m == nil {
		return 0, "", fmt.Errorf("%s is not an audit archive file name", filepath.Base(path))
	}
	first, _ := strconv.ParseInt(m[1], 10, 64)
	lastID, _ := strconv.ParseInt(m[2], 10, 64)
	expected := first
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return 0, "", err
	}
	defer zr.Close()
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	last = prev
	for sc.Scan() {
		var r archivedRow
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return rows, last, err
		}
		if r.ID != expected {
			return rows, last, fmt.Errorf("row %d is out of sequence (entry %d expected)", r.ID, expected)
		}
		if r.Prev != last || a.audit.hash(expected, last, r.TS, r.Kind, r.Actor, r.IP, r.Action, r.Object, r.Detail) != r.Hash {
			return rows, last, fmt.Errorf("row %d does not continue the chain", r.ID)
		}
		last = r.Hash
		rows++
		expected++
	}
	if err := sc.Err(); err != nil {
		return rows, last, err
	}
	if rows > 0 && expected-1 != lastID {
		return rows, last, fmt.Errorf("the file ends at entry %d but its name says %d", expected-1, lastID)
	}
	return rows, last, nil
}

type archiveVerify struct {
	OK      bool   `json:"ok"`
	Files   int    `json:"files"`
	Rows    int64  `json:"rows"`
	Message string `json:"message"`
}

// verifyAuditArchives walks the archive files in order from the very first row and checks that they end exactly at the anchor.
func (a *App) verifyAuditArchives() archiveVerify {
	anchorID, anchorHash := a.db.anchor()
	if anchorID == 0 {
		return archiveVerify{OK: true, Message: "nothing archived"}
	}
	ents, err := os.ReadDir(a.cfg.AuditArchiveDir)
	if err != nil {
		return archiveVerify{Message: "the archive directory cannot be read: archived history cannot be verified"}
	}
	type fileRef struct {
		name        string
		first, last int64
	}
	var files []fileRef
	for _, e := range ents {
		if m := archiveNameRe.FindStringSubmatch(e.Name()); m != nil {
			f, _ := strconv.ParseInt(m[1], 10, 64)
			l, _ := strconv.ParseInt(m[2], 10, 64)
			files = append(files, fileRef{e.Name(), f, l})
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].first < files[j].first })
	res := archiveVerify{}
	prev, lastID := "genesis", int64(0)
	for _, f := range files {
		if f.first <= lastID {
			res.Message = fmt.Sprintf("archive file %s overlaps the previous one", f.name)
			return res
		}
		if lastID != 0 && f.first != lastID+1 {
			res.Message = fmt.Sprintf("archive file %s does not follow the previous one (a file is missing)", f.name)
			return res
		}
		n, h, err := a.readArchiveCheck(filepath.Join(a.cfg.AuditArchiveDir, f.name), prev)
		if err != nil {
			res.Message = fmt.Sprintf("archive file %s: %v", f.name, err)
			return res
		}
		if n == 0 {
			res.Message = fmt.Sprintf("archive file %s is empty", f.name)
			return res
		}
		prev, lastID = h, f.last
		res.Rows += n
		res.Files++
	}
	if prev != anchorHash || lastID != anchorID {
		res.Message = "the archive files do not end at the anchor kept in the database: a file is missing or the anchor was changed"
		return res
	}
	res.OK = true
	res.Message = fmt.Sprintf("%d archived rows in %d files are intact and lead to the anchor", res.Rows, res.Files)
	return res
}

// ---------- loop, status, hold ----------

func (a *App) auditArchiveLoop(ctx context.Context) {
	if a.cfg.AuditRetainDays <= 0 {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(5 * time.Minute):
	}
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("audit archive crashed (continuing): %v", r)
				}
			}()
			a.auditArchive.mu.Lock()
			defer a.auditArchive.mu.Unlock()
			n, err := a.archiveAudit(ctx, time.Now())
			a.auditArchive.last = time.Now()
			if err != nil {
				a.auditArchive.lastErr = err.Error()
				log.Printf("audit archive: %v", err)
			} else {
				a.auditArchive.lastErr = ""
				if n > 0 {
					log.Printf("audit archive: %d rows archived", n)
				}
			}
		}()
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

type auditArchiveState struct {
	mu      sync.Mutex
	last    time.Time
	lastErr string
}

func (a *App) checkAuditArchive() compStatus {
	h := a.legalHold()
	a.auditArchive.mu.Lock()
	defer a.auditArchive.mu.Unlock()
	switch {
	case a.auditArchive.lastErr != "":
		return compStatus{"audit_archive", "warn", "the last archiving run failed (nothing was deleted): " + a.auditArchive.lastErr}
	case h.On:
		return compStatus{"audit_archive", "ok", "legal hold is on: nothing is archived or deleted"}
	}
	return compStatus{"audit_archive", "ok", fmt.Sprintf("audit entries older than %d days are archived", a.cfg.AuditRetainDays)}
}

func (a *App) auditStatus(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	id, _ := a.db.anchor()
	archived, _ := strconv.ParseInt(a.db.metaGet(metaArchived), 10, 64)
	until, _ := strconv.ParseInt(a.db.metaGet(metaArchivedTS), 10, 64)
	var lastAnchor int64
	if lines, _, err := readAnchorLines(a.cfg.AuditAnchorFile); err == nil && len(lines) > 0 {
		lastAnchor = lines[len(lines)-1].T
	}
	sent, _ := strconv.ParseInt(a.db.metaGet(metaAnchorSent), 10, 64)
	return map[string]any{"retain_days": a.cfg.AuditRetainDays, "legal_hold": a.legalHold(), "archived_rows": archived, "archived_until": until,
		"anchor_id": id, "can_hold": p.can("audit:hold"), "keyed_from": a.audit.keyedFrom, "last_anchor_at": lastAnchor,
		"offserver": map[string]any{"every_hours": a.cfg.AuditAnchorSendHours, "recipients": a.anchorRecipients(), "last_sent": sent}}, nil
}

func (a *App) auditSetHold(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	var in struct {
		On     bool   `json:"on"`
		Reason string `json:"reason"`
	}
	if err := readJSON(r, &in); err != nil {
		return nil, err
	}
	if a.cfg.AuditLegalHold {
		return nil, conflict("the legal hold is set by ALIASBOX_AUDIT_LEGAL_HOLD in the environment: change it there")
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.On && (len(in.Reason) < 3 || len(in.Reason) > 300) {
		return nil, bad("give a reason of 3 to 300 characters (it is kept in the audit log)")
	}
	h := holdInfo{On: in.On, Reason: in.Reason, By: p.Name, Since: time.Now().Unix()}
	raw, _ := json.Marshal(h)
	if !in.On {
		raw = nil
	}
	if _, err := a.db.w.Exec(`INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, metaHold, string(raw)); err != nil {
		return nil, err
	}
	a.adm(p, "audit.legal_hold", "audit", map[string]any{"on": in.On, "reason": in.Reason})
	return map[string]bool{"ok": true}, nil
}

// auditVerifyHandler checks the chain in the database (from the anchor), the archive files up to the anchor, and the local anchors.
func (a *App) auditVerifyHandler(w http.ResponseWriter, r *http.Request, p *Principal) (any, error) {
	res, err := a.audit.Verify()
	if err != nil {
		return nil, err
	}
	res.KeyedFrom = a.audit.keyedFrom
	parts := []string{}
	if id, _ := a.db.anchor(); id > 0 {
		av := a.verifyAuditArchives()
		res.Archive = &av
		res.ArchivedRows, _ = strconv.ParseInt(a.db.metaGet(metaArchived), 10, 64)
		if !av.OK {
			res.OK = false
			res.Message = "archived history: " + av.Message
		} else {
			parts = append(parts, fmt.Sprintf("%d archived rows verified", av.Rows))
		}
	}
	an := a.verifyAuditAnchors()
	res.Anchors = &an
	if !an.OK {
		res.OK = false
		res.Message = "anchors: " + an.Message + ": " + strings.Join(an.Problems, "; ")
	} else if an.Checked+an.Archived > 0 {
		parts = append(parts, fmt.Sprintf("%d anchors match", an.Checked+an.Archived))
	}
	if res.OK {
		msg := fmt.Sprintf("audit chain intact (%d rows in the database", res.Rows)
		for _, x := range parts {
			msg += ", " + x
		}
		if res.KeyedFrom > 0 {
			msg += fmt.Sprintf("; keyed since #%d", res.KeyedFrom)
		}
		res.Message = msg + ")"
	}
	return res, nil
}
