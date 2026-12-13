package main

import (
	"database/sql"
	"fmt"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// DB holds one serialized writer and a small pool of readers (SQLite WAL).
type DB struct {
	w *sql.DB
	r *sql.DB
}

// migrations are applied in order; append new ones to upgrade (never edit old ones).
var migrations = []string{`
CREATE TABLE users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL,
  role TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, must_change INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, last_login INTEGER);
CREATE TABLE sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, ip TEXT);
CREATE TABLE api_keys(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, key_hash TEXT UNIQUE NOT NULL, role TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, last_used INTEGER);
CREATE TABLE sources(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, cidrs TEXT NOT NULL DEFAULT '',
  smtp_user TEXT UNIQUE, pass_hash TEXT, disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE clients(
  id INTEGER PRIMARY KEY, ref TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '',
  disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE client_emails(
  id INTEGER PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  email_enc BLOB NOT NULL, email_idx TEXT NOT NULL, position INTEGER NOT NULL,
  UNIQUE(client_id, email_idx));
CREATE TABLE aliases(
  id INTEGER PRIMARY KEY, address TEXT UNIQUE NOT NULL, client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX aliases_client ON aliases(client_id);
CREATE TABLE deliveries(
  id INTEGER PRIMARY KEY, msg_id TEXT NOT NULL, alias TEXT NOT NULL, client_id INTEGER,
  rcpt_enc BLOB NOT NULL, rcpt_mask TEXT NOT NULL, status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, next_attempt INTEGER NOT NULL, last_error TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX deliveries_due ON deliveries(status, next_attempt);
CREATE INDEX deliveries_msg ON deliveries(msg_id);
CREATE TABLE audit(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL,
  action TEXT NOT NULL, object TEXT NOT NULL, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX audit_ts ON audit(ts);
CREATE INDEX audit_ip ON audit(ip, ts);
CREATE INDEX audit_object ON audit(object, ts);
CREATE INDEX audit_action ON audit(action, ts);
CREATE INDEX audit_kind ON audit(kind, id);
`, `
-- v2: Postfix takes over queueing; indexes for million-row search (prefix ranges, exact real e-mail lookup)
DROP TABLE IF EXISTS deliveries;
CREATE INDEX client_emails_idx ON client_emails(email_idx);
CREATE INDEX clients_lref ON clients(lower(ref));
CREATE INDEX clients_lname ON clients(lower(name));
CREATE INDEX clients_disabled ON clients(disabled, id);
`, `
-- v3: addresses from which logins are never throttled (the right username and password are still required)
CREATE TABLE trusted_logins(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, cidrs TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
`, `
-- v4: alerts (B-010): optional address per user, settings, recipients (what each one receives), state per alert, history
ALTER TABLE users ADD COLUMN email_enc BLOB;
CREATE TABLE alert_settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE alert_recipients(
  id INTEGER PRIMARY KEY, label TEXT NOT NULL, type TEXT NOT NULL, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  target_enc BLOB, kinds TEXT NOT NULL DEFAULT '', disabled INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE alert_state(
  key TEXT PRIMARY KEY, kind TEXT NOT NULL, component TEXT NOT NULL, level TEXT NOT NULL, since INTEGER NOT NULL,
  last_sent INTEGER NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE TABLE alert_history(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, component TEXT NOT NULL, state TEXT NOT NULL, level TEXT NOT NULL,
  detail TEXT NOT NULL, recipient TEXT NOT NULL, channel TEXT NOT NULL, result TEXT NOT NULL);
CREATE INDEX alert_history_ts ON alert_history(ts);
`, `
-- v5: limits per API key (B-038): addresses the key may be used from (empty = any), changes per hour (0 = no limit)
ALTER TABLE api_keys ADD COLUMN allowed_ips TEXT NOT NULL DEFAULT '';
ALTER TABLE api_keys ADD COLUMN write_per_hour INTEGER NOT NULL DEFAULT 10000;
`, `
-- v6: two-factor sign-in (B-008): TOTP secret (encrypted), enabled flag, last accepted time step (no replay), single-use recovery codes (hashed)
ALTER TABLE users ADD COLUMN totp_enc BLOB;
ALTER TABLE users ADD COLUMN totp_pending_enc BLOB;
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
CREATE TABLE totp_recovery(user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, code_hash TEXT NOT NULL, PRIMARY KEY(user_id, code_hash));
`, `
-- v7: abuse limits per source (B-027); every source starts with limit_mode 'none' = never counted, never limited
ALTER TABLE sources ADD COLUMN limit_mode TEXT NOT NULL DEFAULT 'none';
ALTER TABLE sources ADD COLUMN limit_per_minute INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sources ADD COLUMN limit_per_hour INTEGER NOT NULL DEFAULT 0;
`}

func openDB(dir string) (*DB, error) {
	dsn := "file:" + filepath.Join(dir, "aliasbox.db") +
		"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	w, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	r, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	r.SetMaxOpenConns(6)
	d := &DB{w: w, r: r}
	return d, d.migrate()
}

func (d *DB) migrate() error {
	if _, err := d.w.Exec(`CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL)`); err != nil {
		return err
	}
	var cur int
	var v string
	if err := d.w.QueryRow(`SELECT v FROM meta WHERE k='schema'`).Scan(&v); err == nil {
		fmt.Sscan(v, &cur)
	}
	for i := cur; i < len(migrations); i++ {
		tx, err := d.w.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(`INSERT INTO meta(k,v) VALUES('schema',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, fmt.Sprint(i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) Close() {
	d.w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	d.w.Close()
	d.r.Close()
}
