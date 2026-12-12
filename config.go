package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config is loaded from ALIASBOX_* environment variables (use a systemd EnvironmentFile).
// Postfix itself is configured by deploy/postfix-config.sh from the same variables.
type Config struct {
	DataDir       string
	HTTPAddr      string
	Hostname      string
	Domains       []string // masking domains (Postfix virtual_alias_domains)
	SMTPCheck     string   // where the health check probes Postfix's SMTP port
	MapAddr       string   // socketmap server Postfix queries for alias -> destinations
	PolicyAddr    string   // policy server Postfix queries for sender/recipient checks
	LogDir        string   // AliasBox activity logs (JSONL, one file per UTC day)
	MailLog       string   // Postfix mail log (maillog_file); rotated files sit next to it
	RetainDays    int      // how long logs are kept / how far back searches may go
	CompressAfter int      // days a log stays uncompressed (fast to search) before gzip
	SearchSecs    int      // time limit of one log search
	SearchBin     string   // ripgrep binary; falls back to a built-in scanner if missing

	PostfixConfigDir string // optional postfix -c <dir> (private instances / tests)
	PostfixSudo      bool   // run postqueue/postsuper through "sudo -n" (service user is unprivileged)

	CookieSecure bool
	TrustProxy   bool // trust X-Forwarded-For for the HTTP API
	HTTPCert     string
	HTTPKey      string
	MasterKey    []byte
}

func env(k, def string) string {
	if v := os.Getenv("ALIASBOX_" + k); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := os.Getenv("ALIASBOX_" + k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envBool(k string, def bool) bool {
	if v := os.Getenv("ALIASBOX_" + k); v != "" {
		b, err := strconv.ParseBool(v)
		if err == nil {
			return b
		}
	}
	return def
}

func loadConfig() (*Config, error) {
	c := &Config{
		DataDir:          env("DATA", "/var/lib/aliasbox"),
		HTTPAddr:         env("HTTP_ADDR", "0.0.0.0:8080"),
		Hostname:         env("HOSTNAME", "aliasbox.local"),
		SMTPCheck:        env("SMTP_CHECK", "127.0.0.1:25"),
		MapAddr:          env("MAP_ADDR", "127.0.0.1:9001"),
		PolicyAddr:       env("POLICY_ADDR", "127.0.0.1:9002"),
		LogDir:           env("LOG_DIR", "/var/log/aliasbox"),
		MailLog:          env("MAIL_LOG", "/var/log/postfix/mail.log"),
		RetainDays:       envInt("RETAIN_DAYS", 90),
		CompressAfter:    envInt("COMPRESS_AFTER_DAYS", 3),
		SearchSecs:       envInt("SEARCH_TIMEOUT", 45),
		SearchBin:        env("SEARCH_BIN", "rg"),
		PostfixConfigDir: env("POSTFIX_CONFIG_DIR", ""),
		PostfixSudo:      envBool("POSTFIX_SUDO", false),
		CookieSecure:     envBool("COOKIE_SECURE", true),
		TrustProxy:       envBool("TRUST_PROXY", false),
		HTTPCert:         env("HTTP_CERT", ""),
		HTTPKey:          env("HTTP_KEY", ""),
	}
	for _, d := range strings.Split(env("DOMAINS", ""), ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			c.Domains = append(c.Domains, d)
		}
	}
	for _, d := range []string{c.DataDir, c.LogDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, err
		}
	}
	key, err := loadMasterKey(c.DataDir)
	if err != nil {
		return nil, err
	}
	c.MasterKey = key
	return c, nil
}

// loadMasterKey reads ALIASBOX_MASTER_KEY (base64, 32 bytes) or creates DATA/master.key (0600).
func loadMasterKey(dir string) ([]byte, error) {
	if v := os.Getenv("ALIASBOX_MASTER_KEY"); v != "" {
		k, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(k) != 32 {
			return nil, fmt.Errorf("ALIASBOX_MASTER_KEY must be base64 of 32 bytes")
		}
		return k, nil
	}
	p := filepath.Join(dir, "master.key")
	if b, err := os.ReadFile(p); err == nil {
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) != 32 {
			return nil, fmt.Errorf("%s is corrupt", p)
		}
		return k, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(k)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

func (c *Config) ownsDomain(d string) bool {
	d = strings.ToLower(d)
	for _, x := range c.Domains {
		if x == d {
			return true
		}
	}
	return false
}
