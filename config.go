package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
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
	SMTPTLSKey    string   // its private key (needed to replace the certificate from the UI)
	SMTPTLSCert   string   // inbound SMTP certificate (read only to report its expiry; Postfix itself loads it)
	SMTPSAddr     string   // inbound implicit-TLS listener ("465" or host:port), probed by the health check; empty = not configured
	MapAddr       string   // socketmap server Postfix queries for alias -> destinations
	PolicyAddr    string   // policy server Postfix queries for sender/recipient checks
	LogDir        string   // AliasBox activity logs (JSONL, one file per UTC day)
	EnvelopeFrom  string   // envelope sender towards the relay (failure notices come back to it); used to tell notices from client mail in the log
	MailLog       string   // Postfix mail log (maillog_file); rotated files sit next to it
	RetainDays    int      // how long logs are kept / how far back searches may go
	CompressAfter int      // days a log stays uncompressed (fast to search) before gzip
	SearchSecs    int      // time limit of one log search
	SearchBin     string   // ripgrep binary; falls back to a built-in scanner if missing

	PostfixConfigDir string // optional postfix -c <dir> (private instances / tests)
	PostfixSudo      bool   // run postqueue/postsuper through "sudo -n" (service user is unprivileged)

	CookieSecure bool
	TrustProxy   bool // trust X-Forwarded-For for the HTTP API, but only on connections that come from TrustedProxies
	// Addresses of the reverse proxy (comma separated IPs or CIDRs); default loopback, the usual nginx/Caddy on the same host.
	TrustedProxies string
	// The socketmap and policy listeners have no authentication (the socketmap returns real destinations): loopback only,
	// unless the operator explicitly accepts a remote Postfix.
	AllowRemoteHooks bool
	// Alert webhooks may point at private/local addresses and use plain http (labs, an internal chat server). Default: https and public addresses only.
	AlertAllowPrivate    bool
	SMTPAuth             bool     // sending systems may log in (SMTP AUTH through Dovecot) instead of being recognised by IP only (B-019)
	SMTPAuthFile         string   // password list written for Dovecot (only when SMTPAuth is on)
	SMTPAuthGroup        string   // group given to that file so the Dovecot auth process can read it (default dovecot; best effort)
	SMTPAuthSocket       string   // Dovecot auth socket as Postfix sees it (relative to the queue directory) - probed by the health check
	PostfixQueueDir      string   // Postfix queue directory (to find that socket)
	LogIndex             bool     // keep a token index of closed log files to skip them in searches (B-018)
	LogIndexMBps         int      // read speed limit while building it (MB/s, 0 = none)
	AuditRetainDays      int      // archive admin-audit rows older than this many days (0 = keep everything, the default)
	AuditArchiveDir      string   // where the archives go (default DATA/audit-archive; keep it on another disk if you can)
	AuditAnchorFile      string   // append-only file of audit anchors (id + hash), one line per hour when something new was logged
	AuditAnchorSendHours int      // send the newest anchor off the server to the alert recipients every N hours (0 = never)
	AuditLegalHold       bool     // nothing is archived or deleted while this is true (the Audit page can set a hold too)
	LogVerifyDays        int      // the daily self-check re-verifies seals made in the last N days (0 = off)
	Require2FA           []string // roles that must use two-factor sign-in (default superadmin and admin)
	HTTPCert             string
	HTTPKey              string

	// How the web UI/API is protected (see httpExposure): own certificate, a TLS-terminating proxy in front, or plain HTTP.
	HTTPBehindProxy bool   // a proxy in front terminates HTTPS and talks plain HTTP to us
	AllowPlainHTTP  bool   // explicit acknowledgement: plain HTTP reachable from the network
	HTTPMinTLS      string // "1.3" (default) or "1.2": oldest TLS version of the built-in HTTPS listener
	HTTPTLSPQ       string // post-quantum key exchange (ML-KEM hybrid) of the built-in HTTPS: "off" | "prefer" (default) | "require"
	MasterKey       []byte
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
		DataDir:              env("DATA", "/var/lib/aliasbox"),
		HTTPAddr:             env("HTTP_ADDR", "0.0.0.0:8080"),
		Hostname:             env("HOSTNAME", "aliasbox.local"),
		SMTPCheck:            env("SMTP_CHECK", "127.0.0.1:25"),
		SMTPSAddr:            env("SMTPS_PORT", ""),
		SMTPTLSCert:          env("SMTP_TLS_CERT", ""),
		SMTPTLSKey:           env("SMTP_TLS_KEY", ""),
		MapAddr:              env("MAP_ADDR", "127.0.0.1:9001"),
		PolicyAddr:           env("POLICY_ADDR", "127.0.0.1:9002"),
		LogDir:               env("LOG_DIR", "/var/log/aliasbox"),
		EnvelopeFrom:         strings.ToLower(strings.TrimSpace(env("ENVELOPE_FROM", ""))),
		MailLog:              env("MAIL_LOG", "/var/log/postfix/mail.log"),
		RetainDays:           envInt("RETAIN_DAYS", 90),
		CompressAfter:        envInt("COMPRESS_AFTER_DAYS", 3),
		SearchSecs:           envInt("SEARCH_TIMEOUT", 45),
		SearchBin:            env("SEARCH_BIN", "rg"),
		PostfixConfigDir:     env("POSTFIX_CONFIG_DIR", ""),
		PostfixSudo:          envBool("POSTFIX_SUDO", false),
		HTTPBehindProxy:      envBool("BEHIND_PROXY", false),
		AllowPlainHTTP:       envBool("ALLOW_PLAIN_HTTP", false),
		HTTPMinTLS:           env("HTTP_TLS_MIN", ""),
		HTTPTLSPQ:            env("HTTP_TLS_PQ", ""),
		TrustProxy:           envBool("TRUST_PROXY", false),
		TrustedProxies:       env("TRUSTED_PROXIES", "127.0.0.1,::1"),
		AllowRemoteHooks:     envBool("ALLOW_REMOTE_HOOKS", false),
		AlertAllowPrivate:    envBool("ALERT_ALLOW_PRIVATE_WEBHOOKS", false),
		LogVerifyDays:        envInt("LOG_VERIFY_DAYS", 2),
		AuditRetainDays:      envInt("AUDIT_RETAIN_DAYS", 0),
		AuditLegalHold:       envBool("AUDIT_LEGAL_HOLD", false),
		AuditAnchorSendHours: envInt("AUDIT_ANCHOR_SEND_HOURS", 24),
		LogIndex:             envBool("LOG_INDEX", true),
		LogIndexMBps:         envInt("LOG_INDEX_MBPS", 30),
		SMTPAuth:             envBool("SMTP_AUTH", false),
		SMTPAuthSocket:       env("SMTP_AUTH_SOCKET", "private/aliasbox-auth"),
		PostfixQueueDir:      env("POSTFIX_QUEUE_DIR", "/var/spool/postfix"),
		HTTPCert:             env("HTTP_CERT", ""),
		HTTPKey:              env("HTTP_KEY", ""),
	}
	// A Secure cookie is never accepted by a browser over plain HTTP, so acknowledged plain HTTP (labs) turns it off by default;
	// an explicit ALIASBOX_COOKIE_SECURE always wins.
	c.CookieSecure = envBool("COOKIE_SECURE", !c.AllowPlainHTTP || c.HTTPCert != "")
	for _, d := range strings.Split(env("DOMAINS", ""), ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			c.Domains = append(c.Domains, d)
		}
	}
	if v := strings.ToLower(strings.TrimSpace(env("2FA_REQUIRED_ROLES", "superadmin,admin"))); v != "none" {
		for _, r := range strings.Split(v, ",") {
			if r = strings.TrimSpace(r); r == "" {
				continue
			} else if !validRole(r) || r == "integration" || r == "monitor" {
				return nil, fmt.Errorf("ALIASBOX_2FA_REQUIRED_ROLES: %q is not a role that signs in to the web interface (superadmin, admin, auditor, or none)", r)
			}
			c.Require2FA = append(c.Require2FA, r)
		}
	}
	// a directory of its own (default /var/lib/aliasbox-auth): the data directory is private to the service user
	c.SMTPAuthFile = env("SMTP_AUTH_FILE", filepath.Join(filepath.Dir(filepath.Clean(c.DataDir)), filepath.Base(filepath.Clean(c.DataDir))+"-auth", "smtp-users"))
	c.SMTPAuthGroup = env("SMTP_AUTH_GROUP", "dovecot")
	c.AuditArchiveDir = env("AUDIT_ARCHIVE_DIR", filepath.Join(c.DataDir, "audit-archive"))
	c.AuditAnchorFile = env("AUDIT_ANCHOR_FILE", filepath.Join(c.DataDir, "audit-anchors.jsonl"))
	if c.AuditAnchorSendHours < 0 {
		return nil, errors.New("ALIASBOX_AUDIT_ANCHOR_SEND_HOURS cannot be negative (0 = never send)")
	}
	if c.AuditRetainDays < 0 {
		return nil, errors.New("ALIASBOX_AUDIT_RETAIN_DAYS cannot be negative (0 keeps everything)")
	}
	// the hourly log seals live in the audit log: they must outlive the log files they vouch for
	if c.AuditRetainDays > 0 && c.AuditRetainDays < c.RetainDays+7 {
		return nil, fmt.Errorf("ALIASBOX_AUDIT_RETAIN_DAYS (%d) must be at least ALIASBOX_RETAIN_DAYS + 7 (%d): the seals of the mail logs are kept in the audit log", c.AuditRetainDays, c.RetainDays+7)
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

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// httpExposure decides how the web UI and API are protected and refuses unsafe combinations. Returns one of:
//
//	"tls"                own certificate: the listener speaks HTTPS
//	"proxy"              the operator declares a proxy in front that terminates HTTPS and talks plain HTTP to us
//	"loopback"           plain HTTP, reachable from this machine only
//	"plain-acknowledged" plain HTTP reachable from the network, explicitly allowed (labs): passwords and session cookies are not encrypted
//
// A listener that is reachable from the network and is none of these refuses to start.
func (c *Config) httpExposure() (string, error) {
	if (c.HTTPCert != "") != (c.HTTPKey != "") {
		if c.HTTPCert == "" {
			return "", errors.New("ALIASBOX_HTTP_KEY is set but ALIASBOX_HTTP_CERT is not")
		}
		return "", errors.New("ALIASBOX_HTTP_CERT is set but ALIASBOX_HTTP_KEY is not")
	}
	if c.HTTPMinTLS != "" && c.HTTPMinTLS != "1.2" && c.HTTPMinTLS != "1.3" {
		return "", errors.New("ALIASBOX_HTTP_TLS_MIN must be 1.2 or 1.3")
	}
	switch c.HTTPTLSPQ {
	case "", "off", "prefer":
	case "require":
		if c.HTTPCert == "" {
			return "", errors.New("ALIASBOX_HTTP_TLS_PQ=require needs the built-in HTTPS (ALIASBOX_HTTP_CERT); behind a proxy, configure the post-quantum policy on the proxy")
		}
		if c.HTTPMinTLS == "1.2" {
			return "", errors.New("ALIASBOX_HTTP_TLS_PQ=require is TLS 1.3 only (the hybrid key exchange does not exist in TLS 1.2): remove ALIASBOX_HTTP_TLS_MIN=1.2")
		}
	default:
		return "", errors.New("ALIASBOX_HTTP_TLS_PQ must be off, prefer or require")
	}
	switch {
	case c.HTTPCert != "":
		return "tls", nil
	case c.HTTPBehindProxy:
		return "proxy", nil
	case isLoopbackAddr(c.HTTPAddr):
		return "loopback", nil
	case c.AllowPlainHTTP:
		return "plain-acknowledged", nil
	}
	return "", fmt.Errorf("the web UI/API would listen on %s as plain HTTP: logins, API keys and session cookies would cross the network unencrypted. "+
		"Choose one: (1) HTTPS here: set ALIASBOX_HTTP_CERT and ALIASBOX_HTTP_KEY; (2) a web proxy in front that terminates HTTPS: set ALIASBOX_BEHIND_PROXY=true "+
		"(and bind ALIASBOX_HTTP_ADDR to 127.0.0.1 or a private address); (3) this machine only: ALIASBOX_HTTP_ADDR=127.0.0.1:8080; "+
		"(4) labs only, you accept clear text: ALIASBOX_ALLOW_PLAIN_HTTP=true", c.HTTPAddr)
}

// httpCurves = the key exchange groups of the built-in HTTPS, in order of preference. The ML-KEM hybrids protect recorded
// traffic against a future quantum computer (key exchange only: certificates stay RSA/ECDSA).
//
//	prefer (default): hybrids first, classical groups as fallback for clients that lack them
//	require:          hybrids only: a client without ML-KEM cannot connect
//	off:              classical groups only
func (c *Config) httpCurves() []tls.CurveID {
	hybrids := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	classical := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	switch c.HTTPTLSPQ {
	case "off":
		return classical
	case "require":
		return hybrids
	}
	return append(hybrids, classical...)
}

// proxyPrefixes parses TrustedProxies (IPs or CIDRs). A prefix that covers the whole address space would let any caller
// pose as the proxy, so it is refused.
func (c *Config) proxyPrefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(c.TrustedProxies, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, err2 := netip.ParseAddr(f)
			if err2 != nil {
				return nil, fmt.Errorf("ALIASBOX_TRUSTED_PROXIES: %q is neither an IP address nor a CIDR range", f)
			}
			p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("ALIASBOX_TRUSTED_PROXIES: %q would trust every address; list the address of your proxy", f)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// fromTrustedProxy reports whether the TCP peer is one of the configured proxies.
func (c *Config) fromTrustedProxy(remoteAddr string) bool {
	nets, err := c.proxyPrefixes()
	if err != nil {
		return false
	}
	h, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// checkGuards refuses settings that would quietly weaken security:
//   - ALIASBOX_TRUST_PROXY needs a declared proxy (ALIASBOX_BEHIND_PROXY) and a valid, narrow ALIASBOX_TRUSTED_PROXIES:
//     the client address is read from X-Forwarded-For only on connections from those addresses, so a caller who reaches
//     the port directly cannot forge an address (login throttle, trusted-login exemption, audit IPs);
//   - the socketmap and policy listeners (no authentication) must be on loopback unless ALIASBOX_ALLOW_REMOTE_HOOKS=true.
func (c *Config) checkGuards() error {
	if c.TrustProxy {
		if !c.HTTPBehindProxy {
			return errors.New("ALIASBOX_TRUST_PROXY=true needs ALIASBOX_BEHIND_PROXY=true: it is only for a reverse proxy in front of AliasBox")
		}
		nets, err := c.proxyPrefixes()
		if err != nil {
			return err
		}
		if len(nets) == 0 {
			return errors.New("ALIASBOX_TRUST_PROXY=true needs ALIASBOX_TRUSTED_PROXIES (the address of the proxy)")
		}
	} else if _, err := c.proxyPrefixes(); err != nil {
		return err
	}
	for _, h := range []struct{ name, addr string }{{"ALIASBOX_MAP_ADDR", c.MapAddr}, {"ALIASBOX_POLICY_ADDR", c.PolicyAddr}} {
		if !c.AllowRemoteHooks && !isLoopbackAddr(h.addr) {
			return fmt.Errorf("%s=%s: this listener has no authentication (the socketmap returns real destination addresses); "+
				"it must be on loopback (127.0.0.1). Set ALIASBOX_ALLOW_REMOTE_HOOKS=true only if Postfix runs on another host and the path is firewalled", h.name, h.addr)
		}
	}
	return nil
}

// QueueLifetimeText describes how long Postfix keeps retrying, for messages shown to the operator.
func (c *Config) QueueLifetimeText() string {
	if v := os.Getenv("ALIASBOX_QUEUE_LIFETIME"); v != "" {
		return v
	}
	return "1d"
}

// requires2FA: this role may only use the web interface with two-factor sign-in.
func (c *Config) requires2FA(role string) bool {
	for _, r := range c.Require2FA {
		if r == role {
			return true
		}
	}
	return false
}
