package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// B-036 / B-037: settings that would quietly weaken security are refused at startup, and X-Forwarded-For is only
// believed when the connection comes from the configured proxy.
func TestConfigGuards(t *testing.T) {
	base := Config{MapAddr: "127.0.0.1:9001", PolicyAddr: "127.0.0.1:9002", TrustedProxies: "127.0.0.1,::1"}
	with := func(f func(c *Config)) Config { c := base; f(&c); return c }
	cases := []struct {
		name    string
		c       Config
		wantErr string
	}{
		{"defaults", base, ""},
		{"trust proxy without a declared proxy", with(func(c *Config) { c.TrustProxy = true }), "ALIASBOX_BEHIND_PROXY"},
		{"trust proxy behind a proxy", with(func(c *Config) { c.TrustProxy = true; c.HTTPBehindProxy = true }), ""},
		{"proxy on a private address range", with(func(c *Config) {
			c.TrustProxy, c.HTTPBehindProxy, c.TrustedProxies = true, true, "10.0.0.0/24, 192.168.1.5"
		}), ""},
		{"trust every address", with(func(c *Config) { c.TrustProxy, c.HTTPBehindProxy, c.TrustedProxies = true, true, "0.0.0.0/0" }), "every address"},
		{"trust every IPv6 address", with(func(c *Config) { c.TrustProxy, c.HTTPBehindProxy, c.TrustedProxies = true, true, "::/0" }), "every address"},
		{"garbage in the list", with(func(c *Config) { c.TrustProxy, c.HTTPBehindProxy, c.TrustedProxies = true, true, "proxy.example" }), "neither an IP"},
		{"empty list", with(func(c *Config) { c.TrustProxy, c.HTTPBehindProxy, c.TrustedProxies = true, true, "" }), "ALIASBOX_TRUSTED_PROXIES"},
		{"garbage is caught even when unused", with(func(c *Config) { c.TrustedProxies = "nonsense" }), "neither an IP"},
		{"socketmap on all interfaces", with(func(c *Config) { c.MapAddr = "0.0.0.0:9001" }), "ALIASBOX_MAP_ADDR"},
		{"policy on a network address", with(func(c *Config) { c.PolicyAddr = "10.1.2.3:9002" }), "ALIASBOX_POLICY_ADDR"},
		{"no host means all interfaces", with(func(c *Config) { c.MapAddr = ":9001" }), "ALIASBOX_MAP_ADDR"},
		{"IPv6 loopback is fine", with(func(c *Config) { c.MapAddr = "[::1]:9001" }), ""},
		{"remote Postfix explicitly accepted", with(func(c *Config) { c.MapAddr = "10.1.2.3:9001"; c.AllowRemoteHooks = true }), ""},
	}
	for _, c := range cases {
		err := c.c.checkGuards()
		if c.wantErr == "" && err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
		}
		if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
			t.Errorf("%s: want an error mentioning %q, got %v", c.name, c.wantErr, err)
		}
	}
}

func TestForwardedForIsOnlyTrustedFromTheProxy(t *testing.T) {
	a := &App{cfg: &Config{TrustProxy: true, HTTPBehindProxy: true, TrustedProxies: "127.0.0.1,10.0.0.0/24"}}
	get := func(remote, xff string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return a.clientIP(r)
	}
	for _, c := range []struct{ name, remote, xff, want string }{
		{"from the proxy: the last entry", "127.0.0.1:5000", "6.6.6.6, 203.0.113.9", "203.0.113.9"},
		{"proxy in the configured range", "10.0.0.7:5000", "203.0.113.9", "203.0.113.9"},
		{"a direct caller cannot forge an address", "198.51.100.4:5000", "203.0.113.9", "198.51.100.4"},
		{"direct caller with a forged chain", "198.51.100.4:5000", "1.1.1.1, 2.2.2.2", "198.51.100.4"},
		{"proxy sends no header", "127.0.0.1:5000", "", "127.0.0.1"},
		{"proxy sends something that is not an address", "127.0.0.1:5000", "not-an-ip", "127.0.0.1"},
		{"IPv6 forwarded address is normalised", "127.0.0.1:5000", "2001:db8::1", "2001:db8::1"},
	} {
		if got := get(c.remote, c.xff); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// without TRUST_PROXY the header is never read
	a.cfg.TrustProxy = false
	if got := get("127.0.0.1:5000", "203.0.113.9"); got != "127.0.0.1" {
		t.Errorf("header read although ALIASBOX_TRUST_PROXY is off: %q", got)
	}
}
