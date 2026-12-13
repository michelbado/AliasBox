package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Two-factor sign-in (B-008): RFC 6238 time-based codes (SHA-1, 6 digits, 30 s, one step of clock drift either way,
// which is what every authenticator app does) plus single-use recovery codes. It protects the web UI login only: API keys
// are a separate mechanism (Authorization: Bearer) and never go through it.

const totpStep = 30

func totpCode(secret []byte, step int64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(b[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", v)
}

// totpMatch returns the time step the code belongs to. The caller must make sure a step is accepted only once.
func totpMatch(secret []byte, code string, now time.Time) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	cur := now.Unix() / totpStep
	var hit int64
	ok := false
	for _, s := range []int64{cur - 1, cur, cur + 1} { // no early exit: same work whether or not a step matches
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, s)), []byte(code)) == 1 {
			hit, ok = s, true
		}
	}
	return hit, ok
}

func newTOTPSecret() []byte {
	b := make([]byte, 20)
	rand.Read(b)
	return b
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func totpURI(issuer, account string, secret []byte) string {
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?secret=" + b32.EncodeToString(secret) +
		"&issuer=" + url.QueryEscape(issuer) + "&algorithm=SHA1&digits=6&period=30"
}

// normCode removes the spaces and dashes people type or copy with a code.
func normCode(s string) string {
	return strings.ToLower(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(strings.TrimSpace(s)))
}

// newRecoveryCodes returns 10 codes like "3fa91c0-b27e5d4" and the hashes to store (14 random hex characters = 56 bits each;
// attempts are limited to a handful per sign-in, so that is far beyond reach).
func newRecoveryCodes() (codes, hashes []string) {
	for i := 0; i < 10; i++ {
		h := randHex(7)
		codes = append(codes, h[:7]+"-"+h[7:])
		hashes = append(hashes, sha256hex(h))
	}
	return
}

func recoveryHash(code string) string {
	n := normCode(code)
	if _, err := hex.DecodeString(n); err != nil || len(n) != 14 {
		return ""
	}
	return sha256hex(n)
}
