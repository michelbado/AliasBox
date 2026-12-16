package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"
)

// Keys are derived per purpose from the master key so a leak of one use does not expose the others.
type Keys struct {
	fields cipher.AEAD // real e-mail addresses in the DB
	spool  cipher.AEAD // queued message bodies on disk
	index  []byte      // HMAC key for blind indexes
	logidx []byte      // HMAC key for the log search index (logindex.go)
	audit  []byte      // HMAC key of the admin audit hash chain (audit.go, B-040)
}

func derive(master []byte, label string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte(label))
	return m.Sum(nil)
}

func newGCM(key []byte) cipher.AEAD {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	return g
}

func newKeys(master []byte) *Keys {
	return &Keys{
		fields: newGCM(derive(master, "aliasbox/fields/v1")),
		spool:  newGCM(derive(master, "aliasbox/spool/v1")),
		index:  derive(master, "aliasbox/index/v1"),
		logidx: derive(master, "aliasbox/logindex/v1"),
		audit:  derive(master, "aliasbox/audit-chain/v1"),
	}
}

func seal(a cipher.AEAD, plain, aad []byte) []byte {
	n := make([]byte, a.NonceSize())
	rand.Read(n)
	return a.Seal(n, n, plain, aad)
}

func open(a cipher.AEAD, blob, aad []byte) ([]byte, error) {
	ns := a.NonceSize()
	if len(blob) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return a.Open(nil, blob[:ns], blob[ns:], aad)
}

func (k *Keys) sealEmail(e string) []byte { return seal(k.fields, []byte(e), []byte("email")) }
func (k *Keys) openEmail(b []byte) string {
	p, err := open(k.fields, b, []byte("email"))
	if err != nil {
		return ""
	}
	return string(p)
}

// blindIndex lets us detect duplicate addresses without storing them in clear.
func (k *Keys) blindIndex(email string) string {
	m := hmac.New(sha256.New, k.index)
	m.Write([]byte(strings.ToLower(email)))
	return hex.EncodeToString(m.Sum(nil))
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

const secretAlphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// randSecret returns a high-entropy token (~190 bits) so a fast hash is safe for storing it.
func randSecret(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = secretAlphabet[int(b[i])%len(secretAlphabet)]
	}
	return string(b)
}

// maskEmail keeps logs and auditor views free of full addresses: j***@gmail.com
func maskEmail(e string) string {
	at := strings.LastIndex(e, "@")
	if at < 1 {
		return "***"
	}
	_, n := utf8.DecodeRuneInString(e) // first character, not first byte (a UTF-8 letter must not be cut in half)
	return e[:n] + "***" + e[at:]
}
