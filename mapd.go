package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
)

// Postfix socketmap server: virtual_alias_maps = socketmap:inet:127.0.0.1:9001:alias
// Protocol: netstring requests "alias <key>", netstring replies "OK <a,b>" | "NOTFOUND " | "TEMP <why>".

func readNetstring(r *bufio.Reader) (string, error) {
	var n int
	for i := 0; ; i++ {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == ':' {
			if i == 0 {
				return "", fmt.Errorf("empty netstring length")
			}
			break
		}
		if c < '0' || c > '9' || i > 6 {
			return "", fmt.Errorf("bad netstring length")
		}
		n = n*10 + int(c-'0')
	}
	if n > 64*1024 {
		return "", fmt.Errorf("netstring too long")
	}
	buf := make([]byte, n+1)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	if buf[n] != ',' {
		return "", fmt.Errorf("netstring not terminated")
	}
	return string(buf[:n]), nil
}

func netstring(s string) string { return strconv.Itoa(len(s)) + ":" + s + "," }

// mapReply computes the socketmap answer for one request line ("alias key").
func (a *App) mapReply(req string) string {
	name, key, ok := strings.Cut(req, " ")
	if !ok || name != "alias" {
		return "PERM unknown map"
	}
	local, dom, ok := splitAddr(key)
	if !ok || !a.cfg.ownsDomain(dom) || local == "" {
		return "NOTFOUND " // never a catch-all: "@domain" keys and foreign domains are not found
	}
	res, err := a.lookupAlias(local+"@"+dom, true)
	if err != nil {
		log.Printf("socketmap lookup %s: %v", maskEmail(key), err)
		return "TEMP database error" // Postfix defers instead of rejecting
	}
	switch res.Status {
	case aliasNotFound:
		return "NOTFOUND "
	case aliasActive:
		return "OK " + strings.Join(res.Dests, ",")
	default: // disabled alias/client, or nothing to forward to: accept and drop
		return "OK " + discardAddr
	}
}

func (a *App) serveMap(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			r := bufio.NewReader(c)
			for {
				req, err := readNetstring(r)
				if err != nil {
					return
				}
				t0 := time.Now()
				rep := a.mapReply(req)
				metrics.mapLat.Observe(time.Since(t0))
				if strings.HasPrefix(rep, "TEMP") {
					metrics.mapErrors.Add(1)
				}
				if _, err := io.WriteString(c, netstring(rep)); err != nil {
					return
				}
			}
		}()
	}
}
