package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Token index for log search (B-018). For every CLOSED log file (an older activity day, a rotated Postfix log) AliasBox keeps a
// small Bloom filter of the e-mail addresses, IPv4 addresses and queue-id-like words that occur in it. A search for such a
// whole term first asks the filter and skips every file where the term definitely does not occur; "maybe" means the file is
// scanned exactly as before. The index is only a shortcut: it can be deleted, corrupted or missing at any time and the search
// then simply scans (slower, same result); it never changes the log files; `aliasbox reindex` rebuilds it.
// Privacy: the filter stores keyed hashes (HMAC with a key derived from the master key), so it cannot be turned back into
// addresses and a guessed address cannot be tested against it without the key.
// Open files (today's activity log, the live Postfix log) are never indexed and always scanned.
// Semantics: an indexed term must be a whole token (an address, an IPv4 or a queue-id-like word). Text that only contains the
// term inside a longer token ("xjohn@gmail.com" for "john@gmail.com") is not a hit for such a search when the index skips
// the file; partial terms ("gmail.com", "joh") are never answered from the index.

const (
	idxMagic      = "ABIX"
	idxVersion    = 2 // 2: the header carries a flags byte (bit 0 = the file has non-ASCII text inside an address-like run)
	idxHeaderSize = 72
	idxPage       = 4096
)

var tokTable = func() (t [256]bool) {
	for c := 0; c < 256; c++ {
		ch := byte(c)
		t[c] = ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '@' || ch == '.' || ch == '_' || ch == '%' || ch == '+' || ch == '-'
	}
	return
}()

func trimTok(b []byte) []byte {
	for len(b) > 0 && strings.IndexByte(".-_%+", b[0]) >= 0 {
		b = b[1:]
	}
	for len(b) > 0 && strings.IndexByte(".-_%+", b[len(b)-1]) >= 0 {
		b = b[:len(b)-1]
	}
	return b
}

func isIPv4Tok(b []byte) bool {
	parts, v, digits := 0, 0, 0
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			v, digits = v*10+int(c-'0'), digits+1
			if digits > 3 || v > 255 {
				return false
			}
		case c == '.':
			if digits == 0 {
				return false
			}
			parts++
			v, digits = 0, 0
		default:
			return false
		}
	}
	return digits > 0 && parts == 3
}

// classifyTok: 1 = e-mail-like, 2 = IPv4, 3 = queue-id-like word (8-20 letters/digits), 0 = not indexed. The same function decides
// what is indexed and which search terms may use the index, so the two cannot drift apart.
func classifyTok(b []byte) int {
	if at := indexByte(b, '@'); at > 0 && at < len(b)-1 && indexByte(b[at+1:], '.') >= 0 {
		return 1
	}
	if isIPv4Tok(b) {
		return 2
	}
	if len(b) >= 8 && len(b) <= 20 {
		for _, c := range b {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return 0
			}
		}
		return 3
	}
	return 0
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// indexableTerm says whether a search term is one whole indexed token (and returns it normalised).
func indexableTerm(term string) (string, bool) {
	t := strings.ToLower(term)
	for i := 0; i < len(t); i++ {
		if !tokTable[t[i]] {
			return "", false
		}
	}
	b := []byte(t)
	if len(trimTok(b)) != len(b) || classifyTok(b) == 0 {
		return "", false
	}
	return t, true
}

// tokenizer splits a byte stream into lower-case tokens without caring where the reads end.
type tokenizer struct {
	buf  [256]byte
	n    int
	over bool
	fn   func(tok []byte)
	// Unicode safety: a plain scan (ripgrep -i, tokenContains) folds letters like the Kelvin sign U+212A to "k", the index
	// does not (non-ASCII bytes split tokens). Only U+212A and U+017F fold to ASCII letters (k, s), but any run that holds a
	// non-ASCII character AND could be part of an indexed token (it has an "@", or at least 7 ASCII letters/digits, enough to
	// become a queue-id-like word of 8 with one look-alike) flags the file, and the index never answers for a flagged file
	// (it is always scanned). Plain non-ASCII words ("Grüße", "München") do not flag it.
	runHigh, runAt bool
	runAlnum       int
	Flagged        bool
}

func (t *tokenizer) feed(p []byte) {
	for _, c := range p {
		if c >= 0x80 {
			t.runHigh = true
			t.flush()
			continue
		}
		if tokTable[c] {
			if c == '@' {
				t.runAt = true
			} else if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
				t.runAlnum++
			}
			if t.n < len(t.buf) {
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				t.buf[t.n] = c
				t.n++
			} else {
				t.over = true
			}
			continue
		}
		t.endRun()
		t.flush()
	}
}

// endRun closes a run of token and non-ASCII bytes.
func (t *tokenizer) endRun() {
	if t.runHigh && (t.runAt || t.runAlnum >= 7) {
		t.Flagged = true
	}
	t.runHigh, t.runAt, t.runAlnum = false, false, 0
}

func (t *tokenizer) flush() {
	if t.n > 0 && !t.over {
		if tok := trimTok(t.buf[:t.n]); len(tok) > 0 && classifyTok(tok) != 0 {
			t.fn(tok)
		}
	}
	t.n, t.over = 0, false
}

// ---------- the filter ----------

// sipKey is the secret key of the keyed hash (SipHash-2-4, a PRF made for short inputs; much faster than HMAC-SHA256 here).
type sipKey struct{ k0, k1 uint64 }

func newSipKey(key []byte) sipKey {
	return sipKey{binary.LittleEndian.Uint64(key[0:8]), binary.LittleEndian.Uint64(key[8:16])}
}

// pair returns the two hashes for double hashing: h1 is the keyed hash, h2 a bijective mix of it (odd, so every probe step is valid).
func (k sipKey) pair(tok []byte) (uint64, uint64) {
	h := sip24(k.k0, k.k1, tok)
	x := h
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return h, x | 1
}

func rotl(x uint64, b uint) uint64 { return x<<b | x>>(64-b) }

func sip24(k0, k1 uint64, p []byte) uint64 {
	v0, v1, v2, v3 := k0^0x736f6d6570736575, k1^0x646f72616e646f6d, k0^0x6c7967656e657261, k1^0x7465646279746573
	round := func() {
		v0 += v1
		v1 = rotl(v1, 13)
		v1 ^= v0
		v0 = rotl(v0, 32)
		v2 += v3
		v3 = rotl(v3, 16)
		v3 ^= v2
		v0 += v3
		v3 = rotl(v3, 21)
		v3 ^= v0
		v2 += v1
		v1 = rotl(v1, 17)
		v1 ^= v2
		v2 = rotl(v2, 32)
	}
	b := uint64(len(p)) << 56
	for len(p) >= 8 {
		m := binary.LittleEndian.Uint64(p)
		v3 ^= m
		round()
		round()
		v0 ^= m
		p = p[8:]
	}
	var t uint64
	for i := len(p) - 1; i >= 0; i-- {
		t = t<<8 | uint64(p[i])
	}
	b |= t
	v3 ^= b
	round()
	round()
	v0 ^= b
	v2 ^= 0xff
	round()
	round()
	round()
	round()
	return v0 ^ v1 ^ v2 ^ v3
}

const bloomHashes = 7

// ---------- building ----------

type idxInfo struct {
	head string
	len  int64
}

func (a *App) indexDir() string { return filepath.Join(a.cfg.LogDir, "index") }

func (a *App) indexPath(head string) string { return filepath.Join(a.indexDir(), head+".bix") }

// fileLen: the uncompressed length of a closed log file (the index stores it to notice a file that was replaced).
func fileLen(f sealFile) (int64, error) {
	fi, err := os.Stat(f.path)
	if err != nil {
		return 0, err
	}
	if !f.gz {
		return fi.Size(), nil
	}
	fh, err := os.Open(f.path)
	if err != nil {
		return 0, err
	}
	defer fh.Close()
	if fi.Size() < 4 {
		return 0, errors.New("short gzip")
	}
	var t [4]byte
	if _, err := fh.ReadAt(t[:], fi.Size()-4); err != nil {
		return 0, err
	}
	return int64(binary.LittleEndian.Uint32(t[:])), nil // ISIZE: the length modulo 2^32, enough to notice a different file
}

func sameLen(f sealFile, stored, now int64) bool {
	if f.gz {
		return uint32(stored) == uint32(now)
	}
	return stored == now
}

func (a *App) indexFileFor(path string) sealFile {
	return sealFile{path: path, name: filepath.Base(path), gz: strings.HasSuffix(path, ".gz")}
}

// indexValid: is there an index for this closed file that matches its current content?
func (a *App) indexValid(f sealFile, head string) bool {
	fh, err := os.Open(a.indexPath(head))
	if err != nil {
		return false
	}
	defer fh.Close()
	h, _, err := readIdxHeader(fh)
	if err != nil {
		return false
	}
	now, err := fileLen(f)
	return err == nil && sameLen(f, h.len, now)
}

type idxHeader struct {
	k     int
	flags byte // bit 0: non-ASCII text inside an address-like run: never answer from this index
	nbits uint64
	len   int64
	head  [32]byte
	items uint64
}

func readIdxHeader(r io.ReaderAt) (idxHeader, []byte, error) {
	var b [idxHeaderSize]byte
	if _, err := r.ReadAt(b[:], 0); err != nil {
		return idxHeader{}, nil, err
	}
	if string(b[0:4]) != idxMagic || b[4] != idxVersion || crc32.ChecksumIEEE(b[:68]) != binary.LittleEndian.Uint32(b[68:72]) {
		return idxHeader{}, nil, errors.New("not a valid index")
	}
	h := idxHeader{k: int(b[5]), flags: b[6], nbits: binary.LittleEndian.Uint64(b[8:16]), len: int64(binary.LittleEndian.Uint64(b[16:24])), items: binary.LittleEndian.Uint64(b[56:64])}
	copy(h.head[:], b[24:56])
	if h.k < 1 || h.k > 16 || h.nbits < 64 || h.nbits%8 != 0 {
		return idxHeader{}, nil, errors.New("bad index parameters")
	}
	return h, b[:], nil
}

// hll estimates how many DIFFERENT tokens a file holds (HyperLogLog, 16384 registers, about 1% error), so the filter can be
// sized from the real content instead of a guess from the file size.
type hll struct{ reg [1 << 14]uint8 }

func (h *hll) add(tok []byte) {
	x := uint64(14695981039346656037)
	for _, c := range tok {
		x ^= uint64(c)
		x *= 1099511628211
	}
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	x *= 0xc4ceb9fe1a85ec53
	x ^= x >> 33
	idx := x >> 50
	rho := uint8(bits.LeadingZeros64(x<<14|1<<13)) + 1
	if rho > h.reg[idx] {
		h.reg[idx] = rho
	}
}

func (h *hll) estimate() uint64 {
	const m = float64(1 << 14)
	sum, zeros := 0.0, 0
	for _, r := range h.reg {
		sum += math.Pow(2, -float64(r))
		if r == 0 {
			zeros++
		}
	}
	e := 0.7213 / (1 + 1.079/m) * m * m / sum
	if e <= 2.5*m && zeros > 0 {
		e = m * math.Log(m/float64(zeros))
	}
	return uint64(e)
}

// scanTokens reads a closed file once (decompressing if needed) and calls fn for every indexable token; mbps limits the speed.
func (a *App) scanTokens(ctx context.Context, f sealFile, mbps int, fn func(tok []byte)) (done int64, flagged bool, err error) {
	r, err := openLogFile(f)
	if err != nil {
		return 0, false, err
	}
	defer r.Close()
	tk := &tokenizer{fn: fn}
	br := bufio.NewReaderSize(r, 1<<20)
	buf := make([]byte, 256<<10)
	t0 := time.Now()
	for {
		n, rerr := br.Read(buf)
		tk.feed(buf[:n])
		done += int64(n)
		if mbps > 0 { // keep the reader from starving mail handling on a busy host
			if want := time.Duration(float64(done) / float64(mbps<<20) * float64(time.Second)); want > time.Since(t0) {
				select {
				case <-ctx.Done():
					return done, false, ctx.Err()
				case <-time.After(want - time.Since(t0)):
				}
			}
		}
		if ctx.Err() != nil {
			return done, false, ctx.Err()
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return done, false, rerr
		}
	}
	tk.endRun()
	tk.flush()
	return done, tk.Flagged, nil
}

// buildIndex reads one closed file twice (count the different tokens, then fill a filter of the right size) and writes its index.
func (a *App) buildIndex(ctx context.Context, f sealFile, head string, mbps int) error {
	flen, err := fileLen(f)
	if err != nil {
		return err
	}
	hl := &hll{}
	if _, _, err := a.scanTokens(ctx, f, mbps, hl.add); err != nil {
		return err
	}
	items := uint64(float64(hl.estimate())*1.15) + 1024 // 10 bits per expected token: about 1% false positives
	nbits := (items*10 + 63) / 64 * 64
	if nbits > 1<<33 {
		nbits = 1 << 33
	}
	bits := make([]byte, nbits/8)
	sk := newSipKey(a.keys.logidx)
	var count uint64
	var recent [4096]uint64 // the same address/queue id repeats on neighbouring lines: skip what was just added
	done, flagged, err := a.scanTokens(ctx, f, mbps, func(tok []byte) {
		h1, h2 := sk.pair(tok)
		if slot := &recent[h1&4095]; *slot == h1 {
			return
		} else {
			*slot = h1
		}
		for i := uint64(0); i < bloomHashes; i++ {
			p := (h1 + i*h2) % nbits
			bits[p>>3] |= 1 << (p & 7)
		}
		count++
	})
	if err != nil {
		return err
	}
	if !sameLen(f, flen, done) {
		return errors.New("the file changed while it was being indexed")
	}
	// header, bits, one CRC per page of bits (so a probe can check just the pages it touches)
	var hd [idxHeaderSize]byte
	copy(hd[0:4], idxMagic)
	hd[4], hd[5] = idxVersion, bloomHashes
	if flagged {
		hd[6] = 1
	}
	binary.LittleEndian.PutUint64(hd[8:16], nbits)
	binary.LittleEndian.PutUint64(hd[16:24], uint64(done))
	hb, _ := hexDecode32(head)
	copy(hd[24:56], hb[:])
	binary.LittleEndian.PutUint64(hd[56:64], count)
	binary.LittleEndian.PutUint32(hd[68:72], crc32.ChecksumIEEE(hd[:68]))
	if err := os.MkdirAll(a.indexDir(), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(a.indexDir(), ".bix-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	w := bufio.NewWriterSize(tmp, 1<<20)
	w.Write(hd[:])
	w.Write(bits)
	var c [4]byte
	for off := 0; off < len(bits); off += idxPage {
		end := off + idxPage
		if end > len(bits) {
			end = len(bits)
		}
		binary.LittleEndian.PutUint32(c[:], crc32.ChecksumIEEE(bits[off:end]))
		w.Write(c[:])
	}
	if err := w.Flush(); err != nil {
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
	tmp.Close()
	return os.Rename(tmp.Name(), a.indexPath(head))
}

func hexDecode32(h string) (b [32]byte, err error) {
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != 32 {
		return b, errors.New("bad head")
	}
	copy(b[:], raw)
	return b, nil
}

// ---------- looking up ----------

// indexSaysNo: true only when a valid index proves the term does not occur in this closed file.
func (a *App) indexSaysNo(path, tok string) bool {
	f := a.indexFileFor(path)
	if !a.isClosedLog(path) {
		return false
	}
	head, n, err := headOf(f)
	if err != nil || n == 0 {
		return false
	}
	fh, err := os.Open(a.indexPath(head))
	if err != nil {
		return false
	}
	defer fh.Close()
	h, _, err := readIdxHeader(fh)
	if err != nil {
		return false
	}
	if h.flags&1 != 0 {
		return false // see tokenizer: Unicode look-alikes could hide a match from the index
	}
	if now, err := fileLen(f); err != nil || !sameLen(f, h.len, now) {
		return false // the file is not the one that was indexed
	}
	fi, err := fh.Stat()
	nbytes := int64(h.nbits / 8)
	if err != nil || fi.Size() != idxHeaderSize+nbytes+4*((nbytes+idxPage-1)/idxPage) {
		return false
	}
	h1, h2 := newSipKey(a.keys.logidx).pair([]byte(tok))
	pages := map[int64][]byte{}
	for i := uint64(0); i < uint64(h.k); i++ {
		p := (h1 + i*h2) % h.nbits
		pg := int64(p>>3) / idxPage
		data, ok := pages[pg]
		if !ok {
			off := pg * idxPage
			ln := int64(idxPage)
			if off+ln > nbytes {
				ln = nbytes - off
			}
			data = make([]byte, ln)
			var c [4]byte
			if _, err := fh.ReadAt(data, idxHeaderSize+off); err != nil {
				return false
			}
			if _, err := fh.ReadAt(c[:], idxHeaderSize+nbytes+pg*4); err != nil || crc32.ChecksumIEEE(data) != binary.LittleEndian.Uint32(c[:]) {
				return false // damaged page: do not trust it, scan the file
			}
			pages[pg] = data
		}
		if data[int64(p>>3)-pg*idxPage]&(1<<(p&7)) == 0 {
			return true // a bit is 0: the token was never added
		}
	}
	return false
}

// isClosedLog: the file can no longer grow (an older activity day or a rotated Postfix log).
func (a *App) isClosedLog(path string) bool {
	base := filepath.Base(path)
	if m := actFileRe.FindStringSubmatch(base); m != nil {
		return m[1] < time.Now().UTC().Format("2006-01-02")
	}
	if m := rotatedRe.FindStringSubmatch(base); m != nil {
		return m[1] == filepath.Base(a.cfg.MailLog)
	}
	return false
}

// ---------- the background builder ----------

type logIndexState struct {
	mu      sync.Mutex
	running bool
	built   int
	failed  int
	last    time.Time
	lastErr string
	pending int
}

// indexPass builds the missing indexes (newest first) and removes the ones whose log file is gone.
func (a *App) indexPass(ctx context.Context, force bool) (built int, err error) {
	if !a.cfg.LogIndex {
		return 0, nil
	}
	s := &a.logIdx
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return 0, errors.New("an index run is already in progress")
	}
	s.running = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.running, s.last = false, time.Now(); s.mu.Unlock() }()
	files := a.sealFiles(time.Now())
	type job struct {
		f    sealFile
		head string
	}
	var todo []job
	present := map[string]bool{}
	for i := len(files) - 1; i >= 0; i-- { // newest names last in the sorted list
		f := files[i]
		if f.open || strings.HasPrefix(f.name, "access-") {
			continue
		}
		head, n, herr := headOf(f)
		if herr != nil || n == 0 {
			continue
		}
		present[head] = true
		if force || !a.indexValid(f, head) {
			todo = append(todo, job{f, head})
		}
	}
	s.mu.Lock()
	s.pending = len(todo)
	s.mu.Unlock()
	for _, j := range todo {
		if ctx.Err() != nil {
			return built, ctx.Err()
		}
		if berr := a.buildIndex(ctx, j.f, j.head, a.cfg.LogIndexMBps); berr != nil {
			s.mu.Lock()
			s.failed++
			s.lastErr = fmt.Sprintf("%s: %v", j.f.name, berr)
			s.mu.Unlock()
			log.Printf("log index: %s: %v", j.f.name, berr)
			continue
		}
		built++
		s.mu.Lock()
		s.built++
		s.pending--
		s.lastErr = ""
		s.mu.Unlock()
	}
	// drop indexes of logs that were expired by the retention
	if ents, rerr := os.ReadDir(a.indexDir()); rerr == nil {
		for _, e := range ents {
			if h := strings.TrimSuffix(e.Name(), ".bix"); h != e.Name() && !present[h] {
				os.Remove(filepath.Join(a.indexDir(), e.Name()))
			} else if strings.HasPrefix(e.Name(), ".bix-") {
				if fi, ierr := e.Info(); ierr == nil && time.Since(fi.ModTime()) > time.Hour {
					os.Remove(filepath.Join(a.indexDir(), e.Name())) // an interrupted build
				}
			}
		}
	}
	return built, nil
}

func (a *App) logIndexLoop(ctx context.Context) {
	if !a.cfg.LogIndex {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(90 * time.Second):
	}
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("log index crashed (continuing): %v", r)
				}
			}()
			if n, err := a.indexPass(ctx, false); err != nil && ctx.Err() == nil {
				log.Printf("log index: %v", err)
			} else if n > 0 {
				log.Printf("log index: %d files indexed", n)
			}
		}()
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Minute):
		}
	}
}

func (a *App) checkLogIndex() compStatus {
	s := &a.logIdx
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.lastErr != "":
		return compStatus{"log_index", "warn", "the search index could not be built for a file (searches still work, just slower): " + s.lastErr}
	case s.pending > 0:
		return compStatus{"log_index", "ok", fmt.Sprintf("building: %d files left to index (searches scan those)", s.pending)}
	}
	return compStatus{"log_index", "ok", "search index up to date"}
}
