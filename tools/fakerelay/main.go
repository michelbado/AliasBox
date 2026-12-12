// fakerelay is a dev-only SMTP sink that accepts everything and prints envelope + size. For load tests it can imitate a
// real relay, configured through environment variables (all optional):
//
//	FAKERELAY_QUIET=1            no line per message, only "COUNT n REJ r ACTIVE a PEAK p" once a second
//	FAKERELAY_DELAY=400ms        every mail takes this long to be accepted
//	FAKERELAY_LATENCY=270ms,390ms  acceptance time drawn from a log-normal distribution with this median and 95th percentile
//	FAKERELAY_TLS=1              offer STARTTLS (self-signed certificate)
//	FAKERELAY_AUTH=user:pass     require SMTP AUTH (PLAIN or LOGIN), only after STARTTLS when TLS is on
//	FAKERELAY_MAX_CONNS=50       connection number N+1 gets "421 too many connections"
//	FAKERELAY_RATE=100           more than this many mails per second get "450 4.7.1 rate limit" (temporary)
//	FAKERELAY_QUOTA=1000         after this many accepted mails every recipient gets FAKERELAY_QUOTA_CODE (552 permanent, 452 temporary)
//	SIGUSR1                      renews the allowance: quota refusals stop (the accepted-mail counter keeps counting)
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	mrand "math/rand"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

type be struct {
	n, rejected, active, peak atomic.Int64
	delay                     time.Duration
	median                    time.Duration
	sigma                     float64
	quiet                     bool
	user, pass                string
	maxConns                  int64
	rate                      int
	quota                     int64
	ids                       *os.File
	idsMu                     sync.Mutex
	renewed                   atomic.Bool // set by SIGUSR1: the allowance is renewed and no longer limits
	quotaCode                 int
	mu                        sync.Mutex
	win                       int64 // current second
	inWin                     int
	rng                       *mrand.Rand
}

type sess struct {
	be   *be
	from string
	to   []string
	auth bool
}

func (b *be) NewSession(c *smtp.Conn) (smtp.Session, error) {
	a := b.active.Add(1)
	for { // remember the highest number of simultaneous connections
		p := b.peak.Load()
		if a <= p || b.peak.CompareAndSwap(p, a) {
			break
		}
	}
	if b.maxConns > 0 && a > b.maxConns {
		b.active.Add(-1)
		b.rejected.Add(1)
		return nil, &smtp.SMTPError{Code: 421, EnhancedCode: smtp.EnhancedCode{4, 7, 0}, Message: "too many connections"}
	}
	return &sess{be: b}, nil
}

func (s *sess) Reset()        { s.to = nil }
func (s *sess) Logout() error { s.be.active.Add(-1); return nil }
func (s *sess) AuthMechanisms() []string {
	if s.be.user == "" {
		return nil
	}
	return []string{sasl.Plain, sasl.Login}
}
func (s *sess) Auth(mech string) (sasl.Server, error) {
	check := func(user, pass string) error {
		if user != s.be.user || pass != s.be.pass {
			return smtp.ErrAuthFailed
		}
		s.auth = true
		return nil
	}
	if mech == sasl.Login {
		return &loginServer{check: check}, nil
	}
	return sasl.NewPlainServer(func(_, user, pass string) error { return check(user, pass) }), nil
}

// loginServer is the server side of AUTH LOGIN (go-sasl only ships the client side).
type loginServer struct {
	check func(user, pass string) error
	step  int
	user  string
}

func (l *loginServer) Next(resp []byte) ([]byte, bool, error) {
	switch l.step {
	case 0:
		l.step++
		return []byte("Username:"), false, nil
	case 1:
		l.user = string(resp)
		l.step++
		return []byte("Password:"), false, nil
	}
	return nil, true, l.check(l.user, string(resp))
}

func (s *sess) Mail(f string, _ *smtp.MailOptions) error {
	if s.be.user != "" && !s.auth {
		return smtp.ErrAuthRequired
	}
	s.from = f
	return nil
}
func (s *sess) Rcpt(t string, _ *smtp.RcptOptions) error {
	if t == "reject@example.com" {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "no such user"}
	}
	if q := s.be.quota; q > 0 && !s.be.renewed.Load() && s.be.n.Load() >= q {
		s.be.rejected.Add(1)
		class := 5
		if s.be.quotaCode/100 == 4 {
			class = 4
		}
		return &smtp.SMTPError{Code: s.be.quotaCode, EnhancedCode: smtp.EnhancedCode{class, 7, 1}, Message: "Sending to this many would exceed your email allowance."}
	}
	s.to = append(s.to, t)
	return nil
}

func (b *be) overRate() bool {
	if b.rate <= 0 {
		return false
	}
	now := time.Now().Unix()
	b.mu.Lock()
	defer b.mu.Unlock()
	if now != b.win {
		b.win, b.inWin = now, 0
	}
	b.inWin++
	return b.inWin > b.rate
}

func (b *be) latency() time.Duration {
	d := b.delay
	if b.median > 0 {
		b.mu.Lock()
		z := b.rng.NormFloat64()
		b.mu.Unlock()
		d += time.Duration(float64(b.median) * math.Exp(b.sigma*z))
	}
	return d
}

func (s *sess) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	if s.be.overRate() {
		s.be.rejected.Add(1)
		return &smtp.SMTPError{Code: 450, EnhancedCode: smtp.EnhancedCode{4, 7, 1}, Message: "rate limit exceeded, try again later"}
	}
	if d := s.be.latency(); d > 0 {
		time.Sleep(d)
	}
	n := s.be.n.Add(1)
	if s.be.ids != nil { // FAKERELAY_IDS=file: the Message-ID of every accepted mail, for exact accounting in crash tests
		if i := bytes.Index(bytes.ToLower(b), []byte("\nmessage-id: <")); i >= 0 {
			rest := b[i+14:]
			if j := bytes.IndexByte(rest, 62); j > 0 {
				s.be.idsMu.Lock()
				s.be.ids.Write(append(append([]byte{}, rest[:j]...), 10))
				s.be.idsMu.Unlock()
			}
		}
	}
	if !s.be.quiet {
		fmt.Printf("RELAY #%d from=%s to=%v bytes=%d\n", n, s.from, s.to, len(b))
	}
	return nil
}

func selfSigned() (*tls.Config, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fakerelay"}, DNSNames: []string{"fakerelay", "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}, MinVersion: tls.VersionTLS12}, nil
}

func envInt(k string) int64 { v, _ := strconv.ParseInt(os.Getenv(k), 10, 64); return v }

func main() {
	addr := ":2626"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	var idsFile *os.File
	if f := os.Getenv("FAKERELAY_IDS"); f != "" {
		var e error
		if idsFile, e = os.OpenFile(f, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); e != nil {
			log.Fatal(e)
		}
	}
	b := &be{ids: idsFile, quiet: os.Getenv("FAKERELAY_QUIET") == "1", maxConns: envInt("FAKERELAY_MAX_CONNS"), rate: int(envInt("FAKERELAY_RATE")), quota: envInt("FAKERELAY_QUOTA"),
		quotaCode: 552, rng: mrand.New(mrand.NewSource(time.Now().UnixNano()))}
	if c := envInt("FAKERELAY_QUOTA_CODE"); c != 0 {
		b.quotaCode = int(c)
	}
	if d, err := time.ParseDuration(os.Getenv("FAKERELAY_DELAY")); err == nil {
		b.delay = d
	}
	if l := os.Getenv("FAKERELAY_LATENCY"); l != "" { // "median,p95"
		parts := strings.Split(l, ",")
		m, err1 := time.ParseDuration(parts[0])
		p95, err2 := time.ParseDuration(strings.TrimSpace(parts[len(parts)-1]))
		if err1 != nil || err2 != nil || len(parts) != 2 || p95 <= m {
			log.Fatal("FAKERELAY_LATENCY must be 'median,p95' with p95 > median, e.g. 270ms,390ms")
		}
		b.median, b.sigma = m, math.Log(float64(p95)/float64(m))/1.6449
	}
	if a := os.Getenv("FAKERELAY_AUTH"); a != "" {
		b.user, b.pass, _ = strings.Cut(a, ":")
	}
	if b.quiet {
		go func() {
			for range time.Tick(time.Second) {
				fmt.Printf("COUNT %d REJ %d ACTIVE %d PEAK %d\n", b.n.Load(), b.rejected.Load(), b.active.Load(), b.peak.Load())
			}
		}()
	}
	usr := make(chan os.Signal, 1)
	signal.Notify(usr, syscall.SIGUSR1)
	go func() {
		for range usr {
			b.renewed.Store(true)
			log.Println("quota renewed: no further quota refusals")
		}
	}()
	s := smtp.NewServer(b)
	s.Addr, s.Domain, s.MaxMessageBytes = addr, "fakerelay", 30<<20
	s.AllowInsecureAuth = os.Getenv("FAKERELAY_TLS") != "1"
	if os.Getenv("FAKERELAY_TLS") == "1" {
		cfg, err := selfSigned()
		if err != nil {
			log.Fatal(err)
		}
		s.TLSConfig = cfg
	}
	log.Println("fakerelay on", addr)
	if err := s.ListenAndServe(); err != nil && !errors.Is(err, smtp.ErrServerClosed) {
		log.Fatal(err)
	}
}
