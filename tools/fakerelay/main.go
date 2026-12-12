// fakerelay is a dev-only SMTP sink that accepts everything and prints envelope + size.
package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"sync/atomic"
	"time"

	"github.com/emersion/go-smtp"
)

type be struct {
	n     *atomic.Int64
	delay time.Duration // FAKERELAY_DELAY: how long the "relay" takes to accept a message (emulates a real relay's latency)
	quiet bool          // FAKERELAY_QUIET=1: no line per message, only "COUNT n" once a second (for load tests)
}
type sess struct {
	be   *be
	from string
	to   []string
}

func (b *be) NewSession(c *smtp.Conn) (smtp.Session, error) { return &sess{be: b}, nil }
func (s *sess) Reset()                                      { s.to = nil }
func (s *sess) Logout() error                               { return nil }
func (s *sess) Mail(f string, _ *smtp.MailOptions) error    { s.from = f; return nil }
func (s *sess) Rcpt(t string, _ *smtp.RcptOptions) error {
	if t == "reject@example.com" {
		return &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "no such user"}
	}
	s.to = append(s.to, t)
	return nil
}
func (s *sess) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	if s.be.delay > 0 {
		time.Sleep(s.be.delay)
	}
	n := s.be.n.Add(1)
	if !s.be.quiet {
		fmt.Printf("RELAY #%d from=%s to=%v bytes=%d\n", n, s.from, s.to, len(b))
	}
	return nil
}

func main() {
	addr := ":2626"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	b := &be{n: &atomic.Int64{}, quiet: os.Getenv("FAKERELAY_QUIET") == "1"}
	if d, err := time.ParseDuration(os.Getenv("FAKERELAY_DELAY")); err == nil {
		b.delay = d
	}
	if b.quiet {
		go func() {
			for range time.Tick(time.Second) {
				fmt.Printf("COUNT %d\n", b.n.Load())
			}
		}()
	}
	s := smtp.NewServer(b)
	s.Addr, s.Domain, s.AllowInsecureAuth, s.MaxMessageBytes = addr, "fakerelay", true, 30<<20
	log.Println("fakerelay on", addr)
	log.Fatal(s.ListenAndServe())
}
