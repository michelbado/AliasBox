// loadgen is a dev-only SMTP load generator for AliasBox: N workers send mail to random masked addresses.
//
//	closed loop (find the maximum):  loadgen -addr 127.0.0.1:2525 -workers 20 -duration 15s
//	open loop (prove a rate):        loadgen -addr 127.0.0.1:2525 -workers 20 -rate 200 -duration 30s
//	one connection per mail:         loadgen ... -reuse 1        (default: 1000 mails per connection)
//
// Open-loop latency is measured from the moment the mail was SCHEDULED, so a slow server cannot hide behind a
// slow generator (coordinated omission). Prints one JSON object with counts, error classes, latency percentiles
// and the per-second completion series.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/rand"
	"net/smtp"
	"net/textproto"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:2525", "SMTP address of the gateway")
	workers := flag.Int("workers", 10, "concurrent senders")
	dur := flag.Duration("duration", 15*time.Second, "how long to send")
	rate := flag.Float64("rate", 0, "total mails per second (0 = closed loop: as fast as possible)")
	reuse := flag.Int("reuse", 1000, "mails per connection before reconnecting (1 = a new connection for every mail)")
	masks := flag.Int("masks", 1000, "number of masked addresses u0001..uNNNN to pick from")
	domain := flag.String("domain", "notify.maskdomain.local", "masking domain")
	from := flag.String("from", "alerts@platform.example", "envelope and header sender")
	size := flag.Int("size", 1500, "approximate body size in bytes")
	count := flag.Int64("count", 0, "stop after this many mails (0 = run for -duration); use it for a real relay with a monthly quota")
	idsFile := flag.String("ids", "", "append the Message-ID of every mail the gateway accepted (250 after DATA) to this file: exact accounting for crash tests")
	flag.Parse()
	var idsOut *os.File
	if *idsFile != "" {
		var e error
		if idsOut, e = os.OpenFile(*idsFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(2)
		}
		defer idsOut.Close()
	}

	body := strings.Repeat("Daily statement line: balance, equity, margin. ", *size/46+1)[:*size]
	var sent, failed, late, issued atomic.Int64
	var mu sync.Mutex
	var lat []float64
	errs := map[string]int{}
	secs := make([]int, int(dur.Seconds())+3)
	start := time.Now()
	stop := start.Add(*dur)
	if *count > 0 && *dur == 15*time.Second { // -count alone: no time limit other than a generous safety net
		stop = start.Add(30 * time.Minute)
	}

	tokens := make(chan time.Time, 100000)
	if *rate > 0 {
		go func() {
			iv := time.Duration(float64(time.Second) / *rate)
			next := start
			var made int64
			for next.Before(stop) && (*count == 0 || made < *count) { // the pacer, not the workers, counts mails in open-loop mode
				made++
				if d := time.Until(next); d > 0 {
					time.Sleep(d)
				}
				select {
				case tokens <- next:
				default:
				}
				next = next.Add(iv)
			}
			close(tokens)
		}()
	}

	classify := func(err error) string {
		var te *textproto.Error
		if errors.As(err, &te) {
			return fmt.Sprintf("smtp %d", te.Code)
		}
		return "connection: " + strings.SplitN(err.Error(), ":", 2)[0]
	}

	var wg sync.WaitGroup
	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(time.Now().UnixNano() + int64(w)))
			var c *smtp.Client
			used := 0
			closeConn := func() {
				if c != nil {
					c.Quit()
					c.Close()
					c = nil
				}
			}
			defer closeConn()
			for {
				var scheduled time.Time
				if *count > 0 && *rate == 0 && issued.Add(1) > *count { // closed loop: exactly -count mails, however many workers
					return
				}
				if *rate > 0 {
					t, ok := <-tokens
					if !ok {
						return
					}
					scheduled = t
					if time.Since(t) > 50*time.Millisecond {
						late.Add(1)
					}
				} else {
					if *count == 0 && time.Now().After(stop) {
						return
					}
					scheduled = time.Now()
				}
				rcpt := fmt.Sprintf("u%04d@%s", 1+rng.Intn(*masks), *domain)
				var mid string
				err := func() error {
					if c == nil || used >= *reuse {
						closeConn()
						var e error
						if c, e = smtp.Dial(*addr); e != nil {
							c = nil
							return e
						}
						if e = c.Hello("loadgen.test"); e != nil {
							return e
						}
						used = 0
					}
					used++
					if e := c.Mail(*from); e != nil {
						return e
					}
					if e := c.Rcpt(rcpt); e != nil {
						c.Reset()
						return e
					}
					wr, e := c.Data()
					if e != nil {
						return e
					}
					mid = fmt.Sprintf("%d.%d@loadgen.test", time.Now().UnixNano(), rng.Int63())
					fmt.Fprintf(wr, "From: %s\r\nTo: %s\r\nSubject: statement\r\nMessage-ID: <%s>\r\n\r\n%s\r\n", *from, rcpt, mid, body)
					return wr.Close()
				}()
				now := time.Now()
				if err != nil {
					failed.Add(1)
					mu.Lock()
					errs[classify(err)]++
					mu.Unlock()
					closeConn()
					continue
				}
				sent.Add(1)
				if idsOut != nil {
					mu.Lock()
					fmt.Fprintln(idsOut, mid)
					mu.Unlock()
				}
				ms := float64(now.Sub(scheduled).Microseconds()) / 1000
				mu.Lock()
				lat = append(lat, ms)
				if i := int(now.Sub(start).Seconds()); i < len(secs) {
					secs[i]++
				}
				mu.Unlock()
			}
		}(w)
	}
	wg.Wait()
	el := time.Since(start).Seconds()

	sort.Float64s(lat)
	pct := func(p float64) float64 {
		if len(lat) == 0 {
			return 0
		}
		return lat[int(float64(len(lat)-1)*p)]
	}
	res := map[string]any{"workers": *workers, "target_rate": *rate, "mails_per_connection": *reuse, "duration_s": el, "count_limit": *count, "sent": sent.Load(), "failed": failed.Load(), "errors": errs,
		"mails_per_second": float64(sent.Load()) / el, "late_starts": late.Load(),
		"latency_ms": map[string]float64{"p50": pct(.5), "p95": pct(.95), "p99": pct(.99), "p999": pct(.999), "max": pct(1)}, "per_second": secs[:min(len(secs), int(time.Since(start).Seconds())+1)]}
	json.NewEncoder(os.Stdout).Encode(res)
}
