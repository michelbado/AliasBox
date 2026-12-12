package main

import "sync/atomic"

// metrics holds the process-wide counters exported by /metrics and shown on the health page.
// Plain atomics: they are touched on the mail path and must cost nothing.
var metrics Metrics

type Metrics struct {
	http          [6]atomic.Int64 // index = status/100 (1..5), 0 = other
	accessDropped atomic.Int64
}

func (m *Metrics) countHTTP(status int) {
	c := status / 100
	if c < 1 || c > 5 {
		c = 0
	}
	m.http[c].Add(1)
}
