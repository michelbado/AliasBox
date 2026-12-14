package main

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// B-032: failures for a user name from one address block only that pair; guessing from many addresses slows the name's attempts
// but never locks the real user out; one address spraying many names is blocked; quiet keys are forgotten.
func TestLoginThrottlePairIPAndDelay(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	a.lg.delay = time.Microsecond
	var slept []time.Duration
	var mu sync.Mutex
	a.lg.sleep = func(ctx context.Context, d time.Duration) { mu.Lock(); slept = append(slept, d); mu.Unlock() }

	// 1. the same name from the same address: blocked after 8, only for that pair
	for i := 0; i < 8; i++ {
		loginFrom(t, a, "198.51.100.1", "root", "wrong-password-1")
	}
	if c := loginFrom(t, a, "198.51.100.1", "root", pw1); c != 429 {
		t.Fatalf("pair blocked: %d", c)
	}
	if c := loginFrom(t, a, "198.51.100.2", "root", pw1); c != 200 {
		t.Fatalf("a different address must not be locked out by those failures: %d", c)
	}
	// 2. the same address with ANOTHER user name is not blocked by the pair rule
	a.addUser(t, "aud", "auditor", pw1)
	if c := loginFrom(t, a, "198.51.100.1", "aud", pw1); c != 200 {
		t.Fatalf("another name from the blocked pair's address: %d", c)
	}
	// 3. a guess spread over many addresses: never a lock, but the name's attempts wait, longer and longer, capped
	b := newTestApp(t)
	b.addUser(t, "root", "superadmin", pw1)
	b.lg.delay = time.Millisecond
	mu2 := sync.Mutex{}
	var waits []time.Duration
	b.lg.sleep = func(ctx context.Context, d time.Duration) { mu2.Lock(); waits = append(waits, d); mu2.Unlock() }
	for i := 0; i < 60; i++ {
		if c := loginFrom(t, b, fmt.Sprintf("203.0.113.%d", i+1), "root", "wrong-password-1"); c != 401 {
			t.Fatalf("attempt %d: want 401 (never a lock), got %d", i, c)
		}
	}
	if c := loginFrom(t, b, "198.51.100.200", "root", pw1); c != 200 {
		t.Fatalf("the real user must still be able to sign in while the name is being guessed from everywhere: %d", c)
	}
	mu2.Lock()
	defer mu2.Unlock()
	if len(waits) == 0 {
		t.Fatal("attempts for a guessed name must be delayed")
	}
	for i := 1; i < len(waits); i++ {
		if waits[i] < waits[i-1] {
			t.Fatalf("the delay must only grow: %v", waits)
		}
	}
	if max := waits[len(waits)-1]; max > 3*time.Second {
		t.Fatalf("the delay is capped at 3 s, got %v", max)
	}
	// 4. one address trying many names: blocked after 20 failures
	c := newTestApp(t)
	c.addUser(t, "root", "superadmin", pw1)
	c.lg.sleep = func(context.Context, time.Duration) {}
	for i := 0; i < 20; i++ {
		loginFrom(t, c, "198.51.100.9", fmt.Sprintf("name%d", i), "wrong-password-1")
	}
	if code := loginFrom(t, c, "198.51.100.9", "root", pw1); code != 429 {
		t.Fatalf("an address that sprayed 20 names is blocked: %d", code)
	}
	if code := loginFrom(t, c, "198.51.100.10", "root", pw1); code != 200 {
		t.Fatalf("others are not: %d", code)
	}
}

func TestLoginDelayShape(t *testing.T) {
	l := newLoginLimiter()
	for n, want := range map[int]time.Duration{0: 0, 4: 0, 5: 100 * time.Millisecond, 6: 200 * time.Millisecond, 7: 400 * time.Millisecond, 9: 1600 * time.Millisecond, 11: 3 * time.Second, 500: 3 * time.Second} {
		if got := l.loginDelay(n); got != want {
			t.Errorf("loginDelay(%d) = %v, want %v", n, got, want)
		}
	}
}

// Delayed logins only sleep, but there is a cap on how many sleep at once.
func TestLoginDelayedAttemptsAreCapped(t *testing.T) {
	l := newLoginLimiter()
	release := make(chan struct{})
	l.sleep = func(ctx context.Context, d time.Duration) { <-release }
	var wg sync.WaitGroup
	for i := 0; i < loginMaxSleeper; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); l.wait(context.Background(), time.Second) }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		n := l.sleepers
		l.mu.Unlock()
		if n == loginMaxSleeper || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if l.wait(context.Background(), time.Second) {
		t.Fatal("past the cap a login must be refused (429), not queued")
	}
	close(release)
	wg.Wait()
	if !l.wait(context.Background(), time.Millisecond) {
		t.Fatal("after they finished there is room again")
	}
}

func TestLoginThrottleForgetsQuietKeysAndStaysBounded(t *testing.T) {
	l := newLoginLimiter()
	old := time.Now().Add(-loginWindow - time.Minute)
	for i := 0; i < 1000; i++ {
		l.m[fmt.Sprintf("ip|10.0.%d.%d", i/250, i%250)] = []time.Time{old}
	}
	l.fail("ip|198.51.100.1")
	if n := l.prune(); n != 1000 {
		t.Fatalf("stale keys removed: %d", n)
	}
	if len(l.m) != 1 {
		t.Fatalf("the live key must stay: %d keys", len(l.m))
	}
	// a flood of new keys cannot grow the table past the cap
	now := time.Now()
	for i := 0; i < loginMaxKeys+50; i++ {
		l.m[fmt.Sprintf("ip|%d", i)] = []time.Time{now.Add(-time.Duration(i) * time.Microsecond)}
	}
	l.prune()
	if len(l.m) > loginMaxKeys {
		t.Fatalf("table not bounded: %d", len(l.m))
	}
}

// The second factor keeps its own per-user key (the code must not be guessable by many addresses), and a refund still works.
func TestLoginThrottleKeepsMFAReserveAndRefund(t *testing.T) {
	l := newLoginLimiter()
	for i := 0; i < loginPairMax; i++ {
		if !l.reserve("mfa|x") {
			t.Fatalf("reserve %d", i)
		}
	}
	if l.reserve("mfa|x") {
		t.Fatal("the ninth must be refused")
	}
	l.refund("mfa|x")
	if !l.reserve("mfa|x") {
		t.Fatal("a refund frees a slot")
	}
}
