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

// Delayed logins only sleep, there is a cap on how many sleep at once, and past the cap an attempt goes on WITHOUT the delay:
// the delay can never become a way to refuse the real user.
func TestLoginDelayNeverRefusesAnAttempt(t *testing.T) {
	l := newLoginLimiter()
	release := make(chan struct{})
	l.sleep = func(ctx context.Context, d time.Duration) { <-release }
	var wg sync.WaitGroup
	for i := 0; i < loginNameSleep; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); l.wait(context.Background(), "root", time.Second) }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		n := l.byName["root"]
		l.mu.Unlock()
		if n == loginNameSleep || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	if l.wait(context.Background(), "root", time.Hour) || time.Since(start) > time.Second {
		t.Fatal("past the per-name cap the attempt must continue at once, without the delay")
	}
	if !func() bool { // another name is not affected by root's sleepers
		go func() { time.Sleep(50 * time.Millisecond); close(release) }()
		return l.wait(context.Background(), "someone-else", time.Hour)
	}() {
		t.Fatal("another user name must still get its (own) delay")
	}
	wg.Wait()
}

// The real user gets in, with the right password, while the name is guessed from everywhere and all delay slots are taken.
func TestRealUserSignsInWhileTheNameIsGuessedAndSlotsAreFull(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	a.lg.delay = time.Hour // any delay that really applied would hang this test
	a.lg.sleep = func(ctx context.Context, d time.Duration) { t.Error("the delay must have been skipped") }
	a.lg.sleepers = loginMaxSleeper // every slot taken
	for i := 0; i < 30; i++ {
		a.lg.fail("u|root")
	}
	if code := loginFrom(t, a, "198.51.100.77", "root", pw1); code != 200 {
		t.Fatalf("the real user with the right password: %d", code)
	}
}

func TestLoginThrottleGroupsIPv6ByPrefix(t *testing.T) {
	if netKey("2001:db8:1:2:aaaa:bbbb:cccc:dddd") != netKey("2001:db8:1:2:1::7") || netKey("2001:db8:1:2::1") == netKey("2001:db8:1:3::1") {
		t.Fatalf("one /64 is one client: %s %s", netKey("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), netKey("2001:db8:1:3::1"))
	}
	if netKey("198.51.100.7") != "198.51.100.7" || netKey("::ffff:198.51.100.7") != "198.51.100.7" || netKey("not-an-ip") != "not-an-ip" {
		t.Fatal("IPv4 stays as it is")
	}
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	a.lg.sleep = func(context.Context, time.Duration) {}
	for i := 0; i < 8; i++ { // eight different addresses of one /64
		loginFrom(t, a, fmt.Sprintf("2001:db8:5:6::%x", i+1), "root", "wrong-password-1")
	}
	if code := loginFrom(t, a, "2001:db8:5:6:ffff::9", "root", pw1); code != 429 {
		t.Fatalf("rotating addresses inside one /64 must not dodge the limit: %d", code)
	}
	if code := loginFrom(t, a, "2001:db8:5:7::9", "root", pw1); code != 200 {
		t.Fatalf("another /64 is another client: %d", code)
	}
}

func TestLoginThrottleHotUsersAndBoundedFail(t *testing.T) {
	l := newLoginLimiter()
	for i := 0; i < 60; i++ {
		l.fail("u|root")
	}
	for i := 0; i < 5; i++ {
		l.fail("u|quiet")
	}
	h := l.hotUsers(50)
	if h["root"] != 60 || len(h) != 1 {
		t.Fatalf("hot users: %v", h)
	}
	// a flood of new keys cannot grow the table: at the cap only known keys are counted
	m := map[string][]time.Time{}
	now := time.Now()
	for i := 0; i < loginMaxKeys; i++ {
		m[fmt.Sprintf("k%d", i)] = []time.Time{now}
	}
	l.m = m
	l.fail("ip|brand-new")
	if _, ok := l.m["ip|brand-new"]; ok || len(l.m) != loginMaxKeys {
		t.Fatalf("a new key at the cap must not be added: %d", len(l.m))
	}
	l.fail("k5")
	if len(l.m["k5"]) != 2 {
		t.Fatal("a known key keeps counting at the cap")
	}
	if !l.reserve("mfa|new") {
		t.Fatal("the two-factor reserve must never refuse because the table is full")
	}
}

func TestHotUserNameBecomesAnAlertObservation(t *testing.T) {
	a := newTestApp(t)
	for i := 0; i < 55; i++ {
		a.lg.fail("u|root")
	}
	found := false
	for _, o := range a.alertObservations(time.Now()) {
		if o.kind == "login_spike" && o.component == "login_target:root" && o.level == "warn" {
			found = true
		}
	}
	if !found {
		t.Fatal("a name guessed from many addresses must show up as an alert observation")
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
	start := time.Now()
	l.prune()
	if len(l.m) > loginMaxKeys {
		t.Fatalf("table not bounded: %d", len(l.m))
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("pruning must be one sort, not a scan per key: %v", time.Since(start))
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
