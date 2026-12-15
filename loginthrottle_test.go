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

// Delayed logins only sleep, and there is a cap on how many sleep at once.
func TestLoginDelayHasCaps(t *testing.T) {
	l := newLoginLimiter()
	release := make(chan struct{})
	l.sleep = func(ctx context.Context, d time.Duration) { <-release }
	var wg sync.WaitGroup
	for i := 0; i < loginNameSleep; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l.wait(context.Background(), "root", fmt.Sprintf("10.0.0.%d", i), time.Second)
		}(i)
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
	if slept, capped, refused := l.wait(context.Background(), "root", "10.9.9.9", time.Hour); slept || !capped || refused || time.Since(start) > time.Second {
		t.Fatal("past the per-name cap the attempt must not sleep and must not be refused: it is reported as capped at once")
	}
	if !func() bool { // another name is not affected by root's sleepers
		go func() { time.Sleep(50 * time.Millisecond); close(release) }()
		slept, capped, refused := l.wait(context.Background(), "someone-else", "10.9.9.9", time.Hour)
		return slept && !capped && !refused
	}() {
		t.Fatal("another user name must still get its (own) delay")
	}
	wg.Wait()
}

// While the name is guessed from everywhere and every delay slot is taken, the real user (a clean address) still gets in with the
// right password, and an address that has already failed is turned away (429).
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
	// even an address that failed once (a typo) is not refused because the slots are full
	a.lg.fail("ip|198.51.100.99")
	a.lg.fail("up|root|198.51.100.99")
	if code := loginFrom(t, a, "198.51.100.99", "root", pw1); code != 200 {
		t.Fatalf("a real user who mistyped once while the slots are full: %d", code)
	}
}

// A flood from ONE address is refused (it holds all its delay slots), other addresses are not affected.
func TestLoginDelayFloodFromOneAddressIsReported(t *testing.T) {
	l := newLoginLimiter()
	release := make(chan struct{})
	l.sleep = func(ctx context.Context, d time.Duration) { <-release }
	var wg sync.WaitGroup
	for i := 0; i < loginIPSleep; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); l.wait(context.Background(), "root", "203.0.113.5", time.Second) }()
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		n := l.byIP["203.0.113.5"]
		l.mu.Unlock()
		if n == loginIPSleep || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, _, refused := l.wait(context.Background(), "root", "203.0.113.5", time.Second); !refused {
		t.Fatal("a third delayed attempt from the same address must be refused")
	}
	go func() { time.Sleep(30 * time.Millisecond); close(release) }()
	if slept, capped, refused := l.wait(context.Background(), "root", "203.0.113.77", time.Second); !slept || capped || refused {
		t.Fatalf("another address is not affected: slept=%v capped=%v refused=%v", slept, capped, refused)
	}
	wg.Wait()
	if _, _, refused := l.wait(context.Background(), "root", "203.0.113.5", time.Microsecond); refused {
		t.Fatal("after its attempts finished the address may try again")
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
	// a flood of new keys cannot grow the table, and the newest failures are always recorded (the oldest tenth goes first)
	m := map[string][]time.Time{}
	old := time.Now().Add(-10 * time.Minute)
	for i := 0; i < loginMaxKeys; i++ {
		m[fmt.Sprintf("k%d", i)] = []time.Time{old.Add(time.Duration(i) * time.Microsecond)}
	}
	l.m = m
	l.fail("ip|brand-new")
	if len(l.m["ip|brand-new"]) != 1 || len(l.m) > loginMaxKeys {
		t.Fatalf("a new failure must be recorded at the cap and the table stay bounded: %d keys", len(l.m))
	}
	if _, ok := l.m["k0"]; ok {
		t.Fatal("the oldest keys are the ones dropped")
	}
	if _, ok := l.m[fmt.Sprintf("k%d", loginMaxKeys-1)]; !ok {
		t.Fatal("recent keys stay")
	}
	// the two-factor limit has a table of its own: a full or flooded main table can neither refuse nor free it
	l2 := newLoginLimiter()
	for i := 0; i < loginMaxKeys; i++ {
		l2.m[fmt.Sprintf("junk%d", i)] = []time.Time{time.Now()}
	}
	for i := 0; i < loginPairMax; i++ {
		if !l2.reserve("mfa|boss") {
			t.Fatalf("reserve %d", i)
		}
	}
	if l2.reserve("mfa|boss") {
		t.Fatal("a full main table must not make the two-factor limit fail open")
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

// Several people behind one address who sign in at the same moment are not a flood: only an address that has also failed repeatedly is refused.
func TestSharedAddressWithoutFailuresIsNotRefusedAsAFlood(t *testing.T) {
	a := newTestApp(t)
	a.addUser(t, "root", "superadmin", pw1)
	for i := 0; i < 30; i++ {
		a.lg.fail("u|root") // the name is being guessed from elsewhere: attempts for it are delayed
	}
	a.lg.byIP[netKey("198.51.100.20")] = loginIPSleep // two delayed attempts from this office address are already in flight
	if code := loginFrom(t, a, "198.51.100.20", "root", pw1); code != 200 {
		t.Fatalf("a colleague behind the same address with the right password: %d", code)
	}
	a.lg.byIP[netKey("198.51.100.20")] = loginIPSleep
	for i := 0; i < 3; i++ {
		a.lg.fail("ip|" + netKey("198.51.100.20")) // the same address has failed repeatedly: now it looks like a flood
	}
	if code := loginFrom(t, a, "198.51.100.20", "root", pw1); code != 429 {
		t.Fatalf("an address with several delayed attempts in flight AND repeated failures is refused: %d", code)
	}
}
