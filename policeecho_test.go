package policeresponses

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
)

func TestConcurrentConfigAccess(t *testing.T) {
	// Issue 2 fix: verify no data races when SetConfig is called concurrently
	// with GetConfig and keeper goroutines that read config fields.
	var wg sync.WaitGroup

	wg.Add(3)

	// Goroutine 1: repeatedly update config
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			c := GetConfig()
			if c.LockoutResponseCode == 418 {
				c.LockoutResponseCode = 403
			} else {
				c.LockoutResponseCode = 418
			}
			SetConfig(c)
		}
	}()

	// Goroutine 2: repeatedly read config (simulates request path)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			c := GetConfig()
			_ = c.LockoutResponseCode
			_ = c.RedirectURL
			_ = c.NF.FRQ200
			if c.Emit == nil {
				t.Error("Emit should not be nil")
			} else {
				_ = c.Emit.Red
				_ = c.Emit.Yel
				_ = c.Emit.Rst
			}
		}
	}()

	// Goroutine 3: repeatedly read config (simulates keeper path)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			c := GetConfig()
			_ = c.StartBlack
			_ = c.AlwaysWhite
			_ = c.IPExtractor
			if c.LockoutResponseFnc == nil {
				t.Error("LockoutResponseFnc should not be nil")
			}
		}
	}()

	wg.Wait()
}

func TestConfigSnapshotIsImmutable(t *testing.T) {
	// Issue 2 fix: mutating a loaded snapshot must not affect future loads.
	c := GetConfig()
	if c.RedirectURL == "" {
		c.RedirectURL = "never-read"
		SetConfig(c)
	}

	// Mutate the snapshot
	c.RedirectURL = "mutated"

	// Future load must not see the mutation
	c2 := GetConfig()
	if c2.RedirectURL == "mutated" {
		t.Error("snapshot mutation leaked into subsequent Load")
	}
}

func TestIPExtractorDefault(t *testing.T) {
	// Issue 1 fix: verify IPExtractor defaults to nil (RealIP fallback)
	c := GetConfig()
	if c.IPExtractor != nil {
		t.Errorf("default IPExtractor should be nil, got %v", c.IPExtractor)
	}

	// Set a custom extractor and verify it persists
	SetConfig(Config{
		IPExtractor: func(_ *echo.Context) string { return "1.2.3.4" },
		Emit:        &Emitter{E: defaultemit}, // required by SetConfig (re-audit 3 fix)
	})

	c2 := GetConfig()
	if c2.IPExtractor == nil {
		t.Error("custom IPExtractor was lost after SetConfig")
	}

	// Restore a sensible default for subsequent tests
	SetConfig(Config{
		LockoutResponseFnc:  BlacklistAndRedirect,
		LockoutResponseCode: 418,
		RedirectURL:         "https://127.0.0.1",
		Emit:                &Emitter{E: defaultemit},
		NF:                  notiffrq{FRQ200: 1000, FRQ403: 100, FRQ404: 100, FRQ405: 5, FRQ418: 100, FRQ500: 1},
	})
}

// --- Re-audit 3: Emit validation ---

func TestSetConfigRejectsNilEmit(t *testing.T) {
	c := GetConfig()
	c.Emit = nil // intentionally bad

	defer func() {
		if r := recover(); r == nil {
			t.Error("expected panic when SetConfig is called with Emit = nil")
		}
	}()
	SetConfig(c)
}

func TestSafeEmitWithNilEmitterDoesNotPanic(t *testing.T) {
	// Even if Emit were nil (shouldn't happen due to SetConfig validation),
	// safeEmit must not panic. We test this directly by setting config internally.
	base := GetConfig()
	// Replace the stored config temporarily with a nil emitter
	cfg.store(Config{
		Emit: nil, // deliberately bypasses validation
		NF:   base.NF,
	})

	// safeEmit should silently do nothing instead of panicking
	safeEmit("test message")
	_, _, _ = safeColors()

	// Restore valid config
	base.Emit = &Emitter{E: defaultemit}
	cfg.store(base)
}

// --- Re-audit 4: RedirectURL rejects external hosts ---

func TestRedirectURLValidation(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"localhost https", "https://127.0.0.1", false},
		{"localhost name http", "http://localhost:9999/blocked", false},
		{"IPv6 localhost", "https://[::1]/", false},
		{"empty", "", false},
		{"external https", "https://example.com/", true}, // rejected (re-audit 4)
		{"external http", "http://evil.com/phish", true}, // rejected (non-localhost)
		{"malformed", "://nope", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := GetConfig()
			cfg.RedirectURL = tt.url
			fn := func(c Config) { SetConfig(c) }
			if tt.wantErr {
				defer func() {
					if r := recover(); r == nil {
						t.Errorf("expected panic for invalid RedirectURL %q", tt.url)
					}
				}()
			}
			fn(cfg)
		})
	}

	// Restore after tests
	SetConfig(Config{
		LockoutResponseFnc:  BlacklistAndRedirect,
		LockoutResponseCode: 418,
		RedirectURL:         "https://127.0.0.1",
		Emit:                &Emitter{E: defaultemit},
		NF:                  notiffrq{FRQ200: 1000, FRQ403: 100, FRQ404: 100, FRQ405: 5, FRQ418: 100, FRQ500: 1},
	})
}

// --- Issue 5: Emitter immutability ---

func TestEmitterWithColors(t *testing.T) {
	base := &Emitter{E: defaultemit}
	colored := base.WithColors()

	if colored == base {
		t.Fatal("WithColors must return a new instance, not the same pointer")
	}
	if colored.Red == "" {
		t.Error("WithColors should set Red color code")
	}
	if colored.Yel == "" {
		t.Error("WithColors should set Yel color code")
	}
	if colored.Rst != "\033[0m" {
		t.Errorf("WithColors Rst = %q, want \\033[0m", colored.Rst)
	}

	// Verify base is untouched
	if base.Red != "" || base.Yel != "" {
		t.Error("WithColors must not mutate the original Emitter")
	}
}

func TestEmitterWithoutColors(t *testing.T) {
	colored := &Emitter{E: defaultemit, Red: "\x1b[31m", Yel: "\x1b[33m", Rst: "\x1b[0m"}
	flat := colored.WithoutColors()

	if flat == colored {
		t.Fatal("WithoutColors must return a new instance, not the same pointer")
	}
	if flat.Red != "" || flat.Yel != "" || flat.Rst != "" {
		t.Error("WithoutColors should clear all color codes")
	}
	// Original should still have colors
	if colored.Red == "" {
		t.Error("WithoutColors must not mutate the original Emitter")
	}
}

func TestEmitterConcurrentAccess(t *testing.T) {
	// Issue 5 fix: verify no data race when one goroutine calls WithColors concurrently
	// while another reads from an old snapshot.
	base := &Emitter{E: defaultemit}
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			newEmit := base.WithColors()
			_ = newEmit.Red
			_ = newEmit.Yel
			_ = newEmit.Rst
			newEmit = newEmit.WithoutColors()
			_ = newEmit.E
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			// base is never mutated by WithColors/WithoutColors, so reads are safe
			_ = base.E
		}
	}()

	wg.Wait()
}

// --- Issue 7: Concurrent blistStore (replaces channel-based keeper) ---

func TestBlistStoreConcurrentReads(t *testing.T) {
	// With RWMutex, thousands of concurrent blacklist checks must not block each other.
	cfg := GetConfig()
	blist.refresh(cfg.StartBlack, cfg.AlwaysWhite)
	// Pre-populate a blacklisted IP (FAILSALLOWED strikes) and a whitelisted IP
	blist.mu.Lock()
	now := time.Now()
	blist.entries["10.0.0.99"] = &blistEntry{strikes: int(FAILSALLOWED), ts: now}
	blist.whitelist["10.0.0.88"] = struct{}{}
	blist.mu.Unlock()

	var wg sync.WaitGroup
	n := 500
	wg.Add(n)

	start := time.Now()
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			// blocked IP
			if !blist.isBlacklisted("10.0.0.99") {
				t.Error("expected 10.0.0.99 to be blacklisted")
			}
			// whitelisted IP (always allowed)
			if blist.isBlacklisted("10.0.0.88") {
				t.Error("expected 10.0.0.88 to NOT be blacklisted (whitelisted)")
			}
			// random unlisted IPs — all should read concurrently
			for j := 0; j < 10; j++ {
				_ = blist.isBlacklisted(fmt.Sprintf("192.168.%d.%d", i%256, j))
			}
		}()
	}
	wg.Wait()

	dur := time.Since(start)
	if dur > 500*time.Millisecond {
		t.Logf("WARNING: %d concurrent reads took %v (expected << 100ms)", n, dur)
	}
}

func TestBlistStoreStrikeCounting(t *testing.T) {
	blist.refresh(nil, nil)

	// Verify refresh worked
	blist.mu.RLock()
	if len(blist.entries) != 0 || len(blist.whitelist) != 0 {
		t.Logf("WARNING: entries has %d items, whitelist has %d after refresh", len(blist.entries), len(blist.whitelist))
	}
	blist.mu.RUnlock()

	ip := "203.0.113.5"
	// Record FAILSALLOWED-1 strikes — none should blacklist the IP
	for i := 1; i < int(FAILSALLOWED); i++ {
		if blist.recordStrike(ip) {
			t.Errorf("strike %d should not have blacklisted yet", i)
		}
		if blist.isBlacklisted(ip) {
			t.Errorf("IP should NOT be blacklisted before FAILSALLOWED strikes (detected at strike %d)", i)
		}
	}

	// The final strike triggers the blacklist
	blist.recordStrike(ip)
	if !blist.isBlacklisted(ip) {
		t.Error("IP should be blacklisted after FAILSALLOWED strikes")
	}
}

func TestBlistStoreWhitelistPreventsStrikes(t *testing.T) {
	c := GetConfig()
	blist.refresh(c.StartBlack, append(c.AlwaysWhite, "198.51.100.1"))

	ip := "198.51.100.1"
	for i := 0; i < int(FAILSALLOWED)+1; i++ {
		blist.recordStrike(ip)
	}
	if blist.isBlacklisted(ip) {
		t.Error("whitelisted IP should never be blacklisted regardless of strikes")
	}
}

func TestBlistStoreConcurrentWrites(t *testing.T) {
	blist.refresh(nil, nil)

	var wg sync.WaitGroup
	n := 200
	wg.Add(n)

	for i := 0; i < n; i++ {
		go func(id int) {
			defer wg.Done()
			ip := fmt.Sprintf("172.16.%d.%d", id/256, id%256)
			for j := 0; j < int(FAILSALLOWED)+2; j++ {
				blist.recordStrike(ip)
			}
			// each IP should be blacklisted now
			if !blist.isBlacklisted(ip) {
				t.Errorf("IP %s should be blacklisted", ip)
			}
		}(i)
	}
	wg.Wait()

	// Verify all are blacklisted
	blist.mu.RLock()
	defer blist.mu.RUnlock()
	blacklisted := 0
	for _, e := range blist.entries {
		if e.strikes >= int(FAILSALLOWED) {
			blacklisted++
		}
	}
	if blacklisted != n {
		t.Errorf("expected %d blacklisted IPs, got %d", n, blacklisted)
	}
}

// --- Re-audit 1: TTL/sweep — memory leak fix ---

func TestSweepEvictsExpiredStrikes(t *testing.T) {
	blist.refresh(nil, nil)

	ip := "192.0.2.1"
	// Record 3 strikes (below FAILSALLOWED threshold)
	for i := 0; i < 3; i++ {
		blist.recordStrike(ip)
	}

	// Verify the entry exists and is NOT blacklisted
	if blist.isBlacklisted(ip) {
		t.Fatal("IP should not be blacklisted with only 3 strikes")
	}
	if blist.size() != 1 {
		t.Fatalf("expected 1 entry, got %d", blist.size())
	}

	// Backdate the entry so it looks expired
	blist.mu.Lock()
	e := blist.entries[ip]
	e.ts = time.Now().Add(-blistStrikeTTL - time.Minute)
	blist.mu.Unlock()

	// Sweep should evict the expired strike
	evicted := blist.sweep(time.Now())
	if evicted != 1 {
		t.Errorf("expected 1 evicted entry, got %d", evicted)
	}
	if blist.size() != 0 {
		t.Errorf("expected store to be empty after sweep, got size %d", blist.size())
	}
}

func TestSweepKeepsBlacklistedEntriesLonger(t *testing.T) {
	blist.refresh(nil, nil)

	ip := "192.0.2.2"
	// Record enough strikes to blacklist the IP
	for i := 0; i < int(FAILSALLOWED); i++ {
		blist.recordStrike(ip)
	}
	if !blist.isBlacklisted(ip) {
		t.Fatal("IP should be blacklisted")
	}

	// Backdate to just beyond strike TTL but within blacklist TTL
	blist.mu.Lock()
	e := blist.entries[ip]
	age := blistStrikeTTL + time.Minute
	e.ts = time.Now().Add(-age)
	blist.mu.Unlock()

	// Sweep should NOT evict a blacklisted entry (blacklist TTL is longer)
	evicted := blist.sweep(time.Now())
	if evicted != 0 {
		t.Errorf("expected 0 evicted entries, got %d", evicted)
	}
	if !blist.isBlacklisted(ip) {
		t.Error("IP should still be blacklisted")
	}
}

func TestSweepDoesNotRemoveWhitelistedEntries(t *testing.T) {
	blist.refresh(nil, []string{"192.0.2.3"})

	ip := "192.0.2.3"
	// Manually inject an entry that would normally be evicted (strikes + expired timestamp).
	// recordStrike would skip a whitelisted IP, so we bypass it directly.
	blist.mu.Lock()
	e := &blistEntry{
		strikes: int(FAILSALLOWED),
		ts:      time.Now().Add(-blistBlacklistTTL - time.Hour), // expired past all TTLs
	}
	blist.entries[ip] = e
	blist.mu.Unlock()

	// Sweep should never remove a whitelisted IP, even if its timestamp is ancient
	evicted := blist.sweep(time.Now())
	if evicted != 0 {
		t.Errorf("expected 0 evicted entries (whitelisted), got %d", evicted)
	}
	blist.mu.RLock()
	stillThere := blist.entries[ip] != nil
	blist.mu.RUnlock()
	if !stillThere {
		t.Error("whitelisted IP should still be in the store after sweep")
	}
}

func TestSweepLoopStopsOnCancel(t *testing.T) {
	blist.refresh(nil, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		blist.sweepLoop(ctx)
		close(done)
	}()

	cancel()
	select {
	case <-done:
		// success: sweep goroutine exited after cancel
	case <-time.After(500 * time.Millisecond):
		t.Fatal("sweepLoop did not stop within 500ms after cancel")
	}
}

func TestIPBlacklistKeeperReturnsCancel(t *testing.T) {
	cancel := IPBlacklistKeeper()
	if cancel == nil {
		t.Fatal("IPBlacklistKeeper should return a non-nil cancel function")
	}
	cancel() // clean up the sweep goroutine
}

// --- Issue 2 fix: handler errors propagated through middleware ---

func TestMiddlewareReturnsHandlerError(t *testing.T) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	testErr := fmt.Errorf("handler failed")
	nextFn := func(nextCtx *echo.Context) error {
		return testErr
	}

	handler := PoliceRequestAndResponseV5(nextFn)
	err := handler(c)

	if err != testErr {
		t.Errorf("expected middleware to return handler error %v, got %v", testErr, err)
	}
}

func TestMiddlewareReturnsNilForSuccess(t *testing.T) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	nextFn := func(nextCtx *echo.Context) error {
		return nil // success
	}

	handler := PoliceRequestAndResponseV5(nextFn)
	err := handler(c)

	if err != nil {
		t.Errorf("expected nil for successful handler, got %v", err)
	}
}

// --- Issue 9: No time.Sleep in request path ---

func TestBlacklistAndSendErrorNoSleep(t *testing.T) {
	// Build a minimal Echo context
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	start := time.Now()
	err := BlacklistAndSendError(c)
	dur := time.Since(start)

	if err == nil {
		t.Fatal("expected an error from BlacklistAndSendError")
	}
	if dur > 500*time.Millisecond {
		t.Errorf("BlacklistAndSendError took %v — should not block the goroutine (issue 9)", dur)
	}
}

// --- Issue 6: Non-blocking stats channel fallback ---

func TestStatsSendNoDeadlock(t *testing.T) {
	// sendStats now uses atomic counters (re-audit 5) — it never blocks, ever.
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			sendStats(writestats{code: 200, ip: "1.2.3.4", uri: "/test"})
		}
		close(done)
	}()

	select {
	case <-done:
		// success: non-blocking
	case <-time.After(200 * time.Millisecond):
		t.Fatal("sendStats blocked for >200ms — should be instant (atomic counters)")
	}
}

func TestSafeLogDoesNotBlock(t *testing.T) {
	// safeLog writes to a buffered channel and must not block the request handler.
	done := make(chan struct{})
	go func() {
		for i := 0; i < logBufSize+100; i++ { // exceed buffer size
			safeLog(fmt.Sprintf("log line %d", i))
		}
		close(done)
	}()

	select {
	case <-done:
		// success: non-blocking even when buffer is full
	case <-time.After(200 * time.Millisecond):
		t.Fatal("safeLog blocked for >200ms — should drop excess (re-audit 6)")
	}
}

func TestNormalizeIPCanonicalizesIPv6(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"::1", "::1"},                   // canonical IPv6 loopback
		{"0:0:0:0:0:0:0:1", "::1"},       // verbose form → compact
		{"[::1]", "::1"},                 // bracketed → unbracketed
		{"192.0.2.1", "192.0.2.1"},       // IPv4 unchanged
		{"fe80::1%eth0", "fe80::1%eth0"}, // link-local with zone (unparseable → kept as-is)
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := normalizeIP(tt.input)
			if got != tt.want {
				t.Errorf("normalizeIP(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestNormalizeIPSplitsIPv4Mapped(t *testing.T) {
	// IPv4-mapped IPv6 should normalize to plain IPv4
	got := normalizeIP("::ffff:192.0.2.1")
	if got != "192.0.2.1" {
		t.Errorf("normalizeIP(\"::ffff:192.0.2.1\") = %q, want \"192.0.2.1\"", got)
	}
}

func TestRecordStatIncrementsCounters(t *testing.T) {
	// Reset counters for a clean test
	atomic.StoreInt64(&statsCount.FourOhFour, 0)

	recordStat(http.StatusNotFound, "1.2.3.4", "/bad")
	if got := atomic.LoadInt64(&statsCount.FourOhFour); got != 1 {
		t.Errorf("expected 1 404 count, got %d", got)
	}

	// Multiple calls should accumulate atomically (re-audit 5: no serialization)
	var wg sync.WaitGroup
	n := 100
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			recordStat(http.StatusNotFound, "1.2.3.4", "/bad")
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt64(&statsCount.FourOhFour); got != int64(n+1) {
		t.Errorf("expected %d 404 counts, got %d", n+1, got)
	}
}

func TestResponseStatsKeeperReturnsCancel(t *testing.T) {
	cancel := ResponseStatsKeeper()
	if cancel == nil {
		t.Fatal("ResponseStatsKeeper should return a non-nil cancel function")
	}
	cancel() // clean up the log dispatcher and notification ticker
}
