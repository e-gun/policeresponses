package policeresponses

import (
	"sync"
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

// --- Issue 4: RedirectURL validation ---

func TestRedirectURLValidation(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"localhost", "https://127.0.0.1", false},
		{"localhost name", "http://localhost:9999/blocked", false},
		{"IPv6 localhost", "https://[::1]/", false},
		{"empty", "", false},
		{"external https", "https://example.com/", false},
		{"external http", "http://evil.com/phish", true}, // non-localhost must be https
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

// --- Issue 6: Non-blocking channel fallback ---

func TestBlistReadFallback(t *testing.T) {
	// When IPBlacklistKeeper is NOT running, sendBlistRead must return true (allow)
	// instead of blocking forever. We give it a short time to prove non-deadlock.
	done := make(chan struct{})
	go func() {
		result := sendBlistRead("10.0.0.1")
		if !result {
			t.Error("sendBlistRead should return true (allow) when keeper is not running")
		}
		close(done)
	}()

	select {
	case <-done:
		// success: returned immediately without blocking
	case <-time.After(200 * time.Millisecond):
		t.Fatal("sendBlistRead blocked for >200ms — keeper fallback not working")
	}
}

func TestStatsSendNoDeadlock(t *testing.T) {
	// When ResponseStatsKeeper is NOT running, sendStats must return immediately.
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			sendStats(writestats{code: 200, ip: "1.2.3.4", uri: "/test"})
		}
		close(done)
	}()

	select {
	case <-done:
		// success: no deadlock
	case <-time.After(200 * time.Millisecond):
		t.Fatal("sendStats blocked for >200ms — non-blocking fallback not working")
	}
}
