package policeresponses

import (
	"sync"
	"testing"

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
}
