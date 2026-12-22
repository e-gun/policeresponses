# policeresponses

track http response code counts + block repeat 404 offenders; this is custom middleware for an `*echo.Echo` but not much effort would be required to make it work for a `mux := http.NewServeMux()` environment

cf `fail2ban`

```
QUICKSTART

e := echo.New()
e.Use(policeresponses.PoliceRequestAndResponseV5)

// Set config BEFORE initialising the package.
// GetConfig returns a snapshot; mutate it and pass to SetConfig.
cfg := policeresponses.GetConfig()
cfg.Emit = cfg.Emit.WithColors()            // immutable color toggle
cfg.StartBlack = []string{ "1.1.1.1", "8.8.8.8" }
cfg.AlwaysWhite = []string{ "127.0.0.1", "10.10.10.10" }

// Optional: use a custom IP extractor to avoid trusting proxy headers
// when not behind a reverse proxy (see IPExtractor docs for an example).

policeresponses.SetConfig(cfg)

// IPBlacklistKeeper initialises the blacklist store and starts a background
// sweep goroutine that periodically removes expired entries. The returned
// cancel function should be called at shutdown to stop the sweep loop.
cancelBlist := policeresponses.IPBlacklistKeeper()
defer cancelBlist()

// ResponseStatsKeeper starts an async log dispatcher that drains buffered
// log messages through the configured Emitter. Per-request stat notifications
// are emitted inline (event-driven) — no periodic summaries. The returned
// cancel stops the log dispatcher.
cancelStats := policeresponses.ResponseStatsKeeper()
defer cancelStats()

...
e.Logger.Fatal(e.Start(fmt.Sprintf("%s:%d", HostIP, HostPort)))

```

```
CONFIGURATION (via GetConfig / SetConfig)

All settings are managed through a single Config struct.
GetConfig() returns a thread-safe snapshot; mutate it in place and call
SetConfig(cfg) to atomically install the new values. Always call
SetConfig before launching the keeper goroutines.

IMPORTANT: cfg.Emit must never be nil — SetConfig panics if so. The nil-safety
helpers (safeEmit, safeColors) guard against accidental nil after startup, but
the initial config requires a valid Emitter.

[a] cfg.Emit  [required — cannot be nil]

emit to a file? to screen? in color?
    cfg.Emit = cfg.Emit.WithColors()      // enable ANSI colors (immutable)
    cfg.Emit = cfg.Emit.WithoutColors()   // disable ANSI colors (immutable)
    cfg.Emit.E = myLogger                 // redirect output to any logger

[b] cfg.NF

how often do you want per-event notification summaries?
Notifications are emitted inline on each qualifying counter increment:
    cfg.NF.FRQ404 = 50   // emit a StatusNotFound count after every 50th 404
    cfg.NF.FRQ200 = 0    // set to 0 to disable notifications for that code

NOTE: Per-request strike logging for 404/405/500 is handled asynchronously
via a buffered log channel — it never blocks the request handler. The NF
frequency fields gate only the summary-line notifications, not per-strike logs.

[c] cfg.StartBlack

[]string of bad IPs (read at IPBlacklistKeeper startup)

[d] cfg.AlwaysWhite

[]string of good IPs (read at IPBlacklistKeeper startup)

[e] cfg.LockoutResponseFnc, cfg.LockoutResponseCode, cfg.RedirectURL

lockout behaviour:
    cfg.LockoutResponseFnc  = policeresponses.BlacklistAndRedirect // or BlacklistAndSendError
    cfg.LockoutResponseCode = 418                                  // or http.StatusForbidden (403)
    cfg.RedirectURL         = "https://127.0.0.1"

NOTE: RedirectURL must target localhost only (127.0.0.1, ::1, localhost).
External hosts are rejected to prevent accidental open-redirect setups.
An empty string disables the redirect (BlacklistAndSendError ignores it).

[f] cfg.IPExtractor

how the client IP is resolved:
    cfg.IPExtractor = nil // default: c.RealIP() (trusts proxy headers when behind a reverse proxy)

    To ignore all proxy headers and always use the TCP remote address,
    import "net" in your own code and do:
    cfg.IPExtractor = func(c *echo.Context) string {
        host, _, _ := net.SplitHostPort(c.Request().RemoteAddr)
        return host
    }

```