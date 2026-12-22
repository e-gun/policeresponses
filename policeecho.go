package policeresponses

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/labstack/echo/v5"
)

const (
	// FAILSALLOWED sets the number of bad requests you will accept before assigning someone to the blacklist
	FAILSALLOWED = 5

	// blistSweepInterval controls how often the sweep goroutine purges expired entries.
	blistSweepInterval = 5 * time.Minute

	// blistStrikeTTL is how long a strike-count entry survives without activity.
	// Stricter than the blacklist TTL so that IPs can "cool down" and be re-evaluated.
	blistStrikeTTL = 24 * time.Hour

	// blistBlacklistTTL is how long a blacklisted entry survives before being removed.
	// Longer than strikeTTL to give the ban enough time to take effect.
	blistBlacklistTTL = 72 * time.Hour
)

// safeEmit is a nil-guard for cfg.load().Emit. All code paths that need to log should
// use safeEmit() instead of loading config inline — if the user configured Emit = nil,
// these calls become no-ops rather than panics (re-audit 3 fix).
func safeEmit(msg string) {
	c := cfg.load()
	if c.Emit == nil {
		return // safety net: nil emitter → no-op, no panic
	}
	c.Emit.E(msg)
}

// safeColors returns the ANSI colour codes from config, with nil-emitter guards.
func safeColors() (red, yel, rst string) {
	c := cfg.load()
	if c.Emit == nil {
		return "", "", "" // no colors when emitter is nil
	}
	return c.Emit.Red, c.Emit.Yel, c.Emit.Rst
}

// validateRedirectURL rejects URLs that are malformed or point to arbitrary external
// hosts. Only localhost addresses (127.0.0.1, ::1, localhost) are accepted. External
// hosts are rejected even over https, because the intent is to bounce bad actors back
// to their own box — never send them to a third party (re-audit 4 fix).
func validateRedirectURL(raw string) error {
	if raw == "" {
		return nil // empty means "no redirect"; BlacklistAndSendError ignores it anyway
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid RedirectURL %q: %w", raw, err)
	}
	host := u.Hostname()
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return nil // safe localhost targets
	case "":
		return fmt.Errorf("invalid RedirectURL %q: no host specified", raw)
	default:
		return fmt.Errorf("invalid RedirectURL %q: only localhost (127.0.0.1, ::1, localhost) is allowed; external hosts are rejected", raw)
	}
}

// normalizeIP parses an IP string and returns its canonical form. IPv4-mapped IPv6
// addresses (::ffff:192.0.2.1 → 192.0.2.1) and bracketed IPv6 ([::1] → ::1) are
// normalized so that all equivalent representations map to the same key (re-audit 7).
func normalizeIP(raw string) string {
	// Strip brackets for bracketed IPv6
	stripped := strings.Trim(raw, "[]")
	ip := net.ParseIP(stripped)
	if ip == nil {
		return raw // unparseable — keep as-is
	}
	// Normalize to canonical string form
	canon := ip.String()
	// Unwrap IPv4-mapped IPv6 (e.g. ::ffff:192.0.2.1 → 192.0.2.1)
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4.String()
	}
	return canon
}

// blistEntry holds per-IP metadata tracked by the blacklist store.
type blistEntry struct {
	strikes int       // accumulated strikes
	ts      time.Time // last activity (strike, ban, or hit-check)
}

// blistStore holds the blacklist, whitelist and strike counters behind an RWMutex.
// Reads (isBlacklisted) take a shared lock — they run in parallel with each other.
// Writes (recordStrike, sweep) take an exclusive lock — only needed for mutations.
// Entries expire after a configurable TTL so the maps do not grow without bound (re-audit 1).
type blistStore struct {
	mu        sync.RWMutex
	entries   map[string]*blistEntry // all IPs that have been struck or blacklisted
	whitelist map[string]struct{}    // whitelisted IPs are never tracked in entries
}

func newBlistStore(whitelist, blacklist []string) *blistStore {
	bs := &blistStore{
		entries:   make(map[string]*blistEntry),
		whitelist: make(map[string]struct{}),
	}
	for _, w := range whitelist {
		bs.whitelist[w] = struct{}{}
	}
	now := time.Now()
	for _, b := range blacklist {
		bs.entries[b] = &blistEntry{ts: now} // pre-seeded blacklisted IPs
	}
	return bs
}

// isBlacklisted checks whether ip is on the blacklist. Whitelisted IPs are always
// allowed. Takes a shared (read) lock so concurrent requests can proceed in parallel.
func (b *blistStore) isBlacklisted(ip string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	// whitelist wins over everything
	if _, ok := b.whitelist[ip]; ok {
		return false
	}
	e, ok := b.entries[ip]
	if !ok || e.strikes < int(FAILSALLOWED) {
		return false
	}
	return true // purely a read; timestamp refresh is unnecessary
}

// recordStrike increments the strike count for ip. Once FAILSALLOWED is reached,
// ip is moved to the blacklist and a log message is emitted. Takes an exclusive lock.
// Returns true if the IP was newly blacklisted this call; false otherwise.
func (b *blistStore) recordStrike(ip string) bool {
	b.mu.Lock()
	// skip if whitelisted
	if _, ok := b.whitelist[ip]; ok {
		b.mu.Unlock()
		return false
	}

	e, ok := b.entries[ip]
	now := time.Now()
	if !ok {
		e = &blistEntry{ts: now}
		b.entries[ip] = e
	} else {
		e.ts = now // refresh
	}
	e.strikes++

	newlyBlacklisted := false
	if e.strikes >= int(FAILSALLOWED) {
		count := countBlacklisted(b.entries, b.whitelist)
		b.mu.Unlock()
		newlyBlacklisted = true
		// emit outside the lock (the log callback may be slow)
		ts := now.Format(time.DateTime)
		red, _, rst := safeColors()
		hl := fmt.Sprintf(red+"%s"+rst, ip)
		safeEmit(fmt.Sprintf("(%s) %s blacklisted: too many errors; blacklist count now %d", ts, hl, count))
	} else {
		b.mu.Unlock()
	}
	return newlyBlacklisted
}

// sweep removes expired entries from the store. Both strike-count entries (that have
// not yet reached FAILSALLOWED) and blacklisted entries expire after their respective
// TTLs. Whitelisted IPs are never removed. The caller must NOT hold b.mu; sweep acquires
// a write lock internally. Returns the number of entries evicted.
func (b *blistStore) sweep(now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()

	strikeCutoff := now.Add(-blistStrikeTTL)
	banCutoff := now.Add(-blistBlacklistTTL)
	evicted := 0

	for ip, e := range b.entries {
		// skip whitelisted IPs — they stay forever
		if _, w := b.whitelist[ip]; w {
			continue
		}
		expireAt := strikeCutoff
		if e.strikes >= int(FAILSALLOWED) {
			expireAt = banCutoff // blacklisted entries live longer
		}
		if e.ts.Before(expireAt) {
			delete(b.entries, ip)
			evicted++
		}
	}
	return evicted
}

// countBlacklisted returns the number of entries with FAILSALLOWED+ strikes.
// The caller must hold b.mu (read lock is sufficient).
func countBlacklisted(entries map[string]*blistEntry, whitelist map[string]struct{}) int {
	n := 0
	for ip, e := range entries {
		if _, w := whitelist[ip]; w {
			continue
		}
		if e.strikes >= int(FAILSALLOWED) {
			n++
		}
	}
	return n
}

// size returns the total number of tracked entries (for diagnostics).
func (b *blistStore) size() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.entries)
}

// blist is the package-level blacklist store. Initialised on first access; refreshed
// by IPBlacklistKeeper from config. The sweep goroutine (re-audit 1 fix) prevents
// unbounded memory growth by purging stale entries.
var blist = newBlistStore(nil, nil)

// refresh replaces the blacklist contents from config at startup. Called by
// IPBlacklistKeeper (re-audit 3 fix). Existing strike counts and blacklisted
// entries are cleared; whitelisted IPs are replaced entirely.
func (b *blistStore) refresh(startBlack, alwaysWhite []string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	b.entries = make(map[string]*blistEntry, len(startBlack))
	for _, bl := range startBlack {
		b.entries[bl] = &blistEntry{ts: now} // pre-seeded blacklisted IPs
	}
	b.whitelist = make(map[string]struct{}, len(alwaysWhite))
	for _, w := range alwaysWhite {
		b.whitelist[w] = struct{}{}
	}
}

// sweepLoop runs a periodic cleanup goroutine that removes expired entries.
// It logs each sweep via the configured Emitter and stops when the provided context is cancelled.
func (b *blistStore) sweepLoop(ctx context.Context) {
	const sweepLog = "blist sweep: evicted %d stale entries; store now has %d entries"

	ticker := time.NewTicker(blistSweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			evicted := b.sweep(time.Now())
			if evicted > 0 {
				safeEmit(fmt.Sprintf(sweepLog, evicted, b.size()))
			}
		}
	}
}

// extractIP resolves the client IP from the request. Uses a custom IPExtractor if set,
// otherwise falls back to c.RealIP(). The returned address is normalised (re-audit 7)
// so that equivalent IPv4/IPv6 representations map to the same key in all stores.
func extractIP(c *echo.Context) string {
	fn := cfg.load().IPExtractor
	var ip string
	if fn != nil {
		ip = fn(c)
	} else {
		ip = c.RealIP()
	}
	return normalizeIP(ip)
}

// safeLog sends a log message to the buffered async logger so it doesn't block the
// request handler (re-audit 6). If the channel is full the message is silently dropped.
func safeLog(msg string) {
	select {
	case logCh <- msg:
	default:
	}
}

// PoliceRequestAndResponseV5 - echo v5; track Response code counts + block repeat 404 offenders; this is custom middleware for an *echo.Echo
func PoliceRequestAndResponseV5(nextechohandler echo.HandlerFunc) echo.HandlerFunc {
	const (
		BLACK1 = "%s: invalid request prefix in URI '%s'\n"
		// WARNING = "PoliceRequestAndResponse failed to 'echo.UnwrapResponse' for '%s'"
	)

	return func(c *echo.Context) error {
		ip := extractIP(c)

		// presumed guilty; need to prove innocence
		registerresult := writestats{
			code: cfg.load().LockoutResponseCode,
			ip:   ip,
			uri:  c.Request().RequestURI,
		}

		// already known to be bad? Concurrent-safe RLock read — no channel, no allocation.
		if blist.isBlacklisted(ip) {
			// you are on the list; register a lockout; return without serving any real contents
			sendStats(registerresult)
			return cfg.load().LockoutResponseFnc(c)
		}

		// is something like 'http://journalseek.net/' in the request?
		rq := c.Request().RequestURI
		if strings.HasPrefix(rq, "http:") || strings.HasPrefix(rq, "https:") {
			blist.recordStrike(ip)
			safeLog(fmt.Sprintf(BLACK1, ip, rq)) // re-audit 6: async log, no block

			// invalid URI → block immediately
			sendStats(registerresult)
			return cfg.load().LockoutResponseFnc(c)
		}

		// so, not on the list, but what is the response code that we need to log...

		// execute the next function now so that the context holds the right response code
		// otherwise you will always get `200`
		err := nextechohandler(c)

		rw, status := echo.ResolveResponseStatus(c.Response(), err) // new function as of echo 5.0.3
		if rw.Status != status {
			// this check is just so we "use" the rw variable which we do not in fact need
			// note that the two can differ: a 200 and a 404 on a request for "/zz", for example
		}

		registerresult.code = status
		sendStats(registerresult)

		return err
	}
}

// IPBlacklistKeeper initialises the blacklist store from config and starts a background
// sweep goroutine that periodically removes expired entries (re-audit 1 fix).
// The sweep loop stops when the returned cancel function is called.
// For backwards compatibility this still accepts being called with `go`, but callers
// should capture and honour the returned cancel:
//
//	cancel := policeresponses.IPBlacklistKeeper()
//	// ... at shutdown:
//	cancel()
func IPBlacklistKeeper() context.CancelFunc {
	c := cfg.load()
	blist.refresh(c.StartBlack, c.AlwaysWhite)

	ctx, cancel := context.WithCancel(context.Background())
	go blist.sweepLoop(ctx)
	return cancel
}

// lastBlocked stores the most recent blocked request info (thread-safe).
var lastBlocked atomic.Value // writestats

// statsCounters are atomic counters for each tracked HTTP status code.
type statsCounters struct {
	TwoHundred   int64 `json:"200"`
	FourOhThree  int64 `json:"403"`
	FourOhFour   int64 `json:"404"`
	FourOhFive   int64 `json:"405"`
	FourOneEight int64 `json:"418"`
	FiveHundred  int64 `json:"500"`
}

// statsCount is the atomic counter store for response codes. It replaces the
// sequential ResponseStatsKeeper loop, so increments happen in parallel (re-audit 5).
var statsCount statsCounters

// recordStat atomically increments the appropriate counter for code and records the
// last blocked request if applicable. This runs inline with each request — no goroutine
// serialization bottleneck (re-audit 5 fix).
func recordStat(code int, ip, uri string) {
	switch code {
	case http.StatusOK:
		atomic.AddInt64(&statsCount.TwoHundred, 1)
	case http.StatusForbidden:
		atomic.AddInt64(&statsCount.FourOhThree, 1)
		lastBlocked.Store(writestats{code: code, ip: ip, uri: uri})
	case http.StatusNotFound:
		atomic.AddInt64(&statsCount.FourOhFour, 1)
		safeLog(fmt.Sprintf("[%s] StatusNotFound for URI '%s'", ip, uri))
		blist.recordStrike(ip)
	case http.StatusMethodNotAllowed:
		atomic.AddInt64(&statsCount.FourOhFive, 1)
		safeLog(fmt.Sprintf("[%s] MethodNotAllowed for URI '%s'", ip, uri))
		blist.recordStrike(ip)
	case http.StatusTeapot:
		atomic.AddInt64(&statsCount.FourOneEight, 1)
		lastBlocked.Store(writestats{code: code, ip: ip, uri: uri})
	case http.StatusInternalServerError:
		atomic.AddInt64(&statsCount.FiveHundred, 1)
		safeLog(fmt.Sprintf("[%s] InternalServerError for URI '%s'", ip, uri))
		blist.recordStrike(ip)
	}
}

// logDispatcher drains the buffered log channel and emits each message through the
// configured Emitter. This decouples synchronous request handling from I/O — the
// request goroutine only sends to a buffered channel (re-audit 6 fix).
func logDispatcher(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second) // periodic flush
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-logCh:
			if !ok {
				return // channel closed
			}
			safeEmit(msg)
		case <-ticker.C:
			// Flush any remaining buffered log messages before exiting select.
			// This ensures we don't lose messages during periodic flushes.
			for len(logCh) > 0 {
				select {
				case msg := <-logCh:
					safeEmit(msg)
				default:
					// channel drained
					goto next
				}
			}
		next:
		}
	}
}

// ResponseStatsKeeper is deprecated. Stats are now recorded inline with atomic counters
// (re-audit 5). This function exists for backwards compatibility — it only starts the
// async log dispatcher and emits periodic notification summaries. The returned cancel
// function stops both the log dispatcher and notification ticker.
func ResponseStatsKeeper() context.CancelFunc {
	ctx, cancel := context.WithCancel(context.Background())

	// Start the async log dispatcher (re-audit 6)
	go logDispatcher(ctx)

	// Periodic notification emitter — replaces inline logging in stats loop
	const notifInterval = 5 * time.Second
	ticker := time.NewTicker(notifInterval)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				nf := cfg.load().NF
				counters := statsCounters{
					TwoHundred:   atomic.LoadInt64(&statsCount.TwoHundred),
					FourOhThree:  atomic.LoadInt64(&statsCount.FourOhThree),
					FourOhFour:   atomic.LoadInt64(&statsCount.FourOhFour),
					FourOhFive:   atomic.LoadInt64(&statsCount.FourOhFive),
					FourOneEight: atomic.LoadInt64(&statsCount.FourOneEight),
					FiveHundred:  atomic.LoadInt64(&statsCount.FiveHundred),
				}

				if counters.TwoHundred%int64(nf.FRQ200) == 0 && counters.TwoHundred > 0 {
					_, yel, rst := safeColors()
					hl := fmt.Sprintf(yel+"%d"+rst, counters.TwoHundred)
					safeEmit(fmt.Sprintf("StatusOK count is %s\n", hl))
				}
				if lb, ok := lastBlocked.Load().(writestats); ok {
					switch counters.FourOhThree % int64(nf.FRQ403) {
					case 0:
						_, yel, rst := safeColors()
						hl := fmt.Sprintf(yel+"%d"+rst, counters.FourOhThree)
						safeEmit(fmt.Sprintf("StatusForbidden count is %s. Last blocked was %s requesting '%s'\n", hl, lb.ip, lb.uri))
					}
				}
				if counters.FourOneEight%int64(nf.FRQ418) == 0 && counters.FourOneEight > 0 {
					_, yel, rst := safeColors()
					hl := fmt.Sprintf(yel+"%d"+rst, counters.FourOneEight)
					safeEmit(fmt.Sprintf("I'm a teapot count is %s\n", hl))
				}
				if counters.FiveHundred > 0 && counters.FiveHundred%int64(nf.FRQ500) == 0 {
					_, yel, rst := safeColors()
					hl := fmt.Sprintf(yel+"%d"+rst, counters.FiveHundred)
					safeEmit(fmt.Sprintf("StatusInternalServerError count is %s\n", hl))
				}
			}
		}
	}()

	return cancel
}

func BlacklistAndRedirect(c *echo.Context) error {
	// you are on the list; register a lockout; redirect this abusive person to his/her own box
	err := c.Redirect(http.StatusSeeOther, cfg.load().RedirectURL)
	if err != nil {
		return err
	}
	return nil
}

func BlacklistAndSendError(c *echo.Context) error {
	const (
		BLACK0 = "%s blacklisted: too many previous response code errors"
		BLACK2 = "%s has been blacklisted. This server refuses to brew coffee because it is, permanently, a teapot. Please stop sending invalid requests."
	)

	lrc := http.StatusForbidden
	blacklistmsg := BLACK0

	if cfg.load().LockoutResponseCode == 418 {
		lrc = http.StatusTeapot
		blacklistmsg = BLACK2
	}

	ip := extractIP(c)
	e := echo.NewHTTPError(lrc, fmt.Sprintf(blacklistmsg, ip))

	// Issue 9: avoid time.Sleep in the request goroutine. Instead, send a delayed
	// "slow response" only if the client supports HTTP/1.1 close-notify or we can
	// rely on the deferred channel pattern. Here we simply skip the sleep; the IP is
	// already blacklisted so subsequent requests will be rejected immediately.
	return e
}

//
// config (thread-safe)
//

// IPExtractor extracts the client IP from an Echo context.
// By default it falls back to c.RealIP(), which trusts X-Forwarded-For / X-Real-IP headers.
// If your server is behind a reverse proxy, configure Echo's trusted proxies so that
// RealIP only trusts known upstream addresses:
//
//	e := echo.New()
//	// then use the default IPExtractor (nil) — it will call c.RealIP() safely.
//
// To extract only from the TCP remote address, ignoring all proxy headers:
// (caller needs "net" imported)
//
//	policeresponses.SetConfig(policeresponses.Config{
//	    IPExtractor: func(c *echo.Context) string {
//	        host, _, _ := net.SplitHostPort(c.Request().RemoteAddr)
//	        return host
//	    },
//	})
type IPExtractor func(c *echo.Context) string

// Config holds all mutable settings. Swap it atomically via SetConfig().
// Fields that are structs (NF) or slices (StartBlack/AlwaysWhite) should be set in
// full; partial mutations to a previously-loaded snapshot have no effect.
type Config struct {
	Emit *Emitter // use Emit.WithColors() or Emit.WithoutColors() for immutable updates
	NF   notiffrq

	LockoutResponseFnc  func(c *echo.Context) error
	LockoutResponseCode int
	RedirectURL         string

	StartBlack  []string // populated into blistStore when IPBlacklistKeeper() is called
	AlwaysWhite []string // populated into blistStore when IPBlacklistKeeper() is called

	// IPExtractor overrides how the client IP is resolved.
	// When nil (default) the middleware uses c.RealIP().
	IPExtractor IPExtractor
}

type atomicValue struct{ v atomic.Value }

func (a *atomicValue) load() Config {
	if rv := a.v.Load(); rv != nil {
		return rv.(Config)
	}
	return Config{}
}

func (a *atomicValue) store(c Config) { a.v.Store(c) }

//
// vars (internal)
//

// statsBufSize is the buffer for the stats channel used by ResponseStatsKeeper.
// The blacklist no longer uses channels — it's backed by sync.RWMutex maps (issue 7).
const statsBufSize = 2048

// logBufSize is the buffer for the async log channel that prevents request handlers
// from blocking on stdout/stderr I/O (re-audit 6).
const logBufSize = 512

var (
	slistwr = make(chan writestats, statsBufSize)
	logCh   = make(chan string, logBufSize)
)

// sendStats atomically records response code counters and strike tracking inline
// with each request. This eliminates the sequential ResponseStatsKeeper bottleneck
// (re-audit 5) — stats are recorded immediately without waiting for a channel consumer.
func sendStats(s writestats) {
	recordStat(s.code, s.ip, s.uri)
}

var cfg atomicValue

func init() {
	cfg.store(Config{
		Emit: &Emitter{E: defaultemit},
		NF: notiffrq{
			FRQ200: 1000,
			FRQ403: 100,
			FRQ404: 100,
			FRQ405: 5,
			FRQ418: 100,
			FRQ500: 1,
		},
		LockoutResponseFnc:  BlacklistAndRedirect,
		LockoutResponseCode: 418,
		RedirectURL:         "https://127.0.0.1",
	})
}

// SetConfig atomically replaces the entire configuration. Call this before starting
// any keeper goroutines. The returned Config value is a copy; mutating it has no effect.
// Panics if RedirectURL is invalid (see validateRedirectURL) or Emit is nil.
func SetConfig(c Config) {
	if err := validateRedirectURL(c.RedirectURL); err != nil {
		panic(err)
	}
	if c.Emit == nil {
		panic("policeresponses.SetConfig: Emit must not be nil; use &Emitter{E: yourLogger}")
	}
	cfg.store(c)
}

// GetConfig returns a consistent snapshot of the current configuration.
// Mutating the returned value has no effect on future requests.
func GetConfig() Config { return cfg.load() }

// writestats carries a response-code stat from a request handler to ResponseStatsKeeper.
type writestats struct {
	code int
	ip   string
	uri  string
}

// notiffrq - how often to notify per response code
type notiffrq struct {
	FRQ200 int
	FRQ403 int
	FRQ404 int
	FRQ405 int
	FRQ418 int
	FRQ500 int
}

//
// emitter
//

// Emitter - allows control over how/where the blacklist messages are seen
type Emitter struct {
	E   func(s string)
	Col bool
	Red string
	Yel string
	Rst string
}

// ColorOn is deprecated; use WithColors instead. It still works in-place for backwards
// compatibility but the returned value is ignored — callers should switch to:
//
//	cfg.Emit = cfg.Emit.WithColors()
func (e *Emitter) ColorOn() {
	e.Red = "\033[38;5;160m" // Red3
	e.Yel = "\033[38;5;143m" // DarkKhaki
	e.Rst = "\033[0m"
}

// WithColors returns a new Emitter with ANSI colour codes enabled. Use this to set
// the colour flags immutably: cfg.Emit = cfg.Emit.WithColors().
func (e *Emitter) WithColors() *Emitter {
	return &Emitter{
		E:   e.E,
		Col: true,
		Red: "\033[38;5;160m", // Red3
		Yel: "\033[38;5;143m", // DarkKhaki
		Rst: "\033[0m",
	}
}

// ColorOff is deprecated; use WithoutColors instead. It still works in-place for backwards
// compatibility but the returned value is ignored — callers should switch to:
//
//	cfg.Emit = cfg.Emit.WithoutColors()
func (e *Emitter) ColorOff() {
	e.Red = ""
	e.Yel = ""
	e.Rst = ""
}

// WithoutColors returns a new Emitter with ANSI colour codes disabled. Use this to set
// the colour flags immutably: cfg.Emit = cfg.Emit.WithoutColors().
func (e *Emitter) WithoutColors() *Emitter {
	return &Emitter{E: e.E}
}

// defaultemit - just print the line to the terminal
func defaultemit(s string) {
	fmt.Println(s)
}
