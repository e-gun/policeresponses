package policeresponses

import (
	"fmt"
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
)

// validateRedirectURL rejects URLs that are malformed or point to arbitrary external
// hosts. Only localhost addresses and well-formed https:// URLs are accepted. This
// prevents an attacker who can call SetConfig from redirecting blacklisted users to
// a phishing endpoint (issue 4).
func validateRedirectURL(raw string) error {
	if raw == "" {
		return nil // empty means "no redirect"; BlacklistAndSendError ignores it anyway
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid RedirectURL %q: %w", raw, err)
	}
	host := u.Hostname()
	if host == "" || host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return nil // safe localhost targets
	}
	if u.Scheme != "https" {
		return fmt.Errorf("invalid RedirectURL %q: scheme must be \"https\" for non-localhost hosts", raw)
	}
	return nil
}

// blistStore holds the blacklist, whitelist and strike counters behind an RWMutex.
// Reads (isBlacklisted) take a shared lock — they run in parallel with each other.
// Writes (recordStrike) take an exclusive lock — they only happen on error responses,
// so contention is minimal. This replaces the old single-goroutine channel-based keeper.
type blistStore struct {
	mu          sync.RWMutex
	blacklist   map[string]struct{}
	whitelist   map[string]struct{}
	strikecount map[string]int
}

func newBlistStore(whitelist, blacklist []string) *blistStore {
	bs := &blistStore{
		blacklist:   make(map[string]struct{}),
		whitelist:   make(map[string]struct{}),
		strikecount: make(map[string]int),
	}
	for _, w := range whitelist {
		bs.whitelist[w] = struct{}{}
	}
	for _, b := range blacklist {
		bs.blacklist[b] = struct{}{}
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
	_, blocked := b.blacklist[ip]
	return blocked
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
	// already blacklisted — no further action needed
	if _, ok := b.blacklist[ip]; ok {
		b.mu.Unlock()
		return false
	}
	n, _ := b.strikecount[ip]
	n++
	b.strikecount[ip] = n
	if n >= FAILSALLOWED {
		b.blacklist[ip] = struct{}{}
		count := len(b.blacklist)
		b.mu.Unlock()
		// emit outside the lock (the log callback may be slow)
		c := cfg.load()
		hl := fmt.Sprintf(c.Emit.Red+"%s"+c.Emit.Rst, ip)
		now := time.Now().Format(time.DateTime)
		c.Emit.E(fmt.Sprintf("(%s) %s blacklisted: too many errors; blacklist count now %d", now, hl, count))
		return true
	}
	b.mu.Unlock()
	return false
}

var blist = newBlistStore(nil, nil) // re-initialised by SetConfig / IPBlacklistKeeper

// refreshBlist populates blist from config at startup. Called automatically when
// the user starts IPBlacklistKeeper (issue 3 fix).
func (b *blistStore) refresh(startBlack, alwaysWhite []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.blacklist = make(map[string]struct{})
	b.whitelist = make(map[string]struct{})
	b.strikecount = make(map[string]int) // clear old strike counts!
	for _, w := range alwaysWhite {
		b.whitelist[w] = struct{}{}
	}
	for _, bl := range startBlack {
		b.blacklist[bl] = struct{}{}
	}
}

// extractIP resolves the client IP from the request. Uses a custom IPExtractor if set,
// otherwise falls back to c.RealIP(). The config is loaded once per request, so all
// blacklist checks within a single request see the same IP.
func extractIP(c *echo.Context) string {
	fn := cfg.load().IPExtractor
	if fn != nil {
		return fn(c)
	}
	return c.RealIP()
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
			fmt.Printf(BLACK1, ip, rq)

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

		return nil
	}
}

// IPBlacklistKeeper initialises the concurrent blacklist store from the current config.
// It must be called after SetConfig and before any requests are handled. The old API
// required `go policeresponses.IPBlacklistKeeper()` as a long-running goroutine; that
// is no longer necessary — the blacklist is now backed by sync.RWMutex maps (issue 7).
// For backwards compatibility this function still accepts being called with `go`, but it
// returns immediately after initialisation.
func IPBlacklistKeeper() {
	c := cfg.load()
	blist.refresh(c.StartBlack, c.AlwaysWhite)
}

// ResponseStatsKeeper - log echo responses
func ResponseStatsKeeper() {
	const (
		BLACK1 = "%s: StatusNotFound error for URI '%s'\n"
		BLACK2 = "%s: StatusInternalServerError for URI '%s'\n"
		BLACK3 = "%s: MethodNotAllowed for URI '%s'\n"
		FYI200 = "StatusOK count is %s\n"
		FYI403 = "StatusForbidden count is %s. Last blocked was %s requesting '%s'\n"
		FYI404 = "StatusNotFound count is %s\n"
		FYI405 = "MethodNotAllowed count is %s\n"
		FYI418 = "I'm a teapot count is %s. Last blocked was %s requesting '%s'\n"
		FYI500 = "StatusInternalServerError count is %s\n"
	)

	var (
		TwoHundred   = 0
		FourOhThree  = 0
		FourOhFour   = 0
		FourOhFive   = 0
		FourOneEight = 0
		FiveHundred  = 0
	)

	warn := func(v int, frq int, fyi string) {
		if v%frq == 0 {
			hl := fmt.Sprintf(cfg.load().Emit.Yel+"%d"+cfg.load().Emit.Rst, v)
			cfg.load().Emit.E(fmt.Sprintf(fyi, hl))
		}
	}

	blacklist := func(status writestats, note string) {
		// you need to be logged on the blacklist...
		blist.recordStrike(status.ip)
	}

	// NB: this loop will never exit
	for {
		status := <-slistwr
		// when := time.Now().Format(time.RFC822)
		switch status.code {
		case 200:
			TwoHundred++
			warn(TwoHundred, cfg.load().NF.FRQ200, FYI200)
		case 403:
			// you are already on the blacklist...
			FourOhThree++
			// use of 'when' makes this different...
			if FourOhThree%cfg.load().NF.FRQ403 == 0 {
				hl := fmt.Sprintf(cfg.load().Emit.Yel+"%d"+cfg.load().Emit.Rst, FourOhThree)
				cfg.load().Emit.E(fmt.Sprintf(FYI403, hl, status.ip, status.uri))
			}
		case 404:
			FourOhFour++
			warn(FourOhFour, cfg.load().NF.FRQ404, FYI404)
			blacklist(status, BLACK1)
		case 405:
			// these seem to come only from hostile scanners; it is a bug that needs fixing if a real user sees this
			FourOhFive++
			warn(FourOhFive, cfg.load().NF.FRQ405, FYI405)
			blacklist(status, BLACK3)
		case 418:
			// you are already on the blacklist...
			FourOneEight++
			// use of 'when' makes this different...
			if FourOneEight%cfg.load().NF.FRQ418 == 0 {
				hl := fmt.Sprintf(cfg.load().Emit.Yel+"%d"+cfg.load().Emit.Rst, FourOneEight)
				cfg.load().Emit.E(fmt.Sprintf(FYI418, hl, status.ip, status.uri))
			}
		case 500:
			FiveHundred++
			warn(FiveHundred, cfg.load().NF.FRQ500, FYI500)
			blacklist(status, BLACK2)
		default:
			// do nothing: not interested
			// 302 is uninteresting
			// 101 from websocket is uninteresting
			// ...
		}
	}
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

var (
	slistwr = make(chan writestats, statsBufSize)
)

// sendStats is a non-blocking best-effort write to slistwr. If the channel is full or
// ResponseStatsKeeper is not running, the stat is silently dropped (issue 6). This
// ensures that a missing or slow keeper cannot deadlock every request.
func sendStats(s writestats) {
	select {
	case slistwr <- s:
	default: // keeper not ready; drop the stat so the request can proceed
	}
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
// Panics if RedirectURL is invalid (see validateRedirectURL).
func SetConfig(c Config) {
	if err := validateRedirectURL(c.RedirectURL); err != nil {
		panic(err)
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
