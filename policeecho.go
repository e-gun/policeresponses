package policeresponses

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/labstack/echo/v5"
)

const (
	// FAILSALLOWED sets the number of bad requests you will accept before assigning someone to the blacklist
	FAILSALLOWED = 5
	// blistBufSize is the buffer for blacklist read/write channels. Buffered channels
	// allow a burst of requests to proceed even if the keeper goroutine is momentarily
	// occupied, and prevent deadlock when paired with non-blocking sends (issue 6).
	blistBufSize = 2048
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

// sendStats is a non-blocking best-effort write to slistwr. If the channel is full or
// the keeper goroutine is not running, the stat is silently dropped (issue 6). This
// ensures that a missing or slow ResponseStatsKeeper cannot deadlock every request.
func sendStats(s writestats) {
	select {
	case slistwr <- s:
	default: // keeper not ready; drop the stat so the request can proceed
	}
}

// sendBlistRead asks IPBlacklistKeeper whether ip is on the blacklist. Returns false
// (allow) if the keeper is not running or doesn't respond within 50 ms, rather than
// blocking forever (issue 6).
func sendBlistRead(ip string) bool {
	ch := make(chan bool, 1) // buffered so the keeper can reply even after we've moved on
	select {
	case blistrd <- readblacklist{ip: ip, resp: ch}:
		select {
		case result := <-ch:
			return result
		case <-time.After(50 * time.Millisecond):
			return true // keeper slow/absent → allow (fail-open)
		}
	default:
		return true // keepers not running → allow request (fail-open)
	}
}

// sendBlistWrite asks IPBlacklistKeeper to record a strike for ip. The call is non-
// blocking; if the keeper is not ready, the stat is silently dropped (issue 6).
func sendBlistWrite(ip string) {
	ch := make(chan bool, 1)
	select {
	case blistwr <- writeblacklist{ip: ip, resp: ch}:
	default: // keeper not ready; drop the strike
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

		// already known to be bad? Fail-open if keepers are not running.
		ok := sendBlistRead(ip)

		// is something like 'http://journalseek.net/' in the request?
		rq := c.Request().RequestURI
		if strings.HasPrefix(rq, "http:") || strings.HasPrefix(rq, "https:") {
			ok = false
			sendBlistWrite(ip)
			fmt.Printf(BLACK1, ip, rq)
		}

		if !ok {
			// you are on the list; register a lockout; return without serving any real contents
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

// IPBlacklistKeeper - read/write to the blacklist
func IPBlacklistKeeper() {
	const (
		BLACK0 = "(%s) %s blacklisted: too many errors; blacklist count now %d"
	)

	strikecount := make(map[string]int)
	blacklist := make(map[string]struct{})
	whitelist := make(map[string]struct{})

	for _, w := range cfg.load().AlwaysWhite {
		whitelist[w] = struct{}{}
	}

	for _, b := range cfg.load().StartBlack {
		blacklist[b] = struct{}{}
	}

	// NB: this loop will never exit
	// the channels are returning 'bool'
	for {
		select {
		case rd := <-blistrd: // read from the blacklist
			valid := true
			if _, w := whitelist[rd.ip]; w {
				// stop checking
			} else if _, ok := blacklist[rd.ip]; ok {
				// you are on the blacklist...
				valid = false
			}
			rd.resp <- valid
		case wr := <-blistwr: // check strikes; maybe write to the blacklist
			ret := false
			if _, ok := strikecount[wr.ip]; !ok {
				strikecount[wr.ip] = 1
			} else if strikecount[wr.ip] >= FAILSALLOWED {
				blacklist[wr.ip] = struct{}{}
				hl := fmt.Sprintf(cfg.load().Emit.Red+"%s"+cfg.load().Emit.Rst, wr.ip)
				now := time.Now().Format(time.DateTime)
				cfg.load().Emit.E(fmt.Sprintf(BLACK0, now, hl, len(blacklist)))
				ret = true
			} else {
				strikecount[wr.ip]++
			}
			wr.resp <- ret
		}
	}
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
		sendBlistWrite(status.ip)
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
		SLOWDN = 3
		BLACK0 = "%s blacklisted: too many previous response code errors"
		BLACK2 = "%s has been blacklisted. This server refuses to brew coffee because it is, permanently, a teapot. Please stop sending invalid requests."
	)

	lrc := http.StatusForbidden
	blacklistmsg := BLACK0

	if cfg.load().LockoutResponseCode == 418 {
		lrc = http.StatusTeapot
		blacklistmsg = BLACK2
	}

	// you are on the list; register a lockout; return without serving anything other than the error message
	time.Sleep(SLOWDN * time.Second)
	e := echo.NewHTTPError(lrc, fmt.Sprintf(blacklistmsg, extractIP(c)))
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

	StartBlack  []string // read by IPBlacklistKeeper at startup
	AlwaysWhite []string // read by IPBlacklistKeeper at startup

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

var (
	blistwr = make(chan writeblacklist, blistBufSize)
	blistrd = make(chan readblacklist, blistBufSize)
	slistwr = make(chan writestats, blistBufSize)
)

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

//
// structs
//

type readblacklist struct {
	ip   string
	resp chan bool
}

type writeblacklist struct {
	ip   string
	resp chan bool
}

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
