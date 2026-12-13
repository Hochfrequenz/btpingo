package btpingo

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// LogonBreaker stops calls to an on-premise system after the system
// rejected the destination's logon, so a wrong or rotated password
// cannot lock the SAP technical user.
//
// # Why
//
// With a BasicAuthentication destination, ICF checks the password on
// every request, and SAP locks the user after login/fails_to_user_lock
// failed logons. That profile parameter is set per system (RZ11, and
// the user's security policy if one is assigned); SAP's documented
// default is 5, permissible 1-99. The counter is reset only by a
// successful logon, not by time. So after one rejection every further
// call, a readiness probe included, brings the user closer to the lock,
// even if nobody uses the API. A locked technical user is an incident
// in the SAP system, not in the BTP app.
//
// Measured on SAP_BASIS 750 and 816 with raw HTTP Basic calls to an ICF
// node: a wrong password, a locked user and an unknown client all answer
// 401 with a WWW-Authenticate challenge; a missing S_ICF authorization
// answers 500, not 403; an inactive ICF node answers 403 (measured
// separately, on 750). So a rejected logon is a 401 with a challenge,
// and a 403 is not a failed logon. What the connectivity proxy sends
// when it rejects btpingo's own bearer has not been measured; [Origin401]
// assumes a 401 without a challenge.
//
// # States, per destination name
//
//   - UNVERIFIED (start): until the first verdict exactly one call at a
//     time reaches the system; the others wait for its verdict (or their
//     own context). A burst of calls right after start cannot lock the
//     user before the breaker reacts.
//   - CLOSED: normal operation, calls are not serialised.
//   - OPEN: opened by a rejected logon. Calls fail fast with
//     [ErrLogonRejected]; one probe call is let through per interval
//     ([WithBreakerInterval], default [DefaultBreakerInterval]). An
//     accepted probe closes the breaker.
//   - LATCHED: after [WithBreakerLatchAfter] consecutive rejected probes
//     (default 1), no more probes until the process restarts.
//
// Which answer means what is the [Verdict] of a response; see
// [DefaultVerdict] and [WithBreakerVerdict]. Only a rejection opens the breaker
// and only an accepted probe closes it. A [VerdictProxyUnauthorized]
// (a 401 without a challenge, most likely the proxy rejecting a stale
// bearer) does not count as a failed logon on its own, with two
// exceptions, because a proxy that strips the challenge would otherwise
// disable the protection: three of them in a row open the breaker, and
// one on the probe of an open breaker counts as a rejected probe,
// whatever opened it. Concurrent calls that fail together on one stale
// bearer count once. A [VerdictPaused] (for example an uncoded 403 that
// a product's own verdict recognises) opens and pauses the breaker like
// a rejection but never counts towards the latch. A verdict from a call
// admitted before the breaker last opened or closed is discarded: a
// stale rejection must not re-open a breaker a probe has just closed.
//
// A probe or verifier that learns nothing (an error, a timeout, an
// answer with [VerdictNone]) is not a verdict. The next probe is due
// after min(interval, [BreakerProbeRetryCap]), never at once, so a flapping
// chain cannot turn every request into a probe. While UNVERIFIED, the
// next waiting call simply becomes the verifier, with one exception:
// after a verifier that ran into the breaker's own call timeout (not its
// caller's deadline), other calls fail with [ErrLogonUnverified] for
// the same gap rather than queue up behind successive verifiers that
// each wait for the full timeout. [WithBreakerStrictStartup] widens the
// exception to every verifier that learned nothing; see there for the
// trade-off.
//
// Under [DefaultVerdict] only a 2xx or a 401 ends UNVERIFIED: an app
// whose first answers are mostly other statuses stays serialised (one
// call at a time) until one arrives; with [WithBreakerStrictStartup] it
// is paused for the gap after each of them. Supply a [WithBreakerVerdict] that accepts
// the backend's own error answers if that matters.
//
// The probe and the verifier are detached from their caller's
// cancellation, so a client that hangs up cannot turn the one call that
// tests the logon into "learned nothing". Their deadline is the earlier
// of the caller's deadline and now + the call timeout
// ([WithBreakerCallTimeout]; under [WithLogonBreaker] the Service's
// on-premise timeout unless set explicitly). The wait of a call for the
// verifier's verdict is bounded by the same call timeout.
//
// # The bounds on failed logons
//
// Per process start AND per app instance (the state is in memory, so
// every instance and every restart has its own budget), one wrong
// password costs at most, with a latch of L ([WithBreakerLatchAfter]):
//
//   - from startup (UNVERIFIED): 1 + L, since only one call at a time
//     verifies; 3 + L if something strips the WWW-Authenticate challenge,
//     because then three proxy-looking 401s are needed to open;
//   - after a successful logon (CLOSED): N + L, where N is the number of
//     calls in flight when the password went bad (every one of them fails
//     on its own); 3N + L with stripped challenges. These depend on
//     concurrency and cannot be guaranteed by any setting.
//
// Against SAP's default login/fails_to_user_lock of 5, the default
// L = 1 gives 2 from startup and 4 with stripped challenges, both below
// 5; a password that goes bad mid-traffic stays below 5 for N <= 3.
// Each restart (and each further instance) adds its own budget: two
// starts with a wrong password cost 4, a third locks the user. So fix
// the destination before restarting. A higher latch trades this for
// availability: L = 2 costs 3 from startup but 5 with stripped
// challenges, which reaches SAP's default; L = 3 reaches it at 4 from
// startup already. Any L must satisfy 1 + L < login/fails_to_user_lock,
// and 3 + L < login/fails_to_user_lock if the challenge may be
// stripped. All of this assumes SAP's counter starts at zero; failed
// logons by anyone else on the same user since its last successful
// logon shrink the margin. The bounds count answered attempts: a probe
// or verifier whose logon failed at SAP but whose answer was lost (a
// timeout or a reset connection) is not seen as a rejection. Such a
// probe recurs every min(interval, BreakerProbeRetryCap); while UNVERIFIED the
// next waiting call becomes the verifier at once (after the breaker's
// own timeout: after the gap), so lost answers are not bounded by time.
// With [WithBreakerStrictStartup] every verifier that learned nothing is
// followed by the gap, so lost answers cost at most one failed logon per
// min(interval, BreakerProbeRetryCap) in UNVERIFIED as well as in OPEN.
//
// # Wiring
//
// Install it in a Service with [WithLogonBreaker]: then every on-prem
// attempt goes through it, including the CSRF token fetch and the call
// of [Service.CallOnPremiseMutating], and the single replay after a 401
// ([WithRetry401]) is switched off, because a replay costs a second
// failed logon. [LogonBreaker.Wrap] decorates any other [OnPremCaller]
// (CallOnPremise only; combine it with WithRetry401(false) on the
// wrapped caller). Do not install one breaker both ways around the same
// calls: nested guards of the same breaker are detected and pass
// through, but two breakers around one call path double-count.
//
// A readiness check asks [LogonBreaker.Gate] (all destinations; its
// func() error shape fits a readiness gate option as the method value
// b.Gate) or [LogonBreaker.Paused] (one destination; also via the
// [LogonGate] interface) before its own cache and probe, and drops a
// cached "ready" while it is non-nil; once a probe is due both are nil,
// so the readiness call can be that probe. With this package's readiness
// handler that is NewReadiness(probe, WithReadinessGate(b.Gate)). A huma handler
// answers a refused call with humapingo.Error(ctx, 503,
// CodeSAPLogonRejected, ...); [RecommendedStatus] returns 503 for
// [OnPremFailureLogonRejected]. Handlers map
// [ErrLogonRejected] (classified as [OnPremFailureLogonRejected] by
// [ClassifyOnPremError]) to 503 with [CodeSAPLogonRejected]. [Retry]
// does not repeat a refused call.
//
// Logging: ERROR when the breaker opens, a probe is rejected or refused
// (paused), or it latches; INFO when it closes again and for a proxy 401 that did not
// count. Credentials are never logged. A nil *LogonBreaker is valid and
// lets every call through. Safe for concurrent use.
type LogonBreaker struct {
	interval    time.Duration
	latchAfter  int
	now         func() time.Time
	verdict     func(*http.Response) Verdict
	callTimeout time.Duration
	strict      bool // WithBreakerStrictStartup

	mu    sync.Mutex
	dests map[string]*destBreaker
}

// DefaultBreakerInterval is how long an open [LogonBreaker] refuses calls
// before it lets one probe through.
const DefaultBreakerInterval = 15 * time.Minute

// DefaultBreakerLatchAfter is the default number of consecutive rejected probes
// that latch a [LogonBreaker]. 1 is the only value that keeps every
// startup case below SAP's default login/fails_to_user_lock of 5; see
// the bounds in the LogonBreaker documentation.
const DefaultBreakerLatchAfter = 1

// BreakerProbeRetryCap caps the pause after a probe that learned nothing: the
// next probe is due after min(interval, BreakerProbeRetryCap).
const BreakerProbeRetryCap = time.Minute

// proxyRunLimit is how many proxy-classified 401s in a row open the
// breaker anyway. If something strips the challenge, every logon
// rejection would look like a proxy 401 and the protection would be
// gone; a self-healing proxy 401 does not repeat three times in a row.
// Not configurable: a knob would invite tuning it away.
const proxyRunLimit = 3

// ErrLogonRejected is what a [LogonBreaker] refuses calls with while it
// is open (probe not due) or latched. No request reached the on-premise
// system. Map it to 503 with [CodeSAPLogonRejected].
var ErrLogonRejected = errors.New("on-premise logon rejected: calls are paused")

// ErrLogonUnverified is what a [LogonBreaker] refuses calls with in the
// short gap after an unverified call ran into the call timeout (with
// [WithBreakerStrictStartup]: after any unverified call that learned
// nothing): nothing is known about the logon yet, so this is an upstream
// failure (502), not a rejection.
var ErrLogonUnverified = errors.New("on-premise logon not verified yet: the last attempt gave no verdict")

// Verdict is what one on-premise answer says about the destination's
// logon.
type Verdict int

const (
	// VerdictNone: the answer proves nothing about the logon.
	VerdictNone Verdict = iota
	// VerdictAccepted: the logon passed. Closes an open breaker when it
	// answers the probe, and ends UNVERIFIED.
	VerdictAccepted
	// VerdictRejected: the on-prem system rejected the logon (a 401 with
	// a challenge). Opens the breaker and counts towards the latch.
	VerdictRejected
	// VerdictPaused: the system refused the request, but not as a failed
	// logon (e.g. an uncoded 403 from a deactivated ICF node or the
	// Cloud Connector's access control). Opens and pauses the breaker
	// like a rejection but never counts towards the latch.
	VerdictPaused
	// VerdictProxyUnauthorized: a 401 that [Origin401] attributes to the
	// connectivity proxy. Not a failed logon unless it repeats or answers
	// the probe of an open breaker.
	VerdictProxyUnauthorized
)

func (v Verdict) String() string {
	switch v {
	case VerdictAccepted:
		return "accepted"
	case VerdictRejected:
		return "rejected"
	case VerdictPaused:
		return "paused"
	case VerdictProxyUnauthorized:
		return "proxy_unauthorized"
	default:
		return "none"
	}
}

// DefaultVerdict reads a response by status and headers alone, without
// touching the body: a 2xx is accepted; a 401 is
// [VerdictProxyUnauthorized] if [Origin401] says proxy and
// [VerdictRejected] otherwise; everything else, 403 included, is
// [VerdictNone]. btpingo cannot tell an application's own 403 from a
// deactivated node's, so pausing on a 403 is left to a product's own
// verdict ([WithBreakerVerdict]).
func DefaultVerdict(resp *http.Response) Verdict {
	switch {
	case resp == nil:
		return VerdictNone
	case resp.StatusCode == http.StatusUnauthorized:
		if Origin401(resp) == Origin401Proxy {
			return VerdictProxyUnauthorized
		}
		return VerdictRejected
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return VerdictAccepted
	default:
		return VerdictNone
	}
}

// BreakerState is the state of a [LogonBreaker] for one destination.
type BreakerState int

const (
	// BreakerUnverified: no verdict yet; one call at a time.
	BreakerUnverified BreakerState = iota
	// BreakerClosed: normal operation. Also what a nil breaker reports.
	BreakerClosed
	// BreakerOpen: calls refused; one probe per interval.
	BreakerOpen
	// BreakerLatched: calls refused, no probe until restart.
	BreakerLatched
)

func (s BreakerState) String() string {
	switch s {
	case BreakerUnverified:
		return "unverified"
	case BreakerOpen:
		return "open"
	case BreakerLatched:
		return "latched"
	default:
		return "closed"
	}
}

// LogonGate is the part of a [LogonBreaker] a readiness check needs.
// *LogonBreaker implements it, a nil one included.
type LogonGate interface {
	// Paused returns ErrLogonRejected while calls to destName are refused
	// (open with the probe not due or running, or latched),
	// ErrLogonUnverified in the gap after an unverified call timed out
	// (with WithBreakerStrictStartup: learned nothing), and nil otherwise.
	Paused(destName string) error
	// State reports the breaker state of destName.
	State(destName string) BreakerState
}

var _ LogonGate = (*LogonBreaker)(nil)

// BreakerOption configures [NewLogonBreaker].
type BreakerOption func(*LogonBreaker)

// WithBreakerInterval sets how long an open breaker refuses calls before
// it lets one probe through. Zero or negative resets to
// DefaultBreakerInterval.
func WithBreakerInterval(d time.Duration) BreakerOption {
	return func(b *LogonBreaker) { b.interval = d }
}

// WithBreakerLatchAfter sets how many consecutive rejected probes latch the
// breaker. Values below 1 reset to DefaultBreakerLatchAfter (1).
//
// Read the bounds in the [LogonBreaker] documentation before raising it:
// one wrong password costs up to 1 + n failed logons per start and
// instance, 3 + n if the challenge is stripped. With SAP's default
// login/fails_to_user_lock of 5, n = 1 keeps both below 5, n = 2 reaches
// 5 on the stripped-challenge path, and n >= 3 locks the user from
// startup. Raise it only after reading the parameter in RZ11 (and the
// user's security policy) and keeping 3 + n below it.
func WithBreakerLatchAfter(n int) BreakerOption {
	return func(b *LogonBreaker) { b.latchAfter = n }
}

// WithBreakerNow replaces the clock that drives the interval and the
// probe back-off. For tests.
func WithBreakerNow(now func() time.Time) BreakerOption {
	return func(b *LogonBreaker) { b.now = now }
}

// WithBreakerVerdict replaces [DefaultVerdict]. Use it when the system's own
// answers say more than status and headers: for example, accept any
// non-401 answer that carries the backend's own error body (only the
// backend writes it, so ICF let the request in), and return
// [VerdictPaused] for a 403 without one. f runs before the caller sees
// the response; it may read resp.Body only if it restores it, e.g. with
// [PeekBody]. A nil f resets to DefaultVerdict. f is not consulted for
// a 403 carrying X-CSRF-Token: Required (SAP's routine "session
// recycled" signal, which CallOnPremiseMutating handles with a token
// re-fetch): that answer is always VerdictNone, so a pausing 403 rule
// cannot open the breaker on it.
func WithBreakerVerdict(f func(*http.Response) Verdict) BreakerOption {
	return func(b *LogonBreaker) { b.verdict = f }
}

// WithBreakerCallTimeout bounds a detached probe or verifier (a caller's
// own earlier deadline wins) and the wait of other calls for the
// verifier's verdict. Zero or negative resets to the default: the
// Service's on-premise timeout ([WithOnPremiseTimeout]) under
// [WithLogonBreaker], DefaultOnPremiseTimeout otherwise.
func WithBreakerCallTimeout(d time.Duration) BreakerOption {
	return func(b *LogonBreaker) { b.callTimeout = d }
}

// WithBreakerStrictStartup, with strict true, pauses calls after EVERY
// verifier that learned nothing, not only after one that ran into the
// breaker's own call timeout. "Learned nothing" is every outcome that
// leaves the destination UNVERIFIED: an error (transport, reset,
// authenticator, the caller's own deadline), a panic, a response the
// verdict calls [VerdictNone] (a status it does not judge; a 2xx that a
// guarded call could not read or decode counts only if that call
// returns an error instead of the response), a proxy-looking 401 that
// did not open the breaker, and a 403 with X-CSRF-Token: Required. For
// min(interval, [BreakerProbeRetryCap]) after such a verifier, other calls
// to that destination fail with [ErrLogonUnverified] and
// [LogonBreaker.Paused] / [LogonBreaker.Gate] report it; then the next
// call becomes the verifier. It changes nothing once a verdict exists.
//
// Why: SAP counts a rejected logon towards login/fails_to_user_lock
// whether or not its answer reaches the app. A verifier whose 401 was
// lost on the way back (a reset, a proxy timeout, a gateway that
// replaced it with its own page) looks like "learned nothing", and
// without the pause the next waiting call verifies at once: lost
// rejections are then limited only by how fast calls arrive. With the
// pause they cost at most one failed logon per
// min(interval, BreakerProbeRetryCap), as the probes of an open breaker
// already do.
//
// The cost: one call that learned nothing for any reason pauses every
// call to that destination for up to a minute before the first verdict,
// including a failure that never reached the on-prem system (a Cloud
// Connector hiccup, a failing connectivity token fetch) and an ordinary
// error answer of the application (a 400, 404 or 500 that the verdict
// does not judge): right after start, one invalid request can pause the
// destination. Supply a [WithBreakerVerdict] that accepts the backend's
// own error answers to avoid the latter. A 403 with X-CSRF-Token:
// Required pauses too although SAP sends it after checking the logon:
// btpingo never judges that answer, and under [WithLogonBreaker] it
// cannot be the first answer, because the token fetch (a GET) verifies
// the logon before any mutating call is sent. In particular a
// caller's own short deadline now opens the pause: a readiness probe that
// gives up after 1 s while the system is slow to answer the first call
// makes the app refuse calls for the gap. Give the first callers (and the
// readiness probe) a deadline no shorter than the breaker's call timeout
// ([WithBreakerCallTimeout]), or accept that a short one can pause the
// app. The default (false) keeps the narrower rule for exactly this
// reason.
func WithBreakerStrictStartup(strict bool) BreakerOption {
	return func(b *LogonBreaker) { b.strict = strict }
}

// NewLogonBreaker returns a breaker with the given options. Install it
// with [WithLogonBreaker] or [LogonBreaker.Wrap].
func NewLogonBreaker(opts ...BreakerOption) *LogonBreaker {
	b := &LogonBreaker{dests: map[string]*destBreaker{}}
	for _, opt := range opts {
		opt(b)
	}
	if b.interval <= 0 {
		b.interval = DefaultBreakerInterval
	}
	if b.latchAfter < 1 {
		b.latchAfter = DefaultBreakerLatchAfter
	}
	if b.now == nil {
		b.now = time.Now
	}
	if b.verdict == nil {
		b.verdict = DefaultVerdict
	}
	// callTimeout stays 0 when unset: timeoutOr picks the default.
	return b
}

// timeoutOr returns the configured call timeout, or fallback if none was
// set (fallback <= 0: DefaultOnPremiseTimeout).
func (b *LogonBreaker) timeoutOr(fallback time.Duration) time.Duration {
	switch {
	case b.callTimeout > 0:
		return b.callTimeout
	case fallback > 0:
		return fallback
	}
	return DefaultOnPremiseTimeout
}

// PeekBody reads up to limit bytes of resp.Body and puts them back, so
// the caller still reads the whole body. For a [WithBreakerVerdict] function
// that needs to look at an error body. The returned error is the read
// error, if any; the body then yields the bytes read and the same error.
func PeekBody(resp *http.Response, limit int64) ([]byte, error) {
	if resp == nil || resp.Body == nil || limit <= 0 {
		return nil, nil
	}
	buf, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	rest := io.Reader(resp.Body)
	if err != nil {
		rest = errReader{err}
	}
	resp.Body = readCloser{io.MultiReader(bytes.NewReader(buf), rest), resp.Body}
	return buf, err
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

type readCloser struct {
	io.Reader
	io.Closer
}

// Wrap returns an [OnPremCaller] whose CallOnPremise goes through the
// breaker. Only CallOnPremise is guarded; use [WithLogonBreaker] on a
// Service to cover mutating calls and their CSRF fetch too. Switch off
// next's own 401 replay (WithRetry401(false)), which the breaker cannot
// see. The breaker keeps state for every destination name it is called
// with, before next validates it: do not feed it unvalidated,
// request-derived names (the Service path looks the destination up
// first).
func (b *LogonBreaker) Wrap(next OnPremCaller) OnPremCaller {
	return breakerCaller{b: b, next: next}
}

type breakerCaller struct {
	b    *LogonBreaker
	next OnPremCaller
}

func (c breakerCaller) CallOnPremise(ctx context.Context, destName, method, pathSuffix string, headers http.Header, body io.Reader) (*http.Response, error) {
	return c.b.Guard(ctx, destName, func(ctx context.Context) (*http.Response, error) {
		return c.next.CallOnPremise(ctx, destName, method, pathSuffix, headers, body)
	})
}

// breakerGuardKey marks a context as inside a guard of one breaker for
// one destination; the value is a guardMark.
type breakerGuardKey struct{}

type guardMark struct {
	b    *LogonBreaker
	dest string
}

// Guard runs one on-premise call for destName through the breaker: it
// refuses it with [ErrLogonRejected] or [ErrLogonUnverified], waits for
// the verifier's verdict, or runs call and judges its response. call
// receives the context to use, which for a probe or verifier is detached
// from the caller's cancellation. A response body handed back to the
// caller stays readable until the caller closes it. A Guard nested in a
// Guard of the same breaker passes through. A nil breaker runs call
// with ctx.
func (b *LogonBreaker) Guard(ctx context.Context, destName string, call func(context.Context) (*http.Response, error)) (*http.Response, error) {
	return b.guard(ctx, destName, 0, call)
}

// guard is Guard with the Service's on-premise timeout as the fallback
// call timeout.
func (b *LogonBreaker) guard(ctx context.Context, destName string, fallback time.Duration, call func(context.Context) (*http.Response, error)) (*http.Response, error) {
	if b == nil || ctx.Value(breakerGuardKey{}) == (guardMark{b, destName}) {
		return call(ctx)
	}
	timeout := b.timeoutOr(fallback)
	d := b.dest(destName)
	t, err := d.admit(ctx, b, timeout)
	if err != nil {
		return nil, err
	}
	callCtx := context.WithValue(ctx, breakerGuardKey{}, guardMark{b, destName})
	cancel := context.CancelFunc(func() {})
	ownDeadline := false // the detached deadline is the breaker's, not the caller's
	if t.detach() {
		dl := time.Now().Add(timeout)
		ownDeadline = true
		if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
			dl, ownDeadline = cdl, false
		}
		callCtx, cancel = context.WithDeadline(context.WithoutCancel(callCtx), dl)
	}
	var resp *http.Response
	verdict, status, timedOut, handedOff, judged := VerdictNone, 0, false, false, false
	// Report on every exit, a panic included (it stays VerdictNone).
	defer func() {
		if !judged && resp != nil && resp.Body != nil {
			_ = resp.Body.Close() // the verdict hook panicked
		}
		if !handedOff {
			cancel()
		}
		d.done(ctx, b, t, verdict, status, timedOut)
	}()
	resp, err = call(callCtx)
	if err != nil || resp == nil {
		// Only the breaker's own call timeout, not the caller's deadline,
		// nor a body or authenticator error. Measured on the detached
		// deadline, so a caller that hung up meanwhile does not hide it.
		timedOut = err != nil && ownDeadline && isTimeout(err)
		judged = true
		return resp, err
	}
	status = resp.StatusCode
	if isCSRFRequired(resp) {
		// SAP's routine "session recycled" signal, answered after the
		// logon; CallOnPremiseMutating re-fetches the token. Never a
		// pause, whatever the verdict hook would say about a 403.
		verdict = VerdictNone
	} else {
		verdict = b.verdict(resp)
	}
	judged = true
	if t.detach() && resp.Body != nil {
		// The detached context must live until the caller has read the body.
		resp.Body = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
		handedOff = true
	}
	return resp, nil
}

func isCSRFRequired(resp *http.Response) bool {
	return resp.StatusCode == http.StatusForbidden && strings.EqualFold(resp.Header.Get("X-CSRF-Token"), "Required")
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// Paused implements [LogonGate].
func (b *LogonBreaker) Paused(destName string) error {
	if b == nil {
		return nil
	}
	d := b.lookup(destName)
	if d == nil {
		return nil
	}
	return d.paused(b.now())
}

// Gate reports whether the breaker refuses calls to ANY destination it
// has seen: ErrLogonRejected if one is open with its probe not due (or
// running) or latched, else ErrLogonUnverified if one is in the short
// unverified gap, else nil, which includes "a probe is due" and "closed".
// Its shape is func() error so it can be handed to a readiness check's
// gate as a method value: the readiness check answers not-ready without
// calling the on-prem system while Gate is non-nil, and once it is nil
// its own call may be the probe. For a service with several destinations
// whose readiness depends on one of them, gate on that destination
// instead: func() error { return b.Paused(destName) }. A nil breaker
// returns nil.
func (b *LogonBreaker) Gate() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	dests := make([]*destBreaker, 0, len(b.dests))
	for _, d := range b.dests {
		dests = append(dests, d)
	}
	b.mu.Unlock()
	now := b.now()
	var gap error
	for _, d := range dests {
		switch err := d.paused(now); {
		case errors.Is(err, ErrLogonRejected):
			return err
		case err != nil:
			gap = err
		}
	}
	return gap
}

// State implements [LogonGate].
func (b *LogonBreaker) State(destName string) BreakerState {
	if b == nil {
		return BreakerClosed
	}
	d := b.lookup(destName)
	if d == nil {
		return BreakerUnverified
	}
	return d.state()
}

// lookup returns the state of name without creating it, so a readiness
// check asking about an unknown name does not grow the map.
func (b *LogonBreaker) lookup(name string) *destBreaker {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dests[name]
}

func (b *LogonBreaker) dest(name string) *destBreaker {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, ok := b.dests[name]
	if !ok {
		d = &destBreaker{name: name, wake: make(chan struct{})}
		b.dests[name] = d
	}
	return d
}

// ticket is what admit hands a call and what the call reports back with.
type ticket struct {
	probe    bool   // the one call testing whether an open breaker may close
	verifier bool   // the one call verifying the logon before any verdict exists
	gen      uint64 // proxyGen at admission
	epoch    uint64 // epoch at admission
}

func (t ticket) detach() bool { return t.probe || t.verifier }

// destBreaker is the state of one destination.
type destBreaker struct {
	name string

	mu           sync.Mutex
	verified     bool          // a verdict (accepted, rejected or paused) has been seen
	verifying    bool          // the verifier is in flight
	nextVerifier time.Time     // earliest next verifier after one that failed
	wake         chan struct{} // closed when the verifier finishes
	open         bool
	latched      bool
	openedAt     time.Time
	nextProbe    time.Time
	probing      bool
	failedProbe  int // consecutive rejected probes that count towards the latch
	proxyRun     int // consecutive counted proxy-classified 401s
	// proxyGen is bumped each time a proxy 401 is counted. A proxy 401
	// counts only if its call was admitted after the previous counted one:
	// N in-flight calls sharing one stale bearer count once.
	proxyGen uint64
	// epoch is bumped each time the breaker opens or closes; a verdict
	// from an earlier epoch is discarded.
	epoch uint64
}

func (d *destBreaker) admit(ctx context.Context, b *LogonBreaker, timeout time.Duration) (ticket, error) {
	// The wait for a verdict is bounded like a call: an ordinary request
	// context has no deadline.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		// A caller that is already gone must not take a probe or verifier
		// slot it will never use.
		if err := ctx.Err(); err != nil {
			return ticket{}, err
		}
		d.mu.Lock()
		switch {
		case d.latched:
			d.mu.Unlock()
			return ticket{}, ErrLogonRejected
		case d.open:
			if d.probing || b.now().Before(d.nextProbe) {
				d.mu.Unlock()
				return ticket{}, ErrLogonRejected
			}
			d.probing = true
			t := ticket{probe: true, gen: d.proxyGen, epoch: d.epoch}
			d.mu.Unlock()
			return t, nil
		case d.verified:
			t := ticket{gen: d.proxyGen, epoch: d.epoch}
			d.mu.Unlock()
			return t, nil
		case !d.verifying:
			if b.now().Before(d.nextVerifier) {
				d.mu.Unlock()
				return ticket{}, ErrLogonUnverified
			}
			d.verifying = true
			t := ticket{verifier: true, gen: d.proxyGen, epoch: d.epoch}
			d.mu.Unlock()
			return t, nil
		}
		wake := d.wake
		d.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return ticket{}, ctx.Err()
		}
	}
}

func (d *destBreaker) paused(now time.Time) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.latched || (d.open && (d.probing || now.Before(d.nextProbe))):
		return ErrLogonRejected
	case !d.verified && !d.verifying && now.Before(d.nextVerifier):
		return ErrLogonUnverified
	}
	return nil
}

func (d *destBreaker) state() BreakerState {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.latched:
		return BreakerLatched
	case d.open:
		return BreakerOpen
	case !d.verified:
		return BreakerUnverified
	}
	return BreakerClosed
}

// done reports the outcome of an admitted call.
func (d *destBreaker) done(ctx context.Context, b *LogonBreaker, t ticket, v Verdict, status int, timedOut bool) {
	var logLine func() // run after Unlock: logging must not hold the lock
	d.mu.Lock()
	now := b.now()
	v = d.discardStale(&t, v)
	rejected := v == VerdictRejected || v == VerdictPaused
	accepted := v == VerdictAccepted
	fallback := false // a proxy 401 counted as a rejection
	switch v {
	case VerdictProxyUnauthorized:
		if t.gen == d.proxyGen {
			d.proxyGen++
			d.proxyRun++
			// While open only the probe is admitted (stale answers were
			// discarded above), so this answered the probe. It counts
			// whatever opened the breaker: a stripped challenge on the
			// probe must not let one probe per BreakerProbeRetryCap through.
			if d.proxyRun >= proxyRunLimit || d.open {
				rejected, fallback = true, true
			}
		}
	case VerdictAccepted, VerdictRejected, VerdictPaused:
		d.proxyRun = 0
	}
	proxyNote := v == VerdictProxyUnauthorized && !rejected
	if accepted || rejected {
		d.verified = true
	}
	// Only failed logons count towards the latch, never a pause.
	counts := rejected && v != VerdictPaused
	dest, interval, latchAfter, rid := d.name, b.interval, b.latchAfter, RequestIDFromContext(ctx)

	switch {
	case rejected && !d.open && !d.latched:
		d.open, d.openedAt, d.nextProbe = true, now, now.Add(interval)
		d.epoch++
		d.proxyRun, d.failedProbe = 0, 0
		msg := "on-premise logon rejected, logon breaker open: calls are paused until a probe is accepted"
		switch {
		case fallback:
			msg = "three proxy-classified 401s in a row; logon breaker open as a precaution (Origin401 is a heuristic)"
		case v == VerdictPaused:
			msg = "on-premise system refused the request (not a failed logon), logon breaker open: calls are paused until a probe is accepted"
		}
		logLine = func() {
			slog.ErrorContext(ctx, msg, "destination", dest, "status", status,
				"probe_interval", interval.String(), "request_id", rid)
		}
	case t.probe && rejected && !counts:
		d.probing = false
		d.nextProbe = now.Add(interval)
		logLine = func() {
			slog.ErrorContext(ctx, "logon breaker probe refused (not a failed logon), breaker stays open",
				"destination", dest, "status", status, "probe_interval", interval.String(), "request_id", rid)
		}
	case t.probe && rejected:
		d.failedProbe++
		n := d.failedProbe
		d.probing = false
		if n >= latchAfter {
			d.latched = true
			logLine = func() {
				slog.ErrorContext(ctx, "logon breaker latched, no more probes until restart: fix the destination credentials, unlock the user if it is locked, then restart the app",
					"destination", dest, "status", status, "rejected_probes", n,
					"proxy_401_without_challenge", fallback, "request_id", rid)
			}
		} else {
			d.nextProbe = now.Add(interval)
			logLine = func() {
				slog.ErrorContext(ctx, "logon breaker probe rejected, breaker stays open",
					"destination", dest, "status", status, "consecutive_rejected_probes", n,
					"latches_after", latchAfter, "probe_interval", interval.String(), "request_id", rid)
			}
		}
	case t.probe && accepted:
		d.open, d.probing, d.failedProbe = false, false, 0
		d.epoch++
		since := d.openedAt
		logLine = func() {
			slog.InfoContext(ctx, "on-premise logon accepted again, logon breaker closed",
				"destination", dest, "open_since", since.UTC().Format(time.RFC3339), "request_id", rid)
		}
	case t.probe:
		// Learned nothing: free the slot, but not a probe again at once.
		d.probing = false
		d.nextProbe = now.Add(min(interval, BreakerProbeRetryCap))
	}
	if t.verifier {
		d.endVerifier(now.Add(min(interval, BreakerProbeRetryCap)), timedOut || b.strict)
	}
	d.mu.Unlock()
	if proxyNote {
		slog.InfoContext(ctx, "on-premise 401 without a challenge (most likely the proxy rejected the bearer); not counted as a failed logon unless it repeats",
			"destination", dest, "request_id", rid)
	}
	if logLine != nil {
		logLine()
	}
}

// endVerifier frees the verifier slot and wakes the waiting calls. If
// the verifier left the destination unverified and gap is true (it ran
// into the call timeout, or the breaker is strict), calls are refused
// until gapUntil rather than queue behind successive verifiers; with
// strict, because the lost answer may have been a rejected logon. The gap
// is set before the waiters wake, so none of them becomes the next
// verifier. Called with mu held.
func (d *destBreaker) endVerifier(gapUntil time.Time, gap bool) {
	d.verifying = false
	if !d.verified && gap {
		d.nextVerifier = gapUntil
	}
	close(d.wake)
	d.wake = make(chan struct{})
}

// discardStale drops the verdict of a call admitted before the last open
// or close. Called with mu held. A stale probe frees its slot.
func (d *destBreaker) discardStale(t *ticket, v Verdict) Verdict {
	if t.epoch == d.epoch {
		return v
	}
	if t.probe {
		d.probing = false
	}
	t.probe = false
	return VerdictNone
}
