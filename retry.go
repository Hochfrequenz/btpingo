package btpingo

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"time"

	"github.com/hochfrequenz/btpingo/internal/onprem"
)

// RetryPolicy controls [Retry], [RetryMutating], [RetryDo] and
// [RetryMutatingDo].
type RetryPolicy struct {
	// MaxAttempts includes the initial call. Values <= 0 default to 2.
	MaxAttempts int
	// Backoff is the upper bound of the wait between attempts. Each wait is
	// independently jittered between half of Backoff and Backoff, inclusive.
	// Values <= 0, including the zero value, are replaced by 200ms: there is
	// no "no wait" setting. Tests that must not sleep supply Clock instead.
	Backoff time.Duration
	// Idempotent explicitly permits RetryMutating and RetryMutatingDo to
	// repeat a call. Rebuilding a request body alone does not make an
	// operation idempotent.
	Idempotent bool
	// Clock supplies backoff waits; nil uses time.After.
	Clock interface {
		After(time.Duration) <-chan time.Time
	}
}

// Retryable reports whether an attempt is worth repeating: a plain transport
// error classified by [ClassifyOnPremError], or an HTTP 502 or 503 without an
// error. Timeouts (including net.Error timeouts), cancellation, missing
// destinations, oversized responses, a caller-supplied sap-client
// ([ErrSAPClientConflict]), calls a [LogonBreaker] refused
// ([ErrLogonRejected], [ErrLogonUnverified]), and all other statuses are
// not retried.
//
// A failed CSRF token fetch ([ErrCSRFFetchFailed]) follows the status rule
// above, applied to the fetch's own status: retried only when the fetch
// was answered 502 or 503 (a gateway or an overloaded system in between,
// which can pass), never otherwise. A missing fetch path, a node that
// issues no token (a 2xx without one) or a fetch in the wrong client
// answers the same way on every attempt, and a fetch rejected with 401
// would cost another failed logon each time. A retry is safe: the
// mutating request was not executed (not sent, or refused by SAP's CSRF
// check before the re-fetch failed). [RetryMutating] still makes a single
// attempt unless RetryPolicy.Idempotent is set, because its fn is opaque;
// the rule takes effect there only with Idempotent, and in [Retry] /
// [RetryDo]. A fetch that failed without an answer (a transport error, a
// timeout) keeps the kind of that error, and Retryable treats it like any
// other call.
// It neither reads nor closes resp.Body and does not inspect application codes.
func Retryable(resp *http.Response, err error) bool {
	if err != nil {
		var fetchErr *onprem.FetchError
		if errors.As(err, &fetchErr) {
			// A CSRF token fetch answered without a token; see above.
			return resp == nil && (fetchErr.Status == http.StatusBadGateway ||
				fetchErr.Status == http.StatusServiceUnavailable)
		}
		kind, _ := ClassifyOnPremError(err)
		var netErr net.Error
		return resp == nil && kind == OnPremFailureTransport &&
			!errors.Is(err, ErrLogonUnverified) &&
			(!errors.As(err, &netErr) || !netErr.Timeout())
	}
	return resp != nil && (resp.StatusCode == http.StatusBadGateway ||
		resp.StatusCode == http.StatusServiceUnavailable)
}

// Retry calls fn for a read-only operation up to MaxAttempts times, using
// [Retryable] to decide whether to repeat it. For mutating operations use
// [RetryMutating] instead: fn is opaque, so Retry cannot infer retry safety.
// When the decision depends on the response body, use [RetryDo].
//
// Each invocation must rebuild its request body; an io.Reader is read-once.
// The final response and error are returned unchanged, and the caller owns
// that response body. Discarded bodies are closed before waiting. If ctx is
// done before a retry would start, Retry closes the discarded response and
// returns nil, ctx.Err(); a final outcome is never replaced by ctx.Err().
// fn must honor ctx so cancellation can interrupt an in-flight call.
//
// If fn reads the response body itself and that read fails, return the
// response together with the read error, not nil and the read error:
// [Retryable] retries an error only when there is no response, so
// (nil, readErr) turns, say, an HTTP 504 whose body was cut off into a
// retryable transport failure, and the retry starts a second upstream call
// next to one that may still be running. Better still, use [RetryDo] and
// classify the read failure yourself.
//
// Order the timeouts so that the innermost fires first: the per-call
// deadline on ctx < the service's on-premise timeout
// ([DefaultOnPremiseTimeout] unless set with [WithOnPremiseTimeout]) < the
// HTTP server's WriteTimeout. The caller's deadline is then reported as a
// timeout (and not retried), instead of the client seeing a different
// failure for the same slow call depending on which layer gave up first.
//
// HTTP 401/403 are not retried here; the service's cache/CSRF retries remain
// responsible for those cases.
func Retry(ctx context.Context, p RetryPolicy, fn func(context.Context) (*http.Response, error)) (*http.Response, error) {
	var resp *http.Response
	err := retryLoop(ctx, p, func(ctx context.Context) (bool, error) {
		var err error
		resp, err = fn(ctx)
		return Retryable(resp, err), err
	}, func() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		resp = nil
	})
	return resp, err
}

// RetryMutating is [Retry] for mutating operations, including calls to
// [Service.CallOnPremiseMutating]. Unless p.Idempotent is true, fn is called
// at most once regardless of MaxAttempts. An ambiguous transport failure
// may have applied the mutation already; only the caller can establish that
// repeating it is safe (for example, through an upstream idempotency key).
func RetryMutating(ctx context.Context, p RetryPolicy, fn func(context.Context) (*http.Response, error)) (*http.Response, error) {
	if !p.Idempotent {
		p.MaxAttempts = 1
	}
	return Retry(ctx, p, fn)
}

// RetryDo calls fn for a read-only operation up to MaxAttempts times and
// lets fn decide whether to repeat it. It is [Retry] for callers whose
// decision needs more than (resp, err), typically the response body: fn
// makes the call, reads and closes the body itself, keeps whatever it needs
// in variables it captures, and reports whether another attempt is worth
// making. [Retryable] is not consulted; fn may call it for the parts of its
// policy that match. For mutating operations use [RetryMutatingDo].
//
// Backoff, jitter, Clock and context handling are those of [Retry]:
//   - If ctx is done before the first attempt, fn is not called and
//     RetryDo returns ctx.Err().
//   - When fn returns retry == false, or on the last attempt whatever fn
//     returns, its error is returned unchanged, even if ctx was canceled
//     meanwhile.
//   - When fn asks for a retry and ctx is done before the next attempt
//     starts, RetryDo returns ctx.Err() and fn's error is discarded.
//
// On the last attempt the decision is ignored and fn's error is returned
// as-is, nil included. A fn that asks for a retry should therefore also
// return a non-nil error describing the failure, so an exhausted retry is
// not mistaken for success. Whenever RetryDo returns a non-nil error, treat
// anything fn captured as stale: after a requested retry is cut short by
// ctx, the captured values belong to the abandoned attempt. Since fn owns
// the body, nothing is closed for
// it: fn must close (or hand over) every body it receives, on every attempt.
// Each invocation must rebuild its request body, and fn must honor ctx.
//
// Never ask for a retry after a timeout (a client deadline or HTTP 504),
// whatever the body says: the upstream work may still be running, and a
// retry starts a second one next to it. If reading a body fails, decide
// from the status and the read error together; a read error on a 504 is
// still a timeout.
func RetryDo(ctx context.Context, p RetryPolicy, fn func(ctx context.Context) (retry bool, err error)) error {
	return retryLoop(ctx, p, fn, func() {})
}

// RetryMutatingDo is [RetryDo] for mutating operations. Unless p.Idempotent
// is true, fn is called at most once regardless of MaxAttempts and of what
// fn decides: a caller-defined decision cannot make a mutation repeat
// without the explicit opt-in that [RetryMutating] requires.
func RetryMutatingDo(ctx context.Context, p RetryPolicy, fn func(ctx context.Context) (retry bool, err error)) error {
	if !p.Idempotent {
		p.MaxAttempts = 1
	}
	return RetryDo(ctx, p, fn)
}

// retryLoop is the shared engine of Retry and RetryDo. call makes one
// attempt and reports whether to repeat it; discard releases the outcome
// of an attempt that will not be returned, before any wait.
func retryLoop(ctx context.Context, p RetryPolicy, call func(context.Context) (bool, error), discard func()) error {
	if p.MaxAttempts <= 0 {
		p.MaxAttempts = 2
	}
	if p.Backoff <= 0 {
		p.Backoff = 200 * time.Millisecond
	}
	after := time.After
	if p.Clock != nil {
		after = p.Clock.After
	}
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		retry, err := call(ctx)
		if attempt >= p.MaxAttempts || !retry {
			// A final outcome is returned as-is even if ctx was canceled
			// meanwhile: dropping a completed response would hide whether
			// the upstream call (possibly a mutation) actually succeeded.
			return err
		}
		discard()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		delay := p.Backoff/2 + time.Duration(rand.Int64N(int64(p.Backoff-p.Backoff/2)+1))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-after(delay):
		}
	}
}
