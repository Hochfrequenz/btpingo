package btpingo_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hochfrequenz/btpingo"
)

type retryClock struct {
	delays []time.Duration
	wait   func() <-chan time.Time
}

func (c *retryClock) After(d time.Duration) <-chan time.Time {
	c.delays = append(c.delays, d)
	if c.wait != nil {
		return c.wait()
	}
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

type retryBody struct {
	io.Reader
	closes int
}

func (b *retryBody) Close() error {
	b.closes++
	return nil
}

func TestRetryRules(t *testing.T) {
	transportErr := errors.New("connection reset")
	tests := []struct {
		name   string
		status int
		err    error
		retry  bool
	}{
		{name: "transport", err: transportErr, retry: true},
		{name: "wrapped transport", err: fmt.Errorf("call: %w", transportErr), retry: true},
		{name: "deadline", err: context.DeadlineExceeded},
		{name: "wrapped deadline", err: fmt.Errorf("call: %w", context.DeadlineExceeded)},
		{name: "network timeout", err: &net.DNSError{IsTimeout: true}},
		{name: "canceled", err: context.Canceled},
		{name: "wrapped canceled", err: fmt.Errorf("call: %w", context.Canceled)},
		{name: "destination", err: btpingo.ErrDestinationNotFound},
		{name: "wrapped destination", err: fmt.Errorf("call: %w", btpingo.ErrDestinationNotFound)},
		{name: "oversized", err: btpingo.ErrOnPremResponseTooLarge},
		{name: "wrapped oversized", err: fmt.Errorf("call: %w", btpingo.ErrOnPremResponseTooLarge)},
		{name: "nil result"},
		{name: "response with transport error", status: 502, err: transportErr},
		{name: "response with deadline", status: 503, err: context.DeadlineExceeded},
	}
	// Exhaustively check statuses, not just a selection of common failures.
	for status := 100; status <= 599; status++ {
		tests = append(tests, struct {
			name   string
			status int
			err    error
			retry  bool
		}{
			name: fmt.Sprintf("HTTP %d", status), status: status,
			retry: status == 502 || status == 503,
		})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var resp *http.Response
			body := &retryBody{Reader: strings.NewReader(`{"error":{"code":"application_error"}}`)}
			if tt.status != 0 {
				resp = &http.Response{StatusCode: tt.status, Body: body}
			}
			if got := btpingo.Retryable(resp, tt.err); got != tt.retry {
				t.Fatalf("Retryable = %v, want %v", got, tt.retry)
			}
			if body.closes != 0 {
				t.Fatal("Retryable closed body")
			}
			clock := &retryClock{}
			calls := 0
			gotResp, gotErr := btpingo.Retry(context.Background(), btpingo.RetryPolicy{Clock: clock}, func(context.Context) (*http.Response, error) {
				calls++
				return resp, tt.err
			})
			wantCalls := 1
			if tt.retry {
				wantCalls = 2
			}
			if calls != wantCalls || len(clock.delays) != wantCalls-1 {
				t.Fatalf("calls = %d, waits = %d; want %d calls", calls, len(clock.delays), wantCalls)
			}
			if gotResp != resp || gotErr != tt.err {
				t.Fatal("final result was not preserved")
			}
			wantCloses := 0
			if resp != nil && tt.retry {
				wantCloses = 1
			}
			if body.closes != wantCloses {
				t.Fatalf("body closed %d times, want %d", body.closes, wantCloses)
			}
			for _, d := range clock.delays {
				if d < 100*time.Millisecond || d > 200*time.Millisecond {
					t.Fatalf("default jitter outside 100–200ms: %s", d)
				}
			}
		})
	}
}

func TestRetryAttempts(t *testing.T) {
	for _, attempts := range []int{-1, 0, 1, 2, 4} {
		t.Run(fmt.Sprint(attempts), func(t *testing.T) {
			clock := &retryClock{}
			calls := 0
			wantCalls := attempts
			if attempts <= 0 {
				wantCalls = 2
			}
			resp, err := btpingo.Retry(context.Background(), btpingo.RetryPolicy{
				MaxAttempts: attempts, Backoff: time.Second, Clock: clock,
			}, func(context.Context) (*http.Response, error) {
				calls++
				return nil, io.ErrUnexpectedEOF
			})
			if resp != nil || err != io.ErrUnexpectedEOF || calls != wantCalls || len(clock.delays) != wantCalls-1 {
				t.Fatalf("result = %v, %v; calls = %d, waits = %d", resp, err, calls, len(clock.delays))
			}
			for _, d := range clock.delays {
				if d < time.Second/2 || d > time.Second {
					t.Fatalf("custom jitter outside 0.5–1s: %s", d)
				}
			}
		})
	}
}

func TestRetryRebuildsBodyAndPreservesFinalResponse(t *testing.T) {
	clock := &retryClock{}
	discarded := &retryBody{Reader: strings.NewReader("unavailable")}
	finalBody := &retryBody{Reader: strings.NewReader("ok")}
	final := &http.Response{StatusCode: http.StatusOK, Body: finalBody}
	t.Cleanup(func() {
		if err := final.Body.Close(); err != nil {
			t.Errorf("close final response body: %v", err)
		}
	})
	calls := 0
	type retryContextKey struct{}
	ctx := context.WithValue(context.Background(), retryContextKey{}, "request")
	resp, err := btpingo.Retry(ctx, btpingo.RetryPolicy{MaxAttempts: 4, Clock: clock}, func(gotCtx context.Context) (*http.Response, error) {
		if gotCtx != ctx {
			t.Fatal("callback context changed")
		}
		req, reqErr := http.NewRequestWithContext(gotCtx, http.MethodGet, "http://example.test", strings.NewReader("fresh body"))
		if reqErr != nil {
			t.Fatal(reqErr)
		}
		body, readErr := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if readErr != nil || string(body) != "fresh body" {
			t.Fatalf("request body = %q, %v", body, readErr)
		}
		calls++
		if calls == 1 {
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: discarded}, nil
		}
		if discarded.closes != 1 {
			t.Fatal("discarded body was not closed before retry")
		}
		return final, nil
	})
	if err != nil || resp != final || calls != 2 || len(clock.delays) != 1 || finalBody.closes != 0 {
		t.Fatalf("result = %v, %v; calls = %d", resp, err, calls)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "ok" {
		t.Fatalf("final body = %q, %v", body, err)
	}
}

// Phase names shared by the cancellation tests.
const (
	phaseBeforeCall = "before call"
	phaseDuringCall = "during call"
	phaseDuringWait = "during wait"
	phaseReadyClock = "ready clock"
	phaseFinalCall  = "during final call"
)

// cancelWaits is the number of backoff waits a cancellation phase may start:
// only a phase that reaches the wait starts one; a context canceled before
// or during a call must be noticed before the timer is armed.
func cancelWaits(phase string) int {
	if phase == phaseDuringWait || phase == phaseReadyClock {
		return 1
	}
	return 0
}

func TestRetryCancellation(t *testing.T) {
	const duringSuccess = "during successful call"
	for _, phase := range []string{phaseBeforeCall, phaseDuringCall, duringSuccess, phaseDuringWait, phaseReadyClock} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clock := &retryClock{}
			body := &retryBody{}
			calls := 0
			if phase == phaseBeforeCall {
				cancel()
			}
			clock.wait = func() <-chan time.Time {
				if body.closes != 1 {
					t.Fatal("body not closed before wait")
				}
				cancel()
				ch := make(chan time.Time, 1)
				if phase == phaseReadyClock {
					ch <- time.Time{}
				}
				return ch
			}
			resp, err := btpingo.Retry(ctx, btpingo.RetryPolicy{Clock: clock}, func(context.Context) (*http.Response, error) {
				calls++
				status := http.StatusServiceUnavailable
				if phase == duringSuccess {
					status = http.StatusOK
				}
				if phase == phaseDuringCall || phase == duringSuccess {
					cancel()
				}
				return &http.Response{StatusCode: status, Body: body}, nil
			})
			wantCalls := 1
			if phase == phaseBeforeCall {
				wantCalls = 0
			}
			if phase == duringSuccess {
				// A final (non-retryable) outcome is returned unchanged and its body left open.
				if resp == nil || resp.StatusCode != http.StatusOK || err != nil || calls != 1 || body.closes != 0 {
					t.Fatalf("result = %v, %v; calls = %d, closes = %d", resp, err, calls, body.closes)
				}
				return
			}
			if resp != nil || err != context.Canceled || calls != wantCalls || body.closes != wantCalls {
				t.Fatalf("result = %v, %v; calls = %d, closes = %d", resp, err, calls, body.closes)
			}
			if wantWaits := cancelWaits(phase); len(clock.delays) != wantWaits {
				t.Fatalf("waits = %d, want %d", len(clock.delays), wantWaits)
			}
		})
	}
}

func TestRetryExpiredContext(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Time{})
	defer cancel()
	clock := &retryClock{}
	resp, err := btpingo.Retry(ctx, btpingo.RetryPolicy{Clock: clock}, func(context.Context) (*http.Response, error) {
		t.Fatal("callback invoked despite expired context")
		return nil, nil
	})
	if resp != nil || err != context.DeadlineExceeded || len(clock.delays) != 0 {
		t.Fatalf("result = %v, %v; waits = %d", resp, err, len(clock.delays))
	}
}

func TestRetryMutating(t *testing.T) {
	for _, idempotent := range []bool{false, true} {
		for _, status := range []int{0, 502, 503, 504, 403} {
			t.Run(fmt.Sprintf("idempotent=%v/status=%d", idempotent, status), func(t *testing.T) {
				clock := &retryClock{}
				calls := 0
				resp, err := btpingo.RetryMutating(context.Background(), btpingo.RetryPolicy{
					Idempotent: idempotent, Clock: clock,
				}, func(context.Context) (*http.Response, error) {
					calls++
					if status == 0 {
						return nil, io.ErrUnexpectedEOF
					}
					return &http.Response{StatusCode: status}, nil
				})
				wantCalls := 1
				if idempotent && (status == 0 || status == 502 || status == 503) {
					wantCalls = 2
				}
				if calls != wantCalls || len(clock.delays) != wantCalls-1 {
					t.Fatalf("calls = %d, waits = %d; want %d calls", calls, len(clock.delays), wantCalls)
				}
				if status == 0 {
					if resp != nil || err != io.ErrUnexpectedEOF {
						t.Fatalf("result = %v, %v", resp, err)
					}
				} else if err != nil || resp == nil || resp.StatusCode != status {
					t.Fatalf("result = %v, %v", resp, err)
				}
			})
		}
	}
}

// bodyPolicy is the kind of body-dependent decision RetryDo exists for: a
// 502/503 carrying an application error code is final, one without (a
// gateway) is retried; a 504 or an unreadable 504 body is never retried.
// It reads and closes the body and hands the bytes back to the caller.
func bodyPolicy(resp *http.Response) (body []byte, retry bool, err error) {
	defer func() { _ = resp.Body.Close() }()
	body, readErr := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusGatewayTimeout {
		return nil, false, fmt.Errorf("gateway timeout (body read: %w)", readErr)
	}
	if readErr != nil {
		return nil, false, readErr
	}
	if resp.StatusCode == http.StatusBadGateway || resp.StatusCode == http.StatusServiceUnavailable {
		if strings.Contains(string(body), `"code"`) {
			return body, false, fmt.Errorf("application error %d: %s", resp.StatusCode, body)
		}
		return body, true, fmt.Errorf("upstream %d", resp.StatusCode)
	}
	return body, false, nil
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestRetryDoBodyDependentDecision(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      io.Reader
		wantCalls int
	}{
		{name: "gateway 502 without code", status: 502, body: strings.NewReader("<html>bad gateway</html>"), wantCalls: 2},
		{name: "gateway 503 without code", status: 503, body: strings.NewReader(""), wantCalls: 2},
		{name: "application 503 with code", status: 503, body: strings.NewReader(`{"error":{"code":"locked"}}`), wantCalls: 1},
		{name: "504", status: 504, body: strings.NewReader(""), wantCalls: 1},
		{name: "504 with unreadable body", status: 504, body: failingReader{}, wantCalls: 1},
		{name: "200", status: 200, body: strings.NewReader("ok"), wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clock := &retryClock{}
			var bodies []*retryBody
			var lastBody []byte
			err := btpingo.RetryDo(context.Background(), btpingo.RetryPolicy{MaxAttempts: 3, Clock: clock}, func(context.Context) (bool, error) {
				// The first attempt answers tt's outcome; any retry answers 200.
				resp := &http.Response{StatusCode: tt.status, Body: &retryBody{Reader: tt.body}}
				if len(bodies) > 0 {
					resp = &http.Response{StatusCode: http.StatusOK, Body: &retryBody{Reader: strings.NewReader("second attempt")}}
				}
				b := resp.Body.(*retryBody)
				bodies = append(bodies, b)
				body, retry, err := bodyPolicy(resp)
				lastBody = body // captured, so the caller can use it after RetryDo
				return retry, err
			})
			if len(bodies) != tt.wantCalls || len(clock.delays) != tt.wantCalls-1 {
				t.Fatalf("calls = %d, waits = %d; want %d calls", len(bodies), len(clock.delays), tt.wantCalls)
			}
			for i, b := range bodies {
				if b.closes != 1 {
					t.Fatalf("body %d closed %d times, want exactly once (by fn; RetryDo leaves bodies to fn)", i, b.closes)
				}
			}
			switch {
			case tt.wantCalls == 2:
				if err != nil || string(lastBody) != "second attempt" {
					t.Fatalf("result = %v, body %q", err, lastBody)
				}
			case tt.status == http.StatusOK:
				if err != nil || string(lastBody) != "ok" {
					t.Fatalf("result = %v, body %q", err, lastBody)
				}
			default:
				if err == nil {
					t.Fatal("final failure lost")
				}
				if tt.status == http.StatusServiceUnavailable && !strings.Contains(string(lastBody), "locked") {
					t.Fatalf("application error body not available to the caller: %q", lastBody)
				}
			}
		})
	}
}

func TestRetryDoReturnsFinalErrorUnchanged(t *testing.T) {
	sentinel := errors.New("still unavailable")
	for _, attempts := range []int{-1, 0, 1, 3} {
		t.Run(fmt.Sprint(attempts), func(t *testing.T) {
			clock := &retryClock{}
			calls := 0
			err := btpingo.RetryDo(context.Background(), btpingo.RetryPolicy{MaxAttempts: attempts, Backoff: time.Second, Clock: clock}, func(context.Context) (bool, error) {
				calls++
				return true, sentinel
			})
			wantCalls := attempts
			if attempts <= 0 {
				wantCalls = 2
			}
			if err != sentinel || calls != wantCalls || len(clock.delays) != wantCalls-1 {
				t.Fatalf("err = %v, calls = %d, waits = %d", err, calls, len(clock.delays))
			}
			for _, d := range clock.delays {
				if d < time.Second/2 || d > time.Second {
					t.Fatalf("jitter outside 0.5–1s: %s", d)
				}
			}
		})
	}
}

func TestRetryDoCancellation(t *testing.T) {
	final := errors.New("final")
	for _, phase := range []string{phaseBeforeCall, phaseDuringCall, phaseFinalCall, phaseDuringWait, phaseReadyClock} {
		t.Run(phase, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if phase == phaseBeforeCall {
				cancel()
			}
			clock := &retryClock{wait: func() <-chan time.Time {
				cancel()
				ch := make(chan time.Time, 1)
				if phase == phaseReadyClock {
					ch <- time.Time{}
				}
				return ch
			}}
			calls := 0
			err := btpingo.RetryDo(ctx, btpingo.RetryPolicy{Clock: clock}, func(context.Context) (bool, error) {
				calls++
				switch phase {
				case phaseFinalCall:
					cancel()
					return false, final
				case phaseDuringCall:
					cancel()
				}
				return true, errors.New("retry me")
			})
			switch phase {
			case phaseBeforeCall:
				if err != context.Canceled || calls != 0 {
					t.Fatalf("err = %v, calls = %d", err, calls)
				}
			case phaseFinalCall:
				if err != final || calls != 1 {
					t.Fatalf("final outcome replaced: err = %v, calls = %d", err, calls)
				}
			default:
				if err != context.Canceled || calls != 1 {
					t.Fatalf("err = %v, calls = %d", err, calls)
				}
			}
			if wantWaits := cancelWaits(phase); len(clock.delays) != wantWaits {
				t.Fatalf("waits = %d, want %d", len(clock.delays), wantWaits)
			}
		})
	}
}

func TestRetryMutatingDo(t *testing.T) {
	for _, idempotent := range []bool{false, true} {
		t.Run(fmt.Sprintf("idempotent=%v", idempotent), func(t *testing.T) {
			clock := &retryClock{}
			calls := 0
			err := btpingo.RetryMutatingDo(context.Background(), btpingo.RetryPolicy{
				MaxAttempts: 5, Idempotent: idempotent, Clock: clock,
			}, func(context.Context) (bool, error) {
				calls++
				return true, io.ErrUnexpectedEOF
			})
			wantCalls := 1
			if idempotent {
				wantCalls = 5
			}
			if err != io.ErrUnexpectedEOF || calls != wantCalls || len(clock.delays) != wantCalls-1 {
				t.Fatalf("err = %v, calls = %d, waits = %d; want %d calls", err, calls, len(clock.delays), wantCalls)
			}
		})
	}
}
