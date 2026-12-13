package btpingo_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hochfrequenz/btpingo"
)

// sapDefaultFailsToUserLock is SAP's documented default for the profile
// parameter login/fails_to_user_lock: the 5th failed logon locks the user.
const sapDefaultFailsToUserLock = 5

const dest = "MY_DESTINATION"

// scriptCaller is a one-method fake that answers call n (from 1) with
// reply(n).
type scriptCaller struct {
	calls           atomic.Int32
	lastDeadline    atomic.Int64 // unix nanos of the last call's deadline, 0 = none
	cancelledDuring atomic.Int32 // calls whose context was cancelled while onCall ran
	onCall          func()
	reply           func(n int) (*http.Response, error)
}

func (s *scriptCaller) CallOnPremise(ctx context.Context, _, _, _ string, _ http.Header, _ io.Reader) (*http.Response, error) {
	if dl, ok := ctx.Deadline(); ok {
		s.lastDeadline.Store(dl.UnixNano())
	} else {
		s.lastDeadline.Store(0)
	}
	n := int(s.calls.Add(1))
	if s.onCall != nil {
		s.onCall()
		if ctx.Err() != nil {
			s.cancelledDuring.Add(1)
		}
	}
	return s.reply(n)
}

func replies(f func(n int) (*http.Response, error)) *scriptCaller {
	return &scriptCaller{reply: f}
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *testClock { return &testClock{t: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)} }

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// answer builds a response; challenge adds the WWW-Authenticate header
// that Origin401 reads as "the on-prem system answered".
func answer(status int, challenge bool) (*http.Response, error) {
	h := http.Header{}
	if challenge {
		h.Set("WWW-Authenticate", `Basic realm="SAP"`)
	}
	return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader("<html></html>"))}, nil
}

func ok(int) (*http.Response, error)       { return answer(200, false) }
func rejected(int) (*http.Response, error) { return answer(401, true) }
func proxy401(int) (*http.Response, error) { return answer(401, false) }
func refused(int) (*http.Response, error)  { return nil, errors.New("connection refused") }

// pause403 is a product verdict: an (uncoded) 403 pauses.
func pause403(resp *http.Response) btpingo.Verdict {
	if resp.StatusCode == http.StatusForbidden {
		return btpingo.VerdictPaused
	}
	return btpingo.DefaultVerdict(resp)
}

type rig struct {
	b   *btpingo.LogonBreaker
	c   btpingo.OnPremCaller
	s   *scriptCaller
	clk *testClock
}

func newRig(s *scriptCaller, interval time.Duration, opts ...btpingo.BreakerOption) *rig {
	clk := newClock()
	b := btpingo.NewLogonBreaker(append([]btpingo.BreakerOption{
		btpingo.WithBreakerInterval(interval), btpingo.WithBreakerNow(clk.now),
	}, opts...)...)
	return &rig{b: b, c: b.Wrap(s), s: s, clk: clk}
}

// call makes one call and closes its body.
func (r *rig) call(ctx context.Context) error {
	resp, err := r.c.CallOnPremise(ctx, dest, http.MethodGet, "/x", nil, nil)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

func (r *rig) callN(n int, step time.Duration) {
	for i := 0; i < n; i++ {
		r.clk.advance(step)
		_ = r.call(context.Background())
	}
}

func (r *rig) wantCalls(t *testing.T, want int) {
	t.Helper()
	if got := int(r.s.calls.Load()); got != want {
		t.Fatalf("on-prem calls = %d, want %d", got, want)
	}
}

func (r *rig) wantState(t *testing.T, want btpingo.BreakerState) {
	t.Helper()
	if got := r.b.State(dest); got != want {
		t.Fatalf("state = %v, want %v", got, want)
	}
}

// captureLogs routes slog to a buffer for one test (not parallel-safe).
func captureLogs(t *testing.T) *logBuf {
	t.Helper()
	lb := &logBuf{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(lb, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return lb
}

type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func Test_Breaker_Defaults(t *testing.T) {
	if btpingo.DefaultBreakerLatchAfter != 1 {
		t.Fatalf("DefaultBreakerLatchAfter = %d, the documented default is 1", btpingo.DefaultBreakerLatchAfter)
	}
	if 1+btpingo.DefaultBreakerLatchAfter >= sapDefaultFailsToUserLock || 3+btpingo.DefaultBreakerLatchAfter >= sapDefaultFailsToUserLock {
		t.Fatal("the default latch must keep 1 + L and 3 + L below SAP's default of 5")
	}
	if btpingo.DefaultBreakerInterval != 15*time.Minute {
		t.Fatalf("DefaultBreakerInterval = %v", btpingo.DefaultBreakerInterval)
	}
	// WithBreakerLatchAfter below 1 resets to the default: one probe latches.
	r := newRig(replies(rejected), time.Minute, btpingo.WithBreakerLatchAfter(0))
	r.callN(10, time.Minute)
	r.wantCalls(t, 2)
	r.wantState(t, btpingo.BreakerLatched)
}

func Test_Breaker_AlwaysRejectedReachesTheSystemOnce(t *testing.T) {
	r := newRig(replies(rejected), 15*time.Minute)
	for i := 0; i < 50; i++ {
		_ = r.call(context.Background())
	}
	r.wantCalls(t, 1)
	if err := r.call(context.Background()); !errors.Is(err, btpingo.ErrLogonRejected) {
		t.Fatalf("err = %v, want ErrLogonRejected", err)
	}
	r.wantState(t, btpingo.BreakerOpen)
}

func Test_Breaker_DefaultVerdictDoesNotPauseOn403(t *testing.T) {
	r := newRig(replies(func(int) (*http.Response, error) { return answer(403, false) }), time.Minute)
	r.callN(5, 0)
	r.wantCalls(t, 5)
	r.wantState(t, btpingo.BreakerUnverified)
}

func Test_Breaker_NonVerdictAnswersDoNotOpen(t *testing.T) {
	for _, status := range []int{400, 404, 500, 502, 503} {
		r := newRig(replies(func(int) (*http.Response, error) { return answer(status, true) }), time.Minute)
		r.callN(5, 0) // an answer with no verdict leaves no gap
		r.wantCalls(t, 5)
		if r.b.Paused(dest) != nil {
			t.Fatalf("%d: paused", status)
		}
	}
}

func Test_Breaker_ProbeAfterIntervalClosesOnSuccess(t *testing.T) {
	r := newRig(replies(func(n int) (*http.Response, error) {
		if n == 1 {
			return rejected(n)
		}
		return ok(n)
	}), 15*time.Minute)
	_ = r.call(context.Background())
	r.clk.advance(14 * time.Minute)
	if err := r.call(context.Background()); !errors.Is(err, btpingo.ErrLogonRejected) {
		t.Fatalf("before the interval: %v", err)
	}
	if !errors.Is(r.b.Paused(dest), btpingo.ErrLogonRejected) {
		t.Fatal("Paused must report the refusal")
	}
	r.wantCalls(t, 1)
	r.clk.advance(time.Minute)
	if err := r.b.Paused(dest); err != nil {
		t.Fatalf("Paused must be nil once a probe is due: %v", err)
	}
	if err := r.call(context.Background()); err != nil {
		t.Fatalf("probe: %v", err)
	}
	r.wantState(t, btpingo.BreakerClosed)
	r.callN(3, 0)
	r.wantCalls(t, 5)
}

func Test_Breaker_OnlyOneProbeRunsAtATime(t *testing.T) {
	release := make(chan struct{})
	arrived := make(chan struct{}, 8)
	r := newRig(replies(func(n int) (*http.Response, error) {
		if n == 1 {
			return rejected(n)
		}
		arrived <- struct{}{}
		<-release
		return ok(n)
	}), time.Minute)
	_ = r.call(context.Background())
	r.clk.advance(time.Minute)
	done := make(chan struct{})
	go func() { _ = r.call(context.Background()); close(done) }()
	<-arrived
	for i := 0; i < 5; i++ {
		if err := r.call(context.Background()); !errors.Is(err, btpingo.ErrLogonRejected) {
			t.Fatalf("a second caller must not probe: %v", err)
		}
	}
	if !errors.Is(r.b.Paused(dest), btpingo.ErrLogonRejected) {
		t.Fatal("Paused while the probe runs")
	}
	close(release)
	<-done
	r.wantCalls(t, 2)
}

func Test_Breaker_ProxyUnauthorizedOpensOnlyAfterThreeInARow(t *testing.T) {
	r := newRig(replies(proxy401), time.Minute)
	r.callN(2, 0)
	if r.b.Paused(dest) != nil {
		t.Fatal("two proxy 401s must not open")
	}
	r.callN(1, 0)
	r.wantState(t, btpingo.BreakerOpen)
}

func Test_Breaker_AnswerBetweenProxyUnauthorizedResetsTheRun(t *testing.T) {
	seq := []int{401, 401, 200, 401, 401}
	r := newRig(replies(func(n int) (*http.Response, error) {
		if seq[n-1] == 200 {
			return ok(n)
		}
		return proxy401(n)
	}), time.Minute)
	r.callN(len(seq), 0)
	r.wantState(t, btpingo.BreakerClosed)
}

func Test_Breaker_ConcurrentProxyUnauthorizedCountOnce(t *testing.T) {
	const n = 6
	arrived := make(chan struct{}, n)
	release := make(chan struct{})
	r := newRig(replies(func(k int) (*http.Response, error) {
		if k == 1 {
			return ok(k) // verifies the logon
		}
		if k <= n+1 {
			arrived <- struct{}{}
			<-release
		}
		return proxy401(k)
	}), time.Minute)
	if err := r.call(context.Background()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = r.call(context.Background()) }()
	}
	for i := 0; i < n; i++ {
		<-arrived
	}
	close(release)
	wg.Wait()
	r.wantState(t, btpingo.BreakerClosed) // six on one stale bearer are one
	r.callN(1, 0)
	r.wantState(t, btpingo.BreakerClosed)
	r.callN(1, 0)
	r.wantState(t, btpingo.BreakerOpen) // the third counted one in a row
}

func Test_Breaker_LatchesAtTheFirstRejectedProbe(t *testing.T) {
	logs := captureLogs(t)
	r := newRig(replies(rejected), time.Minute)
	_ = r.call(context.Background()) // opens
	r.clk.advance(time.Minute)
	_ = r.call(context.Background()) // the one probe, rejected: latches
	for i := 0; i < 5; i++ {
		r.clk.advance(24 * time.Hour)
		if err := r.call(context.Background()); !errors.Is(err, btpingo.ErrLogonRejected) {
			t.Fatalf("latched breaker must refuse: %v", err)
		}
	}
	r.wantCalls(t, 1+btpingo.DefaultBreakerLatchAfter)
	r.wantState(t, btpingo.BreakerLatched)
	if !errors.Is(r.b.Paused(dest), btpingo.ErrLogonRejected) {
		t.Fatal("latched must be paused")
	}
	out := logs.String()
	if n := strings.Count(out, "logon breaker latched"); n != 1 {
		t.Fatalf("latch lines = %d\n%s", n, out)
	}
	if strings.Contains(out, "level=WARN") || !strings.Contains(out, "level=ERROR") {
		t.Fatalf("ERROR/INFO only:\n%s", out)
	}
}

// The documented bound from startup, against SAP's default threshold: a
// start with a wrong password and one restart before it is fixed stay
// below it.
func Test_Breaker_StartupBoundStaysBelowSAPDefaultAcrossOneRestart(t *testing.T) {
	var failed atomic.Int32
	for start := 0; start < 2; start++ {
		r := newRig(replies(func(n int) (*http.Response, error) { failed.Add(1); return rejected(n) }), time.Minute)
		r.callN(50, time.Minute)
		r.wantState(t, btpingo.BreakerLatched)
	}
	if got := failed.Load(); got != 4 || got >= sapDefaultFailsToUserLock {
		t.Fatalf("failed logons over two starts = %d, want 2 x (1 + 1) = 4 < %d", got, sapDefaultFailsToUserLock)
	}
}

// Stripped challenges: three proxy-looking 401s open, one probe latches.
func Test_Breaker_StrippedChallengeBoundStaysBelowSAPDefault(t *testing.T) {
	r := newRig(replies(proxy401), time.Minute)
	r.callN(50, time.Minute)
	r.wantState(t, btpingo.BreakerLatched)
	if got := int(r.s.calls.Load()); got != 3+btpingo.DefaultBreakerLatchAfter || got >= sapDefaultFailsToUserLock {
		t.Fatalf("failed logons = %d, want 3 + 1 = 4 < %d", got, sapDefaultFailsToUserLock)
	}
}

// A challenged 401 opens, then the probe's challenge is stripped: it must
// still count, or one probe per BreakerProbeRetryCap would get through.
func Test_Breaker_StrippedChallengeOnTheProbeLatches(t *testing.T) {
	r := newRig(replies(func(n int) (*http.Response, error) { return answer(401, n == 1) }), 15*time.Minute)
	r.callN(50, time.Minute)
	r.wantState(t, btpingo.BreakerLatched)
	r.wantCalls(t, 2)
}

func Test_Breaker_ProxyUnauthorizedOnTheProbeLatchesAPausedBreaker(t *testing.T) {
	logs := captureLogs(t)
	r := newRig(replies(func(n int) (*http.Response, error) {
		if n == 1 {
			return answer(403, false)
		}
		return proxy401(n)
	}), 15*time.Minute, btpingo.WithBreakerVerdict(pause403))
	_ = r.call(context.Background()) // 403: opens
	r.wantState(t, btpingo.BreakerOpen)
	r.clk.advance(15 * time.Minute)
	_ = r.call(context.Background()) // probe: proxy-looking 401
	r.wantState(t, btpingo.BreakerLatched)
	if strings.Contains(logs.String(), "not counted") {
		t.Fatalf("a counted proxy 401 must not log that it is not counted\n%s", logs.String())
	}
}

func Test_Breaker_RaisedLatchCountsConsecutiveRejectedProbes(t *testing.T) {
	const latch = 5
	logs := captureLogs(t)
	r := newRig(replies(rejected), time.Minute, btpingo.WithBreakerLatchAfter(latch))
	_ = r.call(context.Background())
	r.clk.advance(30 * time.Second)
	_ = r.call(context.Background()) // not due
	r.wantCalls(t, 1)
	r.clk.advance(30 * time.Second)
	r.callN(latch, time.Minute)
	r.wantCalls(t, 1+latch)
	r.callN(5, 24*time.Hour)
	r.wantCalls(t, 1+latch)
	r.wantState(t, btpingo.BreakerLatched)
	out := logs.String()
	if n := strings.Count(out, "consecutive_rejected_probes="); n != latch-1 {
		t.Fatalf("stays-open lines = %d, want %d\n%s", n, latch-1, out)
	}
	if !strings.Contains(out, "latches_after=5") {
		t.Fatalf("missing latches_after\n%s", out)
	}
}

func Test_Breaker_AcceptedProbeResetsTheRejectedProbeCount(t *testing.T) {
	var accept atomic.Bool
	r := newRig(replies(func(n int) (*http.Response, error) {
		if accept.Load() {
			return ok(n)
		}
		return rejected(n)
	}), time.Minute, btpingo.WithBreakerLatchAfter(3))
	_ = r.call(context.Background())
	r.callN(2, time.Minute) // two rejected probes
	accept.Store(true)
	r.callN(1, time.Minute) // accepted: closes
	r.wantState(t, btpingo.BreakerClosed)
	accept.Store(false)
	_ = r.call(context.Background()) // opens again
	r.callN(2, time.Minute)
	r.wantState(t, btpingo.BreakerOpen) // the count restarted
	r.callN(1, time.Minute)
	r.wantState(t, btpingo.BreakerLatched)
}

func Test_Breaker_PausedVerdictPausesButNeverLatches(t *testing.T) {
	logs := captureLogs(t)
	r := newRig(replies(func(int) (*http.Response, error) { return answer(403, false) }), time.Minute, btpingo.WithBreakerVerdict(pause403))
	_ = r.call(context.Background())
	r.wantCalls(t, 1)
	r.callN(5, time.Minute)
	r.wantCalls(t, 6) // one probe per interval, forever
	r.wantState(t, btpingo.BreakerOpen)
	if out := logs.String(); strings.Contains(out, "latched") || !strings.Contains(out, "not a failed logon") {
		t.Fatalf("logs:\n%s", out)
	}
}

func Test_Breaker_PausedProbeDoesNotAddToTheLatchCount(t *testing.T) {
	var status atomic.Int32
	status.Store(401)
	r := newRig(replies(func(int) (*http.Response, error) {
		return answer(int(status.Load()), status.Load() == 401)
	}), time.Minute, btpingo.WithBreakerLatchAfter(3), btpingo.WithBreakerVerdict(pause403))
	_ = r.call(context.Background()) // opens
	r.callN(2, time.Minute)          // two rejected probes
	status.Store(403)
	r.callN(10, time.Minute)
	r.wantState(t, btpingo.BreakerOpen)
	status.Store(401)
	r.callN(1, time.Minute)
	r.wantState(t, btpingo.BreakerLatched)
}

// The logon was fine, then the password goes bad while N calls are in
// flight: each is a failed logon, N + L in total. N = 8 is past the safe
// range on purpose: the test pins the arithmetic, not safety.
func Test_Breaker_InFlightCallsEachCostAFailedLogon(t *testing.T) {
	const n = 8
	var failed atomic.Int32
	arrived := make(chan struct{}, n)
	release := make(chan struct{})
	r := newRig(replies(func(k int) (*http.Response, error) {
		if k == 1 {
			return ok(k)
		}
		if k <= n+1 {
			arrived <- struct{}{}
			<-release
		}
		failed.Add(1)
		return rejected(k)
	}), time.Minute)
	if err := r.call(context.Background()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = r.call(context.Background()) }()
	}
	for i := 0; i < n; i++ {
		<-arrived
	}
	close(release)
	wg.Wait()
	r.callN(10, time.Minute)
	if got := int(failed.Load()); got != n+btpingo.DefaultBreakerLatchAfter {
		t.Fatalf("failed logons = %d, want N + L = %d", got, n+btpingo.DefaultBreakerLatchAfter)
	}
	r.wantState(t, btpingo.BreakerLatched)
}

func Test_Breaker_PanickingProbeFreesTheSlot(t *testing.T) {
	r := newRig(replies(func(n int) (*http.Response, error) {
		switch n {
		case 1:
			return rejected(n)
		case 2:
			panic("boom")
		}
		return ok(n)
	}), time.Minute)
	_ = r.call(context.Background())
	r.clk.advance(time.Minute)
	func() {
		defer func() { _ = recover() }()
		_ = r.call(context.Background())
	}()
	if err := r.call(context.Background()); !errors.Is(err, btpingo.ErrLogonRejected) {
		t.Fatalf("a probe that learned nothing must not be retried at once: %v", err)
	}
	r.clk.advance(time.Minute)
	if err := r.call(context.Background()); err != nil {
		t.Fatalf("next call must be the probe again: %v", err)
	}
}

func Test_Breaker_ProbeThatLearnedNothingBacksOff(t *testing.T) {
	for name, tc := range map[string]struct{ interval, wait time.Duration }{
		"long interval is capped": {15 * time.Minute, btpingo.BreakerProbeRetryCap},
		"short interval is kept":  {20 * time.Second, 20 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(replies(func(n int) (*http.Response, error) {
				if n == 1 {
					return rejected(n)
				}
				return refused(n)
			}), tc.interval)
			_ = r.call(context.Background())
			r.clk.advance(tc.interval)
			_ = r.call(context.Background()) // probe, transport error
			r.callN(10, 0)
			r.wantCalls(t, 2)
			r.wantState(t, btpingo.BreakerOpen)
			r.callN(1, tc.wait)
			r.wantCalls(t, 3)
		})
	}
}

func Test_Breaker_ProbeAndVerifierSurviveACancelledCaller(t *testing.T) {
	for name, opener := range map[string]bool{"verifier": false, "probe": true} {
		t.Run(name, func(t *testing.T) {
			r := newRig(replies(func(n int) (*http.Response, error) {
				if opener && n == 1 {
					return rejected(n)
				}
				return ok(n)
			}), time.Minute)
			if opener {
				_ = r.call(context.Background())
				r.clk.advance(time.Minute)
			}
			ctx, cancel := context.WithCancel(context.Background())
			r.s.onCall = cancel // the client hangs up mid-call
			if err := r.call(ctx); err != nil {
				t.Fatal(err)
			}
			if r.s.cancelledDuring.Load() != 0 {
				t.Fatal("the call's context was cancelled with its caller's")
			}
			r.wantState(t, btpingo.BreakerClosed)
		})
	}
}

func Test_Breaker_DetachedCallKeepsTheCallersDeadline(t *testing.T) {
	r := newRig(replies(ok), time.Minute, btpingo.WithBreakerCallTimeout(7*time.Second))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	if err := r.call(ctx); err != nil { // the verifier
		t.Fatal(err)
	}
	if dl := time.Unix(0, r.s.lastDeadline.Load()); r.s.lastDeadline.Load() == 0 || dl.After(start.Add(2100*time.Millisecond)) {
		t.Fatalf("verifier lost the caller's 2s deadline: %v from %v", dl, start)
	}
	// Without a caller deadline the call timeout bounds it.
	r2 := newRig(replies(ok), time.Minute, btpingo.WithBreakerCallTimeout(7*time.Second))
	start = time.Now()
	if err := r2.call(context.Background()); err != nil {
		t.Fatal(err)
	}
	if dl := time.Unix(0, r2.s.lastDeadline.Load()); r2.s.lastDeadline.Load() == 0 || dl.After(start.Add(7500*time.Millisecond)) {
		t.Fatalf("verifier not bounded by the call timeout: %v from %v", dl, start)
	}
}

func Test_Breaker_FirstBurstReachesTheSystemOneAtATime(t *testing.T) {
	for name, healthy := range map[string]bool{"rejected": false, "healthy": true} {
		t.Run(name, func(t *testing.T) {
			const n = 12
			release := make(chan struct{})
			r := newRig(replies(func(k int) (*http.Response, error) {
				if k == 1 {
					<-release
				}
				if healthy {
					return ok(k)
				}
				return rejected(k)
			}), time.Minute)
			errs := make(chan error, n)
			for i := 0; i < n; i++ {
				go func() { errs <- r.call(context.Background()) }()
			}
			time.Sleep(50 * time.Millisecond) // let the others reach admission
			r.wantCalls(t, 1)
			if r.b.State(dest) != btpingo.BreakerUnverified {
				t.Fatal("must be unverified while the verifier runs")
			}
			close(release)
			refusedCalls := 0
			for i := 0; i < n; i++ {
				err := <-errs
				switch {
				case errors.Is(err, btpingo.ErrLogonRejected):
					refusedCalls++
				case err != nil:
					t.Fatalf("err = %v", err)
				}
			}
			// Healthy: all go through. Rejected: the verifier gets the 401,
			// every waiter sees the open breaker.
			if want := map[bool]int{true: 0, false: n - 1}[healthy]; refusedCalls != want {
				t.Fatalf("refused = %d, want %d", refusedCalls, want)
			}
			if healthy {
				r.wantCalls(t, n)
			} else {
				r.wantCalls(t, 1)
			}
		})
	}
}

func Test_Breaker_WaiterGivesUpWithItsContextOrTheCallTimeout(t *testing.T) {
	for name, withDeadline := range map[string]bool{"caller deadline": true, "call timeout": false} {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			r := newRig(replies(func(int) (*http.Response, error) {
				select {
				case <-release:
				case <-time.After(5 * time.Second): // a regression must fail, not hang
				}
				return ok(0)
			}), time.Minute, btpingo.WithBreakerCallTimeout(time.Hour))
			if !withDeadline {
				r = newRig(r.s, time.Minute, btpingo.WithBreakerCallTimeout(30*time.Millisecond))
			}
			done := make(chan struct{})
			go func() { _ = r.call(context.Background()); close(done) }() // the verifier
			for r.s.calls.Load() == 0 {
				time.Sleep(time.Millisecond)
			}
			ctx, cancel := context.Background(), context.CancelFunc(func() {})
			if withDeadline {
				ctx, cancel = context.WithTimeout(ctx, 20*time.Millisecond)
			}
			defer cancel()
			res := make(chan error, 1)
			go func() { res <- r.call(ctx) }()
			select {
			case err := <-res:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("want a deadline error, got %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("the waiter did not give up")
			}
			close(release)
			<-done
		})
	}
}

func Test_Breaker_CancelledCallerIsNotHandedAProbeOrVerifierSlot(t *testing.T) {
	dead, cancel := context.WithCancel(context.Background())
	cancel()
	r := newRig(replies(func(n int) (*http.Response, error) {
		if n == 1 {
			return rejected(n)
		}
		return ok(n)
	}), time.Minute)
	if err := r.call(dead); !errors.Is(err, context.Canceled) {
		t.Fatalf("unverified, dead caller: %v", err)
	}
	r.wantCalls(t, 0)
	_ = r.call(context.Background()) // the verifier: opens
	r.clk.advance(time.Minute)
	if err := r.call(dead); !errors.Is(err, context.Canceled) {
		t.Fatalf("probe due, dead caller: %v", err)
	}
	if err := r.call(context.Background()); err != nil {
		t.Fatalf("the next live call must be the probe: %v", err)
	}
	r.wantState(t, btpingo.BreakerClosed)
}

func timedOut(int) (*http.Response, error) { return nil, context.DeadlineExceeded }

func Test_Breaker_UnverifiedGapAfterAVerifierThatTimedOut(t *testing.T) {
	for name, tc := range map[string]struct{ interval, gap time.Duration }{
		"capped":        {15 * time.Minute, btpingo.BreakerProbeRetryCap},
		"short is kept": {20 * time.Second, 20 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(replies(timedOut), tc.interval)
			_ = r.call(context.Background())
			for i := 0; i < 10; i++ {
				err := r.call(context.Background())
				if !errors.Is(err, btpingo.ErrLogonUnverified) {
					t.Fatalf("in the gap: %v", err)
				}
				if kind, _ := btpingo.ClassifyOnPremError(err); kind == btpingo.OnPremFailureLogonRejected {
					t.Fatal("unverified is not a rejection")
				}
			}
			if !errors.Is(r.b.Paused(dest), btpingo.ErrLogonUnverified) {
				t.Fatal("Paused in the gap")
			}
			r.wantCalls(t, 1)
			r.callN(1, tc.gap)
			r.wantCalls(t, 2)
		})
	}
}

func Test_Breaker_StaleRejectionDoesNotReopenAClosedBreaker(t *testing.T) {
	arrived := make(chan struct{})
	release := make(chan struct{})
	r := newRig(replies(func(k int) (*http.Response, error) {
		switch k {
		case 2: // call A: admitted while closed, answers late
			arrived <- struct{}{}
			<-release
			return rejected(k)
		case 3: // call B opens the breaker
			return rejected(k)
		}
		return ok(k) // 1 verifies, 4 is the probe
	}), time.Minute)
	_ = r.call(context.Background())
	done := make(chan struct{})
	go func() { _ = r.call(context.Background()); close(done) }()
	<-arrived
	_ = r.call(context.Background()) // B
	r.wantState(t, btpingo.BreakerOpen)
	r.clk.advance(time.Minute)
	if err := r.call(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.wantState(t, btpingo.BreakerClosed)
	close(release)
	<-done
	r.wantState(t, btpingo.BreakerClosed)
}

func Test_Breaker_StateIsPerDestination(t *testing.T) {
	r := newRig(replies(rejected), time.Minute)
	_ = r.call(context.Background())
	r.wantState(t, btpingo.BreakerOpen)
	if got := r.b.State("OTHER"); got != btpingo.BreakerUnverified {
		t.Fatalf("other destination: %v", got)
	}
	if err := r.b.Paused("OTHER"); err != nil {
		t.Fatal(err)
	}
	resp, err := r.c.CallOnPremise(context.Background(), "OTHER", http.MethodGet, "/", nil, nil)
	if err != nil {
		t.Fatalf("another destination must not be paused: %v", err)
	}
	_ = resp.Body.Close()
}

func Test_Breaker_NilBreakerLetsEverythingThrough(t *testing.T) {
	var b *btpingo.LogonBreaker
	var gate btpingo.LogonGate = b
	if gate.Paused(dest) != nil || gate.State(dest) != btpingo.BreakerClosed {
		t.Fatal("a nil breaker never pauses")
	}
	s := replies(rejected)
	c := b.Wrap(s)
	for i := 0; i < 3; i++ {
		resp, err := c.CallOnPremise(context.Background(), dest, http.MethodGet, "/", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if s.calls.Load() != 3 {
		t.Fatal("a nil breaker must not refuse")
	}
}

func Test_Breaker_NestedGuardPassesThrough(t *testing.T) {
	s := replies(ok)
	r := newRig(s, time.Minute)
	inner := r.b.Wrap(s)
	resp, err := r.b.Guard(context.Background(), dest, func(ctx context.Context) (*http.Response, error) {
		return inner.CallOnPremise(ctx, dest, http.MethodGet, "/", nil, nil)
	})
	if err != nil {
		t.Fatalf("a nested guard must not wait for its own verifier: %v", err)
	}
	_ = resp.Body.Close()
	r.wantCalls(t, 1)
	r.wantState(t, btpingo.BreakerClosed)
}

func Test_Breaker_RefusalIsClassifiedAndNotRetried(t *testing.T) {
	r := newRig(replies(rejected), time.Minute)
	_ = r.call(context.Background())
	err := r.call(context.Background())
	kind, detail := btpingo.ClassifyOnPremError(err)
	if kind != btpingo.OnPremFailureLogonRejected || detail == "" {
		t.Fatalf("kind = %q", kind)
	}
	if btpingo.Retryable(nil, err) || btpingo.Retryable(nil, btpingo.ErrLogonUnverified) {
		t.Fatal("a refused call must not be retryable")
	}
	attempts := 0
	_, err = btpingo.Retry(context.Background(), btpingo.RetryPolicy{MaxAttempts: 5}, func(ctx context.Context) (*http.Response, error) {
		attempts++
		resp, err := r.c.CallOnPremise(ctx, dest, http.MethodGet, "/", nil, nil)
		return resp, err
	})
	if attempts != 1 || !errors.Is(err, btpingo.ErrLogonRejected) {
		t.Fatalf("attempts = %d, err = %v", attempts, err)
	}
}

func Test_DefaultVerdict(t *testing.T) {
	for _, tc := range []struct {
		status    int
		challenge bool
		want      btpingo.Verdict
	}{
		{200, false, btpingo.VerdictAccepted},
		{204, false, btpingo.VerdictAccepted},
		{401, true, btpingo.VerdictRejected},
		{401, false, btpingo.VerdictProxyUnauthorized},
		{403, false, btpingo.VerdictNone},
		{404, false, btpingo.VerdictNone},
		{500, false, btpingo.VerdictNone},
	} {
		resp, _ := answer(tc.status, tc.challenge)
		if got := btpingo.DefaultVerdict(resp); got != tc.want {
			t.Errorf("%d challenge=%v: %v, want %v", tc.status, tc.challenge, got, tc.want)
		}
	}
	if btpingo.DefaultVerdict(nil) != btpingo.VerdictNone {
		t.Error("nil response")
	}
}

func Test_PeekBody_LeavesTheBodyReadable(t *testing.T) {
	resp := &http.Response{Body: io.NopCloser(strings.NewReader(`{"code":"forbidden","rest":"x"}`))}
	got, err := btpingo.PeekBody(resp, 8)
	if err != nil || string(got) != `{"code":` {
		t.Fatalf("peek = %q, %v", got, err)
	}
	all, err := io.ReadAll(resp.Body)
	if err != nil || string(all) != `{"code":"forbidden","rest":"x"}` {
		t.Fatalf("body after peek = %q, %v", all, err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
}

func Test_Breaker_VerdictHookCanPeekTheBody(t *testing.T) {
	// A product verdict: a 403 with the backend's own JSON body proves the
	// logon passed; an uncoded one pauses.
	verdict := func(resp *http.Response) btpingo.Verdict {
		if resp.StatusCode == http.StatusForbidden {
			b, _ := btpingo.PeekBody(resp, 64)
			if strings.HasPrefix(string(b), `{"code":`) {
				return btpingo.VerdictAccepted
			}
			return btpingo.VerdictPaused
		}
		return btpingo.DefaultVerdict(resp)
	}
	r := newRig(replies(func(int) (*http.Response, error) {
		return &http.Response{StatusCode: 403, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"code":"forbidden"}`))}, nil
	}), time.Minute, btpingo.WithBreakerVerdict(verdict))
	resp, err := r.c.CallOnPremise(context.Background(), dest, http.MethodGet, "/", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != `{"code":"forbidden"}` {
		t.Fatalf("caller saw %q", body)
	}
	r.wantState(t, btpingo.BreakerClosed)
}

// Errors that are not the breaker's own call timeout leave no gap: the
// next call simply becomes the verifier. A caller's own short deadline
// (a readiness probe, say) must not freeze every other call.
func Test_Breaker_NoUnverifiedGapAfterOtherVerifierErrors(t *testing.T) {
	t.Run("transport error", func(t *testing.T) {
		r := newRig(replies(refused), time.Minute)
		r.callN(3, 0)
		r.wantCalls(t, 3)
	})
	t.Run("caller deadline", func(t *testing.T) {
		r := newRig(replies(func(n int) (*http.Response, error) {
			if n == 1 {
				time.Sleep(30 * time.Millisecond) // past the caller's deadline
				return timedOut(n)
			}
			return ok(n)
		}), time.Minute)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
		defer cancel()
		_ = r.call(ctx)
		if err := r.b.Paused(dest); err != nil {
			t.Fatalf("a caller's own deadline must not start the gap: %v", err)
		}
		if err := r.call(context.Background()); err != nil {
			t.Fatal(err)
		}
		r.wantState(t, btpingo.BreakerClosed)
	})
}

func Test_Breaker_GateCoversEveryDestination(t *testing.T) {
	gate := (*btpingo.LogonBreaker)(nil).Gate
	if gate() != nil {
		t.Fatal("a nil breaker's gate is open")
	}
	r := newRig(replies(func(n int) (*http.Response, error) {
		if n == 2 {
			return rejected(n)
		}
		return ok(n)
	}), time.Minute)
	gate = r.b.Gate
	if gate() != nil {
		t.Fatal("no destination seen yet")
	}
	resp, err := r.c.CallOnPremise(context.Background(), "OTHER", http.MethodGet, "/", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	_ = r.call(context.Background()) // rejected on dest: opens
	if !errors.Is(gate(), btpingo.ErrLogonRejected) {
		t.Fatalf("gate = %v while one destination is open", gate())
	}
	r.clk.advance(time.Minute)
	if gate() != nil {
		t.Fatal("gate must be nil once the probe is due")
	}
	if err := r.call(context.Background()); err != nil { // the probe closes it
		t.Fatal(err)
	}
	if gate() != nil {
		t.Fatal("closed")
	}
}

func Test_Breaker_NestedGuardForAnotherDestinationIsGuarded(t *testing.T) {
	r := newRig(replies(rejected), time.Minute)
	_ = r.call(context.Background()) // opens dest
	resp, err := r.b.Guard(context.Background(), "OTHER", func(ctx context.Context) (*http.Response, error) {
		return r.c.CallOnPremise(ctx, dest, http.MethodGet, "/", nil, nil)
	})
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, btpingo.ErrLogonRejected) {
		t.Fatalf("a guard for another destination must not bypass dest's breaker: %v", err)
	}
	r.wantCalls(t, 1)
}

func csrfRequired(int) (*http.Response, error) {
	resp, err := answer(http.StatusForbidden, false)
	resp.Header.Set("X-CSRF-Token", "Required")
	return resp, err
}

// With WithBreakerStrictStartup every verifier that learned nothing opens
// the unverified gap, not only one that ran into the breaker's own timeout.
func Test_Breaker_StrictStartupGapAfterEveryVerifierThatLearnedNothing(t *testing.T) {
	for name, first := range map[string]func(int) (*http.Response, error){
		"transport error":                             refused,
		"reset after the logon":                       func(int) (*http.Response, error) { return nil, errors.New("read: connection reset by peer") },
		"breaker's own timeout (also without strict)": timedOut,
		"status the verdict skips":                    func(int) (*http.Response, error) { return answer(http.StatusBadGateway, false) },
		"one proxy-looking 401":                       proxy401,
		"csrf required":                               csrfRequired,
		"panic":                                       func(int) (*http.Response, error) { panic("boom") },
		"nil response and no error":                   func(int) (*http.Response, error) { return nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				interval, gap time.Duration
			}{
				{15 * time.Minute, btpingo.BreakerProbeRetryCap},
				{20 * time.Second, 20 * time.Second},
			} {
				r := newRig(replies(func(n int) (*http.Response, error) {
					if n == 1 {
						return first(n)
					}
					return ok(n)
				}), tc.interval, btpingo.WithBreakerStrictStartup(true))
				func() {
					defer func() { _ = recover() }()
					_ = r.call(context.Background())
				}()
				r.wantState(t, btpingo.BreakerUnverified)
				for i := 0; i < 5; i++ {
					err := r.call(context.Background())
					if !errors.Is(err, btpingo.ErrLogonUnverified) {
						t.Fatalf("interval %v, in the gap: %v", tc.interval, err)
					}
					if kind, _ := btpingo.ClassifyOnPremError(err); kind != btpingo.OnPremFailureTransport {
						t.Fatalf("unverified classifies as %q, want transport_error", kind)
					}
				}
				if !errors.Is(r.b.Paused(dest), btpingo.ErrLogonUnverified) || !errors.Is(r.b.Gate(), btpingo.ErrLogonUnverified) {
					t.Fatal("Paused and Gate must report the gap")
				}
				r.wantCalls(t, 1)
				r.clk.advance(tc.gap - time.Nanosecond)
				if err := r.call(context.Background()); !errors.Is(err, btpingo.ErrLogonUnverified) {
					t.Fatalf("just before the gap ends: %v", err)
				}
				r.clk.advance(time.Nanosecond)
				if err := r.call(context.Background()); err != nil {
					t.Fatalf("after the gap the next call verifies: %v", err)
				}
				r.wantCalls(t, 2)
				r.wantState(t, btpingo.BreakerClosed)
			}
		})
	}
}

// The trade-off of the strict rule: a caller's own short deadline (a
// readiness probe, say) opens the gap too. The default rule does not
// (Test_Breaker_NoUnverifiedGapAfterOtherVerifierErrors).
func Test_Breaker_StrictStartupGapAfterTheCallersOwnDeadline(t *testing.T) {
	r := newRig(replies(func(n int) (*http.Response, error) {
		if n == 1 {
			// Past the caller's deadline; whose deadline it is was fixed
			// at admission, so the sleep only makes the scene realistic.
			time.Sleep(30 * time.Millisecond)
			return timedOut(n)
		}
		return ok(n)
	}), time.Minute, btpingo.WithBreakerStrictStartup(true))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_ = r.call(ctx)
	if err := r.call(context.Background()); !errors.Is(err, btpingo.ErrLogonUnverified) {
		t.Fatalf("strict: a caller's own deadline starts the gap: %v", err)
	}
	r.wantCalls(t, 1)
}

// A call waiting for the verifier when it learns nothing must see the gap,
// not become the next verifier: the gap is set before the waiters wake.
func Test_Breaker_StrictStartupWaiterSeesTheGap(t *testing.T) {
	arrived := make(chan struct{})
	release := make(chan struct{})
	r := newRig(replies(func(n int) (*http.Response, error) {
		if n == 1 {
			close(arrived)
			<-release
			return refused(n)
		}
		return ok(n)
	}), time.Minute, btpingo.WithBreakerStrictStartup(true))
	first := make(chan error, 1)
	go func() { first <- r.call(context.Background()) }()
	<-arrived
	waiters := make(chan error, 3)
	for i := 0; i < 3; i++ {
		go func() { waiters <- r.call(context.Background()) }()
	}
	// Let the waiters queue up behind the verifier. Not load-bearing: a
	// waiter that arrives after the verifier ended meets the gap too.
	time.Sleep(20 * time.Millisecond)
	close(release)
	if err := <-first; err == nil {
		t.Fatal("the verifier must return its transport error")
	}
	for i := 0; i < 3; i++ {
		if err := <-waiters; !errors.Is(err, btpingo.ErrLogonUnverified) {
			t.Fatalf("waiter: %v", err)
		}
	}
	r.wantCalls(t, 1)
}

// Lost answers before the first verdict cost at most one logon per gap,
// however many calls arrive.
func Test_Breaker_StrictStartupBoundsLostAnswersByTime(t *testing.T) {
	lost := func(int) (*http.Response, error) { return nil, errors.New("read: connection reset by peer") }
	for name, tc := range map[string]struct {
		strict bool
		want   int
	}{
		"strict":  {true, 10},   // one per BreakerProbeRetryCap over 10 minutes
		"default": {false, 600}, // every call verifies at once
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(replies(lost), btpingo.DefaultBreakerInterval, btpingo.WithBreakerStrictStartup(tc.strict))
			r.callN(600, time.Second) // ten minutes, one call a second
			if got := int(r.s.calls.Load()); got != tc.want {
				t.Fatalf("calls that reached the system = %d, want %d", got, tc.want)
			}
		})
	}
}

// Once a verdict exists the strict rule changes nothing.
func Test_Breaker_StrictStartupDoesNotPauseAVerifiedDestination(t *testing.T) {
	r := newRig(replies(func(n int) (*http.Response, error) {
		if n == 1 {
			return ok(n)
		}
		return refused(n)
	}), time.Minute, btpingo.WithBreakerStrictStartup(true))
	r.callN(5, 0)
	r.wantCalls(t, 5)
	if err := r.b.Paused(dest); err != nil {
		t.Fatal(err)
	}
	r.wantState(t, btpingo.BreakerClosed)
}

// Strict false is the default rule.
func Test_Breaker_StrictStartupFalseIsTheDefault(t *testing.T) {
	r := newRig(replies(refused), time.Minute, btpingo.WithBreakerStrictStartup(true), btpingo.WithBreakerStrictStartup(false))
	r.callN(3, 0)
	r.wantCalls(t, 3)
}
