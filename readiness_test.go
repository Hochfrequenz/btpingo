package btpingo_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"

	"github.com/hochfrequenz/btpingo"
)

const (
	wantReadyBody    = `{"status":"ok","upstream":"ok"}`
	wantNotReadyBody = `{"status":"degraded","upstream":"unreachable"}`
)

// fakeProbe is the probe a Readiness runs. It records every call and the
// context it got, and can block until released, fail or panic.
type fakeProbe struct {
	mu          sync.Mutex
	calls       int
	err         error
	panicWith   any
	block       chan struct{} // if non-nil, the probe waits for it (or for ctx)
	ignoreCtx   bool          // if true, block ignores ctx
	goexit      bool          // if true, the probe calls runtime.Goexit
	arrived     chan struct{} // if non-nil, signalled once per call on entry
	ctxErrStart error
	ctxErrEnd   error
	deadline    time.Time
	hasDeadline bool
}

func (f *fakeProbe) probe(ctx context.Context) error {
	f.mu.Lock()
	f.calls++
	f.ctxErrStart = ctx.Err()
	f.deadline, f.hasDeadline = ctx.Deadline()
	block, arrived, err, p, ignore, goexit := f.block, f.arrived, f.err, f.panicWith, f.ignoreCtx, f.goexit
	f.mu.Unlock()

	if arrived != nil {
		arrived <- struct{}{}
	}
	if goexit {
		runtime.Goexit()
	}
	if block != nil && ignore {
		<-block
	} else if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			f.mu.Lock()
			f.ctxErrEnd = ctx.Err()
			f.mu.Unlock()
			return ctx.Err()
		}
	}
	f.mu.Lock()
	f.ctxErrEnd = ctx.Err()
	f.mu.Unlock()
	if p != nil {
		panic(p)
	}
	return err
}

func (f *fakeProbe) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeProbe) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func serve(h http.Handler, method string) *httptest.ResponseRecorder {
	return serveCtx(context.Background(), h, method)
}

func serveCtx(ctx context.Context, h http.Handler, method string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/readyz", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// waitFor polls cond: a detached probe is invisible to the handler, and a
// fixed sleep is either flaky or proves nothing.
func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func countKeys(t *testing.T, raw []byte) int {
	t.Helper()
	var m map[string]any
	then.AssertThat(t, json.Unmarshal(raw, &m), is.Nil())
	return len(m)
}

func Test_Readiness_ReadyIs200WithTheFixedBody(t *testing.T) {
	f := &fakeProbe{}
	w := serve(btpingo.NewReadiness(f.probe), http.MethodGet)

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, w.Body.String(), is.EqualTo(wantReadyBody))
	then.AssertThat(t, countKeys(t, w.Body.Bytes()), is.EqualTo(2))
	then.AssertThat(t, w.Header().Get("Content-Type"), is.EqualTo("application/json"))
	then.AssertThat(t, w.Header().Get("Cache-Control"), is.EqualTo("no-store"))
	then.AssertThat(t, w.Header().Get("Content-Length"), is.EqualTo("31"))
}

// The error text is operator detail: an anonymous caller must not learn
// hosts, destinations or SAP messages from it.
func Test_Readiness_NotReadyIs503AndCarriesNoErrorText(t *testing.T) {
	secret := "dial tcp sap-host.internal:44300: destination MY_DESTINATION not found"
	f := &fakeProbe{err: errors.New(secret)}
	w := serve(btpingo.NewReadiness(f.probe), http.MethodGet)

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusServiceUnavailable))
	then.AssertThat(t, w.Body.String(), is.EqualTo(wantNotReadyBody))
	for _, leak := range []string{"sap-host", "44300", "MY_DESTINATION", "dial", "not found"} {
		then.AssertThat(t, strings.Contains(w.Body.String(), leak), is.False())
	}
}

func Test_Readiness_HeadAnswersLikeGetWithoutBody(t *testing.T) {
	f := &fakeProbe{}
	r := btpingo.NewReadiness(f.probe)
	w := serve(r, http.MethodHead)
	then.AssertThat(t, w.Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, w.Body.Len(), is.EqualTo(0))

	f2 := &fakeProbe{err: errors.New("down")}
	w = serve(btpingo.NewReadiness(f2.probe), http.MethodHead)
	then.AssertThat(t, w.Code, is.EqualTo(http.StatusServiceUnavailable))
	then.AssertThat(t, w.Body.Len(), is.EqualTo(0))
}

func Test_Readiness_OtherMethodsAre405WithoutProbing(t *testing.T) {
	f := &fakeProbe{}
	w := serve(btpingo.NewReadiness(f.probe), http.MethodPost)
	then.AssertThat(t, w.Code, is.EqualTo(http.StatusMethodNotAllowed))
	then.AssertThat(t, w.Header().Get("Allow"), is.EqualTo("GET, HEAD"))
	then.AssertThat(t, f.callCount(), is.EqualTo(0))
}

// Both outcomes are cached, and the TTL boundary is stale. Driving the
// clock matters: without it, a cache that never expires passes too.
func Test_Readiness_CachesBothOutcomesForTheTTL(t *testing.T) {
	f := &fakeProbe{err: errors.New("down")}
	now := time.Now()
	r := btpingo.NewReadiness(f.probe,
		btpingo.WithReadinessTTL(30*time.Second),
		btpingo.WithReadinessClock(func() time.Time { return now }))

	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusServiceUnavailable))
	now = now.Add(29 * time.Second)
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusServiceUnavailable))
	then.AssertThat(t, f.callCount(), is.EqualTo(1))

	// The backend is back; the cached failure still answers until the TTL.
	f.setErr(nil)
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusServiceUnavailable))

	now = now.Add(time.Second) // exactly 30s: stale
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, f.callCount(), is.EqualTo(2))

	// And "ready" is cached as well.
	f.setErr(errors.New("down again"))
	now = now.Add(29 * time.Second)
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, f.callCount(), is.EqualTo(2))
}

// A burst of requests is one probe. The probe blocks until released;
// otherwise the first one finishes before the others start and the cache,
// not singleflight, absorbs them.
func Test_Readiness_ConcurrentRequestsShareOneProbe(t *testing.T) {
	const n = 8
	release := make(chan struct{})
	f := &fakeProbe{block: release, arrived: make(chan struct{}, n)}
	// A clock that is always a TTL later, so the cache never answers: a
	// latecomer can only be absorbed by the shared probe. The gate counts
	// the requests that got as far as the probe.
	var clockMu sync.Mutex
	now := time.Now()
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(btpingo.DefaultReadinessTTL)
		return now
	}
	var entered sync.WaitGroup
	entered.Add(n)
	r := btpingo.NewReadiness(f.probe, btpingo.WithReadinessClock(clock),
		btpingo.WithReadinessGate(func() error { entered.Done(); return nil }))

	start := make(chan struct{})
	var spawned, done sync.WaitGroup
	spawned.Add(n)
	done.Add(n)
	codes := make(chan int, n)
	for range n {
		go func() {
			defer done.Done()
			spawned.Done()
			<-start
			codes <- serve(r, http.MethodGet).Code
		}()
	}
	spawned.Wait()
	close(start)

	select {
	case <-f.arrived:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("no probe started")
	}
	entered.Wait()
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		if c := f.callCount(); c != 1 {
			close(release)
			done.Wait()
			t.Fatalf("%d probes for one burst, want 1", c)
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	done.Wait()
	close(codes)

	then.AssertThat(t, f.callCount(), is.EqualTo(1))
	for c := range codes {
		then.AssertThat(t, c, is.EqualTo(http.StatusOK))
	}
}

// A waiter whose request ends returns at once, and the probe it started
// still completes and fills the cache for the next caller.
func Test_Readiness_CancelledWaiterReturnsAndTheProbeStillLands(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	f := &fakeProbe{block: release, arrived: make(chan struct{}, 2)}
	r := btpingo.NewReadiness(f.probe)

	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan int, 1)
	go func() { got <- serveCtx(ctx, r, http.MethodGet).Code }()

	select {
	case <-f.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no probe started")
	}
	cancel()
	select {
	case code := <-got:
		then.AssertThat(t, code, is.EqualTo(http.StatusServiceUnavailable))
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled waiter is still held by the probe")
	}

	// The probe was not cancelled with the request.
	free()
	waitFor(t, func() bool { _, fresh := r.CachedResult(); return fresh }, "the probe to land")
	ready, _ := r.CachedResult()
	then.AssertThat(t, ready, is.True())

	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, f.callCount(), is.EqualTo(1))
}

// A first caller that is already gone must not cache "not ready": the
// probe runs on a detached context and caches the real answer.
func Test_Readiness_CancelledFirstCallerDoesNotCacheNotReady(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	// Blocking makes ctx.Done the only ready case of the handler's select,
	// so the 503 below is a fact about the code, not the scheduler.
	f := &fakeProbe{block: release, arrived: make(chan struct{}, 2)}
	r := btpingo.NewReadiness(f.probe)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	then.AssertThat(t, serveCtx(ctx, r, http.MethodGet).Code, is.EqualTo(http.StatusServiceUnavailable))

	select {
	case <-f.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the detached probe never started")
	}
	free()
	waitFor(t, func() bool { _, fresh := r.CachedResult(); return fresh }, "the probe to land")

	f.mu.Lock()
	startErr, endErr := f.ctxErrStart, f.ctxErrEnd
	f.mu.Unlock()
	then.AssertThat(t, startErr, is.Nil())
	then.AssertThat(t, endErr, is.Nil())
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, f.callCount(), is.EqualTo(1))
}

func Test_Readiness_ProbeCarriesItsOwnDeadline(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []btpingo.ReadinessOption
		want time.Duration
	}{
		{"default", nil, btpingo.DefaultReadinessProbeTimeout},
		{"option", []btpingo.ReadinessOption{btpingo.WithReadinessProbeTimeout(2 * time.Second)}, 2 * time.Second},
		{"zero resets", []btpingo.ReadinessOption{btpingo.WithReadinessProbeTimeout(0)}, btpingo.DefaultReadinessProbeTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeProbe{}
			// A request deadline shorter than the probe's: a probe that
			// inherited the request context would carry this one instead.
			ctx, cancel := context.WithTimeout(context.Background(), tc.want/2)
			defer cancel()
			before := time.Now()
			serveCtx(ctx, btpingo.NewReadiness(f.probe, tc.opts...), http.MethodGet)
			after := time.Now()

			then.AssertThat(t, f.hasDeadline, is.True())
			then.AssertThat(t, f.deadline.Before(before.Add(tc.want)), is.False())
			then.AssertThat(t, f.deadline.After(after.Add(tc.want)), is.False())
		})
	}
}

func Test_Readiness_HungProbeDegradesAtTheProbeTimeout(t *testing.T) {
	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	f := &fakeProbe{block: never}
	r := btpingo.NewReadiness(f.probe, btpingo.WithReadinessProbeTimeout(50*time.Millisecond))

	got := make(chan int, 1)
	go func() { got <- serve(r, http.MethodGet).Code }()
	select {
	case code := <-got:
		then.AssertThat(t, code, is.EqualTo(http.StatusServiceUnavailable))
	case <-time.After(5 * time.Second):
		t.Fatal("readiness did not return at its probe timeout")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	then.AssertThat(t, errors.Is(f.ctxErrEnd, context.DeadlineExceeded), is.True())
}

// With DoChan, an unrecovered panic in the flight is re-raised on a
// goroutine nothing can recover, which would end this test binary. It
// must instead be cached as "not ready".
func Test_Readiness_PanickingProbeIsCachedAsNotReady(t *testing.T) {
	f := &fakeProbe{panicWith: "nil map"}
	r := btpingo.NewReadiness(f.probe)

	w := serve(r, http.MethodGet)
	then.AssertThat(t, w.Code, is.EqualTo(http.StatusServiceUnavailable))
	then.AssertThat(t, w.Body.String(), is.EqualTo(wantNotReadyBody))

	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusServiceUnavailable))
	then.AssertThat(t, f.callCount(), is.EqualTo(1))
}

// The gate runs before the cache and the probe: while it returns an
// error the answer is "not ready" without probing, and a cached "ready"
// is dropped so it is not served once the gate opens again.
func Test_Readiness_GateAnswersNotReadyWithoutProbingAndDropsTheCache(t *testing.T) {
	f := &fakeProbe{}
	var mu sync.Mutex
	var gateErr error
	gate := func() error { mu.Lock(); defer mu.Unlock(); return gateErr }
	setGate := func(err error) { mu.Lock(); defer mu.Unlock(); gateErr = err }
	r := btpingo.NewReadiness(f.probe, btpingo.WithReadinessGate(gate))

	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, f.callCount(), is.EqualTo(1))

	setGate(errors.New("logon rejected for user TECH_USER"))
	w := serve(r, http.MethodGet)
	then.AssertThat(t, w.Code, is.EqualTo(http.StatusServiceUnavailable))
	then.AssertThat(t, w.Body.String(), is.EqualTo(wantNotReadyBody))
	then.AssertThat(t, f.callCount(), is.EqualTo(1))
	_, fresh := r.CachedResult()
	then.AssertThat(t, fresh, is.False())

	// Gate open again, still inside the old TTL: the dropped "ready" is
	// not served; the next request probes.
	setGate(nil)
	f.setErr(errors.New("still down"))
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusServiceUnavailable))
	then.AssertThat(t, f.callCount(), is.EqualTo(2))
}

func Test_Readiness_InvalidateForcesAProbe(t *testing.T) {
	f := &fakeProbe{}
	r := btpingo.NewReadiness(f.probe)
	serve(r, http.MethodGet)
	serve(r, http.MethodGet)
	then.AssertThat(t, f.callCount(), is.EqualTo(1))

	r.Invalidate()
	serve(r, http.MethodGet)
	then.AssertThat(t, f.callCount(), is.EqualTo(2))
}

// A probe that started before Invalidate (or a closing gate) must not
// put its now-outdated result back into the cache.
func Test_Readiness_ProbeInFlightDuringInvalidateDoesNotRefillTheCache(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	f := &fakeProbe{block: release, arrived: make(chan struct{}, 2)}
	r := btpingo.NewReadiness(f.probe)

	got := make(chan int, 1)
	go func() { got <- serve(r, http.MethodGet).Code }()
	select {
	case <-f.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no probe started")
	}
	r.Invalidate()
	free()
	then.AssertThat(t, <-got, is.EqualTo(http.StatusOK)) // its waiters still get the answer
	_, fresh := r.CachedResult()
	then.AssertThat(t, fresh, is.False())
}

func Test_Readiness_ReadyMethodSharesTheCache(t *testing.T) {
	f := &fakeProbe{}
	r := btpingo.NewReadiness(f.probe)
	then.AssertThat(t, r.Ready(context.Background()), is.True())
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, f.callCount(), is.EqualTo(1))
}

func Test_Readiness_NonPositiveTTLResetsToTheDefault(t *testing.T) {
	f := &fakeProbe{}
	now := time.Now()
	r := btpingo.NewReadiness(f.probe, btpingo.WithReadinessTTL(-time.Second),
		btpingo.WithReadinessClock(func() time.Time { return now }))
	serve(r, http.MethodGet)
	now = now.Add(btpingo.DefaultReadinessTTL - time.Nanosecond)
	serve(r, http.MethodGet)
	then.AssertThat(t, f.callCount(), is.EqualTo(1))
	now = now.Add(time.Nanosecond)
	serve(r, http.MethodGet)
	then.AssertThat(t, f.callCount(), is.EqualTo(2))
}

// The defaults must make sense together: a probe that can outlive its
// cache window lets a second flight start against a hung backend, and a
// window of minutes is useless as readiness.
func Test_Readiness_DefaultsAreConsistent(t *testing.T) {
	then.AssertThat(t, btpingo.DefaultReadinessProbeTimeout < btpingo.DefaultReadinessTTL, is.True())
	then.AssertThat(t, btpingo.DefaultReadinessTTL <= time.Minute, is.True())
}

func Test_Readiness_NilProbePanics(t *testing.T) {
	defer func() { then.AssertThat(t, recover() != nil, is.True()) }()
	btpingo.NewReadiness(nil)
}

// Requests after Invalidate must neither join a probe that started before
// it (its answer is outdated, e.g. a logon breaker opened and closed again
// while it ran) nor start a second probe next to it: repeated drops would
// otherwise multiply the calls against a hanging backend.
func Test_Readiness_RequestAfterInvalidateNeitherJoinsNorDuplicatesTheOldProbe(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	f := &fakeProbe{block: release, arrived: make(chan struct{}, 4)}
	r := btpingo.NewReadiness(f.probe)

	first := make(chan int, 1)
	go func() { first <- serve(r, http.MethodGet).Code }()
	select {
	case <-f.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no probe started")
	}

	for range 3 {
		r.Invalidate()
		then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusServiceUnavailable))
	}
	then.AssertThat(t, f.callCount(), is.EqualTo(1))

	free()
	then.AssertThat(t, <-first, is.EqualTo(http.StatusOK)) // its own waiter still gets the answer
	_, fresh := r.CachedResult()
	then.AssertThat(t, fresh, is.False())

	// The old probe has ended: the next request probes afresh.
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, f.callCount(), is.EqualTo(2))
}

// A probe that ignores its context must not hold requests forever: the
// request context of net/http ends only on disconnect.
func Test_Readiness_WaitIsBoundedEvenIfTheProbeIgnoresItsContext(t *testing.T) {
	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	f := &fakeProbe{block: never, ignoreCtx: true}
	r := btpingo.NewReadiness(f.probe, btpingo.WithReadinessProbeTimeout(50*time.Millisecond))

	got := make(chan int, 1)
	go func() { got <- serve(r, http.MethodGet).Code }()
	select {
	case code := <-got:
		then.AssertThat(t, code, is.EqualTo(http.StatusServiceUnavailable))
	case <-time.After(5 * time.Second):
		t.Fatal("a request waited past probe timeout plus slack")
	}
}

// runtime.Goexit in the probe reaches no singleflight waiter; the request
// must still return, and the failure must be cached.
func Test_Readiness_GoexitInTheProbeIsCachedAsNotReady(t *testing.T) {
	f := &fakeProbe{goexit: true}
	r := btpingo.NewReadiness(f.probe, btpingo.WithReadinessProbeTimeout(50*time.Millisecond))

	got := make(chan int, 1)
	go func() { got <- serve(r, http.MethodGet).Code }()
	select {
	case code := <-got:
		then.AssertThat(t, code, is.EqualTo(http.StatusServiceUnavailable))
	case <-time.After(5 * time.Second):
		t.Fatal("a request hung after the probe called runtime.Goexit")
	}
	ready, fresh := r.CachedResult()
	then.AssertThat(t, fresh, is.True())
	then.AssertThat(t, ready, is.False())
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusServiceUnavailable))
	then.AssertThat(t, f.callCount(), is.EqualTo(1))
}

// singleflight drops its key only after the probe has returned, so a
// request can still join a probe that ended. If the cache was dropped
// while that probe ran, the request must not take over its answer.
func Test_Readiness_RequestJoiningAnEndedOutdatedProbeGetsNotReady(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(release) }) }
	t.Cleanup(free)
	f := &fakeProbe{block: release, arrived: make(chan struct{}, 4)}

	var r *btpingo.Readiness
	late := make(chan bool, 1)
	entered := make(chan struct{}, 4) // the gate doubles as "a request started"
	var hookOnce sync.Once
	r = btpingo.NewReadiness(f.probe,
		btpingo.WithReadinessGate(func() error { entered <- struct{}{}; return nil }),
		btpingo.WithReadinessAfterProbe(func() {
			hookOnce.Do(func() {
				// In the window: probe ended, key still held. This request
				// joins the old flight; its answer arrives once the hook
				// returns. The sleep covers the few instructions between
				// the gate and DoChan; if it ever falls short, the late
				// request starts its own probe and the call count below
				// names that, rather than a wrong verdict passing.
				go func() { late <- r.Ready(context.Background()) }()
				<-entered
				time.Sleep(50 * time.Millisecond)
			})
		}))

	first := make(chan bool, 1)
	go func() { first <- r.Ready(context.Background()) }()
	<-entered
	select {
	case <-f.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no probe started")
	}
	r.Invalidate()
	free()

	then.AssertThat(t, <-first, is.True()) // its own waiter
	then.AssertThat(t, <-late, is.False())
	then.AssertThat(t, f.callCount(), is.EqualTo(1))
}

// A panicking probe that started before an Invalidate must still clear
// its running state, so that the next request probes again.
func Test_Readiness_PanickingOutdatedProbeDoesNotBlockTheNextProbe(t *testing.T) {
	release := make(chan struct{})
	f := &fakeProbe{block: release, arrived: make(chan struct{}, 4), panicWith: "boom"}
	r := btpingo.NewReadiness(f.probe)

	first := make(chan int, 1)
	go func() { first <- serve(r, http.MethodGet).Code }()
	select {
	case <-f.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("no probe started")
	}
	r.Invalidate()
	close(release)
	then.AssertThat(t, <-first, is.EqualTo(http.StatusServiceUnavailable))

	f.mu.Lock()
	f.panicWith, f.block = nil, nil
	f.mu.Unlock()
	then.AssertThat(t, serve(r, http.MethodGet).Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, f.callCount(), is.EqualTo(2))
}
