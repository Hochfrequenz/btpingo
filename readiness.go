package btpingo

import (
	"context"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// DefaultReadinessTTL is how long one probe result answers for the next
// callers, both "ready" and "not ready". Override with WithReadinessTTL.
const DefaultReadinessTTL = 30 * time.Second

// DefaultReadinessProbeTimeout caps one probe, independently of the
// Service's on-premise timeout. Override with WithReadinessProbeTimeout.
const DefaultReadinessProbeTimeout = 10 * time.Second

// readinessFlightKey is the singleflight key of the one shared probe.
const readinessFlightKey = "readiness"

// readinessWaitSlack is how much longer than the probe timeout a request
// waits for the shared probe before answering "not ready".
const readinessWaitSlack = time.Second

// The two response bodies of a Readiness. They are the whole contract:
// an anonymous caller learns whether this instance can reach its
// backend, and nothing else.
const (
	readinessBodyReady    = `{"status":"ok","upstream":"ok"}`
	readinessBodyNotReady = `{"status":"degraded","upstream":"unreachable"}`
)

// ReadinessOption configures NewReadiness.
type ReadinessOption func(*readinessOptions)

type readinessOptions struct {
	ttl          time.Duration
	probeTimeout time.Duration
	gate         func() error
	now          func() time.Time
	afterProbe   func() // test hook: runs after a probe ended, before its waiters are answered
}

// WithReadinessTTL sets how long a probe result is reused. Both outcomes
// are cached: caching only success would call an unreachable backend
// once per anonymous request. Zero or negative resets to
// DefaultReadinessTTL.
func WithReadinessTTL(d time.Duration) ReadinessOption {
	return func(o *readinessOptions) { o.ttl = d }
}

// WithReadinessProbeTimeout sets the deadline of one probe. The probe runs on a
// context detached from the request, so this is its only bound. Keep it
// below the TTL and well below the on-premise timeout of the API path.
// Zero or negative resets to DefaultReadinessProbeTimeout.
func WithReadinessProbeTimeout(d time.Duration) ReadinessOption {
	return func(o *readinessOptions) { o.probeTimeout = d }
}

// WithReadinessGate sets a check that runs before the cache and the probe on
// every request. While gate returns a non-nil error, the Readiness
// answers "not ready" without probing and drops its cached result, so a
// "ready" from before the gate closed is not served after it opens
// again. The error is not written to the response.
//
// The intended gate is a logon breaker: while SAP rejects the technical
// user's logon, a probe that bypasses the breaker would keep sending
// rejected logons, and one that goes through it would cache "not ready"
// and delay the breaker's own retry. The gate should return nil once
// the breaker lets a call through again, so that the next readiness
// request probes. A nil gate disables the check.
func WithReadinessGate(gate func() error) ReadinessOption {
	return func(o *readinessOptions) { o.gate = gate }
}

// Readiness is an http.Handler for a readiness endpoint (/readyz) that
// checks the whole on-premise chain: Destination service, Connectivity
// proxy, Cloud Connector, the backend service and its technical user.
// Such an endpoint is usually unauthenticated and reachable from the
// internet, so it is built to bound what anonymous callers can cause and
// learn:
//
//   - the body is one of two constants with no error text, host, system
//     id or latency: {"status":"ok","upstream":"ok"} with 200, or
//     {"status":"degraded","upstream":"unreachable"} with 503;
//   - the probe result is cached for the TTL, failures too;
//   - concurrent requests share one in-flight probe, and a waiter whose
//     request is cancelled returns at once while the probe continues and
//     fills the cache;
//   - the probe runs on a context detached from the request, with its
//     own deadline, so a caller that hangs up does not cache "not ready";
//   - a panicking probe is recovered, logged with its stack and cached
//     as "not ready" instead of crashing the process;
//   - an optional gate (WithReadinessGate) answers "not ready" without probing.
//
// At most one probe runs at a time, also across Invalidate. Probe
// failures are logged at ERROR with the error, once per probe; since
// failures are cached, that is normally at most once per TTL.
//
// Keep the platform health check on a dependency-free endpoint (e.g.
// /healthz): a health check that depends on SAP turns a Cloud Connector
// outage into app restarts.
//
// GET and HEAD are answered; other methods get 405. A Readiness must be
// created with NewReadiness and is safe for concurrent use.
type Readiness struct {
	probe func(ctx context.Context) error
	opts  readinessOptions

	group singleflight.Group

	mu         sync.Mutex
	gen        uint64 // bumped by every drop of the cache
	running    bool   // a probe is running
	runningGen uint64 // gen at the start of the running probe
	checkedAt  time.Time
	ready      bool
	cached     bool
}

// NewReadiness returns a Readiness that runs probe at most once per TTL
// and shares one in-flight probe between callers. probe should make the
// cheapest real call through the whole chain, e.g. a GET on the
// backend's own service node via an OnPremCaller, and return nil only
// if the backend answered successfully (a non-2xx response is an error).
// It must honour ctx. NewReadiness panics if probe is nil.
//
// With gin, mount it with gin.WrapH on GET and HEAD, outside any JWT
// guard.
func NewReadiness(probe func(ctx context.Context) error, opts ...ReadinessOption) *Readiness {
	if probe == nil {
		panic("btpingo: NewReadiness needs a probe")
	}
	o := readinessOptions{}
	for _, opt := range opts {
		opt(&o)
	}
	if o.ttl <= 0 {
		o.ttl = DefaultReadinessTTL
	}
	if o.probeTimeout <= 0 {
		o.probeTimeout = DefaultReadinessProbeTimeout
	}
	if o.now == nil {
		o.now = time.Now
	}
	return &Readiness{probe: probe, opts: o}
}

// ServeHTTP answers 200 or 503 with one of the two fixed bodies.
func (r *Readiness) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	status, body := http.StatusServiceUnavailable, readinessBodyNotReady
	if r.Ready(req.Context()) {
		status, body = http.StatusOK, readinessBodyReady
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if req.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(body))
}

// Ready reports whether the chain is ready, with the same gate, cache,
// shared probe and detachment as ServeHTTP. Use it to feed another
// health protocol (e.g. a gRPC health service). It returns false when
// ctx ends before the shared probe does (the probe still completes and
// fills the cache), and after waiting the probe timeout plus one second.
func (r *Readiness) Ready(ctx context.Context) bool {
	if r.opts.gate != nil && r.opts.gate() != nil {
		r.Invalidate()
		return false
	}
	ready, fresh, outdatedRunning, gen := r.cacheState()
	if fresh {
		return ready
	}
	if outdatedRunning {
		// A probe from before the last drop of the cache is still
		// running. Its answer is outdated, and starting a second probe
		// next to it would let repeated drops (Invalidate, a flapping
		// gate) multiply the calls against a hanging backend. Not ready
		// until it ends; the next request after that probes.
		return false
	}

	// DoChan and a select, not Do: a waiter whose request ends leaves at
	// once instead of parking a goroutine until the probe finishes. The
	// timer bounds the wait even when the request context never ends
	// (net/http cancels it only on disconnect) and the probe ignores its
	// own deadline or exits via runtime.Goexit, which singleflight
	// reports to no waiter.
	ch := r.group.DoChan(readinessFlightKey, func() (any, error) {
		return r.runProbe(ctx), nil
	})
	timer := time.NewTimer(r.opts.probeTimeout + readinessWaitSlack)
	defer timer.Stop()
	select {
	case res := <-ch:
		pr, _ := res.Val.(probeResult)
		// A probe that started before the last drop of the cache answers
		// only its own waiters. singleflight clears its key only after the
		// probe returned, so a request arriving in between can still join
		// that probe; it must not take over the outdated answer.
		return pr.ready && pr.gen >= gen
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

// Invalidate drops the cached result, so that the next request probes.
// A probe already running does not refill the cache, and its answer goes
// only to the requests already waiting for it; until it ends, later
// requests answer "not ready" without starting a second probe. A probe
// that ignores its context and never ends therefore keeps the answer at
// "not ready" after an Invalidate.
func (r *Readiness) Invalidate() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cached = false
	r.gen++
}

// probeResult is what one shared probe answers its waiters: the verdict
// and the cache generation the probe started in.
type probeResult struct {
	ready bool
	gen   uint64
}

// runProbe runs one probe inside the singleflight flight and caches its
// result.
func (r *Readiness) runProbe(ctx context.Context) (res probeResult) {
	if r.opts.afterProbe != nil {
		defer r.opts.afterProbe()
	}
	gen := r.startProbe()
	res.gen = gen
	defer r.endProbe()
	returned := false
	// With DoChan, singleflight re-panics on a fresh goroutine that no
	// recover can reach, which ends the process. So a panic is recovered
	// here, logged with its stack (the usual nil dereference is
	// undiagnosable without one), and cached as "not ready", so that
	// anonymous callers cannot trigger it again on every request.
	defer func() {
		if rec := recover(); rec != nil {
			slog.ErrorContext(ctx, "readiness probe panicked",
				"recovered", rec, "stack", string(debug.Stack()))
			r.store(false, gen)
			res.ready = false
		} else if !returned {
			// runtime.Goexit: no waiter gets a result, so at least cache
			// the failure.
			slog.ErrorContext(ctx, "readiness probe exited without returning")
			r.store(false, gen)
		}
	}()

	// Detached: singleflight runs this with the first caller's context,
	// and that caller hanging up must not be cached as "not ready". The
	// context keeps its values (request ID for the log line).
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.opts.probeTimeout)
	defer cancel()

	err := r.probe(probeCtx)
	if err != nil {
		slog.ErrorContext(probeCtx, "readiness probe failed", "err", err)
	}
	r.store(err == nil, gen)
	returned = true
	res.ready = err == nil
	return res
}

// startProbe marks a probe as running and returns the generation it
// belongs to.
func (r *Readiness) startProbe() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running, r.runningGen = true, r.gen
	return r.gen
}

func (r *Readiness) endProbe() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.running = false
}

// cacheState reports the cached result, whether it is still within the
// TTL (a result exactly TTL old is stale), whether a probe from before
// the last drop of the cache is still running, and the current cache
// generation.
func (r *Readiness) cacheState() (ready, fresh, outdatedRunning bool, gen uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	outdatedRunning = r.running && r.runningGen != r.gen
	if !r.cached || r.opts.now().Sub(r.checkedAt) >= r.opts.ttl {
		return false, false, outdatedRunning, r.gen
	}
	return r.ready, true, outdatedRunning, r.gen
}

// cachedResult reports the cached result and whether it is fresh.
func (r *Readiness) cachedResult() (ready, fresh bool) {
	ready, fresh, _, _ = r.cacheState()
	return ready, fresh
}

// store caches a result unless the cache was dropped after the probe
// started (gen changed): that result predates the drop.
func (r *Readiness) store(ready bool, gen uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if gen != r.gen {
		return
	}
	r.ready, r.checkedAt, r.cached = ready, r.opts.now(), true
}
