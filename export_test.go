package btpingo

import "time"

// WithReadinessClock injects the clock a Readiness reads for its TTL, so
// a test can expire the cache without sleeping.
func WithReadinessClock(now func() time.Time) ReadinessOption {
	return func(o *readinessOptions) { o.now = now }
}

// CachedResult exposes the cache, so a test can wait for a detached
// probe to land instead of guessing with a sleep.
func (r *Readiness) CachedResult() (ready, fresh bool) { return r.cachedResult() }
