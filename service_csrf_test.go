package btpingo_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"

	"github.com/hochfrequenz/btpingo"
	"github.com/hochfrequenz/btpingo/internal/testkit"
)

// csrfSAPServer stands in for an SAP ICF node that enforces the CSRF
// handshake. It answers two routes:
//
//   - GET <fetchPath> with `X-CSRF-Token: Fetch` returns a token plus
//     two Set-Cookie lines (SAP_SESSIONID_* and sap-usercontext —
//     the shape a real ICF node sends).
//   - POST / PUT / DELETE anywhere else requires the right token +
//     cookies. Missing or stale → 403 + `X-CSRF-Token: Required`.
//     Correct → 200.
//
// fakeToken lets a test flip what the fetch endpoint hands out, so
// the 403-then-re-fetch path can be driven deterministically.
type csrfSAPServer struct {
	server         *httptest.Server
	fetchPath      string
	fetchHits      atomic.Int32
	mutatingHits   atomic.Int32
	lastMutatingCk atomic.Value // string: the cookies the mutating call carried
	lastMutatingTk atomic.Value // string: the token the mutating call carried
	currentToken   atomic.Value // string — swapped to simulate server-side session recycle
}

func newCSRFSAPServer(fetchPath, initialToken string) *csrfSAPServer {
	s := &csrfSAPServer{fetchPath: fetchPath}
	s.currentToken.Store(initialToken)

	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == fetchPath {
			if r.Header.Get("X-CSRF-Token") != "Fetch" {
				http.Error(w, "fetch path requires X-CSRF-Token: Fetch", http.StatusBadRequest)
				return
			}
			s.fetchHits.Add(1)
			tok, _ := s.currentToken.Load().(string)
			w.Header().Set("X-CSRF-Token", tok)
			// Two cookies — one SAP session, one usercontext. Realistic
			// shape for an ICF node.
			w.Header().Add("Set-Cookie", "SAP_SESSIONID_ABC_100=abc123; path=/")
			w.Header().Add("Set-Cookie", "sap-usercontext=sapclient100; path=/")
			w.WriteHeader(http.StatusOK)
			return
		}
		// Mutating path.
		s.mutatingHits.Add(1)
		// atomic.Value: the singleflight test sends concurrent mutating calls.
		gotTk := r.Header.Get("X-CSRF-Token")
		s.lastMutatingTk.Store(gotTk)
		s.lastMutatingCk.Store(r.Header.Get("Cookie"))
		expected, _ := s.currentToken.Load().(string)
		if gotTk != expected {
			// SAP's real signal: 403 + explicit header.
			w.Header().Set("X-CSRF-Token", "Required")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	return s
}

func (s *csrfSAPServer) Close() { s.server.Close() }

// newBTPStackRoutedThrough reuses newBTPStack but wires its proxy to a
// specific onPrem (not the stack's default). Saves boilerplate in each
// CSRF test.
func newBTPStackRoutedThrough(t *testing.T, onPremURL string) *testkit.BTPStack {
	t.Helper()
	s := testkit.NewBTPStack(t, fmt.Sprintf(`{
		"destinationConfiguration":{"Name":"D","Type":"HTTP","URL":%q,"Authentication":"NoAuthentication","ProxyType":"OnPremise"}
	}`, onPremURL))
	// Replace the stack's proxy to forward to onPremURL directly rather
	// than to the stack's auto-created onPrem.
	s.Proxy.Close()
	s.Proxy = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Proxy-Authorization"), "Bearer ") {
			http.Error(w, "missing proxy auth", http.StatusProxyAuthRequired)
			return
		}
		u, err := url.Parse(r.RequestURI)
		if err != nil || u.Host == "" {
			http.Error(w, "bad request-uri", http.StatusBadRequest)
			return
		}
		outReq, _ := http.NewRequestWithContext(r.Context(), r.Method, onPremURL+u.Path, r.Body)
		for k, vs := range r.Header {
			if strings.EqualFold(k, "Proxy-Authorization") {
				continue
			}
			for _, v := range vs {
				outReq.Header.Add(k, v)
			}
		}
		resp, err := http.DefaultClient.Do(outReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(s.Proxy.Close)
	pu, _ := url.Parse(s.Proxy.URL)
	s.Env.Conn.OnPremiseProxyHost = pu.Hostname()
	s.Env.Conn.OnPremiseProxyPort = pu.Port()
	return s
}

// Test_CallOnPremiseMutating_RunsHandshakeAndAttaches covers the happy
// path: first call against a destination triggers a fetch (which
// returns the token + cookies), then the mutating call carries both.
// Pins that the SAP session cookies actually survive the forward —
// the whole reason filterForwardedCookies exists.
func Test_CallOnPremiseMutating_RunsHandshakeAndAttaches(t *testing.T) {
	sap := newCSRFSAPServer("/sap/bc/adt/discovery", "tok-1")
	defer sap.Close()

	s := newBTPStackRoutedThrough(t, sap.server.URL)

	svc, err := btpingo.NewService(s.Env)
	then.AssertThat(t, err, is.Nil())

	resp, err := svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost,
		"/sap/bc/adt/activation",
		http.Header{"Content-Type": []string{"application/xml"}},
		bytes.NewReader([]byte(`<x/>`)))
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, resp.StatusCode, is.EqualTo(http.StatusOK))
	_ = resp.Body.Close()

	// One fetch, one mutating call.
	then.AssertThat(t, int(sap.fetchHits.Load()), is.EqualTo(1))
	then.AssertThat(t, int(sap.mutatingHits.Load()), is.EqualTo(1))
	// Mutating call carried the token.
	then.AssertThat(t, sap.lastMutatingTk.Load(), is.EqualTo[any]("tok-1"))
	// And both cookies passed through the forward filter, joined in
	// one header value per RFC 6265.
	then.AssertThat(t, strings.Contains(sap.lastMutatingCk.Load().(string), "SAP_SESSIONID_ABC_100=abc123"), is.True())
	then.AssertThat(t, strings.Contains(sap.lastMutatingCk.Load().(string), "sap-usercontext=sapclient100"), is.True())
}

// Test_CallOnPremiseMutating_CachesStateAcrossCalls pins that a second
// mutating call reuses the cached token/cookies rather than fetching
// again. One destination → one fetch in the steady state.
func Test_CallOnPremiseMutating_CachesStateAcrossCalls(t *testing.T) {
	sap := newCSRFSAPServer("/sap/bc/adt/discovery", "tok-stable")
	defer sap.Close()

	s := newBTPStackRoutedThrough(t, sap.server.URL)

	svc, err := btpingo.NewService(s.Env)
	then.AssertThat(t, err, is.Nil())

	for i := 0; i < 3; i++ {
		resp, err := svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost,
			"/sap/bc/adt/activation", nil, bytes.NewReader([]byte(`<x/>`)))
		then.AssertThat(t, err, is.Nil())
		_ = resp.Body.Close()
	}

	then.AssertThat(t, int(sap.fetchHits.Load()), is.EqualTo(1))
	then.AssertThat(t, int(sap.mutatingHits.Load()), is.EqualTo(3))
}

// Test_CallOnPremiseMutating_RefetchesOnCSRFRequired drives the retry
// path. SAP recycles its session (currentToken changes); the cached
// token now mismatches; the server returns 403 + X-CSRF-Token:
// Required; the Service must re-fetch once and retry, ending in 200.
func Test_CallOnPremiseMutating_RefetchesOnCSRFRequired(t *testing.T) {
	sap := newCSRFSAPServer("/sap/bc/adt/discovery", "tok-old")
	defer sap.Close()

	s := newBTPStackRoutedThrough(t, sap.server.URL)

	svc, err := btpingo.NewService(s.Env)
	then.AssertThat(t, err, is.Nil())

	// First call primes the cache with tok-old.
	resp, err := svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost,
		"/sap/bc/adt/activation", nil, bytes.NewReader([]byte(`<x/>`)))
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, resp.StatusCode, is.EqualTo(http.StatusOK))
	_ = resp.Body.Close()

	// Server "recycles" its session — any request with tok-old now 403s.
	sap.currentToken.Store("tok-new")

	// Second call: cached tok-old fails, Service re-fetches (gets
	// tok-new), retries, succeeds.
	resp, err = svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost,
		"/sap/bc/adt/activation", nil, bytes.NewReader([]byte(`<x/>`)))
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, resp.StatusCode, is.EqualTo(http.StatusOK))
	_ = resp.Body.Close()

	// Two fetches (initial + re-fetch after 403).
	then.AssertThat(t, int(sap.fetchHits.Load()), is.EqualTo(2))
	// Three mutating attempts (first success + failed retry + successful retry).
	then.AssertThat(t, int(sap.mutatingHits.Load()), is.EqualTo(3))
	// Final mutating call carried the new token.
	then.AssertThat(t, sap.lastMutatingTk.Load(), is.EqualTo[any]("tok-new"))
}

// Test_CallOnPremiseMutating_SurfacesRealForbidden pins that a 403
// WITHOUT the X-CSRF-Token: Required header does NOT trigger a
// re-fetch. That's a real authorization failure and fresh tokens
// cannot fix it — retrying would mask the real problem.
func Test_CallOnPremiseMutating_SurfacesRealForbidden(t *testing.T) {
	sap := newCSRFSAPServer("/sap/bc/adt/discovery", "tok-1")
	// Hijack the mutating handler to return a "real" 403 with NO
	// X-CSRF-Token header.
	sap.server.Close()
	sap.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/sap/bc/adt/discovery" {
			sap.fetchHits.Add(1)
			w.Header().Set("X-CSRF-Token", "tok-1")
			w.Header().Add("Set-Cookie", "SAP_SESSIONID_XYZ_100=s1")
			w.WriteHeader(http.StatusOK)
			return
		}
		sap.mutatingHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer sap.Close()

	s := newBTPStackRoutedThrough(t, sap.server.URL)

	svc, err := btpingo.NewService(s.Env)
	then.AssertThat(t, err, is.Nil())

	resp, err := svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost,
		"/sap/bc/adt/activation", nil, bytes.NewReader([]byte(`<x/>`)))
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, resp.StatusCode, is.EqualTo(http.StatusForbidden))
	_ = resp.Body.Close()

	// Single fetch, single mutating attempt — NO retry, NO re-fetch.
	then.AssertThat(t, int(sap.fetchHits.Load()), is.EqualTo(1))
	then.AssertThat(t, int(sap.mutatingHits.Load()), is.EqualTo(1))
}

// Test_CallOnPremiseMutating_SingleflightDedupesConcurrentFetches
// pins the concurrency contract: N goroutines hitting a cold cache
// for the same destination trigger exactly ONE fetch, not N. This is
// the whole reason csrfStateFor uses singleflight — without it, a
// burst of incoming POSTs would hammer the SAP ICF with redundant
// discovery requests on every cold start.
func Test_CallOnPremiseMutating_SingleflightDedupesConcurrentFetches(t *testing.T) {
	sap := newCSRFSAPServer("/sap/bc/adt/discovery", "tok-1")
	// Hold the fetch open until the test releases it, rather than
	// sleeping a flat 20 ms and hoping every goroutine got there. The
	// sleep was a guess, and the new -race job on the PR gate is exactly
	// the environment — slower, two cores, loaded — in which such a guess
	// stops holding.
	fetchStarted := make(chan struct{}, 1)
	releaseFetch := make(chan struct{})
	var releaseOnce sync.Once
	freeTheFetch := func() { releaseOnce.Do(func() { close(releaseFetch) }) }
	defer freeTheFetch()
	sap.server.Close()
	sap.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/sap/bc/adt/discovery" {
			if r.Header.Get("X-CSRF-Token") != "Fetch" {
				http.Error(w, "fetch requires X-CSRF-Token: Fetch", http.StatusBadRequest)
				return
			}
			sap.fetchHits.Add(1)
			select {
			case fetchStarted <- struct{}{}:
			default:
			}
			<-releaseFetch
			w.Header().Set("X-CSRF-Token", "tok-1")
			w.Header().Add("Set-Cookie", "SAP_SESSIONID_ABC_100=abc123; path=/")
			w.WriteHeader(http.StatusOK)
			return
		}
		sap.mutatingHits.Add(1)
		if r.Header.Get("X-CSRF-Token") == "tok-1" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("X-CSRF-Token", "Required")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer sap.Close()

	s := newBTPStackRoutedThrough(t, sap.server.URL)
	svc, err := btpingo.NewService(s.Env)
	then.AssertThat(t, err, is.Nil())

	const N = 8
	// Same barrier shape as Test_TokenFetcher_CollapsesConcurrentMisses:
	// park every goroutine, start them together, and only release the
	// fetch once one of them has actually reached the SAP fake — so the
	// other N-1 are provably waiting on singleflight, not queuing behind
	// a fetch that already finished.
	start := make(chan struct{})
	var parked, wg sync.WaitGroup
	parked.Add(N)
	wg.Add(N)
	for i := 0; i < N; i++ {
		go func() {
			defer wg.Done()
			parked.Done()
			<-start
			resp, err := svc.CallOnPremiseMutating(context.Background(), "D",
				http.MethodPost, "/sap/bc/adt/activation", nil,
				bytes.NewReader([]byte(`<x/>`)))
			then.AssertThat(t, err, is.Nil())
			if resp != nil {
				_ = resp.Body.Close()
			}
		}()
	}
	parked.Wait()
	close(start)

	select {
	case <-fetchStarted:
	case <-time.After(5 * time.Second):
		freeTheFetch()
		t.Fatal("no CSRF fetch reached the SAP fake")
	}
	// Give the other N-1 a window to pile up on singleflight, and assert
	// throughout it that none of them started a second fetch.
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		if n := int(sap.fetchHits.Load()); n != 1 {
			freeTheFetch()
			t.Fatalf("concurrent mutating calls triggered %d CSRF fetches, want 1", n)
		}
		time.Sleep(time.Millisecond)
	}
	freeTheFetch()
	wg.Wait()

	// One fetch total — singleflight collapsed the N-way race.
	// N mutating calls all succeeded.
	then.AssertThat(t, int(sap.fetchHits.Load()), is.EqualTo(1))
	then.AssertThat(t, int(sap.mutatingHits.Load()), is.EqualTo(N))
}

// Test_CallOnPremiseMutating_FetchErrors covers the two error
// branches of fetchCSRF a happy-path test can't reach: a non-2xx
// status (with the body snippet included in the returned error for
// operator triage) and a 200 response missing the X-CSRF-Token
// header entirely (a misconfigured SAP or a non-CSRF endpoint).
func Test_CallOnPremiseMutating_FetchErrors(t *testing.T) {
	t.Run("non-2xx fetch status surfaces body snippet", func(t *testing.T) {
		sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("Accept header required"))
		}))
		defer sap.Close()

		s := newBTPStackRoutedThrough(t, sap.URL)
		svc, err := btpingo.NewService(s.Env)
		then.AssertThat(t, err, is.Nil())

		_, err = svc.CallOnPremiseMutating(context.Background(), "D",
			http.MethodPost, "/x", nil, bytes.NewReader([]byte(`{}`)))
		then.AssertThat(t, err, is.Not(is.Nil()))
		then.AssertThat(t, strings.Contains(err.Error(), "status 400"), is.True())
		// Body snippet included so operators can see WHY SAP rejected.
		then.AssertThat(t, strings.Contains(err.Error(), "Accept header required"), is.True())
	})

	t.Run("fetch returns 200 but no X-CSRF-Token header", func(t *testing.T) {
		sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Legitimate 200 — but no token header means this path
			// is not CSRF-protected (or the fetch path is wrong).
			w.WriteHeader(http.StatusOK)
		}))
		defer sap.Close()

		s := newBTPStackRoutedThrough(t, sap.URL)
		svc, err := btpingo.NewService(s.Env)
		then.AssertThat(t, err, is.Nil())

		_, err = svc.CallOnPremiseMutating(context.Background(), "D",
			http.MethodPost, "/x", nil, bytes.NewReader([]byte(`{}`)))
		then.AssertThat(t, err, is.Not(is.Nil()))
		then.AssertThat(t, strings.Contains(err.Error(), "empty X-CSRF-Token header"), is.True())
	})
}

// Test_CallOnPremiseMutating_NilBody pins the body==nil branch of
// CallOnPremiseMutating: a DELETE without a body should run the
// handshake and send the mutating request normally.
func Test_CallOnPremiseMutating_NilBody(t *testing.T) {
	sap := newCSRFSAPServer("/sap/bc/adt/discovery", "tok-1")
	defer sap.Close()

	s := newBTPStackRoutedThrough(t, sap.server.URL)
	svc, err := btpingo.NewService(s.Env)
	then.AssertThat(t, err, is.Nil())

	resp, err := svc.CallOnPremiseMutating(context.Background(), "D",
		http.MethodDelete, "/sap/bc/adt/objects/zmy", nil, nil)
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, resp.StatusCode, is.EqualTo(http.StatusOK))
	_ = resp.Body.Close()
	then.AssertThat(t, int(sap.fetchHits.Load()), is.EqualTo(1))
	then.AssertThat(t, int(sap.mutatingHits.Load()), is.EqualTo(1))
}

// Test_CallOnPremiseMutating_CustomFetchPath pins WithCSRFFetchPath:
// a service with non-ADT endpoints can configure its own path and the
// handshake runs against that.
func Test_CallOnPremiseMutating_CustomFetchPath(t *testing.T) {
	sap := newCSRFSAPServer("/sap/bc/rest/zmy_service", "tok-custom")
	defer sap.Close()

	s := newBTPStackRoutedThrough(t, sap.server.URL)

	svc, err := btpingo.NewService(s.Env, btpingo.WithCSRFFetchPath("/sap/bc/rest/zmy_service"))
	then.AssertThat(t, err, is.Nil())

	resp, err := svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost,
		"/sap/bc/rest/zmy_service", nil, bytes.NewReader([]byte(`{}`)))
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, resp.StatusCode, is.EqualTo(http.StatusOK))
	_ = resp.Body.Close()

	then.AssertThat(t, int(sap.fetchHits.Load()), is.EqualTo(1))
	then.AssertThat(t, sap.lastMutatingTk.Load(), is.EqualTo[any]("tok-custom"))
}

// Test_CallOnPremiseMutating_FailedFetchIsCSRFFetchFailedAndNothingSent
// pins what the OnPremMutator / CallOnPremiseMutating docs promise about
// a token fetch that was answered without a token: the mutating request
// never reaches SAP, the error wraps ErrCSRFFetchFailed, classifies as
// OnPremFailureCSRFFetchFailed (502) and is retryable only after a fetch
// answered 502 or 503, and a 401 on
// the fetch is replayed once (two logons) unless WithRetry401(false) is
// set.
func Test_CallOnPremiseMutating_FailedFetchIsCSRFFetchFailedAndNothingSent(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		opts      []btpingo.ServiceOption
		wantHits  int32
		wantInErr string
		retryable bool
	}{
		{"2xx without token", http.StatusOK, nil, 1, "empty X-CSRF-Token header", false},
		{"fetch path missing", http.StatusNotFound, nil, 1, "status 404", false},
		{"401, replayed once", http.StatusUnauthorized, nil, 2, "status 401", false},
		{"401, no replay", http.StatusUnauthorized, []btpingo.ServiceOption{btpingo.WithRetry401(false)}, 1, "status 401", false},
		{"500", http.StatusInternalServerError, nil, 1, "status 500", false},
		{"502 is retryable", http.StatusBadGateway, nil, 1, "status 502", true},
		{"503 is retryable", http.StatusServiceUnavailable, nil, 1, "status 503", true},
		{"504 is not", http.StatusGatewayTimeout, nil, 1, "status 504", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var hits, mutating atomic.Int32
			sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				if r.Method != http.MethodGet {
					mutating.Add(1)
				}
				w.WriteHeader(c.status)
			}))
			defer sap.Close()

			s := newBTPStackRoutedThrough(t, sap.URL)
			svc, err := btpingo.NewService(s.Env, c.opts...)
			then.AssertThat(t, err, is.Nil())

			resp, err := svc.CallOnPremiseMutating(context.Background(), "D",
				http.MethodPost, "/x", nil, bytes.NewReader([]byte(`{}`)))
			then.AssertThat(t, resp == nil, is.True())
			then.AssertThat(t, strings.Contains(err.Error(), c.wantInErr), is.True())
			then.AssertThat(t, errors.Is(err, btpingo.ErrCSRFFetchFailed), is.True())
			kind, _ := btpingo.ClassifyOnPremError(err)
			then.AssertThat(t, kind, is.EqualTo(btpingo.OnPremFailureCSRFFetchFailed))
			then.AssertThat(t, btpingo.RecommendedStatus(kind), is.EqualTo(http.StatusBadGateway))
			then.AssertThat(t, btpingo.Retryable(resp, err), is.EqualTo(c.retryable))
			then.AssertThat(t, mutating.Load(), is.EqualTo(int32(0)))
			then.AssertThat(t, hits.Load(), is.EqualTo(c.wantHits))

			// A failed fetch caches nothing: the next call fetches again.
			_, err = svc.CallOnPremiseMutating(context.Background(), "D",
				http.MethodPost, "/x", nil, bytes.NewReader([]byte(`{}`)))
			then.AssertThat(t, err, is.Not(is.Nil()))
			then.AssertThat(t, mutating.Load(), is.EqualTo(int32(0)))
			then.AssertThat(t, hits.Load(), is.EqualTo(2*c.wantHits))
		})
	}
}

// A fetch that fails without an answer keeps the kind of its own error:
// ErrCSRFFetchFailed is only for a fetch that was answered without a
// token. A timeout stays a timeout, a dropped connection a transport
// error, and a call a LogonBreaker refused stays logon_rejected.
func Test_CallOnPremiseMutating_FetchWithoutAnAnswerKeepsItsKind(t *testing.T) {
	post := func(ctx context.Context, svc *btpingo.Service) error {
		resp, err := svc.CallOnPremiseMutating(ctx, "D", http.MethodPost, "/x", nil, bytes.NewReader([]byte(`{}`)))
		if resp != nil {
			_ = resp.Body.Close()
		}
		return err
	}
	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		var hits atomic.Int32
		sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}))
		defer sap.Close()
		defer close(release)
		svc, err := btpingo.NewService(newBTPStackRoutedThrough(t, sap.URL).Env)
		then.AssertThat(t, err, is.Nil())
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		err = post(ctx, svc)
		then.AssertThat(t, errors.Is(err, btpingo.ErrCSRFFetchFailed), is.False())
		kind, _ := btpingo.ClassifyOnPremError(err)
		then.AssertThat(t, kind, is.EqualTo(btpingo.OnPremFailureTimeout))
		then.AssertThat(t, hits.Load(), is.EqualTo(int32(1))) // it was the fetch that timed out
	})
	t.Run("proxy unreachable", func(t *testing.T) {
		sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		defer sap.Close()
		stack := newBTPStackRoutedThrough(t, sap.URL)
		svc, err := btpingo.NewService(stack.Env)
		then.AssertThat(t, err, is.Nil())
		stack.Proxy.Close()
		err = post(context.Background(), svc)
		then.AssertThat(t, errors.Is(err, btpingo.ErrCSRFFetchFailed), is.False())
		kind, _ := btpingo.ClassifyOnPremError(err)
		then.AssertThat(t, kind, is.EqualTo(btpingo.OnPremFailureTransport))
		then.AssertThat(t, btpingo.Retryable(nil, err), is.True())
	})
	t.Run("refused by a logon breaker", func(t *testing.T) {
		var hits atomic.Int32
		sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("WWW-Authenticate", `Basic realm="SAP"`)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer sap.Close()
		svc, err := btpingo.NewService(newBTPStackRoutedThrough(t, sap.URL).Env,
			btpingo.WithLogonBreaker(btpingo.NewLogonBreaker()))
		then.AssertThat(t, err, is.Nil())
		// The first fetch is answered with a rejected logon: no token.
		err = post(context.Background(), svc)
		kind, _ := btpingo.ClassifyOnPremError(err)
		then.AssertThat(t, kind, is.EqualTo(btpingo.OnPremFailureCSRFFetchFailed))
		// The breaker is open now; the next fetch is refused unsent.
		err = post(context.Background(), svc)
		then.AssertThat(t, errors.Is(err, btpingo.ErrCSRFFetchFailed), is.False())
		kind, _ = btpingo.ClassifyOnPremError(err)
		then.AssertThat(t, kind, is.EqualTo(btpingo.OnPremFailureLogonRejected))
		then.AssertThat(t, hits.Load(), is.EqualTo(int32(1)))
	})
}

// A re-fetch after SAP's 403 X-CSRF-Token: Required that is answered
// without a token wraps ErrCSRFFetchFailed too, although the mutating
// request reached SAP once (and was refused by the CSRF check).
func Test_CallOnPremiseMutating_FailedRefetchIsCSRFFetchFailed(t *testing.T) {
	var fetches, mutating atomic.Int32
	sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if fetches.Add(1) == 1 {
				w.Header().Set("X-CSRF-Token", "tok")
				return
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mutating.Add(1)
		w.Header().Set("X-CSRF-Token", "Required")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer sap.Close()
	svc, err := btpingo.NewService(newBTPStackRoutedThrough(t, sap.URL).Env)
	then.AssertThat(t, err, is.Nil())
	resp, err := svc.CallOnPremiseMutating(context.Background(), "D",
		http.MethodPost, "/x", nil, bytes.NewReader([]byte(`{}`)))
	then.AssertThat(t, resp == nil, is.True())
	then.AssertThat(t, errors.Is(err, btpingo.ErrCSRFFetchFailed), is.True())
	kind, _ := btpingo.ClassifyOnPremError(err)
	then.AssertThat(t, kind, is.EqualTo(btpingo.OnPremFailureCSRFFetchFailed))
	then.AssertThat(t, fetches.Load(), is.EqualTo(int32(2)))
	then.AssertThat(t, mutating.Load(), is.EqualTo(int32(1)))
}
