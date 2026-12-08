package btpingo_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hochfrequenz/btpingo"
	"github.com/hochfrequenz/btpingo/btpingotest"
)

// rejectingSAP answers every request with a challenged 401, like an ICF
// node that rejects a wrong Basic password, and counts the requests.
func rejectingSAP(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("WWW-Authenticate", `Basic realm="SAP"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func Test_Service_LogonBreaker_NoReplayAndPausesAfterA401(t *testing.T) {
	sap, hits := rejectingSAP(t)
	s := newBTPStackRoutedThrough(t, sap.URL)
	b := btpingo.NewLogonBreaker()
	svc, err := btpingo.NewService(s.Env, btpingo.WithLogonBreaker(b))
	if err != nil {
		t.Fatal(err)
	}
	if svc.LogonBreaker() != b {
		t.Fatal("LogonBreaker() must return the installed breaker")
	}
	resp, err := svc.CallOnPremise(context.Background(), "D", http.MethodGet, "/x", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || hits.Load() != 1 {
		t.Fatalf("status %d, on-prem hits %d: the 401 must not be replayed", resp.StatusCode, hits.Load())
	}
	for i := 0; i < 5; i++ {
		if _, err := svc.CallOnPremise(context.Background(), "D", http.MethodGet, "/x", nil, nil); !errors.Is(err, btpingo.ErrLogonRejected) {
			t.Fatalf("err = %v, want ErrLogonRejected", err)
		}
	}
	if hits.Load() != 1 || !errors.Is(svc.LogonBreaker().Paused("D"), btpingo.ErrLogonRejected) {
		t.Fatalf("on-prem hits %d after the breaker opened", hits.Load())
	}
}

func Test_Service_LogonBreaker_A401OnTheCSRFFetchOpensIt(t *testing.T) {
	sap, hits := rejectingSAP(t)
	s := newBTPStackRoutedThrough(t, sap.URL)
	b := btpingo.NewLogonBreaker()
	svc, err := btpingo.NewService(s.Env, btpingo.WithLogonBreaker(b))
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost, "/x", nil, strings.NewReader("{}"))
	if err == nil {
		t.Fatal("a rejected token fetch must fail the mutating call")
	}
	if hits.Load() != 1 || b.State("D") != btpingo.BreakerOpen {
		t.Fatalf("hits %d, state %v: the fetch's 401 must open the breaker", hits.Load(), b.State("D"))
	}
	_, err = svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost, "/x", nil, strings.NewReader("{}"))
	if !errors.Is(err, btpingo.ErrLogonRejected) || hits.Load() != 1 {
		t.Fatalf("err = %v, hits %d: the next fetch must be refused", err, hits.Load())
	}
}

func Test_Service_LogonBreaker_DestinationLookupFailureIsNotAnAttempt(t *testing.T) {
	sap, hits := rejectingSAP(t)
	s := newBTPStackRoutedThrough(t, sap.URL)
	s.Dest.Close() // every lookup fails before the breaker
	b := btpingo.NewLogonBreaker()
	svc, err := btpingo.NewService(s.Env, btpingo.WithLogonBreaker(b))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := svc.CallOnPremise(context.Background(), "D", http.MethodGet, "/x", nil, nil); err == nil || errors.Is(err, btpingo.ErrLogonUnverified) {
			t.Fatalf("want the lookup error itself, got %v", err)
		}
	}
	if hits.Load() != 0 || b.Paused("D") != nil {
		t.Fatal("a lookup failure must not reach SAP nor start the unverified gap")
	}
}

// The verifier runs on a detached context; its response body must stay
// readable after Guard returned, over a real HTTP connection.
func Test_HandlerCaller_LogonBreaker_DetachedBodyStaysReadable(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 1<<20)
	hc, err := btpingotest.NewHandlerCaller(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}), btpingotest.WithLogonBreaker(btpingo.NewLogonBreaker()))
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := hc.CallOnPremise(ctx, btpingotest.DefaultDestinationName, http.MethodGet, "/", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || len(got) != len(payload) {
		t.Fatalf("read %d bytes, err %v", len(got), err)
	}
}

func Test_HandlerCaller_LogonBreaker_GuardsTheCSRFFetch(t *testing.T) {
	var hits atomic.Int32
	b := btpingo.NewLogonBreaker()
	hc, err := btpingotest.NewHandlerCaller(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("WWW-Authenticate", `Basic realm="SAP"`)
		w.WriteHeader(http.StatusUnauthorized)
	}), btpingotest.WithLogonBreaker(b))
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	for i := 0; i < 3; i++ {
		_, _ = hc.CallOnPremiseMutating(context.Background(), btpingotest.DefaultDestinationName, http.MethodPost, "/x", nil, strings.NewReader("{}"))
	}
	if hits.Load() != 1 || b.State(btpingotest.DefaultDestinationName) != btpingo.BreakerOpen {
		t.Fatalf("hits %d, state %v", hits.Load(), b.State(btpingotest.DefaultDestinationName))
	}
}

// A verifier that runs into the Service's on-premise timeout starts the
// short unverified gap (see also breaker_internal_test.go for the
// timeout fallback itself).
func Test_Service_LogonBreaker_ServiceTimeoutStartsTheUnverifiedGap(t *testing.T) {
	sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			time.Sleep(300 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(sap.Close)
	s := newBTPStackRoutedThrough(t, sap.URL)
	b := btpingo.NewLogonBreaker()
	svc, err := btpingo.NewService(s.Env, btpingo.WithLogonBreaker(b), btpingo.WithOnPremiseTimeout(100*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = svc.CallOnPremise(context.Background(), "D", http.MethodGet, "/slow", nil, nil)
	if err == nil || time.Since(start) > 250*time.Millisecond {
		t.Fatalf("the verifier must time out after the Service's 100ms: err %v after %v", err, time.Since(start))
	}
	// A breaker-own timeout starts the short unverified gap.
	if !errors.Is(b.Paused("D"), btpingo.ErrLogonUnverified) {
		t.Fatalf("Paused = %v", b.Paused("D"))
	}
}

// SAP's session-recycled 403 (X-CSRF-Token: Required) must not open the
// breaker, even under a verdict that pauses on 403s: the re-fetch must
// get through.
func Test_HandlerCaller_LogonBreaker_CSRFRequiredDoesNotPause(t *testing.T) {
	var token atomic.Value
	token.Store("t1")
	var posts atomic.Int32
	b := btpingo.NewLogonBreaker(btpingo.WithBreakerVerdict(func(resp *http.Response) btpingo.Verdict {
		if resp.StatusCode == http.StatusForbidden {
			return btpingo.VerdictPaused
		}
		return btpingo.DefaultVerdict(resp)
	}))
	hc, err := btpingotest.NewHandlerCaller(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur, _ := token.Load().(string)
		if r.Method == http.MethodGet {
			w.Header().Set("X-CSRF-Token", cur)
			return
		}
		posts.Add(1)
		if r.Header.Get("X-CSRF-Token") != cur {
			w.Header().Set("X-CSRF-Token", "Required")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}), btpingotest.WithLogonBreaker(b))
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	post := func() int {
		resp, err := hc.CallOnPremiseMutating(context.Background(), btpingotest.DefaultDestinationName, http.MethodPost, "/x", nil, strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("mutating call: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if post() != http.StatusOK {
		t.Fatal("first post")
	}
	token.Store("t2") // SAP recycled the session
	if got := post(); got != http.StatusOK || posts.Load() != 3 {
		t.Fatalf("status %d after %d posts: the re-fetch must not be paused", got, posts.Load())
	}
	if b.State(btpingotest.DefaultDestinationName) != btpingo.BreakerClosed {
		t.Fatalf("state %v", b.State(btpingotest.DefaultDestinationName))
	}
}

// The sap-client conflict check runs before breaker admission: a caller
// bug is answered with ErrSAPClientConflict even while the breaker is
// open, and never takes the probe slot. Every attempt the breaker
// guards (verifier, CSRF fetch, probe) carries the configured client.
func Test_Service_LogonBreaker_SAPClientCheckRunsBeforeAdmission(t *testing.T) {
	s := newSAPClientStack(t)
	clk := newClock()
	b := btpingo.NewLogonBreaker(btpingo.WithBreakerNow(clk.now), btpingo.WithBreakerInterval(time.Minute))
	svc, err := btpingo.NewService(s.Env, btpingo.WithSAPClient("D", "010"),
		btpingo.WithCSRFFetchPath(sapClientFetchPath), btpingo.WithLogonBreaker(b))
	if err != nil {
		t.Fatal(err)
	}
	conflict := func() {
		t.Helper()
		_, err := svc.CallOnPremise(context.Background(), "D", http.MethodGet, "/x?sap-client=001", nil, nil)
		if !errors.Is(err, btpingo.ErrSAPClientConflict) {
			t.Fatalf("err = %v, want ErrSAPClientConflict", err)
		}
	}
	conflict() // unverified: must not become the verifier
	if b.State("D") != btpingo.BreakerUnverified || len(s.requests()) != 0 {
		t.Fatal("a conflicting call reached the breaker or SAP")
	}
	// The verifier is the CSRF fetch of a mutating call.
	resp, err := svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost, "/write", nil, strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	// Three proxy-looking 401s open the breaker.
	for i := 0; i < 3; i++ {
		resp, err := svc.CallOnPremise(context.Background(), "D", http.MethodGet, "/unauth", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if b.State("D") != btpingo.BreakerOpen {
		t.Fatalf("state %v", b.State("D"))
	}
	conflict() // open: still the conflict, not ErrLogonRejected
	clk.advance(time.Minute)
	conflict() // probe due: must not take the probe slot
	resp, err = svc.CallOnPremise(context.Background(), "D", http.MethodGet, "/ping", nil, nil)
	if err != nil {
		t.Fatalf("the next valid call must be the probe: %v", err)
	}
	_ = resp.Body.Close()
	if b.State("D") != btpingo.BreakerClosed {
		t.Fatalf("state %v after the probe", b.State("D"))
	}
	got := s.requests()
	if len(got) != 6 { // fetch, write, 3 x unauth, probe
		t.Fatalf("on-prem requests = %d, want 6", len(got))
	}
	for _, r := range got {
		if c := r.query["sap-client"]; len(c) != 1 || c[0] != "010" {
			t.Fatalf("%s %s carried sap-client %v", r.method, r.path, c)
		}
	}
}

// Readiness gated on the breaker answers not-ready without calling the
// probe while the breaker is open, and its own probe becomes the
// breaker's probe once one is due.
func Test_Readiness_GatedOnTheLogonBreaker(t *testing.T) {
	var unauthorized atomic.Bool
	sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if unauthorized.Load() {
			w.Header().Set("WWW-Authenticate", `Basic realm="SAP"`)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(sap.Close)
	clk := newClock()
	b := btpingo.NewLogonBreaker(btpingo.WithBreakerNow(clk.now), btpingo.WithBreakerInterval(time.Minute))
	hc, err := btpingotest.NewHandlerCaller(sap.Config.Handler, btpingotest.WithLogonBreaker(b))
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	var probes atomic.Int32
	ready := btpingo.NewReadiness(func(ctx context.Context) error {
		probes.Add(1)
		resp, err := hc.CallOnPremise(ctx, btpingotest.DefaultDestinationName, http.MethodGet, "/ping", nil, nil)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return errors.New("not ok")
		}
		return nil
	}, btpingo.WithReadinessGate(b.Gate), btpingo.WithReadinessTTL(time.Millisecond))
	if !ready.Ready(context.Background()) {
		t.Fatal("first readiness")
	}
	unauthorized.Store(true)
	resp, err := hc.CallOnPremise(context.Background(), btpingotest.DefaultDestinationName, http.MethodGet, "/api", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if b.State(btpingotest.DefaultDestinationName) != btpingo.BreakerOpen {
		t.Fatal("an API call's 401 must open the breaker")
	}
	before := probes.Load()
	for i := 0; i < 5; i++ {
		time.Sleep(2 * time.Millisecond) // past the readiness TTL
		if ready.Ready(context.Background()) {
			t.Fatal("ready while the breaker is open")
		}
	}
	if probes.Load() != before {
		t.Fatal("the readiness probe ran while the gate was closed")
	}
	unauthorized.Store(false) // the operator fixed the destination
	clk.advance(time.Minute)
	time.Sleep(2 * time.Millisecond)
	if !ready.Ready(context.Background()) {
		t.Fatal("once a probe is due, the readiness probe must be the breaker's probe")
	}
	if probes.Load() != before+1 || b.State(btpingotest.DefaultDestinationName) != btpingo.BreakerClosed {
		t.Fatalf("probes %d, state %v", probes.Load()-before, b.State(btpingotest.DefaultDestinationName))
	}
}

func Test_HandlerCaller_LogonBreaker_SAPClientCheckRunsBeforeAdmission(t *testing.T) {
	sap, hits := rejectingSAP(t)
	b := btpingo.NewLogonBreaker()
	hc, err := btpingotest.NewHandlerCaller(sap.Config.Handler, btpingotest.WithLogonBreaker(b), btpingotest.WithSAPClient("010"))
	if err != nil {
		t.Fatal(err)
	}
	defer hc.Close()
	const d = btpingotest.DefaultDestinationName
	if _, err := hc.CallOnPremise(context.Background(), d, http.MethodGet, "/x?sap-client=001", nil, nil); !errors.Is(err, btpingo.ErrSAPClientConflict) {
		t.Fatalf("unverified: %v", err)
	}
	if b.State(d) != btpingo.BreakerUnverified || hits.Load() != 0 {
		t.Fatal("a conflicting call reached the breaker or SAP")
	}
	resp, err := hc.CallOnPremise(context.Background(), d, http.MethodGet, "/x", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close() // 401: opens
	for _, call := range []func() error{
		func() error {
			_, err := hc.CallOnPremise(context.Background(), d, http.MethodGet, "/x?sap-client=001", nil, nil)
			return err
		},
		func() error {
			_, err := hc.CallOnPremiseMutating(context.Background(), d, http.MethodPost, "/x?sap-client=001", nil, strings.NewReader("x"))
			return err
		},
	} {
		if err := call(); !errors.Is(err, btpingo.ErrSAPClientConflict) {
			t.Fatalf("open breaker: %v, want the conflict", err)
		}
	}
}
