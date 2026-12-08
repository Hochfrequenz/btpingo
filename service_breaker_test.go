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
	b := btpingo.NewLogonBreaker(btpingo.WithVerdict(func(resp *http.Response) btpingo.Verdict {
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
