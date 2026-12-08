package btpingo_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"

	"github.com/hochfrequenz/btpingo"
	"github.com/hochfrequenz/btpingo/internal/testkit"
)

// sapClientFetchPath is the CSRF fetch path of the sap-client tests.
const sapClientFetchPath = "/fetch"

// seenRequest is one request as the on-prem system received it.
type seenRequest struct {
	method string
	path   string
	query  url.Values
}

// sapClientStack is a BTPStack whose proxy itself plays the on-prem
// system and records every request with its query (the stack's own
// proxy forwards the path only). It serves the CSRF fetch on
// sapClientFetchPath, answers /unauth with 401 and anything else 200.
type sapClientStack struct {
	*testkit.BTPStack
	mu   sync.Mutex
	seen []seenRequest
}

func newSAPClientStack(t *testing.T) *sapClientStack {
	return newSAPClientStackAt(t, "http://sap.example:8000")
}

// newSAPClientStackAt is newSAPClientStack with the destination URL destURL.
func newSAPClientStackAt(t *testing.T, destURL string) *sapClientStack {
	t.Helper()
	s := &sapClientStack{BTPStack: testkit.NewBTPStack(t,
		`{"destinationConfiguration":{"Name":"D","Type":"HTTP","URL":"`+destURL+`","Authentication":"NoAuthentication","ProxyType":"OnPremise"}}`)}
	s.Proxy.Close()
	s.Proxy = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := url.Parse(r.RequestURI)
		if err != nil {
			http.Error(w, "bad request-uri", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.seen = append(s.seen, seenRequest{method: r.Method, path: u.Path, query: u.Query()})
		s.mu.Unlock()
		switch {
		case u.Path == sapClientFetchPath && r.Method == http.MethodGet:
			w.Header().Set("X-CSRF-Token", "tok")
		case u.Path == "/unauth":
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(s.Proxy.Close)
	pu, _ := url.Parse(s.Proxy.URL)
	s.Env.Conn.OnPremiseProxyHost = pu.Hostname()
	s.Env.Conn.OnPremiseProxyPort = pu.Port()
	return s
}

func (s *sapClientStack) requests() []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]seenRequest(nil), s.seen...)
}

func callOK(t *testing.T, svc *btpingo.Service, dest, method, path string) {
	t.Helper()
	resp, err := svc.CallOnPremise(context.Background(), dest, method, path, nil, nil)
	then.AssertThat(t, err, is.Nil())
	_ = resp.Body.Close()
}

func Test_Service_WithSAPClient_PlainPathAndQueryGetExactlyOne(t *testing.T) {
	s := newSAPClientStack(t)
	svc, err := btpingo.NewService(s.Env, btpingo.WithSAPClient("D", "010"))
	then.AssertThat(t, err, is.Nil())

	callOK(t, svc, "D", http.MethodGet, "/plain")
	callOK(t, svc, "D", http.MethodGet, "/query?a=1&b=2")
	callOK(t, svc, "D", http.MethodGet, "")

	got := s.requests()
	then.AssertThat(t, len(got), is.EqualTo(3))
	for _, r := range got {
		then.AssertThat(t, r.query["sap-client"], is.EqualTo([]string{"010"}))
	}
	then.AssertThat(t, got[0].path, is.EqualTo("/plain"))
	then.AssertThat(t, got[1].path, is.EqualTo("/query"))
	then.AssertThat(t, got[1].query.Get("a"), is.EqualTo("1"))
	then.AssertThat(t, got[1].query.Get("b"), is.EqualTo("2"))
	then.AssertThat(t, got[2].path, is.EqualTo("/")) // net/http sends "/" for an empty path
}

// The option changes only the query, never the path: an empty suffix
// still asks for the destination URL itself (not ".../X_SRV/"), and a
// query-only suffix is joined exactly as without the option.
func Test_Service_WithSAPClient_PathJoiningUnchanged(t *testing.T) {
	const destURL = "http://sap.example:8000/sap/opu/odata/sap/X_SRV"
	for _, withClient := range []bool{false, true} {
		s := newSAPClientStackAt(t, destURL)
		var opts []btpingo.ServiceOption
		if withClient {
			opts = append(opts, btpingo.WithSAPClient("D", "010"))
		}
		svc, err := btpingo.NewService(s.Env, opts...)
		then.AssertThat(t, err, is.Nil())

		callOK(t, svc, "D", http.MethodGet, "")
		callOK(t, svc, "D", http.MethodGet, "/$metadata")
		callOK(t, svc, "D", http.MethodGet, "?a=1")

		got := s.requests()
		then.AssertThat(t, len(got), is.EqualTo(3))
		then.AssertThat(t, got[0].path, is.EqualTo("/sap/opu/odata/sap/X_SRV"))
		then.AssertThat(t, got[1].path, is.EqualTo("/sap/opu/odata/sap/X_SRV/$metadata"))
		then.AssertThat(t, got[2].path, is.EqualTo("/sap/opu/odata/sap/X_SRV/"))
		then.AssertThat(t, got[2].query.Get("a"), is.EqualTo("1"))
		for _, r := range got {
			if withClient {
				then.AssertThat(t, r.query["sap-client"], is.EqualTo([]string{"010"}))
			} else {
				then.AssertThat(t, r.query["sap-client"] == nil, is.True())
			}
		}
	}
}

func Test_Service_WithSAPClient_CSRFFetchAndMutatingCallCarryIt(t *testing.T) {
	s := newSAPClientStack(t)
	svc, err := btpingo.NewService(s.Env, btpingo.WithSAPClient("D", "010"), btpingo.WithCSRFFetchPath(sapClientFetchPath))
	then.AssertThat(t, err, is.Nil())

	resp, err := svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost, "/write", nil, strings.NewReader("x"))
	then.AssertThat(t, err, is.Nil())
	_ = resp.Body.Close()

	got := s.requests()
	then.AssertThat(t, len(got), is.EqualTo(2))
	then.AssertThat(t, got[0].method+" "+got[0].path, is.EqualTo("GET "+sapClientFetchPath))
	then.AssertThat(t, got[0].query["sap-client"], is.EqualTo([]string{"010"}))
	then.AssertThat(t, got[1].method+" "+got[1].path, is.EqualTo("POST /write"))
	then.AssertThat(t, got[1].query["sap-client"], is.EqualTo([]string{"010"}))
}

func Test_Service_WithSAPClient_401ReplayCarriesIt(t *testing.T) {
	s := newSAPClientStack(t)
	svc, err := btpingo.NewService(s.Env, btpingo.WithSAPClient("D", "010"))
	then.AssertThat(t, err, is.Nil())

	resp, err := svc.CallOnPremise(context.Background(), "D", http.MethodGet, "/unauth", nil, nil)
	then.AssertThat(t, err, is.Nil())
	_ = resp.Body.Close()

	got := s.requests()
	then.AssertThat(t, len(got), is.EqualTo(2)) // the call and its one replay
	for _, r := range got {
		then.AssertThat(t, r.query["sap-client"], is.EqualTo([]string{"010"}))
	}
}

func Test_Service_WithSAPClient_CallerSuppliedClientIsRejected(t *testing.T) {
	s := newSAPClientStack(t)
	svc, err := btpingo.NewService(s.Env, btpingo.WithSAPClient("D", "010"), btpingo.WithCSRFFetchPath(sapClientFetchPath))
	then.AssertThat(t, err, is.Nil())

	cases := []struct {
		name    string
		path    string
		headers http.Header
	}{
		{"query, same value", "/x?sap-client=010", nil},
		{"query, other value", "/x?a=1&sap-client=020", nil},
		{"query, other case", "/x?SAP-CLIENT=020", nil},
		{"header", "/x", http.Header{"Sap-Client": {"020"}}},
		{"header, literal key", "/x", http.Header{"sap-client": {"020"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := svc.CallOnPremise(context.Background(), "D", http.MethodGet, c.path, c.headers, nil)
			then.AssertThat(t, errors.Is(err, btpingo.ErrSAPClientConflict), is.True())
			_, err = svc.CallOnPremiseMutating(context.Background(), "D", http.MethodPost, c.path, c.headers, strings.NewReader("x"))
			then.AssertThat(t, errors.Is(err, btpingo.ErrSAPClientConflict), is.True())
		})
	}
	// Nothing was sent, not even a CSRF fetch, and no token was fetched.
	then.AssertThat(t, len(s.requests()), is.EqualTo(0))
	then.AssertThat(t, int(s.Tokens.Load()), is.EqualTo(0))
}

func Test_Service_WithSAPClient_TwoDestinationsEachGetTheirOwn(t *testing.T) {
	s := newSAPClientStack(t)
	svc, err := btpingo.NewService(s.Env,
		btpingo.WithSAPClient("LEGACY", "010"),
		btpingo.WithSAPClient("TARGET", "020"),
		btpingo.WithSAPClient("LEGACY", "010"), // repeating the same value is fine
		btpingo.WithCSRFFetchPath(sapClientFetchPath))
	then.AssertThat(t, err, is.Nil())

	callOK(t, svc, "LEGACY", http.MethodGet, "/x")
	callOK(t, svc, "TARGET", http.MethodGet, "/x")
	// A destination without the option is left alone: what the caller
	// put in the path goes out as-is.
	callOK(t, svc, "OTHER", http.MethodGet, "/x?sap-client=030")
	callOK(t, svc, "OTHER", http.MethodGet, "/y")
	for _, d := range []string{"LEGACY", "TARGET"} {
		resp, err := svc.CallOnPremiseMutating(context.Background(), d, http.MethodPost, "/w", nil, nil)
		then.AssertThat(t, err, is.Nil())
		_ = resp.Body.Close()
	}

	got := s.requests()
	want := [][]string{{"010"}, {"020"}, {"030"}, nil, {"010"}, {"010"}, {"020"}, {"020"}}
	then.AssertThat(t, len(got), is.EqualTo(len(want)))
	for i, r := range got {
		then.AssertThat(t, r.query["sap-client"], is.EqualTo(want[i]))
	}
	// The CSRF fetches, one per destination, each in its own client.
	then.AssertThat(t, got[4].path, is.EqualTo(sapClientFetchPath))
	then.AssertThat(t, got[6].path, is.EqualTo(sapClientFetchPath))
}

func Test_NewService_WithSAPClient_RejectsInvalidConfiguration(t *testing.T) {
	s := newSAPClientStack(t)
	cases := map[string][]btpingo.ServiceOption{
		"empty client":       {btpingo.WithSAPClient("D", "")},
		"two digits":         {btpingo.WithSAPClient("D", "10")},
		"four digits":        {btpingo.WithSAPClient("D", "0100")},
		"not digits":         {btpingo.WithSAPClient("D", "a10")},
		"blank":              {btpingo.WithSAPClient("D", " 10")},
		"empty destination":  {btpingo.WithSAPClient("", "010")},
		"conflicting repeat": {btpingo.WithSAPClient("D", "010"), btpingo.WithSAPClient("D", "020")},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			svc, err := btpingo.NewService(s.Env, opts...)
			then.AssertThat(t, err, is.Not(is.Nil()))
			then.AssertThat(t, svc == nil, is.True())
		})
	}
}

func Test_NewService_WithSAPClient_RejectsFetchPathWithClient(t *testing.T) {
	s := newSAPClientStack(t)
	_, err := btpingo.NewService(s.Env, btpingo.WithSAPClient("D", "010"),
		btpingo.WithCSRFFetchPath(sapClientFetchPath+"?sap-client=010"))
	then.AssertThat(t, errors.Is(err, btpingo.ErrSAPClientConflict), is.True())

	// Without the option, a client in the fetch path stays the caller's business.
	_, err = btpingo.NewService(s.Env, btpingo.WithCSRFFetchPath(sapClientFetchPath+"?sap-client=010"))
	then.AssertThat(t, err, is.Nil())
}
