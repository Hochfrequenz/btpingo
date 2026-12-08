package btpingotest_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"

	"github.com/hochfrequenz/btpingo"
	"github.com/hochfrequenz/btpingo/btpingotest"
)

// clientRecorder serves a CSRF fetch on /fetch, 401 on /unauth and 200
// elsewhere, and records each request's path and sap-client values.
type clientRecorder struct {
	mu   sync.Mutex
	seen []string // "<METHOD> <path> <sap-client values>"
}

func (rec *clientRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec.mu.Lock()
	rec.seen = append(rec.seen, r.Method+" "+r.URL.Path+" "+r.URL.RawQuery)
	rec.mu.Unlock()
	switch {
	case r.URL.Path == "/fetch" && r.Method == http.MethodGet:
		w.Header().Set("X-CSRF-Token", "tok")
	case r.URL.Path == "/unauth":
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func (rec *clientRecorder) requests() []string {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return append([]string(nil), rec.seen...)
}

func Test_HandlerCaller_WithSAPClient(t *testing.T) {
	rec := &clientRecorder{}
	c := newCaller(t, rec, btpingotest.WithSAPClient("010"), btpingotest.WithCSRFFetchPath("/fetch"))
	ctx := context.Background()

	for _, p := range []string{"/plain", "/query?a=1", "/unauth"} {
		resp, err := c.CallOnPremise(ctx, "SAP", http.MethodGet, p, nil, nil)
		then.AssertThat(t, err, is.Nil())
		_ = resp.Body.Close()
	}
	resp, err := c.CallOnPremiseMutating(ctx, "SAP", http.MethodPost, "/write", nil, strings.NewReader("x"))
	then.AssertThat(t, err, is.Nil())
	_ = resp.Body.Close()

	then.AssertThat(t, rec.requests(), is.EqualTo([]string{
		"GET /plain sap-client=010",
		"GET /query a=1&sap-client=010",
		"GET /unauth sap-client=010", // the call
		"GET /unauth sap-client=010", // and its replay
		"GET /fetch sap-client=010",
		"POST /write sap-client=010",
	}))

	// A caller-supplied client is refused before anything is sent.
	n := len(rec.requests())
	_, err = c.CallOnPremise(ctx, "SAP", http.MethodGet, "/x?sap-client=020", nil, nil)
	then.AssertThat(t, errors.Is(err, btpingo.ErrSAPClientConflict), is.True())
	_, err = c.CallOnPremiseMutating(ctx, "SAP", http.MethodPost, "/x", http.Header{"sap-client": {"020"}}, nil)
	then.AssertThat(t, errors.Is(err, btpingo.ErrSAPClientConflict), is.True())
	then.AssertThat(t, len(rec.requests()), is.EqualTo(n))

	// An unknown destination fails as not found, as with the Service,
	// whose option is per destination.
	_, err = c.CallOnPremise(ctx, "OTHER", http.MethodGet, "/x?sap-client=020", nil, nil)
	then.AssertThat(t, errors.Is(err, btpingo.ErrDestinationNotFound), is.True())
	_, err = c.CallOnPremiseMutating(ctx, "OTHER", http.MethodPost, "/x?sap-client=020", nil, nil)
	then.AssertThat(t, errors.Is(err, btpingo.ErrDestinationNotFound), is.True())
}

// A second caller with another client: a fake that ignored the
// configured value and sent a constant would pass the test above.
func Test_HandlerCaller_WithSAPClient_SendsTheConfiguredValue(t *testing.T) {
	rec := &clientRecorder{}
	c := newCaller(t, rec, btpingotest.WithSAPClient("020"), btpingotest.WithCSRFFetchPath("/fetch"))
	resp, err := c.CallOnPremise(context.Background(), "SAP", http.MethodGet, "/x", nil, nil)
	then.AssertThat(t, err, is.Nil())
	_ = resp.Body.Close()
	resp, err = c.CallOnPremiseMutating(context.Background(), "SAP", http.MethodPost, "/w", nil, nil)
	then.AssertThat(t, err, is.Nil())
	_ = resp.Body.Close()
	then.AssertThat(t, rec.requests(), is.EqualTo([]string{
		"GET /x sap-client=020", "GET /fetch sap-client=020", "POST /w sap-client=020",
	}))
}

func Test_HandlerCaller_WithSAPClient_RejectsInvalidConfiguration(t *testing.T) {
	for _, client := range []string{"", "10", "0100", "a10"} {
		_, err := btpingotest.NewHandlerCaller(http.NotFoundHandler(), btpingotest.WithSAPClient(client))
		then.AssertThat(t, err, is.Not(is.Nil()))
	}
	_, err := btpingotest.NewHandlerCaller(http.NotFoundHandler(),
		btpingotest.WithSAPClient("010"), btpingotest.WithCSRFFetchPath("/fetch?sap-client=010"))
	then.AssertThat(t, errors.Is(err, btpingo.ErrSAPClientConflict), is.True())
}

func Test_HandlerCaller_WithoutSAPClientSendsPathAsIs(t *testing.T) {
	rec := &clientRecorder{}
	c := newCaller(t, rec)
	resp, err := c.CallOnPremise(context.Background(), "SAP", http.MethodGet, "/x?sap-client=030", nil, nil)
	then.AssertThat(t, err, is.Nil())
	_ = resp.Body.Close()
	then.AssertThat(t, rec.requests(), is.EqualTo([]string{"GET /x sap-client=030"}))
}
