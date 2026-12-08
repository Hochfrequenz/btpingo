package ginpingo_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"
	"github.com/gin-gonic/gin"

	"github.com/hochfrequenz/btpingo"
	"github.com/hochfrequenz/btpingo/ginpingo"
	"github.com/hochfrequenz/btpingo/internal/testkit"
)

func Test_Service_ProxyHandler_EndToEnd(t *testing.T) {
	s := testkit.NewBTPStack(t, "placeholder")
	s = testkit.NewBTPStack(t, fmt.Sprintf(`{
		"destinationConfiguration":{"Name":"D","Type":"HTTP","URL":%q,"Authentication":"NoAuthentication","ProxyType":"OnPremise"}
	}`, s.OnPrem.URL))
	svc, err := btpingo.NewService(s.Env)
	then.AssertThat(t, err, is.Nil())

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Any("/api/sap/:destination/*path", ginpingo.ProxyHandler(svc))

	req := httptest.NewRequest(http.MethodGet, "/api/sap/D/whatever", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	then.AssertThat(t, w.Code, is.EqualTo(http.StatusOK))
	then.AssertThat(t, strings.Contains(w.Body.String(), `"ok":true`), is.True())
}

func Test_Service_ProxyHandler_Returns502OnLookupFail(t *testing.T) {
	s := testkit.NewBTPStack(t, "placeholder")
	s.Dest.Close()
	s.Dest = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(s.Dest.Close)
	s.Env.Dest.URI = s.Dest.URL

	svc, err := btpingo.NewService(s.Env)
	then.AssertThat(t, err, is.Nil())

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Any("/api/sap/:destination/*path", ginpingo.ProxyHandler(svc))

	req := httptest.NewRequest(http.MethodGet, "/api/sap/Missing/x", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	then.AssertThat(t, w.Code, is.EqualTo(http.StatusBadGateway))
}

func Test_Service_ProxyHandler_Returns503WhileTheLogonBreakerIsOpen(t *testing.T) {
	sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="SAP"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(sap.Close)
	s := testkit.NewBTPStack(t, fmt.Sprintf(`{
		"destinationConfiguration":{"Name":"D","Type":"HTTP","URL":%q,"Authentication":"NoAuthentication","ProxyType":"OnPremise"}
	}`, sap.URL))
	s.OnPrem.Close()
	s.OnPrem = sap // the stack's proxy forwards to s.OnPrem
	svc, err := btpingo.NewService(s.Env, btpingo.WithLogonBreaker(btpingo.NewLogonBreaker()))
	then.AssertThat(t, err, is.Nil())

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Any("/api/sap/:destination/*path", ginpingo.ProxyHandler(svc))
	codes := make([]int, 0, 2)
	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/sap/D/x", nil))
		codes = append(codes, w.Code)
		if i == 1 {
			then.AssertThat(t, strings.Contains(w.Body.String(), `"sap_logon_rejected"`), is.True())
		}
	}
	then.AssertThat(t, codes, is.EqualTo([]int{http.StatusUnauthorized, http.StatusServiceUnavailable}))
}

func Test_Service_ProxyHandler_Returns400OnCallerSAPClientConflict(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) { proxySAPClientConflict(t, method) })
	}
}

func proxySAPClientConflict(t *testing.T, method string) {
	var hits int
	sap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(sap.Close)
	s := testkit.NewBTPStack(t, fmt.Sprintf(`{
		"destinationConfiguration":{"Name":"D","Type":"HTTP","URL":%q,"Authentication":"NoAuthentication","ProxyType":"OnPremise"}
	}`, sap.URL))
	s.OnPrem.Close()
	s.OnPrem = sap
	svc, err := btpingo.NewService(s.Env, btpingo.WithSAPClient("D", "001"))
	then.AssertThat(t, err, is.Nil())

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Any("/api/sap/:destination/*path", ginpingo.ProxyHandler(svc))
	req := httptest.NewRequest(method, "/api/sap/D/x", nil)
	req.Header.Set("sap-client", "002")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	then.AssertThat(t, w.Code, is.EqualTo(http.StatusBadRequest))
	then.AssertThat(t, strings.Contains(w.Body.String(), `"invalid_request"`), is.True())
	then.AssertThat(t, hits, is.EqualTo(0))
}
