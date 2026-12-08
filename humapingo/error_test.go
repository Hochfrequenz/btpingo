package humapingo_test

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/corbym/gocrest/is"
	"github.com/corbym/gocrest/then"
	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humagin"
	"github.com/gin-gonic/gin"

	"github.com/hochfrequenz/btpingo"
	"github.com/hochfrequenz/btpingo/ginpingo"
	"github.com/hochfrequenz/btpingo/humapingo"
)

const (
	idLocked = "locked"

	codeInvoiceLocked   btpingo.ErrorCode = "invoice_locked"
	codeTooManyRequests btpingo.ErrorCode = "too_many_requests"
)

// TestMain installs the envelope once, before any huma.Register, exactly
// as a service's main does.
func TestMain(m *testing.M) {
	humapingo.Install(humapingo.WithStatusCode(http.StatusTooManyRequests, codeTooManyRequests))
	os.Exit(m.Run())
}

type itemInput struct {
	ID    string `path:"id"`
	Limit int    `query:"limit" minimum:"1" maximum:"1000" default:"10"`
}

type itemOutput struct {
	Body struct {
		ID string `json:"id"`
	}
}

// newServer is a gin router with ginpingo.RequestID and one huma API on it.
func newServer(t *testing.T, cfg huma.Config) (*gin.Engine, huma.API) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(ginpingo.RequestID())
	api := humagin.New(r, cfg)
	huma.Register(api, huma.Operation{
		OperationID: "get-item", Method: http.MethodGet, Path: "/items/{id}",
	}, func(ctx context.Context, in *itemInput) (*itemOutput, error) {
		switch in.ID {
		case idLocked:
			return nil, humapingo.Error(ctx, http.StatusConflict, codeInvoiceLocked, "invoice is locked")
		case "plain":
			return nil, errors.New("sensitive: sap-host unreachable")
		case "huma-helper":
			return nil, huma.Error500InternalServerError("boom", errors.New("sensitive: token=abcd"))
		case "throttled":
			return nil, humapingo.Error(ctx, http.StatusTooManyRequests, codeTooManyRequests, "slow down").
				WithHeader("Retry-After", "5")
		}
		out := &itemOutput{}
		out.Body.ID = in.ID
		return out, nil
	})
	return r, api
}

func plainConfig() huma.Config {
	cfg := huma.DefaultConfig("test", "1.0.0")
	cfg.CreateHooks = nil
	return cfg
}

func do(t *testing.T, h http.Handler, target, rid string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if rid != "" {
		req.Header.Set(btpingo.RequestIDHeader, rid)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func decode(t *testing.T, w *httptest.ResponseRecorder) btpingo.ErrorEnvelope {
	t.Helper()
	var env btpingo.ErrorEnvelope
	then.AssertThat(t, json.Unmarshal(w.Body.Bytes(), &env), is.Nil())
	return env
}

// Test_HumaValidation_IsEnvelopeWithRequestID: huma's own 422 is the
// envelope as application/json, and request_id equals the X-Request-Id
// response header.
func Test_HumaValidation_IsEnvelopeWithRequestID(t *testing.T) {
	r, _ := newServer(t, plainConfig())

	w := do(t, r, "/items/a?limit=0", "")

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusUnprocessableEntity))
	then.AssertThat(t, w.Header().Get("Content-Type"), is.EqualTo("application/json"))
	env := decode(t, w)
	then.AssertThat(t, env.Error.Code, is.EqualTo(btpingo.CodeInvalidRequest))
	then.AssertThat(t, env.Error.RequestID, is.Not(is.EqualTo("")))
	then.AssertThat(t, env.Error.RequestID, is.EqualTo(w.Header().Get(btpingo.RequestIDHeader)))
	then.AssertThat(t, env.Error.Message, is.EqualTo("validation failed: query.limit: expected number >= 1 (got 0)"))

	// Exactly the envelope: no RFC 9457 keys, no status in the body.
	var raw map[string]any
	then.AssertThat(t, json.Unmarshal(w.Body.Bytes(), &raw), is.Nil())
	then.AssertThat(t, len(raw), is.EqualTo(1))
	then.AssertThat(t, raw["error"] != nil, is.True())
}

// Test_HumaError_MatchesGinAbortError: for the same input the huma
// handler and a gin handler using ginpingo.AbortError answer with the
// same status and the same body, request_id taken from the same request
// ID context.
func Test_HumaError_MatchesGinAbortError(t *testing.T) {
	r, _ := newServer(t, plainConfig())
	r.GET("/gin/locked", func(c *gin.Context) {
		ginpingo.AbortError(c, http.StatusConflict, codeInvoiceLocked, "invoice is locked", nil)
	})

	hw := do(t, r, "/items/locked", "rid-1")
	gw := do(t, r, "/gin/locked", "rid-1")

	then.AssertThat(t, hw.Code, is.EqualTo(http.StatusConflict))
	then.AssertThat(t, hw.Code, is.EqualTo(gw.Code))
	then.AssertThat(t, decode(t, hw), is.EqualTo(decode(t, gw)))
	then.AssertThat(t, decode(t, hw).Error.RequestID, is.EqualTo("rid-1"))
	then.AssertThat(t, strings.HasPrefix(hw.Header().Get("Content-Type"), "application/json"), is.True())
}

// Test_HandlerPlainError_LeaksNothing: a handler's plain error becomes
// huma's 500 fallback, which goes through NewErrorWithContext: envelope,
// request ID, and none of the error's text.
func Test_HandlerPlainError_LeaksNothing(t *testing.T) {
	r, _ := newServer(t, plainConfig())

	w := do(t, r, "/items/plain", "rid-2")

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusInternalServerError))
	env := decode(t, w)
	then.AssertThat(t, env.Error.Code, is.EqualTo(btpingo.CodeInternal))
	then.AssertThat(t, env.Error.RequestID, is.EqualTo("rid-2"))
	then.AssertThat(t, strings.Contains(w.Body.String(), "sensitive"), is.False())
}

// Test_HumaHelper_LeaksNothingButHasNoRequestID pins the documented
// limitation: huma.ErrorNNN goes through huma.NewError, which has no
// context, so request_id is empty. The error text still does not leak.
func Test_HumaHelper_LeaksNothingButHasNoRequestID(t *testing.T) {
	r, _ := newServer(t, plainConfig())

	w := do(t, r, "/items/huma-helper", "rid-3")

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusInternalServerError))
	env := decode(t, w)
	then.AssertThat(t, env.Error.Code, is.EqualTo(btpingo.CodeInternal))
	then.AssertThat(t, env.Error.Message, is.EqualTo("boom"))
	then.AssertThat(t, env.Error.RequestID, is.EqualTo(""))
	then.AssertThat(t, strings.Contains(w.Body.String(), "sensitive"), is.False())
	then.AssertThat(t, strings.Contains(w.Body.String(), "abcd"), is.False())
}

func Test_ErrorHeaders_ReachTheResponse(t *testing.T) {
	r, _ := newServer(t, plainConfig())

	w := do(t, r, "/items/throttled", "")

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusTooManyRequests))
	then.AssertThat(t, w.Header().Get("Retry-After"), is.EqualTo("5"))
	then.AssertThat(t, decode(t, w).Error.Code, is.EqualTo(codeTooManyRequests))
}

// Test_WithStatusCode_AppliesToHumaRaisedErrors: the 429 mapping given to
// Install in TestMain is used for an error huma builds from a status.
func Test_WithStatusCode_AppliesToHumaRaisedErrors(t *testing.T) {
	err := huma.NewError(http.StatusTooManyRequests, "slow down")
	var resp *humapingo.ErrorResponse
	then.AssertThat(t, errors.As(err, &resp), is.True())
	then.AssertThat(t, resp.ErrorEnvelope.Error.Code, is.EqualTo(codeTooManyRequests))
	then.AssertThat(t, resp.GetStatus(), is.EqualTo(http.StatusTooManyRequests))
}

// Test_DefaultConfig_AddsSchemaKeyToErrors pins what huma.DefaultConfig's
// SchemaLinkTransformer does to error bodies: they are the envelope plus a
// "$schema" key derived from the request host. cfg.CreateHooks = nil
// removes it (see the package documentation).
func Test_DefaultConfig_AddsSchemaKeyToErrors(t *testing.T) {
	r, _ := newServer(t, huma.DefaultConfig("test", "1.0.0"))

	w := do(t, r, "/items/a?limit=0", "rid-4")

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusUnprocessableEntity))
	env := decode(t, w)
	then.AssertThat(t, env.Error.Code, is.EqualTo(btpingo.CodeInvalidRequest))
	then.AssertThat(t, env.Error.RequestID, is.EqualTo("rid-4"))
	var raw map[string]any
	then.AssertThat(t, json.Unmarshal(w.Body.Bytes(), &raw), is.Nil())
	then.AssertThat(t, raw["$schema"] != nil, is.True())
}

// Test_OpenAPI_ErrorResponseIsEnvelopeUnderApplicationJSON: the published
// document describes the error as the envelope schema under
// application/json, and mentions problem+json nowhere.
func Test_OpenAPI_ErrorResponseIsEnvelopeUnderApplicationJSON(t *testing.T) {
	_, api := newServer(t, plainConfig())

	doc, err := json.Marshal(api.OpenAPI())
	then.AssertThat(t, err, is.Nil())
	then.AssertThat(t, strings.Contains(string(doc), "problem+json"), is.False())

	op := api.OpenAPI().Paths["/items/{id}"].Get
	resp := op.Responses["default"]
	then.AssertThat(t, resp != nil, is.True())
	mt := resp.Content["application/json"]
	then.AssertThat(t, mt != nil, is.True())
	schema := api.OpenAPI().Components.Schemas.SchemaFromRef(mt.Schema.Ref)
	then.AssertThat(t, schema != nil, is.True())
	then.AssertThat(t, len(schema.Properties), is.EqualTo(1))
	detail := schema.Properties["error"]
	then.AssertThat(t, detail != nil, is.True())
	if detail.Ref != "" {
		detail = api.OpenAPI().Components.Schemas.SchemaFromRef(detail.Ref)
	}
	for _, f := range []string{"code", "message", "request_id"} {
		then.AssertThat(t, detail.Properties[f] != nil, is.True())
	}
}

func Test_Error_NilContext(t *testing.T) {
	//nolint:staticcheck // a nil context is the case under test
	e := humapingo.Error(nil, http.StatusNotFound, btpingo.CodeNotFound, "x")
	then.AssertThat(t, e.ErrorEnvelope.Error.RequestID, is.EqualTo(""))
	then.AssertThat(t, e.GetStatus(), is.EqualTo(http.StatusNotFound))
	then.AssertThat(t, e.Error(), is.EqualTo("x"))
}

func Test_ErrorResponse_GetHeadersNeverNil(t *testing.T) {
	e := humapingo.NewError(http.StatusBadRequest, btpingo.CodeInvalidRequest, "x", "")
	then.AssertThat(t, e.GetHeaders() != nil, is.True())
	// huma.ErrorWithHeaders adds into the map GetHeaders returns.
	wrapped := huma.ErrorWithHeaders(e, http.Header{"X-A": {"1"}})
	var he huma.HeadersError
	then.AssertThat(t, errors.As(wrapped, &he), is.True())
	then.AssertThat(t, he.GetHeaders().Get("X-A"), is.EqualTo("1"))
}

func Test_CodeForStatus(t *testing.T) {
	cases := map[int]btpingo.ErrorCode{
		400: btpingo.CodeInvalidRequest, 406: btpingo.CodeInvalidRequest,
		408: btpingo.CodeInvalidRequest, 415: btpingo.CodeInvalidRequest,
		422: btpingo.CodeInvalidRequest, 401: btpingo.CodeUnauthorized,
		403: btpingo.CodeForbidden, 404: btpingo.CodeNotFound,
		405: btpingo.CodeMethodNotAllowed, 413: btpingo.CodeRequestTooLarge,
		502: btpingo.CodeUpstreamUnreachable, 500: btpingo.CodeInternal,
		504: btpingo.CodeInternal, 409: btpingo.CodeInvalidRequest,
	}
	for status, want := range cases {
		then.AssertThat(t, humapingo.CodeForStatus(status), is.EqualTo(want))
	}
}

// captureSlog routes the default slog logger into a buffer for one test.
func captureSlog(t *testing.T) *strings.Builder {
	t.Helper()
	var buf strings.Builder
	old, oldWriter, oldFlags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() {
		slog.SetDefault(old)
		log.SetOutput(oldWriter)
		log.SetFlags(oldFlags)
	})
	return &buf
}

// Test_DroppedError_IsLoggedWithRequestID: the text kept from the client
// is logged once at ERROR with the request ID of the response.
func Test_DroppedError_IsLoggedWithRequestID(t *testing.T) {
	logs := captureSlog(t)
	r, _ := newServer(t, plainConfig())

	w := do(t, r, "/items/plain", "rid-log")

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusInternalServerError))
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	then.AssertThat(t, len(lines), is.EqualTo(1))
	var line map[string]any
	then.AssertThat(t, json.Unmarshal([]byte(lines[0]), &line), is.Nil())
	then.AssertThat(t, line["level"], is.EqualTo[any]("ERROR"))
	then.AssertThat(t, line["msg"], is.EqualTo[any]("api error"))
	then.AssertThat(t, line["request_id"], is.EqualTo[any]("rid-log"))
	then.AssertThat(t, line["code"], is.EqualTo[any](string(btpingo.CodeInternal)))
	then.AssertThat(t, strings.Contains(line["err"].(string), "sap-host unreachable"), is.True())
}

// Test_ValidationError_IsNotLogged: huma's validation details reach the
// client and are not an operator matter.
func Test_ValidationError_IsNotLogged(t *testing.T) {
	logs := captureSlog(t)
	r, _ := newServer(t, plainConfig())

	w := do(t, r, "/items/a?limit=0", "")

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusUnprocessableEntity))
	then.AssertThat(t, logs.String(), is.EqualTo(""))
}

type lockedInput struct {
	ID string `path:"id"`
}

// Resolve rejects one id with a domain error, as a huma Resolver may.
func (in *lockedInput) Resolve(ctx huma.Context) []error {
	switch in.ID {
	case idLocked:
		return []error{humapingo.Error(ctx.Context(), http.StatusConflict, codeInvoiceLocked, "invoice is locked")}
	case "locked-and-throttled":
		return []error{
			humapingo.Error(ctx.Context(), http.StatusConflict, codeInvoiceLocked, "invoice is locked"),
			humapingo.Error(ctx.Context(), http.StatusTooManyRequests, codeTooManyRequests, "slow down"),
		}
	}
	return nil
}

// Test_ResolverDomainError_KeepsCodeAndMessage: huma passes a resolver's
// errors to NewErrorWithContext as "validation failed" errs; the domain
// error's status, code and message survive.
func newResolverServer(t *testing.T) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(ginpingo.RequestID())
	api := humagin.New(r, plainConfig())
	huma.Register(api, huma.Operation{
		OperationID: "get-invoice", Method: http.MethodGet, Path: "/invoices/{id}",
	}, func(ctx context.Context, in *lockedInput) (*itemOutput, error) {
		return &itemOutput{}, nil
	})
	return r
}

func Test_ResolverDomainError_KeepsCodeAndMessage(t *testing.T) {
	r := newResolverServer(t)

	w := do(t, r, "/invoices/"+idLocked, "rid-res")

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusConflict))
	env := decode(t, w)
	then.AssertThat(t, env.Error.Code, is.EqualTo(codeInvoiceLocked))
	then.AssertThat(t, env.Error.Message, is.EqualTo("invoice is locked"))
	then.AssertThat(t, env.Error.RequestID, is.EqualTo("rid-res"))
}

// Test_ResolverDomainErrors_CodeMatchesStatus: huma answers with the
// status of the last StatusError; the code must be the one of that error.
func Test_ResolverDomainErrors_CodeMatchesStatus(t *testing.T) {
	r := newResolverServer(t)

	w := do(t, r, "/invoices/locked-and-throttled", "")

	then.AssertThat(t, w.Code, is.EqualTo(http.StatusTooManyRequests))
	env := decode(t, w)
	then.AssertThat(t, env.Error.Code, is.EqualTo(codeTooManyRequests))
	then.AssertThat(t, env.Error.Message, is.EqualTo("invoice is locked; slow down"))
}

// Test_HumaHelper_LogLineHasNoRequestID pins the documented limitation of
// huma's context-free helpers in the log as well.
func Test_HumaHelper_LogLineHasNoRequestID(t *testing.T) {
	logs := captureSlog(t)
	r, _ := newServer(t, plainConfig())

	_ = do(t, r, "/items/huma-helper", "rid-h")

	var line map[string]any
	then.AssertThat(t, json.Unmarshal([]byte(strings.TrimSpace(logs.String())), &line), is.Nil())
	then.AssertThat(t, line["msg"], is.EqualTo[any]("api error"))
	then.AssertThat(t, line["request_id"], is.EqualTo[any](""))
}

func Test_ErrorResponse_ZeroStatusIs500(t *testing.T) {
	then.AssertThat(t, (&humapingo.ErrorResponse{}).GetStatus(), is.EqualTo(http.StatusInternalServerError))
}

func Test_Install_SecondCallIsNoOp(t *testing.T) {
	// TestMain installed already.
	then.AssertThat(t, humapingo.Install(humapingo.WithStatusCode(http.StatusTooManyRequests, "other")), is.False())
	err := huma.NewError(http.StatusTooManyRequests, "slow down")
	var resp *humapingo.ErrorResponse
	then.AssertThat(t, errors.As(err, &resp), is.True())
	then.AssertThat(t, resp.ErrorEnvelope.Error.Code, is.EqualTo(codeTooManyRequests))
}
